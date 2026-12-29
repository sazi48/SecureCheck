import http.client
import socket
import ssl
from app.services.domain import resolve_public_ips
from app.services.web_connection import _PinnedHTTPSConnection

from app.services.security_headers_assessment import (
    assess_security_headers,
)


def check_security_headers(domain: str) -> dict:
    unavailable_result = {
        "available": False,
        "status_code": None,
        "url": None,
        "headers": {},
        "response_headers": {},
        "assessment": {},
    }

    try:
        resolved_ips = resolve_public_ips(domain)
    except (OSError, ValueError, TypeError):
        return unavailable_result

    for resolved_ip in resolved_ips:
        connection = _PinnedHTTPSConnection(
            domain=domain,
            resolved_ip=resolved_ip,
            timeout=10,
        )

        try:
            connection.request(
                "GET",
                "/",
                headers={
                    "Host": domain,
                    "User-Agent": "SecureCheck/1.0",
                    "Connection": "close",
                },
            )

            response = connection.getresponse()
            response_headers = response.headers

            headers = {
                "strict_transport_security": response_headers.get(
                    "strict-transport-security"
                ),
                "content_security_policy": response_headers.get(
                    "content-security-policy"
                ),
                "content_security_policy_report_only": response_headers.get(
                    "content-security-policy-report-only"
                ),
                "x_content_type_options": response_headers.get(
                    "x-content-type-options"
                ),
                "x_frame_options": response_headers.get(
                    "x-frame-options"
                ),
                "referrer_policy": response_headers.get(
                    "referrer-policy"
                ),
            }

            return {
                "available": True,
                "status_code": response.status,
                "url": f"https://{domain}/",
                "headers": headers,
                "response_headers": {},
                "assessment": assess_security_headers(headers),
            }

        except (
            OSError,
            ssl.SSLError,
            http.client.HTTPException,
            ValueError,
        ):
            continue

        finally:
            connection.close()

    return unavailable_result