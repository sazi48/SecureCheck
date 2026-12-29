import http.client
import ssl
from app.services.domain import resolve_public_ips
from app.services.security_headers_checker import assess_response
from app.services.web_connection import _PinnedHTTPSConnection


def check_web(domain: str) -> tuple[dict, dict]:
    missing_headers = {
        'available': False, 'status_code': None, 'url': None,
        'headers': {}, 'response_headers': {}, 'assessment': {},
    }
    unavailable = {
        "available": None,
        "status_code": None,
        "final_url": None,
    }

    try:
        resolved_ips = resolve_public_ips(domain)
    except (OSError, ValueError, TypeError):
        return unavailable, missing_headers

    refused = 0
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

            https = {
                "available": True,
                "status_code": response.status,
                "final_url": f"https://{domain}/",
            }
            headers = assess_response(response.status, https["final_url"], response.headers)
            return https, headers

        except ConnectionRefusedError:
            refused += 1
        except (
            OSError,
            ssl.SSLError,
            http.client.HTTPException,
            ValueError,
        ):
            continue

        finally:
            connection.close()

    if refused == len(resolved_ips):
        unavailable["available"] = False
    return unavailable, missing_headers


def check_https(domain: str) -> dict:
    return check_web(domain)[0]
