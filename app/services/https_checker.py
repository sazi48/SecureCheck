import http.client
import socket
import ssl
from app.services.domain import resolve_public_ips
from app.services.web_connection import _PinnedHTTPSConnection


def check_https(domain: str) -> dict:
    unavailable = {
        "available": None,
        "status_code": None,
        "final_url": None,
    }

    try:
        resolved_ips = resolve_public_ips(domain)
    except (OSError, ValueError, TypeError):
        return unavailable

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

            return {
                "available": True,
                "status_code": response.status,
                "final_url": f"https://{domain}/",
            }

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
    return unavailable
