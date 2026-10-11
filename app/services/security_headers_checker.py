import http.client
import socket
import ssl
from ipaddress import ip_address

from app.services.security_headers_assessment import (
    assess_security_headers,
)


def _resolve_public_ips(domain: str) -> list[str]:
    """Возвращает публичные IP-адреса домена."""

    try:
        ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not allowed")

    addresses = socket.getaddrinfo(
        domain,
        443,
        type=socket.SOCK_STREAM,
    )

    if not addresses:
        raise ValueError("Domain has no addresses")

    resolved_ips = set()

    for address_info in addresses:
        address = ip_address(address_info[4][0])

        if not address.is_global:
            raise ValueError("Non-public IP address is not allowed")

        resolved_ips.add(str(address))

    return sorted(resolved_ips)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS-соединение с заранее проверенным IP."""

    def __init__(
        self,
        domain: str,
        resolved_ip: str,
        timeout: float = 10,
    ):
        super().__init__(
            host=domain,
            port=443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._resolved_ip = resolved_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolved_ip, self.port),
            self.timeout,
            self.source_address,
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            raise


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
        resolved_ips = _resolve_public_ips(domain)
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