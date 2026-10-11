import socket
import ssl
from datetime import datetime, timezone
from ipaddress import ip_address


def parse_certificate_date(value: str | None) -> datetime | None:
    if value is None:
        return None

    try:
        parsed_date = datetime.strptime(
            value,
            "%b %d %H:%M:%S %Y %Z",
        )
        return parsed_date.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _resolve_public_ips(domain: str) -> list[str]:
    try:
        ip_address(domain)
        raise ValueError("IP addresses are not allowed")
    except ValueError as exc:
        if str(exc) == "IP addresses are not allowed":
            raise

    addresses = socket.getaddrinfo(
        domain,
        443,
        type=socket.SOCK_STREAM,
    )

    if not addresses:
        raise ValueError("Domain has no addresses")

    result = set()

    for address_info in addresses:
        resolved_ip = ip_address(address_info[4][0])

        if not resolved_ip.is_global:
            raise ValueError("Non-public IP address is not allowed")

        result.add(str(resolved_ip))

    return sorted(result)


def check_tls(domain: str) -> dict:
    empty_result = {
        "valid": None,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "expired": None,
        "days_until_expiration": None,
    }

    try:
        addresses = _resolve_public_ips(domain)
    except (OSError, ValueError, TypeError):
        return empty_result.copy()

    context = ssl.create_default_context()

    for resolved_ip in addresses:
        try:
            # Подключаемся именно к IP, который прошёл проверку.
            with socket.create_connection(
                (resolved_ip, 443),
                timeout=10,
            ) as sock:
                with context.wrap_socket(
                    sock,
                    server_hostname=domain,
                ) as tls_sock:
                    certificate = tls_sock.getpeercert()

            not_before = certificate.get("notBefore")
            not_after = certificate.get("notAfter")

            not_before_date = parse_certificate_date(not_before)
            not_after_date = parse_certificate_date(not_after)

            if not_before_date is None or not_after_date is None:
                return {
                    **empty_result,
                    "subject": certificate.get("subject"),
                    "issuer": certificate.get("issuer"),
                    "not_before": not_before,
                    "not_after": not_after,
                }

            now = datetime.now(timezone.utc)
            certificate_expired = now > not_after_date
            not_yet_valid = now < not_before_date

            return {
                "valid": not (not_yet_valid or certificate_expired),
                "subject": certificate.get("subject"),
                "issuer": certificate.get("issuer"),
                "not_before": not_before,
                "not_after": not_after,
                "expired": certificate_expired,
                "days_until_expiration": (
                    not_after_date - now
                ).days,
            }

        except ssl.SSLCertVerificationError:
            return {
                **empty_result,
                "valid": False,
            }
        except (OSError, ssl.SSLError, ValueError, TypeError):
            continue

    return empty_result.copy()