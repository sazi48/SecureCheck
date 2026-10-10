import socket
import ssl

from datetime import datetime

def parse_certificate_date(value: str | None) -> datetime | None:
    if value is None:
        return None

    return datetime.strptime(
        value,
        "%b %d %H:%M:%S %Y %Z"
    )

def check_tls(domain: str) -> dict:
    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (domain, 443),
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
            
                now = datetime.utcnow()

                certificate_expired = (
                    not_after_date is not None
                    and now > not_after_date
                )

                days_until_expiration = None

                if not_after_date is not None:
                    days_until_expiration = (
                        not_after_date - now
                    ).days

                return {
                    "valid": True,
                    "subject": certificate.get("subject"),
                    "issuer": certificate.get("issuer"),
                    "not_before": not_before,
                    "not_after": not_after,            
                    "expired": certificate_expired,
                    "days_until_expiration": days_until_expiration,

                }

    except (OSError, ssl.SSLError):
        return {
            "valid": False,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "expired": False,
        }