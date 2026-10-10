import socket
import ssl
from datetime import datetime, timezone
def parse_certificate_date(value: str | None) -> datetime | None:
    if value is None:
        return None

    parsed_date = datetime.strptime(
        value,
        "%b %d %H:%M:%S %Y %Z",
    )

    return parsed_date.replace(tzinfo=timezone.utc)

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

                now = datetime.now(timezone.utc)

                if (
                    not_before_date is None
                    or not_after_date is None
                ):
                    return {
                        "valid": None,
                        "subject": certificate.get("subject"),
                        "issuer": certificate.get("issuer"),
                        "not_before": not_before,
                        "not_after": not_after,
                        "expired": None,
                        "days_until_expiration": None,
                    }

                not_yet_valid = now < not_before_date
                certificate_expired = now > not_after_date

                days_until_expiration = (
                    not_after_date - now
                ).days

                return {
                    "valid": not not_yet_valid and not certificate_expired,
                    "subject": certificate.get("subject"),
                    "issuer": certificate.get("issuer"),
                    "not_before": not_before,
                    "not_after": not_after,
                    "expired": certificate_expired,
                    "days_until_expiration": days_until_expiration,
                }

    except ssl.SSLCertVerificationError:
        return {
            "valid": False,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "expired": None,
            "days_until_expiration": None,
        }

    except (OSError, ssl.SSLError, ValueError):
        return {
            "valid": None,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "expired": None,
            "days_until_expiration": None,
        }