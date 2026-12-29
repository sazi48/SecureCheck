import re
import socket
from ipaddress import ip_address


DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"\.)+"
    r"[a-zA-Z]{2,63}$"
)


def is_valid_domain(domain: str) -> bool:
    if not isinstance(domain, str):
        return False

    if domain != domain.strip():
        return False

    if not domain or len(domain) > 253:
        return False

    # Не принимаем IP-адреса вместо доменных имён.
    try:
        ip_address(domain)
        return False
    except ValueError:
        pass

    # Не допускаем localhost и имена без публичного доменного суффикса.
    if domain.lower() == "localhost" or domain.endswith("."):
        return False

    if not DOMAIN_PATTERN.fullmatch(domain):
        return False

    # Проверяем длину каждой части домена.
    labels = domain.split(".")

    if any(len(label) > 63 for label in labels):
        return False

    return True


def resolve_public_ips(domain: str) -> list[str]:
    """Проверяем весь ответ DNS до первого подключения."""
    if not is_valid_domain(domain):
        raise ValueError("Invalid domain")
    addresses = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
    if not addresses:
        raise ValueError("Empty DNS response")
    public = set()
    for entry in addresses:
        address = ip_address(entry[4][0])
        if (
            not address.is_global
            or address.is_multicast
            or address.is_reserved
            or getattr(address, "is_site_local", False)
            or getattr(address, "ipv4_mapped", None) is not None
            or getattr(address, "sixtofour", None) is not None
            or getattr(address, "teredo", None) is not None
        ):
            raise ValueError("Non-public address")
        public.add(str(address))
    return sorted(public)[:3]
