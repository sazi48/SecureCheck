import re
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

    domain = domain.strip()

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