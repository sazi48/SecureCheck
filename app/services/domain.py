import re

def is_valid_domain(domain: str) -> bool: 
    pattern = r"^(?=.{1,253})([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return re.match(pattern, domain) is not None

