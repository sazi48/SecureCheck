import dns.resolver


def get_dns_records(domain: str, record_type: str) -> list[str] | None:
    try:
        answers = dns.resolver.resolve(
            domain,
            record_type,
            lifetime=3.0,
        )

        if record_type.upper() == "TXT":
            return [
                b"".join(answer.strings).decode("utf-8", errors="replace")
                for answer in answers
            ]

        return [str(answer) for answer in answers]

    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
    ):
        return []
    except (dns.resolver.NoNameservers, dns.resolver.Timeout, OSError):
        return None


def find_policy(records: list[str] | None, prefix: str) -> dict:
    if records is None:
        return {'found': None, 'record': None}
    for record in records:
        if record.split(';', 1)[0].split(' ', 1)[0].lower() == prefix:
            return {'found': True, 'record': record}
    return {'found': False, 'record': None}


def check_spf(domain: str) -> dict:
    return find_policy(get_dns_records(domain, 'TXT'), 'v=spf1')


def check_dmarc(domain: str) -> dict:
    return find_policy(get_dns_records(f'_dmarc.{domain}', 'TXT'), 'v=dmarc1')
