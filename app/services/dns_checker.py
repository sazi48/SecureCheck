import dns.resolver


def get_dns_records(domain: str, record_type: str) -> list[str]:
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
        dns.resolver.NoNameservers,
        dns.resolver.Timeout,
    ):
        return []


def check_dns(domain: str) -> dict:
    return {
        "a": get_dns_records(domain, "A"),
        "aaaa": get_dns_records(domain, "AAAA"),
        "mx": get_dns_records(domain, "MX"),
        "txt": get_dns_records(domain, "TXT"),
    }


def check_spf(domain: str) -> dict:
    txt_records = get_dns_records(domain, "TXT")

    for record in txt_records:
        if record.startswith("v=spf1"):
            return {
                "found": True,
                "record": record,
            }

    return {
        "found": False,
        "record": None,
    }


def check_dmarc(domain: str) -> dict:
    records = get_dns_records(f"_dmarc.{domain}", "TXT")

    for record in records:
        if record.startswith("v=DMARC1"):
            return {
                "found": True,
                "record": record,
            }

    return {
        "found": False,
        "record": None,
    }


if __name__ == "__main__":
    result = check_dns("example.com")
    print(result)
