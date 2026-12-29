from unittest.mock import patch

from app.services.dns_checker import get_dns_records


def test_policy_distinguishes_failed_lookup_from_empty_answer():
    from app.services.dns_checker import find_policy

    for prefix in ("v=spf1", "v=dmarc1"):
        assert find_policy(None, prefix)["found"] is None
        assert find_policy([], prefix)["found"] is False
        assert find_policy([prefix.upper() + "; p=reject"], prefix)["found"] is True
        assert find_policy([prefix + "0"], prefix)["found"] is False


def test_scanner_reports_partial_dns_without_false_missing_policy(monkeypatch):
    from app.services import scanner

    monkeypatch.setattr(scanner, "get_dns_records", lambda domain, kind: None if kind == "TXT" else [])
    monkeypatch.setattr(scanner, "check_web", lambda domain: ({"available": True}, {"available": True}))
    monkeypatch.setattr(scanner, "check_tls", lambda domain: {"valid": True})
    result = scanner.run_scan(scanner.ScanRequest(domain="example.com"))
    assert result["dns"]["txt"] is None
    assert result["spf"]["found"] is None
    assert result["dmarc"]["found"] is None
    assert not any(item["check"] in ("spf", "dmarc") for item in result["security_score"]["findings"])


@patch("app.services.dns_checker.dns.resolver.resolve")
def test_get_dns_records_uses_three_second_timeout(mock_resolve):
    mock_resolve.return_value = ["192.0.2.1"]

    result = get_dns_records("example.com", "A")

    assert result == ["192.0.2.1"]
    mock_resolve.assert_called_once_with(
        "example.com",
        "A",
        lifetime=3.0,
    )

@patch("app.services.dns_checker.dns.resolver.resolve")
def test_get_dns_records_returns_unknown_on_timeout(mock_resolve):
    import dns.resolver

    mock_resolve.side_effect = dns.resolver.Timeout

    result = get_dns_records("example.com", "A")

    assert result is None


@patch("app.services.dns_checker.dns.resolver.resolve")
def test_get_dns_records_propagates_unexpected_errors(mock_resolve):
    mock_resolve.side_effect = RuntimeError("Unexpected failure")

    try:
        get_dns_records("example.com", "A")
    except RuntimeError as exc:
        assert str(exc) == "Unexpected failure"
    else:
        raise AssertionError("RuntimeError was not propagated")
@patch("app.services.dns_checker.get_dns_records")
def test_check_spf_finds_spf_record(mock_get_dns_records):
    from app.services.dns_checker import check_spf

    mock_get_dns_records.return_value = [
        "v=spf1 include:example.com -all"
    ]

    result = check_spf("example.com")

    assert result == {
        "found": True,
        "record": "v=spf1 include:example.com -all",
    }


@patch("app.services.dns_checker.get_dns_records")
def test_check_spf_returns_not_found(mock_get_dns_records):
    from app.services.dns_checker import check_spf

    mock_get_dns_records.return_value = [
        '"some-other-txt-record"'
    ]

    result = check_spf("example.com")

    assert result == {
        "found": False,
        "record": None,
    }


@patch("app.services.dns_checker.get_dns_records")
def test_check_dmarc_finds_dmarc_record(mock_get_dns_records):
    from app.services.dns_checker import check_dmarc

    mock_get_dns_records.return_value = [
        "v=DMARC1; p=reject"
    ]

    result = check_dmarc("example.com")

    assert result == {
        "found": True,
        "record": "v=DMARC1; p=reject",
    }


@patch("app.services.dns_checker.get_dns_records")
def test_check_dmarc_returns_not_found(mock_get_dns_records):
    from app.services.dns_checker import check_dmarc

    mock_get_dns_records.return_value = [
        '"some-other-txt-record"'
    ]

    result = check_dmarc("example.com")

    assert result == {
        "found": False,
        "record": None,
    }

@patch("app.services.dns_checker.dns.resolver.resolve")
def test_get_dns_records_joins_txt_fragments(mock_resolve):
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype

    txt_record = dns.rdata.from_text(
        dns.rdataclass.IN,
        dns.rdatatype.TXT,
        '"v=spf1 include:example.com" " -all"',
    )
    mock_resolve.return_value = [txt_record]

    result = get_dns_records("example.com", "TXT")

    assert result == ["v=spf1 include:example.com -all"]
