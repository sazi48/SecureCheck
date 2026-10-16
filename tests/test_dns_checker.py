from unittest.mock import patch

from app.services.dns_checker import get_dns_records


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
def test_get_dns_records_returns_empty_list_on_timeout(mock_resolve):
    import dns.resolver

    mock_resolve.side_effect = dns.resolver.Timeout

    result = get_dns_records("example.com", "A")

    assert result == []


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