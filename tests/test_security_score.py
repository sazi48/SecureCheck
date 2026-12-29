
from app.services.security_score import calculate_security_score


def test_no_data_returns_unknown_score():
    result = calculate_security_score({
        "dns": {},
        "https": {},
        "tls": {},
        "security_headers": {},
    })

    assert result["score"] is None
    assert result["grade"] == "unknown"


def test_deductions_explain_score():
    result = calculate_security_score({
        "https": {"available": True},
        "tls": {"valid": True, "expired": False, "days_until_expiration": 10},
        "security_headers": {"available": True, "assessment": {
            "strict_transport_security": {"present": False},
            "referrer_policy": {"present": False},
        }},
        "spf": {"found": False},
    })
    assert result["score"] == 88
    assert sum(item.get("deduction", 0) for item in result["findings"]) == 12


def test_dns_alone_does_not_produce_score():
    result = calculate_security_score({
        "dns": {"a": ["192.0.2.1"]},
        "https": {"available": None},
        "tls": {"valid": None, "error": "untrusted_issuer"},
    })
    assert result["score"] is None
    assert result["grade"] == "unknown"
    assert any("издателя" in item["message"] for item in result["findings"])


def test_unavailable_headers_prevent_perfect_score():
    result = calculate_security_score({
        "https": {"available": True},
        "tls": {"valid": True},
        "security_headers": {"available": False},
    })
    assert result["score"] is None


def test_missing_email_records_do_not_reduce_score():
    result = calculate_security_score({
        "dns": {"a": ["192.0.2.1"], "aaaa": [], "mx": [], "txt": []},
        "https": {"available": True},
        "tls": {"valid": True, "expired": False, "days_until_expiration": 90},
        "security_headers": {
            "available": True,
            "assessment": {},
        },
        "spf": {"found": False},
        "dmarc": {"found": False},
    })

    assert result["score"] == 100
    assert result["grade"] == "excellent"
    assert any(item["check"] == "spf" for item in result["findings"])
    assert any(item["check"] == "dmarc" for item in result["findings"])


def test_expired_tls_certificate_reduces_score():
    result = calculate_security_score({
        "dns": {"a": ["192.0.2.1"], "aaaa": [], "mx": [], "txt": []},
        "https": {"available": True},
        "tls": {
            "valid": False,
            "expired": True,
            "days_until_expiration": 0,
        },
        "security_headers": {"available": False},
        "spf": {"found": True},
        "dmarc": {"found": True},
    })

    assert result["score"] < 100
    assert any(item["check"] == "tls" for item in result["findings"])
