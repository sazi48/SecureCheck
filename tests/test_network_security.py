import socket
import ssl
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import https_checker, tls_checker
from app.services.domain import resolve_public_ips


def address(ip):
    return (socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 443))


@pytest.mark.parametrize("blocked", [
    "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
    "224.0.0.1", "::1", "fc00::1", "fe80::1", "ff02::1",
    "::ffff:127.0.0.1", "2002:7f00:1::1",
])
def test_mixed_dns_rejected_before_connection(blocked):
    records = [address("93.184.216.34"), address(blocked)]
    with patch("socket.getaddrinfo", return_value=records), patch("socket.create_connection") as connect:
        assert not https_checker.check_https("example.com")["available"]
        assert not https_checker.check_web("example.com")[1]["available"]
        assert tls_checker.check_tls("example.com")["valid"] is None
        connect.assert_not_called()


def test_limit_connections_after_validating_all_addresses():
    records = [address(f"93.184.216.{n}") for n in range(1, 8)]
    with patch("socket.getaddrinfo", return_value=records):
        assert len(resolve_public_ips("example.com")) == 3
        records.append(address("127.0.0.1"))
        with pytest.raises(ValueError):
            resolve_public_ips("example.com")


def test_https_pins_address_and_does_not_follow_redirect():
    with patch("socket.getaddrinfo", return_value=[address("93.184.216.34")]), \
         patch("socket.create_connection") as connect, \
         patch("ssl.create_default_context") as context, \
         patch.object(https_checker._PinnedHTTPSConnection, "getresponse") as response:
        response.return_value.status = 302
        result = https_checker.check_https("example.com")
        assert result["status_code"] == 302
        connect.assert_called_once_with(("93.184.216.34", 443), 10, None)
        context.return_value.wrap_socket.assert_called_once_with(
            connect.return_value, server_hostname="example.com"
        )


def test_headers_exclude_cookies():
    with patch("socket.getaddrinfo", return_value=[address("93.184.216.34")]), \
         patch.object(https_checker, "_PinnedHTTPSConnection") as connection:
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.headers = {"x-frame-options": "DENY", "set-cookie": "private"}
        https, result = https_checker.check_web("example.com")
        assert https["status_code"] == result["status_code"]
        connection.return_value.request.assert_called_once()
        assert result["headers"]["x_frame_options"] == "DENY"
        assert "private" not in str(result)
        connection.return_value.close.assert_called_once()


def test_tls_certificate_and_timeout():
    with patch("socket.getaddrinfo", return_value=[address("93.184.216.34")]), \
         patch("socket.create_connection") as connect, patch("ssl.create_default_context") as context:
        tls = context.return_value.wrap_socket.return_value.__enter__.return_value
        tls.getpeercert.return_value = {
            "notBefore": "Jan 01 00:00:00 2020 GMT",
            "notAfter": "Jan 01 00:00:00 2099 GMT",
        }
        assert tls_checker.check_tls("example.com")["valid"] is True
        context.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError()
        assert tls_checker.check_tls("example.com")["valid"] is False
        connect.side_effect = TimeoutError()
        assert tls_checker.check_tls("example.com")["valid"] is None


def test_untrusted_issuer_is_inconclusive():
    error = ssl.SSLCertVerificationError()
    error.verify_code = 20
    with patch("socket.getaddrinfo", return_value=[address("93.184.216.34")]), \
         patch("socket.create_connection", side_effect=error):
        result = tls_checker.check_tls("example.com")
        assert result["valid"] is None
        assert result["error"] == "untrusted_issuer"
        assert https_checker.check_https("example.com")["available"] is None


def test_https_timeout_and_refused_are_distinct():
    with patch("socket.getaddrinfo", return_value=[address("93.184.216.34")]), \
         patch("socket.create_connection", side_effect=[TimeoutError(), ConnectionRefusedError()]):
        assert https_checker.check_https("example.com")["available"] is None
        assert https_checker.check_https("example.com")["available"] is False


@pytest.mark.parametrize("origin,allowed", [
    ("http://127.0.0.1:5173", True), ("https://example.com", False),
])
def test_cors(origin, allowed):
    with TestClient(app) as client:
        response = client.options("/api/scan", headers={
            "Origin": origin, "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        })
    assert (response.headers.get("access-control-allow-origin") == origin) is allowed
    assert response.status_code == (200 if allowed else 400)
