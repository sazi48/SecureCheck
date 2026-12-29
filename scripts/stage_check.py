"""Exercise the local HTTPS stage with disposable accounts."""
import secrets
import ssl
from concurrent.futures import ThreadPoolExecutor

import httpx

ORIGIN = "https://127.0.0.1:8443"
TLS = ssl.create_default_context(cafile=".local/stage/server.crt")


def login(client):
    account = {"email": secrets.token_hex(12) + "@example.com", "password": secrets.token_urlsafe(32)}
    registration = dict(account, consent=True, consent_version="2026-10-12-v1")
    assert client.post("/api/auth/register", json=registration).status_code == 201
    response = client.post("/api/auth/session", json=account)
    assert response.status_code == 200 and "access_token" not in response.json()
    cookie = response.headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=strict"))


def main():
    options = dict(base_url=ORIGIN, verify=TLS, trust_env=False, headers={"Origin": ORIGIN}, timeout=35)
    with httpx.Client(**options) as first, httpx.Client(**options) as second:
        assert first.get("/").status_code == 200
        login(first)
        login(second)
        assert first.post("/api/scan", headers={"Origin": "https://example.org"}, json={}).status_code == 403
        assert first.post("/api/scan", json={"domain": "example.org"}).status_code == 403
        result = first.post("/api/scan", json={"domain": "example.com"})
        print("Scan", result.status_code)
        assert result.status_code == 200
        report = first.get("/api/scans").json()[0]
        assert second.get("/api/scans").json() == []
        assert second.get(f"/api/scans/{report['id']}").status_code == 404
        assert first.get(f"/api/scans/{report['id']}").status_code == 200
        print("Account isolation and origin checks passed")
        with ThreadPoolExecutor(8) as pool:
            codes = list(pool.map(lambda _: first.get("/api/scans").status_code, range(80)))
        assert codes == [200] * 80
        print("80 history requests, 8 workers, all successful")
        codes = [first.post("/api/scan", json={"domain": "example.org"}).status_code for _ in range(5)]
        assert 429 in codes
        print("Rate limit", codes)
        assert first.post("/api/auth/logout").status_code == 200
        assert first.get("/api/scans").status_code == 401
        print("Logout passed")


if __name__ == "__main__":
    main()
