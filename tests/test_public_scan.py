from fastapi.testclient import TestClient

from app.public_scan import app, ORIGIN
from app.limiter import limiter


def test_public_scan_rejects_other_origins_and_private_targets():
    limiter.reset()
    with TestClient(app) as client:
        for origin in ("https://example.com", ""):
            response = client.post("/api/scan", headers={"Origin": origin}, json={"domain": "example.com"})
            assert response.status_code == 403
        response = client.post("/api/scan", headers={"Origin": ORIGIN}, json={"domain": "127.0.0.1"})
        assert response.status_code == 400
        assert response.headers["access-control-allow-origin"] == ORIGIN
    limiter.reset()
