from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.api import scan as scan_api
from app.models.scan_history import Base, ScanHistory


@pytest.fixture
def test_db(monkeypatch):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(
        scan_api, "SessionLocal", TestingSessionLocal
    )

    yield TestingSessionLocal

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def client(test_db):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def error_client(test_db):
    with TestClient(
        app, raise_server_exceptions=False
    ) as test_client:
        yield test_client


def test_root_returns_running_message(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "SecureCheck is running!"
    }


def test_invalid_domain_is_rejected(client, monkeypatch):
    monkeypatch.setattr(
        scan_api, "is_valid_domain", lambda domain: False
    )

    response = client.post(
        "/api/scan",
        json={"domain": "invalid-domain"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid domain"


def test_scan_saves_result(client, test_db, monkeypatch):
    monkeypatch.setattr(
        scan_api, "is_valid_domain", lambda domain: True
    )

    monkeypatch.setattr(
        scan_api,
        "check_dns",
        lambda domain: {
            "a": ["192.0.2.1"],
            "aaaa": [],
            "mx": [],
            "txt": [],
        },
    )
    monkeypatch.setattr(
        scan_api,
        "check_spf",
        lambda domain: {"found": False, "record": None},
    )
    monkeypatch.setattr(
        scan_api,
        "check_dmarc",
        lambda domain: {"found": False, "record": None},
    )
    monkeypatch.setattr(
        scan_api,
        "check_https",
        lambda domain: {
            "available": True,
            "status_code": 200,
            "final_url": "https://example.com",
        },
    )
    monkeypatch.setattr(
        scan_api,
        "check_tls",
        lambda domain: {
            "valid": True,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "expired": False,
            "days_until_expiration": 90,
        },
    )
    monkeypatch.setattr(
        scan_api,
        "check_security_headers",
        lambda domain: {
            "available": True,
            "status_code": 200,
            "url": "https://example.com",
            "headers": {"Example-Internal": "hidden"},
            "assessment": {},
            "response_headers": {
                "Example-Internal": "hidden"
            },
        },
    )

    response = client.post(
        "/api/scan",
        json={"domain": "example.com"},
    )

    assert response.status_code == 200

    body = response.json()
    assert body["domain"] == "example.com"
    assert "security_score" in body

    with test_db() as db:
        saved = db.query(ScanHistory).first()

        assert saved is not None
        assert saved.domain == "example.com"


def test_history_returns_saved_scan(client, test_db):
    with test_db() as db:
        scan = ScanHistory(
            domain="example.com",
            created_at=datetime.now(timezone.utc),
            result={
                "domain": "example.com",
                "security_headers": {
                    "available": True,
                    "response_headers": {
                        "Example-Internal": "hidden"
                    },
                    "headers": {},
                    "assessment": {},
                },
            },
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id

    response = client.get("/api/scans")

    assert response.status_code == 200
    body = response.json()

    assert len(body) == 1
    assert body[0]["id"] == scan_id
    assert body[0]["domain"] == "example.com"
    assert (
        "response_headers"
        not in body[0]["result"]["security_headers"]
    )


def test_report_returns_saved_scan(client, test_db):
    with test_db() as db:
        scan = ScanHistory(
            domain="example.com",
            created_at=datetime.now(timezone.utc),
            result={
                "domain": "example.com",
                "security_headers": {
                    "available": True,
                    "response_headers": {
                        "Example-Internal": "hidden"
                    },
                    "headers": {},
                    "assessment": {},
                },
            },
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        scan_id = scan.id

    response = client.get(f"/api/scans/{scan_id}")

    assert response.status_code == 200

    body = response.json()
    assert body["id"] == scan_id
    assert body["domain"] == "example.com"
    assert (
        "response_headers"
        not in body["result"]["security_headers"]
    )


def test_report_returns_404_for_unknown_id(client):
    response = client.get("/api/scans/999999")

    assert response.status_code == 404
    assert response.json()["detail"] == "Scan not found"


def test_scan_rejects_missing_domain(client):
    response = client.post("/api/scan", json={})

    assert response.status_code == 422


def test_scan_rejects_empty_domain(client):
    response = client.post(
        "/api/scan",
        json={"domain": ""},
    )

    assert response.status_code == 422


def test_scan_rejects_extra_fields(client):
    response = client.post(
        "/api/scan",
        json={
            "domain": "example.com",
            "unexpected": "value",
        },
    )

    assert response.status_code == 422


def test_report_rejects_non_integer_id(client):
    response = client.get("/api/scans/not-a-number")

    assert response.status_code == 422


def test_scan_returns_500_when_saving_fails(
    error_client, monkeypatch
):
    monkeypatch.setattr(
        scan_api, "is_valid_domain", lambda domain: True
    )
    monkeypatch.setattr(
        scan_api,
        "check_dns",
        lambda domain: {
            "a": ["192.0.2.1"],
            "aaaa": [],
            "mx": [],
            "txt": [],
        },
    )
    monkeypatch.setattr(
        scan_api,
        "check_spf",
        lambda domain: {"found": False, "record": None},
    )
    monkeypatch.setattr(
        scan_api,
        "check_dmarc",
        lambda domain: {"found": False, "record": None},
    )
    monkeypatch.setattr(
        scan_api,
        "check_https",
        lambda domain: {
            "available": True,
            "status_code": 200,
            "final_url": "https://example.com",
        },
    )
    monkeypatch.setattr(
        scan_api,
        "check_tls",
        lambda domain: {
            "valid": True,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "expired": False,
            "days_until_expiration": 90,
        },
    )
    monkeypatch.setattr(
        scan_api,
        "check_security_headers",
        lambda domain: {
            "available": True,
            "status_code": 200,
            "url": "https://example.com",
            "headers": {},
            "assessment": {},
        },
    )

    class FailingSession:
        def __init__(self):
            self.rollback_called = False
            self.close_called = False

        def rollback(self):
            self.rollback_called = True

        def close(self):
            self.close_called = True

    fake_db = FailingSession()

    monkeypatch.setattr(
        scan_api, "SessionLocal", lambda: fake_db
    )

    def failing_save_scan(**kwargs):
        raise RuntimeError("Simulated database failure")

    monkeypatch.setattr(
        scan_api, "save_scan", failing_save_scan
    )

    response = error_client.post(
        "/api/scan",
        json={"domain": "example.com"},
    )

    assert response.status_code == 500
    assert (
        response.json()["detail"]
        == "Failed to save scan results"
    )
    assert fake_db.rollback_called is True
    assert fake_db.close_called is True