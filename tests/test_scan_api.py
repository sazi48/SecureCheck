
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.limiter import limiter
from app.main import app
from app.api import scan as scan_api
from app.services import scanner
from app.api.auth import get_current_user, get_db
from app.models.base import Base
from app.models.scan_history import ScanHistory
from app.models.user import User
from app.core.security import hash_password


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
def test_user(test_db):
    with test_db() as db:
        user = User(
            email="test@example.com",
            password_hash=hash_password("TestPassword123!"),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        user_id = user.id

    return user_id


@pytest.fixture
def other_user(test_db):
    with test_db() as db:
        user = User(
            email="other@example.com",
            password_hash=hash_password("OtherPassword123!"),
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        user_id = user.id

    return user_id


@pytest.fixture
def client(test_db, test_user, monkeypatch):
    def override_get_db():
        with test_db() as db:
            yield db

    def override_current_user():
        with test_db() as db:
            user = db.get(User, test_user)
            assert user is not None
            return user

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = override_current_user

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.pop(get_db, None)
    app.dependency_overrides.pop(get_current_user, None)


@pytest.fixture
def error_client(test_db, test_user, monkeypatch):
    def override_get_db():
        with test_db() as db:
            yield db

    def override_current_user():
        with test_db() as db:
            user = db.get(User, test_user)
            assert user is not None
            return user

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = override_current_user

    with TestClient(
        app, raise_server_exceptions=False
    ) as test_client:
        yield test_client

    app.dependency_overrides.pop(get_db, None)
    app.dependency_overrides.pop(get_current_user, None)


def mock_scan_checks(monkeypatch):
    monkeypatch.setattr(
        scanner, "is_valid_domain", lambda domain: True
    )
    monkeypatch.setattr(
        scanner, 'get_dns_records',
        lambda domain, kind: ['192.0.2.1'] if kind == 'A' else [],
    )
    monkeypatch.setattr(
        scanner, 'check_web',
        lambda domain: (
            {'available': True, 'status_code': 200, 'final_url': 'https://example.com'},
            {'available': True, 'status_code': 200, 'url': 'https://example.com',
             'headers': {'Example-Internal': 'hidden'}, 'assessment': {},
             'response_headers': {'Example-Internal': 'hidden'}},
        ),
    )
    monkeypatch.setattr(
        scanner,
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


def create_scan(db, user_id, domain="example.com"):
    scan = ScanHistory(
        user_id=user_id,
        domain=domain,
        created_at=datetime.now(timezone.utc),
        result={
            "domain": domain,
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
    return scan.id


def test_root_returns_running_message(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "SecureCheck is running!"
    }


def test_scan_requires_authentication():
    response = TestClient(app).post(
        "/api/scan",
        json={"domain": "example.com"},
    )

    assert response.status_code == 401


def test_invalid_domain_is_rejected(client, monkeypatch):
    monkeypatch.setattr(
        scanner, "is_valid_domain", lambda domain: False
    )

    response = client.post(
        "/api/scan",
        json={"domain": "invalid-domain"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid domain"


def test_scan_saves_result(client, test_db, test_user, monkeypatch):
    mock_scan_checks(monkeypatch)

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
        assert saved.user_id == test_user


def test_history_returns_saved_scan(client, test_db, test_user):
    with test_db() as db:
        scan_id = create_scan(db, test_user)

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


def test_report_returns_saved_scan(client, test_db, test_user):
    with test_db() as db:
        scan_id = create_scan(db, test_user)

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


def test_user_cannot_access_another_users_scan(
    client, test_db, test_user, other_user
):
    with test_db() as db:
        other_scan_id = create_scan(db, other_user)

    response = client.get(f"/api/scans/{other_scan_id}")

    assert response.status_code == 404


def test_history_only_returns_current_users_scans(
    client, test_db, test_user, other_user
):
    with test_db() as db:
        own_scan_id = create_scan(db, test_user, "own.example.com")
        create_scan(db, other_user, "other.example.com")

    response = client.get("/api/scans")

    assert response.status_code == 200
    body = response.json()

    assert len(body) == 1
    assert body[0]["id"] == own_scan_id
    assert body[0]["domain"] == "own.example.com"


def test_scan_extracts_hostname_from_url(client, monkeypatch):
    mock_scan_checks(monkeypatch)
    response = client.post("/api/scan", json={"domain": " https://EXAMPLE.com/path?query=1#about "})
    assert response.status_code == 200
    assert response.json()["domain"] == "example.com"
    assert client.get("/api/scans").json()[0]["domain"] == "example.com"


@pytest.mark.parametrize("url", ["http://user@example.com", "https://example.com:8080/", "https:///path"])
def test_scan_rejects_ambiguous_urls(client, url):
    assert client.post("/api/scan", json={"domain": url}).status_code == 422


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
    mock_scan_checks(monkeypatch)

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

def test_scan_rate_limit_returns_429_and_stops_checks(
    client, monkeypatch
):
    from unittest.mock import Mock

    mock_scan_checks(monkeypatch)

    dns_lookup = Mock(return_value=[])
    monkeypatch.setattr(scanner, 'get_dns_records', dns_lookup)

    limiter.reset()

    try:
        responses = [
            client.post(
                "/api/scan",
                json={"domain": "example.com"},
            )
            for _ in range(6)
        ]

        assert all(
            response.status_code == 200
            for response in responses[:5]
        )
        assert responses[5].status_code == 429

        assert dns_lookup.call_count == 25
        assert sum(call.args == ("example.com", "TXT") for call in dns_lookup.call_args_list) == 5
    finally:
        limiter.reset()
