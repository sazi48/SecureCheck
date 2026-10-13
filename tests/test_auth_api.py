from app.limiter import limiter
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.api.auth import (
    CONSENT_POLICY_VERSION,
    get_db,
)
from app.models.base import Base
from app.models.user import User
from app.models.consent import ConsentRecord


@pytest.fixture
def test_db():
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

    yield TestingSessionLocal

    Base.metadata.drop_all(bind=engine)
    engine.dispose()



@pytest.fixture
def client(test_db):
    limiter.reset()

    def override_get_db():
        with test_db() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)
        limiter.reset()



def registration_payload():
    return {
        "email": "newuser@example.com",
        "password": "SecurePassword123!",
        "consent": True,
        "consent_version": CONSENT_POLICY_VERSION,
    }


def test_register_rejects_missing_consent_fields(client, test_db):
    payload = {
        "email": "newuser@example.com",
        "password": "SecurePassword123!",
    }

    response = client.post("/api/auth/register", json=payload)

    assert response.status_code == 422

    with test_db() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 0
        assert db.scalar(
            select(func.count()).select_from(ConsentRecord)
        ) == 0


def test_register_rejects_false_consent(client, test_db):
    payload = registration_payload()
    payload["consent"] = False

    response = client.post("/api/auth/register", json=payload)

    assert response.status_code == 400

    with test_db() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 0
        assert db.scalar(
            select(func.count()).select_from(ConsentRecord)
        ) == 0


def test_register_rejects_unknown_policy_version(client, test_db):
    payload = registration_payload()
    payload["consent_version"] = "unknown-version"

    response = client.post("/api/auth/register", json=payload)

    assert response.status_code == 400

    with test_db() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 0
        assert db.scalar(
            select(func.count()).select_from(ConsentRecord)
        ) == 0


def test_register_saves_user_and_consent(client, test_db):
    payload = registration_payload()

    response = client.post("/api/auth/register", json=payload)

    assert response.status_code == 201
    assert response.json()["email"] == "newuser@example.com"

    with test_db() as db:
        user = db.scalar(
            select(User).where(User.email == "newuser@example.com")
        )

        assert user is not None

        consent = db.scalar(
            select(ConsentRecord).where(
                ConsentRecord.user_id == user.id
            )
        )

        assert consent is not None
        assert consent.consent_type == "personal_data_processing"
        assert consent.policy_version == CONSENT_POLICY_VERSION
        assert consent.accepted_at is not None


def test_register_rejects_duplicate_email(client, test_db):
    payload = registration_payload()

    first_response = client.post(
        "/api/auth/register",
        json=payload,
    )
    second_response = client.post(
        "/api/auth/register",
        json=payload,
    )

    assert first_response.status_code == 201
    assert second_response.status_code == 409

    with test_db() as db:
        assert db.scalar(select(func.count()).select_from(User)) == 1
        assert db.scalar(
            select(func.count()).select_from(ConsentRecord)
        ) == 1
