from app.limiter import limiter
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.auth import get_db
from app.core.security import JWT_ALGORITHM, JWT_SECRET_KEY
from app.main import app
from app.models.base import Base
from app.models.user import User


@pytest.fixture
def security_client():
    limiter.reset()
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

    def override_get_db():
        with TestingSessionLocal() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app) as test_client:
            yield test_client, TestingSessionLocal
    finally:
        app.dependency_overrides.pop(get_db, None)
        limiter.reset()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def create_user(test_db):
    with test_db() as db:
        user = User(
            email="jwt-test@example.com",
            password_hash="not-used-in-these-tests",
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user.id


def make_token(subject, expires_at=None):
    if expires_at is None:
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

    return jwt.encode(
        {"sub": subject, "exp": expires_at},
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM,
    )


def test_me_rejects_missing_token(security_client):
    client, _ = security_client

    response = client.get("/api/auth/me")

    assert response.status_code == 401


def test_me_rejects_forged_token(security_client):
    client, _ = security_client

    response = client.get(
        "/api/auth/me",
        headers={"Authorization": "Bearer invalid.token.value"},
    )

    assert response.status_code == 401


def test_me_rejects_expired_token(security_client):
    client, test_db = security_client
    user_id = create_user(test_db)
    token = make_token(
        str(user_id),
        datetime.now(timezone.utc) - timedelta(minutes=5),
    )

    response = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize("subject", ["abc", "", "1.5", "-1"])
def test_me_rejects_invalid_subject(security_client, subject):
    client, _ = security_client
    token = make_token(subject)

    response = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_me_rejects_token_for_nonexistent_user(security_client):
    client, _ = security_client
    token = make_token("999999")

    response = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize("payload", [
    {"sub": "1"},
    {"sub": "²", "exp": 4102444800},
    {"sub": "2147483648", "exp": 4102444800},
])
def test_me_rejects_incomplete_or_invalid_claims(security_client, payload):
    client, _ = security_client
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    response = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
