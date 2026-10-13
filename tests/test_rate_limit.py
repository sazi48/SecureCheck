
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address


def create_limited_app():
    limiter = Limiter(
        key_func=get_remote_address,
        storage_uri="memory://",
    )

    app = FastAPI()
    app.state.limiter = limiter
    app.add_exception_handler(
        RateLimitExceeded,
        _rate_limit_exceeded_handler,
    )

    @app.post("/limited")
    @limiter.limit("2/minute")
    def limited_endpoint(request: Request):
        return {"message": "Request accepted"}

    return app, limiter


def test_rate_limit_returns_429_after_limit():
    app, limiter = create_limited_app()

    try:
        with TestClient(app) as client:
            first = client.post("/limited")
            second = client.post("/limited")
            third = client.post("/limited")

        assert first.status_code == 200
        assert second.status_code == 200
        assert third.status_code == 429
    finally:
        limiter.reset()
