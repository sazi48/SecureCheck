"""Stateless API for the public website. Run behind a trusted HTTPS proxy."""
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.limiter import limiter
from app.models.scan import ScanRequest, ScanResponse
from app.services.scanner import run_scan

ORIGIN = "https://sazi48.github.io"
app = FastAPI(openapi_url=None)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(CORSMiddleware, allow_origins=[ORIGIN], allow_methods=["POST"],
                   allow_headers=["Content-Type"], allow_credentials=False)


@app.post("/api/scan", response_model=ScanResponse)
@limiter.limit("5/minute")
def scan(request: Request, data: ScanRequest):
    if request.headers.get("origin") != ORIGIN:
        raise HTTPException(403, "Invalid origin")
    return run_scan(data)
