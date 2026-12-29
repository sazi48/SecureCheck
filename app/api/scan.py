
from copy import deepcopy
import os
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from app.limiter import limiter
from app.api.auth import DatabaseSession, get_current_user
from app.database import SessionLocal
from app.models.scan_history import ScanHistory
from app.models.scan import (
    ScanHistoryResponse,
    ScanRequest,
    ScanResponse,
)
from app.models.user import User
from app.services.scan_storage import save_scan
from app.services.scanner import run_scan, validate_scan_target

router = APIRouter()

CurrentUser = Annotated[User, Depends(get_current_user)]


def sanitize_scan_result(result: dict) -> dict:
    """Удаляет потенциально чувствительные HTTP-заголовки."""
    safe_result = deepcopy(result)

    security_headers = safe_result.get("security_headers")

    if isinstance(security_headers, dict):
        security_headers.pop("response_headers", None)

    return safe_result


@router.post("/api/scan", response_model=ScanResponse)
@limiter.limit("5/minute")
def scan_domain(request: Request, scan_request: ScanRequest, current_user: CurrentUser, db: DatabaseSession):
    validate_scan_target(scan_request.domain)
    if os.getenv("SC_STAGE") == "1" and scan_request.domain.lower() != "example.com":
        raise HTTPException(403, "Only example.com is available on this test server")
    result = run_scan(scan_request)
    try:
        save_scan(
            db=db,
            domain=scan_request.domain,
            result=result,
            user_id=current_user.id,
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save scan results",
        )

    return result


@router.get(
    "/api/scans",
    response_model=list[ScanHistoryResponse],
)
def get_scan_history(
    current_user: CurrentUser,
    db: DatabaseSession,
):
    scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.user_id == current_user.id)
        .order_by(ScanHistory.id.desc())
        .limit(50)
        .all()
    )

    return [
        {
            "id": scan.id,
            "domain": scan.domain,
            "created_at": scan.created_at.isoformat(),
            "result": sanitize_scan_result(scan.result),
        }
        for scan in scans
    ]


@router.get(
    "/api/scans/{scan_id}",
    response_model=ScanHistoryResponse,
)
def get_scan_by_id(
    scan_id: int,
    current_user: CurrentUser,
    db: DatabaseSession,
):
    scan = (
        db.query(ScanHistory)
        .filter(
            ScanHistory.id == scan_id,
            ScanHistory.user_id == current_user.id,
        )
        .first()
    )

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found",
        )

    return {
        "id": scan.id,
        "domain": scan.domain,
        "created_at": scan.created_at.isoformat(),
        "result": sanitize_scan_result(scan.result),
    }
