
from copy import deepcopy
import os
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import BoundedSemaphore
from ipaddress import ip_address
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
from app.services.domain import is_valid_domain
from app.services.dns_checker import (
    check_dns,
    check_spf,
    check_dmarc,
)
from app.services.https_checker import check_https
from app.services.tls_checker import check_tls
from app.services.security_headers_checker import (
    check_security_headers,
)
from app.services.security_score import calculate_security_score


router = APIRouter()
workers = ThreadPoolExecutor(max_workers=3)
slots = BoundedSemaphore(3)

CurrentUser = Annotated[User, Depends(get_current_user)]


def sanitize_scan_result(result: dict) -> dict:
    """Удаляет потенциально чувствительные HTTP-заголовки."""
    safe_result = deepcopy(result)

    security_headers = safe_result.get("security_headers")

    if isinstance(security_headers, dict):
        security_headers.pop("response_headers", None)

    return safe_result


def validate_scan_target(domain: str) -> None:
    """Проверяет, что цель сканирования является доменным именем."""
    if not is_valid_domain(domain):
        raise HTTPException(
            status_code=400,
            detail="Invalid domain",
        )

    try:
        ip_address(domain)
    except ValueError:
        return

    raise HTTPException(
        status_code=400,
        detail="IP addresses are not allowed",
    )


def perform_checks(scan_request: ScanRequest):
    try:
        dns_result = check_dns(scan_request.domain)
        spf_result = check_spf(scan_request.domain)
        dmarc_result = check_dmarc(scan_request.domain)
        https_result = check_https(scan_request.domain)
        tls_result = check_tls(scan_request.domain)
        security_headers_result = check_security_headers(
            scan_request.domain
        )

        result = {
            "domain": scan_request.domain,
            "dns": dns_result,
            "spf": spf_result,
            "dmarc": dmarc_result,
            "https": https_result,
            "tls": tls_result,
            "security_headers": security_headers_result,
        }

        result["security_score"] = calculate_security_score(result)

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Scan failed",
        )

    return result


@router.post("/api/scan", response_model=ScanResponse)
@limiter.limit("5/minute")
def scan_domain(request: Request, scan_request: ScanRequest, current_user: CurrentUser, db: DatabaseSession):
    validate_scan_target(scan_request.domain)
    if os.getenv("SC_STAGE") == "1" and scan_request.domain.lower() != "example.com":
        raise HTTPException(403, "Only example.com is available on this test server")
    if not slots.acquire(blocking=False):
        raise HTTPException(429, "Scanner busy")
    try:
        job = workers.submit(perform_checks, scan_request)
    except Exception:
        slots.release()
        raise
    job.add_done_callback(lambda _: slots.release())
    try:
        result = job.result(timeout=30)
    except TimeoutError:
        raise HTTPException(504, "Scan timed out")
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
