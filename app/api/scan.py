from copy import deepcopy
from ipaddress import ip_address

from fastapi import APIRouter, HTTPException

from app.database import SessionLocal
from app.models.scan_history import ScanHistory
from app.models.scan import (
    ScanHistoryResponse,
    ScanRequest,
    ScanResponse,
)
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

    # IP-адреса нельзя передавать как доменные имена.
    try:
        ip_address(domain)
    except ValueError:
        return

    raise HTTPException(
        status_code=400,
        detail="IP addresses are not allowed",
    )


@router.post("/api/scan", response_model=ScanResponse)
def scan_domain(request: ScanRequest):
    validate_scan_target(request.domain)

    try:
        dns_result = check_dns(request.domain)
        spf_result = check_spf(request.domain)
        dmarc_result = check_dmarc(request.domain)
        https_result = check_https(request.domain)
        tls_result = check_tls(request.domain)
        security_headers_result = check_security_headers(
            request.domain
        )

        result = {
            "domain": request.domain,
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

    db = SessionLocal()

    try:
        save_scan(
            db=db,
            domain=request.domain,
            result=result,
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save scan results",
        )
    finally:
        db.close()

    return result


@router.get(
    "/api/scans",
    response_model=list[ScanHistoryResponse],
)
def get_scan_history():
    db = SessionLocal()

    try:
        scans = (
            db.query(ScanHistory)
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
    finally:
        db.close()


@router.get(
    "/api/scans/{scan_id}",
    response_model=ScanHistoryResponse,
)
def get_scan_by_id(scan_id: int):
    db = SessionLocal()

    try:
        scan = (
            db.query(ScanHistory)
            .filter(ScanHistory.id == scan_id)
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
    finally:
        db.close()