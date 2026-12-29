from ipaddress import ip_address
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import BoundedSemaphore

from fastapi import HTTPException
from app.models.scan import ScanRequest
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


workers = ThreadPoolExecutor(max_workers=3)
slots = BoundedSemaphore(3)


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
    validate_scan_target(scan_request.domain)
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


def run_scan(scan_request: ScanRequest):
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
    return result
