from ipaddress import ip_address
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import BoundedSemaphore

from fastapi import HTTPException
from app.models.scan import ScanRequest
from app.services.domain import is_valid_domain
from app.services.dns_checker import get_dns_records, find_policy
from app.services.https_checker import check_web
from app.services.tls_checker import check_tls
from app.services.security_score import calculate_security_score


workers = ThreadPoolExecutor(max_workers=3)
slots = BoundedSemaphore(3)
network = ThreadPoolExecutor(max_workers=21)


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
        domain = scan_request.domain
        records = {
            kind: network.submit(get_dns_records, domain, kind)
            for kind in ('A', 'AAAA', 'MX', 'TXT')
        }
        dmarc = network.submit(get_dns_records, f'_dmarc.{domain}', 'TXT')
        web = network.submit(check_web, domain)
        tls = network.submit(check_tls, domain)
        dns_result = {kind.lower(): job.result() for kind, job in records.items()}
        spf_result = find_policy(dns_result['txt'], 'v=spf1')
        dmarc_result = find_policy(dmarc.result(), 'v=dmarc1')
        https_result, security_headers_result = web.result()
        tls_result = tls.result()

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
