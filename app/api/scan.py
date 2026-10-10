from fastapi import APIRouter, HTTPException

from app.models.scan import ScanRequest, ScanResponse
from app.services.domain import is_valid_domain
from app.services.dns_checker import check_dns, check_spf, check_dmarc
from app.services.https_checker import check_https
from app.services.tls_checker import check_tls

router = APIRouter()

@router.post("/api/scan", response_model=ScanResponse)
def scan_domain(request: ScanRequest):
    if not is_valid_domain(request.domain):
        raise HTTPException(
            status_code=400,
            detail="Invalid domain"
        )
    dns_result = check_dns(request.domain)
    spf_result = check_spf(request.domain)
    dmarc_result = check_dmarc(request.domain)
    https_result = check_https(request.domain)
    tls_result = check_tls(request.domain)

    return {
        "domain": request.domain,
        "dns": dns_result,
        "spf": spf_result,
        "dmarc": dmarc_result,
        "https": https_result,
        "tls": tls_result
    }