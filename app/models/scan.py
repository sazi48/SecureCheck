from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

class ScanRequest(BaseModel):
    model_config = {
        "extra": "forbid"
    }
    
    domain: str = Field(min_length=1, max_length=253)

    @field_validator("domain", mode="before")
    @classmethod
    def normalize_domain(cls, value):
        if not isinstance(value, str):
            return value
        value = value.strip()
        if value.lower().startswith(("https://", "http://")):
            if len(value) > 2048 or any(char.isspace() for char in value):
                raise ValueError("Invalid URL")
            url = urlsplit(value)
            if not url.hostname or url.username is not None or url.port is not None:
                raise ValueError("Enter a website URL without credentials or a port")
            value = url.hostname
        return value.lower()

class DNSResult(BaseModel):
    a: list[str] | None
    aaaa: list[str] | None
    mx: list[str] | None
    txt: list[str] | None

class SPFResult(BaseModel):
    found: bool | None
    record: str | None

class DMARCResult(BaseModel):
    found: bool | None
    record: str | None

class HTTPSResult(BaseModel):
    available: bool | None
    status_code: int | None
    final_url: str | None

class TLSResult(BaseModel):
    error: str | None = None
    valid: bool | None
    subject: object | None
    issuer: object | None
    not_before: str | None
    not_after: str | None
    expired: bool | None
    days_until_expiration: int | None

class SecurityHeaderCheckResult(BaseModel):
    name: str
    description: str
    present: bool
    status: str
    message: str



class SecurityHeadersResult(BaseModel):
    available: bool
    status_code: int | None
    url: str | None
    headers: dict[str, str | None]
    assessment: dict[str, SecurityHeaderCheckResult]


    
class SecurityFinding(BaseModel):
    deduction: int = 0
    severity: str
    check: str
    message: str
    recommendation: str

class SecurityScoreResult(BaseModel):
    score: int | None
    grade: str
    findings: list[SecurityFinding]
    disclaimer: str

class ScanResponse(BaseModel):
    domain: str
    dns: DNSResult
    spf: SPFResult
    dmarc: DMARCResult
    https: HTTPSResult
    tls: TLSResult
    security_headers: SecurityHeadersResult
    security_score: SecurityScoreResult

class ScanHistoryResponse(BaseModel):
    id: int
    domain: str
    created_at: str
    result: dict
