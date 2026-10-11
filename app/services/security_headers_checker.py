
import httpx

from app.services.security_headers_assessment import assess_security_headers


def check_security_headers(domain: str) -> dict:
    url = f"https://{domain}"

    try:
        with httpx.Client(
            timeout=10,
            follow_redirects=True,
        ) as client:
            response = client.get(url)

        response_headers = response.headers

        
        headers = {
            "strict_transport_security": response_headers.get(
                "strict-transport-security"
            ),
            "content_security_policy": response_headers.get(
                "content-security-policy"
            ),
            "content_security_policy_report_only": response_headers.get(
                "content-security-policy-report-only"
            ),
            "x_content_type_options": response_headers.get(
                "x-content-type-options"
            ),
            "x_frame_options": response_headers.get(
                "x-frame-options"
            ),
            "referrer_policy": response_headers.get(
                "referrer-policy"
            ),
        }

        assessment = assess_security_headers(headers)

        return {
            "available": True,
            "status_code": response.status_code,
            "url": str(response.url),
            "headers": headers,
            "response_headers": {},
            "assessment": assessment,
        }

    except httpx.RequestError:
        return {
            "available": False,
            "status_code": None,
            "url": None,
            "headers": {},
            "response_headers": {},
            "assessment": {},
        }
