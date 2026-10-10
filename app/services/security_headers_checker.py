import httpx

from app.services.security_headers_assessment import assess_security_headers
def check_security_headers(domain: str) -> dict: 
    url = f"https://{domain}"
    try:
        response = httpx.get(
            url,
            timeout=10,
            follow_redirects=True,
        )

        response_headers = response.headers

        headers = {
            "strict_transport_security": response_headers.get(
                "strict-transport-security"
            ),
            "content_security_policy": response_headers.get(
                "content-security-policy"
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
            "url": str(response.url),
            "headers": headers,
            "assessment": assessment,
        }

    except httpx.RequestError:
        return {
            "available": False,
            "url": None,
            "headers": {},
            "assessment": {},
        }