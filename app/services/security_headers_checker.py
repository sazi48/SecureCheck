import httpx
def check_security_headers(domain: str) -> dict: 
    url = f"https://{domain}"
    try:
        response = httpx.get(
            url,
            timeout=10,
            follow_redirects=True,
        )

        headers = response.headers

        return {
            "available": True,
            "url": str(response.url),
            "headers": {
                "strict_transport_security": headers.get(
                    "strict-transport-security"
                ),
                "content_security_policy": headers.get(
                    "content-security-policy"
                ),
                "x_content_type_options": headers.get(
                    "x-content-type-options"
                ),
                "x_frame_options": headers.get(
                    "x-frame-options"
                ),
                "referrer_policy": headers.get(
                    "referrer-policy"
                ),
            },
        }

    except httpx.RequestError:
        return {
            "available": False,
            "url": None,
            "headers": {},
        }