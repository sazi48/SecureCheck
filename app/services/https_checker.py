import httpx

def check_https(domain: str) -> dict:
    url = f"https://{domain}"

    try:
        response = httpx.get(
            url,
            timeout=10,
            follow_redirects=True,
        )

        return {
            "available": True,
            "status_code": response.status_code,
            "final_url": str(response.url),
        }

    except httpx.RequestError:
        return {
            "available": False,
            "status_code": None,
            "final_url": None,
        }