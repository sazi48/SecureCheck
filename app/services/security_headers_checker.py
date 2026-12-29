from app.services.security_headers_assessment import assess_security_headers


def assess_response(status, url, response_headers):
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

    return {
        "available": True,
        "status_code": status,
        "url": url,
        "headers": headers,
        "response_headers": {},
        "assessment": assess_security_headers(headers),
    }
