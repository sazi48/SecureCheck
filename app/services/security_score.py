def calculate_security_score(result: dict) -> dict:

    """
    Calculate a preliminary security score from 0 to 100.
    This is a heuristic assessment, not a security certification.
    """

    score = 100
    findings = []

    # HTTPS
    https = result.get("https", {})

    if not https.get("available", False):
        score -= 25
        findings.append({
            "severity": "high",
            "check": "https",
            "message": "HTTPS недоступен.",
            "recommendation": "Настройте HTTPS и проверьте доступность сайта по защищённому соединению.",
        })

        # TLS certificate
    tls = result.get("tls", {})
    tls_valid = tls.get("valid")
    tls_expired = tls.get("expired")
    days_left = tls.get("days_until_expiration")

    if tls_valid is False:
        score -= 25
        findings.append({
            "severity": "high",
            "check": "tls",
            "message": "Проверка обнаружила проблему с TLS-сертификатом.",
            "recommendation": (
                "Проверьте сертификат, срок его действия "
                "и соответствие доменному имени."
            ),
        })

    elif tls_valid is None:
        findings.append({
            "severity": "info",
            "check": "tls",
            "message": "Не удалось подтвердить действительность TLS-сертификата.",
            "recommendation": (
                "Повторите проверку позже. Убедитесь, что домен "
                "доступен по TCP-порту 443."
            ),
        })

    elif tls_expired is True:
        score -= 25
        findings.append({
            "severity": "high",
            "check": "tls",
            "message": "Срок действия TLS-сертификата истёк.",
            "recommendation": "Обновите TLS-сертификат.",
        })

    elif tls_expired is False and days_left is not None:
        if days_left <= 7:
            score -= 15
            findings.append({
                "severity": "high",
                "check": "tls_expiration",
                "message": "Срок действия TLS-сертификата скоро истекает.",
                "recommendation": "Обновите сертификат в ближайшее время.",
            })

        elif days_left <= 30:
            score -= 5
            findings.append({
                "severity": "medium",
                "check": "tls_expiration",
                "message": "До истечения TLS-сертификата осталось не более 30 дней.",
                "recommendation": "Запланируйте обновление сертификата.",
            })

    # SPF
    spf = result.get("spf", {})

    if not spf.get("found", False):
        score -= 10
        findings.append({
            "severity": "medium",
            "check": "spf",
            "message": "SPF-запись не обнаружена.",
            "recommendation": "Проверьте конфигурацию SPF в DNS, если домен используется для отправки почты.",
        })

    # DMARC
    dmarc = result.get("dmarc", {})

    if not dmarc.get("found", False):
        score -= 10
        findings.append({
            "severity": "medium",
            "check": "dmarc",
            "message": "DMARC-запись не обнаружена.",
            "recommendation": "Настройте DMARC, если домен используется для отправки почты.",
        })

    # Security headers
    security_headers = result.get("security_headers", {})
    assessment = security_headers.get("assessment", {})

    header_weights = {
        "strict_transport_security": 5,
        "content_security_policy": 5,
        "x_content_type_options": 3,
        "x_frame_options": 3,
        "referrer_policy": 2,
    }

    if security_headers.get("available", False):
        for header, weight in header_weights.items():
            check = assessment.get(header)

            if check is not None and not check.get("present", False):
                score -= weight
                findings.append({
                    "severity": "low",
                    "check": header,
                    "message": f"Не обнаружен заголовок: {check.get('name', header)}.",
                    "recommendation": check.get(
                        "message",
                        "Проверьте настройки HTTP-заголовков безопасности.",
                    ),
                })

    score = max(0, min(100, score))

    if score >= 90:
        grade = "excellent"
    elif score >= 75:
        grade = "good"
    elif score >= 50:
        grade = "fair"
    else:
        grade = "poor"

    return {
        "score": score,
        "grade": grade,
        "findings": findings,
        "disclaimer": (
            "Предварительная эвристическая оценка. "
            "Она не является гарантией безопасности сайта."
        ),
    }