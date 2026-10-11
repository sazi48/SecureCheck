def calculate_security_score(result: dict) -> dict:
    """
    Calculate a preliminary security score from 0 to 100.
    This is a heuristic assessment, not a security certification.
    """

    dns = result.get("dns", {})
    https = result.get("https", {})
    tls = result.get("tls", {})
    security_headers = result.get("security_headers", {})

    # Проверяем, получил ли сканер хоть какие-то подтверждённые данные.
    has_dns_records = any(
        dns.get(record_type, [])
        for record_type in ("a", "aaaa", "mx", "txt")
    )

    has_web_data = (
        https.get("available", False)
        or tls.get("valid") is not None
        or security_headers.get("available", False)
    )

    if not has_dns_records and not has_web_data:
        return {
            "score": None,
            "grade": "unknown",
            "findings": [
                {
                    "severity": "info",
                    "check": "scan",
                    "message": "Не удалось получить достаточно данных для оценки домена.",
                    "recommendation": (
                        "Проверьте написание домена и повторите сканирование позже."
                    ),
                }
            ],
            "disclaimer": (
                "Оценка не рассчитана: недостаточно данных для проверки."
            ),
        }

    score = 100
    findings = []

    # HTTPS
    if https.get("available") is False:
        score -= 25
        findings.append({
            "severity": "high",
            "check": "https",
            "message": "HTTPS недоступен.",
            "recommendation": (
                "Проверьте доступность сайта и настройку HTTPS."
            ),
        })

    # TLS certificate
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

    if spf.get("found") is False:
        findings.append({
            "severity": "info",
            "check": "spf",
            "message": "SPF-запись не обнаружена.",
            "recommendation": (
                "Если домен используется для отправки почты, "
                "проверьте конфигурацию SPF в DNS."
            ),
        })

    # DMARC
    dmarc = result.get("dmarc", {})

    if dmarc.get("found") is False:
        findings.append({
            "severity": "info",
            "check": "dmarc",
            "message": "DMARC-запись не обнаружена.",
            "recommendation": (
                "Если домен используется для отправки почты, "
                "проверьте настройку DMARC."
            ),
        })


    # Security headers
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
                    "message": (
                        f"Не обнаружен заголовок: {check.get('name', header)}."
                    ),
                    "recommendation": {
                        "strict_transport_security": (
                            "Проверьте настройку HSTS на HTTPS-сервере. "
                            "Перед включением убедитесь, что сайт и необходимые "
                            "поддомены поддерживают HTTPS."
                        ),
                        "content_security_policy": (
                            "Разработайте CSP с учётом ресурсов сайта. "
                            "Сначала протестируйте политику в режиме отчётности, "
                            "чтобы не нарушить работу страниц."
                        ),
                        "x_content_type_options": (
                            "Рассмотрите настройку X-Content-Type-Options: nosniff "
                            "и проверьте совместимость ресурсов сайта."
                        ),
                        "x_frame_options": (
                            "Проверьте, нужно ли ограничить встраивание страниц "
                            "во фреймы. Рассмотрите X-Frame-Options или CSP frame-ancestors."
                        ),
                        "referrer_policy": (
                            "Настройте Referrer-Policy с учётом требований "
                            "конфиденциальности и работы сайта."
                        ),
                    }.get(
                        header,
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
