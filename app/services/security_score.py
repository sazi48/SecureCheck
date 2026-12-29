def calculate_security_score(result: dict) -> dict:
    """
    Calculate a preliminary security score from 0 to 100.
    This is a heuristic assessment, not a security certification.
    """

    https = result.get("https", {})
    tls = result.get("tls", {})
    security_headers = result.get("security_headers", {})

    findings = []

    # HTTPS
    if https.get("available") is None:
        findings.append({
            "severity": "info",
            "check": "https",
            "message": "Сканер не смог подтвердить доступность HTTPS.",
            "recommendation": "Проверьте соединение и повторите сканирование.",
        })
    elif https.get("available") is False:
        findings.append({
            "deduction": 25,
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
        findings.append({
            "deduction": 25,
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
            "message": (
                "Сканер не смог подтвердить издателя сертификата."
                if tls.get("error") == "untrusted_issuer"
                else "Не удалось подтвердить действительность TLS-сертификата."
            ),
            "recommendation": (
                "Повторите проверку позже. Убедитесь, что домен "
                "доступен по TCP-порту 443."
            ),
        })

    elif tls_expired is True:
        findings.append({
            "deduction": 25,
            "severity": "high",
            "check": "tls",
            "message": "Срок действия TLS-сертификата истёк.",
            "recommendation": "Обновите TLS-сертификат.",
        })

    elif tls_expired is False and days_left is not None:
        if days_left <= 7:
            findings.append({
                "deduction": 15,
                "severity": "high",
                "check": "tls_expiration",
                "message": "Срок действия TLS-сертификата скоро истекает.",
                "recommendation": "Обновите сертификат в ближайшее время.",
            })

        elif days_left <= 30:
            findings.append({
                "deduction": 5,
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
                findings.append({
                    "deduction": weight,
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

    if (
        https.get("available") is None
        or tls_valid is None
        or (tls_valid and not security_headers.get("available"))
    ):
        return {
            "score": None,
            "grade": "unknown",
            "findings": findings,
            "disclaimer": "Для оценки недостаточно данных о HTTPS, TLS или HTTP-заголовках.",
        }

    score = max(0, 100 - sum(item.get("deduction", 0) for item in findings))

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
