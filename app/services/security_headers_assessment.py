def assess_security_headers(headers: dict) -> dict: 
    checks = { 
        "strict_transport_security": { 
            "name": "HTTP Strict Transport Security (HSTS)", 
            "description": ( 
                "Помогает браузеру использовать HTTPS " 
                "при последующих подключениях." 
            ), 
            "present": bool(headers.get("strict_transport_security")), 
        }, 
        "content_security_policy": { 
            "name": "Content Security Policy (CSP)", 
            "description": ( 
                "Позволяет ограничивать источники, " 
                "из которых сайт загружает ресурсы." 
            ), 
            "present": bool(headers.get("content_security_policy")), 
        }, 
        "x_content_type_options": { 
            "name": "X-Content-Type-Options", 
            "description": ( 
                "Помогает предотвращать MIME-sniffing " 
                "браузером." 
            ), 
            "present": bool(headers.get("x_content_type_options")), 
        }, 
        "x_frame_options": { 
            "name": "X-Frame-Options", 
            "description": ( 
                "Позволяет ограничивать встраивание страницы " 
                "во фреймы других источников." 
            ), 
            "present": bool(headers.get("x_frame_options")), 
        }, 
        "referrer_policy": { 
            "name": "Referrer-Policy", 
            "description": ( 
                "Управляет передачей информации " 
                "о предыдущей странице." 
            ), 
            "present": bool(headers.get("referrer_policy")), 
        }, 
    }

    for check in checks.values():
        if check["present"]:
            check["status"] = "present"
            check["message"] = "Заголовок обнаружен."
        else:
            check["status"] = "missing"
            check["message"] = (
                "Заголовок не обнаружен. "
                "Рекомендуется проверить настройки сайта."
            )

    return checks