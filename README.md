# SecureCheck

[English](#english) · [Русский](#русский)

## English

[Download for Windows x64](https://github.com/sazi48/SecureCheck/releases/latest/download/SecureCheck.exe) · [Online DNS checker](https://sazi48.github.io/SecureCheck/) · [Source](https://github.com/sazi48/SecureCheck)

SecureCheck checks your domain configuration and explains what to improve. The Windows app opens in its own window and runs the scanner locally. The online checker looks up DNS, SPF and DMARC through Google Public DNS or Cloudflare. The Windows app also checks HTTPS, TLS and security headers.

![SecureCheck for Windows](docs/windows.png)

[View a real scan report](docs/windows-report.png)

### Run on Windows

1. Download `SecureCheck.exe` from Releases. No extraction is needed.
2. Run `SecureCheck.exe`. The app uses Microsoft Edge WebView2 Runtime, included with Windows 11.
3. Enter `example.com` or paste a link such as `https://example.com/about`. Select **Scan domain**. The app checks the hostname and ignores the path, query and fragment.
4. Use the maximize button or F11 for full screen. Press Esc or click the restore button to return to windowed mode. Close the window to stop the scanner.

If the system DNS resolver fails, you can enable the optional Google or Cloudflare lookup. Only the domain name is sent to the resolver.

The executable includes Python and extracts its files to a temporary directory on launch. No account or database is required. Refreshing the page clears the report. Scans require internet access, DNS and TCP port 443. Only check domains you own or have permission to assess.

The optional SHA256SUMS.txt file contains the checksum for SecureCheck.exe. Compare it with the output of Get-FileHash .\SecureCheck.exe in PowerShell.

### Reading the report

Expand a card to view the underlying records. SecureCheck checks the domain you enter. For example, a check of www.example.com may differ from one of example.com.

| Check | What you can learn |
| --- | --- |
| DNS | A and AAAA list IPv4 and IPv6 addresses. MX lists mail servers. TXT contains published text records. Missing IPv6 alone does not lower your score. |
| SPF | A TXT record beginning with v=spf1 describes who may send mail for the domain. The checker detects the record without testing actual mail delivery. |
| DMARC | A TXT record at _dmarc describes the policy for mail that fails authentication. A policy of p=none requests monitoring. |
| HTTPS | The scanner requests the home page on port 443 without following redirects. A 301 means the server responded with a redirect. A 403 means the server refused the request. |
| TLS | The scanner checks the certificate chain, domain name and validity period. The remaining days help you plan renewal. |
| HTTP headers | HSTS enforces HTTPS. CSP limits content sources. X-Content-Type-Options prevents MIME sniffing. X-Frame-Options limits embedding. Referrer-Policy controls what a browser shares when following links. CSP Report-Only reports violations without blocking content. |

### How the score works

The score starts at 100. Confirmed HTTPS unavailability and an invalid or expired certificate each cost 25 points. A valid certificate expiring within seven days costs 15 points, or 5 points if it expires in 8–30 days.

Missing HSTS and CSP cost 5 points each. Missing X-Content-Type-Options and X-Frame-Options cost 3 each. Missing Referrer-Policy costs 2. SPF and DMARC are informational. For example, missing all five scored headers leaves 82 points when the other checks pass.

Grades are excellent at 90–100, good at 75–89, fair at 50–74 and poor below 50. If HTTPS or TLS is inconclusive, or headers are unavailable with valid TLS, the app leaves the score blank.

### Limits and troubleshooting

The app checks public domain settings from your network. It does not inspect application code, passwords or private pages. A high score cannot guarantee security. A failed DNS lookup shows “No data”. “Not found” means the DNS response contained no matching policy. URLs with credentials or custom ports are rejected. Private addresses and IP literals are rejected. The scan has a 30-second response timeout.

Windows SmartScreen may flag an unsigned download. The checksum verifies file integrity but cannot establish publisher identity.

[Changelog](docs/CHANGELOG.md) · [Report a bug](https://github.com/sazi48/SecureCheck/issues/new)

[Back to top](#securecheck)

## Русский

[Скачать для Windows x64](https://github.com/sazi48/SecureCheck/releases/latest/download/SecureCheck.exe) · [Проверка DNS онлайн](https://sazi48.github.io/SecureCheck/) · [Архитектура](docs/ARCHITECTURE.md)

SecureCheck проверяет настройки вашего домена и объясняет, что можно улучшить. Приложение открывается в собственном окне и выполняет проверки на вашем компьютере. Онлайн-проверка получает DNS, SPF и DMARC через Google Public DNS или Cloudflare. Приложение Windows дополнительно проверяет HTTPS, TLS и заголовки безопасности.

![SecureCheck для Windows](docs/windows.png)

[Посмотреть отчёт по результатам проверки](docs/windows-report.png)

### Запуск на Windows

1. Скачайте `SecureCheck.exe` из раздела Releases. Распаковывать архив не нужно.
2. Запустите `SecureCheck.exe`. Приложению нужен Microsoft Edge WebView2 Runtime, который входит в Windows 11.
3. Введите домен `example.com` или вставьте ссылку `https://example.com/about`. Нажмите «Проверить домен». Сканер использует имя сайта и отбрасывает путь, параметры и фрагмент ссылки.
4. Нажмите кнопку разворачивания окна или F11 для перехода на весь экран. Чтобы вернуться, нажмите Esc или кнопку восстановления окна. Закройте окно, чтобы остановить сканер.

При сбое системного DNS можно включить резервный запрос через Google или Cloudflare. Для запроса передаётся только имя домена.

При запуске приложение распаковывает Python и библиотеки во временную папку. Учётная запись и база данных для этой версии не нужны. Отчёт доступен до обновления страницы. Для проверки нужны интернет и доступ к DNS и TCP 443. Проверяйте только свои домены или цели, на которые у вас есть разрешение.

В файле SHA256SUMS.txt указана контрольная сумма SecureCheck.exe. Для проверки сравните её с результатом команды Get-FileHash .\SecureCheck.exe в PowerShell.

### Как читать отчёт

Нажмите «Подробнее» на карточке, чтобы увидеть исходные данные. Проверка относится к введённому имени. Например, у www.example.com и example.com могут быть разные настройки.

| Проверка | Что показывает результат |
| --- | --- |
| DNS | A и AAAA указывают адреса IPv4 и IPv6. MX перечисляет почтовые серверы. TXT содержит текстовые записи. Отсутствие IPv6 само по себе не снижает оценку. |
| SPF | Запись TXT с префиксом v=spf1 описывает, кто может отправлять письма от имени домена. Сканер проверяет наличие записи. |
| DMARC | Запись TXT на поддомене _dmarc задаёт политику для писем, не прошедших проверку подлинности. Политика p=none используется для наблюдения. |
| HTTPS | Сканер запрашивает главную страницу на порту 443 без перехода по перенаправлениям. Код 301 означает перенаправление, 403 — отказ в доступе. В обоих случаях сервер ответил по HTTPS. |
| TLS | Проверяется цепочка доверия, соответствие имени домена и срок действия сертификата. По числу оставшихся дней можно запланировать обновление. |
| HTTP-заголовки | HSTS требует HTTPS. CSP ограничивает источники контента. X-Content-Type-Options запрещает угадывать тип содержимого. X-Frame-Options ограничивает встраивание страницы. Referrer-Policy управляет передачей адреса исходной страницы. CSP Report-Only сообщает о нарушениях без блокировки. |

### Как рассчитывается оценка

Начальный балл — 100. За подтверждённую недоступность HTTPS и за недействительный или просроченный сертификат снимается по 25 баллов. Если действительный сертификат истекает через семь дней или раньше, снимается 15 баллов. При сроке от 8 до 30 дней снимается 5.

За отсутствие HSTS и CSP снимается по 5 баллов, X-Content-Type-Options и X-Frame-Options — по 3, Referrer-Policy — 2. SPF и DMARC на оценку не влияют. Если остальные проверки прошли, а всех пяти заголовков нет, итог составит 82 балла.

90–100 — отлично, 75–89 — хорошо, 50–74 — требуется внимание, ниже 50 — низкая оценка. Если результат HTTPS или TLS неизвестен либо при действительном TLS не удалось получить заголовки, оценка остаётся пустой.

### Ограничения и ошибки

Сканер проверяет публичные настройки из вашей сети. Он не анализирует исходный код, пароли и закрытые страницы. Высокий балл не гарантирует безопасность сайта. При сбое DNS появится статус «Нет данных». Статус «Не найдена» означает, что в ответе DNS нет соответствующей политики. Ссылки с логином, паролем или указанным портом отклоняются. IP-адреса и внутренние сетевые адреса отклоняются. Время ожидания результата ограничено 30 секундами.

Windows SmartScreen может предупредить о файле без цифровой подписи. Контрольная сумма позволяет проверить целостность файла. Для подтверждения издателя нужна цифровая подпись.

[Изменения](docs/CHANGELOG.md) · [Сообщить об ошибке](https://github.com/sazi48/SecureCheck/issues/new)

[Наверх](#securecheck)
