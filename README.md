# SecureCheck

[English](#english) · [Русский](#русский)

## English

[Download for Windows x64](https://github.com/sazi48/SecureCheck/releases/latest/download/SecureCheck.exe) · [Live demo](https://sazi48.github.io/SecureCheck/) · [Source](https://github.com/sazi48/SecureCheck)

SecureCheck checks your domain configuration and explains what to improve. The Windows app opens in its own window and runs the scanner locally. The online demo shows a sample report for a fictional domain.

![SecureCheck for Windows](docs/windows.png)

[View a real scan report](docs/windows-report.png)

### Run on Windows

1. Download `SecureCheck.exe` from Releases. No extraction is needed.
2. Run `SecureCheck.exe`. The app uses Microsoft Edge WebView2 Runtime, included with Windows 11.
3. Enter a domain such as `example.com` without a scheme or path. Select **Scan domain**.
4. Close the window to stop the scanner.

The executable includes Python and extracts its files to a temporary directory on launch. No account or database is required. Refreshing the page clears the report. Scans require internet access, DNS and TCP port 443. Only check domains you own or have permission to assess.

The optional SHA256SUMS.txt file contains the checksum for SecureCheck.exe. Compare it with the output of Get-FileHash .\SecureCheck.exe in PowerShell.

### What the report covers

- DNS records (A, AAAA, MX and TXT), SPF and DMARC presence.
- HTTPS response, TLS certificate validity and expiration.
- HTTP security headers and configuration suggestions.

The score reflects the available checks. Incomplete results may leave it blank. A score cannot guarantee site security.

[Changelog](docs/CHANGELOG.md) · [Report a bug](https://github.com/sazi48/SecureCheck/issues/new)

[Back to top](#securecheck)

## Русский

[Скачать для Windows x64](https://github.com/sazi48/SecureCheck/releases/latest/download/SecureCheck.exe) · [Демо](https://sazi48.github.io/SecureCheck/) · [Архитектура](docs/ARCHITECTURE.md)

SecureCheck проверяет настройки вашего домена и объясняет, что можно улучшить. Приложение открывается в собственном окне и выполняет проверки на вашем компьютере. Онлайн-демо показывает пример отчёта для вымышленного домена.

![SecureCheck для Windows](docs/windows.png)

[Посмотреть отчёт по результатам проверки](docs/windows-report.png)

### Запуск на Windows

1. Скачайте `SecureCheck.exe` из раздела Releases. Распаковывать архив не нужно.
2. Запустите `SecureCheck.exe`. Приложению нужен Microsoft Edge WebView2 Runtime, который входит в Windows 11.
3. Введите домен своего сайта без протокола и пути, например `example.com`. Нажмите «Проверить домен».
4. Закройте окно, чтобы остановить сканер.

При запуске приложение распаковывает Python и библиотеки во временную папку. Учётная запись и база данных для этой версии не нужны. Отчёт доступен до обновления страницы. Для проверки нужны интернет и доступ к DNS и TCP 443. Проверяйте только свои домены или цели, на которые у вас есть разрешение.

В файле SHA256SUMS.txt указана контрольная сумма SecureCheck.exe. Для проверки сравните её с результатом команды Get-FileHash .\SecureCheck.exe в PowerShell.

### Что показывает отчёт

- DNS-записи A, AAAA, MX и TXT, наличие SPF и DMARC.
- Ответ HTTPS, действительность сертификата TLS и срок его действия.
- Заголовки безопасности и рекомендации по настройке.

Оценка отражает доступные результаты. При недостающих данных она может отсутствовать. Проверка не гарантирует безопасность сайта.

[Изменения](docs/CHANGELOG.md) · [Сообщить об ошибке](https://github.com/sazi48/SecureCheck/issues/new)

[Наверх](#securecheck)
