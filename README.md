# SecureCheck

**English** · [Русский](README.ru.md)

[Download for Windows x64](https://github.com/sazi48/SecureCheck/releases/latest) · [Live demo](https://sazi48.github.io/SecureCheck/) · [Source](https://github.com/sazi48/SecureCheck)

SecureCheck checks your domain configuration and explains what to improve. The downloadable app runs on your computer. The online demo shows a sample report for a fictional domain.

![SecureCheck report](docs/preview.png)

## Run on Windows

1. Download `SecureCheck-Windows-x64.zip` from Releases and extract the entire archive.
2. Run `SecureCheck.cmd`. If your browser does not open, copy the address printed in the terminal.
3. Enter a domain such as `example.com` without a scheme or path. Select **Scan domain**.
4. Press Ctrl+C in the terminal to stop the app.

Python is bundled. No account or database is required. Refreshing the page clears the report. Scans require internet access, DNS and TCP port 443. Only check domains you own or have permission to assess.

## What the report covers

- DNS records (A, AAAA, MX and TXT), SPF and DMARC presence.
- HTTPS response, TLS certificate validity and expiration.
- HTTP security headers and configuration suggestions.

The score reflects the available checks. Incomplete results may leave it blank. A score cannot guarantee site security.

## Run from source

Install Python 3.11 and Node.js 24 with npm. From the repository root in PowerShell, run

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
npm ci --prefix frontend
npm run build --prefix frontend -- --mode desktop
.\.venv\Scripts\python -m app.desktop
```

The full React, FastAPI and PostgreSQL application supports accounts and scan history. Install PowerShell 7.2+ and extract the [PostgreSQL 17](https://www.enterprisedb.com/download-postgresql-binaries) pgsql folder into .local. Run `.\setup.ps1` and `.\start.ps1`, then open http://127.0.0.1:5173/. Run `.\test.ps1` to check the application.

[Architecture in Russian](docs/ARCHITECTURE.md) · [Changelog](docs/CHANGELOG.md) · [Report a bug](https://github.com/sazi48/SecureCheck/issues/new)
