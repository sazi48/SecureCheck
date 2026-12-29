#requires -Version 7.2
param([switch]$Offline)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location $PSScriptRoot
$python = '.\.venv\Scripts\python.exe'
if (!(Test-Path $python)) {
    if (Get-Command py -ErrorAction Ignore) {
        py -3.11 -m venv .venv
    } elseif (Get-Command uv -ErrorAction Ignore) {
        uv venv --python 3.11 .venv
    } else {
        throw 'Install Python 3.11 with the Windows launcher or uv.'
    }
}
if (!(Test-Path '.venv\Scripts\pip.exe')) { & $python -m ensurepip --default-pip }
$install = @()
if ($Offline) { $install = @('--no-index','--find-links','.venv/wheels') }
& $python -m pip install @install -r requirements.txt
& $python -m pip check
$localNode = "$PSScriptRoot\.venv\node-v24.24.0-win-x64"
if (Test-Path "$localNode\npm.cmd") { $env:Path = "$localNode;$env:Path" }
if (!(Get-Command npm.cmd -ErrorAction Ignore)) { throw 'Install Node.js 24 with npm.' }
$npmFlags = @('--prefer-offline')
if ($Offline) { $npmFlags = @('--offline') }
if (!(Test-Path frontend/node_modules/.package-lock.json) -or
    (Get-Item frontend/package-lock.json).LastWriteTime -gt (Get-Item frontend/node_modules/.package-lock.json).LastWriteTime) {
    npm.cmd ci --prefix frontend --cache .venv/npm-cache --no-audit @npmFlags
}
if (!(Test-Path .env)) {
    & $python -c "from pathlib import Path; import secrets; Path('.env').open('x').write(Path('.env.example').read_text().replace('DB_PASSWORD=', 'DB_PASSWORD='+secrets.token_urlsafe(36)).replace('JWT_SECRET_KEY=', 'JWT_SECRET_KEY='+secrets.token_urlsafe(48)))"
}
& $python -c "from app.database import database_url as u; from app.core.security import JWT_SECRET_KEY as key; assert u.host=='127.0.0.1' and u.port==55432 and u.database==u.username=='securecheck' and u.password and key and len(key)>=32, 'Check local settings in .env'"
if (Test-Path .local/pgsql/bin/initdb.exe) { & $python scripts/local_db.py }
& $python -m alembic upgrade head
Write-Host 'Setup complete. Run .\start.ps1 and .\test.ps1.'

