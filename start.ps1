#requires -Version 7.2
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location $PSScriptRoot
$python = "$PSScriptRoot\.venv\Scripts\python.exe"
$ctl = "$PSScriptRoot\.local\pgsql\bin\pg_ctl.exe"
$data = "$PSScriptRoot\.local\data"
$node = "$PSScriptRoot\.venv\node-v24.24.0-win-x64\node.exe"
if (!(Test-Path $node)) { $node = (Get-Command node.exe).Source }
if (!(Test-Path $python) -or !(Test-Path .env) -or !(Test-Path frontend/node_modules)) {
    throw 'Run setup.ps1 first.'
}
if ((Test-Path $ctl) -and (Test-Path "$data\PG_VERSION")) {
    $PSNativeCommandUseErrorActionPreference = $false
    & $ctl status -D $data | Out-Null
    $state = $LASTEXITCODE
    $PSNativeCommandUseErrorActionPreference = $true
    if ($state -eq 3) {
        & $ctl -D $data -l .local/postgres.log -o '-h 127.0.0.1 -p 55432' -w start
    } elseif ($state -ne 0) { throw 'Cannot read local PostgreSQL status.' }
}
& $python -c "from app.database import database_url as u; assert u.host=='127.0.0.1' and u.port==55432 and u.database==u.username=='securecheck', 'Check local database settings'"
& $python -m alembic upgrade head
function Start-ServiceProcess($program, $arguments, $port, $name) {
    $client = [Net.Sockets.TcpClient]::new()
    try { $client.Connect('127.0.0.1', $port) } catch [Net.Sockets.SocketException] {}
    $connected = $client.Connected
    $client.Dispose()
    if (!$connected) {
        $service = Start-Process $program -ArgumentList $arguments -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput ".local/$name.log" -RedirectStandardError ".local/$name-error.log"
        Start-Sleep -Seconds 2
        if ($service.HasExited) { throw "Cannot start $name. Check .local/$name-error.log" }
    }
    $url = "http://127.0.0.1:$port/"
    $response = Invoke-WebRequest $url -TimeoutSec 5
    if ($response.Content -notmatch 'SecureCheck|/@vite/client') { throw "Unexpected service on port $port" }
    Write-Host "$name $url"
}
New-Item .local -ItemType Directory -Force | Out-Null
Start-ServiceProcess $python '-m uvicorn app.main:app --host 127.0.0.1 --port 8000' 8000 API
Start-ServiceProcess $node 'frontend/node_modules/vite/bin/vite.js frontend --host 127.0.0.1 --port 5173 --strictPort' 5173 UI
