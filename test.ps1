#requires -Version 7.2
param([switch]$Audit)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location $PSScriptRoot
$python = '.\.venv\Scripts\python.exe'
if (!(Test-Path $python)) { throw 'Run setup.ps1 first.' }
$localNode = "$PSScriptRoot\.venv\node-v24.24.0-win-x64"
if (Test-Path "$localNode\npm.cmd") { $env:Path = "$localNode;$env:Path" }
& $python -m pip check
& $python -m pytest -q
& $python -m alembic current
& $python -m alembic check
npm.cmd --prefix frontend run lint
npm.cmd --prefix frontend run build
if ($Audit) { npm.cmd --prefix frontend audit --fetch-retries 1 }
Write-Host 'Checks complete.'
