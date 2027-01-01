#requires -Version 5.1

$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

if ($env:OS -ne 'Windows_NT') {
    Write-Host '[run-dev-wsl] This script is the Windows-side entry point. On Pi: rc-service gadnet start' -ForegroundColor Red
    exit 1
}

if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) {
    Write-Host '[run-dev-wsl] wsl not found on PATH. Install WSL:  wsl --install' -ForegroundColor Red
    exit 1
}

$distroName = 'Debian'
wsl -d $distroName -- true 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[run-dev-wsl] WSL distro '$distroName' not available." -ForegroundColor Red
    Write-Host "              Install:  wsl --install -d Debian" -ForegroundColor Red
    Write-Host '              Or edit $distroName at the top of this script.' -ForegroundColor Red
    exit 1
}

$bashScript = (wsl -d $distroName -- wslpath -a ($PSScriptRoot -replace '\\', '/')).Trim() + '/run-dev-wsl.sh'
$probe = wsl -d $distroName -- bash -c "test -f $bashScript && head -c 2 $bashScript"
if ($LASTEXITCODE -ne 0) {
    Write-Host "[run-dev-wsl] Cannot reach $bashScript from inside WSL." -ForegroundColor Red
    Write-Host "              Make sure the repo is on the C: drive at the expected path." -ForegroundColor Red
    exit 1
}

Write-Host '== GADNET WSL forwarder ==' -ForegroundColor Cyan
Write-Host "Repo (Windows): $RepoRoot"
Write-Host "WSL distro:     $distroName"
Write-Host ''

wsl -d $distroName -- bash -lc "export ZT_ENVIRONMENT='development'; bash $bashScript"
exit $LASTEXITCODE
