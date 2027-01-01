#requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$KeepData
)

$ErrorActionPreference = 'Continue'

Write-Host '== GADNET WSL dev teardown ==' -ForegroundColor Cyan

if (Get-Command wsl -ErrorAction SilentlyContinue) {
    Write-Host '[stop-dev-wsl] Releasing :7070 in Debian WSL ...'

    $holders = wsl -d Debian -- bash -c "ss -tlnp 2>/dev/null | awk '/:7070 /{print}' | grep -oP 'pid=\K[0-9]+' | sort -u | tr '\n' ' '"
    if ($holders -and $holders.Trim()) {
        Write-Host "  killing PIDs on :7070 -> $($holders.Trim())"
    } else {
        Write-Host '  nothing listening on :7070'
    }

    wsl -d Debian -- bash -c "ss -tlnp 2>/dev/null | awk '/:7070 /{print}' | grep -oP 'pid=\K[0-9]+' | sort -u | xargs -r kill -9 2>/dev/null; true"

    # 1c. Belt-and-braces: kill anything matching uvicorn / api.main even
    # if it isn't bound to a port (orphan reload parent, crashed worker).
    wsl -d Debian -- bash -c "pkill -9 -f 'uvicorn|api\.main' 2>/dev/null; true"

    # 1d. Confirm :7070 is actually released. WSL2 mirrored-network sockets
    # can sit in TIME_WAIT for ~30s after kill -9; if we don't wait, the next
    # run-dev-wsl.sh hits 'Address already in use' and uvicorn --reload
    # swallows the exception silently -> ERR_CONNECTION_REFUSED in browser.
    Write-Host '[stop-dev-wsl] Waiting up to 10s for :7070 to clear ...'
    $script:portFree = $false
    for ($i = 0; $i -lt 10; $i++) {
        $still = (wsl -d Debian -- bash -c "ss -tlnp 2>/dev/null | awk '/:7070 /{print}' | wc -l").Trim()
        if (($still -as [int]) -eq 0) {
            Write-Host '  port released.'
            $script:portFree = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $script:portFree) {
        Write-Host "[stop-dev-wsl] :7070 STILL HELD after 10s. Likely WSL2 TIME_WAIT." -ForegroundColor Yellow
        Write-Host "              Run 'wsl --shutdown' from PowerShell, then re-run run-dev-wsl.ps1." -ForegroundColor Yellow
    }
} else {
    Write-Host '[stop-dev-wsl] wsl not on PATH -- skipping in-WSL kill.' -ForegroundColor Yellow
    $script:portFree = $true
}

$script:redisRemoved = $true
if (Get-Command docker -ErrorAction SilentlyContinue) {
    foreach ($name in 'gadnet-redis-dev-wsl', 'gadnet-redis-dev') {
        $state = (docker ps -a --filter "name=^$name$" --format '{{.State}}' 2>$null)
        if (-not $state) {
            Write-Host "[stop-dev-wsl] container '$name' not present"
            continue
        }
        Write-Host "[stop-dev-wsl] Removing container '$name' (was $state) ..."
        docker stop $name 2>$null | Out-Null
        docker rm $name 2>$null | Out-Null

        $remaining = (docker ps -a --filter "name=^$name$" --format '{{.State}}' 2>$null)
        if ($remaining) {
            Write-Host "[stop-dev-wsl] container '$name' STILL in state '$remaining' after rm." -ForegroundColor Yellow
            Write-Host "              Inspect: docker ps -a --filter name=$name" -ForegroundColor Yellow
            $script:redisRemoved = $false
        }
    }
} else {
    Write-Host '[stop-dev-wsl] docker not on PATH -- skipping container teardown.' -ForegroundColor Yellow
}

$envPath = Join-Path $PSScriptRoot '..\..\dev\.env.local'
$legacyEnvPath = Join-Path $PSScriptRoot '..\..\api\.env'
if ($KeepData) {
    Write-Host '[stop-dev-wsl] -KeepData set -- preserving ~/.gadnet/* and dev/.env.local.' -ForegroundColor Yellow
} else {
    if (Get-Command wsl -ErrorAction SilentlyContinue) {
        Write-Host '[stop-dev-wsl] Wiping ~/.gadnet/{data,logs,zt-keys} in WSL ...'
        wsl -d Debian -- bash -c 'rm -rf "$HOME/.gadnet/data" "$HOME/.gadnet/logs" "$HOME/.gadnet/zt-keys" 2>/dev/null; echo "  wiped"'
    }

    if (Test-Path $envPath) {
        Remove-Item $envPath -Force
        Write-Host "[stop-dev-wsl] Removed $envPath"
    } else {
        Write-Host '[stop-dev-wsl] dev/.env.local not present'
    }
    if (Test-Path $legacyEnvPath) {
        Remove-Item $legacyEnvPath -Force
        Write-Host "[stop-dev-wsl] Removed legacy $legacyEnvPath"
    }
}

Write-Host '== teardown complete ==' -ForegroundColor Green

$envWiped = -not (Test-Path $envPath)
Write-Host ("summary: port_free={0}; redis_removed={1}; env_wiped={2}; keep_data={3}" -f `
    $script:portFree, $script:redisRemoved, $envWiped, [bool]$KeepData)
