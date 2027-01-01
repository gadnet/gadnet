#requires -Version 5.1

$ErrorActionPreference = 'Continue'

$containerName = 'gadnet-redis-dev'

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host 'docker not on PATH -- nothing to stop.' -ForegroundColor Yellow
    exit 0
}

Write-Host "Stopping Redis container '$containerName' ..."
docker stop $containerName 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    Write-Host 'Stopped.' -ForegroundColor Green
} else {
    Write-Host 'Not running or not found.' -ForegroundColor Yellow
}
Write-Host "To remove entirely:  docker rm $containerName"
