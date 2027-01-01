$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$log = Join-Path $root 'artifacts\router-card-inspection.txt'
Start-Transcript -Path $log -Force
try {
    $partition = Get-Partition -DriveLetter D
    $disk = $partition | Get-Disk
    if ($disk.Number -ne 2 -or $disk.BusType -ne 'USB' -or $disk.Size -ne 31218204672) {
        throw 'Card identity changed; refusing to attach a different disk.'
    }
    $disk | Select-Object Number, FriendlyName, BusType, Size | Format-List
    & wsl.exe --mount '\\.\PHYSICALDRIVE2' --partition 2 --type ext4 --options 'ro,noload'
    "WSL exit code: $LASTEXITCODE"
} finally {
    Stop-Transcript
}
