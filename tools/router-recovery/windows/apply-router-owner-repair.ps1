$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Start-Transcript -Path "$root\artifacts\router-owner-repair.txt" -Force
try {
    $partition = Get-Partition -DriveLetter D
    $disk = $partition | Get-Disk
    if ($disk.Number -ne 2 -or $disk.BusType -ne 'USB' -or $disk.Size -ne 31218204672) {
        throw 'Card identity changed; refusing another disk.'
    }
    if ((Get-Partition -DiskNumber 2 -PartitionNumber 2).DriveLetter) {
        throw 'Linux partition has a Windows drive letter; refusing.'
    }
    Get-FileHash "$root\artifacts\router-owner-plan.json" -Algorithm SHA256 | Format-List
    & python `
        (Join-Path $PSScriptRoot 'repair_piper_owners.py') `
        --device '\\.\PhysicalDrive2' --plan "$root\artifacts\router-owner-plan.json" --apply
    if ($LASTEXITCODE -ne 0) { throw 'Ownership repair did not verify. Keep the SD card connected.' }
} finally {
    Stop-Transcript
}
