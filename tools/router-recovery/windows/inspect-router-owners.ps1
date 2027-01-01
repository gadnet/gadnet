$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Start-Transcript -Path "$root\artifacts\router-owner-inspection.txt" -Force
try {
    $partition = Get-Partition -DriveLetter D
    $disk = $partition | Get-Disk
    if ($disk.Number -ne 2 -or $disk.BusType -ne 'USB' -or $disk.Size -ne 31218204672) {
        throw 'Card identity changed; refusing another disk.'
    }
    $linux = Get-Partition -DiskNumber 2 -PartitionNumber 2
    if ($linux.DriveLetter) { throw 'Linux partition has a Windows drive letter; refusing.' }
    & python `
        (Join-Path $PSScriptRoot 'repair_piper_owners.py') `
        --device '\\.\PhysicalDrive2' --plan "$root\artifacts\router-owner-plan.json"
    if ($LASTEXITCODE -ne 0) { throw 'Read-only ext4 inspection failed.' }
} finally {
    Stop-Transcript
}
