[CmdletBinding()]
param(
    [int]$DiskNumber = -1,
    [switch]$Write,
    [string]$ImageFile = ""
)

$ErrorActionPreference = 'Stop'

$P1_START     = [int64]2048
$P1_SIZE      = [int64]2097152
$P2_START     = [int64]2099200
$SECTOR_BYTES = 512

if (-not $ImageFile -and $DiskNumber -lt 0) { throw "give -DiskNumber N (or -ImageFile for a test)" }

if ($ImageFile) {
    $target = (Resolve-Path $ImageFile).Path
    $totalSectors = [int64]((Get-Item $target).Length / $SECTOR_BYTES)
    Write-Host ("Image {0}: {1:N0} sectors" -f $target, $totalSectors)
} else {
    $disk = Get-Disk -Number $DiskNumber
    if ($disk.BusType -notin @('USB', 'SD')) {
        throw "Disk $DiskNumber is on bus '$($disk.BusType)', not USB/SD - refusing (is this really the card?)"
    }
    if ($DiskNumber -eq 0) { throw "Disk 0 is the system disk - refusing" }
    $totalSectors = [int64]($disk.Size / $SECTOR_BYTES)
    Write-Host ("Disk {0}: {1}, {2:N0} bytes = {3:N0} sectors, style {4}, partitions: {5}" -f `
        $DiskNumber, $disk.FriendlyName, $disk.Size, $totalSectors, $disk.PartitionStyle, `
        @(Get-Partition -DiskNumber $DiskNumber -ErrorAction SilentlyContinue).Count)
    $target = "\\.\PhysicalDrive$DiskNumber"
}

$access = if ($Write) { [System.IO.FileAccess]::ReadWrite } else { [System.IO.FileAccess]::Read }
$fs = [System.IO.FileStream]::new($target, [System.IO.FileMode]::Open, $access,
    [System.IO.FileShare]::ReadWrite, 4096, $false)

function Read-Lba([int64]$lba, [int]$count) {
    $buf = New-Object byte[] ($count * $SECTOR_BYTES)
    $null = $fs.Seek($lba * $SECTOR_BYTES, [System.IO.SeekOrigin]::Begin)
    $n = $fs.Read($buf, 0, $buf.Length)
    if ($n -ne $buf.Length) { throw "short read at sector $lba ($n of $($buf.Length) bytes)" }
    return ,$buf
}

function Set-Entry([byte[]]$buf, [int]$idx, [byte]$ptype, [int64]$first, [int64]$count) {
    $o = 446 + 16 * $idx
    $buf[$o] = 0x00
    $buf[$o + 1] = 0xFE; $buf[$o + 2] = 0xFF; $buf[$o + 3] = 0xFF
    $buf[$o + 4] = $ptype
    $buf[$o + 5] = 0xFE; $buf[$o + 6] = 0xFF; $buf[$o + 7] = 0xFF
    [Array]::Copy([BitConverter]::GetBytes([uint32]$first), 0, $buf, $o + 8, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$count), 0, $buf, $o + 12, 4)
}

$exitCode = 0
try {
    $mbr = Read-Lba 0 1
    $mbrSig = ('{0:X2}{1:X2}' -f $mbr[510], $mbr[511])
    $entries = 0
    for ($i = 0; $i -lt 4; $i++) { if ($mbr[446 + 16 * $i + 4] -ne 0) { $entries++ } }
    Write-Host "sector 0: signature $mbrSig, partition entries: $entries"

    $b1 = Read-Lba $P1_START 1
    $fatSig = ('{0:X2}{1:X2}' -f $b1[510], $b1[511])
    $fatType = [System.Text.Encoding]::ASCII.GetString($b1, 82, 8).Trim()
    $fatOk = ($fatSig -eq '55AA') -and ($fatType -like 'FAT32*')
    Write-Host "sector ${P1_START}: boot signature $fatSig, type '$fatType' -> FAT32 boot sector: $fatOk"

    $sb = Read-Lba ($P2_START + 2) 2
    $magic = [BitConverter]::ToUInt16($sb, 56)
    $blocks = [BitConverter]::ToUInt32($sb, 4)
    $logBs = [BitConverter]::ToUInt32($sb, 24)
    $extOk = ($magic -eq 0xEF53)
    $fsSectors = if ($extOk) { [int64]$blocks * (1024 -shl $logBs) / $SECTOR_BYTES } else { 0 }
    Write-Host ("sector {0}+2: ext4 magic 0x{1:X4} -> ext4 superblock: {2}; filesystem {3:N0} sectors ({4:N0} MiB)" -f `
        $P2_START, $magic, $extOk, $fsSectors, [int64]($fsSectors / 2048))

    if (-not ($fatOk -and $extOk)) {
        Write-Host ""
        Write-Host "The filesystems are NOT where GADNET puts them - not writing anything." -ForegroundColor Red
        Write-Host "Do not flash this card; keep it as is and ask for help with the output above."
        $exitCode = 2
    } else {
        $p2Size = $totalSectors - $P2_START
        if ($fsSectors -gt $p2Size) {
            throw "ext4 says $fsSectors sectors but only $p2Size fit after sector $P2_START - wrong disk?"
        }
        Write-Host ""
        Write-Host ("New MBR: p1 type 0x0C start {0} size {1}; p2 type 0x83 start {2} size {3} (ext4 uses {4})" -f `
            $P1_START, $P1_SIZE, $P2_START, $p2Size, $fsSectors)

        if (-not $Write) {
            Write-Host "Dry run. Re-run with -Write to restore the partition table." -ForegroundColor Yellow
        } else {
            $new = New-Object byte[] $SECTOR_BYTES
            [Array]::Copy($mbr, 0, $new, 0, 446)
            Set-Entry $new 0 0x0C $P1_START $P1_SIZE
            Set-Entry $new 1 0x83 $P2_START $p2Size
            $new[510] = 0x55; $new[511] = 0xAA
            $null = $fs.Seek(0, [System.IO.SeekOrigin]::Begin)
            $fs.Write($new, 0, $SECTOR_BYTES)
            $fs.Flush($true)
            Write-Host "MBR written." -ForegroundColor Green
        }
    }
}
finally {
    $fs.Dispose()
}

if ($exitCode -ne 0) { exit $exitCode }

if ($Write -and -not $ImageFile) {
    Update-Disk -Number $DiskNumber -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Write-Host ""
    Write-Host "Partitions Windows sees now:"
    Get-Partition -DiskNumber $DiskNumber | Format-Table PartitionNumber, Type, Offset, Size, DriveLetter -AutoSize
    $vol = Get-Partition -DiskNumber $DiskNumber -PartitionNumber 1 -ErrorAction SilentlyContinue | Get-Volume -ErrorAction SilentlyContinue
    if ($vol -and $vol.DriveLetter) {
        Write-Host ("Boot partition is drive {0}: - overlays: {1}" -f $vol.DriveLetter, `
            ((Get-ChildItem "$($vol.DriveLetter):\*.apkovl.tar.gz" -ErrorAction SilentlyContinue | ForEach-Object Name) -join ', '))
    }
}
exit 0
