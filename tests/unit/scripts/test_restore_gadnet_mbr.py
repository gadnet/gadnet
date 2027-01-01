from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _ROOT / "tools/router-recovery/windows/restore-gadnet-mbr.ps1"
_PS = (
    shutil.which("powershell.exe") or shutil.which("pwsh")
    if os.name == "nt"
    else shutil.which("pwsh")
)

P1_START, P1_SIZE, P2_START = 2048, 2097152, 2099200

pytestmark = pytest.mark.skipif(_PS is None, reason="PowerShell required")


def _fake_card(
    path: Path, *, fat: bool = True, ext4: bool = True, extra_sectors: int = 8192
) -> int:
    total = P2_START + extra_sectors
    with open(path, "wb") as f:
        f.truncate(total * 512)
        if fat:
            b = bytearray(512)
            b[82:90] = b"FAT32   "
            b[510:512] = b"\x55\xaa"
            f.seek(P1_START * 512)
            f.write(b)
        if ext4:
            sb = bytearray(1024)
            struct.pack_into("<I", sb, 4, 256)
            struct.pack_into("<I", sb, 24, 2)
            struct.pack_into("<H", sb, 56, 0xEF53)
            f.seek(P2_START * 512 + 1024)
            f.write(sb)
    return total


def _run(image: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            _PS,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(_SCRIPT),
            "-ImageFile",
            str(image),
            *args,
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _entries(image: Path) -> list[tuple[int, int, int]]:
    b = image.read_bytes()[:512]
    out = []
    for i in range(4):
        e = b[446 + 16 * i : 446 + 16 * (i + 1)]
        if e[4]:
            out.append(
                (
                    e[4],
                    struct.unpack("<I", e[8:12])[0],
                    struct.unpack("<I", e[12:16])[0],
                )
            )
    return out


def test_dry_run_reads_the_headers_and_writes_nothing(tmp_path: Path):
    img = tmp_path / "card.bin"
    _fake_card(img)
    r = _run(img)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "FAT32 boot sector: True" in r.stdout
    assert "ext4 superblock: True" in r.stdout
    assert "Dry run" in r.stdout
    assert img.read_bytes()[:512] == bytes(512)


def test_write_restores_the_gadnet_layout(tmp_path: Path):
    img = tmp_path / "card.bin"
    total = _fake_card(img)
    r = _run(img, "-Write")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "MBR written" in r.stdout
    b = img.read_bytes()[:512]
    assert b[510:512] == b"\x55\xaa"
    assert _entries(img) == [
        (0x0C, P1_START, P1_SIZE),
        (0x83, P2_START, total - P2_START),
    ]
    data = img.read_bytes()
    assert data[P1_START * 512 + 510 : P1_START * 512 + 512] == b"\x55\xaa"
    assert struct.unpack("<H", data[P2_START * 512 + 1024 + 56 :][:2])[0] == 0xEF53


def test_refuses_when_a_filesystem_is_not_where_gadnet_puts_it(tmp_path: Path):
    img = tmp_path / "card.bin"
    _fake_card(img, fat=False)
    r = _run(img, "-Write")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "not writing anything" in r.stdout
    assert img.read_bytes()[:512] == bytes(512)


def test_refuses_an_ext4_larger_than_the_disk(tmp_path: Path):
    img = tmp_path / "card.bin"
    _fake_card(img, extra_sectors=1024)
    r = _run(img, "-Write")
    assert r.returncode != 0
    assert "wrong disk" in r.stdout + r.stderr
    assert img.read_bytes()[:512] == bytes(512)
