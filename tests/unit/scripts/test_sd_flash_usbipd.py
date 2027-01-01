from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SD_FLASH = _ROOT / "image" / "build-lib" / "sd-flash.sh"

_bash = shutil.which("bash")

LISTING_PL = """Connected:
BUSID  VID:PID    DEVICE                                                        STATE
2-4    0bda:8153  Realtek USB GbE Family Controller                             Not shared
4-4    349c:0418  Urządzenie pamięci masowej USB                                Shared

Persisted:
GUID                                  DEVICE
"""

LISTING_EN_ATTACHED = """Connected:
BUSID  VID:PID    DEVICE                                                        STATE
1-2    046d:c52b  USB Input Device                                              Not shared
3-1    0bda:0316  USB Mass Storage Device                                       Attached
"""

LISTING_NOT_SHARED = """Connected:
BUSID  VID:PID    DEVICE                                                        STATE
4-4    349c:0418  USB Mass Storage Device                                       Not shared
"""


def _parse(listing: str) -> str:
    src = _SD_FLASH.read_text(encoding="utf-8")
    start = src.index("_usbipd_reader_entry() {")
    end = src.index("\n}\n", start) + 3
    runner = src[start:end] + "\n_usbipd_reader_entry\n"
    r = subprocess.run(
        [_bash, "-c", runner], input=listing, capture_output=True, text=True, timeout=30
    )
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


@pytest.mark.skipif(_bash is None, reason="bash required")
def test_parser_reads_a_polish_listing():
    assert _parse(LISTING_PL) == "4-4|shared"


@pytest.mark.skipif(_bash is None, reason="bash required")
def test_parser_reads_an_english_attached_listing():
    assert _parse(LISTING_EN_ATTACHED) == "3-1|attached"


@pytest.mark.skipif(_bash is None, reason="bash required")
def test_parser_reports_an_unbound_reader():
    assert _parse(LISTING_NOT_SHARED) == "4-4|notshared"


@pytest.mark.skipif(_bash is None, reason="bash required")
def test_parser_ignores_a_listing_without_a_reader():
    only_nic = (
        "\n".join(line for line in LISTING_PL.splitlines() if "4-4" not in line) + "\n"
    )
    assert _parse(only_nic) == ""


def test_detection_attaches_first_and_summary_detaches():
    src = _SD_FLASH.read_text(encoding="utf-8")
    detect = src[src.index("detect_sd_card() {") :]
    detect = detect[: detect.index("\n}\n")]
    assert detect.index("_wsl_usbipd_attach_reader") < detect.index(
        "lsblk -d -n -o NAME,SIZE,TRAN,RM,MODEL"
    )
    summary = src[src.index("show_flash_summary() {") :]
    assert "_wsl_usbipd_detach" in summary
    attach = src[src.index("_wsl_usbipd_attach_reader() {") :]
    attach = attach[: attach.index("\n}\n")]
    assert re.search(r'"\$USBIPD" attach --wsl --busid', attach)
    assert "usbipd bind --busid" in attach and '"$USBIPD" bind' not in attach
