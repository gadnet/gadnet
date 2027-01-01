from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUI_DISPLAY = ROOT / "router/system/first-boot/gui-display.sh"
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


def _posix(path: Path) -> str:
    text = path.as_posix()
    if os.name == "nt" and len(text) > 1 and text[1] == ":":
        return f"/{text[0].lower()}{text[2:]}"
    return text


def _stub_modprobe(bin_dir: Path, body: str, calls: Path) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "modprobe"
    stub.write_text(
        f"#!/bin/sh\necho \"$1\" >> '{_posix(calls)}'\n"
        f'[ "$1" = vc4 ] || exit 0\n{body}\n',
        encoding="utf-8",
        newline="\n",
    )
    stub.chmod(0o755)


def _run(tmp_path: Path, modprobe: str, *, wait: int = 3, settle: int = 2):
    sys_root = tmp_path / "sys"
    (sys_root / "class/drm").mkdir(parents=True, exist_ok=True)
    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    bin_dir = tmp_path / "bin"
    calls = tmp_path / "modprobe-calls"
    _stub_modprobe(bin_dir, modprobe, calls)
    pending = tmp_path / "state/vc4-load-pending"
    script = f"""
set -u
SCRIPT_DIR=/nonexistent
GUI_SYS_ROOT='{_posix(sys_root)}'
GUI_DEV_ROOT='{_posix(dev_root)}'
GUI_VC4_PENDING='{_posix(pending)}'
GUI_KMS_WAIT_SEC={wait}
GUI_CONNECTOR_SETTLE_SEC={settle}
PATH='{_posix(bin_dir)}':"$PATH"
export DRM='{_posix(sys_root / "class/drm")}'
. '{_posix(GUI_DISPLAY)}'
gui_wait_for_kms
echo "STATE=$gui_kms_state"
"""
    start = time.monotonic()
    proc = subprocess.run(
        [BASH, "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc, time.monotonic() - start, pending


def _state(proc) -> str:
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("STATE=")]
    assert lines, proc.stdout + proc.stderr
    return lines[-1].split("=", 1)[1]


def test_hung_modprobe_times_out_and_leaves_the_marker(tmp_path):
    proc, elapsed, pending = _run(tmp_path, "exec sleep 30", wait=3)
    assert _state(proc) == "timeout"
    assert "kms_timeout" in proc.stdout
    assert elapsed < 20, f"the caller was held {elapsed:.0f}s by a stuck modprobe"
    assert pending.exists()


def test_marker_from_a_previous_boot_skips_vc4(tmp_path):
    pending = tmp_path / "state/vc4-load-pending"
    pending.parent.mkdir(parents=True)
    pending.write_text("earlier\n", encoding="utf-8")
    called = tmp_path / "called"
    proc, _, _ = _run(tmp_path, f"touch '{_posix(called)}'")
    assert _state(proc) == "skipped"
    assert not called.exists(), "modprobe ran although the last load never returned"


def test_connector_appears_and_marker_is_cleared(tmp_path):
    body = (
        'mkdir -p "$DRM/card1-HDMI-A-1"; '
        'echo connected > "$DRM/card1-HDMI-A-1/status"'
    )
    proc, _, pending = _run(tmp_path, body)
    assert _state(proc) == "ready"
    assert not pending.exists()


def test_failed_modprobe_is_absent_not_timeout(tmp_path):
    proc, elapsed, pending = _run(tmp_path, "exit 1", wait=10)
    assert _state(proc) == "absent"
    assert "exited 1" in proc.stdout
    assert elapsed < 8
    assert not pending.exists()


def test_loaded_without_connector_clears_the_marker(tmp_path):
    proc, elapsed, pending = _run(tmp_path, "exit 0", wait=20, settle=2)
    assert _state(proc) == "absent"
    assert "next boot skips vc4" not in proc.stdout
    assert "devices_deferred" in proc.stdout
    assert "vc4 components" in proc.stdout
    assert elapsed < 12
    assert not pending.exists()


def test_hdmi_ddc_driver_is_loaded_before_vc4(tmp_path):
    proc, _, _ = _run(tmp_path, "exit 0")
    calls = (tmp_path / "modprobe-calls").read_text(encoding="utf-8").split()
    assert calls == ["i2c_brcmstb", "snd_soc_hdmi_codec", "vc4"], proc.stdout


def test_existing_connector_needs_no_modprobe(tmp_path):
    drm = tmp_path / "sys/class/drm/card1-HDMI-A-1"
    drm.mkdir(parents=True)
    (drm / "status").write_text("connected\n", encoding="ascii")
    called = tmp_path / "called"
    proc, _, _ = _run(tmp_path, f"touch '{_posix(called)}'")
    assert _state(proc) == "present"
    assert not called.exists()
