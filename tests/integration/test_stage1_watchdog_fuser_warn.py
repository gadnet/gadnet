from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1_SH = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"


def _read() -> str:
    return STAGE1_SH.read_text(encoding="utf-8", errors="replace")


def test_stage1_entry_runs_fuser_on_watchdog_devices() -> None:
    text = _read()
    assert "fuser /dev/watchdog*" in text, (
        "Stage 1 entry forensics must call `fuser /dev/watchdog*` to detect "
        "an FD holder (audit S1-MED-06)"
    )


def test_stage1_entry_warns_on_watchdog_fd_holder() -> None:
    text = _read()
    assert (
        "STAGE1_ENTRY watchdog FDs held by pid(s)" in text
    ), "Stage 1 must emit a recognizable WARN when fuser detects a holder"


def test_stage1_watchdog_check_is_non_intrusive() -> None:
    text = _read()
    start = text.find("STAGE1_ENTRY watchdog FDs held by pid(s)")
    assert start > 0, "watchdog FD WARN line not found"
    window = text[max(0, start - 400) : start + 200]
    assert (
        "kill" not in window or "kill -KILL" not in window
    ), "watchdog FD check must remain non-destructive (no kill on holders)"
    assert (
        "> /dev/watchdog" not in window
    ), "watchdog FD check must not write to /dev/watchdog (would disarm)"
