from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INITD_FIRST_BOOT = REPO_ROOT / "router" / "system" / "init.d" / "first-boot"


def _read() -> str:
    return INITD_FIRST_BOOT.read_text(encoding="utf-8", errors="replace")


def test_timeout_seconds_raised_to_at_least_1200() -> None:
    text = _read()
    import re

    m = re.search(r"^timeout_seconds=(\d+)\s*$", text, re.MULTILINE)
    assert m is not None, "timeout_seconds=<n> assignment must remain present"
    value = int(m.group(1))
    assert value >= 1200, (
        f"timeout_seconds must be >= 1200 (was: {value}). 600 was dead code "
        "and too aggressive for cold boots."
    )


def test_timeout_is_actually_wired_up_via_timeout_command() -> None:
    text = _read()
    assert (
        '"$_timeout_bin" $_preserve "${timeout_seconds}" /bin/bash "$stage1_script"'
        in text
    ), "Stage 1 invocation must be wrapped by timeout(1) consuming timeout_seconds"


def test_timeout_preserve_status_when_supported() -> None:
    text = _read()
    assert "--preserve-status" in text


def test_sd_exit_beacon_writes_pending_after_stage1_returns() -> None:
    text = _read()
    assert "stage1-exit-pending.txt" in text
    assert "stage1_exit_code=$result" in text
    assert "stage1_wall_seconds=$_wall" in text


def test_sd_exit_beacon_rotates_pending_to_prior_on_re_entry() -> None:
    text = _read()
    assert "stage1-exit-prior-boot.txt" in text
    assert (
        'mv -f "$_sd_logs/stage1-exit-pending.txt" "$_sd_logs/stage1-exit-prior-boot.txt"'
        in text
    )


def test_sd_exit_beacon_classifies_known_exit_codes() -> None:
    text = _read()
    for verdict in (
        "verdict=clean_exit",
        "verdict=wall_clock_ceiling_hit",
        "verdict=SIGKILL_likely_watchdog_or_oom",
        "verdict=SIGTERM",
    ):
        assert verdict in text, f"missing verdict tag: {verdict!r}"


def test_sd_exit_beacon_probes_writable_mount() -> None:
    text = _read()
    assert "_gadnet_sd_logs_dir()" in text
    assert "mountpoint -q" in text
    assert '[ -w "$_mp" ]' in text
