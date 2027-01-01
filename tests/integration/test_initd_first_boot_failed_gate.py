from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INITD_FIRST_BOOT = REPO_ROOT / "router" / "system" / "init.d" / "first-boot"


def _read() -> str:
    return INITD_FIRST_BOOT.read_text(encoding="utf-8", errors="replace")


def test_preflight_reads_rootfs_flag() -> None:
    text = _read()
    assert (
        '_failed_flag_rootfs="/etc/gadnet/.stage1-failed"' in text
    ), "init.d/first-boot preflight must check /etc/gadnet/.stage1-failed"


def test_preflight_probes_sd_mount_points() -> None:
    text = _read()
    for mp in (
        "/media/mmcblk0p1",
        "/media/sda1",
        "/media/sdb1",
        "/run/media/mmcblk0p1",
    ):
        assert (
            mp in text
        ), f"preflight must probe {mp} for the SD-side .gadnet-stage1-failed flag"
    assert (
        ".gadnet-stage1-failed" in text
    ), "preflight must look for .gadnet-stage1-failed on SD probe points"


def test_preflight_recovery_banner_includes_operator_steps() -> None:
    text = _read()
    for marker in (
        "STAGE 1 RECOVERY MODE",
        "Power off the device",
        "Remove the SD card",
        "Delete /media/mmcblk0p1/.gadnet-stage1-failed",
        "Reinsert the SD and power on",
    ):
        assert marker in text, f"recovery banner missing line: {marker}"


def test_preflight_mirrors_banner_to_console_uart_kmsg() -> None:
    text = _read()
    assert "/dev/console" in text, "preflight must mirror banner to /dev/console"
    assert (
        "/dev/ttyAMA0" in text
    ), "preflight must mirror banner to /dev/ttyAMA0 (RPi5 UART)"
    assert "/dev/kmsg" in text, "preflight must announce on /dev/kmsg"


def test_preflight_returns_eend_1_on_gate_hit() -> None:
    text = _read()
    assert (
        "eend 1" in text
    ), "preflight must call eend 1 on gate hit so OpenRC marks the service failed"


def test_preflight_honors_bypass_escape_hatch() -> None:
    text = _read()
    assert "GADNET_BYPASS_STAGE1_FAILED_GATE" in text, (
        "preflight must check GADNET_BYPASS_STAGE1_FAILED_GATE env var as "
        "the dev escape hatch"
    )
    assert (
        "bypassing fail-loud gate" in text
    ), "preflight must log a recognizable WARN line when the bypass is honored"


def test_writer_triggers_on_nonzero_exit_without_completion() -> None:
    text = _read()
    assert '[ "$result" -ne 0 ] && [ ! -f /etc/gadnet/.stage1-completed ]' in text, (
        "writer block must trigger only when Stage 1 exited non-zero AND "
        ".stage1-completed is absent"
    )


def test_writer_mirrors_to_rootfs_and_sd() -> None:
    text = _read()
    assert "/etc/gadnet/.stage1-failed" in text
    assert (
        "${_sd_logs%/.gadnet-logs}" in text
    ), "writer must strip /.gadnet-logs to write the mirror at the FAT32 root"
    assert ".gadnet-stage1-failed" in text


def test_writer_body_includes_verdict_and_last_phase() -> None:
    text = _read()
    for field in ("exit_code=", "last_completed_phase=", "verdict=", "wall_seconds="):
        assert field in text, f"writer body missing field {field}"


def test_writer_brownout_fallback_to_kmsg() -> None:
    text = _read()
    assert (
        "FAIL-LOUD WRITE FAILED" in text
    ), "writer must announce both-writes-failed via /dev/kmsg (brownout fallback)"


def test_writer_armed_message_visible_on_eerror() -> None:
    text = _read()
    assert "FAIL-LOUD GATE ARMED" in text, (
        "writer must surface 'FAIL-LOUD GATE ARMED' on eerror so the "
        "operator sees the gate state in OpenRC output"
    )
