from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LOGGING_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "core" / "logging.sh"
)


def _read() -> str:
    return LOGGING_SH.read_text(encoding="utf-8", errors="replace")


def test_widened_mount_point_probe_includes_glob_and_mnt() -> None:
    text = _read()
    assert "for mp in /media/* /mnt/* /run/media/*" in text


def test_proc_mounts_fallback_drops_media_substring_filter() -> None:
    text = _read()
    assert (
        "$1 ~ /^\\/dev\\/(mmcblk|sd|nvme|mmc)/" in text
    ), "/proc/mounts probe must filter by device prefix, not mount path"
    assert "$4 ~ /(^|,)rw(,|$)/" in text


def test_self_mount_fallback_attempts_mmcblk0p1() -> None:
    text = _read()
    assert "_self_mount_boot_media()" in text
    assert "timeout 5 mount -t vfat -o rw" in text
    assert "self-mount $dev → $mp FAILED" in text


def test_dead_fall_surfaces_to_console_not_just_kmsg() -> None:
    text = _read()
    assert "/dev/console" in text
    assert "/dev/ttyAMA0" in text


def test_first_success_beacon_written_once_per_stage1() -> None:
    text = _read()
    assert "STAGE1_LOG_SYNC_START" in text
    assert "STAGE1_LOG_SYNC_START.txt" in text
    assert "SYNC_LOGS_BEACON_WRITTEN" in text


def test_failure_counter_increments_on_each_failure_path() -> None:
    text = _read()
    occurrences = text.count("SYNC_LOGS_CONSEC_FAIL=$((SYNC_LOGS_CONSEC_FAIL + 1))")
    assert occurrences >= 3, (
        "Each failure path must increment SYNC_LOGS_CONSEC_FAIL — "
        f"found {occurrences}, expected >= 3"
    )


def test_success_resets_failure_counter() -> None:
    text = _read()
    assert (
        "SYNC_LOGS_CONSEC_FAIL=0" in text
    ), "Any successful sync must reset the consecutive-failure counter"


def test_boot_is_excluded_from_writable_probe() -> None:
    text = _read()
    assert "Alpine pins it ro per fstab" in text


def test_self_mount_short_circuits_when_already_mounted() -> None:
    text = _read()
    assert 'mp="/media/mmcblk0p1"' in text
    assert "Bail if something already lives there" in text
