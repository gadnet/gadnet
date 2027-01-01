from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MOUNT_BM = REPO_ROOT / "router" / "system" / "init.d" / "mount-boot-media"
ALPINE_PACKAGES = REPO_ROOT / "image" / "build-lib" / "alpine-packages.sh"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_mount_boot_media_retry_helper_exists() -> None:
    text = _read(MOUNT_BM)
    assert (
        "_try_mount_mmcblk0p1_with_retries()" in text
    ), "mount-boot-media must define _try_mount_mmcblk0p1_with_retries()"


def test_retry_helper_has_at_least_10_attempts() -> None:
    text = _read(MOUNT_BM)
    assert "_max_attempts=10" in text, "retry helper must allow 10 attempts"


def test_retry_helper_runs_fsck_vfat_after_three_failures() -> None:
    text = _read(MOUNT_BM)
    assert 'fsck.vfat -a "$_rfv_dev"' in text, "_run_fsck_vfat must run fsck.vfat -a"
    assert '_run_fsck_vfat "$_device" || true' in text, (
        "retry helper must run fsck.vfat -a on the device after repeated "
        "vfat-mount failures (covers dirty FAT from SIGKILLed prior boot)"
    )
    assert (
        '_attempt" -ge 3' in text or '_attempt" -ge "3"' in text
    ), "fsck.vfat invocation must be gated by attempt >= 3"


def test_retry_helper_calls_partx_to_refresh_partition_table() -> None:
    text = _read(MOUNT_BM)
    assert (
        "partx -u /dev/mmcblk0" in text
    ), "retry helper must run partx -u to refresh kernel partition table view"


def test_mount_boot_media_uses_retry_helper_for_mmcblk0p1() -> None:
    text = _read(MOUNT_BM)
    assert (
        "if _try_mount_mmcblk0p1_with_retries; then" in text
    ), "start() must call _try_mount_mmcblk0p1_with_retries for the SD card path"


def test_mount_boot_media_fails_loud_when_mmcblk0p1_unmountable() -> None:
    text = _read(MOUNT_BM)
    assert "if [ -b /dev/mmcblk0p1 ]; then" in text and "eend 1" in text, (
        "mount-boot-media must `eend 1` when /dev/mmcblk0p1 is present but "
        "unmountable after retries+fsck (S1-CRIT-01-MOUNT observability fix)"
    )


def test_dosfstools_installed_in_apkovl() -> None:
    text = _read(ALPINE_PACKAGES)
    assert "dosfstools" in text, (
        "dosfstools must be installed via build-lib/alpine-packages.sh so "
        "fsck.vfat is available to mount-boot-media's recovery path"
    )
