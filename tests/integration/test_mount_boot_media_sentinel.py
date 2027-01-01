from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MOUNT_BOOT_MEDIA = REPO_ROOT / "router" / "system" / "init.d" / "mount-boot-media"
DHCP_DNS = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "network" / "dhcp-dns.sh"
)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_mount_boot_media_writes_sentinel_when_no_devices_found() -> None:
    text = _read(MOUNT_BOOT_MEDIA)
    assert "touch /run/gadnet-boot-media-missing" in text


def test_mount_boot_media_logs_to_syslog_on_no_device() -> None:
    text = _read(MOUNT_BOOT_MEDIA)
    assert (
        "logger -t mount-boot-media -p daemon.err" in text
    ), "mount-boot-media must logger -p daemon.err so the failure reaches syslog"


def test_mount_boot_media_surfaces_to_kmsg_and_console() -> None:
    text = _read(MOUNT_BOOT_MEDIA)
    assert "boot media MISSING" in text
    assert "> /dev/kmsg" in text
    assert "/dev/console" in text
    assert "/dev/ttyAMA0" in text


def test_mount_boot_media_still_eends_zero() -> None:
    text = _read(MOUNT_BOOT_MEDIA)
    assert "        eend 0\n        return 0" in text


def test_dhcp_dns_snapshots_dmesg_before_configure_unbound() -> None:
    text = _read(DHCP_DNS)
    assert "_phase9_dmesg_snapshot()" in text
    assert '_phase9_dmesg_snapshot "configure_unbound"' in text


def test_dhcp_dns_snapshots_dmesg_before_configure_dhcp_dns() -> None:
    text = _read(DHCP_DNS)
    assert '_phase9_dmesg_snapshot "configure_dhcp_dns"' in text


def test_dhcp_dns_snapshot_path_includes_phase_marker() -> None:
    text = _read(DHCP_DNS)
    assert "/var/log/gadnet/dmesg-phase9-pre-" in text


def test_dhcp_dns_snapshot_tries_human_readable_then_falls_back() -> None:
    text = _read(DHCP_DNS)
    assert "dmesg -T --color=never" in text
    assert "dmesg -T 2>/dev/null" in text
    assert "dmesg 2>/dev/null" in text
