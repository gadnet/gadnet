from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKUP_SH = REPO_ROOT / "router" / "scripts" / "maintenance" / "gadnet-backup.sh"
LOG_SYNC_SH = REPO_ROOT / "router" / "scripts" / "maintenance" / "gadnet-log-sync.sh"


def test_gadnet_backup_has_mountpoint_verification() -> None:
    text = BACKUP_SH.read_text(encoding="utf-8")
    assert 'if ! mountpoint -q "$media"; then' in text
    assert "continue" in text


def test_gadnet_backup_has_wsl_support() -> None:
    text = BACKUP_SH.read_text(encoding="utf-8")
    assert "/mnt/d" in text


def test_gadnet_backup_has_rw_remount_logic() -> None:
    text = BACKUP_SH.read_text(encoding="utf-8")
    assert "fat-rw-window.sh" in text
    assert "fat_rw_begin" in text


def test_gadnet_backup_has_auto_mount_fallback() -> None:
    text = BACKUP_SH.read_text(encoding="utf-8")
    assert (
        "mount -t vfat -o ro,noatime,uid=0,gid=0,fmask=0177,dmask=0077 "
        '"$default_dev" "$default_sd"'
    ) in text
    assert (
        'mount -t vfat -o rw,noatime "$default_dev" "$default_sd"' not in text
    ), "the fallback must not mount the FAT boot media rw"


def test_gadnet_backup_never_copies_the_ca_passphrase() -> None:
    text = BACKUP_SH.read_text(encoding="utf-8")
    assert "strip_ca_passphrase()" in text
    assert text.count("strip_ca_passphrase ") >= 2, (
        "the CA tree is synced to config/gadnet/ca AND keys/ca - "
        "leaving either behind re-opens PKI-MED-11"
    )


def test_gadnet_log_sync_has_matching_robust_logic() -> None:
    text = LOG_SYNC_SH.read_text(encoding="utf-8")
    assert "detect_log_dest()" in text
    assert 'mountpoint -q "$media"' in text
    assert "fat-rw-window.sh" in text
    assert "fat_rw_begin" in text
    assert "/mnt/d" in text
