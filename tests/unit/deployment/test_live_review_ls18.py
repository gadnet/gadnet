from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_LIB = _ROOT / "scripts" / "lib"
_BOOT_MEDIA = _LIB / "boot-media.sh"
_PRIV = _LIB / "privileged-tree.sh"
PERM = "uid=0,gid=0,fmask=0177,dmask=0077"


def _find_sh() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/sh.exe", "Git/usr/bin/sh.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("sh")


SH = _find_sh()


def _sh(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    full_env = dict(os.environ)
    full_env.update(env or {})
    return subprocess.run(
        [str(SH), "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=full_env,
    )


needs_sh = pytest.mark.skipif(SH is None, reason="no POSIX sh")

FSTAB = (
    "# comment /boot vfat defaults 0 2\n"
    "UUID=aaaa  /      ext4  defaults,noatime,errors=remount-ro  0 1\n"
    "UUID=bbbb  /boot  vfat  defaults,noatime,ro                 0 2\n"
    "tmpfs              /tmp   tmpfs nosuid,nodev,size=512M               0 0\n"
)


@needs_sh
def test_fstab_harden_adds_root_only_options_once(tmp_path: Path) -> None:
    fstab = tmp_path / "fstab"
    fstab.write_bytes(FSTAB.encode())
    script = (
        f'. "{_BOOT_MEDIA.as_posix()}"; boot_media_fstab_harden "{fstab.as_posix()}"'
    )
    first = _sh(script)
    assert first.returncode == 0, first.stderr
    lines = fstab.read_text(encoding="utf-8").splitlines()
    boot = [
        line for line in lines if " /boot " in f" {line} " and not line.startswith("#")
    ]
    assert boot == [f"UUID=bbbb  /boot  vfat  defaults,noatime,ro,{PERM}  0  2"]
    assert lines[0] == FSTAB.splitlines()[0]
    assert lines[1] == FSTAB.splitlines()[1]
    assert lines[3] == FSTAB.splitlines()[3]

    after_first = fstab.read_bytes()
    second = _sh(script)
    assert second.returncode == 0, second.stderr
    assert fstab.read_bytes() == after_first


@needs_sh
def test_fstab_harden_leaves_an_existing_fmask_alone(tmp_path: Path) -> None:
    fstab = tmp_path / "fstab"
    own = "UUID=bbbb  /boot  vfat  ro,fmask=0133,dmask=0022  0 2\n"
    fstab.write_bytes(own.encode())
    result = _sh(
        f'. "{_BOOT_MEDIA.as_posix()}"; boot_media_fstab_harden "{fstab.as_posix()}"'
    )
    assert result.returncode == 0, result.stderr
    assert fstab.read_text(encoding="utf-8") == own


def test_every_boot_mount_site_uses_the_same_options() -> None:
    lib = _BOOT_MEDIA.read_text(encoding="utf-8")
    assert f'BOOT_MEDIA_VFAT_PERM_OPTS="{PERM}"' in lib
    sites = {
        "router/system/init.d/mount-boot-media": 1,
        "router/system/init.d/overlay-check": 2,
        "router/scripts/maintenance/gadnet-backup.sh": 1,
        "router/scripts/maintenance/gadnet-log-sync.sh": 1,
        "image/build-lib/rpi-configuration.sh": 2,
    }
    for rel, count in sites.items():
        assert (_ROOT / rel).read_text(encoding="utf-8").count(PERM) >= count, rel


_VFAT_STUBS = r"""
umount() {
    grep -qx "$1" "$STUB/busy" 2>/dev/null && return 1
    awk -v mp="$1" '$2 != mp' "$_BM_PROC_MOUNTS" > "$STUB/m.tmp"
    cat "$STUB/m.tmp" > "$_BM_PROC_MOUNTS"
}
mount() {
    opts=$4; dev=$5; mp=$6
    held=$(awk -v d="$dev" '$1 == d { print $4; exit }' "$_BM_PROC_MOUNTS")
    [ -n "$held" ] && opts=$held
    echo "$dev $mp vfat $opts 0 0" >> "$_BM_PROC_MOUNTS"
}
pgrep() { return 1; }
"""

_OLD_MOUNTS = (
    "/dev/mmcblk0p2 / ext4 rw,noatime 0 0\n"
    "/dev/mmcblk0p1 /media/mmcblk0p1 vfat ro,noatime,fmask=0022,dmask=0022 0 0\n"
    "/dev/mmcblk0p1 /boot vfat ro,noatime,fmask=0022,dmask=0022 0 0\n"
)


def _remount(tmp_path: Path, busy: str = "") -> tuple[int, str]:
    home = tmp_path / "home"
    (home / "scripts" / "lib").mkdir(parents=True)
    (home / "scripts" / "lib" / "fat-rw-window.sh").write_text(
        f'_FRW_COUNT="{tmp_path.as_posix()}/count"\n'
        "_frw_lock() { :; }\n_frw_unlock() { :; }\n",
        encoding="utf-8",
        newline="\n",
    )
    mounts = tmp_path / "mounts"
    mounts.write_text(_OLD_MOUNTS, encoding="utf-8", newline="\n")
    (tmp_path / "busy").write_text(busy, encoding="utf-8", newline="\n")
    r = _sh(
        _VFAT_STUBS
        + f'. "{_BOOT_MEDIA.as_posix()}"\n'
        + "boot_media_remount_private; echo rc=$?\n",
        env={
            "STUB": tmp_path.as_posix(),
            "_BM_PROC_MOUNTS": mounts.as_posix(),
            "GADNET_HOME": home.as_posix(),
        },
    )
    rc = int(r.stdout.strip().rsplit("rc=", 1)[-1] or 99)
    return rc, mounts.read_text(encoding="utf-8")


@needs_sh
def test_live_remount_swaps_every_mount_of_the_shared_superblock(
    tmp_path: Path,
) -> None:
    rc, mounts = _remount(tmp_path)
    assert rc == 0
    vfat = [ln for ln in mounts.splitlines() if " vfat " in ln]
    assert len(vfat) == 2
    assert all("fmask=0177" in ln for ln in vfat), mounts
    assert {ln.split()[1] for ln in vfat} == {"/media/mmcblk0p1", "/boot"}


@needs_sh
def test_live_remount_puts_mounts_back_when_one_is_busy(tmp_path: Path) -> None:
    rc, mounts = _remount(tmp_path, busy="/boot\n")
    assert rc == 2
    vfat = [ln for ln in mounts.splitlines() if " vfat " in ln]
    assert {ln.split()[1] for ln in vfat} == {"/media/mmcblk0p1", "/boot"}
    assert not any("fmask=0177" in ln for ln in vfat)


def test_initd_sync_refreshes_both_fat_mounters() -> None:
    sync = (
        _ROOT / "scripts" / "deployment" / "sync-initd-from-gadnet-tree.sh"
    ).read_text(encoding="utf-8")
    line = next(ln for ln in sync.splitlines() if ln.startswith("SCRIPTS="))
    names = line.split("=", 1)[1].strip('"').split()
    assert {"mount-boot-media", "overlay-check"} <= set(names)


@needs_sh
def test_lbu_excludes_app_backups_idempotently(tmp_path: Path) -> None:
    lbu = tmp_path / "lbu.list"
    lbu.write_text("+var/lib/gadnet\n-opt/gadnet/venv\n")
    script = f'. "{_PRIV.as_posix()}"; ensure_lbu_excludes "{lbu.as_posix()}"'
    for _ in range(2):
        result = _sh(script)
        assert result.returncode == 0, result.stderr
    assert lbu.read_text(encoding="utf-8").splitlines() == [
        "+var/lib/gadnet",
        "-opt/gadnet/venv",
        "-var/lib/gadnet/backups",
        "-var/lib/gadnet/history",
    ]


def test_new_images_exclude_app_backups_from_lbu() -> None:
    for rel in (
        "image/build-lib/image-finalize.sh",
        "router/system/first-boot/lib/lbu/finalization.sh",
    ):
        text = (_ROOT / rel).read_text(encoding="utf-8")
        for line in ("-var/lib/gadnet/backups", "-var/lib/gadnet/history"):
            assert line in text, (rel, line)


@needs_sh
def test_refresh_root_copies_replaces_only_existing_differing_copies(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    hook_src = home / "scripts/deployment/lbu-hooks/99-verify-critical-files.sh"
    check_src = home / "scripts/deployment/validation/post-reboot-health-check.sh"
    for path, body in ((hook_src, "new hook\n"), (check_src, "new check\n")):
        path.parent.mkdir(parents=True)
        path.write_bytes(body.encode())
    prefix = tmp_path / "root"
    hook_dst = prefix / "etc/lbu/pre-package.d/99-verify-critical-files.sh"
    hook_dst.parent.mkdir(parents=True)
    hook_dst.write_bytes(b"old hook\n")
    result = _sh(
        f'. "{_PRIV.as_posix()}"; refresh_root_copies "{home.as_posix()}"',
        {"GADNET_ROOT_COPY_PREFIX": prefix.as_posix()},
    )
    assert result.returncode == 0, result.stderr
    assert hook_dst.read_bytes() == b"new hook\n"
    assert not (prefix / "usr/local/bin/gadnet-health-check").exists()


def test_restart_helper_runs_the_migrations() -> None:
    restart = (_ROOT / "router/scripts/service/gadnet-restart.sh").read_text(
        encoding="utf-8"
    )
    for call in (
        "ensure_lbu_excludes",
        "refresh_root_copies /opt/gadnet",
        "boot_media_fstab_harden /etc/fstab",
        "boot_media_remount_private",
    ):
        assert call in restart, call


def test_lbu_limit_default_migrates_from_the_old_value() -> None:
    conf = (_ROOT / "config/system.conf").read_text(encoding="utf-8")
    assert 'export LBU_MAX_OVERLAY_SIZE_MB="0"' in conf
    assert 'export LBU_MEDIA_MIN_FREE_MB="512"' in conf
    migrations = (
        (_LIB / "release-default-migrations.conf")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert "LBU_MAX_OVERLAY_SIZE_MB 400 0" in migrations
    assert "LBU_MAX_OVERLAY_SIZE_MB 1024 0" in migrations
    assert "LBU_WARN_OVERLAY_SIZE_MB 100 512" in migrations


@pytest.mark.parametrize(
    "rel",
    ["scripts/lib/lbu-commit-wrapper.sh", "scripts/security/gadnet-priv.sh"],
)
def test_lbu_fallbacks_honour_excludes_and_the_gate(rel: str) -> None:
    text = (_ROOT / rel).read_text(encoding="utf-8")
    assert "sed -n 's/^-//p' /etc/apk/protected_paths.d/lbu.list" in text
    assert '-X "$_lbu_excl"' in text
    assert "/etc/lbu/pre-package.d/*" in text
    assert "tar --ignore-failed-read -czf" not in text


@needs_sh
def test_health_check_waits_for_a_settling_bridge(tmp_path: Path) -> None:
    counter = tmp_path / "n"
    script = f"""
probe_iface_exists() {{ return 0; }}
probe_iface_up() {{
    n=$(cat "{counter.as_posix()}" 2>/dev/null || echo 0); n=$((n + 1))
    echo "$n" > "{counter.as_posix()}"; [ "$n" -ge 3 ]
}}
sleep() {{ :; }}
ip() {{ :; }}
success() {{ echo "OK $*"; }}
error() {{ echo "ERR $*"; }}
info() {{ :; }}
eval "$(sed -n '/^check_network_interface() {{/,/^}}/p' \
    "{(_ROOT / 'router/scripts/validation/post-reboot-health-check.sh').as_posix()}")"
HEALTH_IFACE_UP_WAIT_S=5 check_network_interface br-lan "LAN bridge"
"""
    result = _sh(script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK LAN bridge (br-lan) is UP" in result.stdout
    assert "ERR" not in result.stdout


@needs_sh
def test_health_check_still_reports_a_bridge_that_stays_down() -> None:
    script = f"""
probe_iface_exists() {{ return 0; }}
probe_iface_up() {{ return 1; }}
sleep() {{ :; }}
success() {{ echo "OK $*"; }}
error() {{ echo "ERR $*"; }}
eval "$(sed -n '/^check_network_interface() {{/,/^}}/p' \
    "{(_ROOT / 'router/scripts/validation/post-reboot-health-check.sh').as_posix()}")"
HEALTH_IFACE_UP_WAIT_S=3 check_network_interface br-lan "LAN bridge"
"""
    result = _sh(script)
    assert result.returncode == 1
    assert "ERR LAN bridge (br-lan) exists but is DOWN" in result.stdout


def test_backup_tolerates_vanished_files_and_skips_app_backups() -> None:
    text = (_ROOT / "router/scripts/maintenance/gadnet-backup.sh").read_text(
        encoding="utf-8"
    )
    assert '[ "$rsync_rc" -eq 24 ]' in text
    assert '[ -e "$src/$rel" ] || continue' in text
    assert "${BACKUP_DATA_EXCLUDE_DIRS-updates logs} backups" in text


def test_sd_log_path_is_none_when_the_card_is_not_usable(tmp_path: Path) -> None:
    from api.infrastructure.logging.logger_factory import SDCardFlushHandler

    usable = tmp_path / "logs"
    assert SDCardFlushHandler.sd_path_for(usable, "http_access.log") == str(
        usable / "http_access.log"
    )
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    assert SDCardFlushHandler.sd_path_for(blocker / "logs", "api.log") is None


def test_fat_log_writers_use_the_tolerant_path() -> None:
    for rel in (
        "router/api/infrastructure/middleware/access_log.py",
        "router/api/network/dns_filter/unbound_utils.py",
    ):
        text = (_ROOT / rel).read_text(encoding="utf-8")
        assert "SDCardFlushHandler.sd_path_for(" in text, rel
        assert "sd_log_dir.mkdir(" not in text, rel
