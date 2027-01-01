from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_LIB = _REPO_ROOT / "scripts" / "lib"
_INITD = _REPO_ROOT / "router" / "system" / "init.d"
_MAINT = _REPO_ROOT / "router" / "scripts" / "maintenance"
_BUILD = _REPO_ROOT / "image" / "build-lib"
_SECURITY = _REPO_ROOT / "scripts" / "security"

_FAT_ATOMIC = _LIB / "fat-atomic.sh"
_WRAPPER = _LIB / "lbu-commit-wrapper.sh"
_MOUNT_BOOT = _INITD / "mount-boot-media"
_OVERLAY_CHECK = _INITD / "overlay-check"
_LOG_SYNC = _MAINT / "gadnet-log-sync.sh"
_RPI_CONFIG = _BUILD / "rpi-configuration.sh"

_FAT_RW_WINDOW = _LIB / "fat-rw-window.sh"
_BREADCRUMB = _LIB / "boot-breadcrumb.sh"
_GADNET_PRIV = _SECURITY / "gadnet-priv.sh"
_BACKUP = _MAINT / "gadnet-backup.sh"
_RW_WATCHDOG = _MAINT / "gadnet-fat-rw-watchdog.sh"
_LBU_REVERT = _MAINT / "gadnet-lbu-revert.sh"
_SYSTEM_CONF = _REPO_ROOT / "config" / "system.conf"
_FINALIZATION = (
    _REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "lbu" / "finalization.sh"
)
_ALPINE_PKGS = _BUILD / "alpine-packages.sh"


def _read(path: Path) -> str:
    assert path.is_file(), f"expected file missing: {path}"
    return path.read_text(encoding="utf-8", errors="replace")


class TestFatAtomicHelper:
    def test_helper_exists_and_defines_primitives(self):
        text = _read(_FAT_ATOMIC)
        for fn in (
            "fat_sync()",
            "fat_verify_targz()",
            "fat_atomic_install()",
            "fat_atomic_write()",
        ):
            assert fn in text, f"fat-atomic.sh must define {fn}"

    def test_atomic_install_stages_then_renames_then_syncs(self):
        text = _read(_FAT_ATOMIC)
        assert ".tmp.$$" in text, "atomic install must stage to a temp file"
        assert "mv -f" in text, "atomic install must rename into place"
        assert "fat_sync" in text, "atomic install must flush after rename"

    def test_verify_targz_checks_gzip_and_tar(self):
        text = _read(_FAT_ATOMIC)
        assert "gzip -t" in text, "integrity check must verify the gzip stream"
        assert "tar -tzf" in text, "integrity check must verify the tar listing"

    def test_no_crlf(self):
        assert "\r" not in _FAT_ATOMIC.read_text(encoding="utf-8", errors="replace")


class TestLbuCommitWrapper:
    def test_sources_fat_atomic(self):
        text = _read(_WRAPPER)
        assert "fat-atomic.sh" in text, "wrapper must source the atomic helper"

    def test_verifies_live_overlay_after_commit(self):
        text = _read(_WRAPPER)
        assert "verify_and_protect_live_overlay" in text
        assert "LBU_APKOVL_PREV_SUFFIX" in text

    def test_backup_sync_uses_atomic_install_not_bare_cp(self):
        text = _read(_WRAPPER)
        assert (
            "fat_atomic_install" in text
        ), "backup sync/rotation must go through the atomic helper"

    def test_retires_obsolete_integrity_sidecar(self):
        text = _read(_WRAPPER)
        assert (
            "LBU_APKOVL_INTEGRITY_SUFFIX" in text
        ), "the suffix must stay defined so old sidecars can still be cleaned up"
        assert (
            'rm -f "$_vpl_integ"' in text
        ), "a sidecar left by a pre-PC-09-03 build must be removed"
        assert (
            'fat_atomic_write "$_vpl_integ"' not in text
        ), "the obsolete integrity sidecar must no longer be written"

    def test_overlay_protection_not_gated_on_backup_media(self):
        text = _read(_WRAPPER)
        assert (
            'if [ "$1" = "commit" ] && [ -n "$BACKUP_MEDIA" ]; then' not in text
        ), "post-commit overlay protection must not be gated on backup media"
        assert 'if [ "$1" = "commit" ]; then' in text
        assert 'if [ -z "$BACKUP_MEDIA" ]; then' in text

    def test_boot_medium_is_not_rejected_for_being_read_only(self):
        text = _read(_WRAPPER)
        assert "is_fat_boot_media" in text, (
            "verify_media_accessible must special-case the boot medium "
            "instead of write-probing a deliberately read-only mount"
        )
        assert "refusing it as backup media" in text

    def test_skipped_backup_is_not_reported_as_success(self):
        text = _read(_WRAPPER)
        assert "BACKUP_SKIPPED" in text
        assert "completed WITH WARNINGS" in text


class TestMountBootMedia:
    def test_preventive_fsck_before_mount(self):
        text = _read(_MOUNT_BOOT)
        assert (
            "preventive fsck" in text.lower()
        ), "mount-boot-media must run fsck.vfat preventively on every boot"
        assert "fsck.vfat -a" in text

    def test_vfat_mounted_with_dirsync(self):
        text = _read(_MOUNT_BOOT)
        assert "dirsync" in text, (
            "FAT must be mounted with dirsync so allocation-table updates are "
            "synchronous (power-cut corruption resistance)"
        )

    def test_no_crlf(self):
        assert "\r" not in _MOUNT_BOOT.read_text(encoding="utf-8", errors="replace")


class TestOverlayCheck:
    def test_defines_and_calls_live_overlay_heal(self):
        text = _read(_OVERLAY_CHECK)
        assert "heal_live_overlay_on_fat()" in text, "heal function must exist"
        invocations = text.count("heal_live_overlay_on_fat")
        assert invocations >= 2, "heal function must be defined AND called"

    def test_sources_fat_atomic(self):
        text = _read(_OVERLAY_CHECK)
        assert "fat-atomic.sh" in text

    def test_sig_enforce_default_stays_warn(self):
        text = _read(_OVERLAY_CHECK)
        assert "OVERLAY_SIG_ENFORCE:=warn" in text, (
            "OVERLAY_SIG_ENFORCE default must stay 'warn' — strict bricks a "
            "boot whose signature sidecar was lost to FAT corruption"
        )

    def test_heal_runs_before_signature_check(self):
        text = _read(_OVERLAY_CHECK)
        heal_at = text.find("heal_live_overlay_on_fat || true")
        sig_at = text.find("if ! verify_apkovl_signature")
        assert heal_at != -1 and sig_at != -1
        assert heal_at < sig_at, "heal must run before the signature gate"


class TestLogSync:
    def test_has_final_sync_barrier(self):
        text = _read(_LOG_SYNC)
        body_before_exit = text.rsplit("exit 0", 1)[0]
        assert (
            "sync" in body_before_exit.split("Cleanup old rotated logs")[-1]
        ), "log-sync must flush the FAT before returning"


class TestCmdlineConsole:
    def test_cmdline_has_tty1_console(self):
        text = _read(_RPI_CONFIG)
        tty1_lines = [
            ln for ln in text.splitlines() if "console=tty1" in ln and "cgroup" in ln
        ]
        assert len(tty1_lines) >= 2, (
            "both cmdline.txt variants must include console=tty1 so a failed "
            "boot is visible on HDMI instead of a black screen"
        )

    def test_serial_console_still_present(self):
        text = _read(_RPI_CONFIG)
        assert (
            "console=serial0,115200" in text
        ), "serial console must remain (kept as primary /dev/console)"


class TestFatRwWindowHelper:
    def test_helper_exists_and_defines_api(self):
        text = _read(_FAT_RW_WINDOW)
        for fn in (
            "fat_rw_begin()",
            "fat_rw_end()",
            "with_fat_rw()",
            "fat_rw_force_ro_if_leaked()",
        ):
            assert fn in text, f"fat-rw-window.sh must define {fn}"

    def test_remounts_rw_then_ro(self):
        text = _read(_FAT_RW_WINDOW)
        assert "remount,rw" in text, "begin must remount the media rw"
        assert "remount,ro" in text, "end must remount the media ro"

    def test_reads_mount_from_config(self):
        text = _read(_FAT_RW_WINDOW)
        assert "FAT_BOOT_MOUNT" in text
        assert "FAT_RW_LOCKDIR" in text
        assert "FAT_RW_WINDOW_MAX_SEC" in text

    def test_uses_mkdir_mutex_and_syncs_before_ro(self):
        text = _read(_FAT_RW_WINDOW)
        assert (
            'mkdir "$_FRW_MUTEX"' in text
        ), "must use an mkdir mutex (BusyBox lacks flock)"
        assert "sync 2>/dev/null" in text

    def test_force_ro_checks_pid_liveness(self):
        text = _read(_FAT_RW_WINDOW)
        assert "kill -0" in text, "force-ro must check owner-PID liveness"
        assert "FAT_RW_WINDOW_MAX_SEC" in text, "force-ro must honour the age threshold"

    def test_monotonic_clock(self):
        text = _read(_FAT_RW_WINDOW)
        assert "/proc/uptime" in text

    def test_no_crlf(self):
        assert "\r" not in _FAT_RW_WINDOW.read_text(encoding="utf-8", errors="replace")


class TestFatRwWindowConf:
    def test_system_conf_defines_knobs(self):
        text = _read(_SYSTEM_CONF)
        assert 'export FAT_BOOT_MOUNT="/media/mmcblk0p1"' in text
        assert "export FAT_RW_LOCKDIR=" in text
        assert "export FAT_RW_WINDOW_MAX_SEC=" in text


class TestMountBootMediaDefaultsRo:
    def test_vfat_mounted_ro_by_default(self):
        text = _read(_MOUNT_BOOT)
        assert '_mbm_opts="ro,noatime,${BOOT_MEDIA_VFAT_PERM_OPTS}"' in text, (
            "the FAT boot media must mount ro by default; rw is opened per-write "
            "via fat-rw-window.sh"
        )

    def test_already_mounted_not_forced_rw(self):
        code = "\n".join(
            line
            for line in _read(_MOUNT_BOOT).splitlines()
            if not line.lstrip().startswith("#")
        )
        assert "remount,rw" not in code, (
            "mount-boot-media must not force the media rw; it stays ro until a "
            "writer opens a window"
        )


class TestWritersWrapRwWindow:

    def test_lbu_commit_wrapper_wraps_backup_writes(self):
        text = _read(_WRAPPER)
        assert "fat-rw-window.sh" in text
        assert "fat_rw_begin" in text and "fat_rw_end" in text
        assert "trap" in text, "wrapper must restore ro on exit via a trap"

    def test_breadcrumb_opens_window(self):
        text = _read(_BREADCRUMB)
        assert "fat-rw-window.sh" in text
        assert "with_fat_rw" in text

    def test_log_sync_opens_window(self):
        text = _read(_LOG_SYNC)
        assert "fat-rw-window.sh" in text
        assert "fat_rw_begin" in text
        assert "trap" in text

    def test_overlay_check_wraps_counter_and_heal(self):
        text = _read(_OVERLAY_CHECK)
        assert "fat-rw-window.sh" in text
        assert "fat_rw_begin" in text and "fat_rw_end" in text

    def test_gadnet_priv_wraps_manual_copy(self):
        text = _read(_GADNET_PRIV)
        assert "fat-rw-window.sh" in text
        assert "fat_rw_begin" in text and "fat_rw_end" in text


class TestGadnetBackupRestoresRo:

    def test_sources_helper_and_traps_exit(self):
        text = _read(_BACKUP)
        assert "fat-rw-window.sh" in text
        assert "_open_fat_backup_window" in text
        assert (
            "trap" in text and "EXIT" in text
        ), "backup must restore ro on every exit path (success, error, signal)"

    def test_no_adhoc_remount_left(self):
        text = _read(_BACKUP)
        assert "remount,rw" not in text, (
            "gadnet-backup must not remount rw ad-hoc; it opens a refcounted "
            "window via fat-rw-window.sh instead"
        )

    def test_window_opened_in_ensure_destination(self):
        text = _read(_BACKUP)
        win_at = text.find("_open_fat_backup_window")
        ens_at = text.find("ensure_backup_destination() {")
        assert win_at != -1 and ens_at != -1


class TestRwWindowWatchdog:
    def test_watchdog_script_reclaims_leaked_window(self):
        text = _read(_RW_WATCHDOG)
        assert "fat_rw_force_ro_if_leaked" in text
        assert "fat-rw-window.sh" in text

    def test_watchdog_wired_to_cron(self):
        text = _read(_FINALIZATION)
        assert (
            "gadnet-fat-rw-watchdog.sh" in text
        ), "the leaked-window watchdog must be installed and cron-scheduled"
        assert "* * * * * /usr/local/sbin/gadnet-fat-rw-watchdog.sh" in text

    def test_no_crlf(self):
        assert "\r" not in _RW_WATCHDOG.read_text(encoding="utf-8", errors="replace")

    @pytest.mark.skipif(
        os.name == "nt" or shutil.which("sh") is None, reason="POSIX shell required"
    )
    @pytest.mark.parametrize(
        ("opened", "live", "remount_rc", "outcome"),
        [
            (None, False, 0, "idle"),
            ("550", False, 0, "window_recent"),
            ("100", True, 0, "writer_active"),
            ("100", False, 0, "closed"),
            ("100", False, 1, "retry"),
            ("bad", False, 0, "unavailable"),
        ],
    )
    def test_watchdog_records_only_observed_outcomes(
        self, tmp_path, opened, live, remount_rc, outcome
    ):
        library = tmp_path / "scripts/lib/fat-rw-window.sh"
        library.parent.mkdir(parents=True)
        library.write_text(
            _read(_FAT_RW_WINDOW)
            + "\n_frw_now() { echo 600; }\n"
            + "fat_rw_degraded() { return 1; }\n"
            + f'_frw_remount_ro() {{ touch "$GADNET_HOME/remount-attempted"; return {remount_rc}; }}\n'
        )
        lockdir = tmp_path / "lock"
        lockdir.mkdir()
        if opened is not None:
            (lockdir / "opened_at").write_text(f"{opened}\n")
        if live:
            (lockdir / "owners").write_text(f"{os.getpid()}\n")
        if opened == "100":
            (lockdir / "count").write_text("1\n")
        state = tmp_path / "watchdog"
        subprocess.run(
            ["sh", str(_RW_WATCHDOG)],
            env=dict(
                os.environ,
                GADNET_HOME=str(tmp_path),
                FAT_RW_LOCKDIR=str(lockdir),
                FAT_RW_WATCHDOG_STATUS_DIR=str(state),
            ),
            check=True,
            capture_output=True,
            timeout=10,
        )
        version, stamp, recorded, degraded = (state / "status").read_text().split()
        assert (version, recorded, degraded) == ("1", outcome, "no")
        assert int(stamp) > 0
        assert (tmp_path / "remount-attempted").exists() is (
            outcome in {"closed", "retry"}
        )
        if outcome == "closed":
            assert not (lockdir / "opened_at").exists()
        elif outcome == "retry":
            assert (lockdir / "opened_at").read_text() == "100\n"


class TestLbuBackupLimit:
    def test_system_conf_keeps_generations(self):
        text = _read(_SYSTEM_CONF)
        assert "export LBU_BACKUP_LIMIT=" in text
        import re

        m = re.search(r'export LBU_BACKUP_LIMIT="(\d+)"', text)
        assert m and int(m.group(1)) >= 2

    def test_finalization_writes_backup_limit_to_lbu_conf(self):
        text = _read(_FINALIZATION)
        assert "BACKUP_LIMIT=${LBU_BACKUP_LIMIT" in text

    def test_revert_helper_uses_official_lbu_path(self):
        text = _read(_LBU_REVERT)
        assert "lbu list-backup" in text
        assert "lbu revert" in text

    def test_revert_helper_installed(self):
        text = _read(_FINALIZATION)
        assert "gadnet-lbu-revert.sh" in text


class TestRootFsckTooling:
    def test_e2fsprogs_explicit_for_root_fsck(self):
        text = _read(_ALPINE_PKGS)
        assert "e2fsprogs \\" in text, "base e2fsprogs must be installed explicitly"

    def test_cmdline_repairs_root(self):
        text = _read(_RPI_CONFIG)
        assert "fsck.repair=yes" in text

    def test_root_fstab_passno_one(self):
        text = _read(_RPI_CONFIG)
        ext4_root = [
            ln
            for ln in text.splitlines()
            if "ext4" in ln and ln.rstrip().endswith("0 1")
        ]
        assert ext4_root, "root ext4 fstab entry must end with dump=0 passno=1"


class TestNoCrlfNewScripts:
    @pytest.mark.parametrize(
        "path",
        [_FAT_RW_WINDOW, _BREADCRUMB, _RW_WATCHDOG, _LBU_REVERT],
    )
    def test_no_crlf(self, path):
        assert "\r" not in path.read_text(encoding="utf-8", errors="replace")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
