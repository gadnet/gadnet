from __future__ import annotations

import re
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_INITD = _REPO / "router" / "system" / "init.d"
_LIB = _REPO / "scripts" / "lib"

_BOOT_DISPLAY = _REPO / "router" / "system" / "first-boot" / "boot-display.py"
_MOUNT_BOOT = _INITD / "mount-boot-media"
_OVERLAY_CHECK = _INITD / "overlay-check"
_GADNET = _INITD / "gadnet"
_BOOT_PROGRESS = _INITD / "gadnet-boot-progress"
_WATCHDOG = _INITD / "gadnet-watchdog"
_BRIDGE = _INITD / "bridge-interfaces"
_NET_RECOVERY = _INITD / "gadnet-net-recovery"
_BREADCRUMB = _LIB / "boot-breadcrumb.sh"
_LOG_SYNC = _REPO / "router" / "scripts" / "maintenance" / "gadnet-log-sync.sh"
_INSTALL = _REPO / "image" / "build-lib" / "gadnet-install.sh"
_ALPINE_PKGS = _REPO / "image" / "build-lib" / "alpine-packages.sh"
_SERVICES_SH = (
    _REPO / "router" / "system" / "first-boot" / "lib" / "system" / "services.sh"
)
_SYSCONF = _REPO / "config" / "system.conf"


def _read(p: Path) -> str:
    assert p.is_file(), f"missing: {p}"
    return p.read_text(encoding="utf-8", errors="replace")


def _no_crlf(p: Path) -> None:
    assert b"\r" not in p.read_bytes(), f"CRLF in {p} (H1 would block init.d)"


class TestConsolePrintk:
    def test_boot_display_restores_printk_to_3_not_7(self):
        txt = _read(_BOOT_DISPLAY)
        assert 'write_text("3")' in txt, (
            "boot-display must restore printk to 3 (boot-time loglevel), so "
            "console=tty1 kernel messages don't flood the getty login"
        )
        assert (
            'write_text("7")' not in txt
        ), "printk must NOT be restored to 7 — that floods the tty1 login"


class TestFsckBounded:
    def test_fsck_runs_under_timeout_with_stdin_guard(self):
        txt = _read(_MOUNT_BOOT)
        assert "_run_fsck_vfat" in txt
        assert "timeout" in txt and "fsck.vfat" in txt
        assert (
            "</dev/null" in txt
        ), "fsck must read stdin from /dev/null (no blocking prompt)"

    def test_both_call_sites_use_the_bounded_helper(self):
        txt = _read(_MOUNT_BOOT)
        assert txt.count('_run_fsck_vfat "$_device"') >= 2, (
            "both the preventive and reactive fsck call sites must use the "
            "bounded helper, not a raw unbounded fsck.vfat"
        )

    def test_rc_start_timeout_backstop(self):
        assert "rc_start_timeout" in _read(_MOUNT_BOOT)

    def test_no_crlf(self):
        _no_crlf(_MOUNT_BOOT)


class TestBreadcrumbs:
    def test_breadcrumb_script_is_atomic(self):
        txt = _read(_BREADCRUMB)
        assert "boot-progress.txt" in txt
        assert (
            ".tmp." in txt and "mv -f" in txt and "sync" in txt
        ), "breadcrumb write must be atomic (temp -> sync -> rename -> sync)"
        assert "last_stage=" in txt

    @pytest.mark.parametrize(
        "script,stage",
        [
            (_MOUNT_BOOT, "mount-boot-media"),
            (_OVERLAY_CHECK, "overlay-check"),
            (_OVERLAY_CHECK, "overlay-loaded"),
            (_OVERLAY_CHECK, "overlay-degraded"),
            (_BRIDGE, "br-lan-up"),
            (_GADNET, "gadnet-start"),
            (_GADNET, "gadnet-started"),
            (_BOOT_PROGRESS, "system-ready"),
            (_BOOT_PROGRESS, "banner-diagnostic"),
            (_ALPINE_PKGS, "default-settled"),
            (_LOG_SYNC, "healthy"),
        ],
    )
    def test_breadcrumb_called_at_milestone(self, script, stage):
        assert f"boot-breadcrumb.sh {stage}" in _read(
            script
        ), f"{script.name} must drop the '{stage}' breadcrumb"

    def test_breadcrumb_cascades_beyond_fat(self):
        txt = _read(_BREADCRUMB)
        assert "/run/gadnet" in txt, "tmpfs breadcrumb leg missing"
        assert "/var/lib/gadnet" in txt, "ext4 breadcrumb leg missing"
        assert "NOT persisted to SD FAT" in txt, "FAT-failure console warning missing"
        assert "--kill-after" in txt, "breadcrumb sync must be bounded"


class TestWatchdog:
    def test_service_exists_and_feeds_watchdog(self):
        txt = _read(_WATCHDOG)
        assert "busybox watchdog" in txt
        assert "/dev/watchdog" in txt
        assert "WATCHDOG_ENABLED" in txt, "must honour the operator kill-switch"
        assert "stop()" in txt and "kill" in txt

    def test_registered_in_boot_runlevel(self):
        assert (
            'install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-watchdog" "gadnet-watchdog" "boot"'
            in _read(_INSTALL)
        ), "gadnet-watchdog must be installed into the boot runlevel"

    def test_no_crlf(self):
        _no_crlf(_WATCHDOG)


class TestBootAttemptCounter:
    def test_counter_increment_and_threshold_rollback(self):
        txt = _read(_OVERLAY_CHECK)
        assert ".full-boot-attempts" in txt
        assert "BOOT_ATTEMPT_RECOVERY_THRESHOLD" in txt
        assert "backup.apkovl.tar.gz" in txt and "fat_atomic_install" in txt
        assert "BOOT_LOOP_DETECTED" in txt

    def test_counter_cleared_only_on_healthy(self):
        txt = _read(_LOG_SYNC)
        assert (
            ".full-boot-attempts" in txt
        ), "the healthy log-sync must clear the failed-boot counter"


class TestSystemConfKnobs:
    @pytest.mark.parametrize(
        "knob",
        [
            "WATCHDOG_ENABLED",
            "WATCHDOG_TIMEOUT_SEC",
            "WATCHDOG_FEED_SEC",
            "BOOT_ATTEMPT_RECOVERY_THRESHOLD",
            "BOOT_ATTEMPT_ROLLBACK_THRESHOLD",
            "FSCK_VFAT_TIMEOUT_SEC",
            "OVERLAY_CHECK_IO_TIMEOUT_SEC",
            "OVERLAY_CHECK_EXTRACT_TIMEOUT_SEC",
            "CONSOLE_GUARD_TIMEOUT_SEC",
            "CONSOLE_GUARD_FIRSTBOOT_TIMEOUT_SEC",
            "BOOT_BANNER_SETTLE_TIMEOUT_SEC",
            "NET_RECOVERY_ATTEMPTS",
            "BRIDGE_START_HARD_TIMEOUT",
        ],
    )
    def test_knob_present(self, knob):
        assert f"export {knob}=" in _read(_SYSCONF), f"system.conf must define {knob}"


class TestConsoleAlwaysAvailable:

    def test_inittab_uses_once_wrapper_not_wait(self):
        txt = _read(_ALPINE_PKGS)
        assert "::once:/usr/local/sbin/gadnet-run-default" in txt
        assert "echo '::wait:/sbin/openrc default'" not in txt, (
            "the minimal inittab stub must emit ::once:gadnet-run-default, "
            "not the getty-blocking ::wait entry"
        )
        assert "sed -i -E 's|^::wait:/sbin/openrc default" in txt

    def test_console_guard_is_first_sysinit_entry(self):
        txt = _read(_ALPINE_PKGS)
        assert "::sysinit:/usr/local/sbin/gadnet-console-guard" in txt
        assert "sed -i '1i ::sysinit:/usr/local/sbin/gadnet-console-guard'" in txt

    def test_run_default_writes_settled_marker(self):
        txt = _read(_ALPINE_PKGS)
        assert ": > /run/gadnet/default-settled" in txt

    def test_console_guard_spawns_supervised_gettys(self):
        txt = _read(_ALPINE_PKGS)
        assert "setsid /sbin/getty 38400 tty1" in txt
        assert "setsid /sbin/getty -L 115200 ttyAMA0 vt100" in txt
        assert "pgrep -f" in txt, "guard must never double-spawn a getty on a tty"
        assert "CONSOLE_GUARD_FIRSTBOOT_TIMEOUT_SEC" in txt, (
            "factory Stage 1 legitimately holds the boot runlevel for many "
            "minutes — the guard needs the long first-boot deadline"
        )

    def test_no_crlf(self):
        _no_crlf(_ALPINE_PKGS)


class TestOverlayCheckBounded:

    def test_rc_start_timeout_present(self):
        assert "rc_start_timeout" in _read(_OVERLAY_CHECK)

    def test_bounded_helper_with_kill_after(self):
        txt = _read(_OVERLAY_CHECK)
        assert "_oc_bounded()" in txt
        assert "--kill-after" in txt

    def test_extraction_and_verification_are_bounded(self):
        txt = _read(_OVERLAY_CHECK)
        assert '_oc_bounded "$OVERLAY_CHECK_EXTRACT_TIMEOUT_SEC" tar -xzf' in txt
        assert "_oc_verify_targz()" in txt
        for line in txt.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if "tar -tzf" in stripped or "tar tzf" in stripped:
                assert (
                    "_oc_bounded" in stripped or "_oc_verify_targz" in stripped
                ), f"unbounded tar listing in overlay-check: {stripped!r}"

    def test_no_crlf(self):
        _no_crlf(_OVERLAY_CHECK)


class TestBridgeInterfacesHardening:

    def test_hard_watchdog_kills_stuck_start(self):
        txt = _read(_BRIDGE)
        assert "BRIDGE_START_HARD_TIMEOUT" in txt
        assert "HARD WATCHDOG" in txt
        assert "_bi_cancel_hard_watchdog" in txt
        assert "/cmdline" in txt

    def test_kmsg_step_markers(self):
        txt = _read(_BRIDGE)
        assert "_bi_kmsg()" in txt
        assert txt.count('_bi_kmsg "step=') >= 8, (
            "every major start() step must drop a kmsg marker so the next "
            "hang names the wedged step in dmesg"
        )

    def test_external_commands_bounded(self):
        txt = _read(_BRIDGE)
        assert "_bi_bounded()" in txt
        for cmd in ("brctl addbr br-lan", "udevadm settle"):
            assert cmd in txt
        assert "udevadm settle --timeout=" in txt

        assert (
            '_bi_bounded 10 modprobe "$_bi_mod"' in txt
        ), "every USB Ethernet driver load must run under _bi_bounded"
        assert "USB_ETHERNET_MODULES" in txt

    def test_driver_loading_has_an_aggregate_budget(self):
        txt = _read(_BRIDGE)
        assert "_bi_driver_budget" in txt
        assert "BRIDGE_DRIVER_LOAD_BUDGET_SEC" in txt

    def test_no_crlf(self):
        _no_crlf(_BRIDGE)


def _depend_block(txt: str) -> list[str] | None:
    lines = txt.splitlines()
    for index, line in enumerate(lines):
        if re.match(r"^depend\s*\(\s*\)\s*\{", line):
            body: list[str] = []
            for candidate in lines[index + 1 :]:
                if candidate.startswith("}"):
                    return body
                body.append(candidate)
            return body
    return None


class TestNetRecovery:

    def test_service_exists_detached_and_dependency_free(self):
        txt = _read(_NET_RECOVERY)
        assert "keyword -shutdown" in txt
        depend = _depend_block(txt)
        assert depend is not None, "gadnet-net-recovery must declare a depend()"
        waits = [
            line.strip()
            for line in depend
            if line.strip().split(" ")[:1] in (["need"], ["after"], ["before"], ["use"])
        ]
        assert not waits, f"recovery watchdog must have NO dependencies: {waits}"
        assert (
            "( _nr_worker )" in txt
        ), "worker must be detached (never blocks the runlevel)"
        assert "rc-service" in txt and "zap" in txt

    def test_recovery_chain_order(self):
        txt = _read(_NET_RECOVERY)
        chain = "bridge-interfaces gadnet-dnsmasq-guard dnsmasq unbound chronyd gadnet iptables-zones"
        assert chain in txt, "recovery must follow dependency order"

    def test_pre_admin_boots_excluded(self):
        assert ".setup-complete" in _read(_NET_RECOVERY)

    def test_installed_and_enabled(self):
        assert (
            'install_initd_service "$PROJECT_ROOT/router/system/init.d/gadnet-net-recovery" "gadnet-net-recovery" "default"'
            in _read(_INSTALL)
        )
        assert "rc-update add gadnet-net-recovery default" in _read(_SERVICES_SH)

    def test_no_crlf(self):
        _no_crlf(_NET_RECOVERY)


class TestHonestBanner:

    def test_ready_gated_on_settled_marker(self):
        txt = _read(_BOOT_PROGRESS)
        settled = txt.index("default-settled")
        ready = txt.index("GADNET router is READY")
        assert settled < ready, "READY must be gated on the settled marker"

    def test_diagnostic_branch_exists(self):
        txt = _read(_BOOT_PROGRESS)
        assert "GADNET boot did NOT complete cleanly" in txt
        assert "gadnet-overlay-degraded" in txt
        assert "console-diag-shown" in txt, "must coordinate with gadnet-console-guard"

    def test_no_crlf(self):
        _no_crlf(_BOOT_PROGRESS)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
