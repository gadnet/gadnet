from __future__ import annotations

from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_PRIV = _REPO / "scripts" / "security" / "gadnet-priv.sh"
_LOG_SYNC = _REPO / "router" / "scripts" / "maintenance" / "gadnet-log-sync.sh"
_OVERLAY_CHECK = _REPO / "router" / "system" / "init.d" / "overlay-check"
_SYSCONF = _REPO / "config" / "system.conf"


def _read(p: Path) -> str:
    assert p.is_file(), f"missing: {p}"
    return p.read_text(encoding="utf-8", errors="replace")


def _case_region(txt: str, case: str, next_case: str) -> str:
    begin = txt.index(f"\n    {case})")
    end = txt.index(f"\n    {next_case})")
    return txt[begin:end]


class TestPowerChainSyncFencing:
    def test_reboot_chain_syncs_before_forced_reboot(self):
        region = _case_region(_read(_PRIV), "reboot", "poweroff")
        assert region.index("15 sync") < region.index("reboot -f 2>/dev/null"), (
            "dirty FAT metadata must be fenced before `reboot -f` skips the "
            "shutdown runlevel"
        )

    def test_reboot_chain_sysrq_s_before_b(self):
        region = _case_region(_read(_PRIV), "reboot", "poweroff")
        assert "echo s > /proc/sysrq-trigger" in region
        assert region.index("echo s > /proc/sysrq-trigger") < region.index(
            "echo b > /proc/sysrq-trigger"
        ), "emergency sync (sysrq s) must precede the immediate reboot (sysrq b)"

    def test_poweroff_chain_mirrors_the_fencing(self):
        region = _case_region(_read(_PRIV), "poweroff", "lbu_commit")
        assert region.index("15 sync") < region.index("halt -p 2>/dev/null")
        assert "echo s > /proc/sysrq-trigger" in region
        assert region.index("echo s > /proc/sysrq-trigger") < region.index(
            "echo o > /proc/sysrq-trigger"
        )


class TestVerifyPersistFailClosed:
    def test_unreadable_helper_is_fatal(self):
        txt = _read(_PRIV)
        assert "fat-rw-window.sh unreadable" in txt, (
            "verify_persist must die (fail-closed) when the rw-window helper "
            "is unreadable — the silent skip let an unwritable card pass WS1"
        )


class TestLbuCommitProtectStep:
    def test_reverifies_before_touching_prev(self):
        region = _case_region(_read(_PRIV), "lbu_commit", "verify_persist")
        assert "fat_verify_targz" in region
        assert region.index('fat_verify_targz "$TARGET"') < region.index(
            'fat_atomic_install "$TARGET" "${TARGET}.prev"'
        ), "a torn commit must never be promoted into .prev"

    def test_refreshes_prev_and_backup(self):
        region = _case_region(_read(_PRIV), "lbu_commit", "verify_persist")
        assert 'fat_atomic_install "$TARGET" "${TARGET}.prev"' in region
        assert "backup.apkovl.tar.gz" in region

    def test_stale_sidecar_is_never_left_behind(self):
        region = _case_region(_read(_PRIV), "lbu_commit", "verify_persist")
        assert "removing stale sidecar" in region, (
            "a stale .slhdsa.sig next to a fresh apkovl produces a false "
            "signature MISMATCH on the next boot"
        )
        assert "openssl pkeyutl -sign" in region


class TestLogSyncServingGate:
    def test_healthy_breadcrumb_gated_on_gadnet_serving(self):
        txt = _read(_LOG_SYNC)
        gate = txt.index("/run/openrc/started/gadnet")
        healthy = txt.index("boot-breadcrumb.sh healthy")
        assert gate < healthy, (
            "the healthy breadcrumb must be gated on gadnet actually serving "
            "(incident 2026-07-02: cron stamped healthy on a dead boot)"
        )

    def test_counter_clear_inside_the_gate(self):
        txt = _read(_LOG_SYNC)
        assert (
            "skipping healthy breadcrumb" in txt
        ), "the not-serving branch must be explicit and logged"
        gate = txt.index("/run/openrc/started/gadnet")
        assert gate < txt.index(".full-boot-attempts")

    def test_clears_ext4_mirrors_too(self):
        txt = _read(_LOG_SYNC)
        assert "/var/lib/gadnet/.full-boot-attempts" in txt
        assert "/var/lib/gadnet/.full-boot-recovered" in txt


class TestBootLoopCounterExt4Mirror:
    def test_overlay_check_mirrors_counter_on_ext4(self):
        txt = _read(_OVERLAY_CHECK)
        assert "/var/lib/gadnet/.full-boot-attempts" in txt
        assert "/var/lib/gadnet/.full-boot-recovered" in txt

    def test_rollback_threshold_split(self):
        txt = _read(_OVERLAY_CHECK)
        assert "BOOT_ATTEMPT_ROLLBACK_THRESHOLD" in txt
        assert "ROLLBACK_PERFORMED" in txt
        assert "rollback deferred until boot" in txt

    def test_console_warning_from_second_incomplete_boot(self):
        txt = _read(_OVERLAY_CHECK)
        assert "incomplete boot #" in txt
        assert "/dev/tty1" in txt

    def test_thresholds_in_system_conf(self):
        txt = _read(_SYSCONF)
        assert "export BOOT_ATTEMPT_ROLLBACK_THRESHOLD=" in txt


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
