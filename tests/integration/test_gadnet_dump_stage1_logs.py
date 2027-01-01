from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "router" / "scripts" / "maintenance" / "gadnet-dump-stage1-logs.sh"

_RUNTIME_SKIP = sys.platform.startswith("win")


def _have_bash() -> bool:
    return shutil.which("bash") is not None


def _run_dump(boot_media: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["BOOT_MEDIA"] = str(boot_media)
    return subprocess.run(
        ["bash", str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_dump_script_exists_and_is_readable() -> None:
    assert SCRIPT.is_file(), f"dump script missing: {SCRIPT}"
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert text.startswith("#!/bin/bash"), "must declare bash shebang"


@pytest.mark.skipif(
    _RUNTIME_SKIP or not _have_bash(),
    reason="POSIX-only runtime test (Windows path translation breaks bash)",
)
def test_dump_creates_timestamped_directory(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    result = _run_dump(boot_media)
    assert result.returncode == 0, (
        f"dump script failed: rc={result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    dumps = list((boot_media / ".gadnet-logs").glob("manual-dump-*"))
    assert len(dumps) == 1, f"expected exactly one dump dir, found {len(dumps)}"
    assert dumps[0].is_dir()


@pytest.mark.skipif(_RUNTIME_SKIP or not _have_bash(), reason="POSIX-only runtime test")
def test_dump_writes_operator_marker(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    _run_dump(boot_media)
    dump_dir = next((boot_media / ".gadnet-logs").glob("manual-dump-*"))
    marker = dump_dir / "MANUAL_DUMP_MARKER.txt"
    assert marker.is_file(), "operator marker file missing"
    text = marker.read_text(encoding="utf-8", errors="replace")
    assert "created_by=gadnet-dump-stage1-logs" in text
    assert "timestamp=" in text
    assert "invoker_pid=" in text


@pytest.mark.skipif(_RUNTIME_SKIP or not _have_bash(), reason="POSIX-only runtime test")
def test_dump_writes_system_snapshot(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    _run_dump(boot_media)
    dump_dir = next((boot_media / ".gadnet-logs").glob("manual-dump-*"))
    snapshot = dump_dir / "system-snapshot.txt"
    assert snapshot.is_file(), "system-snapshot.txt missing"
    text = snapshot.read_text(encoding="utf-8", errors="replace")
    for label in (
        "=== dmesg ===",
        "=== ps -ef ===",
        "=== mount ===",
        "=== df -h ===",
        "=== rc-status -a ===",
        "=== rc-update show boot ===",
        "=== rc-update show default ===",
    ):
        assert label in text, f"missing snapshot section: {label!r}"


@pytest.mark.skipif(_RUNTIME_SKIP or not _have_bash(), reason="POSIX-only runtime test")
def test_dump_writes_lock_state(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    _run_dump(boot_media)
    dump_dir = next((boot_media / ".gadnet-logs").glob("manual-dump-*"))
    lock_state = dump_dir / "lock-state.txt"
    assert lock_state.is_file(), "lock-state.txt missing"
    text = lock_state.read_text(encoding="utf-8", errors="replace")
    assert "stage1 pidfile (/run/first-boot.pid)" in text
    assert "stage2 pidfile (/run/first-boot-stage2.pid)" in text
    assert "stage1 flock (/var/run/gadnet-stage1.lock)" in text
    assert "stage2 flock (/var/run/gadnet-stage2.lock)" in text


@pytest.mark.skipif(_RUNTIME_SKIP or not _have_bash(), reason="POSIX-only runtime test")
def test_dump_unique_per_invocation(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    _run_dump(boot_media)
    import time

    time.sleep(1.1)
    _run_dump(boot_media)
    dumps = sorted((boot_media / ".gadnet-logs").glob("manual-dump-*"))
    assert len(dumps) == 2, (
        f"expected two distinct dump dirs after two runs, found "
        f"{len(dumps)}: {[d.name for d in dumps]}"
    )


def test_dump_script_declares_section_headers_in_snapshot() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    for probe in (
        "snapshot dmesg dmesg",
        "snapshot 'ps -ef' ps -ef",
        "snapshot mount mount",
        "snapshot 'df -h' df -h",
        "snapshot 'rc-status -a' rc-status -a",
        "snapshot 'rc-update show boot' rc-update show boot",
        "snapshot 'rc-update show default' rc-update show default",
    ):
        assert probe in text, f"missing snapshot probe: {probe!r}"


def test_dump_script_declares_pidfile_and_flock_dumps() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert "dump_pidfile 'stage1 pidfile' /run/first-boot.pid" in text
    assert "dump_pidfile 'stage2 pidfile' /run/first-boot-stage2.pid" in text
    assert "dump_lock_holders 'stage1 flock' /var/run/gadnet-stage1.lock" in text
    assert "dump_lock_holders 'stage2 flock' /var/run/gadnet-stage2.lock" in text


def test_dump_script_writes_marker_file() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert "MANUAL_DUMP_MARKER.txt" in text
    assert "created_by=%s" in text and "$SCRIPT_NAME" in text


def test_dump_collision_hint_in_stage1_error_branch() -> None:
    stage1 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
    text = stage1.read_text(encoding="utf-8", errors="replace")
    assert (
        "bash /opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"
        in text
    ), (
        "Stage 1 flock-collision branch must point the operator at the "
        "rescue dump script"
    )


def test_dump_collision_hint_in_stage2_error_branch() -> None:
    stage2 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage2.sh"
    text = stage2.read_text(encoding="utf-8", errors="replace")
    assert (
        "bash /opt/gadnet/scripts/deployment/maintenance/gadnet-dump-stage1-logs.sh"
        in text
    ), (
        "Stage 2 flock-collision branch must point the operator at the "
        "rescue dump script (same tool covers both stages)"
    )


def test_dump_script_captures_mkdir_errno() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert '_mkdir_err="$(mkdir -p "$_sd_candidate" 2>&1)"' in text, (
        "SD-path mkdir must capture stderr into _mkdir_err so the operator "
        "sees the actual errno (EACCES / EROFS / ENOSPC)"
    )


def test_dump_script_captures_mount_errno() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert (
        '_mount_err="$(mount -t vfat' in text
        and '/dev/mmcblk0p1 /media/mmcblk0p1 2>&1)"' in text
    ), "mount fallback must capture stderr (device busy / no such device / RO)"


def test_dump_script_has_tmp_fallback() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert 'FALLBACK_ROOT="/tmp"' in text
    assert "USED_FALLBACK=1" in text
    assert "FALLBACK:" in text
    assert (
        "RAM tmpfs" in text
    ), "Fallback warning must remind operator that /tmp dies on reboot"


def test_dump_script_glob_safety_for_media_star() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert 'case "$candidate" in *\\*) continue ;; esac' in text, (
        "for-loop over /media/* must skip the literal '*' token when no "
        "directory matched the glob"
    )


def test_dump_script_eacces_hint_for_non_root() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert 'INVOKER_UID="$(id -u 2>/dev/null || echo unknown)"' in text
    assert "EACCES hint" in text
    assert "doas bash $0" in text


def test_dump_script_marker_records_fallback_flag() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert "used_fallback=%s" in text
    assert "dest=%s" in text, (
        "Marker must record the actual DEST path so a forwarded dump is "
        "self-describing"
    )


@pytest.mark.skipif(_RUNTIME_SKIP or not _have_bash(), reason="POSIX-only runtime test")
def test_dump_falls_back_to_tmp_when_sd_unwritable(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    (boot_media / ".gadnet-logs").write_text("not a directory\n", encoding="utf-8")
    result = _run_dump(boot_media)
    assert result.returncode == 0, (
        f"fallback path failed: rc={result.returncode}\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert (
        "FALLBACK:" in result.stderr
    ), f"expected FALLBACK warning on stderr, got:\n{result.stderr}"
    sd_dumps = list(boot_media.glob(".gadnet-logs/manual-dump-*"))
    assert sd_dumps == [], f"expected no dumps under blocked SD path, found: {sd_dumps}"


GENERATE_UDEV = REPO_ROOT / "scripts" / "lib" / "generate-udev-rules.sh"


def test_generate_udev_main_does_not_apply_by_default() -> None:
    text = GENERATE_UDEV.read_text(encoding="utf-8", errors="replace")
    assert 'case "$arg" in' in text
    assert "--apply-now) apply_now=1" in text
    assert 'if [ "$apply_now" -eq 1 ]; then' in text
    assert "Rules written but NOT applied live" in text


def test_generate_udev_keeps_apply_function_for_operator_override() -> None:
    text = GENERATE_UDEV.read_text(encoding="utf-8", errors="replace")
    assert "apply_udev_rules()" in text
    assert "udevadm control --reload-rules" in text
    assert "udevadm trigger --subsystem-match=net" in text


def test_stage1_logs_deferred_apply_marker() -> None:
    stage1 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
    text = stage1.read_text(encoding="utf-8", errors="replace")
    assert "udev_rules deferred: apply_udev_rules suppressed in Stage 1" in text


def test_stage1_dumps_iface_names_at_phase9_boundary() -> None:
    stage1 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
    text = stage1.read_text(encoding="utf-8", errors="replace")
    assert "phase9_boundary ifaces=" in text, (
        "Boundary forensics must record current interface names so a "
        "future dump shows whether mid-boot rename happened (wan0/lan0 = "
        "pre-fix regression; eth0/eth1 = post-fix expected)"
    )
    assert "udev_rules post-write ifaces=" in text, (
        "Post-write snapshot proves the rule-write path did NOT trigger "
        "a live rename (regression guard for any future apply_udev_rules "
        "call that sneaks back into Stage 1)"
    )


def test_dump_script_summarises_duplicate_invocation_files() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert "STAGE 1 DUPLICATE-INVOCATION DUMPS (Round 4)" in text
    assert "/var/log/gadnet/stage1-duplicate-invocation-*.log" in text
    assert (
        "Stage 1 flock guard has not fired since last log rotation" in text
    ), "Empty-case message must explicitly say no collisions fired"


def test_dump_script_operator_hint_for_collision_files() -> None:
    text = SCRIPT.read_text(encoding="utf-8", errors="replace")
    assert 'say "duplicate-invocation forensic dump:' in text
    assert 'say "no Round-4 duplicate-invocation dumps in this snapshot"' in text


@pytest.mark.skipif(_RUNTIME_SKIP or not _have_bash(), reason="POSIX-only runtime test")
def test_dump_lock_state_includes_round4_section(tmp_path: Path) -> None:
    boot_media = tmp_path / "sd"
    boot_media.mkdir()
    _run_dump(boot_media)
    dump_dir = next((boot_media / ".gadnet-logs").glob("manual-dump-*"))
    lock_state = (dump_dir / "lock-state.txt").read_text(
        encoding="utf-8", errors="replace"
    )
    assert "STAGE 1 DUPLICATE-INVOCATION DUMPS (Round 4)" in lock_state, (
        "lock-state.txt must include the Round 4 collision summary even "
        "when no collision occurred (empty-case message)"
    )
