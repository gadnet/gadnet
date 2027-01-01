from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.unit.updates.test_applier_sh import _sh, _staged_state, home  # noqa: F401

LIB = Path("scripts/lib/system-payload.sh").resolve()

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="needs a POSIX host"
)


@pytest.fixture
def device(home: Path) -> Path:  # noqa: F811
    lib = home / "scripts" / "lib" / "system-payload.sh"
    shutil.copy(LIB, lib)
    lib.chmod(0o644)
    venv = home / "venv"
    venv.mkdir()
    (venv / "v").write_text("old")
    (home / "requirements.lock").write_text("old lock\n")
    return home


def _staged(device: Path) -> Path:
    stage = device / "root-updates" / "system.new" / "system"
    (stage / "venv").mkdir(parents=True)
    (stage / "venv" / "v").write_text("new")
    lock = b"new lock\n"
    (stage / "requirements.lock").write_bytes(lock)
    digest = hashlib.sha256(lock).hexdigest()
    (stage / "venv" / ".gadnet-lock-sha256").write_text(digest + "\n")
    return stage


def _conf(device: Path, *lines: str) -> Path:
    conf = device / "root-updates" / "release-system.conf"
    conf.write_text("\n".join(lines) + "\n")
    return conf


def _live(device: Path) -> tuple[str, str]:
    return (device / "venv" / "v").read_text(), (
        device / "requirements.lock"
    ).read_text()


def test_the_venv_and_its_lock_move_and_return_together(device: Path) -> None:
    _staged(device)
    done = _sh("SP_VENV_NEEDED=1; sp_swap_venv 1-2.0.1; echo rc=$?", device)
    assert "rc=0" in done.stdout, done.stderr
    assert _live(device) == ("new", "new lock\n")

    assert "rc=0" in _sh("sp_rollback_ready 1-2.0.1; echo rc=$?", device).stdout
    assert "rc=0" in _sh("sp_rollback 1-2.0.1; echo rc=$?", device).stdout
    assert _live(device) == ("old", "old lock\n")


def test_a_missing_previous_venv_is_never_guessed(device: Path) -> None:
    _staged(device)
    _sh("SP_VENV_NEEDED=1; sp_swap_venv 1-2.0.1", device)
    shutil.rmtree(device / "root-updates" / "rollback" / "deps-1-2.0.1" / "venv")
    out = _sh(
        "sp_rollback_ready 1-2.0.1; echo ready=$?; sp_rollback 1-2.0.1; echo rc=$?",
        device,
    ).stdout
    assert "ready=1" in out and "rc=1" in out
    assert _live(device) == ("new", "new lock\n")


def test_an_older_overlay_gets_the_venv_its_lock_names(device: Path) -> None:
    _staged(device)
    _sh("SP_VENV_NEEDED=1; sp_swap_venv 1-2.0.1", device)
    (device / "requirements.lock").write_text("old lock\n")
    assert "rc=0" in _sh("sp_match_venv; echo rc=$?", device).stdout
    assert _live(device) == ("old", "old lock\n")

    (device / "requirements.lock").write_text("a lock nobody has\n")
    assert "rc=1" in _sh("sp_match_venv; echo rc=$?", device).stdout
    assert _live(device)[0] == "old"


def test_another_lock_without_a_payload_is_refused(device: Path) -> None:
    conf = _conf(device, "requirements_sha256=" + "a" * 64)
    out = _sh(f"sp_needed '{conf}'; echo rc=$?", device).stdout
    assert "rc=2" in out


def test_the_installed_lock_needs_nothing(device: Path) -> None:
    same = hashlib.sha256((device / "requirements.lock").read_bytes()).hexdigest()
    conf = _conf(device, f"requirements_sha256={same}")
    assert "rc=1" in _sh(f"sp_needed '{conf}'; echo rc=$?", device).stdout


def test_base_system_packages_are_never_requested(device: Path) -> None:
    conf = _conf(device, "package=musl>=9", "package=curl>=8.1-r0", "package=x;id>=1")
    out = _sh(f"apk() {{ return 1; }}; sp_unsatisfied '{conf}'", device).stdout
    assert out.strip() == "curl>=8.1-r0"


def test_the_requirements_leave_the_app_tree_before_the_swap(device: Path) -> None:
    api_new = device / "root-updates" / "api.new"
    member = api_new / "api" / ".gadnet-system"
    member.mkdir(parents=True)
    (member / "release.conf").write_text("schema=1\n")
    out = _sh(
        f"API_NEW='{api_new}'; take_system_requirements; echo rc=$?", device
    ).stdout
    assert "rc=0" in out
    assert not member.exists()
    conf = device / "root-updates" / "release-system.conf"
    assert conf.read_text() == "schema=1\n"


def test_refused_libraries_stop_no_service_and_name_the_reason(device: Path) -> None:
    state = _staged_state(device, "scheduled", "2.0.1")
    (device / "root-updates" / "log").mkdir()
    (device / "updates" / "bundle").mkdir(exist_ok=True)
    (device / "updates" / "bundle" / "api-2.0.1.tar.gz").write_bytes(b"x")
    calls = device / "rc-calls"
    stub_bin = device / "stub-bin"
    stub_bin.mkdir()
    (stub_bin / "rc-service").write_text(f"#!/bin/sh\necho \"$*\" >> '{calls}'\n")
    (stub_bin / "rc-service").chmod(0o755)
    stubs = (
        f"PATH='{stub_bin}':$PATH; "
        "ensure_apply_space() { :; }; ensure_boot_commit_space() { :; }; "
        "verify_and_stage_bundle() { echo x; }; "
        "snapshot_current_tree() { :; }; extract_bundle() { :; }; "
        "take_scripts_overlay() { :; }; take_shipped_system_conf() { :; }; "
        "take_system_requirements() { :; }; current_version() { echo 2.0.0; }; "
        "sp_needed() { return 0; }; sp_stage() { SP_ERROR='too little space'; return 1; }; "
        "stop_venv_services() { echo STOP; }; swap_in_new_tree() { echo SWAP; }; "
    )
    out = _sh(stubs + "apply_app_track; echo rc=$?", device)
    assert "rc=1" in out.stdout, out.stderr
    assert "STOP" not in out.stdout and "SWAP" not in out.stdout
    assert not calls.exists(), calls.read_text()
    recorded = _sh(
        f"ust_get '{state}' last_error; ust_get '{state}' phase", device
    ).stdout
    log = "".join(p.read_text() for p in (device / "root-updates/log").iterdir())
    assert "too little space" in recorded and "pending_approval" in recorded, log


def test_the_library_passes_shell_syntax() -> None:
    assert subprocess.run(["sh", "-n", str(LIB)], check=False).returncode == 0
