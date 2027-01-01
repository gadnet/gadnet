from __future__ import annotations

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

SERVICE = Path("router/system/init.d/gadnet-update-recover").resolve()
STATE_LIB = Path("scripts/lib/update-state.sh").resolve()

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None,
    reason="POSIX sh unavailable on this host",
)

OPENRC_STUBS = (
    'ebegin() { echo "BEGIN: $*"; }\n'
    'eend() { echo "END: $1"; return 0; }\n'
    'ewarn() { echo "WARN: $*"; }\n'
    'eerror() { echo "ERROR: $*"; }\n'
    'einfo() { echo "INFO: $*"; }\n'
)


@pytest.fixture
def device(tmp_path: Path) -> Path:
    home = tmp_path / "opt-gadnet"
    (home / "scripts" / "lib").mkdir(parents=True)
    lib = home / "scripts" / "lib" / "update-state.sh"
    shutil.copy(STATE_LIB, lib)
    for path in (home, home / "scripts", home / "scripts" / "lib"):
        path.chmod(0o755)
    lib.chmod(0o644)

    (home / "api").mkdir()
    (home / "api" / "main.py").write_text("# current tree\n", encoding="utf-8")

    staging = tmp_path / "updates"
    (staging / "rollback").mkdir(parents=True)

    (tmp_path / ".first-boot-completed").write_text("yes\n", encoding="utf-8")
    (tmp_path / "system.conf").write_text(
        'export GADNET_VERSION="2.0.1"\nexport GADNET_FRONTEND_VERSION="2.0.1"\n',
        encoding="utf-8",
    )
    return tmp_path


def _run(device: Path, script: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.update(
        {
            "GADNET_HOME": (device / "opt-gadnet").as_posix(),
            "UPDATE_STAGING_DIR": (device / "updates").as_posix(),
            "UPDATE_ROOT_STAGING_DIR": (device / "updates").as_posix(),
            "GADNET_SYSTEM_CONF": (device / "system.conf").as_posix(),
            "GADNET_FIRST_BOOT_MARKER": (device / ".first-boot-completed").as_posix(),
        }
    )
    body = f"{OPENRC_STUBS}. '{SERVICE.as_posix()}'\n{script}\n"
    return subprocess.run(
        ["sh", "-c", body],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


def _write_state(device: Path, phase: str, tree_id: str = "") -> Path:
    state = device / "updates" / "state.json"
    lib = (device / "opt-gadnet" / "scripts" / "lib" / "update-state.sh").as_posix()
    subprocess.run(
        [
            "sh",
            "-c",
            f". '{lib}'\n"
            f'ust_init "{state.as_posix()}"\n'
            f'ust_set "{state.as_posix()}" phase {phase}\n'
            f'ust_set "{state.as_posix()}" applied_tree_id "{tree_id}"\n',
        ],
        check=True,
        timeout=30,
    )
    return state


def _make_archive(
    device: Path,
    tree_id: str,
    marker: str,
    contains: str | None = None,
    version: str = "2.0.0",
) -> None:
    staging = device / "tar-build"
    (staging / "api").mkdir(parents=True, exist_ok=True)
    (staging / "api" / "main.py").write_text(marker, encoding="utf-8")
    (staging / "api" / ".gadnet-tree-id").write_text(
        f"{contains or 'older-tree'}\n", encoding="utf-8"
    )

    rollback = device / "updates" / "rollback"
    archive = rollback / f"api-{tree_id}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(staging / "api", arcname="api")
    (rollback / f"system-conf-{tree_id}.env").write_text(
        f"GADNET_VERSION={version}\n", encoding="utf-8"
    )
    if contains is not None:
        (rollback / f"api-{tree_id}.contains").write_text(
            f"{contains}\n", encoding="utf-8"
        )
    shutil.rmtree(staging)


def _set_disk_id(device: Path, tree_id: str) -> None:
    (device / "opt-gadnet" / "api" / ".gadnet-tree-id").write_text(
        f"{tree_id}\n", encoding="utf-8"
    )


def _state_value(device: Path, key: str) -> str:
    lib = (device / "opt-gadnet" / "scripts" / "lib" / "update-state.sh").as_posix()
    state = (device / "updates" / "state.json").as_posix()
    return subprocess.run(
        ["sh", "-c", f". '{lib}'\nust_get '{state}' {key}\n"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout.strip()


def _current_tree(device: Path) -> str:
    return (device / "opt-gadnet" / "api" / "main.py").read_text(encoding="utf-8")


def test_rolled_back_is_left_alone(device: Path) -> None:
    _write_state(device, "rolled_back", "20260830T000000Z-2.0.1")
    _make_archive(device, "20260830T000000Z-2.0.1", "# archived tree\n")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# current tree\n", "the tree was re-extracted"
    assert "Recovering from an interrupted update" not in result.stdout


def test_rolled_back_without_an_archive_is_still_not_an_error(device: Path) -> None:
    _write_state(device, "rolled_back", "20260830T000000Z-2.0.1")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    combined = result.stdout + result.stderr
    assert "failed_unrecoverable" not in combined
    assert "could not restore" not in combined


def test_an_interrupted_apply_restores_the_scripts_overlay_too(
    device: Path, tmp_path: Path
) -> None:
    tree_id = "20260830T000000Z-2.0.1"
    _write_state(device, "restarting", tree_id)
    _make_archive(device, tree_id, "# archived tree\n")

    scripts = device / "opt-gadnet" / "scripts"
    (scripts / "service").mkdir()
    (scripts / "service" / "helper.sh").write_text("# old helper\n", encoding="utf-8")
    snapshot = device / "updates" / "rollback" / f"scripts-{tree_id}.tar.gz"
    with tarfile.open(snapshot, "w:gz") as tar:
        tar.add(scripts, arcname="scripts")
    (device / "updates" / "rollback" / f"scripts-{tree_id}.applied").write_text("")

    (scripts / "service" / "helper.sh").write_text("# new helper\n", encoding="utf-8")
    (scripts / "service" / "added.sh").write_text("# new file\n", encoding="utf-8")

    sbin = tmp_path / "sbin"
    sbin.mkdir()
    result = _run(device, f"UST_SBIN_DIR='{sbin.as_posix()}'; start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# archived tree\n"
    assert (scripts / "service" / "helper.sh").read_text(encoding="utf-8") == (
        "# old helper\n"
    )
    assert not (scripts / "service" / "added.sh").exists()
    assert not (device / "updates" / "rollback" / f"scripts-{tree_id}.applied").exists()


def test_an_interrupted_apply_takes_the_appended_system_conf_keys_out(
    device: Path,
) -> None:
    tree_id = "20260929T000000Z-2.0.1"
    _write_state(device, "restarting", tree_id)
    _make_archive(device, tree_id, "# archived tree\n", version="2.0.0")

    conf = device / "system.conf"
    before = (
        'export GADNET_VERSION="2.0.0"\nexport GADNET_FRONTEND_VERSION="2.0.0"\n'
        'export OPERATOR_KEY="mine"\n'
    )
    conf.write_text(
        before.replace("2.0.0", "2.0.1")
        + f"# >>> gadnet-update {tree_id}: keys new in this release, with release defaults\n"
        + "# Help text.\n"
        + 'export NEW_IN_RELEASE="true"\n'
        + f"# <<< gadnet-update {tree_id}\n",
        encoding="utf-8",
    )
    record = device / "updates" / "rollback" / f"system-conf-{tree_id}.added"
    record.write_text("NEW_IN_RELEASE\n", encoding="utf-8")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert conf.read_text(encoding="utf-8") == before
    assert not record.exists()


def test_an_interrupted_apply_restores_the_archive(device: Path) -> None:
    _write_state(device, "applying_swap", "20260830T000000Z-2.0.1")
    _make_archive(device, "20260830T000000Z-2.0.1", "# archived tree\n")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# archived tree\n"
    conf = (device / "system.conf").read_text(encoding="utf-8")
    assert 'export GADNET_VERSION="2.0.0"' in conf


def test_idle_with_a_diverged_tree_id_is_reconciled(device: Path) -> None:
    older, disk, state = (
        "20260601T000000Z-1.9.0",
        "20260701T000000Z-2.0.0",
        "20260830T000000Z-2.0.1",
    )
    _write_state(device, "idle", state)
    _set_disk_id(device, disk)
    _make_archive(device, disk, "# generation before the disk tree\n", older, "1.9.0")
    _make_archive(device, state, "# tree matching the disk id\n", disk, "2.0.0")

    result = _run(device, "start; echo rc=$?")

    assert "Update tree id mismatch" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# tree matching the disk id\n"
    conf = (device / "system.conf").read_text(encoding="utf-8")
    assert 'export GADNET_VERSION="2.0.0"' in conf
    assert 'export GADNET_FRONTEND_VERSION="2.0.0"' in conf
    assert _state_value(device, "applied_tree_id") == disk
    assert _state_value(device, "phase") == "rolled_back"


def test_a_factory_tree_under_a_first_update_restores_the_pre_update_archive(
    device: Path,
) -> None:
    factory, first = "factory-2.0.0", "20260830T000000Z-2.0.1"
    _write_state(device, "idle", first)
    _set_disk_id(device, factory)
    _make_archive(device, first, "# clean factory tree\n", factory, "2.0.0")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# clean factory tree\n"
    assert 'export GADNET_VERSION="2.0.0"' in (device / "system.conf").read_text(
        encoding="utf-8"
    )
    assert _state_value(device, "applied_tree_id") == factory
    assert _state_value(device, "phase") == "rolled_back"


def test_two_generations_restore_the_archive_containing_the_disk_tree(
    device: Path,
) -> None:
    factory = "factory-1.0.0"
    ta, tb = "20260801T000000Z-1.1.0", "20260901T000000Z-1.2.0"
    _write_state(device, "idle", tb)
    _set_disk_id(device, ta)
    _make_archive(device, ta, "# factory tree\n", factory, "1.0.0")
    _make_archive(device, tb, "# tree TA\n", ta, "1.1.0")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# tree TA\n"
    assert 'export GADNET_VERSION="1.1.0"' in (device / "system.conf").read_text(
        encoding="utf-8"
    )
    assert _state_value(device, "applied_tree_id") == ta


def test_an_archive_named_after_the_disk_id_without_a_sidecar_is_not_used(
    device: Path,
) -> None:
    disk, state = "20260701T000000Z-2.0.0", "20260830T000000Z-2.0.1"
    _write_state(device, "idle", state)
    _set_disk_id(device, disk)
    _make_archive(device, disk, "# some older generation\n")
    _make_archive(device, state, "# unlabelled\n")

    result = _run(device, "start; echo rc=$?")

    assert "no archive matches the tree on disk" in result.stdout
    assert _current_tree(device) == "# current tree\n"
    assert _state_value(device, "phase") == "idle"
    assert "no matching archive" in _state_value(device, "last_error")


def test_a_sidecar_naming_another_tree_is_not_a_match(device: Path) -> None:
    disk, state = "20260701T000000Z-2.0.0", "20260830T000000Z-2.0.1"
    _write_state(device, "idle", state)
    _set_disk_id(device, disk)
    _make_archive(device, state, "# a different tree\n", "factory-1.0.0")

    result = _run(device, "start; echo rc=$?")

    assert "no archive matches the tree on disk" in result.stdout
    assert _current_tree(device) == "# current tree\n"


def test_a_matching_archive_that_fails_to_restore_is_not_reported_restored(
    device: Path,
) -> None:
    import io

    disk, state = "20260701T000000Z-2.0.0", "20260830T000000Z-2.0.1"
    _write_state(device, "idle", state)
    _set_disk_id(device, disk)
    rollback = device / "updates" / "rollback"
    with tarfile.open(rollback / f"api-{state}.tar.gz", "w:gz") as tar:
        evil = tarfile.TarInfo("api/../../escaped.txt")
        evil.size = 1
        tar.addfile(evil, io.BytesIO(b"x"))
    (rollback / f"api-{state}.contains").write_text(f"{disk}\n", encoding="utf-8")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# current tree\n"
    assert _state_value(device, "phase") == "idle"
    assert "could not be restored" in _state_value(device, "last_error")


def test_a_malformed_sidecar_is_ignored(device: Path) -> None:
    disk, state = "20260701T000000Z-2.0.0", "20260830T000000Z-2.0.1"
    _write_state(device, "idle", state)
    _set_disk_id(device, disk)
    _make_archive(device, state, "# should not be restored\n", disk)
    (device / "updates" / "rollback" / f"api-{state}.contains").write_text(
        f"{disk}; rm -rf /\n", encoding="utf-8"
    )

    result = _run(device, "start; echo rc=$?")

    assert "no archive matches the tree on disk" in result.stdout
    assert _current_tree(device) == "# current tree\n"


def test_idle_with_a_matching_tree_id_changes_nothing(device: Path) -> None:
    _write_state(device, "idle", "20260830T000000Z-2.0.1")
    (device / "opt-gadnet" / "api" / ".gadnet-tree-id").write_text(
        "20260830T000000Z-2.0.1\n", encoding="utf-8"
    )

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "mismatch" not in result.stdout
    assert _current_tree(device) == "# current tree\n"


def test_idle_on_a_device_that_never_updated_changes_nothing(device: Path) -> None:
    _write_state(device, "idle", "")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "mismatch" not in result.stdout


def test_a_mismatch_with_no_matching_archive_leaves_the_tree_alone(
    device: Path,
) -> None:
    _write_state(device, "idle", "20260830T000000Z-2.0.1")
    (device / "opt-gadnet" / "api" / ".gadnet-tree-id").write_text(
        "20260101T000000Z-1.0.0\n", encoding="utf-8"
    )

    result = _run(device, "start; echo rc=$?")

    assert "no archive matches the tree on disk" in result.stdout
    assert _current_tree(device) == "# current tree\n"


def test_nothing_happens_before_first_boot_completes(device: Path) -> None:
    (device / ".first-boot-completed").unlink()
    _write_state(device, "applying_swap", "20260830T000000Z-2.0.1")
    _make_archive(device, "20260830T000000Z-2.0.1", "# archived tree\n")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert _current_tree(device) == "# current tree\n"


def test_a_writable_library_is_not_sourced_and_recovery_is_skipped(
    device: Path,
) -> None:
    (device / "opt-gadnet" / "scripts" / "lib" / "update-state.sh").chmod(0o666)
    _write_state(device, "applying_swap", "20260830T000000Z-2.0.1")
    _make_archive(device, "20260830T000000Z-2.0.1", "# archived tree\n")

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "recovery skipped" in result.stdout
    assert _current_tree(device) == "# current tree\n", "the archive must not be used"


def test_a_traversing_archive_is_refused_and_the_live_tree_survives(
    device: Path,
) -> None:
    _write_state(device, "applying_swap", "20260830T000000Z-2.0.1")
    archive = device / "updates" / "rollback" / "api-20260830T000000Z-2.0.1.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        good = tarfile.TarInfo("api/main.py")
        good.size = 4
        import io

        tar.addfile(good, io.BytesIO(b"pwn\n"))
        evil = tarfile.TarInfo("api/../../escaped.txt")
        evil.size = 1
        tar.addfile(evil, io.BytesIO(b"x"))

    result = _run(device, "start; echo rc=$?")

    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert "failed member validation" in result.stdout
    assert (
        _current_tree(device) == "# current tree\n"
    ), "the live tree must be untouched"
    assert not (device / "escaped.txt").exists()
    assert not (device / "updates" / "escaped.txt").exists()
