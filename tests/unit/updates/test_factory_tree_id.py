from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

INSTALLER = Path("image/build-lib/gadnet-install.sh").resolve()
APPLIER = Path("router/scripts/service/gadnet-update-apply.sh").resolve()
SERVICE = Path("router/system/init.d/gadnet-update-recover").resolve()
STATE_LIB = Path("scripts/lib/update-state.sh").resolve()

BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(
    os.name == "nt" or BASH is None or shutil.which("sh") is None,
    reason="POSIX sh and bash required",
)

OPENRC_STUBS = (
    'ebegin() { echo "BEGIN: $*"; }\n'
    'eend() { echo "END: $1"; return 0; }\n'
    'ewarn() { echo "WARN: $*"; }\n'
    'eerror() { echo "ERROR: $*"; }\n'
    'einfo() { echo "INFO: $*"; }\n'
)


def _stamp(api_dir: Path, version: str) -> subprocess.CompletedProcess[str]:
    script = (
        f'source "{INSTALLER.as_posix()}"\n'
        'error() { echo "$*" >&2; }\n'
        "log() { :; }\n"
        "info() { :; }\n"
        f"GADNET_VERSION='{version}'\n"
        f'write_factory_tree_id "{api_dir.as_posix()}"\n'
    )
    assert BASH is not None
    return subprocess.run(
        [BASH, "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_the_image_stamps_a_factory_tree_id(tmp_path: Path) -> None:
    api = tmp_path / "api"
    api.mkdir()

    result = _stamp(api, "0.1.2")

    assert result.returncode == 0, result.stdout + result.stderr
    assert (api / ".gadnet-tree-id").read_text() == "factory-0.1.2\n"
    assert (api / ".gadnet-tree-id").stat().st_mode & 0o777 == 0o644


def test_the_factory_id_passes_the_recovery_charset(tmp_path: Path) -> None:
    api = tmp_path / "api"
    api.mkdir()

    result = _stamp(api, "1.0.0+rc 1/x")

    assert result.returncode == 0, result.stdout + result.stderr
    assert (api / ".gadnet-tree-id").read_text() == "factory-1.0.0-rc-1-x\n"


def test_the_source_tree_carries_no_tree_id() -> None:
    assert not Path("router/api/.gadnet-tree-id").exists()


@pytest.fixture
def device(tmp_path: Path) -> Path:
    home = tmp_path / "opt-gadnet"
    (home / "scripts" / "lib").mkdir(parents=True)
    lib = home / "scripts" / "lib" / "update-state.sh"
    shutil.copy(STATE_LIB, lib)
    conf_lib = lib.with_name("load-system-conf.sh")
    shutil.copy(STATE_LIB.with_name(conf_lib.name), conf_lib)
    conf_lib.chmod(0o644)
    for path in (home, home / "scripts", home / "scripts" / "lib"):
        path.chmod(0o755)
    lib.chmod(0o644)
    (home / "api").mkdir()
    (home / "api" / "main.py").write_text("# factory\n", encoding="utf-8")

    (tmp_path / "updates" / "rollback").mkdir(parents=True)
    (tmp_path / ".first-boot-completed").write_text("yes\n", encoding="utf-8")
    (tmp_path / "system.conf").write_text(
        'export GADNET_VERSION="0.1.2"\nexport GADNET_FRONTEND_VERSION="0.1.2"\n',
        encoding="utf-8",
    )
    return tmp_path


def _env(device: Path) -> dict[str, str]:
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
    return env


def _sh(device: Path, body: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", "-c", body],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=_env(device),
    )


def test_an_overlay_rollback_onto_the_factory_tree_is_repaired(device: Path) -> None:
    api = device / "opt-gadnet" / "api"
    assert _stamp(api, "0.1.2").returncode == 0
    state = (device / "updates" / "state.json").as_posix()
    conf = (device / "system.conf").as_posix()
    tree = "20260924T000000Z-0.1.3"

    snap = _sh(
        device,
        f"GADNET_UPDATE_APPLY_LIB_ONLY=1 . '{APPLIER.as_posix()}'\n"
        f"SYSTEM_CONF='{conf}'\n"
        f"snapshot_current_tree {tree}; echo rc=$?\n"
        f"ust_init '{state}'; ust_set '{state}' applied_tree_id {tree}\n"
        f"ust_set_phase '{state}' idle\n",
    )
    assert "rc=0" in snap.stdout, snap.stdout + snap.stderr

    (api / "main.py").write_text("# 0.1.3\n", encoding="utf-8")
    (api / "only_in_new.py").write_text("x = 1\n", encoding="utf-8")
    (api / ".gadnet-tree-id").write_text(f"{tree}\n", encoding="utf-8")

    (api / "main.py").write_text("# factory\n", encoding="utf-8")
    (api / ".gadnet-tree-id").write_text("factory-0.1.2\n", encoding="utf-8")

    boot = _sh(device, f"{OPENRC_STUBS}. '{SERVICE.as_posix()}'\nstart; echo rc=$?\n")

    assert "rc=0" in boot.stdout, boot.stdout + boot.stderr
    assert "Update tree id mismatch" in boot.stdout
    assert not (api / "only_in_new.py").exists(), "the mixed tree survived"
    assert (api / "main.py").read_text(encoding="utf-8") == "# factory\n"
    assert (api / ".gadnet-tree-id").read_text() == "factory-0.1.2\n"
    assert 'export GADNET_VERSION="0.1.2"' in (device / "system.conf").read_text(
        encoding="utf-8"
    )
    applied = _sh(
        device, f". '{STATE_LIB.as_posix()}'\nust_get '{state}' applied_tree_id\n"
    )
    assert applied.stdout.strip() == "factory-0.1.2"
