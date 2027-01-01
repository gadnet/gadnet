from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from test_sbom_cve_report_in_build import BASH

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER = REPO_ROOT / "image" / "build-lib" / "gadnet-install.sh"

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _call_guard(target: Path) -> subprocess.CompletedProcess[str]:
    script = (
        f'source "{INSTALLER.as_posix()}"\n'
        'error() { echo "$*" >&2; }\n'
        "log() { :; }\n"
        "info() { :; }\n"
        f'assert_no_key_material "{target.as_posix()}"\n'
    )
    return subprocess.run(
        [str(BASH), "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_guard_refuses_a_tree_holding_a_ca_key(tmp_path: Path) -> None:
    tree = tmp_path / "config"
    (tree / "ca").mkdir(parents=True)
    (tree / "ca" / "root_ca.key").write_text("-----BEGIN PRIVATE KEY-----\n")
    (tree / "system.conf").write_text("export GADNET_HOSTNAME=gadnet\n")

    result = _call_guard(tree)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "root_ca.key" in result.stderr


def test_guard_refuses_a_tree_holding_the_keypass(tmp_path: Path) -> None:
    tree = tmp_path / "config"
    (tree / "ca").mkdir(parents=True)
    (tree / "ca" / ".keypass").write_text("s3cret\n")

    result = _call_guard(tree)

    assert result.returncode == 1, result.stdout + result.stderr
    assert ".keypass" in result.stderr


def test_guard_accepts_the_config_tree_this_repo_ships(tmp_path: Path) -> None:
    tree = tmp_path / "config"
    shutil.copytree(
        REPO_ROOT / "config",
        tree,
        ignore=shutil.ignore_patterns("ca", "certs", "ssl", "fleet", "__pycache__"),
    )

    result = _call_guard(tree)

    assert result.returncode == 0, result.stdout + result.stderr


def test_config_copy_excludes_the_dev_pki() -> None:
    body = INSTALLER.read_text(encoding="utf-8")
    start = body.index("local config_excludes=(")
    excludes = body[start : body.index(")", start)]

    for directory in ("ca", "certs", "fleet"):
        assert f"--exclude='{directory}'" in excludes, directory

    assert 'rm -rf "$MOUNT_DIR$GADNET_HOME/config/ca"' in body
    assert 'rm -rf "$MOUNT_DIR$GADNET_HOME/config/certs"' in body
    assert 'rm -rf "$MOUNT_DIR$GADNET_HOME/config/fleet"' in body


def test_new_image_never_stages_fleet_attestation_private_key() -> None:
    configuration = (REPO_ROOT / "image/build-lib/rpi-configuration.sh").read_text()
    assert 'cp "$fleet_key_src"' not in configuration
    assert 'rm -f "$MOUNT_DIR/etc/gadnet/fleet-attestation.key"' in configuration


def test_every_router_gets_a_machine_id_of_its_own(tmp_path: Path) -> None:
    finalize = INSTALLER.with_name("image-finalize.sh")
    (tmp_path / "etc").mkdir()
    (tmp_path / "var/lib/dbus").mkdir(parents=True)
    (tmp_path / "etc/machine-id").write_text("0" * 32 + "\n")
    (tmp_path / "var/lib/dbus/machine-id").write_text("0" * 32 + "\n")
    script = f'source "{finalize.as_posix()}"; MOUNT_DIR="{tmp_path.as_posix()}" clear_machine_id'
    subprocess.run([str(BASH), "-c", script], check=True, timeout=60)
    assert (tmp_path / "etc/machine-id").read_bytes() == b""
    assert not (tmp_path / "var/lib/dbus/machine-id").exists()
    body = finalize.read_text(encoding="utf-8").split("cleanup_and_finalize() {")[1]
    assert "\n    clear_machine_id || return 1\n" in body
