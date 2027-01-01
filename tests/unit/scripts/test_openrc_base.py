import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "scripts/lib/openrc-base.sh"
pytestmark = pytest.mark.skipif(
    os.name == "nt" or getattr(os, "geteuid", lambda: -1)() != 0,
    reason="checks Linux root ownership",
)


def run(root: Path, function: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", "-c", '. "$1"; "$2" "$3"', "test", str(LIB), function, str(root)],
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.fixture
def image(tmp_path: Path) -> Path:
    init = tmp_path / "etc/init.d"
    init.mkdir(parents=True)
    entries = subprocess.check_output(
        ["sh", "-c", '. "$1"; gadnet_base_runlevels', "test", str(LIB)], text=True
    ).splitlines()
    for entry in entries:
        script = init / entry.split(":")[1]
        script.write_text("#!/sbin/openrc-run\n")
        script.chmod(0o755)
    return tmp_path


def test_empty_minirootfs_registrations_fail_then_install_idempotently(image):
    assert run(image, "gadnet_verify_base_runlevels").returncode != 0
    assert run(image, "gadnet_install_base_runlevels").returncode == 0
    assert run(image, "gadnet_install_base_runlevels").returncode == 0
    assert run(image, "gadnet_verify_base_runlevels").returncode == 0
    assert (image / "etc/runlevels/boot/root").readlink() == Path("/etc/init.d/root")
    assert not (image / "etc/runlevels/boot/hwdrivers").exists()


@pytest.mark.parametrize("mode", [0o644, 0o775, 0o757])
def test_missing_execute_or_untrusted_write_permission_is_rejected(image, mode):
    (image / "etc/init.d/localmount").chmod(mode)
    assert run(image, "gadnet_install_base_runlevels").returncode != 0


def test_missing_package_script_is_rejected(image):
    (image / "etc/init.d/bootmisc").unlink()
    assert run(image, "gadnet_install_base_runlevels").returncode != 0


def test_wrong_owner_is_rejected(image):
    os.chown(image / "etc/init.d/root", 106, 106)
    assert run(image, "gadnet_install_base_runlevels").returncode != 0


def test_wrong_runlevel_target_is_rejected(image):
    assert run(image, "gadnet_install_base_runlevels").returncode == 0
    link = image / "etc/runlevels/boot/root"
    link.unlink()
    link.symlink_to("/etc/init.d/hostname")
    assert run(image, "gadnet_verify_base_runlevels").returncode != 0
    assert run(image, "gadnet_install_base_runlevels").returncode != 0


def test_installer_and_final_gate_use_shared_contract():
    installer = (ROOT / "image/build-lib/gadnet-install.sh").read_text()
    verifier = (ROOT / "image/build-lib/verification.sh").read_text()
    assert 'gadnet_install_base_runlevels "$MOUNT_DIR"' in installer
    assert 'gadnet_verify_base_runlevels "$MOUNT_DIR"' in verifier
