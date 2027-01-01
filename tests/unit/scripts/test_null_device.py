import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
HELPER = ROOT / "scripts/lib/null-device.sh"
pytestmark = pytest.mark.skipif(os.name != "posix", reason="Linux device nodes")


def repair(path):
    return subprocess.run(
        ["sh", "-c", '. "$1"; ensure_null_device "$2"', "sh", str(HELPER), str(path)],
        capture_output=True,
        text=True,
    )


def make_device(path, minor=3):
    try:
        os.mknod(path, stat.S_IFCHR | 0o600, os.makedev(1, minor))
    except PermissionError:
        pytest.skip("Device tests require CAP_MKNOD")
    try:
        descriptor = os.open(path, os.O_WRONLY)
    except PermissionError:
        pytest.skip("Test filesystem does not allow opening private device nodes")
    else:
        os.close(descriptor)


def assert_null(path):
    info = path.stat()
    assert stat.S_ISCHR(info.st_mode)
    assert (os.major(info.st_rdev), os.minor(info.st_rdev)) == (1, 3)
    assert stat.S_IMODE(info.st_mode) == 0o666
    assert (info.st_uid, info.st_gid) == (0, 0)
    with path.open("wb") as stream:
        stream.write(b"discarded")
    assert path.read_bytes() == b""


@pytest.mark.parametrize("mode", [0o600, 0o660])
def test_restricted_device_repaired_and_idempotent(tmp_path, mode):
    node = tmp_path / "null"
    make_device(node)
    node.chmod(mode)
    os.chown(node, 1000, 1000)
    assert repair(node).returncode == 0
    assert_null(node)
    again = repair(node)
    assert again.returncode == 0
    assert again.stderr == ""


@pytest.mark.parametrize("exists", [False, True])
def test_missing_or_regular_file_recreated(tmp_path, exists):
    probe = tmp_path / "probe"
    make_device(probe)
    probe.unlink()
    node = tmp_path / "null"
    if exists:
        node.write_text("broken")
    assert repair(node).returncode == 0
    assert_null(node)


def test_symlink_refused_without_changing_target(tmp_path):
    target = tmp_path / "target"
    target.write_text("preserve")
    target.chmod(0o600)
    node = tmp_path / "null"
    node.symlink_to(target)
    assert repair(node).returncode != 0
    assert target.read_text() == "preserve"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_directory_refused(tmp_path):
    node = tmp_path / "null"
    node.mkdir()
    assert repair(node).returncode != 0
    assert node.is_dir()


def test_wrong_device_refused(tmp_path):
    node = tmp_path / "null"
    make_device(node, minor=5)
    assert repair(node).returncode != 0
    assert os.minor(node.stat().st_rdev) == 5
    assert stat.S_IMODE(node.stat().st_mode) == 0o600
