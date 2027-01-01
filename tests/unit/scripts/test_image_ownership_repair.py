import os
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "image/build-lib/image-ownership.sh"
pytestmark = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires root for numeric ownership",
)


def run_repair(image):
    return subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; MOUNT_DIR="$2"; log() { :; }; info() { :; }; error() { echo "$*" >&2; }; repair_image_ownership',
            "test",
            str(LIB),
            str(image),
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_repairs_dot_archive_and_preserves_service_owners(tmp_path):
    image = tmp_path / "image"
    for rel in [
        "etc/apk",
        "usr/local/share/gadnet",
        "data/models/piper",
        "opt/gadnet/api",
        "var/lib/redis",
    ]:
        (image / rel).mkdir(parents=True, exist_ok=True)
    (image / "etc/alpine-release").write_text("3.24\n")
    app = image / "opt/gadnet/api/main.py"
    app.write_text("# application\n")
    app.chmod(0o777)
    os.chown(app, 1000, 1000)
    model = image / "data/models/piper/darkman.onnx"
    model.write_bytes(b"voice")
    os.chown(model, 1000, 1000)
    state = image / "var/lib/redis/dump.rdb"
    state.write_bytes(b"redis state")
    os.chown(state.parent, 101, 102)
    os.chown(state, 101, 102)
    archive = tmp_path / "metadata.tar"
    with tarfile.open(archive, "w") as stream:
        for name in [
            ".",
            "./usr",
            "./usr/local",
            "./usr/local/share",
            "./usr/local/share/gadnet",
            "./data",
            "./data/models",
            "./data/models/piper",
        ]:
            member = tarfile.TarInfo(name)
            member.type, member.uid, member.gid, member.mode = (
                tarfile.DIRTYPE,
                1000,
                1000,
                0o777,
            )
            stream.addfile(member)
    subprocess.run(["tar", "-xf", str(archive), "-C", str(image)], check=True)
    assert image.stat().st_uid == 1000
    result = run_repair(image)
    assert result.returncode == 0, result.stderr
    for rel in [
        "",
        "usr",
        "usr/local",
        "usr/local/share/gadnet",
        "data",
        "data/models/piper",
    ]:
        stat = (image / rel).stat()
        assert (stat.st_uid, stat.st_gid, stat.st_mode & 0o7777) == (0, 0, 0o755)
    assert (app.stat().st_uid, app.stat().st_gid, app.stat().st_mode & 0o22) == (
        0,
        0,
        0,
    )
    assert (model.stat().st_uid, model.stat().st_mode & 0o777) == (0, 0o644)
    assert (state.stat().st_uid, state.stat().st_gid, state.read_bytes()) == (
        101,
        102,
        b"redis state",
    )
    assert (state.parent.stat().st_uid, state.parent.stat().st_gid) == (101, 102)
    assert run_repair(image).returncode == 0


def test_refuses_host_root_and_symlink_escape(tmp_path):
    assert run_repair(Path("/")).returncode != 0
    image = tmp_path / "image"
    (image / "etc/apk").mkdir(parents=True)
    (image / "etc/alpine-release").write_text("3.24\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    os.chown(outside, 1000, 1000)
    (image / "usr").symlink_to(outside, target_is_directory=True)
    assert run_repair(image).returncode != 0
    assert outside.stat().st_uid == 1000
