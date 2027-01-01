from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

_HELPER = (
    Path(__file__).resolve().parents[3] / "scripts" / "security" / "gadnet-priv.sh"
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32"
    or not shutil.which("sh")
    or not hasattr(os, "geteuid")
    or (shutil.which("flock") is not None and os.geteuid() != 0),
    reason="needs POSIX sh and root (or no flock(1))",
)


def _overlay(path: Path, state: str) -> None:
    data = state.encode()
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo("./state")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


def _state(path: Path) -> str | None:
    if not path.is_file():
        return None
    with tarfile.open(path, "r:gz") as tf:
        member = tf.extractfile("./state")
        return member.read().decode() if member else None


@pytest.fixture
def rig(tmp_path: Path):
    payload = tmp_path / "payload"
    payload.mkdir()
    media = tmp_path / "media"
    (media / ".lbu-backup").mkdir(parents=True)
    target = media / "host.apkovl.tar.gz"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stubs = {
        "lbu": f'#!/bin/sh\n[ "$1" = package ] || exit 0\ntar -czf "$2" -C "{payload}" .\n',
        "find": f'#!/bin/sh\necho "{target}"\n',
        "logger": "#!/bin/sh\nexit 0\n",
        "mount": "#!/bin/sh\nexit 1\n",
    }
    for name, body in stubs.items():
        (bindir / name).write_text(body, encoding="utf-8")
        (bindir / name).chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{bindir}:{os.environ.get('PATH', '')}",
        FAT_BOOT_MOUNT=str(media),
    )

    def commit(state: str) -> None:
        (payload / "state").write_text(state, encoding="utf-8")
        proc = subprocess.run(
            ["sh", str(_HELPER), "lbu_commit"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    _overlay(target, "g0")
    shutil.copy(target, f"{target}.prev")
    shutil.copy(target, media / ".lbu-backup" / "backup.apkovl.tar.gz")
    return media, target, commit


def test_one_backup_copy_and_two_previous_generations(rig) -> None:
    media, target, commit = rig
    backup = media / ".lbu-backup" / "backup.apkovl.tar.gz"
    for generation in ("g1", "g2"):
        commit(generation)

    assert _state(target) == "g2"
    assert _state(backup) == "g2"
    assert _state(Path(f"{backup}.1")) == "g1"
    assert _state(Path(f"{backup}.2")) == "g0"
    assert not Path(f"{target}.prev").exists()
    assert (media / ".lbu-backup" / "overlay.md5").read_text().strip()


def test_prev_is_refreshed_when_the_backup_cannot_be_written(rig) -> None:
    media, target, commit = rig
    shutil.rmtree(media / ".lbu-backup")
    (media / ".lbu-backup").write_text("not a directory", encoding="utf-8")

    commit("g1")

    assert _state(target) == "g1"
    assert _state(Path(f"{target}.prev")) == "g1"
