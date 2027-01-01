from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

_WRAPPER = (
    Path(__file__).resolve().parents[3] / "scripts" / "security" / "gadnet-priv.sh"
)

pytestmark = pytest.mark.skipif(
    sys.platform == "win32"
    or not shutil.which("sh")
    or not shutil.which("flock")
    or not hasattr(os, "geteuid")
    or os.geteuid() != 0,
    reason="needs POSIX sh, flock(1) and root",
)

_LBU_STUB = """#!/bin/sh
[ "$1" = package ] || exit 0
echo "start $$" >> "{log}"
sleep 1
tar -czf "$2" -C "{payload}" .
echo "end $$" >> "{log}"
"""

_FIND_STUB = """#!/bin/sh
echo "{target}"
"""


def _stub(bindir: Path, name: str, body: str) -> None:
    path = bindir / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def test_concurrent_commits_do_not_interleave(tmp_path: Path) -> None:
    log = tmp_path / "lbu.log"
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "marker").write_text("x", encoding="utf-8")
    media = tmp_path / "media"
    media.mkdir()
    target = media / f"{os.uname().nodename}.apkovl.tar.gz"
    with tarfile.open(target, "w:gz") as tf:
        tf.add(payload / "marker", arcname="marker")

    bindir = tmp_path / "bin"
    bindir.mkdir()
    _stub(bindir, "lbu", _LBU_STUB.format(log=log, payload=payload))
    _stub(bindir, "find", _FIND_STUB.format(target=target))
    if not shutil.which("logger"):
        _stub(bindir, "logger", "#!/bin/sh\nexit 0\n")
    env = dict(
        os.environ,
        PATH=f"{bindir}:{os.environ.get('PATH', '')}",
        FAT_BOOT_MOUNT=str(media),
    )

    procs = [
        subprocess.Popen(
            ["sh", str(_WRAPPER), "lbu_commit"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        for _ in range(2)
    ]
    for p in procs:
        _, err = p.communicate(timeout=60)
        assert p.returncode == 0, err.decode()

    events = [line.split() for line in log.read_text().splitlines()]
    assert len(events) in (2, 4), events
    for start, end in zip(events[::2], events[1::2]):
        assert start[0] == "start" and end[0] == "end", events
        assert start[1] == end[1], events
    assert not Path(f"{target}.new").exists()
    with tarfile.open(target, "r:gz") as tf:
        assert "./marker" in tf.getnames()
