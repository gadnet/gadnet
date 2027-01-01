from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SNAP = (
    _ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "network"
    / "iptables-snapshot.sh"
)
_SH = shutil.which("sh")

pytestmark = pytest.mark.skipif(_SH is None, reason="POSIX sh not available")


def _run(tmp_path: Path, planted: bool = False) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake_nft = bindir / "nft"
    fake_nft.write_bytes(b'#!/bin/sh\necho "table inet gadnet { # handle 1"\n')
    fake_nft.chmod(0o755)
    fake_logger = bindir / "logger"
    fake_logger.write_bytes(b"#!/bin/sh\nexit 0\n")
    fake_logger.chmod(0o755)
    logdir = tmp_path / "log"
    logdir.mkdir()
    out = logdir / "nft-stage2-complete.nft"
    if planted:
        out.write_text("old world-readable dump\n", encoding="utf-8")
        out.chmod(0o644)
    env = dict(os.environ)
    env["PATH"] = f"{bindir.as_posix()}{os.pathsep}{env.get('PATH', '')}"
    env["GADNET_SNAPSHOT_DIR"] = logdir.as_posix()
    res = subprocess.run(
        [_SH, _SNAP.as_posix(), "stage2-complete"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    assert res.returncode == 0, res.stderr
    return out


def test_stage2_snapshot_is_written(tmp_path: Path) -> None:
    out = _run(tmp_path)
    text = out.read_text(encoding="utf-8")
    assert "# checkpoint=stage2-complete" in text
    assert "table inet gadnet" in text


@pytest.mark.skipif(os.name == "nt", reason="NTFS has no POSIX modes")
@pytest.mark.parametrize("planted", [False, True])
def test_stage2_snapshot_is_root_only(tmp_path: Path, planted: bool) -> None:
    out = _run(tmp_path, planted=planted)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "old world-readable dump" not in out.read_text(encoding="utf-8")
