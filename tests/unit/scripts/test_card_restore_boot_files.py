from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

_LIB = Path(__file__).resolve().parents[3] / "scripts/lib/card-restore.sh"
pytestmark = pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash"), reason="needs POSIX bash"
)


def _copy(boot: Path, work: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "bash",
            "-c",
            'source "$1"; _reflash_copy_boot_files "$2" "$3"',
            "restore-test",
            str(_LIB),
            str(boot),
            str(work),
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )


def test_boot_verifier_and_unusual_filenames_are_copied(tmp_path: Path) -> None:
    boot, work = tmp_path / "boot", tmp_path / "work"
    boot.mkdir()
    (work / "boot/gadnet").mkdir(parents=True)
    (work / "boot/gadnet/apkovl-pubkey.slhdsa.pem").write_text("old-router-key")
    (work / "boot/.gadnet-provisioned").touch()
    unusual = "a file\nwith a newline"
    (work / "boot" / unusual).write_text("keep")
    (work / "boot/old.apkovl.tar.gz").write_text("old overlay must stay out")
    (work / "boot/old.apkovl.tar.gz.slhdsa.sig").write_text("old signature")
    result = _copy(boot, work)
    assert result.returncode == 0, result.stderr
    assert (boot / "gadnet/apkovl-pubkey.slhdsa.pem").read_text() == "old-router-key"
    assert (boot / ".gadnet-provisioned").is_file()
    assert (boot / unusual).read_text() == "keep"
    assert not (boot / "old.apkovl.tar.gz").exists()
    assert not (boot / "old.apkovl.tar.gz.slhdsa.sig").exists()
    assert not list(work.glob("boot-files.*"))
    body = (
        _LIB.read_text().split("_reflash_copy_boot_files() {", 1)[1].split("\n}", 1)[0]
    )
    assert "< <(" not in body


def test_boot_key_copy_failure_is_not_reported_as_success(tmp_path: Path) -> None:
    boot, work = tmp_path / "boot", tmp_path / "work"
    boot.mkdir()
    (boot / "gadnet").write_text("blocks the verifier directory")
    (work / "boot/gadnet").mkdir(parents=True)
    (work / "boot/gadnet/apkovl-pubkey.slhdsa.pem").write_text("old-router-key")
    result = _copy(boot, work)
    assert result.returncode != 0
    assert not list(work.glob("boot-files.*"))
