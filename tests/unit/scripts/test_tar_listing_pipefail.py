from __future__ import annotations

import re
import shutil
import subprocess
import tarfile
from io import BytesIO
from pathlib import Path

import pytest
from tests.posix_shell import posix_sh

_ROOT = Path(__file__).resolve().parents[3]
_STAGE1 = _ROOT / "router" / "system" / "first-boot" / "lib" / "validation"
_STAGE1 = _STAGE1 / "stage1.sh"
_OPS = _ROOT / "router" / "system" / "first-boot" / "lib" / "lbu" / "operations.sh"

pytestmark = pytest.mark.skipif(
    not (shutil.which("sh") and shutil.which("tar") and shutil.which("timeout")),
    reason="needs sh, tar and timeout",
)


def _posix(p: Path) -> str:
    s = p.as_posix()
    if re.match(r"^[A-Za-z]:/", s):
        s = "/" + s[0].lower() + s[2:]
    return s


def _archive(path: Path, first: str) -> None:
    with tarfile.open(path, "w:gz") as tf:
        names = [first] + [f"var/lib/filler/{'x' * 60}-{i}" for i in range(4000)]
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 0
            tf.addfile(info, BytesIO(b""))


def _bash(script: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    f = tmp_path / "t.sh"
    f.write_bytes(script.encode("utf-8"))
    return subprocess.run(
        [*posix_sh(), _posix(f)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _helper_source() -> str:
    src = _STAGE1.read_text(encoding="utf-8")
    m = re.search(
        r"^_stage1_overlay_has_config\(\) \{\n.*?^\}\n", src, re.MULTILINE | re.DOTALL
    )
    assert m, "_stage1_overlay_has_config not found in stage1.sh"
    return m.group(0)


def test_stage1_helper_sees_config_in_a_large_overlay(tmp_path: Path) -> None:
    ovl = tmp_path / "gadnet.apkovl.tar.gz"
    _archive(ovl, "etc/gadnet/system.conf")
    script = (
        "set -euo pipefail\n"
        + _helper_source()
        + f'if _stage1_overlay_has_config "{_posix(ovl)}"; then echo FOUND; '
        "else echo MISSING; fi\n"
    )
    res = _bash(script, tmp_path)
    assert res.stdout.strip() == "FOUND", res.stderr


def test_stage1_helper_reports_missing_and_corrupt(tmp_path: Path) -> None:
    ovl = tmp_path / "other.tar.gz"
    _archive(ovl, "etc/hostname")
    bad = tmp_path / "corrupt.tar.gz"
    bad.write_bytes(b"\x1f\x8b not really gzip")
    script = (
        "set -euo pipefail\n"
        + _helper_source()
        + f'_stage1_overlay_has_config "{_posix(ovl)}" && echo A || echo a\n'
        + f'_stage1_overlay_has_config "{_posix(bad)}" && echo B || echo b\n'
    )
    res = _bash(script, tmp_path)
    assert res.stdout.split() == ["a", "b"], res.stderr


def test_traversal_check_rejects_an_early_dangerous_path(tmp_path: Path) -> None:
    ovl = tmp_path / "evil.tar.gz"
    _archive(ovl, "../etc/shadow")
    src = _OPS.read_text(encoding="utf-8")
    assert "grep -qE '^\\.\\.\\/|^\\/'" not in src, "SIGPIPE-prone -q idiom is back"
    script = (
        "set -euo pipefail\n"
        f'if [ "$(tar -tzf "{_posix(ovl)}" 2>/dev/null '
        "| grep -cE '^\\.\\.\\/|^\\/')\" != 0 ]; then echo REJECT; "
        "else echo ACCEPT; fi\n"
    )
    res = _bash(script, tmp_path)
    assert res.stdout.strip() == "REJECT", res.stderr
