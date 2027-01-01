from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
HEALTH = REPO / "router" / "scripts" / "validation" / "post-reboot-health-check.sh"
REDIS = REPO / "router" / "system" / "first-boot" / "lib" / "apps" / "redis.sh"


def _bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _run(script: str, stdin: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(BASH), "-c", script],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )


def _function(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.MULTILINE | re.DOTALL)
    assert match, f"{name} not found in {path.name}"
    return match.group(0)


def test_running_stage2_is_detected_from_the_marker_stage2_writes(
    tmp_path: Path,
) -> None:
    root = tmp_path.as_posix()
    fn = (
        _function(HEALTH, "detect_stage_context")
        .replace("/tmp/.stage1-needs-restart", f"{root}/tmp/.stage1-needs-restart")
        .replace("/etc/gadnet", f"{root}/etc")
        .replace("/var/lib/gadnet", f"{root}/var")
    )
    (tmp_path / "etc").mkdir()
    (tmp_path / "var").mkdir()
    (tmp_path / "tmp").mkdir()
    (tmp_path / "etc" / ".stage1-completed").write_text("", encoding="utf-8")
    (tmp_path / "etc" / ".stage2-in-progress").write_text("", encoding="utf-8")

    result = _run(fn + "\ndetect_stage_context\n")

    assert result.stdout.strip() == "stage2", result.stdout + result.stderr


def test_crng_check_survives_pipefail_with_a_long_dmesg() -> None:
    text = REDIS.read_text(encoding="utf-8")
    start = text.index("    local _dmesg_out\n")
    end = text.index("    fi\n", text.index("CRNG init NOT confirmed")) + len(
        "    fi\n"
    )
    block = text[start:end]
    script = (
        "set -euo pipefail\n"
        "dmesg() { echo '[    0.5] random: crng init done'; head -c 300000 /dev/zero | tr '\\0' 'x'; echo; }\n"
        'log() { echo "LOG $*"; }\n'
        'warn() { echo "WARN $*"; }\n'
        "check() {\n" + block + "}\n"
        "check\n"
    )
    result = _run(script)
    assert result.returncode == 0, result.stderr
    assert "CRNG init done (per dmesg)" in result.stdout, result.stdout
    assert "NOT confirmed" not in result.stdout
