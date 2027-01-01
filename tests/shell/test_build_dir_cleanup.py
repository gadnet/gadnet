from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENV_LIB = ROOT / "image" / "build-lib" / "environment.sh"
BUILD = ROOT / "image" / "build-alpine-image.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"),
    reason="needs POSIX bash",
)


def _bash(body: str) -> subprocess.CompletedProcess[str]:
    script = (
        'info(){ echo "INFO $*" >&2; }; warn(){ echo "WARN $*" >&2; }; '
        f"source '{ENV_LIB}'; {body}"
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


def _dead_pid() -> int:
    proc = subprocess.Popen(["true"])
    proc.wait()
    return proc.pid


def test_leftover_of_a_finished_build_is_removed_and_a_live_one_kept(tmp_path):
    dead = tmp_path / f"gadnet-build-{_dead_pid()}"
    live = tmp_path / f"gadnet-build-{os.getpid()}"
    for directory in (dead, live):
        directory.mkdir()
        (directory / "gadnet-alpine-rpi5.img").write_bytes(b"x")
    result = _bash(f"remove_stale_build_dirs '{tmp_path}'")
    assert result.returncode == 0, result.stderr
    assert not dead.exists()
    assert live.exists()


def test_build_root_is_a_bare_path_even_when_it_cleans_up(tmp_path):
    result = _bash("GADNET_BUILD_MIN_FREE_GB=0 pick_build_root")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "/tmp"


def test_build_moves_to_var_tmp_when_tmp_is_too_small():
    result = _bash("GADNET_BUILD_MIN_FREE_GB=1000000 pick_build_root")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "/var/tmp"


def test_interrupted_build_removes_its_own_directory_unless_asked_to_keep_it():
    text = BUILD.read_text(encoding="utf-8")
    cleanup = text[
        text.index("cleanup_on_exit() {") : text.index("trap cleanup_on_exit EXIT")
    ]
    assert 'rm -rf -- "$BUILD_DIR"' in cleanup
    assert "GADNET_KEEP_FAILED_BUILD" in cleanup
    assert "*/gadnet-build-$$" in cleanup


def test_go_gets_a_module_cache_without_home_or_gopath(tmp_path):
    verification = ROOT / "image" / "build-lib" / "verification.sh"
    script = (
        "info(){ :; }; warn(){ :; }; error(){ :; }; log(){ :; }; "
        f"source '{verification}'; ensure_go_env; "
        'printf "%s|%s|%s" "$GOPATH" "$GOMODCACHE" "$GOCACHE"'
    )
    result = subprocess.run(
        [
            "env",
            "-i",
            "PATH=/usr/bin:/bin",
            f"GADNET_TMP_CACHE_ROOT={tmp_path}",
            "bash",
            "-c",
            script,
        ],
        capture_output=True,
        text=True,
    )
    gopath, modcache, gocache = result.stdout.split("|")
    assert gopath == f"{tmp_path}/gadnet-go"
    assert modcache == f"{tmp_path}/gadnet-go-modcache"
    assert gocache == f"{tmp_path}/gadnet-go-buildcache"
    assert Path(modcache).is_dir()
