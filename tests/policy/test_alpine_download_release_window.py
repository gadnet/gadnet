from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "image" / "build-lib" / "alpine-download.sh"
ARCH = "aarch64"


def _bash() -> str:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        found = shutil.which("bash")
        if found and "system32" not in found.lower():
            return found
        pytest.skip("no usable bash on this host")
    found = shutil.which("bash")
    if not found:
        pytest.skip("bash unavailable")
    return found


@pytest.fixture(scope="module", autouse=True)
def _require_script() -> None:
    if not SCRIPT.exists():
        pytest.skip("alpine-download.sh missing")


def _index(*names: str) -> str:
    return "\n".join(f'<a href="{n}">{n}</a>' for n in names) + "\n"


def _release(patch: str, *, signed: bool) -> list[str]:
    base = f"alpine-minirootfs-{patch}-{ARCH}.tar.gz"
    files = [base, f"{base}.sha256", f"{base}.sha512"]
    if signed:
        files.append(f"{base}.asc")
    return files


def _run(harness: str, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [_bash(), "-c", harness],
        cwd=REPO,
        capture_output=True,
        timeout=30,
        env={**env, "PATH": os.environ["PATH"]},
    )


def _detect(index: str, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    harness = """
log() { :; }
info() { :; }
error() { printf '%s\\n' "$*" >&2; }
warn() { printf '%s\\n' "$*" >&2; }
curl() { cat "$INDEX_FILE"; }
source image/build-lib/alpine-download.sh
detect_latest_alpine_patch
"""
    return _run(harness, env | {"INDEX_FILE": index})


@pytest.fixture
def index_file(tmp_path: Path):
    def write(*files: str) -> str:
        path = tmp_path / "index.html"
        path.write_bytes(_index(*files).encode("utf-8"))
        return path.as_posix()

    return write


BASE_ENV = {"ALPINE_VERSION": "3.24", "ALPINE_ARCH": ARCH}


def test_unsigned_newest_patch_is_skipped_for_the_previous_signed_one(
    index_file,
) -> None:
    index = index_file(
        *_release("3.24.1", signed=True), *_release("3.24.2", signed=False)
    )
    proc = _detect(index, BASE_ENV)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == b"3.24.1"
    assert b"3.24.2" in proc.stderr, "the skipped release must be named"


def test_signed_newest_patch_wins(index_file) -> None:
    index = index_file(
        *_release("3.24.1", signed=True), *_release("3.24.2", signed=True)
    )
    proc = _detect(index, BASE_ENV)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == b"3.24.2"


def test_strict_gpg_off_keeps_newest_tarball(index_file) -> None:
    index = index_file(
        *_release("3.24.1", signed=True), *_release("3.24.2", signed=False)
    )
    proc = _detect(index, BASE_ENV | {"STRICT_GPG": "0"})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == b"3.24.2"


def test_no_signed_release_falls_back_to_dot_zero(index_file) -> None:
    index = index_file(*_release("3.24.2", signed=False))
    proc = _detect(index, BASE_ENV)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == b"3.24.0"


def test_cached_tarball_without_signature_fetches_it_on_the_next_run(
    tmp_path: Path,
) -> None:
    cache = tmp_path / "cache"
    alpine = cache / "alpine"
    alpine.mkdir(parents=True)
    tarball = alpine / f"alpine-minirootfs-3.24.2-{ARCH}.tar.gz"
    tarball.write_bytes(b"not really a tarball")
    (alpine / f"{tarball.name}.sha256").write_bytes(b"deadbeef  x\n")
    assert not (alpine / f"{tarball.name}.asc").exists()

    index = tmp_path / "index.html"
    index.write_bytes(_index(*_release("3.24.2", signed=True)).encode("utf-8"))

    harness = """
log() { :; }
info() { :; }
error() { printf '%s\\n' "$*" >&2; }
warn() { printf '%s\\n' "$*" >&2; }
gpg() { return 0; }
curl() {
    local out=""
    while [ $# -gt 0 ]; do
        case "$1" in
            -o) out="$2"; shift ;;
        esac
        shift
    done
    case "$out" in
        "")           cat "$INDEX_FILE" ;;
        *.tar.gz.asc) printf 'FAKE SIGNATURE\\n' > "$out" ;;
        *)            return 22 ;;
    esac
}
source image/build-lib/alpine-download.sh
setup_alpine_keys() { :; }
check_alpine_freshness() { return 0; }
download_alpine
"""
    proc = _run(
        harness,
        BASE_ENV | {"CACHE_DIR": cache.as_posix(), "INDEX_FILE": index.as_posix()},
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert (alpine / f"{tarball.name}.asc").exists(), "signature was not fetched"
    assert (alpine / f"{tarball.name}.verified").exists(), "cache not re-verified"
