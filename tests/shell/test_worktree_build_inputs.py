from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "image" / "build-lib" / "worktree-inputs.sh"
VOICE = ROOT / "image" / "build-lib" / "voice-assets.py"
OPENSSL_CACHE = "scripts/deployment/.cache/openssl-security/probe-1"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash") or not shutil.which("git"),
    reason="needs POSIX bash and git",
)


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


def _repo(tmp_path: Path) -> tuple[Path, Path]:
    main = tmp_path / "main"
    (main / "image" / "build-lib").mkdir(parents=True)
    shutil.copy(LIB, main / "image" / "build-lib" / LIB.name)
    shutil.copy(VOICE, main / "image" / "build-lib" / VOICE.name)
    (main / "router/api/admin/voice").mkdir(parents=True)
    (main / "router/api/admin/voice/engine.py").write_text(
        'MODEL_FILENAME = "llm.gguf"\nMODEL_SHA256 = "x"\n', encoding="utf-8"
    )
    (main / "config").mkdir(parents=True, exist_ok=True)
    (main / "config/piper-voices.json").write_text(
        '{"files": {"pl_PL-test-low.onnx": "x"}}', encoding="utf-8"
    )
    (main / "config/whisper-runtime.conf").write_text(
        "WHISPER_MODEL_FILENAME=stt.bin\nWHISPER_MODEL_SHA256=x\n", encoding="utf-8"
    )
    (main / ".gitignore").write_text(
        "/config/fleet/\n/config/firmware-hashes.conf\n/scripts/deployment/.cache/\n"
        "/artifacts/\n/.sbom-npm/\n/data/\n",
        encoding="utf-8",
    )
    _git(main, "init", "-q")
    _git(main, "add", "-A")
    _git(main, "commit", "-qm", "init")
    (main / OPENSSL_CACHE).mkdir(parents=True)
    (main / OPENSSL_CACHE / "security-regression").write_bytes(b"x")
    (main / "config" / "fleet").mkdir(parents=True)
    (main / "config" / "fleet" / "gadnet-fleet-1.key").write_text("k", encoding="utf-8")
    (main / "config" / "firmware-hashes.conf").write_text("X=1\n", encoding="utf-8")
    (main / "artifacts").mkdir()
    (main / "artifacts" / "sbom-python-0.1.80.json").write_text("{}", encoding="utf-8")
    (main / "artifacts" / "cve-0.1.80.json").write_text("{}", encoding="utf-8")
    (main / "artifacts" / "unrelated-review").mkdir()
    (main / "data/models/piper").mkdir(parents=True)
    for rel in ("llm.gguf", "piper/pl_PL-test-low.onnx", "stt.bin"):
        (main / "data/models" / rel).write_bytes(b"m")
    (main / "data/private-state.json").write_text("{}", encoding="utf-8")
    work = tmp_path / "wt"
    _git(main, "worktree", "add", "-q", "--detach", str(work))
    return main, work


def _run(work: Path, release: bool = True) -> subprocess.CompletedProcess[str]:
    script = (
        'set -u; info(){ echo "INFO $*"; }; error(){ echo "ERROR $*"; }; '
        f"PROJECT_ROOT='{work}'; CACHE_DIR='{work}/scripts/deployment/.cache'; "
        f"GADNET_RELEASE_BUILD={'1' if release else '0'}; "
        f"export GADNET_MODEL_BASE_URL='{(work.parent / 'mirror').as_uri()}'; "
        f"source '{work}/image/build-lib/worktree-inputs.sh'; "
        "seed_worktree_inputs && verify_build_inputs"
    )
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True)


def test_worktree_build_seeds_ignored_inputs_from_the_main_checkout(tmp_path):
    _main, work = _repo(tmp_path)
    result = _run(work)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (work / OPENSSL_CACHE / "security-regression").is_file()
    assert (work / "config/fleet/gadnet-fleet-1.key").is_file()
    assert (work / "config/firmware-hashes.conf").is_file()
    assert (work / "artifacts/sbom-python-0.1.80.json").is_file()
    assert (work / "artifacts/cve-0.1.80.json").is_file()
    assert not (work / "artifacts/unrelated-review").exists()
    for rel in ("llm.gguf", "piper/pl_PL-test-low.onnx", "stt.bin"):
        assert (work / "data/models" / rel).is_file()
    assert not (work / "data/private-state.json").exists()


def test_worktree_inputs_already_present_are_not_overwritten(tmp_path):
    _main, work = _repo(tmp_path)
    (work / "config").mkdir(exist_ok=True)
    (work / "config/firmware-hashes.conf").write_text("LOCAL=1\n", encoding="utf-8")
    assert _run(work).returncode == 0
    assert (work / "config/firmware-hashes.conf").read_text(
        encoding="utf-8"
    ) == "LOCAL=1\n"


def test_build_stops_before_phase_one_when_an_input_exists_nowhere(tmp_path):
    main, work = _repo(tmp_path)
    shutil.rmtree(main / "config/fleet")
    (main / "data/models/llm.gguf").unlink()
    result = _run(work)
    assert result.returncode != 0
    assert "config/fleet" in result.stdout
    assert "voice models" in result.stdout


def test_worktree_build_points_tool_lookups_at_the_main_checkout(tmp_path):
    main, work = _repo(tmp_path)
    script = (
        "set -u; info(){ :; }; error(){ :; }; "
        f"PROJECT_ROOT='{work}'; "
        f"source '{work}/image/build-lib/worktree-inputs.sh'; "
        'seed_worktree_inputs; printf "%s" "$GADNET_MAIN_CHECKOUT"'
    )
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert result.stdout == str(main.resolve())


def test_a_fresh_clone_needs_no_gadnet_key(tmp_path):
    main, work = _repo(tmp_path)
    shutil.rmtree(main / "scripts/deployment/.cache")
    shutil.rmtree(main / "config/fleet")
    result = _run(work, release=False)
    assert result.returncode == 0, result.stdout + result.stderr
