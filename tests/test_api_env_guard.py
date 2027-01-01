from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_GUARD = _REPO / "image" / "build-lib" / "gadnet-install.sh"

_STUBS = 'error(){ printf "%s\\n" "$*" >&2; }; info(){ :; }; warn(){ :; }; log(){ :; };'

pytestmark = pytest.mark.skipif(
    os.name == "nt", reason="needs POSIX symlink + bash semantics"
)


def _run(project_root: Path) -> subprocess.CompletedProcess:
    script = f'{_STUBS} source "{_GUARD}"; assert_no_api_env_files "{project_root}"'
    return subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, timeout=30
    )


def _tree(tmp_path: Path) -> Path:
    (tmp_path / "api").mkdir()
    return tmp_path


def test_clean_tree_passes(tmp_path):
    assert _run(_tree(tmp_path)).returncode == 0


def test_regular_env_file_is_fatal_with_fixture_wording(tmp_path):
    root = _tree(tmp_path)
    (root / "api" / ".env").write_text("JWT_SECRET_KEY=x\n")
    res = _run(root)
    assert res.returncode == 1
    assert "FILE" in res.stderr
    assert "dev/.env.local" in res.stderr


def test_symlink_is_fatal_and_names_the_target(tmp_path):
    root = _tree(tmp_path)
    (root / "api" / ".env").symlink_to("/etc/gadnet/config.env")
    res = _run(root)
    assert res.returncode == 1
    assert "SYMLINK" in res.stderr
    assert "/etc/gadnet/config.env" in res.stderr
    assert "dev test fixtures" not in res.stderr


def test_dangling_symlink_still_caught(tmp_path):
    root = _tree(tmp_path)
    (root / "api" / ".env").symlink_to(tmp_path / "nope" / "config.env")
    assert _run(root).returncode == 1


def test_dotted_variant_caught(tmp_path):
    root = _tree(tmp_path)
    (root / "api" / ".env.local").write_text("X=1\n")
    assert _run(root).returncode == 1


def test_rsync_never_dereferences_symlinks():
    txt = _GUARD.read_text(encoding="utf-8", errors="replace")
    assert "--copy-links" not in txt
    for line in txt.splitlines():
        if line.strip().startswith("rsync "):
            assert " -L" not in line, f"rsync -L would inline symlinked secrets: {line}"


def test_cp_fallback_preserves_symlinks():
    txt = _GUARD.read_text(encoding="utf-8", errors="replace")
    for line in txt.splitlines():
        stripped = line.strip()
        if stripped.startswith("cp -") and "$PROJECT_ROOT/api" in stripped:
            assert stripped.startswith(
                "cp -a "
            ), f"cp fallback must preserve symlinks: {stripped}"
