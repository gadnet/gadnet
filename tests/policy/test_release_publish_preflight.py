from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
LIB = REPO / "release" / "publishing" / "release-publish.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("git") is None,
    reason="bash and git are required",
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    repo = tmp_path / "alpine"
    (repo / "release/notes").mkdir(parents=True)
    (repo / "release/notes" / "9.9.9.json").write_text("{}", encoding="utf-8")
    (repo / "scripts" / "tools").mkdir(parents=True)
    (repo / "scripts" / "a.sh").write_text("a\n", encoding="utf-8")
    (repo / "scripts" / "tools" / "t.py").write_text("t\n", encoding="utf-8")
    (repo / "scripts" / "tools" / "build_card_updater.sh").write_text(
        "#!/bin/bash\nexit 0\n", encoding="utf-8"
    )
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init")

    us = tmp_path / "gadnet-strona" / "update-server"
    (us / "tools").mkdir(parents=True)
    (us / "tools" / "publish_release.py").write_text("", encoding="utf-8")
    (us / "releases" / "stable").mkdir(parents=True)
    (us / "releases" / "stable" / "manifest.json").write_text("{}", encoding="utf-8")
    keys = tmp_path / "gadnet-release-keys"
    keys.mkdir()
    (keys / "release-prod-slhdsa-priv.pem").write_text("", encoding="utf-8")

    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "docker").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (stub / "docker").chmod(0o755)
    return repo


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
    return shutil.which("bash") or ""


def _preflight(repo: Path, **env: str) -> subprocess.CompletedProcess[str]:
    script = (
        'stub="$STUB_DIR"; command -v cygpath >/dev/null && stub="$(cygpath -u "$stub")"; '
        'export PATH="$stub:$PATH"; source "$LIB"; publish_release_preflight 9.9.9'
    )
    full_env = {k: v for k, v in os.environ.items() if not k.startswith("GADNET_")}
    full_env.update(
        PROJECT_ROOT=repo.as_posix(),
        STUB_DIR=(repo.parent / "bin").as_posix(),
        LIB=LIB.as_posix(),
        **env,
    )
    return subprocess.run(
        [_bash(), "-c", script],
        capture_output=True,
        text=True,
        env=full_env,
        timeout=60,
    )


def test_clean_tree_passes(tree: Path) -> None:
    res = _preflight(tree)
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    "path",
    [
        "scripts/a.sh",
        "image/build-alpine-image.sh",
        "router/system/udev/test.rules",
        "release/server/prepare-update-system.sh",
    ],
)
def test_dirty_shipped_file_fails_and_names_it(tree: Path, path: str) -> None:
    target = tree / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed\n", encoding="utf-8")
    if path != "scripts/a.sh":
        _git(tree, "add", path)
    res = _preflight(tree)
    assert res.returncode == 1
    out = res.stdout + res.stderr
    assert path in out
    assert "GADNET_PUBLISH=0" in out


def test_dirty_excluded_tools_passes(tree: Path) -> None:
    (tree / "scripts" / "tools" / "t.py").write_text("changed\n", encoding="utf-8")
    assert _preflight(tree).returncode == 0


def test_build_without_notes_is_not_a_release(tree: Path) -> None:
    (tree / "scripts" / "a.sh").write_text("changed\n", encoding="utf-8")
    (tree / "release/notes" / "9.9.9.json").unlink()
    assert _preflight(tree).returncode == 0


def test_publish_off_skips_the_check(tree: Path) -> None:
    (tree / "scripts" / "a.sh").write_text("changed\n", encoding="utf-8")
    assert _preflight(tree, GADNET_PUBLISH="0").returncode == 0


def test_missing_signing_key_fails(tree: Path) -> None:
    (tree.parent / "gadnet-release-keys" / "release-prod-slhdsa-priv.pem").unlink()
    res = _preflight(tree)
    assert res.returncode == 1
    assert "signing key" in res.stdout + res.stderr


def test_missing_updater_build_tools_fails_before_image_build(tree: Path) -> None:
    (tree / "scripts/tools/build_card_updater.sh").write_text("#!/bin/bash\nexit 1\n")
    result = _preflight(tree)
    assert result.returncode == 1
    assert "Card Updater build tools are missing" in result.stdout + result.stderr


def test_stale_prebuilt_updater_is_refused_before_image_build(tree: Path) -> None:
    result = _preflight(tree, GADNET_CARD_UPDATER_DIR=str(tree / "missing-tools"))
    assert result.returncode == 1
    assert "supplied Card Updater build" in result.stdout + result.stderr


def test_a_clone_without_gadnet_keys_builds_without_publishing(tree: Path) -> None:
    shutil.rmtree(tree.parent / "gadnet-strona")
    shutil.rmtree(tree.parent / "gadnet-release-keys")
    res = _preflight(tree)
    assert res.returncode == 0, res.stderr
    assert "not published" in res.stdout
    for env in ({"GADNET_RELEASE_BUILD": "1"}, {"GADNET_PUBLISH": "1"}):
        assert _preflight(tree, **env).returncode == 1
