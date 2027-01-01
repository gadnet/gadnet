import hashlib
import os
import subprocess
import time
from pathlib import Path

from scripts.tools import clean_workspace
from scripts.tools.clean_workspace import clean, workspace_root


def test_cleanup_targets_only_old_generated_files(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text(
        "/output/\n/out/\n/.tmp/\n/scripts/deployment/build/\n", encoding="utf-8"
    )
    expired = (
        "output/gadnet-browser-0.2.9.apk",
        "output/gadnet-browser-0.2.9.apk.sig.json",
        "out/images/gadnet-0.1.9.img.gz",
        "out/images/gadnet-0.1.9.bmap",
        "out/cache/ruff/old",
        ".tmp/expired.log",
    )
    preserved = (
        "output/gadnet-browser-0.2.10.apk",
        "output/gadnet-browser-0.2.10.apk.sig.json",
        "output/gadnet-browser-0.2.2-setup.exe",
        "out/images/gadnet-0.1.10.img.gz",
        "out/images/gadnet-0.1.1.img.gz",
        ".tmp/router-release-0179/build/publish-0.1.79.tar.gz",
        "scripts/deployment/build/release-0.1.78/publish-0.1.78.tar.gz",
        "out/graphify/graph.json",
    )
    old = time.time() - 8 * 86400
    for name in (*expired, *preserved, "out/cache/ruff/recent"):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("test data", encoding="utf-8")
        if not name.endswith("/recent"):
            os.utime(path, (old, old))
    subprocess.run(
        ["git", "-C", str(root), "add", "-f", "--", "out/images/gadnet-0.1.1.img.gz"],
        check=True,
    )
    for name in ("output/gadnet-browser-0.2.10.apk", "out/images/gadnet-0.1.10.img.gz"):
        artifact = root / name
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        artifact.with_name(artifact.name + ".sha256").write_text(
            f"{digest}  {artifact.name}\n", encoding="ascii"
        )

    assert clean(root, apply=False, min_age_days=7) == 0
    assert all((root / name).is_file() for name in expired)
    assert clean(root, apply=True, min_age_days=7) == 0
    assert all(not (root / name).exists() for name in expired)
    assert all(
        (root / name).is_file() for name in (*preserved, "out/cache/ruff/recent")
    )


def test_cleanup_preserves_verified_image_when_newer_image_is_partial(tmp_path: Path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text("/out/\n", encoding="ascii")
    images = tmp_path / "out" / "images"
    images.mkdir(parents=True)
    previous = images / "gadnet-0.1.78.img.gz"
    previous.write_bytes(b"complete previous image")
    expired = time.time() - 8 * 86400
    os.utime(previous, (expired, expired))
    latest = images / "gadnet-0.1.79.img.gz"
    latest.write_bytes(b"x")
    latest.with_name(latest.name + ".sha256").write_text(
        hashlib.sha256(b"complete newer image").hexdigest(), encoding="ascii"
    )

    assert clean(tmp_path.resolve(), apply=True, min_age_days=7) == 0
    assert previous.exists()


def test_cleanup_rechecks_the_replacement_before_deleting(tmp_path: Path, monkeypatch):
    root = tmp_path.resolve()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / ".gitignore").write_text("/out/\n", encoding="ascii")
    images = root / "out" / "images"
    images.mkdir(parents=True)
    previous = images / "gadnet-0.1.78.img.gz"
    previous.write_bytes(b"previous image")
    expired = time.time() - 8 * 86400
    os.utime(previous, (expired, expired))
    latest = images / "gadnet-0.1.79.img.gz"
    latest.write_bytes(b"verified image")
    latest.with_name(latest.name + ".sha256").write_text(
        hashlib.sha256(latest.read_bytes()).hexdigest(), encoding="ascii"
    )
    select = clean_workspace.release_candidates

    def select_then_replace(*args):
        candidates = select(*args)
        assert previous.relative_to(root) in candidates
        latest.write_bytes(b"incomplete replacement")
        return candidates

    monkeypatch.setattr(clean_workspace, "release_candidates", select_then_replace)
    assert clean(root, apply=True, min_age_days=7) == 0
    assert previous.read_bytes() == b"previous image"


def test_release_worktree_targets_main_workspace(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    git = ["git", "-C", str(root)]
    subprocess.run(
        [
            *git,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.test",
            "commit",
            "--allow-empty",
            "-qm",
            "test",
        ],
        check=True,
    )
    checkout = root / ".tmp/router-release-0179"
    subprocess.run(
        [*git, "worktree", "add", "-q", "--detach", str(checkout)], check=True
    )
    assert workspace_root(checkout) == root
