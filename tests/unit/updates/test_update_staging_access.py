from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

grp = pytest.importorskip("grp")
pwd = pytest.importorskip("pwd")

LIB = Path("scripts/lib/update-state.sh").resolve()
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0,
    reason="real ownership and privilege dropping require Linux root",
)


@pytest.fixture
def staging_root():
    with tempfile.TemporaryDirectory(prefix="gadnet-staging-test-", dir="/tmp") as name:
        root = Path(name)
        root.chmod(0o755)
        yield root


def prepare(path: Path, protected: Path):
    account = pwd.getpwnam("nobody")
    group = grp.getgrgid(account.pw_gid).gr_name
    return subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; ust_prepare_service_staging "$2" "$3" "$4"',
            "test",
            str(LIB),
            str(path),
            account.pw_name,
            group,
        ],
        env={**os.environ, "UPDATE_ROOT_STAGING_DIR": str(protected)},
        text=True,
        capture_output=True,
    )


def test_root_owned_downloads_are_repaired_and_service_can_write(staging_root):
    staging = staging_root / "updates"
    bundle = staging / "bundle"
    bundle.mkdir(parents=True, mode=0o700)
    staging.chmod(0o700)
    old = bundle / "old.tar.gz"
    old.write_text("old")
    protected = staging_root / "root-only"
    protected.mkdir(mode=0o700)
    result = prepare(staging, protected)
    assert result.returncode == 0, result.stderr
    user = pwd.getpwnam("nobody")
    for directory in (staging, bundle):
        assert directory.stat().st_uid == user.pw_uid
        assert directory.stat().st_gid == user.pw_gid
        assert directory.stat().st_mode & 0o777 == 0o750
    assert protected.stat().st_uid == 0
    assert protected.stat().st_mode & 0o777 == 0o700
    script = "from pathlib import Path; import sys; p=Path(sys.argv[1]); list(p.iterdir()); (p/'old.tar.gz').unlink(); (p/'new.part').write_text('download')"
    check = subprocess.run(
        [sys.executable, "-I", "-c", script, str(bundle)],
        user=user.pw_uid,
        group=user.pw_gid,
        extra_groups=[],
        capture_output=True,
        text=True,
    )
    assert check.returncode == 0, check.stderr
    assert prepare(staging, protected).returncode == 0


def test_missing_directories_are_created(staging_root):
    staging = staging_root / "custom updates"
    result = prepare(staging, staging_root / "protected")
    assert result.returncode == 0, result.stderr
    assert (staging / "bundle").is_dir()
    assert (staging / "bundle").stat().st_uid == pwd.getpwnam("nobody").pw_uid


@pytest.mark.parametrize("ancestor", [False, True])
def test_symlinks_never_transfer_ownership_of_the_target(staging_root, ancestor):
    target = staging_root / "secret"
    target.mkdir(mode=0o700)
    staging = staging_root / "updates"
    if ancestor:
        staging.symlink_to(target, target_is_directory=True)
    else:
        staging.mkdir()
        (staging / "bundle").symlink_to(target, target_is_directory=True)
    assert prepare(staging, staging_root / "protected").returncode != 0
    assert target.stat().st_uid == 0
    assert target.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("case", ["same", "child", "parent", "root", "slashes", "dot"])
def test_root_store_and_ambiguous_paths_are_refused(staging_root, case):
    protected = staging_root / "protected"
    protected.mkdir(mode=0o700)
    paths = {
        "same": protected,
        "child": protected / "downloads",
        "parent": staging_root,
        "root": Path("/"),
        "slashes": Path("//"),
        "dot": staging_root / ".." / "escape",
    }
    assert prepare(paths[case], protected).returncode != 0
    assert protected.stat().st_uid == 0
    assert protected.stat().st_mode & 0o777 == 0o700
