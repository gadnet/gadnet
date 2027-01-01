from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

HELPER = Path("scripts/lib/encrypted-store-access.sh").resolve()
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or os.geteuid() != 0,
    reason="real ownership and privilege dropping require Linux root",
)

WEB, WORKER, ENFORCER, GROUP = 1, 2, 3, 1
DIRS = ("ml", "threat-ip", "audit")
OLD_FILES = {
    "ml/anomaly_model.v3.0.joblib": 0o644,
    "ml/tier3_behavioral.json": 0o600,
    "threat-ip/state.json": 0o600,
    "audit/chain-head-2026-12-25.txt": 0o644,
}
REPLACE = """
import os, sys, tempfile
path = sys.argv[1]
open(path).read()
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
os.close(fd)
os.replace(tmp, path)
"""


@pytest.fixture
def data():
    with tempfile.TemporaryDirectory(prefix="gadnet-state-test-", dir="/tmp") as name:
        root = Path(name)
        root.chmod(0o755)
        lib = root / "lib"
        lib.mkdir()
        os.chown(lib, WEB, GROUP)
        lib.chmod(0o2770)
        yield lib


@pytest.fixture
def updated_card(data):
    for name in DIRS:
        (data / name).mkdir()
        os.chown(data / name, WEB, GROUP)
        (data / name).chmod(0o2755)
    for name, mode in OLD_FILES.items():
        (data / name).write_text("old")
        os.chown(data / name, WEB, GROUP)
        (data / name).chmod(mode)
    return data


def prepare(data: Path, **env: str) -> subprocess.CompletedProcess[str]:
    clean = {k: v for k, v in os.environ.items() if k != "THREAT_IP_CACHE_DIR"}
    return subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; ensure_shared_state_dirs "$2" daemon daemon',
            "test",
            str(HELPER),
            str(data),
        ],
        env={**clean, **env},
        capture_output=True,
        text=True,
    )


def replace_as(uid: int, path: Path) -> bool:
    result = subprocess.run(
        [sys.executable, "-I", "-c", REPLACE, str(path)],
        user=uid,
        group=GROUP,
        extra_groups=[],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0 or "PermissionError" in result.stderr, result.stderr
    return result.returncode == 0


@pytest.mark.parametrize("name", OLD_FILES)
def test_worker_replaces_files_of_an_updated_card(updated_card, name):
    assert not replace_as(WORKER, updated_card / name)
    result = prepare(updated_card)
    assert result.returncode == 0, result.stderr
    assert (updated_card / name).stat().st_uid == WEB
    for uid in (WORKER, ENFORCER, WEB):
        (updated_card / name).chmod(0o640)
        assert replace_as(uid, updated_card / name)


def test_fresh_card_gets_the_directories(data):
    assert prepare(data).returncode == 0
    for name in DIRS:
        info = (data / name).stat()
        assert (info.st_uid, info.st_gid) == (WEB, GROUP)
        assert stat.S_IMODE(info.st_mode) == 0o2770


def test_restored_root_owned_state_returns_to_the_service(updated_card):
    model = updated_card / "ml/anomaly_model.v3.0.joblib"
    os.chown(model, 0, 0)
    os.chown(updated_card / "ml", 0, 0)
    assert prepare(updated_card).returncode == 0
    assert model.stat().st_uid == WEB
    assert replace_as(WORKER, model)


def test_links_are_never_followed(updated_card):
    secret = updated_card.parent / "secret"
    secret.write_text("root only")
    secret.chmod(0o600)
    (updated_card / "ml/link").symlink_to(secret)
    os.link(secret, updated_card / "ml/hard")
    target = updated_card.parent / "root-dir"
    target.mkdir(mode=0o700)
    (updated_card / "audit/chain-head-2026-12-25.txt").unlink()
    (updated_card / "audit").rmdir()
    (updated_card / "audit").symlink_to(target)
    result = prepare(updated_card)
    assert result.returncode == 0, result.stderr
    assert "possible tampering" in result.stderr and "root-dir" in result.stderr
    assert not (updated_card / "audit").is_symlink()
    assert stat.S_IMODE((updated_card / "audit").stat().st_mode) == 0o2770
    for path, mode in ((secret, 0o600), (target, 0o700)):
        assert path.stat().st_uid == 0
        assert stat.S_IMODE(path.stat().st_mode) == mode
    assert stat.S_IMODE((updated_card / "threat-ip").stat().st_mode) == 0o2770


def test_configured_paths(data):
    assert prepare(data, THREAT_IP_CACHE_DIR=f"{data}/a/feeds").returncode == 0
    assert stat.S_IMODE((data / "a/feeds").stat().st_mode) == 0o2770
    outside = data.parent / "outside"
    outside.mkdir()
    result = prepare(data, THREAT_IP_CACHE_DIR=str(outside))
    assert result.returncode != 0 and "outside the data directory" in result.stderr
    assert outside.stat().st_uid == 0


JOURNAL = "audit-failover.jsonl"
APPEND = """
import sys
sys.path.insert(0, sys.argv[1])
from api.infrastructure.logging.audit_logger import _append_failover_line
_append_failover_line(sys.argv[2], "line\\n")
"""


def append_as(uid: int, path: Path) -> bool:
    router = Path("router").resolve()
    result = subprocess.run(
        [sys.executable, "-c", APPEND, str(router), str(path)],
        user=uid,
        group=GROUP,
        extra_groups=[],
        cwd="/",
        umask=0o022,
        env={"PATH": os.environ["PATH"], "HOME": "/tmp"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0 or "PermissionError" in result.stderr, result.stderr
    return result.returncode == 0


def test_root_only_journal_returns_to_the_accounts(data):
    journal = data / JOURNAL
    journal.write_text("old\n")
    journal.chmod(0o600)
    assert not append_as(WEB, journal)
    assert prepare(data).returncode == 0
    for uid in (WEB, WORKER, ENFORCER):
        assert append_as(uid, journal)
    assert journal.read_text() == "old\n" + "line\n" * 3


@pytest.mark.parametrize("creator", [WEB, WORKER])
def test_any_account_may_create_the_journal(data, creator):
    for uid in (creator, WEB, WORKER, ENFORCER):
        assert append_as(uid, data / JOURNAL)
    assert stat.S_IMODE((data / JOURNAL).stat().st_mode) == 0o660


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_journal_repair_ignores_planted_links(data, kind):
    secret = data.parent / "secret"
    secret.write_text("root only")
    secret.chmod(0o600)
    if kind == "symlink":
        (data / JOURNAL).symlink_to(secret)
    else:
        os.link(secret, data / JOURNAL)
    assert prepare(data).returncode != 0
    assert secret.stat().st_uid == 0
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600


def test_root_scripts_never_open_the_journal_as_root(data):
    library = Path("scripts/lib/audit-failover.sh").resolve()
    secret = data.parent / "secret"
    secret.write_text("root only")
    secret.chmod(0o600)
    (data / JOURNAL).symlink_to(secret)
    bin_dir = data.parent / "bin"
    bin_dir.mkdir()
    bin_dir.chmod(0o755)
    (bin_dir / "su").write_text(
        '#!/bin/sh\n[ "$3" = gadnet ] || exit 9\nshift 3\nexec /bin/su -s /bin/sh daemon "$@"\n'
    )
    (bin_dir / "id").write_text(
        '#!/bin/sh\n[ "$2" != gadnet ] || exec echo 1\nexec /usr/bin/id "$@"\n'
    )
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)

    def append() -> int:
        return subprocess.run(
            ["sh", "-c", '. "$1"; audit_failover_append "$2" "{}"', "t", library]
            + [data / JOURNAL],
            env={**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"},
        ).returncode

    assert append() != 0
    assert secret.read_text() == "root only"
    (data / JOURNAL).unlink()
    assert append() == 0
    info = (data / JOURNAL).stat()
    assert (info.st_uid, stat.S_IMODE(info.st_mode)) == (WEB, 0o660)
    assert (data / JOURNAL).read_text() == "{}\n"


def test_locks_salt_and_update_state_from_before_the_split_are_repaired(data):
    files = {
        ".security-locks/abc": 0o600,
        "pii_salt": 0o600,
        "updates/state.json": 0o600,
    }
    for name in files:
        path = data / name
        if path.parent != data:
            path.parent.mkdir()
            os.chown(path.parent, WEB, GROUP)
            path.parent.chmod(0o750)
        path.write_text("x")
        os.chown(path, WEB, GROUP)
        path.chmod(0o600)
    (data / ".security-locks").chmod(0o700)
    inode = (data / ".security-locks/abc").stat().st_ino

    result = prepare(data)
    assert result.returncode == 0, result.stderr

    def mode(name: str) -> int:
        return stat.S_IMODE((data / name).stat().st_mode)

    assert mode(".security-locks") == 0o2770
    assert mode(".security-locks/abc") == 0o660
    assert (data / ".security-locks/abc").stat().st_ino == inode
    assert mode("pii_salt") == mode("updates/state.json") == 0o640
    assert mode("updates") == 0o750
