from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "router"
    / "scripts"
    / "maintenance"
    / "gadnet-log-sync.sh"
)

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None,
    reason="needs bash on a POSIX host",
)


@pytest.fixture
def card(tmp_path: Path):
    source = tmp_path / "var-log-gadnet"
    (source / "sub").mkdir(parents=True)
    dest = tmp_path / "fat" / ".gadnet-logs"
    dest.mkdir(parents=True)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("curl", "logger"):
        stub = bindir / name
        stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        stub.chmod(0o755)
    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{bindir}{os.pathsep}{env['PATH']}",
            "GADNET_RAM_LOG_DIR": source.as_posix(),
            "GADNET_PERSISTENT_LOGS": dest.as_posix(),
            "FAT_BOOT_MOUNT": (tmp_path / "fat").as_posix(),
            "GADNET_OPENRC_STARTED_MARKER": (tmp_path / "no-marker").as_posix(),
            "LOG_SYNC_LBU_WAIT_SEC": "0",
            "GADNET_LOG_DIR": (tmp_path / "no-service-logs").as_posix(),
        }
    )

    def run() -> None:
        proc = subprocess.run(
            ["bash", SCRIPT.as_posix()],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=120,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "ERROR" not in proc.stderr, proc.stderr

    return source, dest, run


def _lines(first: int, last: int) -> str:
    return "".join(f"line {i}\n" for i in range(first, last))


@pytest.mark.parametrize("lines", [3000, 50000])
def test_grown_log_gets_only_its_tail(card, lines) -> None:
    source, dest, run = card
    (source / "api.log").write_text(_lines(0, lines), encoding="utf-8")
    run()
    inode = (dest / "api.log").stat().st_ino

    with (source / "api.log").open("a", encoding="utf-8") as f:
        f.write(_lines(lines, lines + 10))
    run()

    assert (dest / "api.log").read_bytes() == (source / "api.log").read_bytes()
    assert (dest / "api.log").stat().st_ino == inode


def test_unchanged_log_is_left_alone(card) -> None:
    source, dest, run = card
    (source / "api.log").write_text(_lines(0, 100), encoding="utf-8")
    run()
    before = (dest / "api.log").stat()

    run()

    after = (dest / "api.log").stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)


def test_rotated_log_is_copied_whole(card) -> None:
    source, dest, run = card
    (source / "api.log").write_text(_lines(0, 3000), encoding="utf-8")
    run()

    (source / "api.log").write_text("after rotation\n", encoding="utf-8")
    run()

    assert (dest / "api.log").read_text(encoding="utf-8") == "after rotation\n"


def test_rewritten_log_that_grew_is_copied_whole(card) -> None:
    source, dest, run = card
    (source / "api.log").write_text(_lines(0, 100), encoding="utf-8")
    run()

    (source / "api.log").write_text(_lines(5000, 5300), encoding="utf-8")
    run()

    assert (dest / "api.log").read_bytes() == (source / "api.log").read_bytes()


def test_nested_files_follow_and_the_pin_log_stays_home(card) -> None:
    source, dest, run = card
    (source / "sub" / "worker.log").write_text("w\n", encoding="utf-8")
    (source / "setup-pin-display.log").write_text("PIN 123 456\n", "utf-8")
    (dest / "boot-stages.log").write_text("stage1 ok\n", encoding="utf-8")

    run()

    assert (dest / "sub" / "worker.log").read_text(encoding="utf-8") == "w\n"
    assert not (dest / "setup-pin-display.log").exists()
    assert (dest / "boot-stages.log").read_text(encoding="utf-8") == "stage1 ok\n"


@pytest.mark.parametrize("middle_bytes", [8192, 1048576])
def test_middle_rewrite_with_matching_edges_is_copied_whole(card, middle_bytes) -> None:
    source, dest, run = card
    original = b"A" * 4096 + b"B" * middle_bytes + b"C" * 4096
    log = source / "api.log"
    log.write_bytes(original)
    run()
    inode = (dest / "api.log").stat().st_ino
    rewritten = original[:6000] + b"X" * 100 + original[6100:] + b"new lines\n"
    log.write_bytes(rewritten)
    run()
    assert (dest / "api.log").read_bytes() == rewritten
    assert (dest / "api.log").stat().st_ino != inode


def test_rotation_cleanup_never_splits_paths_into_external_targets(card, tmp_path):
    source, dest, run = card
    outside = tmp_path / "outside-canary"
    outside.write_bytes(b"must survive cleanup")
    trailing = tmp_path / "trailing.log.1"
    relative = f"aa {outside} {trailing}"
    log = source / relative
    log.parent.mkdir(parents=True)
    log.write_bytes(b"old rotated log")
    for i in range(10):
        (dest / f"zz{i:02d}.log.1").write_bytes(b"newer generation")
    run()
    assert outside.read_bytes() == b"must survive cleanup"
    assert not (dest / relative).exists()
    assert len(list(dest.glob("zz*.log.1"))) == 10
