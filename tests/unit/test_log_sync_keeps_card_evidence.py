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
    os.name == "nt" or shutil.which("bash") is None or shutil.which("rsync") is None,
    reason="needs bash and rsync on a POSIX host",
)


def test_card_only_files_survive_and_the_pin_log_stays_home(tmp_path: Path) -> None:
    source = tmp_path / "var-log-gadnet"
    source.mkdir()
    (source / "api.log").write_text("api line\n", encoding="utf-8")
    (source / "setup-pin-display.log").write_text("SETUP PIN: 123 456\n", "utf-8")
    dest = tmp_path / "fat" / ".gadnet-logs"
    dest.mkdir(parents=True)
    (dest / "boot-stages.log").write_text("stage1 ok\nstage2 ok\n", "utf-8")
    (dest / ".full-boot-attempts").write_text("2\n", "utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("curl", "logger", "rc-service"):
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
            "GADNET_LOG_DIR": (tmp_path / "no-service-logs").as_posix(),
        }
    )
    subprocess.run(
        ["bash", SCRIPT.as_posix()],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=120,
        check=False,
    )

    assert (dest / "api.log").read_text(encoding="utf-8") == "api line\n"
    assert (dest / "boot-stages.log").read_text(encoding="utf-8") == (
        "stage1 ok\nstage2 ok\n"
    )
    assert (dest / ".full-boot-attempts").exists()
    assert not (dest / "setup-pin-display.log").exists()
