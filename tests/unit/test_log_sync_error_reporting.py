from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "router/scripts/maintenance/gadnet-log-sync.sh"
)
pytestmark = pytest.mark.skipif(os.name == "nt", reason="requires POSIX shell tools")


@pytest.fixture
def sync_case(tmp_path):
    source = tmp_path / "primary"
    source.mkdir()
    service = tmp_path / "service"
    service.mkdir()
    system = tmp_path / "system"
    system.mkdir()
    update = tmp_path / "updates"
    fat = tmp_path / "fat"
    dest = fat / ".gadnet-logs"
    dest.mkdir(parents=True)
    marker = tmp_path / "started"
    marker.touch()
    probe = tmp_path / "probe-called"
    counter = dest / ".full-boot-attempts"
    counter.write_text("3\n")
    mounts = tmp_path / "mounts"
    mounts.write_text("")
    text = SCRIPT.read_text(encoding="utf-8")
    for old, new in [
        ("/var/log/messages", str(system / "messages")),
        ("/var/log/dnsmasq", str(system / "dnsmasq")),
        ("/var/log/redis", str(system / "redis")),
        ("/proc/mounts", str(mounts)),
        ("/var/lib/gadnet", str(tmp_path / "no-lib")),
        ("/opt/gadnet", str(tmp_path / "no-opt")),
        ("/etc/gadnet/system.conf", str(tmp_path / "no-config")),
    ]:
        text = text.replace(old, new)
    executable = tmp_path / "sync.sh"
    executable.write_text(text, encoding="utf-8")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    cp = bindir / "cp"
    cp.write_text(
        '#!/bin/sh\nif [ "$1" = "$FAIL_COPY_SOURCE" ]; then echo "$FAIL_COPY_TEXT" >&2; exit 1; fi\nexec '
        + shlex.quote(shutil.which("cp"))
        + ' "$@"\n'
    )
    curl = bindir / "curl"
    curl.write_text('#!/bin/sh\ntouch "$PROBE_TRACE"\nprintf 200\n')
    logger = bindir / "logger"
    logger.write_text("#!/bin/sh\nexit 0\n")
    for name, code in (("sync", 0), ("pgrep", 1)):
        stub = bindir / name
        stub.write_text(f"#!/bin/sh\nexit {code}\n")
        stub.chmod(0o755)
    for p in (cp, curl, logger):
        p.chmod(0o755)
    paths = {
        "primary": source / "api.log",
        "service": service / "worker.log",
        "syslog": system / "messages",
        "rotation": system / "messages.0",
        "updates": update / "log/apply.log",
        "dnsmasq": system / "dnsmasq.log",
        "redis": system / "redis/server.log",
        "redis_startup": system / "redis-startup.log",
    }
    (source / "api.log").write_bytes(b"primary evidence\n")

    def run(role=None, read_only=False):
        failed = paths[role] if role else tmp_path / "never"
        if role:
            failed.parent.mkdir(parents=True, exist_ok=True)
            failed.write_bytes(b"evidence to persist\n")
        if read_only:
            mounts.write_text(f"/dev/test {fat} vfat ro,noatime 0 0\n")
        env = dict(
            os.environ,
            PATH=str(bindir) + os.pathsep + os.environ["PATH"],
            GADNET_RAM_LOG_DIR=str(source),
            GADNET_LOG_DIR=str(service),
            GADNET_PERSISTENT_LOGS=str(dest),
            FAT_BOOT_MOUNT=str(fat),
            GADNET_OPENRC_STARTED_MARKER=str(marker),
            UPDATE_ROOT_STAGING_DIR=str(update),
            LOG_SYNC_LBU_WAIT_SEC="0",
            FAIL_COPY_SOURCE=str(failed),
            FAIL_COPY_TEXT=(
                "Read-only file system" if read_only else "simulated copy failure"
            ),
            PROBE_TRACE=str(probe),
        )
        return (
            subprocess.run(
                ["bash", str(executable)],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            ),
            probe,
            counter,
        )

    return run


@pytest.mark.parametrize(
    "role",
    [
        "primary",
        "service",
        "syslog",
        "rotation",
        "updates",
        "dnsmasq",
        "redis",
        "redis_startup",
    ],
)
def test_failed_copy_is_reported_and_cannot_mark_boot_healthy(sync_case, role):
    result, probe, counter = sync_case(role)
    assert result.returncode != 0, result.stderr
    assert "ERROR:" in result.stderr
    assert not probe.exists()
    assert counter.read_text() == "3\n"


def test_missing_optional_sources_remain_successful(sync_case):
    result, probe, counter = sync_case()
    assert result.returncode == 0, result.stderr
    assert "ERROR:" not in result.stderr
    assert probe.exists()
    assert not counter.exists()


def test_read_only_transition_skips_without_marking_healthy(sync_case):
    result, probe, counter = sync_case("service", read_only=True)
    assert result.returncode == 0, result.stderr
    assert not probe.exists()
    assert counter.read_text() == "3\n"
