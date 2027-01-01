import gzip
import json
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice.assistant_session import direct_request
from api.admin.voice.cron_schedules import JOBS
from api.admin.voice.status_reads import read_status
from api.core import config
from api.infrastructure.system import privileged


def _cron_parser():
    wrapper = Path(__file__).resolve().parents[2] / "scripts/security/gadnet-priv.sh"
    source = wrapper.read_text(encoding="utf-8").split("    maintenance_schedule)\n")[1]
    return source.split("<<'PYCRON'\n", 1)[1].split("\nsignal.alarm(2)", 1)[0]


def test_root_projection_keeps_only_known_entries_and_schedule_fields():
    def project(line):
        source = (
            _cron_parser()
            + "\nprint(json.dumps([sorted(set(JOBS.values())), project_line("
            + repr(line)
            + ")]))\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-"],
            input=source,
            text=True,
            capture_output=True,
            check=True,
            timeout=5,
        )
        identifiers, row = json.loads(result.stdout)
        assert set(identifiers) == JOBS.keys()
        return row

    assert project(
        "45 4 * * SUN /usr/local/sbin/gadnet-lbu-drift-check.sh >/private/custom-log 2>&1"
    ) == ["archive_drift", "45", "4", "*", "*", "sun"]
    assert project("0 2 * * * run-parts /etc/periodic/daily") == [
        "periodic_daily",
        "0",
        "2",
        "*",
        "*",
        "*",
    ]
    assert project(
        "* * * * * /bin/sh /usr/local/sbin/gadnet-log-sync.sh --setup-mode-only >/dev/null"
    ) == ["setup_log_sync", "*", "*", "*", "*", "*"]
    for ignored in (
        "45 4 * * * /tmp/gadnet-lbu-drift-check.sh",
        "61 4 * * * /usr/local/sbin/gadnet-lbu-drift-check.sh",
        "4 88 * * * /usr/local/sbin/gadnet-lbu-drift-check.sh",
        "4 8 * BAD * /usr/local/sbin/gadnet-lbu-drift-check.sh",
        "1 4 * * * /bin/echo /usr/local/sbin/gadnet-lbu-drift-check.sh",
        "1 4 * * * /usr/local/sbin/gadnet-lbu-drift-check.sh --unexpected",
        "1 4 * * * /opt/gadnet/scripts/network/wireguard-launch.sh --server-boot",
    ):
        assert project(ignored) is None


def test_cron_launch_projection_keeps_latest_event_per_job_and_account():
    source = _cron_parser() + """
from types import SimpleNamespace
class Directory:
    def lstat(self):
        return SimpleNamespace(st_mode=0o40755, st_uid=0)
    def __truediv__(self, path):
        return path
def read_log(path):
    if path == "messages":
        return iter((
            b"Dec  4 23:16:00 gadnet cron.info crond[4055]: USER root pid 19 cmd /usr/local/sbin/gadnet-swclock-refresh.sh >/dev/null && false",
            b"Dec  4 23:15:02 gadnet cron.info crond[4055]: USER root pid 21 cmd /usr/local/sbin/gadnet-swclock-refresh.sh >/dev/null 2>&1",
            b"Dec  4 23:14:00 gadnet cron.info crond[4055]: USER gadnet pid  20 cmd /opt/gadnet/scripts/maintenance/check-active-sessions.sh",
            b"Dec  4 23:13:00 gadnet cron.info crond[4055]: USER root pid 18 cmd /usr/local/sbin/gadnet-swclock-refresh.sh",
            b"Dec  4 23:12:00 gadnet cron.info crond[4055]: USER gadget pid 17 cmd /usr/local/sbin/gadnet-swclock-refresh.sh",
            b"Dec  4 23:12:00 gadnet user.info crond[4055]: USER root pid 16 cmd /usr/local/sbin/gadnet-swclock-refresh.sh",
            b"Feb 30 23:12:00 gadnet cron.info crond[4055]: USER root pid 15 cmd /usr/local/sbin/gadnet-swclock-refresh.sh",
        )), False
    if path == "messages.0":
        return iter((b"Dec  4 23:09:00 gadnet cron.info crond[4055]: USER root pid 14 cmd /usr/local/sbin/gadnet-swclock-refresh.sh",)), True
    raise FileNotFoundError
print(json.dumps(read_launches(Directory())))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-"],
        input=source,
        text=True,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert json.loads(result.stdout) == {
        "launches": [
            ["boot_clock", "root", "12-04 23:15:02"],
            ["portal_sessions", "gadnet", "12-04 23:14:00"],
        ],
        "log_files_read": 2,
        "partial": True,
    }


@pytest.mark.parametrize(
    ("language", "prompt", "stamp"),
    [
        ("pl", "Kiedy cron uruchomił watchdog DNS?", "04.12 23:15:02"),
        ("en", "When did cron launch the DNS watchdog?", "12-04 23:15:02"),
    ],
)
async def test_named_cron_launch_is_independent_of_success(
    monkeypatch, language, prompt, stamp
):
    rows = {
        "launches": [
            ["dns_watchdog", "root", "12-04 23:15:02"],
            ["portal_sessions", "gadnet", "12-04 23:14:00"],
        ],
        "log_files_read": 2,
        "partial": False,
    }
    read = AsyncMock(return_value=json.dumps(rows).encode())
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", read)
    identifier = uuid4()
    command = direct_request(prompt, "admin", identifier)
    assert command is not None
    assert (
        command.operation == "get_maintenance_launch"
        and command.target == "dns_watchdog"
    )
    result = await read_status(command.operation, language, target=command.target)
    assert result.success and stamp in result.message
    assert result.details == {
        "launches": [
            {"job": "dns_watchdog", "account": "root", "local_time": "12-04 23:15:02"}
        ],
        "log_files_read": 2,
        "partial": False,
        "basis": "cron_syslog",
    }
    assert ("exit result" if language == "en" else "Wynik wykonania") in result.message
    read.assert_awaited_once_with("maintenance_schedule", ["--launches"], None, 2.5)


@pytest.mark.parametrize(
    ("record", "success"),
    [
        ({"launches": [], "log_files_read": 1, "partial": True}, True),
        ({"launches": [], "log_files_read": 0, "partial": True}, False),
        (
            {
                "launches": [["dns_watchdog", "root", "02-31 00:00:00"]],
                "log_files_read": 1,
                "partial": False,
            },
            False,
        ),
        (
            {
                "launches": [["dns_watchdog", [1], "12-04 00:00:00"]],
                "log_files_read": 1,
                "partial": False,
            },
            False,
        ),
    ],
)
async def test_cron_launch_distinguishes_empty_from_unavailable(
    monkeypatch, record, success
):
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(
        privileged, "_run_async", AsyncMock(return_value=json.dumps(record).encode())
    )
    result = await read_status("get_maintenance_launch", "en")
    assert result.success is success
    if success:
        assert result.details["launches"] == []
        assert result.details["partial"] is True
        assert "No matching launch entry" in result.message
    else:
        assert not result.details


@pytest.mark.parametrize(
    ("language", "own", "wan", "named", "expected"),
    [
        (
            "pl",
            "Jaki mam adres IP?",
            "Jaki jest adres WAN?",
            "Harmonogram kontroli rozbieżności LBU",
            "niedzielę",
        ),
        (
            "en",
            "What is my IP address?",
            "What is the WAN IP?",
            "When does the LBU drift check run?",
            "Sunday",
        ),
    ],
)
@pytest.mark.asyncio
async def test_named_schedule_reads_installed_configuration_after_wan(
    monkeypatch, language, own, wan, named, expected
):
    response = {
        "root": [
            ["archive_drift", "45", "4", "*", "*", "0"],
            ["periodic_daily", "0", "2", "*", "*", "*"],
        ],
        "gadnet": None,
        "logrotate": True,
        "rotation_state_at": int(time.time()) - 31,
    }
    read = AsyncMock(return_value=json.dumps(response).encode())
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", read)
    conversation = uuid4()
    for question, operation in (
        (own, "get_device"),
        (wan, "get_wan_address"),
        (named, "get_maintenance_schedule"),
    ):
        command = direct_request(question, "admin", conversation)
        assert command and command.operation == operation
    result = await read_status(command.operation, language, target=command.target)
    assert result.success and expected in result.message and "04:45" in result.message
    assert result.details["sources"] == {"root": True, "gadnet": False}
    assert len(result.details["jobs"]) == 1
    rotation = await read_status("get_logrotate_status", language)
    assert rotation.success and rotation.details["state_written_at"]
    assert rotation.details["schedules"] == [["0", "2", "*", "*", "*"]]
    assert read.await_count == 2
    read.assert_awaited_with("maintenance_schedule", [], None, 2.5)


@pytest.mark.parametrize(
    ("language", "phrases", "redis_message"),
    [
        (
            "pl",
            (
                "Czy logi bezpieczeństwa są kompresowane?",
                "Czy router kompresuje logi audytu?",
            ),
            "Główne zdarzenia bezpieczeństwa są w Redisie",
        ),
        (
            "en",
            ("Are security logs compressed?", "Does the router compress audit logs?"),
            "Primary security events are stored in Redis",
        ),
    ],
)
@pytest.mark.asyncio
async def test_archive_status_reads_current_files_without_schedule(
    monkeypatch, tmp_path, language, phrases, redis_message
):
    log_dir = tmp_path / "services"
    log_dir.mkdir()
    audit = tmp_path / "custom-audit.jsonl"
    monkeypatch.setitem(config.SYSTEM_CONFIG, "GADNET_LOG_DIR", str(log_dir))
    monkeypatch.setitem(config.SYSTEM_CONFIG, "AUDIT_FAILOVER_PATH", str(audit))
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", AsyncMock(return_value=None))
    payload = gzip.compress(b"closed log")
    (log_dir / "stdout.log-20261206.gz").write_bytes(payload)
    (log_dir / "worker-stderr.log.1").write_bytes(b"plain")
    (log_dir / "stderr.log").write_bytes(b"active")
    (log_dir / "unrelated.log.1.gz").write_bytes(payload)
    (log_dir / "stderr.log.1.gz").symlink_to(log_dir / "stdout.log-20261206.gz")
    (log_dir / "enforcer-stdout.log.1.gz").mkdir()
    archive = tmp_path / "custom-audit.jsonl.2.gz"
    archive.write_bytes(payload)
    archive.chmod(0)

    conversation = uuid4()
    for question in phrases:
        command = direct_request(question, "admin", conversation)
        assert command and command.operation == "get_logrotate_status"
    result = await read_status("get_logrotate_status", language)
    assert result.success and result.details["installed"] is None
    assert redis_message in result.message and str(tmp_path) not in result.message
    assert result.details["archives"] == {
        "services": {
            "gzip_files": 1,
            "gzip_bytes": len(payload),
            "plain_files": 1,
            "plain_bytes": 5,
        },
        "audit_failover": {
            "gzip_files": 1,
            "gzip_bytes": len(payload),
            "plain_files": 0,
            "plain_bytes": 0,
        },
    }

    archive.unlink()
    updated = await read_status("get_logrotate_status", language)
    assert updated.details["archives"]["audit_failover"]["gzip_files"] == 0
    monkeypatch.setitem(
        config.SYSTEM_CONFIG,
        "AUDIT_FAILOVER_PATH",
        str(log_dir / "absent" / audit.name),
    )
    partial = await read_status("get_logrotate_status", language)
    assert partial.success and partial.details["archives"]["audit_failover"] is None


@pytest.mark.parametrize("record", [b"unavailable", b"[]", b'{"root":[["bad"]]}'])
@pytest.mark.asyncio
async def test_unavailable_projection_does_not_invent_a_schedule(monkeypatch, record):
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", AsyncMock(return_value=record))
    result = await read_status("get_maintenance_schedule", "en")
    assert not result.success and not result.details
