import os
from datetime import UTC, datetime
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call

import pytest
from starlette.requests import Request

from api.admin.routes import _audit_query, maintenance
from api.admin.ssh import service as ssh_service
from api.admin.voice import (
    backup_storage,
    clock_source_status,
    clock_sync_status,
    continuity_status,
    update_bundle,
    update_outcome,
)
from api.admin.voice import operations_status as status
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.intent import simple_read_request
from api.admin.voice.status_reads import read_status
from api.browser import notifications as native_notifications
from api.browser.notifications import DEVICE
from api.core import config
from api.detection.auth_failures import SSH_FAILURE_BATCH_EVENT, SSH_LOGIN_EVENT
from api.infrastructure.logging import audit_chain_reader
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_CERTIFICATE_PIN,
    AUDIT_INDEX_SECURITY,
    AUDIT_INDEX_SETTINGS,
)
from api.infrastructure.notifications import alert_catalog
from api.infrastructure.notifications import notification_system as notification_module
from api.infrastructure.notifications.dispatch import delivery_key
from api.monitoring import system_info
from api.network.ports import wan_switch
from api.security import alerting
from api.updates import applier, disk_space, state
from api.updates.models import SIG_SUFFIX


async def test_local_backup_storage_reads_only_matching_regular_files(
    tmp_path, monkeypatch
):
    now = datetime(2026, 12, 5, tzinfo=UTC).timestamp()
    database = SimpleNamespace(BACKUP_DIR=str(tmp_path), BACKUP_RETENTION_DAYS=30)
    monkeypatch.setattr(
        backup_storage, "get_config", lambda: SimpleNamespace(database=database)
    )
    monkeypatch.setattr(backup_storage, "time", SimpleNamespace(time=lambda: now))
    fresh = tmp_path / "gadnet_backup_20261204_120000.json.gz.enc"
    old = tmp_path / "gadnet_backup_20261101_120000.json.gz.enc"
    fresh.write_bytes(b"abc")
    old.write_bytes(b"12345")
    os.utime(fresh, (now - 86400, now - 86400))
    os.utime(old, (now - 34 * 86400, now - 34 * 86400))
    (tmp_path / "gadnet_backup_20261204_130000.json.gz.enc").mkdir()
    (tmp_path / "gadnet_backup_20261204_140000.json.gz.enc").symlink_to(old)
    (tmp_path / "unrelated.enc").write_bytes(b"other")

    for example in (
        *READ_EXAMPLES["get_local_backup_storage"],
        "Ile mam kopii zapasowych?",
        "Ile zajmują backupy?",
        "How many backups do I have?",
        "Jak długo router przechowuje lokalne kopie zapasowe?",
        "How long does the router keep local backups?",
        "Ile miejsca można odzyskać z przeterminowanych kopii zapasowych?",
        "How much space can I recover from expired backups?",
        "Ile lokalnych kopii zapasowych zapisano w ostatniej dobie?",
        "How many database snapshots were created in the past 24 hours?",
    ):
        intent = simple_read_request(example, "admin")
        assert intent is not None and intent.operation == "get_local_backup_storage"
    for language, phrase in (
        ("pl", "Migawki starsze od limitu"),
        ("en", "Snapshots older than the limit"),
    ):
        result = await read_status("get_local_backup_storage", language)
        assert result.success and phrase in result.message
        assert result.details["snapshot_count"] == 2
        assert result.details["file_bytes"] == 8
        assert result.details["snapshots_older_than_retention"] == 1
        assert result.details["snapshots_modified_last_24h"] == 1
        blocks = getattr(old.stat(), "st_blocks", None)
        assert result.details["expired_unshared_allocated_bytes"] == (
            blocks * 512 if blocks is not None else None
        )
        assert result.details["retention_days"] == 30
        assert str(tmp_path) not in result.message

    other_link = tmp_path / "another-link.enc"
    os.link(old, other_link)
    retained_link = await read_status("get_local_backup_storage", "en")
    assert retained_link.details["snapshots_older_than_retention"] == 1
    assert retained_link.details["expired_unshared_allocated_bytes"] == 0

    os.utime(old, (now - 30 * 86400, now - 30 * 86400))
    no_expired = await read_status("get_local_backup_storage", "en")
    assert no_expired.details["snapshots_older_than_retention"] == 0
    assert "No snapshots with a valid timestamp" in no_expired.message

    monkeypatch.setattr(backup_storage, "_MAX_DIRECTORY_ENTRIES", 1)
    limited = await read_status("get_local_backup_storage", "en")
    assert not limited.success and limited.details == {}
    database.BACKUP_DIR = str(tmp_path / "missing")
    missing = await read_status("get_local_backup_storage", "pl")
    assert not missing.success and missing.details == {}


def test_local_backup_storage_counts_only_valid_timestamps_in_last_day(tmp_path):
    now = datetime(2026, 12, 5, tzinfo=UTC).timestamp()
    for index, modified in enumerate((now - 86401, now - 86400, now, now + 1)):
        path = tmp_path / f"gadnet_backup_20261204_1200{index:02}.json.gz.enc"
        path.write_bytes(b"fixture")
        os.utime(path, (modified, modified))

    details = backup_storage._snapshot_inventory(tmp_path, 30, now)

    assert details["snapshot_count"] == 4
    assert details["snapshots_modified_last_24h"] == 2
    assert details["newest_modified_at"] == "2026-12-05T00:00:00+00:00"


@pytest.mark.parametrize(
    "operation",
    [
        "get_push_protection_rules",
        "get_web_push_subscriptions",
        "get_push_coverage",
        "get_notification_recipients",
        "get_native_notification_devices",
    ],
)
def test_push_inventory_examples_select_the_expected_read(operation):
    for example in READ_EXAMPLES[operation]:
        intent = simple_read_request(example, "admin")
        assert intent is not None and intent.operation == operation


async def test_push_readers_use_primary_and_project_only_counts(monkeypatch):
    rows = {
        "push_protection_rule:a": {
            "name": "Private A",
            "trigger_domain": "private.test",
            "action": "block",
        },
        "push_protection_rule:b": {
            "name": "Private B",
            "trigger_domain": "private.test",
            "enabled": False,
        },
        "users:admin": {"uuid": "admin-id", "is_active": True, "roles": ["admin"]},
        "users:member": {"uuid": "member-id", "is_active": True, "roles": ["member"]},
        "users:inactive": {
            "uuid": "inactive-id",
            "is_active": False,
            "roles": ["admin"],
        },
        "push_subscription:1": {"user_uuid": "admin-id", "endpoint": "secret-url"},
        "push_subscription:2": {"user_uuid": "member-id", "endpoint": "secret-url"},
        "push_subscription:3": {
            "user_uuid": "guest:somebody",
            "client_ip": "private-ip",
        },
        "browser:session:s1": {"session_id": "s1", "user_uuid": "admin-id"},
        "browser:session:s2": {
            "session_id": "s2",
            "user_uuid": "admin-id",
            "revoked": True,
        },
        "browser:session:s3": {
            "session_id": "s3",
            "user_uuid": "member-id",
            "device_label": "Private Browser",
        },
        "browser:session:s4": {"session_id": "s4", "user_uuid": "member-id"},
        "browser:session:s5": {"session_id": "s5", "user_uuid": "inactive-id"},
        DEVICE + "s1": {"ready": True},
        DEVICE + "s2": {"ready": True},
        DEVICE + "s3": {"ready": True},
        DEVICE + "s5": {"ready": True},
    }

    async def scan(cursor, match, count):
        assert count >= 100
        matching = [key for key in rows if key.startswith(match[:-1])]
        if match == "push_subscription:*" and cursor == 0:
            return 25, matching[:1]
        if match == "browser:session:*" and cursor == 0 and matching:
            return 25, matching[:1]
        return 0, matching

    primary = SimpleNamespace(
        scan_primary=AsyncMock(side_effect=scan),
        mget_primary=AsyncMock(
            side_effect=lambda keys: [rows.get(key) for key in keys]
        ),
    )
    monkeypatch.setattr(status, "get_db", lambda: primary)
    monkeypatch.setattr(status, "threat_detection_configured", lambda: True)
    monkeypatch.setattr(status, "native_notifications_enabled", lambda: False)
    rules = await read_status("get_push_protection_rules", "pl")
    assert rules.success and rules.details == {
        "rules": 2,
        "enabled": 1,
        "enabled_blocking": 1,
    }
    subscriptions = await read_status("get_web_push_subscriptions", "en")
    assert subscriptions.success and subscriptions.details == {"subscriptions": 3}
    coverage = await read_status("get_push_coverage", "pl")
    assert coverage.success and coverage.details == {
        "detection_enabled": True,
        "subscriptions": 1,
        "native_devices": 1,
        "reachable": True,
    }
    recipients = await read_status("get_notification_recipients", "pl")
    assert recipients.success and recipients.details == {
        "eligible_accounts": 2,
        "administrator_accounts": 1,
        "other_accounts": 1,
    }
    devices = await read_status("get_native_notification_devices", "en")
    assert devices.success and devices.details == {
        "native_notifications_enabled": False,
        "paired_receivers": 2,
        "accounts_with_receiver": 2,
    }
    for result in (rules, subscriptions, coverage, recipients, devices):
        assert all(
            secret not in repr(result)
            for secret in (
                "Private A",
                "admin-id",
                "member-id",
                "Private Browser",
                "secret-url",
                "private-ip",
            )
        )

    rows.pop(DEVICE + "s3")
    fresh = await read_status("get_native_notification_devices", "pl")
    assert fresh.success and fresh.details["paired_receivers"] == 1

    primary.scan_primary.side_effect = OSError("Redis unavailable")
    for op in (
        "get_push_protection_rules",
        "get_web_push_subscriptions",
        "get_push_coverage",
        "get_notification_recipients",
        "get_native_notification_devices",
    ):
        unavailable = await read_status(op, "en")
        assert not unavailable.success and unavailable.details == {}


@pytest.mark.parametrize(
    ("case", "expected", "remaining"),
    [
        ("idle", "idle", None),
        ("applying", "applying", None),
        ("waiting", "waiting", 17),
        ("expired", "expired", None),
        ("confirmed", "finalizing", None),
        ("terminal_before_settle", "rolled_back", None),
        ("result_from_older_change", "waiting", 17),
        ("stale", "unknown", None),
        ("redis_unavailable", "unknown", None),
    ],
)
async def test_manual_wan_status_preserves_confirmation_and_does_not_settle_changes(
    monkeypatch, tmp_path, case, expected, remaining
):
    record = {
        "nonce": "private-current-nonce",
        "deadline": 700 if case == "stale" else 1600,
        "finished": False,
        "confirmed": case == "confirmed",
    }
    result_path = tmp_path / "result"
    deadline_path = tmp_path / "deadline"
    if case in {"waiting", "expired", "result_from_older_change"}:
        deadline = 1499 if case == "expired" else 1517
        deadline_path.write_text(f"NONCE={record['nonce']}\nDEADLINE={deadline}\n")
    if case in {"terminal_before_settle", "result_from_older_change"}:
        nonce = (
            record["nonce"] if case == "terminal_before_settle" else "private-old-nonce"
        )
        result_path.write_text(
            f"NONCE={nonce}\nRESULT=rolled_back\nDETAIL=private-result\n"
        )
    read = AsyncMock(return_value=[None if case == "idle" else record])
    if case == "redis_unavailable":
        read.side_effect = OSError("private storage failure")
    write = AsyncMock()
    monkeypatch.setattr(
        wan_switch, "db", SimpleNamespace(mget_confirmed_records=read, set=write)
    )
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(wan_switch, "IS_WINDOWS", False)
    monkeypatch.setattr(wan_switch, "now", lambda: 1500)
    monkeypatch.setattr(wan_switch, "deadline_path", lambda: deadline_path)
    monkeypatch.setattr(wan_switch, "result_path", lambda: result_path)

    outcome = await read_status("get_wan_change_status", "pl")

    assert outcome.success is (expected != "unknown")
    assert outcome.details == {"state": expected, "remaining_seconds": remaining}
    assert "private" not in outcome.model_dump_json()
    read.assert_awaited_once_with([wan_switch.WAN_SWITCH_KEY])
    write.assert_not_awaited()


async def test_ssh_sessions_distinguish_tracked_logins_from_temporary_grants(
    monkeypatch, tmp_path
):
    now = 1764000000
    boot_time = now - 60
    monkeypatch.setattr(ssh_service, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(ssh_service.psutil, "boot_time", lambda: boot_time)
    monkeypatch.setattr(ssh_service, "PROC_ROOT", str(tmp_path))

    def process(pid, start, state):
        directory = tmp_path / str(pid)
        directory.mkdir()
        fields = [state, *(["0"] * 18), str(start)]
        (directory / "stat").write_text(f"{pid} (sshd session) {' '.join(fields)}")

    process(1, 21, "S")
    process(2, 22, "S")
    process(4, 21, "S")
    process(5, 21, "Z")
    rows = {
        ssh_service.REVOKED_KEY: {"serials": {"3": now + 60}},
        "ssh:live:1": {
            "pid": 1,
            "start": 21,
            "seen_at": now - 15,
            "fingerprint": "secret",
        },
        "ssh:live:2": {"pid": 2, "start": 21, "seen_at": now - 15},
        "ssh:live:3": {"pid": 3, "start": 21, "seen_at": now - 15},
        "ssh:live:4": {"pid": 4, "start": 21, "seen_at": boot_time - 1},
        "ssh:live:5": {"pid": 5, "start": 21, "seen_at": now - 15},
    }
    for serial, (start, end) in enumerate(
        [
            (now - 45, now + 45),
            (now - 30, now + 30),
            (now - 60, now + 60),
            (now - 90, now),
            (now + 10, now + 30),
            (now - 10, "bad"),
        ],
        1,
    ):
        rows[f"ssh:session:{serial}"] = {
            "serial": serial,
            "valid_after": start,
            "valid_before": end,
            "source_address": "192.0.2.99",
        }

    async def batches(pattern, count):
        assert count == 1024
        names = [name for name in rows if name.startswith(pattern.removesuffix("*"))]
        yield names[:2]
        yield names

    db = SimpleNamespace(
        iter_confirmed_key_batches=batches,
        mget_confirmed_records=AsyncMock(
            side_effect=lambda keys: [rows.get(key) for key in keys]
        ),
    )
    monkeypatch.setattr(ssh_service, "db", db)

    result = await read_status("get_ssh_sessions", "en")

    assert result.success and result.details == {
        "active_ssh_logins": 1,
        "active_read_complete": True,
        "temporary_ssh_grants": 2,
        "next_grant_expiry_at": datetime.fromtimestamp(now + 30, UTC).isoformat(),
        "grant_read_complete": False,
    }
    assert "secret" not in result.model_dump_json()
    assert "192.0.2.99" not in result.model_dump_json()


async def test_ssh_sessions_preserve_available_results_when_one_source_fails(
    monkeypatch,
):
    monkeypatch.setattr(
        ssh_service,
        "read_active_ssh_summary",
        AsyncMock(side_effect=OSError("private")),
    )
    monkeypatch.setattr(
        ssh_service,
        "read_temporary_ssh_summary",
        AsyncMock(return_value=(0, None, True)),
    )

    result = await read_status("get_ssh_sessions", "pl")
    assert result.success
    assert result.details == {
        "temporary_ssh_grants": 0,
        "next_grant_expiry_at": None,
        "grant_read_complete": True,
    }
    assert "Odczyt aktywnych logowań SSH jest niedostępny" in result.message
    assert "private" not in result.message


@pytest.mark.parametrize(
    "scenario", ["complete", "capped", "missing", "bad_count", "unavailable"]
)
async def test_ssh_sign_in_audit_counts_only_ssh_outcomes(monkeypatch, scenario):
    now = 1764000000
    monkeypatch.setattr(status, "time", SimpleNamespace(time_ns=lambda: now * 10**9))
    monkeypatch.setattr(status, "_SIGN_IN_READ_LIMIT", 4)
    sample = [
        (SSH_FAILURE_BATCH_EVENT, 2),
        (SSH_LOGIN_EVENT, None),
        ("certificate_pin_failed", None),
        (SSH_FAILURE_BATCH_EVENT, 3),
    ]
    if scenario == "capped":
        sample.append((SSH_LOGIN_EVENT, None))
    indexed = [
        (f"security_event:{index}".encode(), (now - index - 1) * 10**9)
        for index in range(len(sample))
    ]
    rows = [
        {
            "event_id": str(index),
            "event_type": event_type,
            "username": "private name",
            "ip_address": "192.0.2.42",
            "details": {"count": count, "fingerprint": "private key detail"},
        }
        for index, (event_type, count) in enumerate(sample[:4])
    ]
    if scenario == "missing":
        rows[0] = None
    elif scenario == "bad_count":
        rows[0]["details"]["count"] = True
    index = AsyncMock(return_value=indexed)
    if scenario == "unavailable":
        index.side_effect = OSError("private Redis failure")
    values = AsyncMock(return_value=rows)
    db = SimpleNamespace(
        use_redis=True,
        redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrangebyscore=index)),
        mget_primary=values,
    )
    monkeypatch.setattr(status, "get_db", lambda: db)

    result = await read_status("get_ssh_sign_in_audit", "en")

    index.assert_awaited_once_with(
        AUDIT_INDEX_SECURITY,
        now * 10**9,
        (now - 86400) * 10**9,
        start=0,
        num=5,
        withscores=True,
    )
    assert (
        "private" not in result.model_dump_json()
        and "192.0.2.42" not in result.model_dump_json()
    )
    if scenario == "unavailable":
        assert not result.success and result.details == {}
        values.assert_not_awaited()
        return
    values.assert_awaited_once_with([key.decode() for key, _ in indexed[:4]])
    assert result.success
    assert result.details["observation_complete"] is (scenario == "complete")
    assert result.details["successful"] == 1
    assert result.details["failed"] == (
        3 if scenario in {"missing", "bad_count"} else 5
    )
    assert (
        result.details["newest_successful_entry_at"]
        == datetime.fromtimestamp(now - 2, UTC).isoformat()
    )
    assert (
        result.details["newest_failure_batch_at"]
        == datetime.fromtimestamp(
            now - (4 if scenario in {"missing", "bad_count"} else 1), UTC
        ).isoformat()
    )


@pytest.mark.parametrize(
    ("config", "name", "expected"),
    [
        ({"enabled": True, "allow_root": False}, "sshd", (True, False, True)),
        ({"enabled": False, "allow_root": False}, "init", (False, False, False)),
        (None, "sshd", (False, False, True)),
        ("bad-record", None, (None, None, False)),
    ],
)
async def test_ssh_access_status_separates_settings_process_and_caller(
    monkeypatch, tmp_path, config, name, expected
):
    read = AsyncMock(return_value=[config])
    monkeypatch.setattr(ssh_service, "db", SimpleNamespace(mget_confirmed_records=read))
    monkeypatch.setattr(
        ssh_service, "admin_networks", lambda: [ip_network("192.0.2.0/25")]
    )
    monkeypatch.setattr(ssh_service, "PROC_ROOT", str(tmp_path))
    pid_file = tmp_path / "sshd.pid"
    monkeypatch.setattr(ssh_service, "SSHD_PIDFILE", str(pid_file))
    if name:
        pid_file.write_text("1234\n", encoding="ascii")
        process = tmp_path / "1234"
        process.mkdir()
        (process / "comm").write_text(name, encoding="ascii")
    request = Request(
        {
            "type": "http",
            "client": ("192.0.2.129", 1234),
            "headers": [(b"x-forwarded-for", b"192.0.2.1")],
        }
    )

    result = await read_status("get_ssh_access_status", "en", request=request)

    enabled, root, running = expected
    assert result.success
    assert result.details == {
        "configured_enabled": enabled,
        "configured_root_login": root,
        "sshd_process_observed": running,
        "caller_in_admin_zone": False,
    }
    assert "192.0.2." not in result.model_dump_json()
    assert "Connection and login are unverified" in result.message
    read.assert_awaited_once_with([ssh_service.CONFIG_KEY])


async def test_ssh_access_status_reports_unknown_sources(monkeypatch, tmp_path):
    pid_file = tmp_path / "sshd.pid"
    pid_file.write_text("invalid", encoding="ascii")
    monkeypatch.setattr(ssh_service, "SSHD_PIDFILE", str(pid_file))
    monkeypatch.setattr(
        ssh_service, "read_access_switches", AsyncMock(side_effect=OSError("private"))
    )

    result = await read_status("get_ssh_access_status", "pl")

    assert not result.success
    assert all(value is None for value in result.details.values())
    assert "private" not in result.message


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy powiadomienia e-mail są skonfigurowane?", "email"),
        ("Czy Slack działa?", "slack"),
        ("Is Microsoft Teams enabled?", "teams"),
        ("Are webhook notifications configured?", "webhook"),
    ],
)
def test_notification_channel_request_resolves_named_channel(prompt, target):
    command = simple_read_request(prompt)
    assert command is not None
    assert command.operation == "get_notification_channels"
    assert command.target == target


async def test_notification_channels_report_loaded_configuration_without_sending(
    monkeypatch,
):
    manager = notification_module.notification_manager
    email = next(
        channel
        for channel in manager.channels
        if isinstance(channel, notification_module.EmailNotificationChannel)
    )
    slack = next(
        channel
        for channel in manager.channels
        if isinstance(channel, notification_module.SlackNotificationChannel)
    )
    webhook = next(
        channel
        for channel in manager.channels
        if isinstance(channel, notification_module.WebhookNotificationChannel)
    )
    web_push = next(
        channel
        for channel in manager.channels
        if isinstance(channel, notification_module.WebPushNotificationChannel)
    )
    monkeypatch.setattr(email, "smtp_server", "secret-host")
    monkeypatch.setattr(email, "smtp_username", "secret-name")
    monkeypatch.setattr(email, "smtp_password", "secret-password")
    monkeypatch.setattr(email, "admin_emails", ["secret-address"])
    monkeypatch.setattr(slack, "webhook_url", "")
    monkeypatch.setattr(webhook, "webhook_urls", ["secret-webhook"])
    monkeypatch.setattr(web_push, "is_enabled", lambda: False)
    monkeypatch.setattr(native_notifications, "enabled", lambda: True)
    emit = AsyncMock(
        side_effect=AssertionError("read should not audit integration consent")
    )
    monkeypatch.setattr(notification_module, "_external_integrations_consented", emit)
    service = alerting.security_alerting
    monkeypatch.setattr(service, "enabled", True)
    monkeypatch.setattr(
        service,
        "platforms",
        {
            alerting.AlertPlatform.SLACK: {
                "enabled": True,
                "webhook_url": "secret-slack",
            },
            alerting.AlertPlatform.TEAMS: {"enabled": True},
            alerting.AlertPlatform.DISCORD: {
                "enabled": False,
                "webhook_url": "secret-discord",
            },
        },
    )
    monkeypatch.delenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", raising=False)

    before = await read_status("get_notification_channels", "en")
    assert before.details == {
        "notification_channels": {
            "web_push": "disabled",
            "browser": "enabled",
            "email": "configured",
            "slack": "not_configured",
            "webhook": "consent_required",
        },
        "security_alert_integrations": {
            "slack": "consent_required",
            "teams": "consent_required",
            "discord": "disabled",
        },
    }

    monkeypatch.setenv("ZT_EXTERNAL_INTEGRATIONS_CONSENTED", "true")
    slack_only = await read_status("get_notification_channels", "pl", target="slack")
    assert slack_only.details == {
        "notification_channels": {"slack": "not_configured"},
        "security_alert_integrations": {"slack": "configured"},
    }
    after = await read_status("get_notification_channels", "en")
    assert after.details["security_alert_integrations"]["teams"] == "not_configured"
    assert after.details["notification_channels"]["webhook"] == "configured"
    assert all(
        "secret-" not in result.model_dump_json()
        for result in (before, slack_only, after)
    )
    emit.assert_not_called()


async def test_notification_channels_report_unavailable_source(monkeypatch):
    def unreadable():
        raise OSError("private configuration error")

    monkeypatch.setattr(status, "_notification_channel_configuration", unreadable)
    result = await read_status("get_notification_channels", "en")
    assert not result.success and result.details == {}
    assert "unavailable" in result.message and "private" not in result.message


async def test_notification_delivery_uses_recent_receipts_for_current_admins(
    monkeypatch,
):
    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 12, 2, 14, tzinfo=tz)

    monkeypatch.setattr(status, "datetime", FixedClock)
    recent = "2026-12-02T13:15:00+00:00"
    latest = "2026-12-02T13:45:00+00:00"
    stale = "2026-12-02T12:59:59+00:00"
    future = "2026-12-02T14:01:00+00:00"
    admin = {"uuid": "admin", "is_active": True, "roles": ["admin"]}
    member = {"uuid": "member", "is_active": True, "roles": ["user"]}
    rows = {
        "users:admin": admin,
        "users:member": member,
        "users:inactive": {**admin, "uuid": "inactive", "is_active": False},
    }
    for owner, outcomes in {
        "admin": [
            ("displayed", recent),
            ("accepted", latest),
            ("failed", recent),
            ("expired", recent),
            ("displayed", stale),
            ("displayed", future),
            ("displayed", None),
        ],
        "member": [("displayed", recent)],
        "inactive": [("displayed", recent)],
    }.items():
        for idx, (outcome, stamp) in enumerate(outcomes):
            key = f"push_subscription:{owner}:{idx}"
            rows[key] = {"user_uuid": owner, "endpoint": "secret-endpoint"}
            rows[delivery_key(key)] = {
                "outcome": outcome,
                "at": stamp,
                "reason": "secret-delivery-detail",
            }
    for sid, owner, stamp in [
        ("one", "admin", recent),
        ("two", "admin", stale),
        ("three", "member", latest),
    ]:
        rows[f"browser:session:{sid}"] = {"user_uuid": owner, "session_id": sid}
        rows[DEVICE + sid] = {"last_displayed_at": stamp}
    rows.update({f"users:inactive:{idx}": rows["users:inactive"] for idx in range(102)})

    async def scan(cursor, match, count):
        assert count == 1024
        return 0, [key for key in rows if key.startswith(match.removesuffix("*"))]

    read = AsyncMock(side_effect=lambda keys: [rows.get(key) for key in keys])
    db = SimpleNamespace(scan_primary=scan, mget_primary=read)
    monkeypatch.setattr(status, "get_db", lambda: db)

    result = await read_status("get_notification_delivery", "en")

    assert result.success
    assert result.details == {
        "window_hours": 1,
        "web_push_receivers": 7,
        "web_push_outcomes": {"displayed": 1, "accepted": 1, "failed": 1, "expired": 1},
        "web_push_without_recent_record": 3,
        "latest_web_push_at": latest,
        "browser_receivers": 2,
        "browser_display_confirmed": 1,
        "latest_browser_display_at": recent,
    }
    assert (
        "accepted by the push service without display confirmation 1" in result.message
    )
    assert "secret-" not in result.model_dump_json()
    assert max(len(call.args[0]) for call in read.await_args_list) == 100
    assert not any(
        key.startswith(("push_delivery:member:", "push_delivery:inactive:"))
        for call in read.await_args_list
        for key in call.args[0]
    )


async def test_notification_delivery_distinguishes_empty_redis_from_failure(
    monkeypatch,
):
    scan = AsyncMock(return_value=(0, []))
    monkeypatch.setattr(
        status,
        "get_db",
        lambda: SimpleNamespace(scan_primary=scan, mget_primary=AsyncMock()),
    )
    empty = await read_status("get_notification_delivery", "pl")
    assert empty.success and empty.details["web_push_receivers"] == 0
    scan.side_effect = OSError("private Redis error")
    failure = await read_status("get_notification_delivery", "pl")
    assert not failure.success and failure.details == {}
    assert "niedostępne" in failure.message and "private" not in failure.message


async def test_admin_alert_settings_uses_delivery_levels_and_settings_refresh(
    monkeypatch,
):
    settings = {
        "ADMIN_ALERT_ADMIN_LOGIN": "off",
        "ADMIN_ALERT_SSH_LOGIN": "alert",
        "ADMIN_ALERT_EMERGENCY_RECOVERY": "off",
        "UPDATE_NOTIFY_PUSH": "false",
        "SMTP_PASSWORD": "private",
    }
    monkeypatch.setattr(alert_catalog, "_cache", None)
    monkeypatch.setattr(config, "_load_system_conf", lambda: dict(settings))

    before = await read_status("get_admin_alert_settings", "pl")
    assert before.success
    levels = before.details["levels"]
    assert set(levels) == set(alert_catalog.ALERTS_BY_ID)
    assert levels["admin_login"] == "off"
    assert levels["ssh_login"] == "alert"
    assert levels["emergency_recovery"] == "alert"
    assert levels["update_available"] == "off"
    assert all(
        before.details[level] == list(levels.values()).count(level)
        for level in alert_catalog.ALERT_LEVELS
    )
    assert before.details["locked"] >= 1
    assert "private" not in before.model_dump_json()

    settings["ADMIN_ALERT_ADMIN_LOGIN"] = "info"
    alert_catalog.invalidate_cache()
    after = await read_status("get_admin_alert_settings", "en")
    assert after.details["levels"]["admin_login"] == "info"
    assert after.details["info"] == before.details["info"] + 1
    assert "informational" in after.message


async def test_admin_alert_settings_reports_missing_configuration(monkeypatch):
    monkeypatch.setattr(alert_catalog, "_cache", None)
    monkeypatch.setattr(config, "_load_system_conf", dict)

    result = await read_status("get_admin_alert_settings", "en")

    assert not result.success and result.details == {}
    assert "unavailable" in result.message


@pytest.mark.parametrize(
    "scenario", ["complete", "empty", "capped", "missing", "unavailable"]
)
async def test_sign_in_audit_is_bounded_strict_and_uses_only_web_sign_in_events(
    monkeypatch, scenario
):
    now = 1764000000
    monkeypatch.setattr(status, "time", SimpleNamespace(time_ns=lambda: now * 10**9))
    monkeypatch.setattr(status, "_SIGN_IN_READ_LIMIT", 4)
    sample = [
        ("webauthn_browser_pair", False),
        ("webauthn", False),
        ("webauthn_member_login", True),
        ("password_change", False),
    ]
    if scenario == "empty":
        sample = []
    elif scenario == "capped":
        sample.append(("webauthn", False))
    ids = [f"private-{index}" for index in range(len(sample))]
    entries = [
        (f"auth_attempt:{key}".encode(), (now - index - 1) * 10**9)
        for index, key in enumerate(ids)
    ]
    rows = [
        {
            "attempt_id": key,
            "auth_method": method,
            "success": success,
            "username": "private user",
            "ip_address": "192.0.2.9",
            "failure_reason": "private reason",
        }
        for key, (method, success) in zip(ids, sample, strict=True)
    ][:4]
    if scenario == "missing":
        rows[0] = None
    index = AsyncMock(return_value=entries)
    if scenario == "unavailable":
        index.side_effect = OSError("private Redis error")
    values = AsyncMock(return_value=rows)
    db = SimpleNamespace(
        use_redis=True,
        redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrangebyscore=index)),
        mget_primary=values,
    )
    monkeypatch.setattr(status, "get_db", lambda: db)

    result = await read_status("get_sign_in_audit", "en")

    index.assert_awaited_once_with(
        AUDIT_INDEX_AUTH,
        now * 10**9,
        (now - 86400) * 10**9,
        start=0,
        num=5,
        withscores=True,
    )
    assert (
        "private" not in result.model_dump_json()
        and "192.0.2.9" not in result.model_dump_json()
    )
    if scenario == "unavailable":
        values.assert_not_awaited()
        assert not result.success and result.details == {}
        assert "unavailable" in result.message
        return
    values.assert_awaited_once_with([key.decode() for key, _ in entries[:4]])
    assert result.success
    assert result.details["observation_complete"] is (scenario in {"complete", "empty"})
    assert result.details["indexed_records_read"] == len(entries[:4])
    expected = 0 if scenario == "empty" else 1
    assert result.details["failed"] == expected
    assert result.details["successful"] == expected
    assert result.details["newest_failed_entry_at"] == (
        datetime.fromtimestamp(now - 2, UTC).isoformat() if expected else None
    )


async def test_hardware_status_separates_current_and_boot_history(monkeypatch):
    reader = AsyncMock(
        return_value={
            "temperature_c": 81.5,
            "temperature_warn_c": 75,
            "temperature_crit_c": 82,
            "throttle": {"raw": 65536, "now": [], "since_boot": ["under_voltage"]},
        }
    )
    monkeypatch.setattr(maintenance, "_hardware", reader)

    result = await read_status("get_hardware_status", "en")

    assert result.success
    assert result.details == {
        "temperature_c": 81.5,
        "temperature_warn_c": 75,
        "temperature_crit_c": 82,
        "temperature_level": "warning",
        "firmware_flags_now": [],
        "firmware_flags_since_boot": ["under_voltage"],
    }
    assert "Latest firmware reading — none" in result.message
    assert "Flags recorded since boot — under-voltage" in result.message
    reader.assert_awaited_once_with()


async def test_hardware_status_preserves_partial_measurement(monkeypatch):
    monkeypatch.setattr(
        maintenance,
        "_hardware",
        AsyncMock(
            return_value={
                "temperature_c": float("nan"),
                "throttle": {"now": ["throttled"], "since_boot": ["bad data"]},
            }
        ),
    )
    result = await read_status("get_hardware_status", "pl")
    assert result.details == {"firmware_flags_now": ["throttled"]}
    assert "Odczyt temperatury procesora jest niedostępny" in result.message
    assert "bad data" not in result.message


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            "C0000201,192.0.2.1,2,900.25,-0.000125,0,0,0,0,0,0,0,64,Normal",
            {
                "state": "synchronized",
                "leap_status": "normal",
                "stratum": 2,
                "source_ip": "192.0.2.1",
                "reference_age_seconds": 99,
                "clock_difference_ms": 0.125,
            },
        ),
        (
            "1A123456,2001:db8::1,3,1111,NaN,0,0,0,0,0,0,0,64,Insert second",
            {
                "state": "synchronized",
                "leap_status": "insert_second",
                "stratum": 3,
                "source_ip": "2001:db8::1",
            },
        ),
        (
            "7F7F0101,127.127.1.1,10,960,0,0,0,0,0,0,0,0,64,Normal",
            {"state": "local", "leap_status": "normal", "stratum": 10},
        ),
        (
            "00000000,,0,0,0,0,0,0,0,0,0,0,0,Not synchronised",
            {"state": "unsynchronized", "leap_status": "unsynchronized"},
        ),
        ("506 Cannot talk to daemon", {}),
        ("C0000201,private text,16,900,0,0,0,0,0,0,0,0,64,Normal", {}),
        ("C0000201,private text,2,900,0,0,0,0,0,0,0,0,64,Unknown", {}),
    ],
)
async def test_clock_sync_reads_live_tracking_without_raw_command_output(
    monkeypatch, raw, expected
):
    from api.infrastructure.system import subprocess_manager

    read = AsyncMock(return_value=(0, (raw + "\n").encode(), b"private stderr"))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", read)
    monkeypatch.setattr(clock_sync_status, "time", SimpleNamespace(time=lambda: 1000))

    result = await read_status("get_clock_sync_status", "pl")
    assert result.success is bool(expected)
    assert result.details == (
        {"basis": "chrony_tracking", **expected} if expected else {}
    )
    assert "private" not in result.model_dump_json()
    if "state" in expected:
        assert {
            "synchronized": "źródłem czasu",
            "local": "w trybie lokalnym",
            "unsynchronized": "brak synchronizacji",
        }[expected["state"]] in result.message
    read.assert_awaited_once_with(
        ["/usr/bin/chronyc", "-n", "-c", "tracking"],
        timeout=1.0,
        quiet_timeout=True,
    )


@pytest.mark.parametrize(
    "reply", [(1, b"", b"private error"), TimeoutError("private error")]
)
async def test_unavailable_clock_sync_does_not_claim_unsynchronized(monkeypatch, reply):
    from api.infrastructure.system import subprocess_manager

    read = (
        AsyncMock(side_effect=reply)
        if isinstance(reply, TimeoutError)
        else AsyncMock(return_value=reply)
    )
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", read)
    result = await read_status("get_clock_sync_status", "en")
    assert not result.success and result.details == {}
    assert "unavailable" in result.message and "private" not in result.message


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        ("Kiedy odświeżono zegar rozruchowy?", "get_boot_clock_reference"),
        ("Jaki czas router zapisał na start?", "get_boot_clock_reference"),
        ("When was the boot clock reference last updated?", "get_boot_clock_reference"),
        ("Swclock status", "get_boot_clock_reference"),
        ("Czy usługa swclock działa?", "get_service_diagnostics"),
        ("Czy czas routera jest zsynchronizowany?", "get_clock_sync_status"),
    ],
)
def test_boot_clock_questions_distinguish_reference_from_synchronization(
    prompt, expected
):
    from api.admin.voice.command_intent import quick_plan_request

    assert quick_plan_request(prompt, "admin").operation == expected


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy synchronizacja logów się udała?",
        "Kiedy skopiowano logi na nośnik?",
        "When were logs last copied to persistent storage?",
        "Log sync status",
    ],
)
def test_log_sync_status_intent(prompt):
    from api.admin.voice.command_intent import quick_plan_request

    assert quick_plan_request(prompt, "admin").operation == "get_log_sync_status"


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        (
            "Czy nośnik rozruchowy jest tylko do odczytu?",
            "get_boot_media_watchdog_status",
        ),
        ("Kiedy sprawdzono nośnik rozruchowy?", "get_boot_media_watchdog_status"),
        ("When was the boot media last checked?", "get_boot_media_watchdog_status"),
        ("Is the boot partition read-only?", "get_boot_media_watchdog_status"),
        ("Check hardware watchdog status", "get_watchdog_status"),
        ("Ile mam miejsca na aktualizacje?", "get_router_storage_status"),
    ],
)
def test_boot_media_read_has_a_separate_intent(prompt, operation):
    from api.admin.voice.command_intent import quick_plan_request

    assert quick_plan_request(prompt, "admin").operation == operation


async def test_boot_media_watchdog_keeps_live_mount_and_recorded_observation_separate(
    monkeypatch, tmp_path
):
    mounts = tmp_path / "mounts"
    report = tmp_path / "status"
    monkeypatch.setattr(continuity_status, "_MOUNTS_PATH", mounts)
    monkeypatch.setattr(continuity_status, "_BOOT_MEDIA_WATCHDOG_PATH", report)
    monkeypatch.setattr(config, "_get_system_value", lambda *_: "/media/private card")
    monkeypatch.setattr(
        continuity_status, "time", SimpleNamespace(time=lambda: 1764000200)
    )
    mounts.write_text(
        "/dev/private-device /media/private\\040card vfat rw,errors=remount-ro 0 0\n"
    )
    report.write_text("1 1764000000 retry yes\n")
    op = "get_boot_media_watchdog_status"

    result = await read_status(op, "en")
    assert result.success and result.details["mount_state"] == "rw"
    assert result.details["watchdog"] == {
        "recorded_at": datetime.fromtimestamp(1764000000, UTC).isoformat(),
        "age_seconds": 200,
        "outcome": "retry",
        "degraded_marker": True,
        "older_than_expected": True,
    }
    assert "private" not in result.model_dump_json()
    assert (
        "older than expected" in result.message
        and "write failure marker" in result.message
    )

    report.write_text("1 1764000201 idle no\n")
    mounts.write_text("/dev/root / ext4 rw 0 0\n")
    result = await read_status(op, "pl")
    assert result.success and result.details == {"mount_state": "unmounted"}
    assert "Brak zapisu" in result.message

    mounts.unlink()
    report.write_text("1 1764000199 unavailable unknown\n")
    result = await read_status(op, "en")
    assert result.success and "mount_state" not in result.details
    assert result.details["watchdog"]["degraded_marker"] is None


@pytest.mark.parametrize(
    ("outcome", "storage", "last", "text"),
    [
        ("copied", "persistent", 1764000000, "copy to persistent storage completed"),
        ("copied", "volatile", 0, "copy saved in RAM"),
        ("failed", "persistent", 1763999500, "failed"),
        ("skipped", "unknown", 1763999500, "skipped"),
    ],
)
async def test_log_sync_reports_previous_persistent_copy_separately(
    monkeypatch, tmp_path, outcome, storage, last, text
):
    path = tmp_path / "status"
    path.write_text(f"1 1764000000 {outcome} {storage} {last}\n")
    monkeypatch.setattr(continuity_status, "_LOG_SYNC_STATUS_PATH", path)
    monkeypatch.setattr(
        continuity_status, "time", SimpleNamespace(time=lambda: 1764000060)
    )

    result = await read_status("get_log_sync_status", "en")
    assert result.success and result.details["age_seconds"] == 60
    assert result.details["outcome"] == outcome and result.details["storage"] == storage
    assert ("last_persistent_copy_at" in result.details) is bool(last)
    assert text in result.message and str(path) not in result.model_dump_json()


async def test_log_sync_rejects_malformed_and_future_records(monkeypatch, tmp_path):
    path = tmp_path / "status"
    monkeypatch.setattr(continuity_status, "_LOG_SYNC_STATUS_PATH", path)
    monkeypatch.setattr(
        continuity_status, "time", SimpleNamespace(time=lambda: 1764000000)
    )
    for record in (
        "",
        "1 1764000001 copied persistent 1764000001\n",
        "1 1764000000 copied /private/path 1764000000\n",
        "1 1764000000 copied persistent 1764000000\nprivate",
    ):
        path.write_text(record)
        result = await read_status("get_log_sync_status", "pl")
        assert not result.success and not result.details
        assert "Brak wyniku" in result.message


async def test_boot_clock_reference_refreshes_and_reports_when_system_clock_is_behind(
    monkeypatch, tmp_path
):
    from api.infrastructure.system import subprocess_manager

    reference = tmp_path / "openrc-shutdowntime"
    reference.touch()
    now = datetime(2026, 12, 4, 7, 5, tzinfo=UTC).timestamp()
    monkeypatch.setattr(clock_sync_status, "_SWCLOCK_REFERENCE", reference)
    monkeypatch.setattr(clock_sync_status, "time", SimpleNamespace(time=lambda: now))
    run = AsyncMock()
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)
    operation = "get_boot_clock_reference"

    os.utime(reference, (now - 300, now - 300))
    first = await read_status(operation, "pl")
    assert first.success and first.details["age_seconds"] == 300
    assert first.details["recorded_at"] == "2026-12-04T07:00:00+00:00"
    assert not first.details["system_clock_behind_reference"]

    os.utime(reference, (now + 10, now + 10))
    second = await read_status(operation, "en")
    assert second.success and second.details["age_seconds"] is None
    assert second.details["system_clock_behind_reference"] is True
    assert "behind the saved reference" in second.message
    assert "synchronized" not in second.message
    run.assert_not_awaited()


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "epoch"])
async def test_boot_clock_reference_rejects_unavailable_or_invalid_metadata(
    monkeypatch, tmp_path, kind
):
    reference = tmp_path / "openrc-shutdowntime"
    if kind == "directory":
        reference.mkdir()
    elif kind == "symlink":
        target = tmp_path / "other"
        target.touch()
        reference.symlink_to(target)
    elif kind == "epoch":
        reference.touch()
        os.utime(reference, (7, 7))
    monkeypatch.setattr(clock_sync_status, "_SWCLOCK_REFERENCE", reference)

    reply = await read_status("get_boot_clock_reference", "en")
    assert not reply.success and not reply.details
    assert "unavailable" in reply.message


_CHRONY_SOURCES = (
    b"^,?,ID#0000000001,0,6,0,4294967295,0,0,0\n"
    b"^,*,192.0.2.10,2,6,377,14,0,0,0\n"
    b"#,+,GPS,0,4,5,20,0,0,0\n"
)


async def test_clock_sources_report_selection_and_valid_responses(monkeypatch):
    reader = AsyncMock(return_value=_CHRONY_SOURCES + b"bad private row\n")
    monkeypatch.setattr(clock_source_status, "read_chrony_csv", reader)
    result = await read_status("get_clock_sources", "pl")
    assert result.success
    assert result.details["basis"] == "chrony_sources"
    assert result.details["source_count"] == 3
    assert result.details["unrecognized_rows"] == 1
    selected, unresolved, refclock = result.details["sources"]
    assert selected == {
        "kind": "server",
        "state": "selected",
        "address": "192.0.2.10",
        "valid_responses": 8,
        "sample_age_seconds": 14,
    }
    assert unresolved["sample_age_seconds"] is None and unresolved["address"] is None
    assert refclock["address"] == "GPS" and refclock["valid_responses"] == 2
    assert "private" not in result.message and "ID#" not in result.message
    assert "część źródeł" in result.message
    reader.assert_awaited_once_with("sources")


@pytest.mark.parametrize("raw", [b"", b"506 Cannot talk to daemon\n", None])
async def test_clock_sources_distinguish_empty_list_and_unavailable(monkeypatch, raw):
    monkeypatch.setattr(
        clock_source_status, "read_chrony_csv", AsyncMock(return_value=raw)
    )
    result = await read_status("get_clock_sources", "en")
    assert result.success is (raw == b"")
    if raw == b"":
        assert result.details["source_count"] == 0
    else:
        assert result.details == {} and "unavailable" in result.message


@pytest.mark.parametrize(
    ("authdata", "mode"),
    [
        (b"192.0.2.10,NTS,1,1,128,64,1,0,8,90\n", "nts"),
        (b"192.0.2.10,SK,1,1,128,0,0,0,0,0\n", "symmetric"),
        (b"192.0.2.10,-,0,0,0,0,0,0,0,0\n", "none"),
        (b"192.0.2.11,NTS,1,1,128,64,1,0,8,90\n", None),
        (b"501 Not authorised\n", None),
        (None, None),
    ],
)
async def test_clock_nts_uses_selected_address_and_keeps_saved_counts(
    monkeypatch, tmp_path, authdata, mode
):
    path = tmp_path / "chrony.conf"
    path.write_text(
        "pool private.pool iburst nts\n"
        "server private.server key 17 # nts\n"
        "include /private/other/*.conf\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(clock_source_status, "_CHRONY_CONFIG", path)
    monkeypatch.setattr(
        clock_source_status, "_chronyd_output", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        clock_source_status,
        "read_chrony_csv",
        AsyncMock(
            side_effect=lambda report: {
                "sources": _CHRONY_SOURCES,
                "authdata": authdata,
            }[report]
        ),
    )
    result = await read_status("get_clock_nts_status", "en")
    assert result.success
    assert result.details["saved_main_config"] == {
        "source_directives": 2,
        "nts_directives": 1,
        "additional_files_declared": True,
    }
    assert result.details.get("selected_source_auth_mode") == mode
    assert ("unavailable" in result.message) is (mode is None)
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("version", "support", "additional"),
    [
        (b"chronyd (chrony) version 4.8 (+CMDMON -NTS +IPV6)\n", False, b""),
        (
            b"chronyd (chrony) version 4.8 (+CMDMON +NTS +IPV6)\n",
            True,
            b"sourcedir /private\n",
        ),
        (b"chronyd (chrony) version 4.8 (+CMDMON +IPV6)\n", None, b""),
        (b"chronyd (chrony) version 4.8 (+CMDMON +NTS -NTS)\n", None, b""),
    ],
)
async def test_clock_nts_expands_saved_configuration_and_reports_build_support(
    monkeypatch, tmp_path, version, support, additional
):
    path = tmp_path / "chrony.conf"
    path.write_text("include /private/*.conf\n", encoding="utf-8")
    monkeypatch.setattr(clock_source_status, "_CHRONY_CONFIG", path)
    command = AsyncMock(
        side_effect=lambda *args: (
            version
            if args == ("-v",)
            else b"server private.one nts\npool private.two\n" + additional
        )
    )
    monkeypatch.setattr(clock_source_status, "_chronyd_output", command)
    monkeypatch.setattr(
        clock_source_status, "read_chrony_csv", AsyncMock(return_value=None)
    )
    result = await read_status("get_clock_nts_status", "en")
    assert result.details.get("installed_chronyd_supports_nts") is support
    assert ("Could not verify NTS support" in result.message) is (support is None)
    command.assert_any_await("-p", "-f", str(path))
    assert result.details["expanded_saved_config"] == {
        "source_directives": 2,
        "nts_directives": 1,
        "additional_files_declared": bool(additional),
    }
    assert ("outside this configuration listing" in result.message) is bool(additional)
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    "prompt", ["Czy chrony obsługuje NTS?", "Does chronyd support NTS?"]
)
def test_nts_support_question_selects_live_read(prompt):
    from api.admin.voice.command_intent import quick_plan_request

    assert quick_plan_request(prompt, "admin").operation == "get_clock_nts_status"


@pytest.mark.parametrize(
    ("phase", "version", "in_flight", "attention", "target"),
    [
        ("applying_swap", "2.0.0", True, False, "2.0.0"),
        ("rolling_back", "2.0.0", True, False, None),
        ("probing", "private/invalid", True, False, None),
        ("scheduled", "2.0.0", False, False, None),
        ("idle", "2.0.0", False, False, None),
        ("rolled_back", "2.0.0", False, True, None),
        ("failed_unrecoverable", "2.0.0", False, True, None),
    ],
)
async def test_update_status_reports_installation_separately(
    update_dir, phase, version, in_flight, attention, target
):
    state.save(
        update_dir,
        state.UpdateState(
            phase=phase,
            target_version=version,
            available_version="3.0.0",
            last_success_at="2026-12-01T10:00:00+00:00",
            last_error="private error",
        ),
    )
    result = await read_status("get_update_status", "en")
    assert result.details["in_flight"] is in_flight
    assert result.details["needs_admin_attention"] is attention
    assert result.details["available_version"] == "3.0.0"
    assert result.details["target_version"] == target
    assert ("Target version for this operation: 2.0.0" in result.message) is bool(
        target
    )
    assert ("Settings → System Updates" in result.message) is attention
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("sample", "expected"),
    [
        (
            {"total_gb": 7.6, "free_gb": 0.0, "usage_percent": 100.0},
            {"total_gib": 7.6, "available_gib": 0.0, "used_percent": 100.0},
        ),
        ({"total_gb": 0.0, "free_gb": 0.0, "usage_percent": 0.0}, {}),
        ({"total_gb": 7.6, "free_gb": 8.0, "usage_percent": 0.0}, {}),
    ],
)
async def test_router_ram_distinguishes_full_memory_and_failed_reads(
    monkeypatch, sample, expected
):
    reader = AsyncMock(return_value=sample)
    monkeypatch.setattr(system_info.system_info_collector, "get_memory_info", reader)
    result = await read_status("get_router_memory_status", "pl")
    assert result.success == bool(expected)
    assert result.details == expected
    reader.assert_awaited_once_with()


@pytest.mark.parametrize("same_filesystem", [True, False])
def test_backup_footprint_distinguishes_the_backup_filesystem(
    monkeypatch, tmp_path, same_filesystem
):
    database = SimpleNamespace(BACKUP_DIR=str(tmp_path), BACKUP_RETENTION_DAYS=30)
    monkeypatch.setattr(
        backup_storage, "get_config", lambda: SimpleNamespace(database=database)
    )
    archive = tmp_path / "gadnet_backup_20261205_120000.json.gz.enc"
    archive.write_bytes(b"fixture")
    device = tmp_path.stat().st_dev
    root = SimpleNamespace(
        stat=lambda: SimpleNamespace(st_dev=device if same_filesystem else device + 1)
    )
    monkeypatch.setattr(
        backup_storage, "Path", lambda path: root if path == "/" else Path(path)
    )

    evidence = backup_storage.backup_footprint()

    assert evidence["snapshot_count"] == 1
    assert evidence["on_root_filesystem"] is same_filesystem
    assert evidence["allocated_bytes"] == archive.stat().st_blocks * 512


@pytest.mark.parametrize("root_available", [True, False])
async def test_router_storage_reports_actual_update_filesystem_and_reserve(
    monkeypatch, tmp_path, root_available
):
    gib = 1024**3
    staging = tmp_path / "gadnet" / "updates"
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            updates=SimpleNamespace(STAGING_DIR=str(staging), MIN_FREE_MB=256)
        ),
    )
    reads = []

    def disk_usage(path):
        reads.append(path)
        if path == tmp_path:
            return SimpleNamespace(total=gib, free=128 * 1024**2)
        assert path == "/"
        if not root_available:
            raise OSError("filesystem data unavailable")
        return SimpleNamespace(total=8 * gib, free=3 * gib)

    monkeypatch.setattr(disk_space.shutil, "disk_usage", disk_usage)
    backups = {
        "snapshot_count": 334,
        "allocated_bytes": 11 * gib,
        "retention_days": 30,
        "snapshots_older_than_retention": 0,
        "on_root_filesystem": root_available,
    }
    monkeypatch.setattr(backup_storage, "backup_footprint", lambda: backups)
    sd_card = {
        "capacity_bytes": 10 * gib,
        "system_partition_bytes": 9 * gib,
        "bytes_after_system_partition": 0,
    }
    monkeypatch.setattr(
        continuity_status,
        "_root_sd_card_layout",
        lambda: sd_card if root_available else None,
    )
    result = await read_status("get_router_storage_status", "en")

    assert result.success
    assert result.details["update_staging"] == {
        "free_bytes": 128 * 1024**2,
        "reserve_bytes": 256 * 1024**2,
        "headroom_bytes": 0,
    }
    if root_available:
        assert result.details["root"] == {"total_bytes": 8 * gib, "free_bytes": 3 * gib}
        assert result.details["sd_card"] == sd_card
        assert "reaches the end of the card" in result.message
    else:
        assert "root" not in result.details
        assert "Root filesystem capacity is unavailable" in result.message
        assert "sd_card" not in result.details
        assert "SD card layout could not be verified" in result.message
    assert result.details["database_backups"] == backups
    assert "334, 11.00 GiB" in result.message
    assert "30-day retention period — 0" in result.message
    assert ("on a separate filesystem" in result.message) is not root_available
    assert reads.count(tmp_path) == reads.count("/") == 1


@pytest.mark.skipif(not hasattr(os, "major"), reason="requires POSIX device numbers")
def test_root_sd_layout_uses_current_root_block_device(tmp_path, monkeypatch):
    devices = tmp_path / "dev-block"
    devices.mkdir()
    card = tmp_path / "card"
    partition = card / "system"
    partition.mkdir(parents=True)
    (card / "device").mkdir()
    (card / "device/type").write_text("SD\n", encoding="ascii")
    (card / "size").write_text("4000\n", encoding="ascii")
    (partition / "start").write_text("1000\n", encoding="ascii")
    (partition / "size").write_text("2000\n", encoding="ascii")
    device = Path("/").stat().st_dev
    (devices / f"{os.major(device)}:{os.minor(device)}").symlink_to(partition)
    monkeypatch.setattr(continuity_status, "_SYS_BLOCK_DEVICES", devices)

    read = continuity_status._root_sd_card_layout
    assert read() == {
        "capacity_bytes": 4000 * 512,
        "system_partition_bytes": 2000 * 512,
        "bytes_after_system_partition": 1000 * 512,
    }
    (partition / "size").write_text("3000\n", encoding="ascii")
    assert read()["bytes_after_system_partition"] == 0
    (partition / "size").write_text("3001\n", encoding="ascii")
    assert read() is None
    (card / "device/type").write_text("MMC\n", encoding="ascii")
    (partition / "size").write_text("3000\n", encoding="ascii")
    assert read() is None


@pytest.mark.parametrize("available", [True, False])
async def test_watchdog_status_distinguishes_configuration_from_observation(
    monkeypatch, available
):
    monkeypatch.setattr(
        maintenance,
        "_watchdog",
        lambda: {
            "enabled": True,
            "available": available,
            "armed": False,
            "timeout_sec": 15,
        },
    )
    result = await read_status("get_watchdog_status", "en")
    assert result.details["configured_enabled"] is True
    if available:
        assert result.details["feeder_observed"] is False
        assert result.details["configured_timeout_seconds"] == 15
    else:
        assert result.details == {"configured_enabled": True}
        assert "device status is unavailable" in result.message


@pytest.mark.parametrize(
    ("age", "enabled", "fresh"),
    [(30, True, True), (180, True, False), (400, True, False), (30, False, False)],
)
async def test_service_guard_reports_successful_restart_and_filters_historical_issues(
    monkeypatch, age, enabled, fresh
):
    now = 1764000000
    checked = now - age
    monkeypatch.setattr(continuity_status, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        maintenance,
        "_service_guard",
        lambda: {
            "available": True,
            "enabled": enabled,
            "checked_at": checked,
            "services": {
                "redis": {"last_restart": checked - 5, "action": "none"},
                "dnsmasq": {
                    "last_restart": 0,
                    "action": "restart_failed",
                    "restarts_last_hour": 4,
                },
                "internal path /private": {"last_restart": checked},
            },
        },
    )
    result = await read_status("get_service_guard_status", "en")
    assert result.details["measurement_fresh"] is fresh
    assert result.details["last_recorded_service_restart"] == {
        "service": "redis",
        "at": datetime.fromtimestamp(checked - 5, UTC).isoformat(),
    }
    assert "private" not in result.model_dump_json()
    if fresh:
        assert result.details["services_with_reported_recovery_issues"] == ["dnsmasq"]
    else:
        assert "services_with_reported_recovery_issues" not in result.details
        assert ("too old" if enabled else "historical") in result.message


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy monitor usług może zrestartować router?",
        "Kiedy monitor usług ostatnio zlecił restart routera?",
        "Can the service guard reboot the router?",
        "When did the service guard last request a router reboot?",
    ],
)
def test_guard_router_reboot_questions_select_a_read(prompt):
    from api.admin.voice.assistant_session import is_critical_request
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_service_guard_status"
    assert not is_critical_request(prompt)


@pytest.mark.parametrize(
    ("age", "enabled", "decision"),
    [
        (20, True, "rebooting"),
        (20, True, "blocked_uptime"),
        (20, True, "blocked_interval"),
        (20, True, "disabled"),
        (20, True, "none"),
        (20, True, "unknown"),
        (180, True, "rebooting"),
        (20, False, "rebooting"),
    ],
)
async def test_guard_router_reboot_decision_and_history(
    monkeypatch, age, enabled, decision
):
    now = 1764000000
    monkeypatch.setattr(continuity_status, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        maintenance,
        "_service_guard",
        lambda: {
            "available": True,
            "enabled": enabled,
            "reboot_enabled": decision != "disabled",
            "reboot_state": decision,
            "reboot_log_available": True,
            "checked_at": now - age,
            "services": {},
            "reboots": [{"at": now + 1}, {"at": now - 900}, {"at": now - 1200}],
        },
    )
    result = await read_status("get_service_guard_status", "en")
    current = age < 180 and enabled and decision != "unknown"
    assert result.details.get("router_reboot_decision") == (
        decision if current else None
    )
    assert result.details["router_reboot_configured_enabled"] is (
        decision != "disabled"
    )
    assert (
        result.details["last_recorded_router_reboot_intent"]
        == datetime.fromtimestamp(now - 900, UTC).isoformat()
    )
    assert "outcome is unconfirmed" in result.message


@pytest.mark.parametrize("log_available", [True, False])
async def test_guard_router_reboot_reports_empty_or_unavailable_log(
    monkeypatch, log_available
):
    monkeypatch.setattr(
        maintenance,
        "_service_guard",
        lambda: {
            "available": False,
            "reboot_enabled": True,
            "reboot_log_available": log_available,
            "reboots": [],
        },
    )
    result = await read_status("get_service_guard_status", "en")
    assert result.details == {"router_reboot_configured_enabled": True}
    assert (
        "contains no valid" if log_available else "log is unavailable"
    ) in result.message


@pytest.mark.parametrize(
    ("prompt", "service"),
    [
        ("Czy usługa gadnet-worker działa?", "gadnet-worker"),
        ("Kiedy monitor ostatnio zrestartował Redis?", "redis"),
        ("Is the unbound-resolver service running?", "unbound-resolver"),
        ("Check the status of service chrony", "chronyd"),
        ("When did the service guard last restart dnsmasq?", "dnsmasq"),
        ("Ile razy monitor próbował zrestartować Redis?", "redis"),
        (
            "Ile razy monitor usług próbował zrestartować Redis w ostatniej godzinie?",
            "redis",
        ),
        ("How many times did the service guard try to restart Redis?", "redis"),
        (
            "How many times did the service guard try to restart dnsmasq in the last hour?",
            "dnsmasq",
        ),
        ("Czy hostapd działa?", "hostapd"),
        ("Czy działa usługa Wi-Fi?", "hostapd"),
        ("Czy działa usługa drukowania?", "ippeveprinter"),
        ("Check ippeveprinter status", "ippeveprinter"),
        ("Is sshd running?", "sshd"),
        ("Czy usługa Avahi działa?", "avahi-daemon"),
        ("Czy gadnet browser gateway działa?", "gadnet-browser-gateway"),
        ("Check the status of service FRR", "frr"),
        ("Czy cron działa?", "crond"),
        ("Is the cron scheduler running?", "crond"),
        ("Sprawdź stan usługi overlay-check", "overlay-check"),
        ("Is the gadnet-shutdown-commit service running?", "gadnet-shutdown-commit"),
        ("Check gadnet-shutdown-commit status", "gadnet-shutdown-commit"),
    ],
)
def test_named_service_diagnostics_intent(prompt, service):
    from api.admin.voice.assistant_session import is_critical_request
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == ("get_service_diagnostics", service)
    assert not is_critical_request(prompt)


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Czy usługa WireGuard działa?", "get_wireguard_status"),
        ("Is the WireGuard service running?", "get_wireguard_status"),
        ("Avahi status", "get_smart_home_status"),
        ("FRR status", "get_frr_status"),
    ],
)
def test_short_feature_questions_keep_their_specific_reader(prompt, operation):
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(prompt, "admin")
    assert command.operation == operation


@pytest.mark.parametrize(
    ("age", "enabled", "fresh"),
    [(30, True, True), (180, True, False), (30, False, False)],
)
async def test_named_service_reports_live_status_and_its_own_guard_record(
    monkeypatch, age, enabled, fresh
):
    from api.admin.voice import security_status

    now = 1764000000
    checked = now - age
    monkeypatch.setattr(continuity_status, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        maintenance,
        "_service_guard",
        lambda: {
            "available": True,
            "enabled": enabled,
            "checked_at": checked,
            "services": {
                "redis": {
                    "last_restart": checked - 5,
                    "action": "restart_failed",
                    "state": "unresponsive",
                    "restarts_last_hour": 4,
                    "error": "private log",
                },
                "dnsmasq": {"last_restart": checked, "action": "restarted"},
            },
        },
    )
    run = AsyncMock(return_value="running")
    monkeypatch.setattr(security_status, "_read_openrc_service_state", run)
    result = await read_status("get_service_diagnostics", "en", target="Redis")
    run.assert_awaited_once_with("redis", detailed=True)
    assert result.success and result.details["openrc_state"] == "running"
    guard = result.details["service_guard"]
    assert (
        guard["last_recorded_restart"]
        == datetime.fromtimestamp(checked - 5, UTC).isoformat()
    )
    assert guard["fresh"] is fresh
    assert ("state_before_action" in guard) is fresh
    assert ("unresponsive to the probe" in result.message) is fresh
    assert guard.get("restart_attempts_last_hour") == (4 if fresh else None)
    assert ("Restart attempts in the hour before" in result.message) is fresh
    assert ("restart failed" in result.message) is fresh
    assert "private" not in result.model_dump_json()
    assert "dnsmasq" not in result.model_dump_json()


@pytest.mark.parametrize(("record", "expected"), [(0, 0), (False, None), (-1, None)])
def test_service_guard_requires_a_non_negative_integer_attempt_count(record, expected):
    now = 1764000000
    lines, details = continuity_status._diagnose_guard(
        {
            "available": True,
            "enabled": True,
            "checked_at": now,
            "services": {"redis": {"restarts_last_hour": record}},
        },
        "redis",
        now,
        False,
    )
    assert details.get("restart_attempts_last_hour") == expected
    assert any("Liczba prób restartu" in line for line in lines) is (expected == 0)


async def test_named_service_without_evidence_and_unrecognized_targets(monkeypatch):
    from api.admin.voice import security_status

    run = AsyncMock(return_value="unknown")
    monkeypatch.setattr(security_status, "_read_openrc_service_state", run)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})
    op = "get_service_diagnostics"
    invalid = await read_status(op, "pl", target="../../redis")
    assert not invalid.success
    run.assert_not_awaited()
    result = await read_status(op, "pl", target="redis")
    assert not result.success and "niedostępny" in result.message
    run.assert_awaited_once_with("redis", detailed=True)


@pytest.mark.parametrize(
    ("code", "state"),
    [
        (0, "running"),
        (1, "unknown"),
        (3, "stopped"),
        (4, "stopping"),
        (8, "starting"),
        (16, "inactive"),
        (32, "crashed"),
    ],
)
async def test_named_service_uses_openrc_exit_code(monkeypatch, code, state):
    from api.infrastructure.system import subprocess_manager

    run = AsyncMock(
        side_effect=[(code, b"private output", b"private error"), (0, b"", b"")]
    )
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})
    result = await read_status("get_service_diagnostics", "en", target="chrony")
    assert run.await_args_list[0].args[0] == ["/sbin/rc-service", "chronyd", "status"]
    if state == "unknown":
        assert not result.success
        run.assert_awaited_with(
            ["/sbin/rc-service", "--exists", "chronyd"], timeout=0.5
        )
    else:
        assert result.details["openrc_state"] == state
        assert run.await_count == 1
    assert "private" not in result.model_dump_json()


async def test_named_service_marks_optional_missing_unit_as_not_installed(monkeypatch):
    from api.infrastructure.system import subprocess_manager

    run = AsyncMock(side_effect=[(1, b"", b"private"), (1, b"", b"private")])
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})
    result = await read_status("get_service_diagnostics", "pl", target="frr")
    assert result.success and result.details["openrc_state"] == "not_installed"
    assert "private" not in result.model_dump_json()
    run.assert_awaited_with(["/sbin/rc-service", "--exists", "frr"], timeout=0.5)


async def test_hostapd_diagnostics_reuse_existing_read_only_probe(monkeypatch):
    from api.admin.voice import security_status
    from api.network.wireless.wifi_config import wifi_config_manager

    run = AsyncMock(return_value="started")
    generic_read = AsyncMock()
    monkeypatch.setattr(wifi_config_manager, "hostapd_rc_status", run)
    monkeypatch.setattr(security_status, "_read_openrc_service_state", generic_read)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})
    result = await read_status("get_service_diagnostics", "pl", target="hostapd")
    assert result.success and result.details["openrc_state"] == "started"
    run.assert_awaited_once_with(timeout=1.5)
    generic_read.assert_not_awaited()


async def test_cron_reads_daemon_status_without_reporting_job_execution(monkeypatch):
    from api.admin.voice import security_status

    run = AsyncMock(return_value="running")
    monkeypatch.setattr(security_status, "_read_openrc_service_state", run)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})

    result = await read_status("get_service_diagnostics", "en", target="cron")

    run.assert_awaited_once_with("crond", detailed=True)
    assert result.success and result.details["openrc_state"] == "running"
    assert "Job schedules and results require separate evidence" in result.message


async def test_boot_unit_reports_openrc_start_without_claiming_an_active_process(
    monkeypatch,
):
    from api.admin.voice import security_status

    run = AsyncMock(return_value="running")
    monkeypatch.setattr(security_status, "_read_openrc_service_state", run)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})

    result = await read_status(
        "get_service_diagnostics", "en", target="gadnet-shutdown-commit"
    )

    assert result.success and result.details["openrc_state"] == "started"
    assert "during boot or shutdown" in result.message


@pytest.mark.parametrize(
    ("markers", "expected"),
    [(["started"], "started"), (["started", "stopping"], "stopping")],
)
async def test_firewall_service_uses_openrc_record(
    monkeypatch, tmp_path, markers, expected
):
    from api.admin.voice import security_status

    probe = AsyncMock()
    monkeypatch.setattr(security_status, "_read_openrc_service_state", probe)
    monkeypatch.setattr(continuity_status, "_OPENRC_STATE_DIR", tmp_path)
    monkeypatch.setattr(maintenance, "_service_guard", lambda: {"available": False})
    for marker in markers:
        (tmp_path / marker).mkdir()
        (tmp_path / marker / "iptables-zones").symlink_to("/etc/init.d/iptables-zones")

    result = await read_status("get_service_diagnostics", "en", target="iptables-zones")

    assert result.success and result.details["openrc_state"] == expected
    assert "Service health requires a separate check" in result.message
    probe.assert_not_awaited()


@pytest.mark.parametrize("limit", [100 * 1024**2, 0, None])
async def test_redis_memory_read_uses_live_info_and_preserves_missing_fields(
    monkeypatch, limit
):
    used = 90 * 1024**2
    info = AsyncMock(
        side_effect=[
            {
                "used_memory": used,
                "maxmemory": limit,
                "maxmemory_policy": "allkeys-lru",
            },
            {"evicted_keys": 0} if limit is not None else {},
        ]
    )
    db = SimpleNamespace(
        redis_backend=SimpleNamespace(client=SimpleNamespace(info=info))
    )
    monkeypatch.setattr("api.core.database.get_db", lambda: db)
    monkeypatch.setattr(maintenance, "_get_system_value", lambda *args: 85)

    result = await read_status("get_redis_memory_status", "en")

    assert result.success
    assert result.details["used_bytes"] == used
    assert result.details["eviction_policy"] == "allkeys-lru"
    assert [call.args for call in info.await_args_list] == [("memory",), ("stats",)]
    if limit is None:
        assert "max_bytes" not in result.details
        assert "evicted_keys" not in result.details
        assert "eviction counter is unavailable" in result.message
    else:
        assert result.details["max_bytes"] == limit
        assert result.details["evicted_keys"] == 0
        if limit:
            assert result.details["percent_of_limit"] == 90.0
            assert "alert threshold of 85%" in result.message
        else:
            assert "no maxmemory limit" in result.message
            assert "percent_of_limit" not in result.details


async def test_redis_memory_missing_usage_is_unavailable_instead_of_zero(monkeypatch):
    info = AsyncMock(side_effect=[{"maxmemory": 1024}, {"evicted_keys": 2}])
    db = SimpleNamespace(
        redis_backend=SimpleNamespace(client=SimpleNamespace(info=info))
    )
    monkeypatch.setattr("api.core.database.get_db", lambda: db)

    result = await read_status("get_redis_memory_status", "en")

    assert not result.success
    assert result.details == {}
    assert "unavailable" in result.message


@pytest.mark.parametrize("age", [120, None, -5])
async def test_configuration_save_date_uses_boot_archive_without_revealing_path(
    monkeypatch, tmp_path, age
):
    from api.updates import commit_status

    now = 1764000000
    monkeypatch.setattr(continuity_status, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        commit_status, "UPDATE_COMMIT_REQUEST_PATH", str(tmp_path / "request")
    )
    monkeypatch.setattr(
        commit_status, "UPDATE_COMMIT_RESULT_PATH", str(tmp_path / "result")
    )
    monkeypatch.setattr(
        status, "latest_archive_commit_audit", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(maintenance, "_MEDIA_ROOT", str(tmp_path / "mounts"))
    monkeypatch.setattr(maintenance, "_BOOT_ROOT", str(tmp_path))
    monkeypatch.setattr(
        maintenance,
        "_get_system_value",
        lambda _, default, *__: (
            default if isinstance(default, int) else str(tmp_path / "card")
        ),
    )
    archive = tmp_path / "private-host.apkovl.tar.gz"
    if age is not None:
        archive.write_text("test-only archive")
        os.utime(archive, (now - age, now - age))

    result = await read_status("get_configuration_save_status", "en")

    assert result.success is (age == 120)
    assert "private-host" not in result.model_dump_json()
    if age == 120:
        assert result.details == {
            "archive_modified_at": datetime.fromtimestamp(now - age, UTC).isoformat(),
            "archive_age_seconds": age,
        }
        assert "current configuration remains unverified" in result.message
    else:
        assert "unavailable" in result.message


@pytest.mark.parametrize(
    ("request_pending", "record", "outcome"),
    [(True, "ok", "pending"), (False, "failed", "failed"), (False, "ok", "ok")],
)
async def test_configuration_save_preserves_runtime_outcome_separately_from_archive_age(
    monkeypatch, tmp_path, request_pending, record, outcome
):
    from api.updates import commit_status

    now = 1764000000
    result_path, request_path = tmp_path / "result", tmp_path / "request"
    result_path.write_text(record, encoding="utf-8")
    os.utime(result_path, (now - 100, now - 100))
    if request_pending:
        request_path.touch()
        os.utime(request_path, (now - 30, now - 30))
    monkeypatch.setattr(commit_status, "UPDATE_COMMIT_REQUEST_PATH", str(request_path))
    monkeypatch.setattr(commit_status, "UPDATE_COMMIT_RESULT_PATH", str(result_path))
    monkeypatch.setattr(continuity_status, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(
        maintenance,
        "_persistence",
        lambda: {
            "available": True,
            "last_commit": now - 55,
        },
    )
    audit = AsyncMock()
    monkeypatch.setattr(status, "latest_archive_commit_audit", audit)
    result = await read_status("get_configuration_save_status", "pl")
    assert result.success
    assert result.details["archive_age_seconds"] == 55
    assert result.details["update_commit"] == {
        "state": outcome,
        "source": "runtime",
        "observed_at": datetime.fromtimestamp(
            now - (30 if request_pending else 100), UTC
        ).isoformat(),
    }
    assert "pozostaje niezweryfikowana" in result.message
    audit.assert_not_awaited()


async def test_configuration_save_can_use_bounded_redis_audit_when_runtime_outcome_is_missing(
    monkeypatch, tmp_path
):
    from api.infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY
    from api.updates import commit_status

    now = 1764000000
    monkeypatch.setattr(
        commit_status, "UPDATE_COMMIT_REQUEST_PATH", str(tmp_path / "request")
    )
    monkeypatch.setattr(
        commit_status, "UPDATE_COMMIT_RESULT_PATH", str(tmp_path / "result")
    )
    monkeypatch.setattr(continuity_status, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(maintenance, "_persistence", lambda: {"available": False})
    audit = AsyncMock(
        return_value=(
            True,
            [
                (
                    "security_event:wrong",
                    (now - 30) * 10**9,
                    {
                        "event_id": "wrong",
                        "username": "system",
                        "event_type": "update_applied",
                        "details": {"outcome": "failed", "context": "private text"},
                    },
                ),
                (
                    "security_event:last",
                    (now - 40) * 10**9,
                    {
                        "event_id": "last",
                        "username": "system",
                        "event_type": "update_commit_failed",
                        "details": {"outcome": "failed", "context": "private text"},
                    },
                ),
            ],
        )
    )
    monkeypatch.setattr(status, "_indexed_audit_records", audit)
    result = await read_status("get_configuration_save_status", "en")
    assert result.success and "archive_age_seconds" not in result.details
    assert result.details["update_commit"] == {
        "state": "failed",
        "source": "audit",
        "observed_at": datetime.fromtimestamp(now - 40, UTC).isoformat(),
    }
    assert "recent update audit" in result.message
    assert "private" not in result.model_dump_json()
    audit.assert_awaited_once_with(AUDIT_INDEX_SECURITY, 96)


@pytest.fixture
def update_dir(tmp_path, monkeypatch):
    config = SimpleNamespace(
        updates=SimpleNamespace(STAGING_DIR=tmp_path, ENABLED=True)
    )
    monkeypatch.setattr(status, "get_config", lambda: config)
    monkeypatch.setattr(update_outcome, "get_config", lambda: config)
    monkeypatch.setattr(update_bundle, "get_config", lambda: config)
    monkeypatch.setattr(status, "BACKEND_VERSION", "1.0.0")
    monkeypatch.setattr(update_bundle, "BACKEND_VERSION", "1.0.0")
    return tmp_path


@pytest.mark.parametrize(
    "question",
    [
        "Czy aktualizacja jest już pobrana?",
        "Czy router pobrał paczkę aktualizacji?",
        "Has the update been downloaded?",
        "Show GADNET update download status",
    ],
)
def test_update_bundle_intent(question):
    command = simple_read_request(question)
    assert command is not None and command.operation == "get_update_bundle_status"


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("ready", "staged"),
        ("missing_signature", "not_staged"),
        ("invalid_record", "not_staged"),
        ("wrong_size", "not_staged"),
        ("old_offer", "not_staged"),
        ("offline", "offline"),
        ("blocked", "space_blocked"),
        ("no_offer", "no_offer"),
        ("broken_offer", "unavailable"),
        ("future", "unavailable"),
        ("missing", "unavailable"),
    ],
)
async def test_update_bundle_reads_current_artifacts_without_fetching(
    update_dir, case, expected
):
    checked_at = "2026-12-01T10:00:00+00:00"
    if case != "missing":
        assert state.save(
            update_dir,
            state.UpdateState(
                available_version=(
                    None
                    if case == "no_offer"
                    else "../internal" if case == "broken_offer" else "2.0.0"
                ),
                available_bundle_bytes=3,
                requires_offline_update=case == "offline",
                last_success_at=checked_at,
                last_check_at=(
                    "2099-12-01T10:00:00+00:00" if case == "future" else checked_at
                ),
                last_check_error=(
                    "internal path" if case in {"blocked", "old_offer"} else None
                ),
                space_blocked_version="2.1.0" if case == "blocked" else None,
            ),
        )
    if case in {"ready", "missing_signature", "invalid_record", "wrong_size"}:
        bundle = applier.bundle_path(update_dir, "2.0.0")
        bundle.parent.mkdir()
        bundle.write_bytes(b"abcd" if case == "wrong_size" else b"abc")
        if case != "missing_signature":
            bundle.with_name(bundle.name + SIG_SUFFIX).write_bytes(b"signature")
        applier.mark_verified(
            update_dir, "2.0.0", ("!" if case == "invalid_record" else "a") * 64
        )
    result = await read_status("get_update_bundle_status", "pl")
    assert result.success == (expected != "unavailable")
    assert result.details["download_status"] == expected
    assert "internal" not in result.model_dump_json()
    if case == "blocked":
        assert result.details["version"] == "2.1.0"


@pytest.mark.parametrize("balance", [-512, 1023, 1024])
async def test_download_space_compares_current_capacity_with_latest_blocked_bundle(
    update_dir, monkeypatch, balance
):
    state.save(
        update_dir,
        state.UpdateState(
            available_version="2.0.0",
            available_bundle_bytes=512,
            last_success_at="2026-11-30T10:00:00+00:00",
            last_check_at="2026-12-01T10:00:00+00:00",
            last_check_error="internal path should not be disclosed",
            space_blocked_version="2.1.0",
            space_blocked_bundle_bytes=1024,
        ),
    )
    paths = []

    def available(path):
        paths.append(path)
        return balance

    monkeypatch.setattr(disk_space, "download_space_balance", available)
    result = await read_status("get_update_download_space", "en")
    assert result.success
    assert result.details["version"] == "2.1.0"
    assert result.details["bundle_bytes"] == 1024
    assert result.details["headroom_bytes"] == max(0, balance)
    assert result.details["shortfall_bytes"] == max(0, 1024 - balance)
    assert result.details["fits_download"] is (balance == 1024)
    if balance < 1024:
        assert f"{1024 - balance} B" in result.message
    assert "internal path" not in result.message
    assert paths == [applier.bundle_dir(update_dir)]


@pytest.mark.parametrize("case", ["staged", "offline", "legacy", "unknown"])
async def test_download_space_distinguishes_staged_offline_and_missing_evidence(
    update_dir, monkeypatch, case
):
    if case != "unknown":
        assert state.save(
            update_dir,
            state.UpdateState(
                available_version="2.0.0",
                available_bundle_bytes=3 if case == "staged" else None,
                last_success_at="2026-12-01T10:00:00+00:00",
                requires_offline_update=case == "offline",
            ),
        )
    if case == "staged":
        bundle = applier.bundle_path(update_dir, "2.0.0")
        bundle.parent.mkdir()
        bundle.write_bytes(b"abc")
        (bundle.parent / (bundle.name + SIG_SUFFIX)).write_bytes(b"sig")
        applier.mark_verified(update_dir, "2.0.0", "a" * 64)

    def unexpected_measurement(path):
        pytest.fail(f"unexpected download-space measurement at {path}")

    monkeypatch.setattr(disk_space, "download_space_balance", unexpected_measurement)
    result = await read_status("get_update_download_space", "pl")
    assert result.success == (case in {"staged", "offline"})
    assert result.details.get("staged", False) is (case == "staged")
    assert result.details.get("offline", False) is (case == "offline")
    assert result.details.get("fits_download") is None
    assert result.details.get("shortfall_bytes") is None


async def test_update_status_distinguishes_last_failure_from_previous_release(
    update_dir,
):
    state.save(
        update_dir,
        state.UpdateState(
            phase="pending_approval",
            available_version="2.0.0",
            last_check_at="2026-12-01T10:00:00+00:00",
            last_success_at="2026-11-30T10:00:00+00:00",
            last_check_error="private update endpoint / token",
        ),
    )
    result = await read_status("get_update_status", "pl")
    assert result.details["phase"] == "pending_approval"
    assert result.details["available_version"] == "2.0.0"
    assert result.details["last_check_failed"] is True
    assert "2026-11-30T10:00:00+00:00" in result.message
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    "question",
    [
        "Czy ostatnia aktualizacja się udała?",
        "Jaki jest wynik instalacji aktualizacji GADNET?",
        "Did the last GADNET update succeed?",
        "Show the last installation outcome",
        "Dlaczego aktualizacja się nie zainstalowała?",
        "Czemu aktualizacja się nie udała?",
        "Why didn't the GADNET update install?",
        "Why did the update fail?",
        "Dlaczego aktualizacja jest zablokowana?",
        "Czemu instalacja aktualizacji GADNET utknęła?",
        "Why is the update blocked?",
        "Why is the GADNET update installation stuck?",
    ],
)
def test_update_outcome_intent_selects_the_install_result(question):
    command = simple_read_request(question)
    assert command is not None and command.operation == "get_update_outcome"


@pytest.mark.parametrize(
    ("phase", "error", "started", "expected"),
    [
        ("idle", None, None, "no_attempt"),
        ("committed", None, None, "unverified"),
        ("idle", "private path", None, "error_recorded"),
        ("pending_approval", "private path", None, "error_recorded"),
        ("probing", "private path", "2026-12-01T10:00:00+00:00", "in_progress"),
        ("rolled_back", "private path", "2026-12-01T10:00:00+00:00", "rolled_back"),
        ("failed_unrecoverable", "private path", None, "recovery_required"),
        ("idle", None, "2026-12-01T10:00:00+00:00", "unverified"),
        ("idle", None, "private invalid timestamp", "unverified"),
        ("unknown", None, None, "unavailable"),
    ],
)
async def test_update_outcome_does_not_infer_success_from_idle(
    update_dir, monkeypatch, phase, error, started, expected
):
    monkeypatch.setattr(update_outcome, "_TREE_MARKER", update_dir / "missing-tree")
    assert state.save(
        update_dir,
        state.UpdateState(
            phase=phase, last_error=error, last_apply_at=started, apk_last_result="ok"
        ),
    )
    result = await read_status("get_update_outcome", "pl")
    assert result.success == (expected not in {"unverified", "unavailable"})
    assert result.details["outcome"] == expected
    assert result.details["installed_version"] is None
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_update_outcome_keeps_recorded_shortfall_separate_from_fresh_space(
    update_dir, monkeypatch, language
):
    from api.infrastructure.system import privileged

    reader = AsyncMock(
        side_effect=[(346173937, 600000, 741658), (346173937, 750000, 741658), None]
    )
    monkeypatch.setattr(privileged, "priv_boot_archive_staging_async", reader)
    assert state.save(
        update_dir,
        state.UpdateState(
            phase="pending_approval",
            last_error="not enough free space to save the boot archive: needs 741658 KiB, 596776 KiB free",
        ),
    )
    for available in (600000, 750000, None):
        result = await read_status("get_update_outcome", language)
        assert (
            result.success and result.details["outcome"] == "boot_archive_space_blocked"
        )
        assert result.details["recorded_boot_archive_space"] == {
            "required_kib": 741658,
            "available_kib": 596776,
            "shortfall_kib": 144882,
        }
        live = result.details["current_boot_archive_space"]
        if available is None:
            assert live is None
        else:
            assert live["staging_free_kib"] == available
            assert live["staging_check_passed"] == (available >= 741658)
            assert live["shortfall_kib"] == max(0, 741658 - available)
        assert "141.5 MiB" in result.message
    assert reader.await_count == 3


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_update_outcome_presents_save_contention_separately(
    update_dir, monkeypatch, language
):
    from api.infrastructure.system import privileged

    reader = AsyncMock(side_effect=["busy", (346173937, 600000, 403597)])
    monkeypatch.setattr(privileged, "priv_boot_archive_staging_async", reader)
    assert state.save(
        update_dir,
        state.UpdateState(
            phase="pending_approval",
            last_error="a signed boot archive save is already in progress",
        ),
    )
    active = await read_status("get_update_outcome", language)
    finished = await read_status("get_update_outcome", language)
    assert active.success and finished.success
    assert (
        active.details["outcome"]
        == finished.details["outcome"]
        == "boot_archive_save_busy"
    )
    assert active.details["current_boot_archive_space"] == {"staging_busy": True}
    assert (
        finished.details["current_boot_archive_space"]["staging_check_passed"] is True
    )
    assert "recorded_boot_archive_space" not in finished.details


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_update_outcome_reports_rounded_install_refusal_and_live_free_space(
    update_dir, monkeypatch, language
):
    read_space = Mock(
        side_effect=[
            SimpleNamespace(free=503 * 1024**2),
            SimpleNamespace(free=521 * 1024**2),
            OSError("private diagnostic"),
        ]
    )
    monkeypatch.setattr(
        update_outcome, "_get_system_value", lambda key, default: update_dir
    )
    monkeypatch.setattr(
        update_outcome, "shutil", SimpleNamespace(disk_usage=read_space)
    )
    boot_space = AsyncMock()
    monkeypatch.setattr(update_outcome, "boot_archive_staging_status", boot_space)
    assert state.save(
        update_dir,
        state.UpdateState(
            phase="pending_approval",
            last_error=(
                "not enough free space for the update: needs 510 MB "
                "including a 256 MB reserve, 412 MB free"
            ),
        ),
    )
    for current_mib in (503, 521, None):
        result = await read_status("get_update_outcome", language)
        assert result.success and result.details["outcome"] == "apply_space_blocked"
        assert result.details["recorded_apply_space"] == {
            "rounded_required_mib": 510,
            "reserve_mib": 256,
            "rounded_available_mib": 412,
        }
        assert "510 MiB" in result.message and "412 MiB" in result.message
        current = current_mib * 1024**2 if current_mib is not None else None
        assert result.details["current_apply_staging_free_bytes"] == current
        assert result.details.get("previous_apply_threshold_shortfall_upper_bytes") == (
            max(0, 510 * 1024**2 - current) if current is not None else None
        )
        if current_mib is not None:
            assert f"{current_mib:.1f} MiB" in result.message
        assert ("7 MiB" in result.message) is (current_mib == 503)
        assert "private diagnostic" not in result.model_dump_json()
    assert read_space.call_args_list == [call(str(update_dir))] * 3
    boot_space.assert_not_awaited()


@pytest.mark.parametrize(
    ("phase", "error", "expected"),
    [
        (
            "pending_approval",
            "not enough free space to save the boot archive: needs 65000 KiB, 65000 KiB free",
            "error_recorded",
        ),
        (
            "pending_approval",
            "not enough free space to save the boot archive: needs 741658 KiB, 596776 KiB free private diagnostic",
            "error_recorded",
        ),
        (
            "rolled_back",
            "not enough free space to save the boot archive: needs 741658 KiB, 596776 KiB free",
            "rolled_back",
        ),
        (
            "pending_approval",
            "not enough free space for the update: needs 510 MB including a 256 MB reserve, 510 MB free",
            "error_recorded",
        ),
        (
            "pending_approval",
            "not enough free space for the update: needs 255 MB including a 256 MB reserve, 151 MB free",
            "error_recorded",
        ),
        (
            "pending_approval",
            "not enough free space for the update: needs 510 MB including a 256 MB reserve, 412 MB free private diagnostic",
            "error_recorded",
        ),
    ],
)
async def test_update_outcome_respects_phase_and_hides_unrecognized_errors(
    update_dir, monkeypatch, phase, error, expected
):
    reader = AsyncMock(
        side_effect=AssertionError("Unrecognized error triggered a disk read")
    )
    monkeypatch.setattr(update_outcome, "boot_archive_staging_status", reader)
    disk = Mock(side_effect=AssertionError("Unrecognized error triggered a disk read"))
    monkeypatch.setattr(update_outcome, "_apply_staging_free_bytes", disk)
    assert state.save(update_dir, state.UpdateState(phase=phase, last_error=error))
    result = await read_status("get_update_outcome", "en")
    assert result.details["outcome"] == expected
    assert "recorded_boot_archive_space" not in result.details
    assert "recorded_apply_space" not in result.details
    assert "private diagnostic" not in result.model_dump_json()
    reader.assert_not_awaited()
    disk.assert_not_called()


@pytest.mark.parametrize(
    ("phase", "recorded", "previous", "marker", "expected"),
    [
        (
            "idle",
            "20261201T100000Z-2.0.0",
            "1.0.0",
            "20261201T100000Z-2.0.0",
            "installed",
        ),
        (
            "committed",
            "20261201T100000Z-2.0.0",
            "1.0.0",
            "20261201T100000Z-2.0.0",
            "installed",
        ),
        (
            "pending_approval",
            "20261201T100000Z-2.0.0",
            "1.0.0",
            "20261201T100000Z-2.0.0",
            "installed",
        ),
        (
            "idle",
            "20261201T100000Z-2.0.0",
            "2.0.0",
            "20261201T100000Z-2.0.0",
            "unverified",
        ),
        (
            "idle",
            "20261101T100000Z-2.0.0",
            "1.0.0",
            "20261101T100000Z-2.0.0",
            "unverified",
        ),
        (
            "idle",
            "20261201T100000Z-2.0.0",
            "1.0.0",
            "20261201T100000Z-1.0.0",
            "unverified",
        ),
    ],
)
async def test_update_outcome_verifies_the_current_tree_and_attempt(
    update_dir, monkeypatch, phase, recorded, previous, marker, expected
):
    path = update_dir / "tree-id"
    path.write_text(marker + "\n", encoding="ascii")
    monkeypatch.setattr(update_outcome, "_TREE_MARKER", path)
    monkeypatch.setattr(update_outcome, "BACKEND_VERSION", "2.0.0")
    assert state.save(
        update_dir,
        state.UpdateState(
            phase=phase,
            last_apply_at="2026-12-01T10:00:01+00:00",
            applied_tree_id=recorded,
            previous_version=previous,
            target_version="3.0.0",
        ),
    )
    result = await read_status("get_update_outcome", "en")
    assert result.details["outcome"] == expected
    assert result.success == (expected == "installed")
    assert result.details["installed_version"] == ("2.0.0" if result.success else None)
    assert "3.0.0" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("phase", "when", "scheduled_target", "offline", "expected", "normalized_time"),
    [
        ("pending_approval", None, None, False, "none", None),
        ("scheduled", None, None, False, "window", None),
        ("scheduled", None, None, True, "unknown", None),
        ("applying_swap", None, None, False, "in_flight", None),
        ("committed", "2026-12-04T20:00:00+01:00", "2.0.0", False, "none", None),
        (
            "pending_approval",
            "2026-12-04T20:00:00+01:00",
            "2.0.0",
            False,
            "specific_time",
            "2026-12-04T19:00:00+00:00",
        ),
        (
            "pending_approval",
            "2026-12-04T19:00:00",
            "2.0.0",
            False,
            "specific_time",
            "2026-12-04T19:00:00+00:00",
        ),
        ("pending_approval", "2026-12-04T19:00:00", "3.0.0", False, "unknown", None),
        ("pending_approval", "private malformed time", "2.0.0", False, "unknown", None),
        ("pending_approval", None, "2.0.0", False, "unknown", None),
    ],
)
async def test_update_schedule_uses_matching_install_record(
    update_dir, phase, when, scheduled_target, offline, expected, normalized_time
):
    state.save(
        update_dir,
        state.UpdateState(
            phase=phase,
            target_version="2.0.0",
            available_version="2.0.0",
            scheduled_apply_at=when,
            scheduled_target=scheduled_target,
            requires_offline_update=offline,
            requested_by="private operator",
        ),
    )
    saved = state.state_path(update_dir).read_bytes()

    result = await read_status("get_update_schedule", "en")

    assert result.success is (expected != "unknown")
    assert result.details == {
        "schedule": expected,
        "version": "2.0.0" if expected in {"window", "specific_time"} else None,
        "scheduled_apply_at": normalized_time,
        "updates_enabled": True,
    }
    assert "private" not in result.model_dump_json()
    assert state.state_path(update_dir).read_bytes() == saved


async def test_update_schedule_when_disabled_and_state_is_missing(update_dir):
    status.get_config().updates.ENABLED = False

    result = await read_status("get_update_schedule", "pl")

    assert not result.success
    assert result.details["schedule"] == "unknown"
    assert "wyłączone" in result.message


async def test_system_update_reads_both_tracks_from_one_record(update_dir, monkeypatch):
    stamp = "2024-12-01T10:00:00+00:00"
    state.save(
        update_dir,
        state.UpdateState(
            phase="pending_approval",
            available_version="2.0.0",
            last_success_at=stamp,
            apk_last_run_at=stamp,
            apk_last_result="no_updates",
            apk_held_back="linux-rpi musl linux-rpi",
            apk_last_error="private error log",
        ),
    )
    original_load = state.load
    reads = []

    def load(directory, *, require_valid):
        reads.append((directory, require_valid))
        return original_load(directory, require_valid=require_valid)

    monkeypatch.setattr(state, "load", load)
    result = await read_status("get_system_update_status", "en")

    assert reads == [(update_dir, True)]
    assert result.details["application"]["available_version"] == "2.0.0"
    assert result.details["alpine_packages"]["last_result"] == "no_updates"
    assert result.details["alpine_packages"]["held_back_count"] == 2
    assert result.details["alpine_packages"]["held_back_examples"] == [
        "linux-rpi",
        "musl",
    ]
    assert "no packages eligible" in result.message
    assert "left for a system image update" in result.message
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("outcome", "stamp", "expected"),
    [
        ("rolled_back", "2024-12-01T10:00:00+00:00", "rolled_back"),
        ("offline", "2024-12-01T10:00:00+00:00", "offline"),
        ("unrecognized-internal", "2024-12-01T10:00:00+00:00", None),
        ("no_updates", "2100-12-01T10:00:00+00:00", None),
        ("no_updates", None, None),
    ],
)
async def test_package_status_requires_a_dated_known_result(
    update_dir, outcome, stamp, expected
):
    state.save(
        update_dir,
        state.UpdateState(
            apk_last_run_at=stamp,
            apk_last_result=outcome,
            apk_held_back="previous-package",
        ),
    )
    result = await read_status("get_package_update_status", "en")
    assert result.details["last_result"] == expected
    assert "held_back_count" not in result.details
    assert "unrecognized-internal" not in result.model_dump_json()
    assert ("outcome is unavailable" in result.message) is (expected is None)


async def test_system_update_keeps_app_status_when_package_data_is_malformed(
    update_dir,
):
    state.save(update_dir, state.UpdateState(phase="pending_approval"))
    stored = state.state_path(update_dir)
    stored.write_text(
        '{"phase":"pending_approval","apk_held_back":{},"apk_changed":[5]}'
    )
    result = await read_status("get_system_update_status", "en")
    assert result.details["application"]["phase"] == "pending_approval"
    assert result.details["alpine_packages"] == {}
    assert "Alpine package update records are unavailable" in result.message


@pytest.mark.parametrize(
    "contents", [None, b"[", b"{}", b"\xff", b'{"phase":"invalid"}']
)
async def test_update_status_without_valid_state(update_dir, contents):
    if contents is not None:
        state.state_path(update_dir).write_bytes(contents)
    result = await read_status("get_update_status", "en")
    assert result.details["phase"] is None
    assert result.details["in_flight"] is None
    assert result.details["needs_admin_attention"] is None
    assert result.details["last_check_failed"] is None
    assert "Installation status is unavailable" in result.message
    assert "Update availability is unknown" in result.message


async def test_notification_count_uses_admin_predicates_and_omits_identifiers(
    monkeypatch,
):
    db = object()
    monkeypatch.setattr(status, "get_db", lambda: db)
    monkeypatch.setattr(
        status, "active_admin_records", AsyncMock(return_value=[{"uuid": "admin-id"}])
    )

    async def web_store(source, predicate):
        assert source is db
        assert predicate({"user_uuid": "admin-id"})
        assert not predicate({"user_uuid": "household-id"})
        return ["subscription-secret", "subscription-secret"]

    async def browser_store(source, predicate):
        assert source is db
        assert predicate({"user_uuid": "admin-id"})
        assert not predicate({"user_uuid": "household-id"})
        return [{"session_id": "session-secret"}]

    monkeypatch.setattr(status, "collect_subscription_keys", web_store)
    monkeypatch.setattr(status, "devices", browser_store)
    result = await read_status("get_notification_status", "en")
    assert result.details == {"web_push": 1, "browser": 1}
    assert "Delivery is unverified" in result.message
    assert "secret" not in result.model_dump_json()


async def test_notification_source_failure_does_not_report_zero_registrations(
    monkeypatch,
):
    monkeypatch.setattr(status, "get_db", object)
    monkeypatch.setattr(
        status, "active_admin_records", AsyncMock(side_effect=RuntimeError("secret"))
    )
    result = await read_status("get_notification_status", "en")
    assert result.details == {}
    assert "unavailable" in result.message
    assert "secret" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("prompt", "language", "outcome", "expected", "completed"),
    [
        (
            "Czy logi audytu są spójne?",
            "pl",
            audit_chain_reader.AuditChainCheck("consistent", 32),
            "consistent",
            True,
        ),
        (
            "Is the audit log intact?",
            "en",
            audit_chain_reader.AuditChainCheck("inconsistent", 1),
            "inconsistent",
            True,
        ),
        (
            "Czy logi audytu są spójne?",
            "pl",
            audit_chain_reader.AuditChainCheck("index_differs", 32),
            "index_differs",
            True,
        ),
        (
            "Check audit log integrity",
            "en",
            audit_chain_reader.AuditChainCheck("changing"),
            "changing",
            False,
        ),
        (
            "Sprawdź ciągłość dziennika audytu",
            "pl",
            audit_chain_reader.AuditChainCheck("insufficient"),
            "insufficient",
            False,
        ),
        (
            "Check audit log integrity",
            "en",
            OSError("private data"),
            "unavailable",
            False,
        ),
    ],
)
async def test_recent_audit_chain_question_reports_the_outcome(
    monkeypatch, prompt, language, outcome, expected, completed
):
    read = AsyncMock(side_effect=[outcome])
    monkeypatch.setattr(audit_chain_reader, "verify_recent_audit_chain", read)
    command = simple_read_request(prompt)

    assert command is not None and command.operation == "get_audit_integrity"
    result = await read_status(command.operation, language)

    assert result.success is completed
    assert result.details["state"] == expected
    assert "private data" not in result.model_dump_json()
    read.assert_awaited_once_with()


async def test_audit_summary_bounds_query_and_omits_event_payloads(monkeypatch):
    fetch = AsyncMock(
        return_value=SimpleNamespace(
            rows=[
                {"severity": "high", "event_type": "private-event"},
                {"severity": "critical", "client_ip": "192.168.11.99"},
                {"severity": "medium"},
            ]
        )
    )
    monkeypatch.setattr(_audit_query, "fetch_audit_page", fetch)
    result = await read_status("get_audit_summary", "en")
    params = fetch.await_args.kwargs
    assert params["limit"] == 50
    assert (params["max_score"] - params["min_score"]) == 24 * 3600 * 10**9
    assert result.details == {
        "window_hours": 24,
        "entries_read": 3,
        "high": 1,
        "critical": 1,
    }
    assert "private-event" not in result.model_dump_json()
    assert "192.168.11.99" not in result.model_dump_json()


@pytest.mark.parametrize("rows", [[], None])
async def test_audit_summary_does_not_claim_there_were_no_events(monkeypatch, rows):
    fetch = (
        AsyncMock(side_effect=RuntimeError("storage failure"))
        if rows is None
        else AsyncMock(return_value=SimpleNamespace(rows=rows))
    )
    monkeypatch.setattr(_audit_query, "fetch_audit_page", fetch)
    result = await read_status("get_audit_summary", "en")
    assert result.details == {"window_hours": 24}
    assert "could be read" in result.message


@pytest.mark.parametrize(
    "case",
    ["ok", "unreadable", "capped", "empty", "unavailable", "focused_unavailable"],
)
async def test_certificate_pin_audit_separates_recorded_checks_from_logins(
    monkeypatch, case
):
    now = 1764000000
    score = (now - 60) * 10**9
    rows = [
        {"event_id": "unrelated", "event_type": "auth_failure"},
        {
            "event_id": "miss",
            "event_type": "certificate_pin_failed",
            "details": {"attempts": 7, "serial": "private-device"},
            "username": "private-user",
        },
        {"event_id": "ok", "event_type": "certificate_pin_success"},
        {"event_id": "other", "event_type": "member_pin_failed"},
    ]
    indexed = [
        (f"security_event:{row['event_id']}".encode(), score - index * 10**9)
        for index, row in enumerate(rows)
    ]
    if case == "empty":
        rows, indexed = [], []
    elif case == "unreadable":
        rows[0] = {"event_id": "wrong-key", "event_type": "certificate_pin_failed"}
    limit = 3 if case == "capped" else 4

    async def index_rows(key, *_args, **_kwargs):
        if case == "focused_unavailable" and key == AUDIT_INDEX_CERTIFICATE_PIN:
            raise OSError("secondary index unavailable")
        return indexed if key == AUDIT_INDEX_SECURITY else []

    query = AsyncMock(side_effect=index_rows)
    if case == "unavailable":
        query.side_effect = OSError("private-error")
    values = AsyncMock(return_value=rows[:limit])
    db = SimpleNamespace(
        use_redis=True,
        redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrangebyscore=query)),
        mget_primary=values,
    )
    monkeypatch.setattr(status, "_SIGN_IN_READ_LIMIT", limit)
    monkeypatch.setattr(status.time, "time_ns", lambda: now * 10**9)
    monkeypatch.setattr(status, "get_db", lambda: db)

    answer = await read_status("get_certificate_pin_audit", "en")

    query.assert_has_awaits(
        [
            call(
                key,
                now * 10**9,
                (now - 86400) * 10**9,
                start=0,
                num=limit + 1,
                withscores=True,
            )
            for key in (AUDIT_INDEX_SECURITY, AUDIT_INDEX_CERTIFICATE_PIN)
        ],
        any_order=True,
    )
    assert "private-" not in answer.model_dump_json()
    if case == "unavailable":
        assert not answer.success
        assert "unavailable" in answer.message
        values.assert_not_awaited()
    else:
        assert answer.success
        assert answer.details["indexed_records_read"] == len(indexed[:limit])
        assert answer.details["observation_complete"] is (
            case in {"ok", "empty", "focused_unavailable"}
        )
        expected = 0 if case == "empty" else 1
        assert (answer.details["accepted"], answer.details["rejected"]) == (
            expected,
            expected,
        )
        if expected:
            assert (
                answer.details["newest_rejected_entry_at"]
                == "2025-11-24T15:58:59+00:00"
            )
        else:
            assert answer.details["newest_rejected_entry_at"] is None


@pytest.mark.parametrize("general_unavailable", [False, True])
async def test_certificate_pin_index_adds_older_events_and_deduplicates_before_read(
    monkeypatch, general_unavailable
):
    now = 1764000000
    newest, duplicate, older = (
        "security_event:newest",
        "security_event:seen",
        "security_event:older",
    )
    index_entries = {
        AUDIT_INDEX_SECURITY: [
            (newest, (now - 1) * 10**9),
            (duplicate, (now - 20) * 10**9),
        ],
        AUDIT_INDEX_CERTIFICATE_PIN: [
            (duplicate, (now - 20) * 10**9),
            (older, (now - 200) * 10**9),
            ("auth_attempt:untrusted-index-entry", (now - 500) * 10**9),
        ],
    }
    records = {
        newest: {"event_id": "newest", "event_type": "system_update_finished"},
        duplicate: {"event_id": "seen", "event_type": "certificate_pin_success"},
        older: {"event_id": "older", "event_type": "certificate_pin_failed"},
    }

    async def index_rows(key, *_args, **_kwargs):
        if key == AUDIT_INDEX_SECURITY and general_unavailable:
            raise OSError("Redis index unavailable")
        return index_entries[key]

    async def payloads(keys):
        return [records[key] for key in keys]

    query = AsyncMock(side_effect=index_rows)
    read = AsyncMock(side_effect=payloads)
    db = SimpleNamespace(
        use_redis=True,
        redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrangebyscore=query)),
        mget_primary=read,
    )
    monkeypatch.setattr(status.time, "time_ns", lambda: now * 10**9)
    monkeypatch.setattr(status, "get_db", lambda: db)

    answer = await read_status("get_certificate_pin_audit", "en")

    read.assert_awaited_once_with(
        [duplicate, older] if general_unavailable else [newest, duplicate, older]
    )
    assert answer.success and answer.details["observation_complete"] is False
    assert (answer.details["accepted"], answer.details["rejected"]) == (1, 1)
    assert answer.details["newest_rejected_entry_at"] == "2025-11-24T15:56:40+00:00"


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy ktoś podał błędny PIN certyfikatu?",
        "Czy były nieudane próby PIN-u certyfikatu?",
        "Did anyone enter a wrong certificate PIN?",
        "When was the last certificate PIN rejection?",
    ],
)
def test_certificate_pin_questions_resolve_to_audit_without_model(prompt):
    from uuid import uuid4

    from api.admin.voice.assistant_session import direct_request

    conversation = uuid4()
    for query, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        ("Czy były nieudane logowania?", "get_sign_in_audit"),
        (prompt, "get_certificate_pin_audit"),
    ):
        intent = direct_request(query, "admin", conversation)
        assert intent is not None
        assert intent.operation == operation


@pytest.mark.parametrize(
    ("scenario", "message"),
    [
        ("latest", "The save required a restart."),
        ("capped_match", "The latest recorded save"),
        ("no_restart", "The save did not require a restart."),
        ("missing_restart", "The restart requirement was not recorded."),
        ("unreadable_newer", "Some newer audit entries are unreadable."),
        ("clean_empty", "no Settings panel saves in the audit index"),
        ("capped_empty", "The read was incomplete."),
        ("unavailable", "The Settings panel audit is unavailable."),
        ("focused", "The latest recorded save"),
        ("focused_missing", "The latest recorded save"),
        ("focused_unavailable", "The latest recorded save"),
        ("paged", "The latest recorded save"),
    ],
)
async def test_settings_change_reads_only_panel_audit_metadata(
    monkeypatch, scenario, message
):
    now = 1764000000
    event_time = now - 60
    unrelated = {"event_id": "unrelated", "event_type": "network_wan_config_changed"}
    save = {
        "event_id": "settings",
        "event_type": "system_config:update",
        "username": "private-user",
        "details": {
            "actor": "admin_panel",
            "restart_required": True,
            "diff": {"unknown_key": "private-value"},
        },
    }
    older = dict(save, event_id="older", details={"actor": "admin_panel"})
    entries = [
        (b"security_event:unrelated", (now - 30) * 10**9),
        (b"security_event:settings", event_time * 10**9),
        (b"security_event:older", (now - 90) * 10**9),
    ]
    rows = [unrelated, save, older]
    if scenario == "no_restart":
        save["details"]["restart_required"] = False
    if scenario == "missing_restart":
        save["details"] = {"_truncated": True, "_preview": "private-value"}
    if scenario == "unreadable_newer":
        rows[0] = None
    if scenario == "clean_empty":
        entries = entries[:1]
        rows = rows[:1]
    if scenario == "capped_empty":
        rows[1] = dict(unrelated, event_id="settings")

    limit = 2 if scenario in {"capped_match", "capped_empty"} else 3
    monkeypatch.setattr(status, "_SETTINGS_AUDIT_READ_LIMIT", limit)
    batch_size = 1 if scenario == "paged" else limit
    monkeypatch.setattr(status, "_SETTINGS_AUDIT_BATCH_SIZE", batch_size)
    monkeypatch.setattr(status, "time", SimpleNamespace(time_ns=lambda: now * 10**9))

    async def indexed(index_key, _max, _min, *, start, num, withscores):
        if scenario == "unavailable":
            raise OSError("Redis unavailable")
        if index_key == AUDIT_INDEX_SETTINGS:
            if scenario == "focused_unavailable":
                raise OSError("Settings index unavailable")
            if scenario == "focused_missing":
                return [(b"security_event:missing", now * 10**9)]
            return entries[1:] if scenario == "focused" else []
        return entries[start : start + num]

    payloads = {key.decode(): row for (key, _), row in zip(entries, rows, strict=True)}
    index = AsyncMock(side_effect=indexed)
    values = AsyncMock(side_effect=lambda keys: [payloads.get(key) for key in keys])
    db = SimpleNamespace(
        use_redis=True,
        redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrangebyscore=index)),
        mget_primary=values,
    )
    monkeypatch.setattr(status, "get_db", lambda: db)

    result = await read_status("get_settings_change", "en")

    bounds = (now * 10**9, (now - 86400) * 10**9)
    expected = [call(AUDIT_INDEX_SETTINGS, *bounds, start=0, num=2, withscores=True)]
    if scenario != "focused":
        expected.append(
            call(
                AUDIT_INDEX_SECURITY,
                *bounds,
                start=0,
                num=batch_size + 1,
                withscores=True,
            )
        )
    if scenario == "paged":
        expected.append(
            call(AUDIT_INDEX_SECURITY, *bounds, start=1, num=2, withscores=True)
        )
    assert index.await_args_list == expected
    if scenario == "focused":
        values.assert_awaited_once_with(["security_event:settings"])
    assert message in result.message
    assert "private-" not in result.model_dump_json()
    assert result.details["window_hours"] == 24
    if scenario == "unavailable":
        values.assert_not_awaited()
        assert result.details == {"window_hours": 24}
    elif scenario in {"clean_empty", "capped_empty"}:
        assert result.details["complete"] is (scenario == "clean_empty")
    else:
        assert result.details["recorded_at"] == "2025-11-24T15:59:00+00:00"
        assert result.details["latest_verified"] is (scenario != "unreadable_newer")
        assert result.details["restart_required_at_save"] is save["details"].get(
            "restart_required"
        )
