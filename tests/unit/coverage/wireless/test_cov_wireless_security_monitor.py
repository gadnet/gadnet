from __future__ import annotations

import asyncio
import importlib
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import FakeDb, RaisingDb

wsm = importlib.import_module("api.network.wireless.wifi_security_monitor")

MOD = "api.network.wireless.wifi_security_monitor"


@pytest.fixture
def salt_path(tmp_path, monkeypatch):
    path = tmp_path / "pii_salt"
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: str(path) if key == "PII_SALT_PATH" else default,
    )
    return path


@pytest.fixture
def env(salt_path):
    fake = FakeDb()
    audit = MagicMock()
    audit.log_security_event = AsyncMock()
    notif = MagicMock()
    notif.send_security_alert = AsyncMock()
    with (
        patch(f"{MOD}.db", fake),
        patch(f"{MOD}.audit_logger", audit),
        patch(f"{MOD}.notification_system", notif),
    ):
        yield wsm.WiFiSecurityMonitor(), fake, audit, notif


def test_new_salt_is_generated_and_persisted(salt_path):
    mon = wsm.WiFiSecurityMonitor()
    assert len(mon.pii_salt) == 64
    assert salt_path.read_text() == mon.pii_salt


def test_existing_salt_is_reused(salt_path):
    salt_path.write_text("a" * 40 + "\n")
    mon = wsm.WiFiSecurityMonitor()
    assert mon.pii_salt == "a" * 40


def test_short_salt_is_regenerated_through_privileged_wrapper(salt_path):
    salt_path.write_text("short")
    with patch("api.infrastructure.system.privileged.priv_write") as pw:
        mon = wsm.WiFiSecurityMonitor()
    assert len(mon.pii_salt) == 64
    pw.assert_called_once_with(
        salt_path, mon.pii_salt, mode="640", owner="gadnet:gadnet"
    )


def test_unreadable_salt_of_the_web_account_is_not_replaced(salt_path):
    salt_path.write_text("a" * 40)
    with (
        patch.object(type(salt_path), "read_text", side_effect=PermissionError("no")),
        patch("api.infrastructure.system.privileged.priv_write") as pw,
    ):
        mon = wsm.WiFiSecurityMonitor()
    assert len(mon.pii_salt) == 64
    pw.assert_not_called()


def test_privileged_failure_falls_back_to_instance_salt(salt_path):
    salt_path.write_text("short")
    with patch(
        "api.infrastructure.system.privileged.priv_write",
        side_effect=OSError("denied"),
    ):
        mon = wsm.WiFiSecurityMonitor()
    assert len(mon.pii_salt) == 64
    assert salt_path.read_text() == "short"


def test_hash_pii_normalises_separators(env):
    mon = env[0]
    assert mon._hash_pii("") == "unknown"
    digest = mon._hash_pii("AA:BB:CC:DD:EE:FF")
    assert digest == mon._hash_pii("aa-bb-cc-dd-ee-ff")
    assert len(digest) == 12


async def test_failed_auth_threshold_alerts_once(env):
    mon, fake, audit, notif = env
    mac = "aa:bb:cc:dd:ee:01"
    for _ in range(mon.FAILED_AUTH_THRESHOLD + 1):
        await mon.record_auth_attempt(mac, success=False, reason="bad psk")
    assert fake.store[f"{mon.metrics_key_prefix}:failed_auth:{mac}"] == 6
    assert audit.log_security_event.await_count == 1
    kwargs = audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "wifi_failed_auth_threshold_exceeded"
    assert kwargs["details"]["ip_address_hash"] == "unknown"
    assert notif.send_security_alert.await_count == 1
    assert f"{mon.alerts_key_prefix}:failed_auth:{mac}" in fake.store


async def test_success_records_event_without_counter(env):
    mon, fake, audit, _ = env
    await mon.record_auth_attempt("aa:bb:cc:dd:ee:02", success=True)
    events = [k for k in fake.store if k.startswith(f"{mon.events_key_prefix}:auth:")]
    assert len(events) == 1
    assert not any(":failed_auth:" in k for k in fake.store)
    audit.log_security_event.assert_not_awaited()


async def test_record_auth_attempt_swallows_db_errors(env):
    mon, _, audit, _ = env
    with patch(f"{MOD}.db", RaisingDb()):
        await mon.record_auth_attempt("m", success=False)
    audit.log_security_event.assert_not_awaited()


async def test_alert_failed_auth_with_ip_hashes_ip(env):
    mon, _, audit, _ = env
    await mon._alert_failed_auth_threshold("m1", 7, "10.0.0.5")
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["ip_address_hash"] == mon._hash_pii("10.0.0.5")
    assert details["failed_count"] == 7


async def test_alert_failed_auth_error_does_not_mark_sent(env):
    mon, fake, audit, _ = env
    audit.log_security_event.side_effect = RuntimeError("down")
    await mon._alert_failed_auth_threshold("m1", 7, None)
    assert f"{mon.alerts_key_prefix}:failed_auth:m1" not in fake.store


async def test_cannot_authenticate_alert_is_deduplicated(env):
    mon, fake, audit, notif = env
    await mon.record_client_cannot_authenticate("m2", 4, interface="wlan0")
    await mon.record_client_cannot_authenticate("m2", 9, interface="wlan0")
    assert audit.log_security_event.await_count == 1
    details = notif.send_security_alert.await_args.kwargs["details"]
    assert details["assoc_count"] == 4
    assert details["interface"] == "wlan0"
    assert fake.expires[f"{mon.alerts_key_prefix}:cannot_auth:m2"] == 3600


async def test_cannot_authenticate_error_swallowed(env):
    mon, _, audit, _ = env
    with patch(f"{MOD}.db", RaisingDb()):
        await mon.record_client_cannot_authenticate("m", 1)
    audit.log_security_event.assert_not_awaited()


async def test_ip_history_stores_only_hashes_and_caps_ten(env):
    mon, fake, _, _ = env
    mac = "m3"
    key = f"{mon.metrics_key_prefix}:ip_history:{mon._hash_pii(mac)}"
    old = (datetime.now(UTC) - timedelta(hours=3)).isoformat()
    fake.store[key] = [{"ip_hash": f"h{i}", "timestamp": old} for i in range(10)]
    await mon._check_mac_spoofing(mac, "10.0.0.9")
    history = fake.store[key]
    assert len(history) == 10
    assert history[-1]["ip_hash"] == mon._hash_pii("10.0.0.9")
    assert "10.0.0.9" not in str(history)


async def test_same_ip_is_not_appended_twice(env):
    mon, fake, _, _ = env
    await mon._check_mac_spoofing("m4", "10.0.0.1")
    await mon._check_mac_spoofing("m4", "10.0.0.1")
    key = f"{mon.metrics_key_prefix}:ip_history:{mon._hash_pii('m4')}"
    assert len(fake.store[key]) == 1


async def test_mac_spoofing_alert_fires_after_three_ips(env):
    mon, _, audit, _ = env
    for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
        await mon.record_auth_attempt("m5", success=True, ip_address=ip)
    assert audit.log_security_event.await_count == 1


async def test_mac_spoofing_alert_skipped_when_already_sent(env):
    mon, fake, audit, _ = env
    fake.store[f"{mon.alerts_key_prefix}:mac_spoofing:m6"] = {"sent_at": "x"}
    await mon._alert_potential_mac_spoofing("m6", [{"ip": "1.2.3.4"}])
    audit.log_security_event.assert_not_awaited()


async def test_mac_spoofing_alert_with_raw_ip_entries(env):
    mon, fake, audit, notif = env
    await mon._alert_potential_mac_spoofing(
        "m7", [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}]
    )
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["count"] == 2
    assert details["ip_address_hashes"] == [
        mon._hash_pii("1.1.1.1"),
        mon._hash_pii("2.2.2.2"),
    ]
    assert fake.expires[f"{mon.alerts_key_prefix}:mac_spoofing:m7"] == 7200
    notif.send_security_alert.assert_awaited_once()


async def test_check_mac_spoofing_swallows_errors(env):
    mon, _, audit, _ = env
    with patch(f"{MOD}.db", RaisingDb()):
        await mon._check_mac_spoofing("m", "1.1.1.1")
    audit.log_security_event.assert_not_awaited()


async def test_security_metrics_counts(env):
    mon, fake, _, _ = env
    fake.store[f"{mon.metrics_key_prefix}:failed_auth:a"] = 1
    fake.store[f"{mon.metrics_key_prefix}:failed_auth:b"] = 1
    fake.store["captive_portal:blocked:x"] = 1
    fake.store["captive_portal:pending:y"] = 1
    fake.store[f"{mon.metrics_key_prefix}:config_changes:count"] = 3
    fake.sets["active_sessions"] = {"s1", "s2"}
    metrics = await mon.get_security_metrics(hours=6)
    assert metrics["time_period_hours"] == 6
    assert metrics["failed_auth_attempts"] == 2
    assert metrics["blocked_devices"] == 1
    assert metrics["pending_devices"] == 1
    assert metrics["config_changes"] == 3
    assert metrics["active_sessions"] == 2
    assert metrics["rate_limit_violations"] == 0


async def test_security_metrics_error_returns_empty(env):
    mon = env[0]
    with patch(f"{MOD}.db", RaisingDb()):
        assert await mon.get_security_metrics() == {}


async def test_recent_events_merged_sorted_and_limited(env):
    mon, fake, _, _ = env
    p = mon.events_key_prefix
    fake.store[f"{p}:auth:a:1"] = {"timestamp": "2026-01-01"}
    fake.store[f"{p}:auth:a:2"] = None
    fake.store[f"{p}:config_change:1"] = {"timestamp": "2026-03-01"}
    fake.store[f"{p}:rate_limit:1"] = {"timestamp": "2026-02-01"}
    events = await mon.get_recent_security_events(limit=2)
    assert [e["event_type"] for e in events] == [
        "config_change",
        "rate_limit_violation",
    ]


async def test_recent_events_error_returns_empty(env):
    mon = env[0]
    with patch(f"{MOD}.db", RaisingDb()):
        assert await mon.get_recent_security_events() == []


async def test_initialize_and_shutdown_cancel_tasks(env):
    mon = env[0]
    await mon.initialize()
    assert len(mon._tasks) == 3
    tasks = list(mon._tasks)
    await asyncio.sleep(0)
    await mon.shutdown()
    assert mon.monitoring_enabled is False
    assert mon._tasks == []
    assert all(t.done() for t in tasks)


async def test_initialize_logs_error_when_task_creation_fails(env):
    mon = env[0]

    def refuse(coro, name=None):
        coro.close()
        raise RuntimeError("no loop")

    with patch(f"{MOD}.asyncio.create_task", side_effect=refuse):
        await mon.initialize()
    assert mon._tasks == []


@pytest.mark.parametrize(
    "loop_name",
    [
        "_monitor_failed_auth_patterns",
        "_monitor_rate_limit_violations",
        "_cleanup_old_metrics",
    ],
)
async def test_background_loops_exit_on_disable_and_errors(env, loop_name):
    mon = env[0]
    calls = []

    async def fake_sleep(seconds):
        calls.append(seconds)
        mon.monitoring_enabled = False

    with patch(f"{MOD}.asyncio.sleep", fake_sleep):
        await getattr(mon, loop_name)()
    assert len(calls) == 1

    mon.monitoring_enabled = True
    failing = AsyncMock(side_effect=ValueError("x"))
    with patch(f"{MOD}.asyncio.sleep", failing):
        await getattr(mon, loop_name)()
    failing.assert_awaited_once()


async def test_shutdown_error_is_swallowed(env):
    mon = env[0]
    bad = MagicMock()
    bad.cancel.side_effect = RuntimeError("boom")
    mon._tasks = [bad]
    await mon.shutdown()
    assert mon.monitoring_enabled is False
    assert mon._tasks == [bad]
