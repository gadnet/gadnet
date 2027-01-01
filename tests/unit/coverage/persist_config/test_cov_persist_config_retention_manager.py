from __future__ import annotations

import asyncio
import types
from datetime import UTC, datetime, timedelta

import pytest
from _cov_persist_config_helpers import FakeKV

from api.core.exceptions import ValidationError
from api.infrastructure.persistence import retention_manager as rm

DC = rm.DataCategory


def iso(days_ago: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()


@pytest.fixture
def kv(monkeypatch):
    fake = FakeKV()
    monkeypatch.setattr(rm, "db", fake)
    return fake


@pytest.fixture
def mgr(monkeypatch, tmp_path):
    monkeypatch.setattr(rm, "_data_subpath", lambda n: str(tmp_path / n))
    return rm.DataRetentionManager()


ADMIN = types.SimpleNamespace(username="root", roles=["admin"], is_super_admin=True)
PLAIN = types.SimpleNamespace(username="bob", roles=["user"])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.168.10.20", "192.168.xxx.xxx"),
        ("2001:db8:1234:5678::1", "2001:db8:1234::/48"),
        ("not-an-ip", "[REDACTED]"),
        ("", "[REDACTED]"),
        (None, "[REDACTED]"),
    ],
)
def test_anonymize_ip(value, expected):
    assert rm._anonymize_ip(value) == expected


def test_policies_and_archive_path(mgr, tmp_path):
    assert set(mgr.policies) == set(DC)
    assert mgr.policies[DC.USER_PROFILE].auto_delete is False
    assert mgr.policies[DC.AUTHENTICATION].anonymize_instead is True
    assert mgr.archive_path == str(tmp_path / "archives")


def test_cleanup_lock_outside_loop(mgr):
    lock = mgr._get_cleanup_lock()
    assert isinstance(lock, asyncio.Lock)


async def test_cleanup_lock_rebound_when_stale(mgr):
    class Stale:
        _loop = object()

    mgr.cleanup_lock = Stale()
    fresh = mgr._get_cleanup_lock()
    assert isinstance(fresh, asyncio.Lock)


async def test_cleanup_lock_is_shared_while_held(mgr):
    first = mgr._get_cleanup_lock()
    await first.acquire()
    try:
        assert mgr._get_cleanup_lock() is first
    finally:
        first.release()


def test_key_patterns(mgr):
    assert "session:*" in mgr._get_key_patterns(DC.SESSION_DATA)
    assert mgr._get_key_patterns("bogus") == []


async def test_is_expired_variants(mgr):
    cutoff = datetime.now(UTC) - timedelta(days=30)
    assert await mgr._is_expired(b"raw", cutoff) is False
    assert await mgr._is_expired({"created_at": iso(40)}, cutoff) is True
    assert await mgr._is_expired({"created_at": iso(1)}, cutoff) is False
    old_ts = (datetime.now(UTC) - timedelta(days=60)).timestamp()
    assert await mgr._is_expired({"timestamp": old_ts}, cutoff) is True
    assert await mgr._is_expired({"expires_at": iso(-1)}, cutoff) is False
    assert await mgr._is_expired({"expires_at": iso(1)}, cutoff) is True
    assert (
        await mgr._is_expired({"created_at": "garbage", "updated_at": iso(1)}, cutoff)
        is False
    )
    assert await mgr._is_expired({"created_at": ["x"]}, cutoff) is False
    assert await mgr._is_expired({}, cutoff) is False


@pytest.mark.parametrize(
    ("data", "expired"),
    [
        ({"first_seen": iso(500), "last_seen": iso(1)}, False),
        ({"first_seen": iso(500), "last_seen": iso(400)}, True),
        ({"created_at": iso(500), "last_used": iso(1)}, False),
        ({"assigned_at": iso(1)}, False),
        ({"assigned_at": iso(400)}, True),
        ({"created_at": iso(500), "updated_at": iso(1)}, False),
        ({"last_seen": iso(1), "expires_at": iso(1)}, True),
        ({"last_seen": iso(400), "expires_at": iso(-1)}, False),
        ({"last_seen": datetime.now(UTC).replace(tzinfo=None).isoformat()}, False),
        ({"last_seen": datetime.now(UTC)}, False),
        ({"last_seen": "invalid", "first_seen": iso(400)}, True),
        ({"last_seen": "invalid"}, False),
    ],
)
async def test_retention_uses_latest_activity_and_explicit_deadline(mgr, data, expired):
    cutoff = datetime.now(UTC) - timedelta(days=365)
    assert await mgr._is_expired(data, cutoff) is expired


async def test_archive_data(mgr, kv):
    await mgr._archive_data("device_info:1", {"a": 1}, DC.DEVICE_DATA)
    ((key, value, expire),) = kv.set_calls
    assert key.startswith("archive:device_data:") and key.endswith(":device_info:1")
    assert value["data"] == {"a": 1} and value["original_key"] == "device_info:1"
    assert expire == 86400 * 365 * 7


async def test_anonymize_data(mgr, kv):
    data = {
        "username": "alice",
        "email": "a@b.c",
        "ip_address": "10.1.2.3",
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "keep": 1,
    }
    await mgr._anonymize_data("auth_attempt:1", data)
    stored = kv.store["auth_attempt:1"]
    assert stored["username"] == "[REDACTED]"
    assert stored["email"] == "[REDACTED]@example.com"
    assert stored["ip_address"] == "10.1.xxx.xxx"
    assert stored["mac_address"] == "XX:XX:XX:XX:XX:XX"
    assert stored["keep"] == 1 and stored["anonymized"] is True


async def test_anonymize_nothing_sensitive(mgr, kv):
    await mgr._anonymize_data("k", {"keep": 1})
    assert kv.set_calls == []


async def test_execute_cleanup_keeps_record_when_archive_write_fails(
    mgr, kv, monkeypatch
):
    key = "network_log:old"
    kv.store[key] = {"created_at": iso(60)}
    original_set = kv.set

    async def set_with_unavailable_archive(key, *args, **kwargs):
        if key.startswith("archive:"):
            return False
        return await original_set(key, *args, **kwargs)

    monkeypatch.setattr(kv, "set", set_with_unavailable_archive)
    await mgr._execute_cleanup(DC.NETWORK_LOGS, mgr.policies[DC.NETWORK_LOGS])

    assert key in kv.store
    stats_key = next(k for k in kv.store if k.startswith("retention_stats:"))
    assert kv.store[stats_key]["deleted_count"] == 0
    assert kv.store[stats_key]["archived_count"] == 0


async def test_execute_cleanup_deletes_and_archives(mgr, kv):
    kv.store.update(
        {
            "network_log:old": {"created_at": iso(60)},
            "network_log:new": {"created_at": iso(1)},
            "network_log:empty": {},
            "network_log:raw": b"blob",
            "traffic_log:none": None,
        }
    )
    policy = mgr.policies[DC.NETWORK_LOGS]
    await mgr._execute_cleanup(DC.NETWORK_LOGS, policy)
    assert "network_log:old" not in kv.store
    assert "network_log:new" in kv.store
    assert "network_log:raw" in kv.store
    assert "network_log:empty" in kv.store
    archives = [k for k in kv.store if k.startswith("archive:network_logs:")]
    assert len(archives) == 1
    stats_key = next(k for k in kv.store if k.startswith("retention_stats:"))
    assert kv.store[stats_key]["deleted_count"] == 1
    assert kv.store[stats_key]["archived_count"] == 1
    assert kv.keys_calls[0][1]["username"] == "system_retention_cleanup"
    assert len(kv.scan_counts) > 0 and set(kv.scan_counts) == {500}


async def test_device_cleanup_keeps_live_inventory_and_expires_stale_rows(mgr, kv):
    active_key = "device_info:0a:29:bb:00:53:f5"
    active = {
        "hostname": "Mi-10T",
        "zone": "trusted",
        "first_seen": iso(500),
        "last_seen": iso(0),
    }
    kv.store.update(
        {
            active_key: active.copy(),
            "device_info:stale": {"first_seen": iso(500), "last_seen": iso(400)},
            "device_info:unknown_age": {"hostname": "Legacy device"},
            "device_ownership:phone": {"owner": "admin", "assigned_at": iso(1)},
        }
    )
    for _ in range(2):
        await mgr._execute_cleanup(DC.DEVICE_DATA, mgr.policies[DC.DEVICE_DATA])
    assert kv.store[active_key] == active
    assert "device_info:stale" not in kv.store
    assert "device_info:unknown_age" in kv.store
    assert kv.store["device_ownership:phone"]["owner"] == "admin"
    archives = [v for k, v in kv.store.items() if k.startswith("archive:device_data:")]
    assert [v["original_key"] for v in archives] == ["device_info:stale"]


async def test_execute_cleanup_anonymizes_with_user_context(mgr, kv):
    kv.store["auth_attempt:1"] = {"timestamp": iso(200), "username": "alice"}
    await mgr._execute_cleanup(
        DC.AUTHENTICATION, mgr.policies[DC.AUTHENTICATION], current_user=PLAIN
    )
    assert kv.store["auth_attempt:1"]["username"] == "[REDACTED]"
    assert kv.keys_calls[0][1] == {
        "username": "bob",
        "roles": ["user"],
        "is_super_admin": False,
    }


async def test_execute_cleanup_grace_period(mgr, kv):
    policy = rm.RetentionPolicy(
        category=DC.SESSION_DATA,
        retention_days=30,
        description="",
        legal_basis="",
        grace_period_days=30,
    )
    kv.store.update(
        {
            "session:in_grace": {"created_at": iso(45)},
            "session:past_grace": {"created_at": iso(90)},
        }
    )
    await mgr._execute_cleanup(DC.SESSION_DATA, policy, current_user=ADMIN)
    assert "session:in_grace" in kv.store
    assert "session:past_grace" not in kv.store


async def test_execute_cleanup_key_error_is_isolated(mgr, kv, monkeypatch):
    kv.store["session:a"] = {"created_at": iso(90)}
    kv.store["session:b"] = {"created_at": iso(90)}

    real_delete = kv.delete

    async def delete(key):
        if key == "session:a":
            raise RuntimeError("boom")
        return await real_delete(key)

    monkeypatch.setattr(kv, "delete", delete)
    await mgr._execute_cleanup(DC.SESSION_DATA, mgr.policies[DC.SESSION_DATA])
    assert "session:a" in kv.store and "session:b" not in kv.store


async def test_comprehensive_cleanup(mgr, kv):
    kv.store["temp:x"] = {"created_at": iso(5)}
    await mgr.execute_comprehensive_cleanup()
    assert "temp:x" not in kv.store
    key = next(k for k in kv.store if k.startswith("comprehensive_cleanup:"))
    results = kv.store[key]["results"]
    assert "temporary_data" in results and "user_profile" not in results


async def test_start_and_stop(mgr, monkeypatch):
    started = []

    async def fake_cleanup(category):
        started.append(category)
        await asyncio.sleep(3600)

    async def fake_sched():
        await asyncio.sleep(3600)

    monkeypatch.setattr(mgr, "_cleanup_task", fake_cleanup)
    monkeypatch.setattr(mgr, "_main_cleanup_scheduler", fake_sched)
    await mgr.start()
    await mgr.start()
    await asyncio.sleep(0)
    expected = {
        c for c, p in mgr.policies.items() if p.auto_delete and p.retention_days > 0
    }
    assert set(mgr.cleanup_tasks) == expected
    assert set(started) == expected
    tasks = list(mgr.cleanup_tasks.values()) + [mgr._scheduler_task]
    await mgr.stop()
    await asyncio.gather(*tasks, return_exceptions=True)
    assert all(t.cancelled() for t in tasks)
    assert mgr.cleanup_tasks == {} and mgr._scheduler_task is None


async def test_cleanup_task_loop(mgr, monkeypatch):
    calls = []
    sleeps = []

    async def execute(category, policy, current_user=None):
        calls.append(category)
        if len(calls) == 1:
            raise RuntimeError("first run fails")

    async def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            mgr._running = False

    monkeypatch.setattr(mgr, "_execute_cleanup", execute)
    monkeypatch.setattr(rm.asyncio, "sleep", sleep)
    mgr._running = True
    await mgr._cleanup_task(DC.TEMPORARY_DATA)
    assert sleeps == [3600, 86400]
    assert calls == [DC.TEMPORARY_DATA, DC.TEMPORARY_DATA]


async def test_main_scheduler_loop(mgr, monkeypatch):
    sleeps = []
    runs = []

    async def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 4:
            mgr._running = False

    async def comprehensive():
        runs.append(1)
        if len(runs) == 1:
            raise RuntimeError("fail once")

    monkeypatch.setattr(rm.asyncio, "sleep", sleep)
    monkeypatch.setattr(mgr, "execute_comprehensive_cleanup", comprehensive)
    mgr._running = True
    await mgr._main_cleanup_scheduler()
    assert 0 <= sleeps[0] <= 86400
    assert sleeps[1] == 3600
    assert runs == [1, 1]


async def test_retention_status(mgr, kv):
    today = datetime.now(UTC).date().isoformat()
    kv.store[f"retention_stats:session_data:{today}"] = {"deleted_count": 3}
    kv.store["comprehensive_cleanup:100.0"] = {"timestamp": "old"}
    kv.store["comprehensive_cleanup:200.0"] = {"timestamp": "new"}
    status = await mgr.get_retention_status(ADMIN)
    assert status["policies"]["audit_logs"]["retention_days"] == 2555
    assert status["statistics"]["session_data"] == [{"deleted_count": 3}]
    assert status["last_cleanup"] == "new"
    assert datetime.fromisoformat(status["next_cleanup"]).hour == 3


async def test_retention_status_without_cleanups(mgr, kv):
    status = await mgr.get_retention_status(PLAIN)
    assert status["last_cleanup"] is None and status["statistics"] == {}


async def test_update_policy(mgr, kv, monkeypatch):
    with pytest.raises(ValidationError):
        await mgr.update_policy("nope", {})
    policy = await mgr.update_policy(
        DC.SESSION_DATA, {"retention_days": 7, "description": "ignored"}
    )
    assert policy.retention_days == 7
    assert policy.description != "ignored"
    assert kv.store["retention_policy:session_data"]["retention_days"] == 7


async def test_update_policy_restarts_task(mgr, kv, monkeypatch):
    async def fake_cleanup(category):
        await asyncio.sleep(3600)

    monkeypatch.setattr(mgr, "_cleanup_task", fake_cleanup)
    old = asyncio.create_task(asyncio.sleep(3600))
    mgr.cleanup_tasks[DC.SESSION_DATA] = old
    await mgr.update_policy(DC.SESSION_DATA, {"retention_days": 10})
    new = mgr.cleanup_tasks[DC.SESSION_DATA]
    assert new is not old
    await asyncio.sleep(0)
    assert old.cancelled()
    new.cancel()
    await asyncio.gather(new, return_exceptions=True)


async def test_manual_cleanup(mgr, kv, monkeypatch):
    with pytest.raises(ValidationError):
        await mgr.manual_cleanup("nope", ADMIN)
    with pytest.raises(ValidationError, match="not auto-delete"):
        await mgr.manual_cleanup(DC.CONSENT_RECORDS, ADMIN)

    kv.store.update(
        {
            "device_info:old": {"created_at": iso(400)},
            "device_info:new": {"created_at": iso(1)},
            "auth_attempt:old": {"created_at": iso(100)},
        }
    )
    res = await mgr.manual_cleanup(DC.DEVICE_DATA, ADMIN)
    assert res == {
        "dry_run": True,
        "would_delete": 1,
        "would_archive": 1,
        "would_anonymize": 0,
    }
    res = await mgr.manual_cleanup(DC.AUTHENTICATION, PLAIN)
    assert res["would_anonymize"] == 1
    assert "device_info:old" in kv.store

    res = await mgr.manual_cleanup(DC.DEVICE_DATA, ADMIN, dry_run=False)
    assert res == {"dry_run": False, "status": "completed"}
    assert "device_info:old" not in kv.store and "device_info:new" in kv.store


async def test_data_inventory(mgr, kv):
    kv.store.update(
        {
            "session:a": {"created_at": iso(1)},
            "session:b": {"created_at": iso(10)},
            "session:c": {"timestamp": iso(50)},
            "session:d": {"created_at": iso(100)},
            "session:e": {"created_at": iso(500)},
            "session:f": {"created_at": "bad"},
            "session:g": None,
        }
    )
    inv = await mgr.get_data_inventory(PLAIN)
    s = inv["session_data"]
    assert s["total_items"] == 7
    assert s["age_distribution"] == {
        "0-7_days": 1,
        "7-30_days": 1,
        "30-90_days": 1,
        "90-365_days": 1,
        "over_365_days": 1,
    }
    assert s["estimated_size"] > 0
    assert inv["audit_logs"]["total_items"] == 0


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("cache:blob", b"opaque-bytes"),
        ("session:epoch", {"created_at": 1_700_000_000}),
    ],
)
async def test_data_inventory_tolerates_raw_and_numeric(mgr, kv, key, value):
    kv.store[key] = value
    inv = await mgr.get_data_inventory(ADMIN)
    total = sum(c["total_items"] for c in inv.values())
    assert total == 1
