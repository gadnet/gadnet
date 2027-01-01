from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from threading import Event
from unittest.mock import AsyncMock, Mock, patch

import pytest
from _cov_middleware_helpers import FakeDb, FakeRedisClient, RaisingDb

from api.infrastructure.middleware.rate_limiting import limiter as lim
from api.infrastructure.middleware.rate_limiting.types import (
    RateLimitStatus,
    parse_rate_limit,
)

ALLOWED = lim.RateLimitResult.ALLOWED
LIMITED = lim.RateLimitResult.RATE_LIMITED


@pytest.fixture
def redis_db(monkeypatch):
    db = FakeDb(FakeRedisClient())
    monkeypatch.setattr(lim, "db", db)
    return db


@pytest.fixture
def plain_db(monkeypatch):
    db = FakeDb(None)
    monkeypatch.setattr(lim, "db", db)
    return db


@pytest.fixture
def limiter(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("ZT_DATA_DIR", str(tmp_path / "gadnet"))
    return lim.UnifiedRateLimiter()


async def test_sliding_redis_reports_confirmed_slot_and_retry_after(
    redis_db, monkeypatch
):
    monkeypatch.setattr(lim.time, "time", lambda: 200.0)
    evaluate = AsyncMock(side_effect=[[1, 1, "200"], [1, 2, "200"], [0, 2, "185"]])
    redis_db.redis_backend.execute_lua = evaluate
    strat = lim.SlidingWindowStrategy()
    first = await strat.check_rate_limit("ip1", 2, 60)
    second = await strat.check_rate_limit("ip1", 2, 60)
    third = await strat.check_rate_limit("ip1", 2, 60)

    assert (first.result, first.remaining) == (ALLOWED, 1)
    assert (second.result, second.remaining) == (ALLOWED, 0)
    assert (third.result, third.retry_after_seconds) == (LIMITED, 45)
    assert evaluate.await_count == 3
    members = set()
    for call in evaluate.await_args_list:
        script, keys, args = call.args
        assert script == lim._TAKE_SLIDING_SLOT
        assert keys == ["rate_limit:sliding:ip1"]
        assert args[:4] == ["200.0", "140.0", "2", "120"]
        members.add(args[4])
    assert len(members) == 3


@pytest.mark.parametrize("available", [False, True])
async def test_sliding_redis_failure_does_not_use_a_new_counter(redis_db, available):
    redis_db._redis_ok = available
    redis_db.redis_backend.execute_lua = AsyncMock(return_value=None)
    info = await lim.SlidingWindowStrategy().check_rate_limit("ip3", 5, 60)
    assert info.result == LIMITED
    assert info.retry_after_seconds == 60
    assert redis_db.redis_backend.execute_lua.await_count == int(available)
    assert not redis_db.store


async def test_sliding_refuses_a_slot_when_local_write_is_unconfirmed(plain_db):
    plain_db.set = AsyncMock(return_value=False)
    info = await lim.SlidingWindowStrategy().check_rate_limit("ip4", 5, 60)
    assert info.result == LIMITED
    plain_db.set.assert_awaited_once()


async def test_sliding_fallback_resets_non_list_and_limits(plain_db):
    strat = lim.SlidingWindowStrategy()
    plain_db.store["rate_limit:sliding:x"] = {"corrupt": True}
    first = await strat.check_rate_limit("x", 1, 60)
    assert first.result == ALLOWED
    second = await strat.check_rate_limit("x", 1, 60)
    assert second.result == LIMITED
    assert second.remaining == 0
    assert plain_db.expires["rate_limit:sliding:x"] == 120


async def test_sliding_total_failure_fails_secure(monkeypatch):
    monkeypatch.setattr(lim, "db", RaisingDb(None))
    info = await lim.SlidingWindowStrategy().check_rate_limit("y", 10, 45)
    assert info.result == LIMITED
    assert info.retry_after_seconds == 45


async def test_sliding_reset_deletes_and_reports(plain_db, monkeypatch):
    plain_db.store["rate_limit:sliding:z"] = [time.time()]
    assert await lim.SlidingWindowStrategy().reset_rate_limit("z") is True
    assert "rate_limit:sliding:z" not in plain_db.store
    monkeypatch.setattr(lim, "db", RaisingDb(None))
    assert await lim.SlidingWindowStrategy().reset_rate_limit("z") is False


async def test_token_bucket_consumes_and_limits(plain_db):
    strat = lim.TokenBucketStrategy()
    first = await strat.check_rate_limit("t", 2, 60)
    second = await strat.check_rate_limit("t", 2, 60)
    third = await strat.check_rate_limit("t", 2, 60)
    assert first.result == ALLOWED and first.remaining == 1
    assert second.result == ALLOWED
    assert third.result == LIMITED
    assert third.retry_after_seconds == 30
    assert plain_db.expires["rate_limit:bucket:t"] == 120


async def test_token_bucket_error_and_reset(plain_db, monkeypatch):
    plain_db.store["rate_limit:bucket:t2"] = {"tokens": 1}
    info = await lim.TokenBucketStrategy().check_rate_limit("t2", 5, 10)
    assert info.result == LIMITED and info.retry_after_seconds == 10

    assert await lim.TokenBucketStrategy().reset_rate_limit("t2") is True
    assert "rate_limit:bucket:t2" not in plain_db.store
    monkeypatch.setattr(lim, "db", RaisingDb(None))
    assert await lim.TokenBucketStrategy().reset_rate_limit("t2") is False


async def test_token_bucket_does_not_consume_unconfirmed_state(plain_db):
    key = "rate_limit:bucket:unconfirmed"
    prior = {"tokens": 1, "last_refill": time.time(), "limit": 1, "refill_rate": 1}
    plain_db.store[key] = prior.copy()
    plain_db.set = AsyncMock(return_value=False)
    result = await lim.TokenBucketStrategy().check_rate_limit("unconfirmed", 1, 60)
    assert result.result == LIMITED
    assert result.storage_failed is True
    assert plain_db.store[key] == prior


async def test_fixed_window_redis_counts_and_limits(redis_db):
    evaluate = AsyncMock(side_effect=[[1, 1], [1, 2], [0, 2]])
    redis_db.redis_backend.execute_lua = evaluate
    strat = lim.FixedWindowStrategy()
    first = await strat.check_rate_limit("f", 2, 3600)
    second = await strat.check_rate_limit("f", 2, 3600)
    third = await strat.check_rate_limit("f", 2, 3600)

    assert (first.result, first.remaining) == (ALLOWED, 1)
    assert (second.result, second.remaining) == (ALLOWED, 0)
    assert third.result == LIMITED and third.retry_after_seconds >= 1
    start = int(first.reset_time.timestamp()) - 3600
    assert evaluate.await_count == 3
    for call in evaluate.await_args_list:
        assert call.args == (
            lim._TAKE_FIXED_SLOT,
            [f"rate_limit:fixed:f:{start}"],
            ["2", "3610"],
        )


@pytest.mark.parametrize("available", [False, True])
async def test_fixed_window_redis_failure_does_not_create_local_counter(
    redis_db, available
):
    redis_db._redis_ok = available
    evaluate = AsyncMock(return_value=None)
    redis_db.redis_backend.execute_lua = evaluate
    result = await lim.FixedWindowStrategy().check_rate_limit("f", 5, 60)
    assert result.result == LIMITED
    assert result.retry_after_seconds == 60
    assert evaluate.await_count == int(available)
    assert not redis_db.store


async def test_fixed_window_local_counter_requires_a_confirmed_write(plain_db):
    limiter = lim.FixedWindowStrategy()
    allowed = await limiter.check_rate_limit("f", 1, 60)
    limited = await limiter.check_rate_limit("f", 1, 60)
    key = next(iter(plain_db.store))
    assert (allowed.result, limited.result) == (ALLOWED, LIMITED)
    assert plain_db.store[key] == 1
    assert plain_db.expires[key] == 70

    plain_db.set = AsyncMock(return_value=False)
    denied = await limiter.check_rate_limit("unconfirmed", 1, 60)
    assert denied.result == LIMITED
    plain_db.set.assert_awaited_once()


async def test_fixed_window_failure_and_reset(plain_db, monkeypatch):
    plain_db.store["rate_limit:fixed:r:1"] = 3
    plain_db.store["rate_limit:fixed:r:2"] = 1
    plain_db.store["rate_limit:fixed:other:1"] = 1
    assert await lim.FixedWindowStrategy().reset_rate_limit("r") is True
    assert list(plain_db.store) == ["rate_limit:fixed:other:1"]

    monkeypatch.setattr(lim, "db", RaisingDb(None))
    strat = lim.FixedWindowStrategy()
    info = await strat.check_rate_limit("r", 4, 20)
    assert info.result == LIMITED and info.retry_after_seconds == 20
    assert await strat.reset_rate_limit("r") is False


async def test_fixed_window_reset_targets_the_literal_identifier(plain_db):
    requested = "rate_limit:fixed:office[lab]:1"
    unrelated = [
        "rate_limit:fixed:officel:1",
        "rate_limit:fixed:office[lab]:secondary:1",
    ]
    plain_db.store.update(dict.fromkeys([requested, *unrelated], 1))
    assert await lim.FixedWindowStrategy().reset_rate_limit("office[lab]") is True
    assert set(plain_db.store) == set(unrelated)


async def test_unified_requires_a_limit(limiter):
    with pytest.raises(ValueError):
        await limiter.check_rate_limit("id")


async def test_unified_allowed_and_limited_logs_event(limiter, plain_db):
    status, details = await limiter.check_rate_limit("u", limit=1, window_seconds=60)
    assert status == RateLimitStatus.ALLOWED
    assert details["remaining"] == 0 and details["limit"] == 1

    status, details = await limiter.check_rate_limit("u", 1, 60)
    assert status == RateLimitStatus.LIMITED
    events = [k for k in plain_db.store if k.startswith("rate_limit_event:")]
    assert events
    assert plain_db.store[events[0]]["identifier"] == "u"


async def test_unified_unknown_algorithm_uses_sliding(limiter, plain_db):
    status, _ = await limiter.check_rate_limit(
        "unk", 3, 60, algorithm=lim.RateLimitAlgorithm.LEAKY_BUCKET
    )
    assert status == RateLimitStatus.ALLOWED
    assert "rate_limit:sliding:unk" in plain_db.store


async def test_unified_strategy_exception_uses_memory_fallback(limiter, tmp_path):
    broken = AsyncMock(side_effect=RuntimeError("strategy died"))
    with patch.object(lim.SlidingWindowStrategy, "check_rate_limit", broken):
        s1, d1 = await limiter.check_rate_limit("mem", 1, 60)
        s2, d2 = await limiter.check_rate_limit("mem", 1, 60)
    assert s1 == RateLimitStatus.ALLOWED and d1["current_count"] == 1
    assert s2 == RateLimitStatus.LIMITED and d2["remaining"] == 0
    backup = tmp_path / "gadnet" / "security" / "rate_limit_backup.json"
    assert len(json.loads(backup.read_text())["mem"]) == 1


async def test_unified_backup_is_loaded_and_filtered(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("ZT_DATA_DIR", str(tmp_path / "gadnet"))
    sec = tmp_path / "gadnet" / "security"
    sec.mkdir(parents=True)
    now = time.time()
    (sec / "rate_limit_backup.json").write_text(
        json.dumps({"fresh": [now - 5, "bad"], "stale": [now - 7200]})
    )
    limiter = lim.UnifiedRateLimiter()
    assert limiter._memory_fallback == {"fresh": [now - 5]}

    (sec / "rate_limit_backup.json").write_text("{not json")
    assert lim.UnifiedRateLimiter()._memory_fallback == {}


async def test_unified_backup_failure_refuses_unconfirmed_slot(limiter, monkeypatch):
    first = await limiter._memory_fallback_check("saved", 1, 60)
    assert first.result == ALLOWED
    backup = Path(limiter._fallback_file)
    before = backup.read_bytes()
    monkeypatch.setattr(lim.os, "replace", Mock(side_effect=OSError("disk error")))
    with patch.object(
        lim.SlidingWindowStrategy, "check_rate_limit", side_effect=RuntimeError("down")
    ):
        status, details = await limiter.check_rate_limit("uncertain", 1, 60)
    assert status == RateLimitStatus.LIMITED
    assert details["storage_failed"] is True
    assert set(limiter._memory_fallback) == {"saved"}
    assert before == backup.read_bytes()
    assert not list(backup.parent.glob(".rate-limit-*"))


async def test_cancelled_fallback_write_completes_before_next_reservation(
    limiter, monkeypatch
):
    started = asyncio.Event()
    release = Event()
    loop = asyncio.get_running_loop()
    save = limiter._save_fallback_backup

    def save_after_signal(snapshot):
        loop.call_soon_threadsafe(started.set)
        assert release.wait(10)
        save(snapshot)

    monkeypatch.setattr(limiter, "_save_fallback_backup", save_after_signal)
    first = asyncio.create_task(limiter._memory_fallback_check("user", 1, 60))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        first.cancel()
        second = asyncio.create_task(limiter._memory_fallback_check("user", 1, 60))
        await asyncio.sleep(0)
        assert not second.done()
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert (await second).result == LIMITED
    assert len(json.loads(Path(limiter._fallback_file).read_bytes())["user"]) == 1


async def test_unified_reset_clears_memory(limiter, plain_db):
    assert (await limiter._memory_fallback_check("r", 1, 60)).result == ALLOWED
    assert await limiter.reset_rate_limit("r") is True
    assert "r" not in limiter._memory_fallback
    assert json.loads(Path(limiter._fallback_file).read_bytes()) == {}

    limiter.strategies.pop(lim.RateLimitAlgorithm.TOKEN_BUCKET)
    assert (
        await limiter.reset_rate_limit("r", lim.RateLimitAlgorithm.TOKEN_BUCKET)
        is False
    )

    with patch.object(
        lim.SlidingWindowStrategy,
        "reset_rate_limit",
        AsyncMock(side_effect=RuntimeError("x")),
    ):
        assert await limiter.reset_rate_limit("r") is False


async def test_unified_status_reports_windows(limiter, plain_db, monkeypatch):
    plain_db.store.update(
        {
            "rate_limit:sliding:s1": [1],
            "rate_limit:sliding:s10": [1],
            "rate_limit:bucket:s1": {"tokens": 1},
            "rate_limit:fixed:s1:1": 1,
            "rate_limit:fixed:s1:secondary:1": 1,
        }
    )
    scan = AsyncMock(wraps=plain_db.keys)
    monkeypatch.setattr(plain_db, "keys", scan)
    limiter._memory_fallback["s1"] = [1.0, 2.0]
    status = (await limiter.get_rate_limit_status("s1"))["algorithms"]
    assert status["sliding_window"] == {
        "active_windows": 1,
        "keys": ["rate_limit:sliding:s1"],
    }
    assert status["token_bucket"] == {
        "active_windows": 1,
        "keys": ["rate_limit:bucket:s1"],
    }
    assert status["fixed_window"] == {
        "active_windows": 1,
        "keys": ["rate_limit:fixed:s1:1"],
    }
    assert status["memory_fallback"] == {"active_entries": 2}
    scan.assert_awaited_once_with("rate_limit:fixed:s1:*", include_ephemeral=True)

    monkeypatch.setattr(lim, "db", RaisingDb(None))
    status = await limiter.get_rate_limit_status("s1")
    assert "error" in status["algorithms"]["fixed_window"]


async def test_rate_limit_events_in_the_same_second_have_independent_keys(
    limiter, plain_db
):
    now = lim.datetime(2026, 11, 19, 6, 0, tzinfo=lim.UTC)
    info = lim.RateLimitInfo(
        identifier="u",
        limit=1,
        window_seconds=60,
        current_count=1,
        reset_time=now,
        algorithm=lim.RateLimitAlgorithm.SLIDING_WINDOW,
        result=LIMITED,
    )
    with patch.object(lim, "datetime", wraps=lim.datetime) as clock:
        clock.now.return_value = now
        await limiter._log_rate_limit_event(info)
        info.identifier = "v"
        await limiter._log_rate_limit_event(info)

    assert len(plain_db.store) == 2
    assert all(
        key.startswith(f"rate_limit_event:{int(now.timestamp())}:")
        for key in plain_db.store
    )
    assert {entry["identifier"] for entry in plain_db.store.values()} == {"u", "v"}
    assert set(plain_db.expires.values()) == {86400}


@pytest.mark.parametrize("raises", [False, True])
async def test_event_storage_failure_does_not_change_a_confirmed_decision(
    limiter, plain_db, raises
):
    status, _ = await limiter.check_rate_limit("u", 1, 60)
    assert status == RateLimitStatus.ALLOWED
    plain_db.set = AsyncMock(
        return_value=False, side_effect=OSError("event store down") if raises else None
    )
    fallback = AsyncMock()
    with patch.object(limiter, "_memory_fallback_check", fallback):
        status, details = await limiter.check_rate_limit("u", 1, 60)

    assert status == RateLimitStatus.LIMITED
    assert details["remaining"] == 0
    assert "storage_failed" not in details
    assert plain_db.set.await_args.args[0].startswith("rate_limit_event:")
    fallback.assert_not_awaited()


async def test_check_ip_rate_limit_plain_and_admin(monkeypatch, limiter, plain_db):
    monkeypatch.setattr(lim, "unified_rate_limiter", limiter)
    status, _ = await lim.check_ip_rate_limit("10.0.0.1", limit=1)
    assert status == RateLimitStatus.ALLOWED
    assert "rate_limit:sliding:ip:10.0.0.1" in plain_db.store

    sent = AsyncMock()
    monkeypatch.setattr(lim, "_send_admin_rate_limit_notification", sent)
    for _ in range(4):
        status, details = await lim.check_ip_rate_limit(
            "10.0.0.2", limit=1, user_roles=["admin"]
        )
    assert status == RateLimitStatus.ALLOWED
    assert details["admin_exemption"] is True
    assert sent.await_args.kwargs["notification_type"] == "ip"


async def test_admin_exemption_does_not_send_limit_alert_for_storage_failure(
    monkeypatch,
):
    sent = AsyncMock()
    monkeypatch.setattr(lim, "_send_admin_rate_limit_notification", sent)
    status, details = await lim._apply_admin_rate_limit_exemption(
        RateLimitStatus.LIMITED, {"storage_failed": True}, "10.0.0.2"
    )
    assert status == RateLimitStatus.ALLOWED
    assert details == {"storage_failed": True, "admin_exemption": True}
    sent.assert_not_awaited()


async def test_check_auth_rate_limit_pre_admin_bypass(monkeypatch):
    with patch(
        "api.infrastructure.setup.is_pre_admin_phase", AsyncMock(return_value=True)
    ):
        status, details = await lim.check_auth_rate_limit("1.2.3.4")
    assert status == RateLimitStatus.ALLOWED
    assert details["reason"] == "pre_admin_phase_bypass"


async def test_check_auth_rate_limit_admin_and_plain(monkeypatch, limiter, plain_db):
    monkeypatch.setattr(lim, "unified_rate_limiter", limiter)
    sent = AsyncMock()
    monkeypatch.setattr(lim, "_send_admin_rate_limit_notification", sent)
    plain_db.users["boss"] = {"is_active": True, "roles": ["admin"]}
    monkeypatch.setattr("api.core.database.db", plain_db)
    with patch(
        "api.infrastructure.setup.is_pre_admin_phase", AsyncMock(return_value=False)
    ):
        for _ in range(4):
            status, details = await lim.check_auth_rate_limit(
                "9.9.9.9", limit=1, username="boss"
            )
        plain_status, _ = await lim.check_auth_rate_limit("8.8.8.8", limit=1)
    assert status == RateLimitStatus.ALLOWED
    assert details["enhanced_monitoring"] is True
    assert sent.await_args.kwargs["severity"] == "critical"
    assert plain_status == RateLimitStatus.ALLOWED
    assert "rate_limit:sliding:auth:8.8.8.8" in plain_db.store


@pytest.mark.parametrize(
    ("row", "expected"),
    [
        (None, False),
        ({"is_active": False, "roles": ["admin"]}, False),
        ({"is_active": True, "roles": ["admin"]}, True),
        ({"is_active": True, "roles": [], "is_admin": True}, True),
        ({"is_active": True, "roles": ["user"]}, False),
    ],
)
async def test_verify_admin_status(monkeypatch, row, expected):
    db = FakeDb(None)
    if row is not None:
        db.users["u"] = row
    monkeypatch.setattr("api.core.database.db", db)
    assert await lim._verify_admin_status("u") is expected


async def test_verify_admin_status_error_is_false(monkeypatch):
    db = FakeDb(None)
    db.get_user_safe = AsyncMock(side_effect=RuntimeError("x"))
    monkeypatch.setattr("api.core.database.db", db)
    assert await lim._verify_admin_status("u") is False


@pytest.mark.parametrize(
    ("kind", "title_part"),
    [("auth", "ADMIN AUTH RATE LIMIT"), ("user", "Admin User"), ("ip", "Admin IP")],
)
async def test_send_admin_notification_titles(kind, title_part):
    fake = AsyncMock()
    with patch(
        "api.infrastructure.notifications.notification_system.notification_system"
    ) as ns:
        ns.send_admin_security_alert = fake
        await lim._send_admin_rate_limit_notification(
            "1.1.1.1", {"current_count": 7, "limit": 5}, kind, username="x"
        )
    kwargs = fake.await_args.kwargs
    assert title_part in kwargs["title"]
    assert kwargs["data"]["current_count"] == 7


async def test_send_admin_notification_failure_swallowed():
    with patch(
        "api.infrastructure.notifications.notification_system.notification_system"
    ) as ns:
        ns.send_admin_security_alert = AsyncMock(side_effect=RuntimeError("x"))
        result = await lim._send_admin_rate_limit_notification("i", {})
    assert result is None


async def test_apply_exemption_passes_allowed_through():
    status, details = await lim._apply_admin_rate_limit_exemption(
        RateLimitStatus.ALLOWED, {"remaining": 3}, "i"
    )
    assert status == RateLimitStatus.ALLOWED
    assert details == {"remaining": 3}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("5/minute", (5, 60)),
        ("20/300", (20, 300)),
        ("3/h", (3, 3600)),
        ("2/fortnight", (2, 60)),
        ("x/minute", (5, 60)),
        ("nonsense", (5, 60)),
    ],
)
def test_parse_rate_limit(raw, expected):
    assert parse_rate_limit(raw) == expected
