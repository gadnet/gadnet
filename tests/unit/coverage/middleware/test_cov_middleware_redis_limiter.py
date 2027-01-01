from __future__ import annotations

import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_middleware_helpers import FakeDb, FakeRedisClient, RaisingDb

from api.infrastructure.middleware.rate_limiting import redis_limiter as rlm
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


@pytest.fixture
def audit():
    fake = MagicMock()
    fake.log_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        yield fake


def _install_window_script(backend):
    client = backend.client
    if client is None:
        return

    async def execute(script, keys, args):
        assert script == rlm._WINDOW_TOTAL_SCRIPT
        (key,) = keys
        cutoff, now, ttl = args[:3]
        cutoff, now = float(cutoff), float(now)
        if ttl:
            await client.zremrangebyscore(key, "-inf", cutoff)
            await client.zadd(key, {args[3]: now})
            if not await client.expire(key, int(ttl)):
                return None
        active = [
            member
            for member, ts in client.zsets.get(key, {}).items()
            if cutoff < ts <= now
        ]
        return [
            len(active),
            [member.split(":")[1] for member in active if member.startswith("w:")],
        ]

    backend.execute_lua = AsyncMock(side_effect=execute)


def _limiter(monkeypatch, db, *, fail_secure=False, max_violations=2):
    monkeypatch.setattr(rlm, "db", db)
    _install_window_script(db.redis_backend)
    limiter = rlm.RedisRateLimiter()
    limiter._fail_secure = fail_secure
    limiter.max_violations = max_violations
    limiter.block_duration = 300
    return limiter


async def test_redis_path_allows_limits_and_blocks(monkeypatch, audit):
    client = FakeRedisClient()
    db = FakeDb(client)
    limiter = _limiter(monkeypatch, db)

    status, details = await limiter.check_rate_limit("ip", max_requests=1)
    assert status == RateLimitStatus.ALLOWED and details["remaining"] == 0
    assert client.ttls["rate_limit:requests:ip"] == limiter.window_seconds + 60

    status, details = await limiter.check_rate_limit("ip", max_requests=1)
    assert status == RateLimitStatus.LIMITED
    assert details["violations"] == 1
    assert client.ttls["rate_limit:violations:ip"] == 3600

    status, details = await limiter.check_rate_limit("ip", max_requests=1)
    assert status == RateLimitStatus.BLOCKED
    assert db.store["rate_limit:blocked:ip"]["duration"] == 300
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "rate_limit_block"
    )

    client.ttls["rate_limit:blocked:ip"] = 120
    status, details = await limiter.check_rate_limit("ip", max_requests=1)
    assert status == RateLimitStatus.BLOCKED
    assert details["reason"] == "Too many rate limit violations"
    assert details["reset_at"] - time.time() == pytest.approx(120, abs=5)


async def test_db_fallback_path_counts_list(monkeypatch, audit):
    db = FakeDb(None)
    db.store["rate_limit:requests:f"] = [time.time() - 10_000, time.time()]
    limiter = _limiter(monkeypatch, db, max_violations=99)
    status, details = await limiter.check_rate_limit("f", 5, 60)
    assert status == RateLimitStatus.ALLOWED
    assert details["current_count"] == 2
    assert len(db.store["rate_limit:requests:f"]) == 2

    db.store["rate_limit:requests:g"] = "garbage"
    status, details = await limiter.check_rate_limit("g", 5, 60)
    assert details["current_count"] == 1

    for _ in range(2):
        status, details = await limiter.check_rate_limit("f", 2, 60)
    assert status == RateLimitStatus.LIMITED
    assert db.store["rate_limit:violations:f"] >= 1


async def test_window_reserves_distinct_entries_in_one_redis_script(monkeypatch):
    client = FakeRedisClient()
    db = FakeDb(client)
    limiter = _limiter(monkeypatch, db)
    monkeypatch.setattr(rlm.time, "time", lambda: 100.0)

    assert await limiter._sliding_window_count("window", 60, 1) == 1
    assert await limiter._sliding_window_count("window", 60, 1) == 2
    assert len(client.zsets["rate_limit:requests:window"]) == 2
    execute = db.redis_backend.execute_lua
    assert execute.await_count == 2
    assert all(
        call.args[1] == ["rate_limit:requests:window"]
        for call in execute.await_args_list
    )


@pytest.mark.parametrize("use_redis", [True, False])
async def test_window_accumulates_each_requests_own_cost(monkeypatch, use_redis):
    now = 1000.0
    monkeypatch.setattr(rlm.time, "time", lambda: now)
    client = FakeRedisClient() if use_redis else None
    db = FakeDb(client)
    limiter = _limiter(monkeypatch, db)
    limiter.window_seconds = 60
    key = "rate_limit:requests:window"
    if client is not None:
        await client.zadd(key, {"999:legacy": 999.0})
    else:
        db.store[key] = [999.0]

    first, first_details = await limiter.check_rate_limit("window", 4, cost=3)
    second, second_details = await limiter.check_rate_limit("window", 4)
    assert first == RateLimitStatus.ALLOWED
    assert first_details["current_count"] == 4
    assert second == RateLimitStatus.LIMITED
    assert second_details["current_count"] == 5
    status = await limiter.get_rate_limit_status("window")
    assert status["current_requests"] == 3
    assert status["current_cost"] == 5

    now = 1060.0
    renewed, details = await limiter.check_rate_limit("window", 4, cost=2)
    assert renewed == RateLimitStatus.ALLOWED
    assert details["current_count"] == 2


async def test_unconfirmed_redis_write_denies_without_recording_violation(monkeypatch):
    client = FakeRedisClient()
    monkeypatch.setattr(client, "expire", AsyncMock(return_value=False))
    limiter = _limiter(monkeypatch, FakeDb(client), fail_secure=True)
    record = AsyncMock()
    monkeypatch.setattr(limiter, "_record_violation", record)

    status, details = await limiter.check_rate_limit("window", 5, 60)
    assert status == RateLimitStatus.BLOCKED
    assert details["critical"] is True
    record.assert_not_awaited()


async def test_unconfirmed_local_write_uses_the_configured_memory_fallback(monkeypatch):
    db = FakeDb(None)
    db.set = AsyncMock(return_value=False)
    limiter = _limiter(monkeypatch, db)
    record = AsyncMock()
    monkeypatch.setattr(limiter, "_record_violation", record)

    first, first_details = await limiter.check_rate_limit("window", 1, 60)
    second, second_details = await limiter.check_rate_limit("window", 1, 60)
    assert first == RateLimitStatus.ALLOWED and first_details["fallback_mode"] is True
    assert second == RateLimitStatus.LIMITED and second_details["fallback_mode"] is True
    record.assert_not_awaited()


async def test_is_blocked_fails_secure(monkeypatch):
    limiter = _limiter(monkeypatch, RaisingDb(None))
    assert await limiter._is_blocked("x") is True


async def test_block_ttl_variants(monkeypatch):
    db = FakeDb(None)
    limiter = _limiter(monkeypatch, db)
    db.store["rate_limit:blocked:a"] = {"blocked_at": time.time(), "duration": 100}
    assert 95 <= await limiter._get_block_ttl("a") <= 100
    assert await limiter._get_block_ttl("missing") == 0

    monkeypatch.setattr(rlm, "db", RaisingDb(None))
    assert await limiter._get_block_ttl("a") == 3600


async def test_exception_fail_secure_and_memory_fallback(monkeypatch):
    limiter = _limiter(monkeypatch, FakeDb(None), fail_secure=True)
    with patch.object(limiter, "_is_blocked", side_effect=RuntimeError("down")):
        status, details = await limiter.check_rate_limit("x", 2, 60)
        assert status == RateLimitStatus.BLOCKED and details["critical"] is True

        limiter._fail_secure = False
        s1, d1 = await limiter.check_rate_limit("x", 1, 60)
        s2, d2 = await limiter.check_rate_limit("x", 1, 60)
    assert s1 == RateLimitStatus.ALLOWED and d1["fallback_mode"] is True
    assert s2 == RateLimitStatus.LIMITED and d2["remaining"] == 0
    assert limiter._fallback_active is True


async def test_memory_fallback_failure_blocks(monkeypatch):
    limiter = _limiter(monkeypatch, FakeDb(None))
    with (
        patch.object(limiter, "_is_blocked", side_effect=RuntimeError("down")),
        patch.object(
            limiter, "_memory_fallback_check", side_effect=RuntimeError("also")
        ),
    ):
        status, details = await limiter.check_rate_limit("x")
    assert status == RateLimitStatus.BLOCKED
    assert "system failure" in details["error"]


async def test_record_violation_db_path_and_error(monkeypatch):
    db = FakeDb(None)
    limiter = _limiter(monkeypatch, db)
    assert await limiter._record_violation("v") == 1
    assert await limiter._record_violation("v") == 2
    assert db.expires["rate_limit:violations:v"] == 3600

    monkeypatch.setattr(rlm, "db", RaisingDb(None))
    assert await limiter._record_violation("v") == 0


async def test_block_identifier_falls_back_to_simple_record(monkeypatch):
    db = FakeDb(None)
    limiter = _limiter(monkeypatch, db)
    calls = []

    async def flaky_set(key, value, expire=None, **kw):
        calls.append(value)
        if len(calls) == 1:
            raise RuntimeError("first write fails")
        db.store[key] = value

    db.set = flaky_set
    await limiter._block_identifier("b", 60)
    assert db.store["rate_limit:blocked:b"] == {"blocked": True}

    monkeypatch.setattr(rlm, "db", RaisingDb(None))
    assert await limiter._block_identifier("b", 60) is None


async def test_reset_and_failed_attempts(monkeypatch, audit):
    client = FakeRedisClient()
    db = FakeDb(client)
    limiter = _limiter(monkeypatch, db)
    for key in ("requests", "violations", "blocked", "failed_attempts"):
        db.store[f"rate_limit:{key}:r"] = 1
    await limiter.reset_rate_limit("r")
    assert db.store == {}

    assert await limiter.record_failed_attempt("r", max_attempts=2) == (1, False)
    assert client.ttls["rate_limit:failed_attempts:r"] == 900
    attempts, blocked = await limiter.record_failed_attempt("r", max_attempts=2)
    assert (attempts, blocked) == (2, True)
    assert db.store["rate_limit:blocked:r"]["duration"] == 7200

    plain = FakeDb(None)
    monkeypatch.setattr(rlm, "db", plain)
    assert await limiter.record_failed_attempt("p", 3) == (1, False)
    assert plain.store["rate_limit:failed_attempts:p"] == 1
    await limiter.reset_failed_attempts("p")
    assert plain.store == {}

    monkeypatch.setattr(rlm, "db", RaisingDb(None))
    assert await limiter.record_failed_attempt("p") == (0, False)
    assert await limiter.reset_failed_attempts("p") is None
    assert await limiter.reset_rate_limit("p") is None


async def test_status_redis_and_db_paths(monkeypatch):
    client = FakeRedisClient()
    db = FakeDb(client)
    limiter = _limiter(monkeypatch, db)
    now = time.time()
    client.zsets["rate_limit:requests:s"] = {"a": now - 1, "b": now - 2}
    db.store["rate_limit:violations:s"] = 3
    db.store["rate_limit:failed_attempts:s"] = 1
    db.store["rate_limit:blocked:s"] = {"blocked": True}
    client.ttls["rate_limit:blocked:s"] = 50
    status = await limiter.get_rate_limit_status("s")
    assert status["blocked"] is True and status["block_ttl"] == 50
    assert status["current_requests"] == 2
    assert (status["violations"], status["failed_attempts"]) == (3, 1)

    plain = FakeDb(None)
    plain.store["rate_limit:requests:t"] = [now, now - 100_000]
    monkeypatch.setattr(rlm, "db", plain)
    status = await limiter.get_rate_limit_status("t")
    assert status["blocked"] is False and status["current_requests"] == 1

    plain.store["rate_limit:requests:t"] = "bad"
    assert (await limiter.get_rate_limit_status("t"))["current_requests"] == 0

    with patch.object(limiter, "_is_blocked", side_effect=RuntimeError("x")):
        assert (await limiter.get_rate_limit_status("t")) == {"error": "x"}


async def test_cleanup_and_audit_failure(monkeypatch):
    limiter = _limiter(monkeypatch, FakeDb(None))
    assert await limiter.cleanup_expired_entries() is None
    fake = MagicMock()
    fake.log_security_event = AsyncMock(side_effect=RuntimeError("audit down"))
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        assert await limiter._log_blocking_event("i", 5) is None
    fake.log_security_event.assert_awaited_once()
