from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest

from api.admin.dashboards import security
from api.auth import refusal_counters


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}
        self.zsets: dict[str, dict[str, float]] = {}

    async def incr(self, key, amount=1):
        self.kv[key] = int(self.kv.get(key, 0)) + amount
        return self.kv[key]

    async def expire(self, key, seconds):
        return True

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]

    async def zrevrangebyscore(self, key, max_score, min_score, **_):
        members = self.zsets.get(key, {})
        hits = [m for m, s in members.items() if min_score <= s <= max_score]
        return sorted(hits, key=lambda m: members[m], reverse=True)


@pytest.fixture
def fake_db(monkeypatch):
    fake = _FakeDB()
    monkeypatch.setattr(refusal_counters, "db", fake)
    monkeypatch.setattr(security, "db", fake)
    return fake


@pytest.mark.asyncio
async def test_refusals_are_counted_per_kind_in_the_window(fake_db):
    await refusal_counters.record_refusal(refusal_counters.THREAT)
    await refusal_counters.record_refusal(refusal_counters.RATE_LIMITED)
    await refusal_counters.record_refusal(refusal_counters.RATE_LIMITED)
    now = time.time()
    counts = await refusal_counters.count_refusals(now - 86400, now)
    assert counts == {"threat": 1, "rate_limited": 2, "network_denied": 0}
    assert sum((await refusal_counters.count_refusals(0, 3600)).values()) == 0


@pytest.mark.asyncio
async def test_refusal_counter_never_raises(monkeypatch):
    class _Down:
        async def incr(self, *a, **k):
            raise ConnectionError("redis down")

    monkeypatch.setattr(refusal_counters, "db", _Down())
    await refusal_counters.record_refusal(refusal_counters.THREAT)


@pytest.mark.asyncio
async def test_security_metrics_fold_in_refusals_and_failed_sign_ins(fake_db):
    from api.infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

    now = datetime.now(UTC)
    ns = time.time_ns()
    fake_db.zsets[AUDIT_INDEX_AUTH] = {
        "auth:1": ns - 60 * 1_000_000_000,
        "auth:2": ns - 120 * 1_000_000_000,
        "auth:old": ns - 3 * 86400 * 1_000_000_000,
    }
    fake_db.kv["auth:1"] = {"success": False, "timestamp": now.isoformat()}
    fake_db.kv["auth:2"] = {"success": True, "timestamp": now.isoformat()}
    fake_db.kv["auth:old"] = {"success": False, "timestamp": now.isoformat()}
    fake_db.zsets["index:api_log"] = {"api:1": int(now.timestamp())}
    fake_db.kv["api:1"] = {"status_code": 401, "client_ip": "10.0.0.2"}
    for _ in range(3):
        await refusal_counters.record_refusal(refusal_counters.THREAT)
    await refusal_counters.record_refusal(refusal_counters.RATE_LIMITED)

    metrics = await security._calculate_security_metrics(
        now - timedelta(days=1), now + timedelta(seconds=1)
    )
    assert metrics["blocked_requests"] == 3
    assert metrics["rate_limited_requests"] == 1
    assert metrics["failed_auth_attempts"] == 1
    assert metrics["total_requests"] == 5

    rate = await security._calculate_auth_success_rate(
        now - timedelta(days=1), now + timedelta(seconds=1)
    )
    assert rate == 50.0
