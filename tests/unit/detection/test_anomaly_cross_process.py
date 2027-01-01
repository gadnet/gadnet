from __future__ import annotations

import sys
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from api.core import worker_mode
from api.detection.anomaly_detector import (
    ANOMALY_CONTROL_CHANNEL,
    ANOMALY_STATS_SNAPSHOT_KEY,
    INDEX_ANOMALY_ALERT,
    anomaly_detector,
)


class _FakePubSubClient:
    def __init__(self) -> None:
        self.published: list[tuple[str, str]] = []

    async def publish(self, channel: str, payload: str) -> int:
        self.published.append((channel, payload))
        return 1


class _FakeDB:

    def __init__(self) -> None:
        self.kv: dict[str, object] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.redis_backend = SimpleNamespace(client=_FakePubSubClient())

    async def set(self, key, value, expire=None, nx=False):
        self.kv[key] = value
        return True

    async def get(self, key):
        return self.kv.get(key)

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score

    async def zrevrangebyscore(self, key, min, max, count=None):
        z = self.zsets.get(key, {})
        members = [m for m, _ in sorted(z.items(), key=lambda kv: kv[1], reverse=True)]
        return members[:count] if count else members


@pytest.fixture
def separate_mode(monkeypatch):

    def fake_get(key, default=None, value_type=str):
        if key == "GADNET_WORKER_MODE":
            return "separate_process"
        return default

    monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)


@pytest.fixture
def fake_db(monkeypatch):
    db = _FakeDB()
    mod = sys.modules["api.detection.anomaly_detector"]
    monkeypatch.setattr(mod, "db", db)
    return db


@pytest.fixture(autouse=True)
def restore_running():
    prev = anomaly_detector._running
    yield
    anomaly_detector._running = prev


def _seed_alert(db: _FakeDB, alert_id: str, *, resolved: bool = False) -> None:
    detected = datetime.now(UTC)
    db.kv[f"anomaly_alert:{alert_id}"] = {
        "id": alert_id,
        "type": "network_anomaly",
        "severity": "high",
        "confidence": 0.9,
        "description": "test",
        "detected_at": detected.isoformat(),
        "source": "unit",
        "metadata": {},
        "resolved": resolved,
    }
    db.zsets.setdefault(INDEX_ANOMALY_ALERT, {})[
        f"anomaly_alert:{alert_id}"
    ] = detected.timestamp()


@pytest.mark.asyncio
async def test_web_reads_active_alerts_from_redis(separate_mode, fake_db):
    anomaly_detector._running = False
    _seed_alert(fake_db, "a1")
    _seed_alert(fake_db, "a2")

    alerts = await anomaly_detector.get_active_alerts()

    assert {a.id for a in alerts} == {"a1", "a2"}
    assert all(a.severity.value == "high" for a in alerts)


@pytest.mark.asyncio
async def test_closed_alerts_leave_the_active_list(separate_mode, fake_db):
    anomaly_detector._running = False
    _seed_alert(fake_db, "open")
    _seed_alert(fake_db, "closed", resolved=True)
    assert [a.id for a in await anomaly_detector.get_active_alerts()] == ["open"]

    await anomaly_detector.resolve_alert("open")
    assert await anomaly_detector.get_active_alerts() == []


@pytest.mark.asyncio
async def test_web_resolve_sets_redis_and_publishes_control(separate_mode, fake_db):
    anomaly_detector._running = False
    _seed_alert(fake_db, "a1")

    ok = await anomaly_detector.resolve_alert("a1")

    assert ok is True
    assert fake_db.kv["anomaly_alert:a1"]["resolved"] is True
    published = fake_db.redis_backend.client.published
    assert published and published[0][0] == ANOMALY_CONTROL_CHANNEL
    assert '"action": "resolve"' in published[0][1]
    assert '"id": "a1"' in published[0][1]


@pytest.mark.asyncio
async def test_web_resolve_unknown_returns_false(separate_mode, fake_db):
    anomaly_detector._running = False

    ok = await anomaly_detector.resolve_alert("nope")

    assert ok is False
    assert fake_db.redis_backend.client.published == []


@pytest.mark.asyncio
async def test_web_feedback_publishes_control(separate_mode, fake_db):
    anomaly_detector._running = False
    _seed_alert(fake_db, "a1")

    ok = await anomaly_detector.record_anomaly_feedback("a1", false_positive=True)

    assert ok is True
    published = fake_db.redis_backend.client.published
    assert published and '"action": "feedback"' in published[0][1]
    assert '"false_positive": true' in published[0][1]


@pytest.mark.asyncio
async def test_web_feedback_unknown_returns_false(separate_mode, fake_db):
    anomaly_detector._running = False

    ok = await anomaly_detector.record_anomaly_feedback("nope", false_positive=True)

    assert ok is False
    assert fake_db.redis_backend.client.published == []


@pytest.mark.asyncio
async def test_web_stats_read_from_snapshot(separate_mode, fake_db):
    anomaly_detector._running = False
    fake_db.kv[ANOMALY_STATS_SNAPSHOT_KEY] = {"active_alerts": 7, "ml_enabled": True}

    stats = await anomaly_detector.get_detection_stats()

    assert stats["active_alerts"] == 7
    assert stats["ml_enabled"] is True


@pytest.mark.asyncio
async def test_missing_worker_snapshot_is_unavailable_not_zero(separate_mode, fake_db):
    anomaly_detector._running = False
    fake_db.kv.pop(ANOMALY_STATS_SNAPSHOT_KEY, None)
    assert await anomaly_detector.get_detection_stats() == {}


@pytest.mark.asyncio
async def test_worker_stats_publishes_snapshot(separate_mode, fake_db):
    anomaly_detector._running = True

    stats = await anomaly_detector.get_detection_stats()

    assert isinstance(stats, dict) and "active_alerts" in stats
    assert ANOMALY_STATS_SNAPSHOT_KEY in fake_db.kv


@pytest.mark.asyncio
async def test_in_process_uses_memory_not_redis(monkeypatch, fake_db):

    def fake_get(key, default=None, value_type=str):
        return "in_process" if key == "GADNET_WORKER_MODE" else default

    monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)
    anomaly_detector._running = False
    _seed_alert(fake_db, "ignored")

    alerts = await anomaly_detector.get_active_alerts()
    assert all(a.id != "ignored" for a in alerts)
