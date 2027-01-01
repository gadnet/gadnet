from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from api.core.config import get_config
from api.core.database_keys import DatabaseKeys
from api.network.traffic_accounting import history
from api.network.traffic_accounting.collector import _Delta
from api.network.traffic_accounting.collector import (
    traffic_accounting_collector as collector,
)

MAC = "aa:bb:cc:dd:ee:01"
NOW = datetime(2026, 12, 21, 12, 30, tzinfo=UTC)


class _Pipe:
    def __init__(self, client):
        self.c = client
        self.reads: list[str] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        pass

    async def watch(self, _key):
        pass

    def multi(self):
        pass

    def hincrby(self, key, field, amount):
        h = self.c.hash.setdefault(key, {})
        h[field] = int(h.get(field, 0)) + amount

    def hset(self, key, field, value):
        self.c.hash.setdefault(key, {})[field] = value

    def hsetnx(self, key, field, value):
        self.c.hash.setdefault(key, {}).setdefault(field, value)

    def expire(self, key, ttl):
        self.c.ttls[key] = ttl

    def zincrby(self, key, amount, member):
        z = self.c.zset.setdefault(key, {})
        z[member] = z.get(member, 0) + amount

    def set(self, key, value, nx=False):
        self.c.kv.setdefault(key, value)

    def hgetall(self, key):
        self.reads.append(key)

    async def execute(self):
        return [dict(self.c.hash.get(k, {})) for k in self.reads]


class _Client:
    def __init__(self):
        self.hash: dict[str, dict] = {}
        self.zset: dict[str, dict] = {}
        self.ttls: dict[str, int] = {}
        self.kv: dict[str, str] = {}

    def pipeline(self, transaction=False):
        return _Pipe(self)


@pytest.fixture
def client(monkeypatch):
    c = _Client()

    class _DB:
        redis_backend = SimpleNamespace(client=c)

        async def _should_attempt_redis(self):
            return True

        async def get(self, _key):
            return None

    monkeypatch.setattr("api.core.database.db", _DB(), raising=False)
    monkeypatch.setattr(
        "api.network.traffic_accounting.collector.own_addresses",
        lambda: frozenset({"192.168.1.1"}),
    )
    return c


def _delta(out, inn):
    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = out, inn, 1
    return d


async def test_collector_writes_the_hourly_rollup_for_a_known_device(
    client, monkeypatch
):
    async def resolve(ip):
        return MAC if ip == "192.168.1.5" else None

    monkeypatch.setattr(collector, "_resolve_device_id", resolve)
    monkeypatch.setattr(get_config().monitoring, "TRAFFIC_ACCT_HISTORY_DAYS", 30)
    await collector._flush_deltas(
        {
            ("192.168.1.5", "140.82.121.4"): _delta(100, 900),
            ("192.168.1.6", "140.82.121.4"): _delta(7, 7),
        },
        mode="per-device",
    )
    hourly = {k: v for k, v in client.hash.items() if ":hr:" in k}
    assert len(hourly) == 1, "an unattributed ip:<src> gets no hourly history"
    key, row = next(iter(hourly.items()))
    assert key.startswith(f"{DatabaseKeys.TRAFFIC_DEST_PREFIX}{MAC}:hr:")
    assert row == {"internet_out": 100, "internet_in": 900}
    assert client.ttls[key] == 30 * 86400 + 3600


async def test_history_days_zero_turns_the_rollup_off(client, monkeypatch):
    async def resolve(_ip):
        return MAC

    monkeypatch.setattr(collector, "_resolve_device_id", resolve)
    monkeypatch.setattr(get_config().monitoring, "TRAFFIC_ACCT_HISTORY_DAYS", 0)
    await collector._flush_deltas(
        {("192.168.1.5", "140.82.121.4"): _delta(1, 1)}, mode="per-device"
    )
    assert not [k for k in client.hash if ":hr:" in k]


def _bucket(ts: datetime, interval=900) -> int:
    return int(ts.timestamp()) // interval


async def test_24h_points_are_time_buckets(client, monkeypatch):
    monkeypatch.setattr(get_config().monitoring, "TRAFFIC_ACCT_BUCKET_SECONDS", 900)
    b = _bucket(NOW) - 2
    client.hash[DatabaseKeys.traffic_series_key(MAC, b)] = {
        "internet_out": "4000",
        "internet_in": "1000",
        "local_out": "5",
    }
    out = await history.device_history(MAC, "24h", now=NOW)

    assert out["step_seconds"] == 900
    assert len(out["points"]) == 97
    hit = [p for p in out["points"] if p["internet_out"]]
    assert hit == [
        {
            "start": datetime.fromtimestamp(b * 900, UTC).isoformat(),
            "internet_out": 4000,
            "internet_in": 1000,
            "local_out": 5,
            "local_in": 0,
        }
    ]
    assert out["first_data_at"] == hit[0]["start"]


async def test_7d_matches_the_buckets_while_kept_and_uses_the_rollup_after(
    client, monkeypatch
):
    mon = get_config().monitoring
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_BUCKET_SECONDS", 900)
    monkeypatch.setattr(
        type(mon), "effective_aggregate_ttl_seconds", lambda self: 72 * 3600
    )
    hour = int(NOW.timestamp()) // 3600
    client.hash[DatabaseKeys.traffic_hourly_key(MAC, hour - 1)] = {
        "internet_out": "700"
    }
    client.hash[DatabaseKeys.traffic_series_key(MAC, (hour - 1) * 4)] = {
        "internet_out": "999"
    }
    client.hash[DatabaseKeys.traffic_series_key(MAC, (hour - 1) * 4 + 2)] = {
        "internet_out": "1"
    }
    client.hash[DatabaseKeys.traffic_hourly_key(MAC, hour - 100)] = {
        "internet_out": "15"
    }
    out = await history.device_history(MAC, "7d", now=NOW)

    by_start = {
        p["start"]: p["internet_out"] for p in out["points"] if p["internet_out"]
    }
    at = lambda h: datetime.fromtimestamp(h * 3600, UTC).isoformat()  # noqa: E731
    assert by_start == {at(hour - 1): 1000, at(hour - 100): 15}

    uploads = await history.hourly_internet_upload(MAC, days=7, now=NOW)
    assert uploads == {hour - 1: 1000, hour - 100: 15}


async def test_30d_groups_hours_into_four_hour_points(client, monkeypatch):
    mon = get_config().monitoring
    monkeypatch.setattr(
        type(mon), "effective_aggregate_ttl_seconds", lambda self: 72 * 3600
    )
    hour = int(NOW.timestamp()) // 3600
    first = hour - hour % 4 - 200
    for h in (first, first + 1, first + 3):
        client.hash[DatabaseKeys.traffic_hourly_key(MAC, h)] = {"internet_in": "1"}
    out = await history.device_history(MAC, "30d", now=NOW)
    assert out["step_seconds"] == 4 * 3600
    point = next(p for p in out["points"] if p["internet_in"])
    assert point["internet_in"] == 3
    assert point["start"] == datetime.fromtimestamp(first * 3600, UTC).isoformat()


async def test_history_route_adds_alerts_and_sign_ins(client, monkeypatch):
    from api.admin.routes import _timeline_query
    from api.admin.routes import traffic_destinations as route
    from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

    alert = AnomalyAlert(
        id="a1",
        type=AnomalyType.TRAFFIC_SPIKE,
        severity=AnomalySeverity.MEDIUM,
        confidence=0.0,
        description="",
        detected_at=datetime.now(UTC),
        source="tier2_ml",
        metadata={"subject": {"mac": MAC}},
    )
    other = AnomalyAlert(
        **{
            **alert.__dict__,
            "id": "a2",
            "metadata": {"subject": {"mac": "aa:aa:aa:aa:aa:aa"}},
        }
    )

    async def active(*_a):
        return [alert, other]

    async def sign_ins(mac, since_ns, until_ns):
        assert mac == MAC and since_ns < until_ns
        return [
            {
                "timestamp": "2026-12-21T10:00:00+00:00",
                "actor": "admin",
                "event_type": "session_created",
            }
        ]

    async def no_limit(*_a):
        return None

    audit = []

    async def log(**kw):
        audit.append(kw)

    import importlib

    detector_mod = importlib.import_module("api.detection.anomaly_detector")
    monkeypatch.setattr(
        detector_mod.anomaly_detector, "get_active_alerts", active, raising=False
    )
    monkeypatch.setattr(_timeline_query, "sign_ins_between", sign_ins)
    monkeypatch.setattr(route, "_limit_traffic_destination_view", no_limit)
    monkeypatch.setattr(route.audit_logger, "log_security_event", log)

    out = await route.get_traffic_history(
        device_mac="AA:BB:CC:DD:EE:01",
        range_key="1h",
        current_user=SimpleNamespace(username="admin"),
    )
    assert [a["id"] for a in out["alerts"]] == ["a1"]
    assert out["sign_ins"] == [
        {
            "at": "2026-12-21T10:00:00+00:00",
            "actor": "admin",
            "event_type": "session_created",
        }
    ]
    assert audit[0]["event_type"] == "security.traffic_history_viewed"
    assert route.TrafficHistoryResponse(**out).range == "1h"
