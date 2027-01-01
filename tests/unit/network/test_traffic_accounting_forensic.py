from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from api.core.config import MonitoringConfig
from api.core.database_keys import DatabaseKeys
from api.network.traffic_accounting._crypto import iphash
from api.network.traffic_accounting.aggregator import TrafficDestinationsAggregator
from api.network.traffic_accounting.collector import _Delta
from api.network.traffic_accounting.collector import (
    traffic_accounting_collector as collector,
)

class _FakePipe:
    def __init__(self, client):
        self._client = client
        self._watched = False
        self._reads = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        pass

    async def watch(self, key):
        assert key == DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY
        self._watched = True

    def multi(self):
        assert self._watched

    def hincrby(self, key, field, amount):
        h = self._client.hash.setdefault(key, {})
        h[field] = int(h.get(field, 0)) + amount

    def hsetnx(self, key, field, value):
        self._client.hash.setdefault(key, {}).setdefault(field, value)

    def hset(self, key, field, value):
        self._client.hash.setdefault(key, {})[field] = value

    def hmget(self, key, fields):
        self._reads.append((key, fields))
        self._client.read_keys.append(key)

    def expire(self, key, ttl):
        self._client.ttls[key] = ttl

    def zincrby(self, key, amount, member):
        z = self._client.zset.setdefault(key, {})
        z[member] = z.get(member, 0) + amount

    def zadd(self, key, mapping):
        z = self._client.zset.setdefault(key, {})
        z.update(mapping)

    def set(self, key, value, nx=False):
        (
            self._client.kv.setdefault(key, value)
            if nx
            else self._client.kv.update({key: value})
        )

    async def execute(self):
        self._client.execute_calls += 1
        return [
            [self._client.hash.get(key, {}).get(field) for field in fields]
            for key, fields in self._reads
        ]


class _FakeClient:
    def __init__(self, dbsize=10):
        self.hash: dict[str, dict] = {}
        self.zset: dict[str, dict] = {}
        self.ttls: dict[str, int] = {}
        self.kv: dict[str, str] = {}
        self.execute_calls = 0
        self.read_keys = []
        self._dbsize = dbsize

    def pipeline(self, transaction=False):
        return _FakePipe(self)

    async def dbsize(self):
        return self._dbsize


class _FakeDB:
    def __init__(self, client):
        self.redis_backend = type("RB", (), {"client": client})()

    async def _should_attempt_redis(self):
        return True

    async def get(self, key):
        return None


@pytest.fixture
def fake_redis(monkeypatch):
    client = _FakeClient()
    monkeypatch.setattr("api.core.database.db", _FakeDB(client), raising=False)
    monkeypatch.setattr(
        "api.network.traffic_accounting.collector.own_addresses",
        lambda: frozenset({"192.168.1.1"}),
    )
    collector._flow_paused_bucket = None
    return client


def _set_preset(monkeypatch, preset: str, days: int = 30, cap: int = 2_000_000):
    from api.core.config import get_config

    mon = get_config().monitoring
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_ENABLED", True, raising=False)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_MODE", "per-device", raising=False)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_PRESET", preset, raising=False)
    monkeypatch.setattr(
        mon, "TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS", days, raising=False
    )
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_FORENSIC_REDIS_KEY_CAP", cap, raising=False)


async def test_exact_destination_history_reads_bounded_counter_fields(
    fake_redis, monkeypatch
):
    _set_preset(monkeypatch, "forensic", days=1)
    reader = TrafficDestinationsAggregator()
    now = datetime(2026, 12, 2, 15, 30, tzinfo=UTC)
    current = int(now.timestamp()) // 3600
    mac = "02:00:00:00:00:09"
    address = ip_address("2001:db8::9")
    keys = DatabaseKeys.traffic_flow_key
    fake_redis.hash[keys(mac, iphash(str(address)), current)] = {"bytes_out": 40}
    fake_redis.hash[keys(mac, iphash(address.exploded), current)] = {"bytes_in": 22}
    fake_redis.hash[keys(mac, iphash(str(address)), current - 1)] = {"bytes_out": 10}
    fake_redis.hash[keys(mac, iphash(str(address)), current - 25)] = {"bytes_out": 999}
    fake_redis.hash[keys(mac, iphash("192.0.2.10"), current)] = {"bytes_out": 999}

    result = await reader.read_destination_volume(mac, address, hours=72, now=now)

    assert (result.bytes_out, result.bytes_in, result.observed_hours) == (50, 22, 2)
    assert result.since == now.replace(minute=0) - timedelta(days=1)
    assert result.until == now
    assert fake_redis.execute_calls == 1
    assert len(fake_redis.read_keys) == 50
    assert all(str(address) not in key for key in fake_redis.read_keys)


async def test_exact_destination_history_does_not_read_when_preset_off(
    fake_redis, monkeypatch
):
    _set_preset(monkeypatch, "standard")
    with pytest.raises(RuntimeError, match="Forensic flow history is disabled"):
        await TrafficDestinationsAggregator().read_destination_volume(
            "02:00:00:00:00:09", ip_address("192.0.2.10"), hours=1
        )
    assert not fake_redis.read_keys


def test_forensic_retention_clamped_to_90d_via_pydantic():
    with pytest.raises(ValidationError):
        MonitoringConfig(TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS=180)


def test_preset_invalid_value_rejected():
    with pytest.raises(ValidationError):
        MonitoringConfig(TRAFFIC_ACCT_PRESET="paranoid")


def test_effective_aggregate_ttl_seconds_by_preset(monkeypatch):
    _set_preset(monkeypatch, "tightened")
    from api.core.config import get_config

    mon = get_config().monitoring
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_TIGHTENED_HOURS", 12, raising=False)
    assert mon.effective_aggregate_ttl_seconds() == 12 * 3600

    monkeypatch.setattr(mon, "TRAFFIC_ACCT_PRESET", "standard", raising=False)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_RETENTION_HOURS", 72, raising=False)
    assert mon.effective_aggregate_ttl_seconds() == 72 * 3600


def test_effective_flow_ttl_has_bucket_margin(monkeypatch):
    _set_preset(monkeypatch, "forensic", days=30)
    from api.core.config import get_config

    mon = get_config().monitoring
    assert mon.effective_flow_ttl_seconds() == 30 * 86400 + 3600


def test_flow_enabled_only_when_per_device_and_forensic(monkeypatch):
    from api.core.config import get_config

    mon = get_config().monitoring
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_PRESET", "forensic", raising=False)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_MODE", "aggregate", raising=False)
    assert mon.flow_enabled is False

    monkeypatch.setattr(mon, "TRAFFIC_ACCT_MODE", "off", raising=False)
    assert mon.flow_enabled is False

    monkeypatch.setattr(mon, "TRAFFIC_ACCT_MODE", "per-device", raising=False)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_PRESET", "standard", raising=False)
    assert mon.flow_enabled is False

    monkeypatch.setattr(mon, "TRAFFIC_ACCT_PRESET", "forensic", raising=False)
    assert mon.flow_enabled is True


@pytest.mark.asyncio
async def test_standard_preset_writes_no_flow_keys(fake_redis, monkeypatch):
    _set_preset(monkeypatch, "standard")
    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = 100, 900, 1
    await collector._flush_deltas(
        {("192.168.1.5", "140.82.121.4"): d}, mode="per-device"
    )

    flow_keys = [k for k in fake_redis.hash if k.startswith("traffic:flow:")]
    assert flow_keys == []


@pytest.mark.asyncio
async def test_forensic_preset_writes_flow_keys_with_hourly_bucket(
    fake_redis, monkeypatch
):
    _set_preset(monkeypatch, "forensic", days=30)
    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = 100, 900, 1
    await collector._flush_deltas(
        {("192.168.1.5", "140.82.121.4"): d}, mode="per-device"
    )

    flow_keys = [k for k in fake_redis.hash if k.startswith("traffic:flow:")]
    assert len(flow_keys) == 1
    fkey = flow_keys[0]
    assert iphash("140.82.121.4") in fkey
    bucket_suffix = fkey.rsplit(":", 1)[-1]
    assert bucket_suffix.isdigit()
    ttl = fake_redis.ttls[fkey]
    assert 30 * 86400 < ttl <= 30 * 86400 + 3600
    hours_key = DatabaseKeys.traffic_flow_hours_key("ip:192.168.1.5")
    assert hours_key in fake_redis.zset
    assert fake_redis.ttls[hours_key] == ttl


@pytest.mark.asyncio
async def test_redis_key_cap_pauses_flow_writes(monkeypatch):
    client = _FakeClient(dbsize=3_000_000)
    monkeypatch.setattr("api.core.database.db", _FakeDB(client), raising=False)
    collector._flow_paused_bucket = None
    _set_preset(monkeypatch, "forensic", days=30, cap=2_000_000)

    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = 100, 900, 1
    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        return_value=None,
    ):
        await collector._flush_deltas(
            {("192.168.1.5", "140.82.121.4"): d}, mode="per-device"
        )

    assert any(k.startswith("traffic:dest:") for k in client.hash)
    assert not any(k.startswith("traffic:flow:") for k in client.hash)
    assert collector._flow_paused_bucket is not None


@pytest.mark.asyncio
async def test_aggregate_mode_writes_anonymous_bucket_only(fake_redis, monkeypatch):
    _set_preset(monkeypatch, "forensic", days=30)
    from api.core.config import get_config

    monkeypatch.setattr(
        get_config().monitoring, "TRAFFIC_ACCT_MODE", "aggregate", raising=False
    )

    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = 100, 900, 1
    await collector._flush_deltas(
        {("192.168.1.5", "140.82.121.4"): d}, mode="aggregate"
    )

    agg_id = DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
    dest_key = DatabaseKeys.traffic_dest_key(agg_id, iphash("140.82.121.4"))
    assert dest_key in fake_redis.hash
    assert not any(k.startswith("traffic:dest:ip:") for k in fake_redis.hash)
    assert fake_redis.hash[dest_key].get("mac", "") == ""
    assert not any(k.startswith("traffic:flow:") for k in fake_redis.hash)


@pytest.mark.asyncio
async def test_aggregate_mode_skips_dhcp_resolution(fake_redis, monkeypatch):
    from api.core.config import get_config

    async def _boom(*_a, **_k):
        raise AssertionError("_resolve_device_id must not run in aggregate mode")

    monkeypatch.setattr(collector, "_resolve_device_id", _boom, raising=False)
    monkeypatch.setattr(
        get_config().monitoring, "TRAFFIC_ACCT_MODE", "aggregate", raising=False
    )
    d = _Delta()
    d.bytes_out = 50
    await collector._flush_deltas(
        {("192.168.1.5", "140.82.121.4"): d}, mode="aggregate"
    )
    agg_id = DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
    assert DatabaseKeys.traffic_dest_key(agg_id, iphash("140.82.121.4")) in (
        fake_redis.hash
    )


def test_mode_supersedes_enabled_flag():
    cfg = MonitoringConfig(TRAFFIC_ACCT_MODE="off", TRAFFIC_ACCT_ENABLED=True)
    assert cfg.TRAFFIC_ACCT_ENABLED is False
    assert MonitoringConfig(TRAFFIC_ACCT_MODE="aggregate").TRAFFIC_ACCT_ENABLED is True
    assert MonitoringConfig(TRAFFIC_ACCT_MODE="per-device").TRAFFIC_ACCT_ENABLED is True


def test_mode_invalid_value_rejected():
    with pytest.raises(ValidationError):
        MonitoringConfig(TRAFFIC_ACCT_MODE="everything")


@pytest.mark.asyncio
async def test_dsar_resolve_subject_picks_up_flow_keys(monkeypatch):
    from api.core.database_keys import DatabaseKeys
    from api.infrastructure.gdpr import dsar as dsar_mod

    mac = "aa:bb:cc:dd:ee:ff"
    mac_key = mac.lower()

    anchor = DatabaseKeys.device_info_key(mac)
    flow_keys = {
        anchor,
        f"traffic:flow:{mac_key}:abc123:472000",
        f"traffic:flow:index:{mac_key}:472000",
        f"traffic:flow:hours:{mac_key}",
    }

    class _ScanClient:
        def __init__(self, keys):
            self.keys = keys

        async def scan_iter(self, match=None, count=256):
            pattern_prefix = (match or "").rstrip("*")
            for k in self.keys:
                if k.startswith(pattern_prefix):
                    yield k

    class _DB:
        def __init__(self):
            self.redis_backend = type("RB", (), {"client": _ScanClient(flow_keys)})()

        async def get(self, key):
            return None

        async def exists(self, key):
            return key in flow_keys

        async def _should_attempt_redis(self):
            return True

        async def scan(self, cursor, match=None, count=200):
            pattern_prefix = (match or "").rstrip("*")
            matched = [k for k in flow_keys if k.startswith(pattern_prefix)]
            return 0, matched

    monkeypatch.setattr(dsar_mod, "db", _DB(), raising=False)

    subj = await dsar_mod.resolve_subject(mac=mac)
    assert any(
        k.startswith(f"traffic:flow:{mac_key}:") and "index" not in k for k in subj.keys
    )
    assert any(k.startswith(f"traffic:flow:index:{mac_key}:") for k in subj.keys)
    assert f"traffic:flow:hours:{mac_key}" in subj.keys
