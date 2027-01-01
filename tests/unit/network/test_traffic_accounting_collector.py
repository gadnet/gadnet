from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from redis.asyncio import Redis
from redis.asyncio.connection import Connection
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import WatchError

from api.core.config import MonitoringConfig
from api.core.database_keys import DatabaseKeys
from api.network.traffic_accounting._crypto import decrypt_ip, iphash
from api.network.traffic_accounting.collector import (
    _FLUSH_CHUNK,
    _Delta,
    _TrafficAccountingCollector,
)
from api.network.traffic_accounting.collector import (
    traffic_accounting_collector as collector,
)


class _FakePipe:
    def __init__(self, client):
        self._client = client
        self._watched = False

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

    def expire(self, key, ttl):
        self._client.ttls[key] = ttl

    def zincrby(self, key, amount, member):
        z = self._client.zset.setdefault(key, {})
        z[member] = z.get(member, 0) + amount

    def set(self, key, value, nx=False):
        if nx and key in self._client.kv:
            return
        self._client.kv[key] = value

    async def execute(self):
        self._client.execute_calls += 1


class _FakeClient:
    def __init__(self):
        self.hash: dict[str, dict] = {}
        self.zset: dict[str, dict] = {}
        self.ttls: dict[str, int] = {}
        self.kv: dict[str, str] = {}
        self.execute_calls = 0
        self.transactions: list[bool] = []

    def pipeline(self, transaction=False):
        self.transactions.append(transaction)
        return _FakePipe(self)


class _FakeDB:
    def __init__(self, client):
        self.redis_backend = type("RB", (), {"client": client})()

    async def _should_attempt_redis(self):
        return True

    async def get(self, key):
        return None


ROUTER_LAN = "192.168.1.1"
ROUTER_WAN = "203.0.113.2"


@pytest.fixture
def fake_redis(monkeypatch):
    client = _FakeClient()
    monkeypatch.setattr("api.core.database.db", _FakeDB(client), raising=False)
    monkeypatch.setattr(
        "api.network.traffic_accounting.collector.own_addresses",
        lambda: frozenset({ROUTER_LAN, ROUTER_WAN}),
    )
    return client


def _dest_hashes(client):
    return {k: v for k, v in client.hash.items() if ":ts:" not in k and ":hr:" not in k}


def _series(client, device_id):
    prefix = DatabaseKeys.TRAFFIC_DEST_PREFIX + device_id + ":ts:"
    return {k: v for k, v in client.hash.items() if k.startswith(prefix)}


@pytest.fixture
def live_collector(monkeypatch):
    monitoring = MonitoringConfig(TRAFFIC_ACCT_MODE="per-device")
    local = _TrafficAccountingCollector()
    monkeypatch.setattr(local, "_mode", lambda: monitoring.TRAFFIC_ACCT_MODE)
    monkeypatch.setattr(
        local, "_mode_revision", lambda: monitoring.traffic_acct_mode_revision
    )
    monkeypatch.setattr(local, "_flow_enabled", lambda: False)
    return local, monitoring


@pytest.mark.asyncio
@pytest.mark.parametrize(("pool_size", "limit"), [(4, 1), (50, 8)])
async def test_source_resolution_caps_concurrent_reads(
    live_collector, monkeypatch, pool_size, limit
):
    from api.core.config import get_config

    local, monitoring = live_collector
    monkeypatch.setattr(get_config().database, "REDIS_MAX_CONNECTIONS", pool_size)
    active = peak = 0
    mac = "aa:bb:cc:dd:ee:ff"

    async def resolve(_ip):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            await asyncio.sleep(0)
            return mac
        finally:
            active -= 1

    monkeypatch.setattr(local, "_resolve_device_id", resolve)
    sources = [f"192.168.1.{i}" for i in range(20, 40)]
    assert await local._resolve_sources(
        sources, monitoring.traffic_acct_mode_revision
    ) == dict.fromkeys(sources, mac)
    assert peak == limit


@pytest.mark.asyncio
async def test_mode_change_during_device_resolution_skips_writes(
    fake_redis, live_collector, monkeypatch
):
    local, monitoring = live_collector

    async def resolve(_ip):
        monitoring.apply_traffic_acct_mode("aggregate")
        return "aa:bb:cc:dd:ee:ff"

    monkeypatch.setattr(local, "_resolve_device_id", resolve)
    await local._flush_deltas(
        {("192.168.1.5", "1.1.1.1"): _delta(80, 20)}, mode="per-device"
    )
    assert fake_redis.execute_calls == 0
    assert fake_redis.hash == {}


@pytest.mark.asyncio
async def test_novelty_uses_attribution_only_from_current_poll(
    fake_redis, live_collector, monkeypatch
):
    from api.detection.destination_novelty import destination_novelty_tracker

    local, _ = live_collector
    ip = "192.168.1.5"
    previous_mac = "aa:bb:cc:dd:ee:ff"
    current_mac = "aa:bb:cc:dd:ee:01"
    deltas = {(ip, "1.1.1.1"): _delta(80, 20)}
    monkeypatch.setattr(local, "_restore_checked", True)
    monkeypatch.setattr(local, "_run_conntrack", AsyncMock(return_value="snapshot"))
    monkeypatch.setattr(local, "_publish_accounting_state", AsyncMock())
    monkeypatch.setattr(local, "_volumetric_signal_enabled", lambda: False)
    monkeypatch.setattr(local, "_device_events_enabled", lambda: False)
    monkeypatch.setattr(local, "_novelty_enabled", lambda: True)
    monkeypatch.setattr(local, "_novelty_candidates", [SimpleNamespace(src=ip)])
    monkeypatch.setattr(
        local, "_parse_and_compute", AsyncMock(side_effect=[deltas, {}, deltas])
    )
    resolve = AsyncMock(side_effect=[previous_mac, current_mac, None])
    observe = AsyncMock(return_value=[])
    monkeypatch.setattr(local, "_resolve_device_id", resolve)
    monkeypatch.setattr(destination_novelty_tracker, "observe", observe)

    for _ in range(3):
        await local.poll_once()

    assert resolve.await_count == 3
    assert [call.args[1] for call in observe.await_args_list] == [
        {ip: previous_mac},
        {ip: current_mac},
        {ip: f"ip:{ip}"},
    ]


@pytest.mark.asyncio
async def test_mode_change_after_first_redis_chunk_stops_later_chunks(
    fake_redis, live_collector, monkeypatch
):
    from api.network.traffic_accounting import collector as collector_module

    local, monitoring = live_collector
    monkeypatch.setattr(collector_module, "_FLUSH_CHUNK", 1)
    monkeypatch.setattr(local, "_resolve_device_id", AsyncMock(return_value=None))
    execute = _FakePipe.execute

    async def execute_and_disable(pipe):
        await execute(pipe)
        monitoring.apply_traffic_acct_mode("off")

    monkeypatch.setattr(_FakePipe, "execute", execute_and_disable)
    await local._flush_deltas(
        {
            ("192.168.1.5", "1.1.1.1"): _delta(80, 20),
            ("192.168.1.5", "2.2.2.2"): _delta(40, 10),
        },
        mode="per-device",
    )
    assert fake_redis.execute_calls == 1
    assert fake_redis.transactions == [True]
    assert len(_dest_hashes(fake_redis)) == 1
    [(key, values)] = _series(fake_redis, "ip:192.168.1.5").items()
    assert values == {"internet_out": 80, "internet_in": 20, "internet_conn": 1}
    assert fake_redis.ttls[key] > 0


@pytest.mark.asyncio
async def test_mode_change_during_watch_skips_transaction(
    fake_redis, live_collector, monkeypatch
):
    local, monitoring = live_collector

    async def switch_mode(pipe, _key):
        monitoring.apply_traffic_acct_mode("off")

    monkeypatch.setattr(_FakePipe, "watch", switch_mode)
    await local._flush_deltas(
        {("192.168.1.5", "1.1.1.1"): _delta(80, 20)}, mode="per-device"
    )

    assert fake_redis.execute_calls == 0
    assert fake_redis.hash == {}


@pytest.mark.asyncio
async def test_lost_exec_reply_does_not_replay_increments(live_collector, monkeypatch):
    local, _ = live_collector
    connection = Mock(spec=Connection, db=0, retry=Retry(NoBackoff(), 2))
    connection.send_command = AsyncMock()
    connection.disconnect = AsyncMock()
    replies: list[bytes | Exception] = []

    def pack_commands(commands):
        commands = list(commands)
        assert commands[0] == ("MULTI",)
        assert commands[-1] == ("EXEC",)
        replies.extend([b"OK", *([b"QUEUED"] * (len(commands) - 2))])
        replies.append(RedisConnectionError("Lost EXEC reply"))
        return [b"transaction"]

    async def read_response(**_options):
        reply = replies.pop(0) if replies else b"OK"
        if isinstance(reply, Exception):
            raise reply
        return reply

    connection.pack_commands.side_effect = pack_commands
    connection.send_packed_command = AsyncMock()
    connection.read_response = AsyncMock(side_effect=read_response)
    async with Redis() as client:
        pool = client.connection_pool
        release = AsyncMock()
        monkeypatch.setattr(pool, "get_connection", AsyncMock(return_value=connection))
        monkeypatch.setattr(pool, "release", release)
        monkeypatch.setattr("api.core.database.db", _FakeDB(client))
        monkeypatch.setattr(local, "_resolve_device_id", AsyncMock(return_value=None))
        with pytest.raises(WatchError, match="ConnectionError"):
            await local._flush_deltas(
                {("192.168.1.5", "1.1.1.1"): _delta(80, 20)}, mode="per-device"
            )

        connection.send_command.assert_any_await(
            "WATCH", DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY
        )
        connection.send_packed_command.assert_awaited_once()
        release.assert_awaited_once_with(connection)


@pytest.mark.asyncio
async def test_poll_stops_after_failed_redis_chunk(
    fake_redis, live_collector, monkeypatch
):
    from api.network.traffic_accounting import collector as collector_module

    local, _ = live_collector
    monkeypatch.setattr(collector_module, "_FLUSH_CHUNK", 1)
    monkeypatch.setattr(local, "_restore_checked", True)
    monkeypatch.setattr(local, "_run_conntrack", AsyncMock(return_value="snapshot"))
    monkeypatch.setattr(local, "_publish_accounting_state", AsyncMock())
    monkeypatch.setattr(local, "_resolve_device_id", AsyncMock(return_value=None))
    monkeypatch.setattr(
        local,
        "_parse_and_compute",
        AsyncMock(
            return_value={
                ("192.168.1.5", "1.1.1.1"): _delta(80, 20),
                ("192.168.1.5", "2.2.2.2"): _delta(40, 10),
            }
        ),
    )
    execute = AsyncMock(side_effect=ConnectionError("Redis unavailable"))
    monkeypatch.setattr(_FakePipe, "execute", execute)

    await local.poll_once()

    execute.assert_awaited_once()
    assert fake_redis.transactions == [True]
    assert local._flush_failures == 1


@pytest.mark.asyncio
async def test_poll_reseeds_counters_after_off_on_between_ticks(
    live_collector, monkeypatch
):
    from api.network.traffic_accounting.parser import ConntrackFlow

    local, monitoring = live_collector
    monkeypatch.setattr(local, "_restore_checked", True)
    monkeypatch.setattr(local, "_publish_accounting_state", AsyncMock())
    monkeypatch.setattr(local, "_volumetric_signal_enabled", lambda: False)
    monkeypatch.setattr(local, "_device_events_enabled", lambda: False)
    monkeypatch.setattr(local, "_novelty_enabled", lambda: False)
    monkeypatch.setattr(
        local, "_run_conntrack", AsyncMock(side_effect=["100", "900", "910"])
    )
    flush = AsyncMock()
    monkeypatch.setattr(local, "_flush_deltas", flush)

    async def compute(raw):
        return local._compute_deltas(
            [
                ConntrackFlow(
                    family="ipv4",
                    protocol="tcp",
                    orig_src="192.168.1.5",
                    orig_dst="1.1.1.1",
                    orig_sport=1000,
                    orig_dport=443,
                    orig_bytes=int(raw),
                    reply_bytes=0,
                )
            ]
        )

    monkeypatch.setattr(local, "_parse_and_compute", compute)
    await local.poll_once()
    monitoring.apply_traffic_acct_mode("off")
    monitoring.apply_traffic_acct_mode("per-device")
    await local.poll_once()
    flush.assert_not_awaited()
    await local.poll_once()
    flush.assert_awaited_once()
    assert flush.await_args.args[0][("192.168.1.5", "1.1.1.1")].bytes_out == 10


@pytest.mark.asyncio
async def test_flush_hashes_destination_and_encrypts_ip(fake_redis):
    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = 100, 900, 1
    await collector._flush_deltas(
        {("192.168.1.5", "140.82.121.4"): d}, mode="per-device"
    )

    dests = _dest_hashes(fake_redis)
    assert len(dests) == 1
    hkey = next(iter(dests))
    assert "140.82.121.4" not in hkey
    assert iphash("140.82.121.4") in hkey
    h = fake_redis.hash[hkey]
    assert int(h["bytes_out"]) == 100
    assert int(h["bytes_in"]) == 900
    assert int(h["conn_count"]) == 1
    assert decrypt_ip(h["ip_enc"]) == "140.82.121.4"
    ikey = DatabaseKeys.traffic_dest_index_key("ip:192.168.1.5")
    assert iphash("140.82.121.4") in fake_redis.zset[ikey]
    assert "140.82.121.4" not in fake_redis.zset[ikey]
    assert fake_redis.ttls[hkey] > 0
    assert fake_redis.ttls[ikey] > 0


@pytest.mark.asyncio
async def test_flush_chunks_large_delta_set(fake_redis):
    deltas = {}
    for i in range(_FLUSH_CHUNK + 5):
        d = _Delta()
        d.bytes_out, d.bytes_in, d.new_conn = 1, 1, 1
        deltas[("192.168.1.5", f"10.0.{i // 256}.{i % 256}")] = d
    await collector._flush_deltas(deltas, mode="per-device")
    assert fake_redis.execute_calls >= 2


def _delta(out, inn, conn=1):
    d = _Delta()
    d.bytes_out, d.bytes_in, d.new_conn = out, inn, conn
    return d


@pytest.mark.asyncio
async def test_each_destination_carries_its_class(fake_redis):
    await collector._flush_deltas(
        {
            ("192.168.1.5", "140.82.121.4"): _delta(10, 20),
            ("192.168.1.5", "192.168.1.9"): _delta(1, 2),
            ("192.168.1.5", ROUTER_LAN): _delta(3, 4),
        },
        mode="per-device",
    )
    by_ip = {
        decrypt_ip(h["ip_enc"]): h["cls"] for h in _dest_hashes(fake_redis).values()
    }
    assert by_ip == {
        "140.82.121.4": "internet",
        "192.168.1.9": "local",
        ROUTER_LAN: "router",
    }


@pytest.mark.asyncio
async def test_series_bucket_holds_period_bytes_per_class(fake_redis):
    await collector._flush_deltas(
        {
            ("192.168.1.5", "140.82.121.4"): _delta(10, 20),
            ("192.168.1.5", "1.1.1.1"): _delta(5, 5, conn=0),
            ("192.168.1.5", ROUTER_LAN): _delta(3, 4),
        },
        mode="per-device",
    )
    series = _series(fake_redis, "ip:192.168.1.5")
    assert len(series) == 1
    skey, fields = next(iter(series.items()))
    assert fields == {
        "internet_out": 15,
        "internet_in": 25,
        "internet_conn": 1,
        "router_out": 3,
        "router_in": 4,
        "router_conn": 1,
    }
    assert fake_redis.ttls[skey] > collector._retention_seconds()
    assert DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY in fake_redis.kv
    first = fake_redis.kv[DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY]
    await collector._flush_deltas(
        {("192.168.1.5", "1.1.1.1"): _delta(1, 1, conn=0)}, mode="per-device"
    )
    assert fake_redis.kv[DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY] == first


@pytest.mark.asyncio
async def test_reply_marker_only_records_attributed_internet_responses(
    fake_redis, monkeypatch
):
    observed, sent_only, local_only = (
        "aa:bb:cc:dd:ee:01",
        "aa:bb:cc:dd:ee:02",
        "aa:bb:cc:dd:ee:03",
    )
    sources = {
        "192.168.1.5": observed,
        "192.168.1.6": sent_only,
        "192.168.1.7": local_only,
    }

    async def resolve(_sources, _revision):
        return sources

    monkeypatch.setattr(collector, "_resolve_sources", resolve)
    monkeypatch.setattr(collector, "_mode_epoch", lambda: "test-epoch")
    deltas = {
        ("192.168.1.5", "1.1.1.1"): _delta(2, 4),
        ("192.168.1.6", "1.1.1.1"): _delta(2, 0),
        ("192.168.1.7", ROUTER_LAN): _delta(2, 4),
    }
    await collector._flush_deltas(deltas, mode="per-device")
    key, entry = next(iter(_series(fake_redis, observed).items()))
    assert entry["internet_reply_at"].startswith("test-epoch|")
    assert entry["internet_in"] == 4 and key in fake_redis.ttls
    for device in (sent_only, local_only):
        assert all(
            "internet_reply_at" not in row
            for row in _series(fake_redis, device).values()
        )
    await collector._flush_deltas(deltas, mode="aggregate")
    anonymous = _series(fake_redis, DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID)
    assert anonymous and all(
        "internet_reply_at" not in row for row in anonymous.values()
    )


@pytest.mark.asyncio
async def test_router_own_traffic_is_its_own_source(fake_redis, monkeypatch):

    async def _never(_ip):
        raise AssertionError("the router's own address must not be resolved")

    monkeypatch.setattr(collector, "_resolve_device_id", _never)
    await collector._flush_deltas(
        {(ROUTER_WAN, "1.1.1.1"): _delta(500, 700)}, mode="per-device"
    )
    router = DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID
    assert DatabaseKeys.traffic_dest_index_key(router) in fake_redis.zset
    assert _series(fake_redis, router)
    assert not any("ip:" + ROUTER_WAN in k for k in fake_redis.hash)


@pytest.mark.asyncio
async def test_router_traffic_stays_apart_in_aggregate_mode(fake_redis):
    await collector._flush_deltas(
        {
            (ROUTER_WAN, "1.1.1.1"): _delta(5, 5),
            ("192.168.1.5", "1.1.1.1"): _delta(7, 7),
        },
        mode="aggregate",
    )
    assert _series(fake_redis, DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID)
    agg = _series(fake_redis, DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID)
    assert next(iter(agg.values()))["internet_out"] == 7
