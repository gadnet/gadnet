from __future__ import annotations

import json

import pytest

from api.core.database_keys import DatabaseKeys
from api.network.traffic_accounting._crypto import encrypt_ip, iphash
from api.network.traffic_accounting.aggregator import (
    _PRUNE_ORPHAN_DESTINATIONS,
    TrafficDestinationsAggregator,
)

_MAC = "aa:bb:cc:dd:ee:ff"


class _FakePipe:

    def __init__(self, client):
        self._client = client
        self._ops: list[tuple] = []

    def hgetall(self, key):
        self._ops.append(("hgetall", key))
        return self

    def zrevrange(self, key, start, stop, withscores=False):
        self._ops.append(("zrevrange", key, start, stop, withscores))
        return self

    def zcard(self, key):
        self._ops.append(("zcard", key))
        return self

    def eval(self, script, num_keys, index, *keys_and_tags):
        assert script == _PRUNE_ORPHAN_DESTINATIONS
        targets = num_keys - 1
        self._ops.append(
            ("prune", index, keys_and_tags[:targets], keys_and_tags[targets:])
        )
        return self

    async def execute(self):
        self._client.batches.append(self._ops.copy())
        res = []
        for op in self._ops:
            if op[0] == "prune":
                zs = self._client.zset.get(op[1], {})
                res.append(
                    sum(
                        1
                        for key, tag in zip(op[2], op[3], strict=True)
                        if key not in self._client.hash
                        and zs.pop(tag, None) is not None
                    )
                )
            elif op[0] == "zcard":
                res.append(await self._client.zcard(op[1]))
            elif op[0] == "hgetall":
                res.append(self._client.hash.get(op[1], {}))
            else:
                _, key, start, stop, withscores = op
                res.append(
                    await self._client.zrevrange(
                        key, start, stop, withscores=withscores
                    )
                )
        self._ops.clear()
        return res


class _FakeClient:
    def __init__(self):
        self.hash: dict[str, dict] = {}
        self.zset: dict[str, dict[str, float]] = {}
        self.lists: dict[str, list[str]] = {}
        self.kv: dict[str, str] = {}
        self.batches: list[list[tuple]] = []

    async def get(self, key):
        return self.kv.get(key)

    async def zrevrange(self, key, start, stop, withscores=False):
        members = sorted(
            self.zset.get(key, {}).items(), key=lambda kv: kv[1], reverse=True
        )
        end = None if stop < 0 else stop + 1
        sliced = members[start:end]
        if withscores:
            return [(m, s) for m, s in sliced]
        return [m for m, _ in sliced]

    async def zrangebyscore(self, key, low, high):
        return [
            member
            for member, score in sorted(
                self.zset.get(key, {}).items(), key=lambda item: item[1]
            )
            if low <= score <= high
        ]

    async def zcard(self, key):
        return len(self.zset.get(key, {}))

    async def lrange(self, key, start, stop):
        end = None if stop < 0 else stop + 1
        return self.lists.get(key, [])[start:end]

    def pipeline(self, transaction=False):
        return _FakePipe(self)

    async def scan_iter(self, match=None, count=None):
        prefix = (match or "*").rstrip("*")
        for k in list(self.zset.keys()):
            if k.startswith(prefix):
                yield k


class _FakeDB:
    def __init__(self, client):
        self.redis_backend = type("RB", (), {"client": client})()

    async def _should_attempt_redis(self):
        return True


@pytest.fixture
def fake_redis(monkeypatch):
    client = _FakeClient()
    fake_db = _FakeDB(client)
    monkeypatch.setattr("api.core.database.db", fake_db, raising=False)
    import api.network.geoip_service as geo

    monkeypatch.setattr(
        geo.geoip_service,
        "lookup_country",
        lambda ip, **kwargs: {"country_code": "US", "country_name": "United States"},
        raising=False,
    )
    return client


def _seed_dest(client, dst_ip, bytes_out, bytes_in, conn=1, device_id=_MAC):
    tag = iphash(dst_ip)
    hkey = DatabaseKeys.traffic_dest_key(device_id, tag)
    client.hash[hkey] = {
        "bytes_out": str(bytes_out),
        "bytes_in": str(bytes_in),
        "conn_count": str(conn),
        "first_seen": "2026-05-29T10:00:00+00:00",
        "last_seen": "2026-05-29T11:00:00+00:00",
        "ip_enc": encrypt_ip(dst_ip),
        "mac": device_id if not device_id.startswith("ip:") else "",
    }
    ikey = DatabaseKeys.traffic_dest_index_key(device_id)
    client.zset.setdefault(ikey, {})[tag] = bytes_out + bytes_in


@pytest.mark.asyncio
async def test_top_n_ordering_and_summary(fake_redis):
    _seed_dest(fake_redis, "1.1.1.1", 100, 900)
    _seed_dest(fake_redis, "2.2.2.2", 50, 50)
    agg = TrafficDestinationsAggregator()

    result = await agg.aggregate_for_device(_MAC, limit=10, direction="both")

    assert result["device_id"] == _MAC
    assert result["count"] == 2
    assert result["items"][0]["ip"] == "1.1.1.1"
    assert result["items"][1]["ip"] == "2.2.2.2"
    summary = result["summary"]
    assert summary["total_bytes_out"] == 150
    assert summary["total_bytes_in"] == 950
    assert summary["unique_destinations"] == 2
    assert summary["total_connections"] == 2


@pytest.mark.asyncio
async def test_geoip_enrichment(fake_redis):
    _seed_dest(fake_redis, "1.1.1.1", 100, 900)
    agg = TrafficDestinationsAggregator()
    result = await agg.aggregate_for_device(_MAC, limit=10, direction="both")
    assert result["items"][0]["country_code"] == "US"
    assert result["items"][0]["country_name"] == "United States"


@pytest.mark.asyncio
async def test_registered_country_provenance_is_preserved(fake_redis, monkeypatch):
    from api.admin.routes.traffic_destinations import TrafficDestinationItem
    from api.network.geoip_service import geoip_service

    def lookup(ip, *, include_registered=False):
        assert ip == "172.64.155.209" and include_registered
        return {
            "country_code": "US",
            "country_name": "United States",
            "country_source": "registered",
        }

    monkeypatch.setattr(geoip_service, "lookup_country", lookup)
    _seed_dest(fake_redis, "172.64.155.209", 100, 900)
    result = await TrafficDestinationsAggregator().aggregate_for_device(
        _MAC, limit=10, direction="both"
    )
    item = TrafficDestinationItem.model_validate(result["items"][0])
    assert item.country_source == "registered"


@pytest.mark.asyncio
async def test_sni_domain_enrichment(fake_redis):
    _seed_dest(fake_redis, "140.82.121.4", 100, 900)
    fake_redis.lists["sni:observations:recent"] = [
        json.dumps({"dst_ip": "140.82.121.4", "sni": "github.com", "src_ip": "x"})
    ]
    agg = TrafficDestinationsAggregator()
    result = await agg.aggregate_for_device(_MAC, limit=10, direction="both")
    assert result["items"][0]["domain"] == "github.com"


@pytest.mark.asyncio
async def test_direction_filter_reranks(fake_redis):
    _seed_dest(fake_redis, "1.1.1.1", 10, 5000)
    _seed_dest(fake_redis, "2.2.2.2", 5000, 10)
    agg = TrafficDestinationsAggregator()

    up = await agg.aggregate_for_device(_MAC, limit=10, direction="upload")
    assert up["items"][0]["ip"] == "2.2.2.2"

    down = await agg.aggregate_for_device(_MAC, limit=10, direction="download")
    assert down["items"][0]["ip"] == "1.1.1.1"


@pytest.mark.asyncio
async def test_empty_device_returns_zeroed_summary(fake_redis):
    agg = TrafficDestinationsAggregator()
    result = await agg.aggregate_for_device("ip:10.0.0.9", limit=10, direction="both")
    assert result["count"] == 0
    assert result["items"] == []
    assert result["summary"]["total_bytes_out"] == 0


@pytest.mark.asyncio
async def test_aggregate_all_merges_devices_and_top_talker(fake_redis):
    other = "11:22:33:44:55:66"
    _seed_dest(fake_redis, "1.1.1.1", 100, 900, device_id=_MAC)
    _seed_dest(fake_redis, "1.1.1.1", 50, 50, device_id=other)
    _seed_dest(fake_redis, "2.2.2.2", 5000, 5000, device_id=other)

    agg = TrafficDestinationsAggregator()
    result = await agg.aggregate_all(limit=10, direction="both")

    assert result["device_id"] == "all"
    by_ip = {it["ip"]: it for it in result["items"]}
    assert by_ip["1.1.1.1"]["bytes_out"] == 150
    assert by_ip["1.1.1.1"]["bytes_in"] == 950
    assert all(it["ip"] in {"1.1.1.1", "2.2.2.2"} for it in result["items"])
    assert result["summary"]["top_talker"]["device_id"] == other


@pytest.mark.asyncio
async def test_cross_device_enriches_only_ranked_destinations(fake_redis, monkeypatch):
    _seed_dest(fake_redis, "1.1.1.1", 10, 200, device_id=_MAC)
    _seed_dest(fake_redis, "2.2.2.2", 30, 50, device_id=_MAC)
    agg = TrafficDestinationsAggregator()
    enriched = []

    def enrich(ip, sni_map):
        enriched.append(ip)
        return sni_map.get(ip), {"country_code": "XX", "country_name": "Test"}

    monkeypatch.setattr(agg, "_enrich", enrich)
    result = await agg.aggregate_all(limit=1, direction="upload")

    assert enriched == ["2.2.2.2"]
    assert [row["ip"] for row in result["items"]] == enriched
    assert result["summary"]["total_bytes_out"] == 40
    assert result["summary"]["unique_destinations"] == 2


@pytest.mark.asyncio
async def test_destination_ip_never_in_key_or_member(fake_redis):
    _seed_dest(fake_redis, "203.0.113.7", 10, 20)
    for key in list(fake_redis.hash.keys()):
        assert "203.0.113.7" not in key
    for members in fake_redis.zset.values():
        assert "203.0.113.7" not in members


@pytest.mark.asyncio
async def test_summary_totals_cover_every_destination_not_just_the_top_n(fake_redis):
    for i in range(12):
        _seed_dest(fake_redis, f"10.9.0.{i + 1}", 10 * (i + 1), 100, conn=2)
    agg = TrafficDestinationsAggregator()

    result = await agg.aggregate_for_device(_MAC, limit=5, direction="both")

    assert result["count"] == 5
    s = result["summary"]
    assert s["total_bytes_out"] == sum(10 * (i + 1) for i in range(12))
    assert s["total_bytes_in"] == 1200
    assert s["total_connections"] == 24
    assert s["unique_destinations"] == 12


@pytest.mark.asyncio
async def test_all_devices_totals_and_top_talker_ignore_the_list_length(fake_redis):
    many = "11:22:33:44:55:66"
    for i in range(20):
        _seed_dest(fake_redis, f"10.8.0.{i + 1}", 50, 50, device_id=many)
    _seed_dest(fake_redis, "1.1.1.1", 700, 800, device_id=_MAC)
    agg = TrafficDestinationsAggregator()

    result = await agg.aggregate_all(limit=5, direction="both")

    s = result["summary"]
    assert s["total_bytes_out"] == 20 * 50 + 700
    assert s["total_bytes_in"] == 20 * 50 + 800
    assert s["unique_destinations"] == 21
    assert s["top_talker"] == {"device_id": many, "total_bytes": 2000}


@pytest.mark.asyncio
async def test_orphaned_index_members_are_not_counted_and_are_pruned(fake_redis):
    _seed_dest(fake_redis, "1.1.1.1", 100, 100)
    _seed_dest(fake_redis, "2.2.2.2", 300, 300)
    expired = DatabaseKeys.traffic_dest_key(_MAC, iphash("2.2.2.2"))
    del fake_redis.hash[expired]
    agg = TrafficDestinationsAggregator()

    result = await agg.aggregate_for_device(_MAC, limit=10, direction="both")

    assert [it["ip"] for it in result["items"]] == ["1.1.1.1"]
    assert result["summary"]["unique_destinations"] == 1
    assert result["summary"]["total_bytes_out"] == 100
    ikey = DatabaseKeys.traffic_dest_index_key(_MAC)
    assert set(fake_redis.zset[ikey]) == {iphash("1.1.1.1")}


@pytest.mark.asyncio
async def test_orphan_pruning_preserves_destination_recreated_after_read(
    fake_redis, monkeypatch
):
    ip = "1.1.1.1"
    tag = iphash(ip)
    key = DatabaseKeys.traffic_dest_key(_MAC, tag)
    index = DatabaseKeys.traffic_dest_index_key(_MAC)
    fake_redis.zset[index] = {tag: 100}
    execute = _FakePipe.execute

    async def recreate_before_prune(pipe):
        if any(op[0] == "prune" for op in pipe._ops):
            _seed_dest(fake_redis, ip, 200, 100)
        return await execute(pipe)

    monkeypatch.setattr(_FakePipe, "execute", recreate_before_prune)
    agg = TrafficDestinationsAggregator()
    await agg.aggregate_for_device(_MAC, limit=10, direction="both")

    assert key in fake_redis.hash
    assert fake_redis.zset[index][tag] == 300


from datetime import UTC, datetime, timedelta  # noqa: E402

NOW = datetime(2026, 9, 29, 12, 7, tzinfo=UTC)
BUCKET = 900


@pytest.fixture
def router_addrs(monkeypatch):
    monkeypatch.setattr(
        "api.network.traffic_accounting.classify.own_addresses",
        lambda: frozenset({"192.168.1.1"}),
    )


def _bucket(ago):
    return int((NOW - ago).timestamp()) // BUCKET


def _seed_series(client, device_id, ago, **fields):
    key = DatabaseKeys.traffic_series_key(device_id, _bucket(ago))
    h = client.hash.setdefault(key, {})
    for k, v in fields.items():
        h[k] = str(int(h.get(k, 0)) + v)


def _seed_dest_at(client, dst_ip, out, inn, *, last_seen, cls=None, device_id=_MAC):
    _seed_dest(client, dst_ip, out, inn, device_id=device_id)
    h = client.hash[DatabaseKeys.traffic_dest_key(device_id, iphash(dst_ip))]
    h["last_seen"] = last_seen.isoformat()
    h["first_seen"] = (last_seen - timedelta(days=5)).isoformat()
    if cls:
        h["cls"] = cls


@pytest.mark.asyncio
async def test_volume_only_summary_reads_buckets_without_destination_records(
    fake_redis,
):
    _seed_series(
        fake_redis,
        _MAC,
        timedelta(minutes=10),
        internet_in=42,
        internet_out=9,
        local_out=3,
    )
    _seed_series(fake_redis, _MAC, timedelta(hours=2), internet_in=100)
    _seed_dest_at(fake_redis, "1.1.1.1", 5, 5, last_seen=NOW, cls="internet")

    result = await TrafficDestinationsAggregator().summarize(
        None,
        hours=1,
        classes=("internet",),
        limit=0,
        direction="both",
        now=NOW,
        include_destinations=False,
    )

    assert result["summary"]["total_bytes_in"] == 42
    assert result["summary"]["total_bytes_out"] == 9
    assert result["summary"]["top_talker"] is None
    assert result["items"] == []
    assert result["top_talkers"] == []
    assert [operation for batch in fake_redis.batches for operation in batch] == [
        ("hgetall", DatabaseKeys.traffic_series_key(_MAC, bucket))
        for bucket in range(_bucket(timedelta(hours=1)), _bucket(timedelta()) + 1)
    ]


@pytest.mark.asyncio
async def test_period_totals_count_only_buckets_inside_the_period(
    fake_redis, router_addrs
):
    _seed_series(
        fake_redis,
        _MAC,
        timedelta(minutes=30),
        internet_out=100,
        internet_in=1000,
        internet_conn=3,
    )
    _seed_series(
        fake_redis,
        _MAC,
        timedelta(hours=30),
        internet_out=7,
        internet_in=70,
        internet_conn=1,
    )
    _seed_dest_at(fake_redis, "1.1.1.1", 5, 5, last_seen=NOW, cls="internet")
    agg = TrafficDestinationsAggregator()

    day = await agg.summarize(
        None, hours=24, classes=("internet",), limit=5, direction="both", now=NOW
    )
    three = await agg.summarize(
        None, hours=72, classes=("internet",), limit=5, direction="both", now=NOW
    )

    assert (day["summary"]["total_bytes_out"], day["summary"]["total_bytes_in"]) == (
        100,
        1000,
    )
    assert day["summary"]["total_connections"] == 3
    assert (
        three["summary"]["total_bytes_out"],
        three["summary"]["total_bytes_in"],
    ) == (107, 1070)
    since = datetime.fromisoformat(day["window"]["since"])
    assert timedelta(hours=24) <= NOW - since < timedelta(hours=24, minutes=15)
    assert int(since.timestamp()) % BUCKET == 0
    assert len(day["series"]) == 97
    assert sum(p["bytes_in"] for p in day["series"]) == 1000


@pytest.mark.asyncio
async def test_classes_select_totals_and_list_but_breakdown_shows_all(
    fake_redis, router_addrs
):
    _seed_series(
        fake_redis,
        _MAC,
        timedelta(minutes=5),
        internet_out=10,
        internet_in=20,
        local_out=300,
        local_in=400,
        router_out=5,
        router_in=6,
    )
    _seed_dest_at(fake_redis, "140.82.121.4", 10, 20, last_seen=NOW, cls="internet")
    _seed_dest_at(fake_redis, "192.168.1.9", 300, 400, last_seen=NOW, cls="local")
    _seed_dest_at(fake_redis, "192.168.1.1", 5, 6, last_seen=NOW, cls="router")
    agg = TrafficDestinationsAggregator()

    res = await agg.summarize(
        None, hours=1, classes=("internet",), limit=10, direction="both", now=NOW
    )

    assert res["classes"] == ["internet"]
    assert (res["summary"]["total_bytes_out"], res["summary"]["total_bytes_in"]) == (
        10,
        20,
    )
    assert [it["ip"] for it in res["items"]] == ["140.82.121.4"]
    assert res["items"][0]["class"] == "internet"
    assert res["summary"]["unique_destinations"] == 1
    assert res["by_class"]["local"] == {
        "bytes_out": 300,
        "bytes_in": 400,
        "connections": 0,
    }
    assert res["by_class"]["router"]["bytes_in"] == 6

    both = await agg.summarize(
        None,
        hours=1,
        classes=("internet", "local"),
        limit=10,
        direction="both",
        now=NOW,
    )
    assert both["summary"]["total_bytes_in"] == 420
    assert {it["ip"] for it in both["items"]} == {"140.82.121.4", "192.168.1.9"}


@pytest.mark.asyncio
async def test_household_period_batches_reads_and_skips_repeated_scan_keys(
    fake_redis, router_addrs, monkeypatch
):
    from api.network.traffic_accounting import aggregator as module

    monkeypatch.setattr(module, "_INDEX_SCAN_MAX", 2)
    monkeypatch.setattr(module, "_SUMMARY_INDEX_CHUNK", 1)
    monkeypatch.setattr(module, "_SUMMARY_CHUNK", 2)
    other = "11:22:33:44:55:66"
    first_index = DatabaseKeys.traffic_dest_index_key(_MAC)
    other_index = DatabaseKeys.traffic_dest_index_key(other)

    async def repeated_indexes(**_kwargs):
        yield first_index
        yield first_index.encode()
        yield other_index

    monkeypatch.setattr(fake_redis, "scan_iter", repeated_indexes)
    _seed_series(fake_redis, _MAC, timedelta(minutes=5), internet_out=100)
    _seed_series(fake_redis, other, timedelta(minutes=5), internet_out=300)
    _seed_dest_at(fake_redis, "1.1.1.1", 100, 10, last_seen=NOW, cls="internet")
    _seed_dest_at(
        fake_redis, "1.1.1.1", 200, 20, last_seen=NOW, cls="internet", device_id=other
    )
    _seed_dest_at(
        fake_redis, "8.8.8.8", 100, 100, last_seen=NOW, cls="internet", device_id=other
    )

    result = await TrafficDestinationsAggregator().summarize(
        None, hours=1, classes=("internet",), limit=1, direction="upload", now=NOW
    )

    assert result["summary"]["total_bytes_out"] == 400
    assert result["summary"]["unique_destinations"] == 2
    assert result["summary"]["top_talker"] == {"device_id": other, "total_bytes": 300}
    assert [(item["ip"], item["bytes_out"]) for item in result["items"]] == [
        ("1.1.1.1", 300)
    ]
    assert max(map(len, fake_redis.batches)) == 2
    first_rank = next(
        i for i, ops in enumerate(fake_redis.batches) if ops[0][0] == "zrevrange"
    )
    assert [(ops[0][0], len(ops)) for ops in fake_redis.batches[first_rank:]] == [
        ("zrevrange", 1),
        ("hgetall", 1),
        ("zrevrange", 1),
        ("hgetall", 2),
    ]


@pytest.mark.asyncio
async def test_list_holds_only_destinations_reached_in_the_period(
    fake_redis, router_addrs
):
    _seed_dest_at(
        fake_redis,
        "1.1.1.1",
        10,
        10,
        last_seen=NOW - timedelta(minutes=10),
        cls="internet",
    )
    _seed_dest_at(
        fake_redis,
        "8.8.8.8",
        99,
        99,
        last_seen=NOW - timedelta(hours=5),
        cls="internet",
    )
    agg = TrafficDestinationsAggregator()

    res = await agg.summarize(
        None, hours=1, classes=("internet",), limit=10, direction="both", now=NOW
    )

    assert [it["ip"] for it in res["items"]] == ["1.1.1.1"]
    assert res["summary"]["unique_destinations"] == 1
    assert res["volume_basis"] == "since_first_seen"


@pytest.mark.asyncio
async def test_household_view_leaves_out_router_and_aggregate_buckets(
    fake_redis, router_addrs
):
    router = DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID
    for dev, n in (
        (_MAC, 100),
        (router, 10**9),
        (DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID, 10**9),
    ):
        _seed_series(
            fake_redis, dev, timedelta(minutes=5), internet_out=n, internet_in=n
        )
        _seed_dest_at(
            fake_redis, "1.1.1.1", n, n, last_seen=NOW, cls="internet", device_id=dev
        )
    agg = TrafficDestinationsAggregator()

    res = await agg.summarize(
        None, hours=1, classes=("internet",), limit=5, direction="both", now=NOW
    )
    assert res["summary"]["top_talker"] == {"device_id": _MAC, "total_bytes": 200}
    assert [t["device_id"] for t in res["top_talkers"]] == [_MAC]
    assert res["summary"]["total_bytes_out"] == 100

    own = await agg.summarize(
        [router], hours=1, classes=("internet",), limit=5, direction="both", now=NOW
    )
    assert own["summary"]["total_bytes_out"] == 10**9


@pytest.mark.asyncio
async def test_rows_written_before_classes_are_classified_from_the_address(
    fake_redis, router_addrs
):
    _seed_dest_at(fake_redis, "192.168.1.1", 1, 1, last_seen=NOW)
    _seed_dest_at(fake_redis, "9.9.9.9", 2, 2, last_seen=NOW)
    agg = TrafficDestinationsAggregator()

    res = await agg.summarize(
        None, hours=1, classes=("router",), limit=5, direction="both", now=NOW
    )
    assert [(it["ip"], it["class"]) for it in res["items"]] == [
        ("192.168.1.1", "router")
    ]


@pytest.mark.asyncio
async def test_history_since_is_the_recording_start_not_the_first_busy_bucket(
    fake_redis, router_addrs
):
    agg = TrafficDestinationsAggregator()
    res = await agg.summarize(
        None, hours=24, classes=("internet",), limit=5, direction="both", now=NOW
    )
    assert res["window"]["history_since"] is None

    started = int((NOW - timedelta(hours=3)).timestamp()) // BUCKET * BUCKET
    fake_redis.kv[DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY] = str(started)
    _seed_series(
        fake_redis, _MAC, timedelta(minutes=5), internet_out=1
    )
    res = await agg.summarize(
        None, hours=24, classes=("internet",), limit=5, direction="both", now=NOW
    )
    assert (
        res["window"]["history_since"]
        == datetime.fromtimestamp(started, UTC).isoformat()
    )


@pytest.mark.asyncio
async def test_period_is_clamped_to_retention(fake_redis, router_addrs, monkeypatch):
    from api.core import config as cfg_mod

    mon = cfg_mod.get_config().monitoring
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_PRESET", "tightened", raising=False)
    monkeypatch.setattr(mon, "TRAFFIC_ACCT_TIGHTENED_HOURS", 24, raising=False)
    agg = TrafficDestinationsAggregator()
    res = await agg.summarize(
        None, hours=72, classes=("internet",), limit=5, direction="both", now=NOW
    )
    assert res["window"]["hours"] == 24
    assert res["window"]["retention_hours"] == 24


@pytest.mark.asyncio
async def test_flow_view_enriches_only_returned_rows(fake_redis, monkeypatch):
    bucket = 492500
    fake_redis.zset[DatabaseKeys.traffic_flow_hours_key(_MAC)] = {str(bucket): bucket}
    ranking = fake_redis.zset.setdefault(
        DatabaseKeys.traffic_flow_index_key(_MAC, bucket), {}
    )
    for ip, size in (("192.0.2.1", 50), ("192.0.2.2", 30), ("192.0.2.3", 10)):
        tag = iphash(ip)
        ranking[tag] = size
        fake_redis.hash[DatabaseKeys.traffic_flow_key(_MAC, tag, bucket)] = {
            "bytes_out": str(size),
            "bytes_in": "5",
            "conn_count": "1",
            "ip_enc": encrypt_ip(ip),
        }

    aggregator = TrafficDestinationsAggregator()
    checked = []
    original_enrich = aggregator._enrich

    def enrich(ip, sni_map):
        checked.append(ip)
        return original_enrich(ip, sni_map)

    async def skip_rdns(_client, _items):
        return None

    monkeypatch.setattr(aggregator, "_enrich", enrich)
    monkeypatch.setattr(aggregator, "_fill_reverse_dns", skip_rdns)
    result = await aggregator.aggregate_flows_for_device(
        _MAC, since_ts=bucket, until_ts=bucket, limit=1, direction="upload"
    )

    assert result["count"] == 1
    assert result["summary"]["total_bytes_out"] == 90
    assert result["summary"]["total_bytes_in"] == 15
    assert result["items"][0]["ip"] == "192.0.2.1"
    assert result["items"][0]["country_code"] == "US"
    assert checked == ["192.0.2.1"]
