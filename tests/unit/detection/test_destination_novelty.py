from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from api.detection import destination_novelty as dn
from api.network.traffic_accounting import _crypto
from api.network.traffic_accounting.parser import ConntrackFlow

DAY = 86400.0
DEVICE = "aa:bb:cc:dd:ee:01"
SRC = "192.168.1.50"
ATTACKER = "45.33.32.77"
KNOWN = "151.101.1.10"


@pytest.fixture(autouse=True)
def _fixed_hmac_key(monkeypatch):
    monkeypatch.setattr(_crypto, "_hash_key", b"k" * 32)


class FakeStore:

    def __init__(self) -> None:
        self.data: dict[str, dict[str, float]] = {}
        self.ttls: dict[str, int] = {}
        self.pruned: list[str] = []

    async def load(self, fields_by_device):
        out = {}
        for dev, fields in fields_by_device.items():
            row = self.data.get(dev, {})
            out[dev] = ({f: row[f] for f in fields if f in row}, len(row))
        return out

    async def save(self, writes, ttl_seconds):
        for dev, mapping in writes.items():
            self.data.setdefault(dev, {}).update(
                {k: float(v) for k, v in mapping.items()}
            )
            self.ttls[dev] = ttl_seconds

    async def prune(self, device_id, cutoff, cap):
        self.pruned.append(device_id)
        return 0


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _settings(**over: Any) -> dn.NoveltySettings:
    base = {
        "baseline_seconds": int(14 * DAY),
        "warmup_seconds": int(3 * DAY),
        "max_per_device": 2000,
        "session_seconds": 30 * 60,
        "max_bytes_per_second": 2048.0,
        "cooldown_seconds": 3600,
    }
    base.update(over)
    return dn.NoveltySettings(**base)


def _flow(
    dst: str,
    *,
    sport: int = 50000,
    orig: int = 100,
    reply: int = 100,
    proto: str = "tcp",
    src: str = SRC,
) -> ConntrackFlow:
    return ConntrackFlow(
        family="ipv4",
        protocol=proto,
        orig_src=src,
        orig_dst=dst,
        orig_sport=sport,
        orig_dport=443,
        orig_bytes=orig,
        reply_bytes=reply,
    )


def _warm_store(clock: Clock, *, known: tuple[str, ...] = (KNOWN,)) -> FakeStore:
    store = FakeStore()
    row: dict[str, float] = {"_since": clock.now - 10 * DAY}
    for ip in known:
        net = dn.network_of(ip, 24, 48)
        row["d:" + _crypto.iphash(ip)] = clock.now - DAY
        row["n:" + _crypto.iphash(f"net:{net}")] = clock.now - DAY
    store.data[DEVICE] = row
    return store


async def _poll(tracker, store, flows, settings=None):
    cands = dn.candidate_flows(flows)
    return await tracker.observe(cands, {SRC: DEVICE}, store, settings or _settings())


def test_candidates_keep_public_tcp_only_and_carry_no_address():
    flows = [
        _flow(ATTACKER),
        _flow("192.168.1.1"),
        _flow("100.64.0.9"),
        _flow(ATTACKER, proto="udp"),
        _flow(ATTACKER, src="127.0.0.1"),
    ]
    cands = dn.candidate_flows(flows, exclude_sources=frozenset({"192.168.1.1"}))
    assert len(cands) == 1
    cand = cands[0]
    assert cand.dst_tag == _crypto.iphash(ATTACKER)
    assert ATTACKER not in (cand.dst_tag, cand.net_tag)
    assert cand.total_bytes == 200


def test_network_tag_groups_a_cdn_block():
    assert dn.network_of("45.33.32.77", 24, 48) == "45.33.32.0/24"
    assert dn.network_of("2001:db8:1:2::5", 24, 48) == "2001:db8:1::/48"


@pytest.mark.asyncio
async def test_baseline_stores_only_tags_and_has_the_configured_ttl():
    clock = Clock()
    store = FakeStore()
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    await _poll(tracker, store, [_flow(ATTACKER), _flow(KNOWN, sport=50001)])
    row = store.data[DEVICE]
    assert row["_since"] == pytest.approx(clock.now)
    blob = repr(row)
    for ip in (ATTACKER, KNOWN, "45.33.32", "151.101.1"):
        assert ip not in blob
    assert "d:" + _crypto.iphash(ATTACKER) in row
    assert store.ttls[DEVICE] == 14 * 86400


@pytest.mark.asyncio
async def test_invalidated_cycle_stops_after_baseline_read():
    valid = True

    class SwitchingStore(FakeStore):
        async def load(self, fields_by_device):
            nonlocal valid
            rows = await super().load(fields_by_device)
            valid = False
            return rows

    store = SwitchingStore()
    tracker = dn.DestinationNoveltyTracker(clock=Clock())
    events = await tracker.observe(
        dn.candidate_flows([_flow(ATTACKER)]),
        {SRC: DEVICE},
        store,
        _settings(warmup_seconds=0),
        is_current=lambda: valid,
    )

    assert events == []
    assert store.data == store.ttls == {}
    assert store.pruned == []
    assert tracker.last_new_destinations == {}


@pytest.mark.asyncio
async def test_reassigned_flow_starts_a_new_observation():
    clock = Clock()
    store = _warm_store(clock)
    other = "aa:bb:cc:dd:ee:02"
    store.data[other] = dict(store.data[DEVICE])
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    settings = _settings()
    candidates = dn.candidate_flows([_flow(ATTACKER)])
    assert await tracker.observe(candidates, {SRC: DEVICE}, store, settings) == []

    clock.now += settings.session_seconds
    assert await tracker.observe(candidates, {SRC: other}, store, settings) == []

    clock.now += settings.session_seconds
    events = await tracker.observe(candidates, {SRC: other}, store, settings)
    assert [event["source_mac"] for event in events] == [other]


@pytest.mark.asyncio
async def test_new_destinations_are_counted_and_then_learned():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    await _poll(
        tracker,
        store,
        [_flow(KNOWN), _flow(ATTACKER, sport=2), _flow("45.33.33.78", sport=3)],
    )
    assert tracker.last_new_destinations[DEVICE] == 2
    clock.now += 15
    await _poll(tracker, store, [_flow(KNOWN), _flow(ATTACKER, sport=2)])
    assert tracker.last_new_destinations[DEVICE] == 0


@pytest.mark.asyncio
async def test_expired_entry_counts_as_new():
    clock = Clock()
    store = _warm_store(clock)
    store.data[DEVICE]["d:" + _crypto.iphash(KNOWN)] = clock.now - 20 * DAY
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    await _poll(tracker, store, [_flow(KNOWN)])
    assert tracker.last_new_destinations[DEVICE] == 1


@pytest.mark.asyncio
async def test_country_novelty_uses_the_same_flow_and_its_own_warmup():
    clock = Clock()
    settings = _settings()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)

    def candidates(flow, code):
        return dn.candidate_flows(
            [flow], country_lookup=lambda _: {"country_code": code}
        )

    known = candidates(_flow(KNOWN), "PL")
    unseen = candidates(_flow(ATTACKER), "JP")
    assert not await tracker.observe(known, {SRC: DEVICE}, store, settings)
    assert "c:PL" in store.data[DEVICE]
    assert tracker.unfamiliar_destinations() == {}
    clock.now += settings.warmup_seconds
    assert not await tracker.observe(unseen, {SRC: DEVICE}, store, settings)
    assert tracker.unfamiliar_destinations() == {(SRC, unseen[0].dst_tag): ("JP", None)}
    clock.now += settings.session_seconds
    [event] = await tracker.observe(unseen, {SRC: DEVICE}, store, settings)
    assert event["destination_country_code"] == "JP"
    assert event["destination_country_unfamiliar"] is True
    assert event["country_baseline_days"] == 14
    assert "c:JP" in store.data[DEVICE]
    assert ATTACKER not in repr(store.data)


@pytest.mark.asyncio
async def test_country_context_does_not_report_a_previously_seen_network():
    clock = Clock()
    settings = _settings()
    store = _warm_store(clock)
    store.data[DEVICE]["_country_since"] = clock.now - settings.warmup_seconds
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    candidates = dn.candidate_flows(
        [_flow(KNOWN)], country_lookup=lambda _: {"country_code": "JP"}
    )
    await tracker.observe(candidates, {SRC: DEVICE}, store, settings)
    clock.now += settings.session_seconds
    assert not await tracker.observe(candidates, {SRC: DEVICE}, store, settings)
    assert tracker.unfamiliar_destinations() == {}


@pytest.mark.asyncio
async def test_known_entry_is_not_rewritten_every_poll():
    clock = Clock()
    store = _warm_store(clock)
    field = "d:" + _crypto.iphash(KNOWN)
    store.data[DEVICE][field] = before = clock.now - 3600
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    await _poll(tracker, store, [_flow(KNOWN)])
    assert store.data[DEVICE][field] == before


async def _run_session(
    tracker,
    store,
    clock,
    *,
    minutes,
    bytes_per_poll=500,
    poll=60,
    dst=ATTACKER,
    settings=None,
):
    total = 200
    events = []
    for _ in range(int(minutes * 60 / poll) + 1):
        events += await _poll(
            tracker,
            store,
            [_flow(dst, orig=total // 2, reply=total - total // 2)],
            settings,
        )
        clock.now += poll
        total += bytes_per_poll
    return events


@pytest.mark.asyncio
async def test_quiet_long_session_to_new_network_flags_once():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    events = await _run_session(tracker, store, clock, minutes=45)
    assert len(events) == 1
    ev = events[0]
    assert ev["event_type"] == dn.EVENT_TYPE
    assert ev["source_ip"] == SRC and ev["source_mac"] == DEVICE
    assert ev["session_minutes"] >= 30
    assert ev["dest_tag"] == _crypto.iphash(ATTACKER)
    assert ATTACKER not in repr(ev)


@pytest.mark.asyncio
async def test_short_session_does_not_flag():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    assert await _run_session(tracker, store, clock, minutes=20) == []


@pytest.mark.asyncio
async def test_bulk_transfer_does_not_flag():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    events = await _run_session(
        tracker, store, clock, minutes=45, bytes_per_poll=60 * 50_000
    )
    assert events == []


@pytest.mark.asyncio
async def test_session_to_a_known_network_does_not_flag():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    events = await _run_session(tracker, store, clock, minutes=45, dst="151.101.1.200")
    assert events == []


@pytest.mark.asyncio
async def test_warming_device_never_flags():
    clock = Clock()
    store = FakeStore()
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    assert await _run_session(tracker, store, clock, minutes=90) == []
    assert tracker.stats["warming_devices"] == 1


@pytest.mark.asyncio
async def test_device_past_warmup_flags():
    clock = Clock()
    store = FakeStore()
    store.data[DEVICE] = {"_since": clock.now - 3 * DAY - 1}
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    assert len(await _run_session(tracker, store, clock, minutes=35)) == 1


@pytest.mark.asyncio
async def test_cooldown_holds_a_second_session_of_the_same_device():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    flows = [_flow(ATTACKER), _flow("93.184.216.34", sport=50001)]
    events: list = []
    for _ in range(40):
        events += await _poll(tracker, store, flows)
        clock.now += 60
    assert len(events) == 1
    assert events[0]["novel_sessions"] == 2


@pytest.mark.asyncio
async def test_ended_flow_is_forgotten():
    clock = Clock()
    store = _warm_store(clock)
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    await _poll(tracker, store, [_flow(ATTACKER)])
    assert tracker.stats["followed_flows"] == 1
    clock.now += 60
    await _poll(tracker, store, [])
    assert tracker.stats["followed_flows"] == 0


@pytest.mark.asyncio
async def test_unattributed_source_is_skipped():
    clock = Clock()
    tracker = dn.DestinationNoveltyTracker(clock=clock)
    store = FakeStore()
    out = await tracker.observe(
        dn.candidate_flows([_flow(ATTACKER)]), {}, store, _settings()
    )
    assert out == [] and store.data == {}


class _Pipe:
    def __init__(self, redis):
        self.redis, self.ops = redis, []

    def hmget(self, key, fields):
        self.ops.append(("hmget", key, list(fields)))

    def hlen(self, key):
        self.ops.append(("hlen", key))

    def hset(self, key, mapping):
        self.ops.append(("hset", key, mapping))

    def expire(self, key, ttl):
        self.ops.append(("expire", key, ttl))

    async def execute(self):
        out = []
        for op in self.ops:
            h = self.redis.h.setdefault(op[1], {})
            if op[0] == "hmget":
                out.append([h.get(f) for f in op[2]])
            elif op[0] == "hlen":
                out.append(len(h))
            elif op[0] == "hset":
                h.update(op[2])
                out.append(len(op[2]))
            else:
                self.redis.ttl[op[1]] = op[2]
                out.append(True)
        return out


class _Redis:
    def __init__(self):
        self.h: dict[str, dict[str, Any]] = {}
        self.ttl: dict[str, int] = {}
        self.transactions: list[bool] = []

    def pipeline(self, transaction=False):
        self.transactions.append(transaction)
        return _Pipe(self)

    async def hgetall(self, key):
        return {k.encode(): str(v).encode() for k, v in self.h.get(key, {}).items()}

    async def hdel(self, key, *fields):
        for f in fields:
            self.h.get(key, {}).pop(f, None)


@pytest.mark.asyncio
async def test_redis_store_round_trip_key_and_prune():
    redis = _Redis()
    store = dn.RedisBaselineStore(redis)
    await store.save(
        {DEVICE: {"_since": 10, "d:aaa": 100, "d:bbb": 200, "d:ccc": 5}}, 1209600
    )
    key = f"traffic:dest:{DEVICE}:novelty"
    assert key in redis.h and redis.ttl[key] == 1209600
    loaded = await store.load({DEVICE: ["_since", "d:aaa", "d:zzz"]})
    present, length = loaded[DEVICE]
    assert present == {"_since": 10.0, "d:aaa": 100.0} and length == 4
    dropped = await store.prune(DEVICE, cutoff=50, cap=1)
    assert dropped == 2
    assert set(redis.h[key]) == {"_since", "d:bbb"}


@pytest.mark.asyncio
async def test_store_stops_writes_after_first_batch(monkeypatch):
    redis = _Redis()
    monkeypatch.setattr(dn, "_BASELINE_WRITE_CHUNK", 1)
    store = dn.RedisBaselineStore(redis, is_current=lambda: not redis.h)
    await store.save({DEVICE: {"d:aaa": 1}, "other": {"d:bbb": 2}}, 60)

    key = f"traffic:dest:{DEVICE}:novelty"
    assert redis.transactions == [True]
    assert redis.h == {key: {"d:aaa": "1"}}
    assert redis.ttl == {key: 60}


@pytest.mark.asyncio
async def test_store_rechecks_mode_after_loading_prune_candidates(monkeypatch):
    redis = _Redis()
    valid = True
    store = dn.RedisBaselineStore(redis, is_current=lambda: valid)
    await store.save({DEVICE: {"d:aaa": 1}}, 60)
    hgetall = redis.hgetall

    async def switch_mode(key):
        nonlocal valid
        rows = await hgetall(key)
        valid = False
        return rows

    monkeypatch.setattr(redis, "hgetall", switch_mode)
    assert await store.prune(DEVICE, cutoff=5, cap=1) == 0
    assert redis.h[f"traffic:dest:{DEVICE}:novelty"] == {"d:aaa": "1"}


@pytest.mark.asyncio
async def test_observation_prunes_newly_written_fields_in_same_poll():
    redis = _Redis()
    store = dn.RedisBaselineStore(redis)
    tracker = dn.DestinationNoveltyTracker(clock=Clock())
    await _poll(tracker, store, [_flow(ATTACKER)], _settings(max_per_device=1))

    key = f"traffic:dest:{DEVICE}:novelty"
    assert len(redis.h[key]) == 2
    assert "_since" in redis.h[key]
    assert redis.ttl[key] == int(14 * DAY)


def _event(minutes: float) -> dict[str, Any]:
    return {
        "event_type": dn.EVENT_TYPE,
        "source_ip": SRC,
        "source_mac": DEVICE,
        "session_minutes": minutes,
        "bytes_per_second": 12.0,
        "dest_port": 443,
        "dest_tag": "0123456789abcdef",
        "new_destinations": 1,
        "metric_name": "session_minutes",
        "value": minutes,
    }


def test_tier1_rates_advisory_medium_then_high_never_critical():
    from api.detection.tier1 import FastPreFilter

    f = FastPreFilter(base_thresholds={"session_minutes": 1.0})
    cat, ev = f.classify(_event(45))
    assert cat == "advisory" and ev.detail["severity"] == "medium"
    cat, ev = f.classify(_event(500))
    assert cat == "advisory" and ev.detail["severity"] == "high"
    assert f.stats["critical_events"] == 0


@pytest.mark.asyncio
async def test_detector_raises_medium_or_high_advisory_alert_never_critical():
    from api.detection.anomaly_detector import AnomalySeverity, EnhancedAnomalyDetector

    det = EnhancedAnomalyDetector()
    alerts = await det._process_with_3tier([_event(45), _event(10_000)])
    assert [a.severity for a in alerts] == [
        AnomalySeverity.MEDIUM,
        AnomalySeverity.HIGH,
    ]
    for a in alerts:
        assert a.severity is not AnomalySeverity.CRITICAL
        assert a.source == "tier1_advisory"
        assert a.metadata["enforcement_advisory"] is True
        assert a.metadata["admin_alert_id"] == "ml_new_destination_session"
        assert a.metadata["technique_id"] == "T1071"
        assert "Long session to a new network" in a.description


def test_gate_keeps_advisory_in_dry_run_even_in_auto_mode(monkeypatch):
    from datetime import UTC, datetime

    from api.detection import enforcement_gate
    from api.detection.anomaly_detector import (
        AnomalyAlert,
        AnomalySeverity,
        AnomalyType,
    )

    cfg = SimpleNamespace(
        security=SimpleNamespace(
            IPS_ENFORCEMENT_MODE="auto",
            IPS_AUTO_CRITICAL=True,
            IPS_AUTO_TYPES="network_anomaly",
            IPS_REQUIRE_TIER_AGREEMENT=False,
        )
    )
    monkeypatch.setattr(enforcement_gate, "get_config", lambda: cfg)
    alert = AnomalyAlert(
        id="x",
        type=AnomalyType.NETWORK_ANOMALY,
        severity=AnomalySeverity.HIGH,
        confidence=0.6,
        description="d",
        detected_at=datetime.now(UTC),
        source="tier1_advisory",
        metadata={"enforcement_advisory": True, "event": _event(500)},
    )
    decision = enforcement_gate.should_auto_enforce(alert)
    assert decision.mode is enforcement_gate.EnforcementMode.DRY_RUN
    assert decision.reason == "advisory_signal"


def test_catalogue_row_and_system_conf_switch_exist():
    from pathlib import Path

    from api.infrastructure.notifications.alert_catalog import ALERTS

    row = next(a for a in ALERTS if a.id == "ml_new_destination_session")
    assert row.group == "threats" and row.severity == "medium"
    conf = (Path(__file__).resolve().parents[3] / "config" / "system.conf").read_text(
        encoding="utf-8"
    )
    assert f'export {row.setting_key}="info"' in conf
    for knob in (
        "ML_DEST_NOVELTY_ENABLED",
        "ML_DEST_NOVELTY_BASELINE_DAYS",
        "ML_DEST_NOVELTY_WARMUP_DAYS",
        "ML_DEST_NOVELTY_MAX_PER_DEVICE",
        "ML_DEST_NOVELTY_SESSION_MINUTES",
        "ML_DEST_NOVELTY_MAX_BYTES_PER_SECOND",
        "ML_DEST_NOVELTY_HIGH_SESSION_MINUTES",
    ):
        assert f"export {knob}=" in conf


@pytest.mark.asyncio
async def test_collector_reduces_snapshot_and_stages_events(monkeypatch):
    from api.detection import volumetric
    from api.network.traffic_accounting import collector as coll_mod

    collector = coll_mod._TrafficAccountingCollector()
    monkeypatch.setattr(collector, "_mode", lambda: "per-device")
    monkeypatch.setattr(collector, "_novelty_enabled", lambda: True)
    monkeypatch.setattr(collector, "_router_own_sources", lambda: frozenset())
    raw = (
        f"ipv4 2 tcp 6 431999 ESTABLISHED src={SRC} dst={ATTACKER} sport=50000 "
        f"dport=443 packets=3 bytes=300 src={ATTACKER} dst=10.0.0.2 sport=443 "
        "dport=50000 packets=3 bytes=300 [ASSURED] mark=0 use=1\n"
    )
    collector._parse_and_compute_sync(raw)
    assert len(collector._novelty_candidates) == 1
    assert ATTACKER not in repr(collector._novelty_candidates[0].dst_tag)

    seen: dict[str, Any] = {}

    async def _observe(cands, device_ids, store, settings, *, is_current):
        assert is_current()
        seen["device_ids"] = device_ids
        return [{"event_type": dn.EVENT_TYPE, "source_ip": SRC}]

    async def _resolve(ip):
        return DEVICE

    monkeypatch.setattr(dn.destination_novelty_tracker, "observe", _observe)
    monkeypatch.setattr(collector, "_resolve_device_id", _resolve)
    monkeypatch.setattr(
        dn.NoveltySettings, "from_config", classmethod(lambda cls: _settings())
    )
    fake_db = SimpleNamespace(redis_backend=SimpleNamespace(client=object()))
    monkeypatch.setattr("api.core.database.db", fake_db, raising=False)
    volumetric.drain_volumetric_events()
    await collector._emit_destination_novelty(collector._mode_revision(), {})
    assert seen["device_ids"] == {SRC: DEVICE}
    assert [e["event_type"] for e in volumetric.drain_volumetric_events()] == [
        dn.EVENT_TYPE
    ]
