from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta

import pytest

from api.network.traffic_accounting import collector as col_mod
from api.network.traffic_accounting.parser import ConntrackFlow

ad_mod = importlib.import_module("api.detection.anomaly_detector")
dpm_mod = importlib.import_module("api.network.dns_filter.dns_protocol_manager")


class _FakeDB:

    def __init__(self) -> None:
        self.data: dict = {}
        self.zsets: dict[str, dict[str, float]] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None, durable=True):
        self.data[key] = value
        return True

    async def delete(self, key):
        return self.data.pop(key, None) is not None

    async def mget(self, keys):
        return [self.data.get(k) for k in keys]

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score

    async def zrevrangebyscore(self, key, lo, hi, count=None):
        members = sorted(
            self.zsets.get(key, {}).items(), key=lambda kv: kv[1], reverse=True
        )
        return [m for m, s in members if lo <= s <= hi][:count]

    async def zremrangebyscore(self, key, lo, hi):
        zset = self.zsets.get(key, {})
        for m in [m for m, s in zset.items() if lo <= s <= hi]:
            del zset[m]


def _store_alert(fake: _FakeDB, alert_id: str, age: timedelta, resolved=False):
    detected = datetime.now(UTC) - age
    fake.data[f"anomaly_alert:{alert_id}"] = {
        "id": alert_id,
        "type": ad_mod.AnomalyType.TRAFFIC_SPIKE.value,
        "severity": ad_mod.AnomalySeverity.HIGH.value,
        "confidence": 0.9,
        "description": "spike",
        "detected_at": detected.isoformat(),
        "source": "test",
        "metadata": {},
        "resolved": resolved,
        "resolved_at": detected.isoformat() if resolved else None,
    }
    fake.zsets.setdefault(ad_mod.INDEX_ANOMALY_ALERT, {})[
        f"anomaly_alert:{alert_id}"
    ] = detected.timestamp()


@pytest.mark.asyncio
async def test_detector_restores_alerts_and_counters(monkeypatch):
    fake = _FakeDB()
    monkeypatch.setattr(ad_mod, "db", fake)
    _store_alert(fake, "a1", timedelta(hours=2))
    _store_alert(fake, "a2", timedelta(hours=1))
    _store_alert(fake, "old-resolved", timedelta(days=2), resolved=True)
    fake.data[ad_mod.ANOMALY_COUNTERS_KEY] = {"total_events": 40, "tier2_anomalies": 3}

    det = ad_mod.EnhancedAnomalyDetector()
    det.stats["total_events"] = 2
    await det._restore_persisted_state()

    assert [a.id for a in det.alert_history] == ["old-resolved", "a1", "a2"]
    assert set(det.active_alerts) == {"a1", "a2"}
    assert det.stats["total_events"] == 42
    assert det.stats["tier2_anomalies"] == 3


@pytest.mark.asyncio
async def test_detector_persists_counters(monkeypatch):
    fake = _FakeDB()
    monkeypatch.setattr(ad_mod, "db", fake)
    det = ad_mod.EnhancedAnomalyDetector()
    det.stats["tier1_critical"] = 5

    assert await det.persist_counters() is True
    assert fake.data[ad_mod.ANOMALY_COUNTERS_KEY]["tier1_critical"] == 5


@pytest.mark.asyncio
async def test_detector_restore_survives_redis_failure(monkeypatch):
    class _Broken(_FakeDB):
        async def get(self, key):
            raise ConnectionError("down")

        async def zrevrangebyscore(self, *a, **k):
            raise ConnectionError("down")

    monkeypatch.setattr(ad_mod, "db", _Broken())
    det = ad_mod.EnhancedAnomalyDetector()
    await det._restore_persisted_state()
    assert det.alert_history == []
    assert det.active_alerts == {}


def test_tier2_artifact_keeps_score_windows_and_drift(tmp_path):
    pytest.importorskip("sklearn")
    from api.detection.tier2 import IncrementalMLDetector

    src = IncrementalMLDetector()
    src.recent_scores.extend([0.1, 0.2, 0.3])
    src.recent_score_latencies_ms.extend([1.5, 2.5])
    src.last_drift_psi = 0.31
    src.drift_detected = True
    path = str(tmp_path / "model.joblib")
    assert src.save(path) is True

    dst = IncrementalMLDetector()
    assert dst.load(path) is True
    assert list(dst.recent_scores) == [0.1, 0.2, 0.3]
    assert list(dst.recent_score_latencies_ms) == [1.5, 2.5]
    assert dst.last_drift_psi == pytest.approx(0.31)
    assert dst.drift_detected is True


def _flow(out_bytes, in_bytes):
    return ConntrackFlow(
        family="ipv4",
        protocol="tcp",
        orig_src="192.168.1.5",
        orig_dst="1.1.1.1",
        orig_sport=1000,
        orig_dport=443,
        orig_bytes=out_bytes,
        reply_bytes=in_bytes,
    )


@pytest.fixture
def traffic_env(monkeypatch):
    from api.core import database

    fake = _FakeDB()
    monkeypatch.setattr(database, "db", fake)
    monkeypatch.setattr(col_mod, "iphash", lambda value: f"tag:{value}")
    boot = {"id": "boot-1"}
    monkeypatch.setattr(col_mod, "_current_boot_id", lambda: boot["id"])
    return fake, boot


@pytest.mark.asyncio
async def test_app_restart_counts_bytes_moved_while_down(traffic_env):
    fake, _ = traffic_env
    old = col_mod._TrafficAccountingCollector()
    old._compute_deltas([_flow(100, 200)])
    old._compute_deltas([_flow(150, 300)])
    assert await old.save_working_set() is True

    new = col_mod._TrafficAccountingCollector()
    await new._restore_working_set()
    deltas = new._compute_deltas([_flow(400, 700)])
    d = deltas[("192.168.1.5", "1.1.1.1")]
    assert (d.bytes_out, d.bytes_in, d.new_conn) == (250, 400, 0)
    assert fake.data == {}
    d2 = new._compute_deltas([_flow(410, 700)])[("192.168.1.5", "1.1.1.1")]
    assert (d2.bytes_out, d2.bytes_in) == (10, 0)


@pytest.mark.asyncio
async def test_saved_working_set_ignored_after_reboot(traffic_env):
    _, boot = traffic_env
    old = col_mod._TrafficAccountingCollector()
    old._compute_deltas([_flow(100, 200)])
    await old.save_working_set()

    boot["id"] = "boot-2"
    new = col_mod._TrafficAccountingCollector()
    await new._restore_working_set()
    assert new._compute_deltas([_flow(5, 5)]) == {}


@pytest.mark.asyncio
async def test_saved_working_set_ignored_under_different_mode(traffic_env, monkeypatch):
    fake, _ = traffic_env
    old = col_mod._TrafficAccountingCollector()
    monkeypatch.setattr(old, "_mode", lambda: "aggregate")
    old._compute_deltas([_flow(100, 200)])
    assert await old.save_working_set() is True

    new = col_mod._TrafficAccountingCollector()
    monkeypatch.setattr(new, "_mode", lambda: "per-device")
    await new._restore_working_set()
    assert new._compute_deltas([_flow(900, 1000)]) == {}
    assert fake.data == {}


@pytest.mark.asyncio
async def test_saved_working_set_ignored_after_return_to_same_mode(
    traffic_env, monkeypatch
):
    fake, _ = traffic_env
    old = col_mod._TrafficAccountingCollector()
    monkeypatch.setattr(old, "_mode", lambda: "per-device")
    monkeypatch.setattr(old, "_mode_epoch", lambda: "before-disabling")
    old._compute_deltas([_flow(100, 200)])
    assert await old.save_working_set() is True

    new = col_mod._TrafficAccountingCollector()
    monkeypatch.setattr(new, "_mode", lambda: "per-device")
    monkeypatch.setattr(new, "_mode_epoch", lambda: "after-reenabling")
    await new._restore_working_set()
    assert new._compute_deltas([_flow(900, 1000)]) == {}
    assert fake.data == {}


@pytest.mark.asyncio
async def test_unprimed_collector_saves_nothing(traffic_env):
    fake, _ = traffic_env
    assert await col_mod._TrafficAccountingCollector().save_working_set() is False
    assert fake.data == {}


@pytest.fixture
def dnssec_env(monkeypatch):
    fake = _FakeDB()
    monkeypatch.setattr(dpm_mod, "db", fake)
    mgr = dpm_mod.DNSProtocolManager()
    reading = {"value": None}

    async def _read():
        return reading["value"]

    monkeypatch.setattr(mgr, "_read_unbound_dnssec_counters", _read)
    return mgr, reading, fake


@pytest.mark.asyncio
async def test_dnssec_counts_carry_over_an_unbound_restart(dnssec_env):
    mgr, reading, _ = dnssec_env
    reading["value"] = {"secure": 100, "bogus": 2, "insecure": 7}
    await mgr.sample_dnssec_counters()

    reading["value"] = {"secure": 5, "bogus": 0, "insecure": 1}
    assert (await mgr.dnssec_counter_totals())["secure"] == 105
    await mgr.sample_dnssec_counters()
    assert await mgr.dnssec_counter_totals() == {
        "secure": 105,
        "bogus": 2,
        "insecure": 8,
    }


@pytest.mark.asyncio
async def test_dnssec_totals_when_unbound_is_down(dnssec_env):
    mgr, reading, fake = dnssec_env
    reading["value"] = {"secure": 50, "bogus": 1, "insecure": 0}
    await mgr.sample_dnssec_counters()
    reading["value"] = None
    assert (await mgr.dnssec_counter_totals())["secure"] == 50
    assert fake.data[dpm_mod._DNSSEC_COUNTERS_KEY]["last"]["secure"] == 50
