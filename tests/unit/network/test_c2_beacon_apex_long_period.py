from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter import c2_beacon_detector as c2mod
from api.network.dns_filter.c2_beacon_detector import _C2BeaconDetector


@pytest.fixture(autouse=True)
def _naive_suffixes(monkeypatch):
    monkeypatch.setattr(c2mod, "_TLDEXTRACT_PROBED", True)
    monkeypatch.setattr(c2mod, "_TLDEXTRACT", None)


@pytest.fixture(autouse=True)
def _claims(monkeypatch):
    from api.core.database import db

    store: dict[str, float] = {}

    async def set_nx(key, value, expire=None):
        now = c2mod.time.time()
        if store.get(key, float("-inf")) > now:
            return False
        store[key] = now + (expire or 0)
        return True

    monkeypatch.setattr(db, "set_nx", set_nx)
    return store


def _detector(monkeypatch, **overrides) -> _C2BeaconDetector:
    det = _C2BeaconDetector()
    cfg = {"enabled": True}
    cfg.update(overrides)
    det.configure(**cfg)
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    return det


class _Clock:
    def __init__(self, monkeypatch) -> None:
        self.now = 0.0
        monkeypatch.setattr(c2mod.time, "time", lambda: self.now)


async def _beacon(det, clock, ip, name, period, count, start=0.0):
    for i in range(count):
        clock.now = start + period * i
        await det.observe(ip, name)


def _interval(det):
    return [s for s in det.list_recent() if s["kind"] == "interval"]


async def test_apex_beacon_is_flagged(monkeypatch):
    det = _detector(monkeypatch)
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.20", "evil.com", 120.0, 8)
    found = _interval(det)
    assert found and found[0]["registered_domain"] == "evil.com"
    assert found[0]["mean_interval_s"] == 120.0


async def test_apex_does_not_count_towards_fan_out(monkeypatch):
    det = _detector(monkeypatch, threshold=2, interval_enabled=False)
    clock = _Clock(monkeypatch)
    clock.now = 1.0
    await det.observe("192.168.1.21", "evil.com")
    await det.observe("192.168.1.21", "a.evil.com")
    assert det.list_recent() == []
    await det.observe("192.168.1.21", "b.evil.com")
    assert det.list_recent()[0]["kind"] == "count"


async def test_half_hour_beacon_is_reachable_with_defaults(monkeypatch):
    det = _detector(monkeypatch)
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.22", "cb.evil.com", 1800.0, 8)
    assert _interval(det), "a 30-minute beacon must reach the interval verdict"


async def test_history_max_age_drops_old_lookups(monkeypatch):
    det = _detector(monkeypatch, interval_history_max_age_seconds=1000)
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.23", "evil.com", 600.0, 12)
    assert _interval(det) == []


async def test_a_and_aaaa_together_are_one_lookup(monkeypatch):
    det = _detector(monkeypatch)
    clock = _Clock(monkeypatch)
    for i in range(8):
        for jitter in (0.0, 0.01, 0.02):
            clock.now = 300.0 * i + jitter
            await det.observe("192.168.1.24", "evil.com")
    assert _interval(det), "A/AAAA/HTTPS bursts must not read as jitter"


async def test_excluded_domains_are_ignored(monkeypatch):
    det = _detector(monkeypatch)
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.25", "0.pool.ntp.org", 64.0, 20)
    await _beacon(det, clock, "192.168.1.25", "1-courier.push.apple.com", 60.0, 20)
    assert det.list_recent() == []
    assert det.get_stats()["excluded_queries"] == 40


async def test_exclusion_list_is_configurable(monkeypatch):
    det = _detector(monkeypatch, exclude_domains="evil.com, other.example")
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.26", "evil.com", 60.0, 10)
    assert det.list_recent() == []
    det.configure(True, exclude_domains="")
    await _beacon(det, clock, "192.168.1.26", "evil.com", 60.0, 8, start=10_000.0)
    assert _interval(det)


async def test_same_key_reported_once_per_realert(monkeypatch):
    det = _detector(monkeypatch, realert_seconds=3600)
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.27", "evil.com", 60.0, 8)
    await _beacon(det, clock, "192.168.1.27", "evil.com", 60.0, 8, start=600.0)
    assert len(_interval(det)) == 1
    assert det.get_stats()["suspects_suppressed"] == 1
    await _beacon(det, clock, "192.168.1.27", "evil.com", 60.0, 8, start=5000.0)
    assert len(_interval(det)) == 2


async def test_a_restart_keeps_the_realert_window(monkeypatch, _claims):
    clock = _Clock(monkeypatch)
    first = _detector(monkeypatch, realert_seconds=3600)
    await _beacon(first, clock, "192.168.1.28", "evil.com", 60.0, 8)
    assert len(_interval(first)) == 1
    second = _detector(monkeypatch, realert_seconds=3600)
    await _beacon(second, clock, "192.168.1.28", "evil.com", 60.0, 8, start=600.0)
    assert _interval(second) == []
    assert second.get_stats()["suspects_suppressed"] == 1


async def test_active_key_survives_eviction(monkeypatch):
    monkeypatch.setattr(c2mod, "_MAX_TRACKED_KEYS", 3)
    det = _detector(monkeypatch)
    clock = _Clock(monkeypatch)
    for i in range(8):
        clock.now = 600.0 * i
        await det.observe("192.168.1.28", "evil.com")
        clock.now += 1.0
        await det.observe("192.168.1.28", f"one-off-{i}.example")
    assert _interval(det)
    assert det.get_stats()["tracked_keys"] <= 3


def test_history_never_shorter_than_min_samples():
    det = _C2BeaconDetector()
    det.configure(True, interval_min_samples=20, interval_history_samples=4)
    assert det._history_samples == 20


def test_fallback_knows_two_label_public_suffixes(monkeypatch):
    assert c2mod._resolve_registered_domain("a.b.example.com.pl") == "example.com.pl"
    assert c2mod._resolve_registered_domain("x.example.pl") == "example.pl"


def test_manager_helper_ors_operator_flag_and_reads_system_conf(monkeypatch):
    from api.core import config as core_config
    from api.network.dns_filter import manager as mgr_mod
    from api.network.dns_filter.c2_beacon_detector import c2_beacon_detector

    configure = []
    monkeypatch.setattr(
        c2_beacon_detector, "configure", lambda **kw: configure.append(kw)
    )
    monkeypatch.setattr(
        core_config,
        "get_config",
        lambda: SimpleNamespace(monitoring=SimpleNamespace(ZT_C2_BEACON_ENABLED=True)),
    )
    values = {"C2_BEACON_REALERT_SECONDS": 7200, "C2_BEACON_EXCLUDE_DOMAINS": "a.b"}
    monkeypatch.setattr(
        mgr_mod, "_get_system_value", lambda k, d=None, t=str: values.get(k, d)
    )
    settings = SimpleNamespace(
        c2_enabled=False,
        c2_interval_history_samples=24,
        c2_interval_history_max_age_seconds=3600,
    )
    mgr_mod._configure_c2_detector(settings)
    kw = configure[0]
    assert kw["enabled"] is True
    assert kw["interval_history_samples"] == 24
    assert kw["interval_history_max_age_seconds"] == 3600
    assert kw["realert_seconds"] == 7200.0
    assert kw["exclude_domains"] == "a.b"


def test_settings_history_defaults_come_from_system_conf(monkeypatch):
    from api.core import config as core_config
    from api.network.dns_filter.models import DNSFilterSettings

    real = core_config._get_system_value

    def _fake(key, default=None, value_type=str):
        if key == "C2_INTERVAL_HISTORY_SAMPLES":
            return 40
        return real(key, default, value_type)

    monkeypatch.setattr(core_config, "_get_system_value", _fake)
    settings = DNSFilterSettings()
    assert settings.c2_interval_history_samples == 40
    assert settings.c2_interval_history_max_age_seconds == 86400


def test_detector_is_on_by_default_in_system_conf():
    from pathlib import Path

    from api.admin.routes.settings_schema import SETTINGS_FIELDS

    conf = (Path(__file__).resolve().parents[3] / "config" / "system.conf").read_text(
        encoding="utf-8"
    )
    assert 'export ZT_C2_BEACON_ENABLED="true"' in conf
    assert "export C2_BEACON_EXCLUDE_DOMAINS=" in conf
    assert SETTINGS_FIELDS["ZT_C2_BEACON_ENABLED"].default is True
    exported = conf.split('export C2_BEACON_EXCLUDE_DOMAINS="', 1)[1].split('"', 1)[0]
    assert c2mod.parse_exclude_domains(exported) == c2mod.parse_exclude_domains(
        c2mod.DEFAULT_EXCLUDE_DOMAINS
    )


async def test_router_own_hostnames_are_always_excluded(monkeypatch):
    det = _detector(monkeypatch, exclude_domains="")
    clock = _Clock(monkeypatch)
    await _beacon(det, clock, "192.168.1.2", "gadnet.lan", 5.0, 20)
    await _beacon(det, clock, "192.168.1.2", "admin.gadnet.lan", 5.0, 20)
    await _beacon(det, clock, "192.168.1.2", "admin.gadnet", 5.0, 20)
    assert det.list_recent() == []
    assert det.get_stats()["excluded_queries"] == 60


class _ClaimStore:

    def __init__(self, fail: bool = False) -> None:
        self.keys: dict[str, int | None] = {}
        self.fail = fail

    async def set_nx(self, key, value, expire=None):
        if self.fail:
            raise ConnectionError("redis down")
        if key in self.keys:
            return False
        self.keys[key] = expire
        return True


def _use_store(monkeypatch, store):
    from api.core import database

    monkeypatch.setattr(database, "db", store)


async def test_realert_window_survives_a_restart(monkeypatch):
    store = _ClaimStore()
    _use_store(monkeypatch, store)
    clock = _Clock(monkeypatch)
    first = _detector(monkeypatch)
    await _beacon(first, clock, "192.168.1.9", "discord.com", 120.0, 8)
    assert _interval(first)
    assert list(store.keys.values()) == [86400]

    restarted = _detector(monkeypatch)
    await _beacon(restarted, clock, "192.168.1.9", "discord.com", 120.0, 8, 5000.0)
    assert not _interval(restarted)
    assert restarted._stats["suspects_suppressed"] == 1


async def test_unreachable_claim_store_still_reports(monkeypatch):
    _use_store(monkeypatch, _ClaimStore(fail=True))
    clock = _Clock(monkeypatch)
    det = _detector(monkeypatch)
    await _beacon(det, clock, "192.168.1.20", "evil.com", 120.0, 8)
    assert _interval(det)


async def test_zero_realert_skips_the_claim_store(monkeypatch):
    store = _ClaimStore()
    _use_store(monkeypatch, store)
    clock = _Clock(monkeypatch)
    det = _detector(monkeypatch, realert_seconds=0)
    await _beacon(det, clock, "192.168.1.20", "evil.com", 120.0, 8)
    assert _interval(det) and not store.keys
