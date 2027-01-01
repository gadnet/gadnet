#!/usr/bin/env python3

import time as real_time
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter import c2_beacon_detector as c2mod
from api.network.dns_filter.c2_beacon_detector import _C2BeaconDetector


def _script_clock(monkeypatch, times: list[float]) -> None:
    state = {"i": 0}

    def _t() -> float:
        i = state["i"]
        if i < len(times):
            state["i"] += 1
            return times[i]
        return times[-1] if times else 0.0

    class _Clock:
        time = staticmethod(_t)

        def __getattr__(self, name: str):
            return getattr(real_time, name)

    monkeypatch.setattr(c2mod, "time", _Clock())


def _make_detector(**overrides) -> _C2BeaconDetector:
    d = _C2BeaconDetector()
    cfg = {
        "enabled": True,
        "window_seconds": 3600,
        "threshold": 200,
        "interval_enabled": True,
        "interval_min_samples": 8,
        "interval_cv_threshold": 0.15,
        "interval_min_seconds": 2.0,
        "interval_max_seconds": 3600.0,
    }
    cfg.update(overrides)
    d.configure(**cfg)
    return d


@pytest.mark.asyncio
async def test_regular_interval_is_flagged(monkeypatch):
    det = _make_detector()
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    _script_clock(monkeypatch, [60.0 * i for i in range(8)])

    for _ in range(8):
        await det.observe("192.168.1.50", "beacon.evil.com")

    interval_suspects = [s for s in det.list_recent() if s["kind"] == "interval"]
    assert interval_suspects, "regular beacon should produce an interval suspect"
    s = interval_suspects[0]
    assert s["registered_domain"] == "evil.com"
    assert abs(s["mean_interval_s"] - 60.0) < 1e-6
    assert s["cv"] < 0.15
    assert s["samples"] >= 8


@pytest.mark.asyncio
async def test_irregular_intervals_not_flagged(monkeypatch):
    det = _make_detector()
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    times = [0.0]
    for gap in (5, 200, 8, 300, 12, 250, 20):
        times.append(times[-1] + gap)
    _script_clock(monkeypatch, times)

    for _ in range(len(times)):
        await det.observe("192.168.1.51", "beacon.evil.com")

    assert not any(s["kind"] == "interval" for s in det.list_recent())


@pytest.mark.asyncio
async def test_too_few_samples_not_flagged(monkeypatch):
    det = _make_detector()
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    _script_clock(monkeypatch, [0.0, 60.0, 120.0, 180.0])

    for _ in range(4):
        await det.observe("192.168.1.52", "beacon.evil.com")

    assert det.list_recent() == []


@pytest.mark.asyncio
async def test_mean_period_outside_band_not_flagged(monkeypatch):
    det = _make_detector(interval_min_seconds=2.0)
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    _script_clock(monkeypatch, [0.5 * i for i in range(8)])

    for _ in range(8):
        await det.observe("192.168.1.53", "beacon.evil.com")

    assert not any(s["kind"] == "interval" for s in det.list_recent())


@pytest.mark.asyncio
async def test_interval_subtoggle_off(monkeypatch):
    det = _make_detector(interval_enabled=False)
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    _script_clock(monkeypatch, [60.0 * i for i in range(8)])

    for _ in range(8):
        await det.observe("192.168.1.54", "beacon.evil.com")

    assert not any(s["kind"] == "interval" for s in det.list_recent())


@pytest.mark.asyncio
async def test_disabled_detector_ignores_everything(monkeypatch):
    det = _C2BeaconDetector()
    _script_clock(monkeypatch, [60.0 * i for i in range(8)])

    for _ in range(8):
        await det.observe("192.168.1.55", "beacon.evil.com")

    assert det.list_recent() == []


@pytest.mark.asyncio
async def test_subdomain_count_signal_still_emits(monkeypatch):
    det = _make_detector(threshold=5, interval_enabled=False)
    monkeypatch.setattr(det, "_emit_audit", AsyncMock())
    monkeypatch.setattr(c2mod.time, "time", lambda: 100.0)

    for i in range(5):
        await det.observe("192.168.1.56", f"sub{i}.evil.com")

    count_suspects = [s for s in det.list_recent() if s["kind"] == "count"]
    assert count_suspects, "subdomain fan-out should still emit a count suspect"
    assert count_suspects[0]["unique_subdomains"] >= 5
