#!/usr/bin/env python3

from __future__ import annotations

import importlib

import pytest

pwa = importlib.import_module("api.admin.pwa")


class FakeDB:

    def __init__(self, rows: dict[str, dict], order: list[str]):
        self._rows = rows
        self._order = order
        self.zrevrange_calls: list[tuple[int, int]] = []

    async def zrevrange(self, key: str, start: int, stop: int):
        self.zrevrange_calls.append((start, stop))
        return self._order[start : stop + 1]

    async def mget(self, keys: list[str]):
        return [self._rows.get(k) for k in keys]


def _row(event_id: str, event_type: str, username: str, timestamp: str) -> dict:
    return {
        "event_id": event_id,
        "event_type": event_type,
        "username": username,
        "timestamp": timestamp,
        "severity": "low",
        "ip_address": "192.0.2.10",
        "user_agent": "Mozilla/5.0",
        "details": {"path": "/admin/api/dashboard"},
        "user_uuid": "uuid-" + event_id,
        "correlation_id": "corr-" + event_id,
        "request_id": "req-" + event_id,
        "prev_hash": "deadbeef",
    }


def _install(monkeypatch, rows: list[dict], **knobs) -> FakeDB:
    keyed = {f"security_event:{r['event_id']}": r for r in rows}
    order = [f"security_event:{r['event_id']}" for r in rows]
    fake = FakeDB(keyed, order)
    monkeypatch.setattr(pwa, "db", fake)

    settings = {
        "DASHBOARD_ACTIVITY_EXCLUDED_EVENTS": "api_access",
        "DASHBOARD_ACTIVITY_SCAN_WINDOW": 10,
        "DASHBOARD_ACTIVITY_SCAN_WINDOW_MAX": 20,
        "DASHBOARD_ACTIVITY_ITEMS": 5,
    }
    settings.update(knobs)

    config_mod = importlib.import_module("api.core.config")
    monkeypatch.setattr(
        config_mod,
        "_get_system_value",
        lambda key, default, _cast=None: settings.get(key, default),
    )
    return fake


@pytest.mark.asyncio
async def test_denylisted_events_are_dropped(monkeypatch):
    _install(
        monkeypatch,
        [
            _row("a1", "api_access", "admin", "2026-08-31T10:00:05"),
            _row("a2", "api_access", "admin", "2026-08-31T10:00:04"),
            _row("d1", "device_blocked", "admin", "2026-08-31T10:00:03"),
        ],
    )

    result = await pwa._get_recent_activity_batch()

    assert [item["event_type"] for item in result] == ["device_blocked"]


@pytest.mark.asyncio
async def test_consecutive_duplicates_collapse_with_count(monkeypatch):
    _install(
        monkeypatch,
        [
            _row("d3", "device_blocked", "admin", "2026-08-31T10:00:30"),
            _row("d2", "device_blocked", "admin", "2026-08-31T10:00:20"),
            _row("d1", "device_blocked", "admin", "2026-08-31T10:00:10"),
        ],
    )

    result = await pwa._get_recent_activity_batch()

    assert len(result) == 1
    group = result[0]
    assert group["count"] == 3
    assert group["event_id"] == "d3"
    assert group["timestamp"] == "2026-08-31T10:00:30"
    assert group["first_timestamp"] == "2026-08-31T10:00:10"


@pytest.mark.asyncio
async def test_non_consecutive_repeat_starts_a_new_group(monkeypatch):
    _install(
        monkeypatch,
        [
            _row("d2", "device_blocked", "admin", "2026-08-31T10:00:30"),
            _row("z1", "zone_creation_completed", "admin", "2026-08-31T10:00:20"),
            _row("d1", "device_blocked", "admin", "2026-08-31T10:00:10"),
        ],
    )

    result = await pwa._get_recent_activity_batch()

    assert [item["event_type"] for item in result] == [
        "device_blocked",
        "zone_creation_completed",
        "device_blocked",
    ]
    assert [item["count"] for item in result] == [1, 1, 1]


@pytest.mark.asyncio
async def test_same_event_different_user_does_not_merge(monkeypatch):
    _install(
        monkeypatch,
        [
            _row("d2", "device_blocked", "admin", "2026-08-31T10:00:20"),
            _row("d1", "device_blocked", "operator", "2026-08-31T10:00:10"),
        ],
    )

    result = await pwa._get_recent_activity_batch()

    assert [item["username"] for item in result] == ["admin", "operator"]


@pytest.mark.asyncio
async def test_second_pass_runs_once_when_first_window_is_all_noise(monkeypatch):
    noise = [
        _row(f"n{i}", "api_access", "admin", f"2026-08-31T10:00:{59 - i:02d}")
        for i in range(10)
    ]
    buried = [_row("d1", "device_blocked", "admin", "2026-08-31T09:00:00")]
    fake = _install(monkeypatch, noise + buried)

    result = await pwa._get_recent_activity_batch()

    assert [item["event_type"] for item in result] == ["device_blocked"]
    assert fake.zrevrange_calls == [(0, 9), (10, 19)]


@pytest.mark.asyncio
async def test_no_second_pass_when_first_window_fills_the_limit(monkeypatch):
    rows = [
        _row(f"e{i}", f"event_type_{i}", "admin", f"2026-08-31T10:00:{59 - i:02d}")
        for i in range(5)
    ]
    fake = _install(monkeypatch, rows)

    result = await pwa._get_recent_activity_batch()

    assert len(result) == 5
    assert fake.zrevrange_calls == [(0, 9)]


@pytest.mark.asyncio
async def test_item_shape_drops_pii_fields(monkeypatch):
    _install(
        monkeypatch, [_row("d1", "device_blocked", "admin", "2026-08-31T10:00:00")]
    )

    result = await pwa._get_recent_activity_batch()

    assert set(result[0]) == {
        "event_id",
        "event_type",
        "username",
        "severity",
        "timestamp",
        "first_timestamp",
        "count",
    }


@pytest.mark.asyncio
async def test_redis_failure_returns_empty_list(monkeypatch):

    class ExplodingDB:
        async def zrevrange(self, *args, **kwargs):
            raise ConnectionError("redis is down")

    monkeypatch.setattr(pwa, "db", ExplodingDB())

    assert await pwa._get_recent_activity_batch() == []


@pytest.mark.asyncio
async def test_excluded_events_are_operator_tunable(monkeypatch):
    _install(
        monkeypatch,
        [
            _row("m1", "metric", "admin", "2026-08-31T10:00:20"),
            _row("d1", "device_blocked", "admin", "2026-08-31T10:00:10"),
        ],
        DASHBOARD_ACTIVITY_EXCLUDED_EVENTS="metric,device_blocked",
    )

    assert await pwa._get_recent_activity_batch() == []
