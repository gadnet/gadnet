#!/usr/bin/env python3

from __future__ import annotations

import pytest

from api.network.traffic_accounting.aggregator import (
    CACHE_KEY_PREFIX,
    traffic_destinations_aggregator,
)


def _result(count: int) -> dict:
    return {
        "device_id": "all",
        "items": [{"ip": "1.2.3.4"}] * count,
        "count": count,
        "summary": {
            "total_bytes_out": count,
            "total_bytes_in": count,
            "unique_destinations": count,
            "total_connections": count,
            "top_talker": None,
        },
        "aggregated_at": "2026-06-29T00:00:00+00:00",
    }


class _FakeDb:

    def __init__(self, writes: list[tuple[str, int | None]]):
        self._writes = writes

    async def get(self, key):
        return None

    async def set(self, key, value, expire=None):
        self._writes.append((key, expire))
        return True


@pytest.fixture
def cache_writes(monkeypatch):
    from api.core import database as db_mod

    writes: list[tuple[str, int | None]] = []
    monkeypatch.setattr(db_mod, "_db_instance", _FakeDb(writes))
    return writes


@pytest.mark.asyncio
async def test_empty_aggregate_not_cached(cache_writes, monkeypatch):
    async def _empty(device_ids, **_kw):
        return _result(0)

    monkeypatch.setattr(traffic_destinations_aggregator, "summarize", _empty)
    res = await traffic_destinations_aggregator.get_cached(
        None, limit=50, direction="both"
    )
    assert res["count"] == 0
    assert cache_writes == []


@pytest.mark.asyncio
async def test_nonempty_aggregate_cached(cache_writes, monkeypatch):
    async def _full(device_ids, **_kw):
        return _result(1)

    monkeypatch.setattr(traffic_destinations_aggregator, "summarize", _full)
    res = await traffic_destinations_aggregator.get_cached(
        None, limit=50, direction="both"
    )
    assert res["count"] == 1
    assert len(cache_writes) == 1
    expected_key = f"{CACHE_KEY_PREFIX}v2:all:both:50:72h:internet+local+router"
    assert cache_writes[0][0] == expected_key
