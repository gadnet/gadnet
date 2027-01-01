from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.printing import quota
from api.network.printing.quota import (
    current_usage,
    release_quota,
    reserve_quota,
)


class _FakeRedis:

    def __init__(self) -> None:
        self.store: dict[str, int] = {}

    async def get(self, key: str):
        return self.store.get(key)

    def pipeline(self):
        ops: list = []
        outer = self

        class _Pipe:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                pass

            def get(self, key):
                ops.append(("get", key))

            def incrby(self, key, n):
                ops.append(("incrby", key, n))
                return self

            def expire(self, key, ttl):
                ops.append(("expire", key, ttl))
                return self

            def decrby(self, key, n):
                ops.append(("decrby", key, n))
                return self

            async def execute(self):
                reads = []
                for op, *args in ops:
                    if op == "get":
                        reads.append(await outer.get(args[0]))
                    elif op == "incrby":
                        key, n = args
                        outer.store[key] = int(outer.store.get(key, 0)) + n
                    elif op == "decrby":
                        key, n = args
                        outer.store[key] = max(0, int(outer.store.get(key, 0)) - n)
                return reads

        return _Pipe()


@pytest.mark.asyncio
async def test_reserve_under_cap_allows_and_records():
    fake = _FakeRedis()
    with patch.object(quota, "daily_limits", AsyncMock(return_value=(100, 10_000))):
        ok, reason = await reserve_quota(
            redis_client=fake,
            mac="aa:bb:cc:dd:ee:01",
            pages_requested=5,
            bytes_requested=1_000,
        )
    assert ok is True
    assert reason is None
    keys = list(fake.store.keys())
    assert any(":pages" in k for k in keys)
    assert any(":bytes" in k for k in keys)


@pytest.mark.asyncio
async def test_reserve_over_page_cap_rejects():
    fake = _FakeRedis()
    with patch.object(quota, "daily_limits", AsyncMock(return_value=(10, 100_000_000))):
        await reserve_quota(
            redis_client=fake,
            mac="aa:bb:cc:dd:ee:01",
            pages_requested=8,
            bytes_requested=100,
        )
        ok, reason = await reserve_quota(
            redis_client=fake,
            mac="aa:bb:cc:dd:ee:01",
            pages_requested=5,
            bytes_requested=100,
        )
    assert ok is False
    assert reason == "pages"


@pytest.mark.asyncio
async def test_reserve_with_zero_cap_treats_as_unlimited():
    fake = _FakeRedis()
    with patch.object(quota, "daily_limits", AsyncMock(return_value=(0, 0))):
        ok, reason = await reserve_quota(
            redis_client=fake,
            mac="aa:bb:cc:dd:ee:01",
            pages_requested=999_999,
            bytes_requested=999_999_999,
        )
    assert ok is True
    assert reason is None


@pytest.mark.asyncio
async def test_release_decrements_counters():
    fake = _FakeRedis()
    with patch.object(quota, "daily_limits", AsyncMock(return_value=(100, 10_000))):
        await reserve_quota(
            redis_client=fake,
            mac="aa:bb:cc:dd:ee:01",
            pages_requested=5,
            bytes_requested=1_000,
        )
        await release_quota(
            redis_client=fake,
            mac="aa:bb:cc:dd:ee:01",
            pages_to_release=5,
            bytes_to_release=1_000,
        )
        pages, bytes_used = await current_usage(
            redis_client=fake, mac="aa:bb:cc:dd:ee:01"
        )
    assert pages == 0
    assert bytes_used == 0


async def test_quota_reservation_observes_changed_overlay(monkeypatch):
    mac = "aa:bb:cc:dd:ee:01"
    overrides = {"printer_daily_page_quota": "12", "printer_daily_bytes_quota": "1000"}
    monkeypatch.setattr("api.core.config._read_overlay_text", overrides.get)
    fake = _FakeRedis()
    request = {
        "redis_client": fake,
        "mac": mac,
        "pages_requested": 4,
        "bytes_requested": 10,
    }

    assert await reserve_quota(**request) == (True, None)
    overrides["printer_daily_page_quota"] = "6"
    assert await reserve_quota(**request) == (False, "pages")
    assert await current_usage(redis_client=fake, mac=mac) == (4, 10)


async def test_quota_read_uses_one_day_for_both_counters(monkeypatch):
    mac = "aa:bb:cc:dd:ee:01"
    fake = _FakeRedis()
    fake.store = {
        f"printer:quota:{mac}:2026-12-03:pages": 7,
        f"printer:quota:{mac}:2026-12-03:bytes": 25,
    }
    days = iter(["2026-12-03", "2026-12-04"])
    monkeypatch.setattr(quota, "_today_key", lambda: next(days))

    assert await current_usage(redis_client=fake, mac=mac) == (7, 25)
    assert await current_usage(redis_client=fake, mac=mac) == (0, 0)
