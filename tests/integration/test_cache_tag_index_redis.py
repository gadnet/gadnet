import asyncio
import os
from uuid import uuid4

import pytest
from redis.asyncio import Redis

from api.cache.advanced_cache import _TAG_INDEX_ADD_LUA


@pytest.mark.parametrize(
    ("lifetimes", "expected_ttl"),
    [([300, 30], 300), ([30, 300], 300), ([0, 30], -1), ([30, 0], -1)],
)
async def test_tag_index_keeps_longest_lifetime(lifetimes, expected_ttl):
    url = os.environ.get("GADNET_TEST_REDIS_URL")
    if not url:
        pytest.skip("GADNET_TEST_REDIS_URL is required for a real Redis test")
    key = f"test:cache-tag-index:{uuid4().hex}"
    async with Redis.from_url(url, decode_responses=True) as client:
        try:
            for index, lifetime in enumerate(lifetimes):
                assert (
                    await client.eval(
                        _TAG_INDEX_ADD_LUA, 1, key, f"report-{index}", lifetime
                    )
                    == 1
                )
            remaining = await client.ttl(key)
            if expected_ttl == -1:
                assert remaining == -1
            else:
                assert expected_ttl - 1 <= remaining <= expected_ttl
            assert await client.smembers(key) == {"report-0", "report-1"}
        finally:
            await client.delete(key)


async def test_concurrent_tag_additions_preserve_longest_lifetime():
    url = os.environ.get("GADNET_TEST_REDIS_URL")
    if not url:
        pytest.skip("GADNET_TEST_REDIS_URL is required for a real Redis test")
    key = f"test:cache-tag-index:{uuid4().hex}"
    async with Redis.from_url(url, decode_responses=True) as client:
        try:
            lifetimes = [300, *range(1, 31)]
            await asyncio.gather(
                *(
                    client.eval(_TAG_INDEX_ADD_LUA, 1, key, f"report-{i}", lifetime)
                    for i, lifetime in enumerate(lifetimes)
                )
            )
            assert 299 <= await client.ttl(key) <= 300
            assert await client.scard(key) == len(lifetimes)
        finally:
            await client.delete(key)
