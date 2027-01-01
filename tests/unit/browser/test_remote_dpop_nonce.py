from __future__ import annotations

import asyncio
import time
from unittest.mock import patch

from api.browser import store

SID = "session-1"


def test_a_replaced_nonce_stays_valid_for_the_grace(fake_db):
    async def run():
        first = await store.new_nonce(SID)
        second = await store.new_nonce(SID)
        assert await store.nonce_matches(SID, second)
        assert await store.nonce_matches(SID, first)
        assert not await store.nonce_matches(SID, "never-issued")
        assert not await store.nonce_matches(SID, None)
        assert not await store.nonce_matches("other-session", first)
        later = time.time() + store.dpop_nonce_grace_seconds() + 1
        with patch.object(store.time, "time", return_value=later):
            assert not await store.nonce_matches(SID, first)
            assert await store.nonce_matches(SID, second)

    asyncio.run(run())


def test_concurrent_issues_each_keep_their_own_nonce(fake_db):

    async def run():
        issued = await asyncio.gather(*(store.new_nonce(SID) for _ in range(4)))
        for nonce in issued:
            assert await store.nonce_matches(SID, nonce)

    asyncio.run(run())


def test_the_recent_record_carries_the_grace_as_its_ttl(fake_db):
    async def run():
        nonce = await store.new_nonce(SID)
        key = store._recent_nonce_key(SID, nonce)
        assert fake_db.ttl[key] == store.dpop_nonce_grace_seconds()
        assert nonce not in key

    asyncio.run(run())


def test_the_grace_is_bounded():
    with patch.object(store, "_get_system_value", return_value=100000):
        assert store.dpop_nonce_grace_seconds() == 120
    with patch.object(store, "_get_system_value", return_value=0):
        assert store.dpop_nonce_grace_seconds() == 5
