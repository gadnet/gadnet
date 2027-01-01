from __future__ import annotations

import pytest

from api.core.database import DatabasePipeline


class _RecordingDb:

    def __init__(self):
        self.calls: list[tuple[str, tuple]] = []

    async def get(self, key):
        self.calls.append(("get", (key,)))
        return f"v:{key}"

    async def mget(self, keys):
        self.calls.append(("mget", tuple(keys)))
        return [f"v:{k}" for k in keys]

    async def delete(self, key):
        self.calls.append(("delete", (key,)))
        return True

    async def delete_many(self, keys):
        self.calls.append(("delete_many", tuple(keys)))
        return [True] * len(keys)

    async def set(self, key, value, expire=None):
        self.calls.append(("set", (key, value)))
        return True


@pytest.fixture
def db():
    return _RecordingDb()


@pytest.mark.asyncio
async def test_consecutive_deletes_collapse_into_one_call(db):
    pipe = DatabasePipeline(db)
    for i in range(5):
        pipe.delete(f"cache:{i}")
    results = await pipe.execute()

    assert [name for name, _ in db.calls] == ["delete_many"]
    assert db.calls[0][1] == ("cache:0", "cache:1", "cache:2", "cache:3", "cache:4")
    assert results == [True] * 5


@pytest.mark.asyncio
async def test_single_delete_is_not_batched(db):
    pipe = DatabasePipeline(db)
    pipe.delete("cache:solo")
    await pipe.execute()
    assert [name for name, _ in db.calls] == ["delete"]


@pytest.mark.asyncio
async def test_interleaved_write_preserves_order(db):
    pipe = DatabasePipeline(db)
    pipe.delete("a").set("b", 1).delete("c").delete("d")
    results = await pipe.execute()

    assert [name for name, _ in db.calls] == ["delete", "set", "delete_many"]
    assert len(results) == 4


@pytest.mark.asyncio
async def test_gets_and_deletes_batch_independently(db):
    pipe = DatabasePipeline(db)
    pipe.get("g1").get("g2").delete("d1").delete("d2")
    results = await pipe.execute()

    assert [name for name, _ in db.calls] == ["mget", "delete_many"]
    assert results == ["v:g1", "v:g2", True, True]


@pytest.mark.asyncio
async def test_delete_batch_falls_back_when_bulk_call_fails(db):
    async def _boom(_keys):
        raise RuntimeError("redis down")

    db.delete_many = _boom
    pipe = DatabasePipeline(db)
    pipe.delete("a").delete("b")
    results = await pipe.execute()

    assert [name for name, _ in db.calls] == ["delete", "delete"]
    assert results == [True, True]


class TestGetOnlyPrefixesAreGone:

    def test_no_prefix_is_excluded_from_get_batching(self):
        assert DatabasePipeline._GET_ONLY_PREFIXES == ()

    @pytest.mark.parametrize(
        "key",
        ["cache_meta:x", "audit_chain:head", "reconciler:zone_hash:br-lan", "users:a"],
    )
    def test_previously_excluded_keys_are_batchable(self, key: str):
        assert DatabasePipeline._batchable_get_key(key) is True
