from __future__ import annotations

from typing import Any

import pytest

from api.core.database import DatabasePipeline


class _StubDb:

    def __init__(self, values: dict[str, Any] | None = None, mget_raises: bool = False):
        self.values = values or {}
        self.mget_raises = mget_raises
        self.calls: list[tuple[str, Any]] = []

    async def get(self, key):
        self.calls.append(("get", key))
        return self.values.get(key)

    async def mget(self, keys):
        self.calls.append(("mget", list(keys)))
        if self.mget_raises:
            raise RuntimeError("mget unavailable")
        return [self.values.get(k) for k in keys]

    async def set(self, key, value, expire=None):
        self.calls.append(("set", key))
        return True

    async def delete(self, key):
        self.calls.append(("delete", key))
        return True

    async def sadd(self, key, *members):
        self.calls.append(("sadd", key))
        return len(members)

    async def srem(self, key, *members):
        self.calls.append(("srem", key))
        return len(members)

    async def expire(self, key, seconds):
        self.calls.append(("expire", key))
        return True


@pytest.mark.asyncio
async def test_consecutive_gets_use_single_mget():
    db = _StubDb({"device_info:a": {"mac": "a"}, "device_info:c": {"mac": "c"}})
    pipe = DatabasePipeline(db)
    pipe.get("device_info:a").get("device_info:b").get("device_info:c")
    results = await pipe.execute()

    assert results == [{"mac": "a"}, None, {"mac": "c"}]
    assert db.calls == [("mget", ["device_info:a", "device_info:b", "device_info:c"])]


@pytest.mark.asyncio
async def test_single_get_stays_on_get_path():
    db = _StubDb({"k1": "v1"})
    pipe = DatabasePipeline(db)
    pipe.get("k1")
    assert await pipe.execute() == ["v1"]
    assert db.calls == [("get", "k1")]


@pytest.mark.asyncio
async def test_interleaved_writes_preserve_order_and_split_batches():
    db = _StubDb({"a": 1, "b": 2, "c": 3, "d": 4})
    pipe = DatabasePipeline(db)
    pipe.get("a").get("b").set("x", "y").get("c").get("d")
    results = await pipe.execute()

    assert results == [1, 2, True, 3, 4]
    assert db.calls == [
        ("mget", ["a", "b"]),
        ("set", "x"),
        ("mget", ["c", "d"]),
    ]


@pytest.mark.asyncio
async def test_formerly_get_only_prefixes_are_now_batched():
    db = _StubDb({"audit_chain:head": "deadbeef", "a": 1, "b": 2})
    pipe = DatabasePipeline(db)
    pipe.get("a").get("audit_chain:head").get("b")
    results = await pipe.execute()

    assert results == [1, "deadbeef", 2]
    assert db.calls == [("mget", ["a", "audit_chain:head", "b"])]


@pytest.mark.asyncio
async def test_mget_failure_falls_back_to_sequential_gets():
    db = _StubDb({"a": 1, "b": 2}, mget_raises=True)
    pipe = DatabasePipeline(db)
    pipe.get("a").get("b")
    results = await pipe.execute()

    assert results == [1, 2]
    assert db.calls[0][0] == "mget"
    assert db.calls[1:] == [("get", "a"), ("get", "b")]


@pytest.mark.asyncio
async def test_single_op_error_returns_none_for_that_op_only():
    class _FailingGetDb(_StubDb):
        async def get(self, key):
            self.calls.append(("get", key))
            if key == "boom":
                raise RuntimeError("kaput")
            return self.values.get(key)

    db = _FailingGetDb({"a": 1})
    pipe = DatabasePipeline(db)
    pipe.get("boom").set("x", "y").get("a")
    results = await pipe.execute()
    assert results == [None, True, 1]


@pytest.mark.asyncio
async def test_operations_cleared_after_execute():
    db = _StubDb({"a": 1})
    pipe = DatabasePipeline(db)
    pipe.get("a")
    await pipe.execute()
    assert pipe.operations == []
    assert await pipe.execute() == []


@pytest.mark.asyncio
async def test_mixed_ops_full_matrix_order():
    db = _StubDb({"g1": "x", "g2": "y"})
    pipe = DatabasePipeline(db)
    pipe.sadd("s", "m1").get("g1").get("g2").delete("d").expire("e", 30).srem("s", "m1")
    results = await pipe.execute()

    assert results == [1, "x", "y", True, True, 1]
    assert [c[0] for c in db.calls] == ["sadd", "mget", "delete", "expire", "srem"]
