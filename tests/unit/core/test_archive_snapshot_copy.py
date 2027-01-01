import asyncio
import copy
import threading
from unittest.mock import AsyncMock

import pytest
from test_archive_absolute_expiry import backend

from api.infrastructure.persistence import encrypted_file_backend as module


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        123,
        1.2,
        b"x" * 1000000,
        "x" * 1000000,
        {"a": [1, b"x", {"b": True}]},
    ],
)
async def test_small_exact_builtins_avoid_thread_hop_and_remain_isolated(
    monkeypatch, value
):
    offload = AsyncMock(side_effect=AssertionError("unnecessary thread hop"))
    monkeypatch.setattr(module.asyncio, "to_thread", offload)
    source = (value, 123456789.25)
    frozen = await module._freeze_archive_record(source)
    assert frozen == source
    if isinstance(value, dict):
        value["a"].append("changed")
        assert frozen[0]["a"] == [1, b"x", {"b": True}]
    offload.assert_not_awaited()


@pytest.mark.parametrize(
    "value",
    [
        [{"a": [i]} for i in range(1000)],
        {str(i): i for i in range(1000)},
        [[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]],
    ],
)
async def test_large_or_deep_graph_is_fully_offloaded(monkeypatch, value):
    offload = AsyncMock(side_effect=lambda function, arg: function(arg))
    monkeypatch.setattr(module.asyncio, "to_thread", offload)
    source = (value, 123456789.25)
    frozen = await module._freeze_archive_record(source)
    offload.assert_awaited_once_with(copy.deepcopy, source)
    assert frozen == source
    assert frozen[0] is not value


async def test_cycle_and_alias_preserved():
    shared = []
    source = {"a": shared, "b": shared}
    frozen = await module._freeze_archive_record((source, None))
    assert frozen[0]["a"] is frozen[0]["b"]
    shared.append(shared)
    frozen = await module._freeze_archive_record((shared, None))
    assert frozen[0][0] is frozen[0]


async def test_unknown_hooks_run_only_in_worker():
    caller = threading.get_ident()
    seen = []

    class Custom(dict):
        def __deepcopy__(self, memo):
            seen.append(threading.get_ident())
            return {"copied": True}

    assert await module._freeze_archive_record((Custom(), None)) == (
        {"copied": True},
        None,
    )
    assert seen and all(worker != caller for worker in seen)


async def test_state_changed_while_copy_offloaded_rejects_snapshot(
    tmp_path, monkeypatch
):
    value = list(range(1000))
    obj = backend(tmp_path, {"key": value})

    async def offload(function, arg):
        result = function(arg)
        obj._failed_files.add(str(tmp_path / "synthetic.enc"))
        await asyncio.sleep(0)
        return result

    monkeypatch.setattr(module.asyncio, "to_thread", offload)
    assert await obj.set_if_changed_with_snapshot("key", value) == (False, None)
    obj._save_encrypted_file_unlocked.assert_not_awaited()
