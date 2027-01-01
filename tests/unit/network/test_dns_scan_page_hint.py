from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from api.core.database import RedisBackend, UnifiedDatabase
from api.network.dns_filter import _storage


class Rule(BaseModel):
    index: int
    enabled: bool = True


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [100, 500, 1000])
async def test_complete_nonempty_rules_keep_validation_filter_sort_and_fresh_reads(
    monkeypatch, count
):
    values = {f"rule:{i}": {"index": i, "enabled": i % 2 == 0} for i in range(1201)}
    values["rule:bad"] = {"index": "invalid"}
    values["rule:missing"] = None
    names = [*values, "excluded"]

    async def scan(cursor=0, match="*", count=100):
        end = min(cursor + count, len(names))
        return (end if end < len(names) else 0, names[cursor:end])

    fake = SimpleNamespace(
        scan=AsyncMock(side_effect=scan),
        mget=AsyncMock(side_effect=lambda keys: [values[k] for k in keys]),
    )
    monkeypatch.setattr(_storage, "db", fake)
    result = await _storage.scan_and_load(
        "rule:*",
        Rule,
        scan_count=count,
        key_filter=lambda key: key != "excluded",
        filter_fn=lambda rule: rule.enabled,
        sort_key=lambda rule: -rule.index,
    )
    assert [rule.index for rule in result] == list(range(1200, -1, -2))
    assert all(len(call.args[0]) <= 100 for call in fake.mget.await_args_list)
    assert {key for call in fake.mget.await_args_list for key in call.args[0]} == set(
        values
    )
    assert all(call.kwargs["count"] == count for call in fake.scan.await_args_list)
    values["rule:new"] = {"index": 1300}
    names.append("rule:new")
    result = await _storage.scan_and_load(
        "rule:*", Rule, scan_count=count, key_filter=lambda key: key != "excluded"
    )
    assert result[-1].index == 1300


@pytest.mark.asyncio
async def test_oversized_scan_reply_keeps_value_reads_bounded(monkeypatch):
    names = [f"rule:{i}" for i in range(1203)]
    fake = SimpleNamespace(
        scan=AsyncMock(return_value=(0, names)),
        mget=AsyncMock(
            side_effect=lambda keys: [{"index": int(k.split(":")[1])} for k in keys]
        ),
    )
    monkeypatch.setattr(_storage, "db", fake)
    result = await _storage.scan_and_load("rule:*", Rule, scan_count=500)
    assert len(result) == len(names)
    assert [len(call.args[0]) for call in fake.mget.await_args_list] == [100] * 12 + [3]


@pytest.mark.asyncio
async def test_real_scan_failover_keeps_all_file_pages_and_reads(monkeypatch):
    names = [f"rule:{i}" for i in range(1201)]
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        scan=AsyncMock(side_effect=ConnectionError("synthetic fault"))
    )
    db = object.__new__(UnifiedDatabase)
    db.redis_backend = backend
    db.file_backend = SimpleNamespace(keys=AsyncMock(return_value=names))
    db._should_attempt_redis = AsyncMock(return_value=True)
    db._record_redis_success = AsyncMock()
    db._record_redis_failure = AsyncMock()
    db.mget = AsyncMock(
        side_effect=lambda keys: [{"index": int(k.split(":")[1])} for k in keys]
    )
    monkeypatch.setattr(_storage, "db", db)
    result = await _storage.scan_and_load("rule:*", Rule, scan_count=500)
    assert [rule.index for rule in result] == list(range(1201))
    assert backend.client.scan.await_count == 1
    assert db.file_backend.keys.await_count == 3
    assert all(len(call.args[0]) <= 100 for call in db.mget.await_args_list)
    db._record_redis_failure.assert_awaited_once()
    db._record_redis_success.assert_not_awaited()


@pytest.mark.asyncio
async def test_default_hint_and_empty_eof_remain_bounded(monkeypatch):
    fake = SimpleNamespace(scan=AsyncMock(return_value=(0, [])), mget=AsyncMock())
    monkeypatch.setattr(_storage, "db", fake)
    assert await _storage.scan_and_load("rule:*", Rule) == []
    fake.scan.assert_awaited_once_with(cursor=0, match="rule:*", count=500)
    fake.mget.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [0, -1, 1001])
async def test_hint_bound_rejects_unbounded_work_before_io(monkeypatch, count):
    fake = SimpleNamespace(scan=AsyncMock())
    monkeypatch.setattr(_storage, "db", fake)
    with pytest.raises(ValueError, match="scan_count"):
        await _storage.scan_and_load("rule:*", Rule, scan_count=count)
    fake.scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_storage_error_is_not_an_empty_success(monkeypatch):
    fake = SimpleNamespace(
        scan=AsyncMock(side_effect=OSError("synthetic storage failure"))
    )
    monkeypatch.setattr(_storage, "db", fake)
    with pytest.raises(OSError):
        await _storage.scan_and_load("rule:*", Rule, scan_count=500)
