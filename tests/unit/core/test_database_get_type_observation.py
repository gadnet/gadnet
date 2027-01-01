from types import MethodType, SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import redis.asyncio as redis

from api.core import database
from api.core.database import RedisBackend


def backend():
    item = object.__new__(RedisBackend)
    item._connect = AsyncMock()
    item.client = SimpleNamespace(
        get=AsyncMock(side_effect=redis.ResponseError("WRONGTYPE synthetic")),
        type=AsyncMock(return_value=b"set"),
    )
    return item


@pytest.mark.asyncio
@pytest.mark.parametrize("traced", [False, True])
async def test_expected_native_get_retains_fresh_type_check_and_logs_source_once(
    monkeypatch,
    traced,
):
    item = backend()
    if traced:
        from api.infrastructure.observability.redis_op_tracer import _wrap_method

        item.get = MethodType(_wrap_method("get", RedisBackend.get), item)
    log = MagicMock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: log)
    namespace = {"__name__": "api.synthetic_consumer", "item": item}
    exec(  # noqa: S102
        compile(
            "async def consume():\n return await item.get('audit:private-fixture')",
            "synthetic-consumer",
            "exec",
        ),
        namespace,
    )
    assert await namespace["consume"]() is None
    assert await namespace["consume"]() is None
    assert item.client.get.await_count == 0 and item.client.type.await_count == 2
    assert log.info.call_count == 1
    assert log.info.call_args.args[1:] == ("api.synthetic_consumer:consume", "set", 1)
    assert "private-fixture" not in repr(log.info.call_args)
    assert log.debug.call_count == 2
    log.warning.assert_not_called()


@pytest.mark.asyncio
async def test_unexpected_type_still_warns_on_every_occurrence(monkeypatch):
    item = backend()
    log = MagicMock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: log)
    await item._report_wrong_key_type("public:private-fixture")
    await item._report_wrong_key_type("public:private-fixture")
    assert log.warning.call_count == 2 and item.client.type.await_count == 2
    assert log.info.call_count == 1
    assert log.info.call_args.args[-1] == 0


def test_source_cardinality_and_log_volume_are_bounded(monkeypatch):
    item = backend()
    log = MagicMock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: log)
    for i in range(30):
        namespace = {"__name__": f"api.synthetic_source_{i}", "item": item}
        exec(  # noqa: S102
            compile(
                "def consume():\n item._observe_get_type('set', True)",
                "synthetic-consumer",
                "exec",
            ),
            namespace,
        )
        namespace["consume"]()
        namespace["consume"]()
    assert log.info.call_count == 16 and len(item._get_type_observations) == 16


@pytest.mark.asyncio
async def test_plain_get_never_walks_stack_or_adds_observation(monkeypatch):
    item = backend()
    item.client.get = AsyncMock(return_value=b'{"ok":true}')
    item._observe_get_type = MagicMock()
    monkeypatch.setattr(
        database.sys,
        "_getframe",
        MagicMock(side_effect=AssertionError("no frame walk on ordinary GET")),
    )
    assert await item.get("public:plain") == {"ok": True}
    item._observe_get_type.assert_not_called()
    item.client.type.assert_not_awaited()


@pytest.mark.asyncio
async def test_string_in_native_namespace_is_still_read_and_decoded():
    item = backend()
    item.client.type = AsyncMock(return_value=b"string")
    item.client.get = AsyncMock(return_value=b'{"valid":true}')
    assert await item.get("audit:legacy-string") == {"valid": True}
    item.client.type.assert_awaited_once()
    item.client.get.assert_awaited_once()


@pytest.mark.asyncio
async def test_type_change_after_precheck_keeps_wrongtype_recheck(monkeypatch):
    item = backend()
    log = MagicMock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: log)
    item.client.type = AsyncMock(side_effect=[b"string", b"hash"])
    assert await item.get("traffic:dest:synthetic") is None
    assert item.client.type.await_count == 2 and item.client.get.await_count == 1
    assert log.debug.call_count == 1


@pytest.mark.asyncio
async def test_missing_native_key_does_not_issue_get():
    item = backend()
    item.client.type = AsyncMock(return_value=b"none")
    assert await item.get("audit:missing") is None
    item.client.get.assert_not_awaited()


@pytest.mark.asyncio
async def test_unregistered_native_key_still_gets_warning_and_fresh_type(monkeypatch):
    item = backend()
    log = MagicMock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: log)
    assert await item.get("public:unexpected-native") is None
    item.client.get.assert_awaited_once()
    item.client.type.assert_awaited_once()
    log.warning.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("marker", ["12345678901234567890123456789012", "true", "null"])
async def test_zone_application_marker_retains_raw_string_without_warning(
    monkeypatch, marker
):
    item = backend()
    item.client.get = AsyncMock(return_value=marker.encode())
    log = MagicMock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: log)
    assert await item.get("zone_application_current:aa:bb:cc:dd:ee:ff") == marker
    log.warning.assert_not_called()
