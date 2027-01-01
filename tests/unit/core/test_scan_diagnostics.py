import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from api.core.database import RedisBackend
from api.core.db_utils import scan_diagnostics as diag
from api.infrastructure.logging import logger_factory


def collector(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    obj = diag.ScanDiagnostics(lambda: clock.now)
    logger = Mock()
    monkeypatch.setattr(logger_factory, "get_module_logger", lambda _: logger)
    return obj, clock, logger


def test_bounded_aggregate_flush_contains_only_static_labels_and_numbers(monkeypatch):
    obj, clock, logger = collector(monkeypatch)
    for i in range(100):
        obj.record(f"api.fixture:source_{i}", 0, 2, 1, 0, 0, 0)
    obj.record("secret-pattern:*", 0, 1, 0, 1, 0, 1)
    logger.info.assert_not_called()
    assert len(obj.rows) == 33
    clock.now = 61
    obj.record("api.fixture:source_0", 60, 1, 1, 0, 0, 0)
    payload = json.loads(logger.info.call_args.args[1])
    assert len(payload["sources"]) == 33
    assert sum(x["pages"] for x in payload["sources"].values()) == 202
    assert sum(x["calls"] for x in payload["sources"].values()) == 102
    assert payload["sources"]["other"]["fallback"] == 1
    assert "secret" not in json.dumps(payload)
    assert payload["diagnostic_failures"] == 0 and obj.rows == {}
    clock.now = 90
    obj.record("api.fixture:source_0", 89, 1, 1, 0, 0, 0)
    logger.info.assert_called_once()


def test_callsite_walk_ignores_locals_and_skips_only_storage_forwarders(monkeypatch):
    outer = SimpleNamespace(
        f_globals={"__name__": "api.fixture"},
        f_code=SimpleNamespace(co_name="check_sessions"),
        f_back=None,
    )
    inner = SimpleNamespace(
        f_globals={"__name__": "api.core.database"},
        f_code=SimpleNamespace(co_name="keys"),
        f_back=outer,
    )
    monkeypatch.setattr(diag.sys, "_getframe", lambda _: inner)
    _, source = diag.begin_scan()
    assert source == "api.fixture:check_sessions"
    outer.f_code.co_name = "secret:*"
    assert diag.begin_scan()[1] == "other"


def test_callsite_walk_is_bounded_and_frames_released(monkeypatch):
    frame = SimpleNamespace(
        f_globals={"__name__": "not_api"}, f_code=SimpleNamespace(co_name="call")
    )
    frame.f_back = frame
    monkeypatch.setattr(diag.sys, "_getframe", lambda _: frame)
    assert diag.begin_scan()[1] == "other"


@pytest.mark.parametrize("method", ["keys", "scan"])
async def test_storage_results_and_original_counts_survive_logger_failure(
    monkeypatch, method
):
    obj, clock, logger = collector(monkeypatch)
    monkeypatch.setattr(diag, "_COLLECTOR", obj)
    clock.now = 61
    logger.info.side_effect = RuntimeError("synthetic log failure")
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        scan=AsyncMock(side_effect=[(3, [b"one"]), (0, [b"two"])])
    )
    if method == "keys":
        assert await backend.keys("private-pattern:*") == ["one", "two"]
        assert backend.client.scan.await_count == 2
    else:
        assert await backend.scan(0, "private-pattern:*", 1700) == (3, ["one"])
        backend.client.scan.assert_awaited_once_with(
            cursor=0, match="private-pattern:*", count=1700
        )
    assert obj.diagnostic_failures == 1


async def test_failed_scan_preserves_legacy_fallback_and_metrics(monkeypatch):
    obj, _, _ = collector(monkeypatch)
    monkeypatch.setattr(diag, "_COLLECTOR", obj)
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        scan=AsyncMock(side_effect=ConnectionError("synthetic")),
        keys=AsyncMock(return_value=[b"fallback"]),
    )
    assert await backend.keys("private:*") == ["fallback"]
    backend.client.keys.assert_awaited_once_with("private:*")
    row = next(iter(obj.rows.values()))
    assert row["pages"] == row["failed"] == row["fallback"] == 1
    assert row["completed"] == 0


@pytest.mark.parametrize("method", ["keys", "scan"])
async def test_cancel_is_propagated_and_never_falls_back(monkeypatch, method):
    obj, _, _ = collector(monkeypatch)
    monkeypatch.setattr(diag, "_COLLECTOR", obj)
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        scan=AsyncMock(side_effect=asyncio.CancelledError()), keys=AsyncMock()
    )
    with pytest.raises(asyncio.CancelledError):
        await getattr(backend, method)()
    backend.client.keys.assert_not_awaited()
    assert next(iter(obj.rows.values()))["cancelled"] == 1


async def test_real_await_chain_attributes_consumer_without_request_arguments(
    monkeypatch,
):
    from test_database_scan_failover import manager

    obj, _, _ = collector(monkeypatch)
    monkeypatch.setattr(diag, "_COLLECTOR", obj)
    db = manager([(0, [b"one"])], [])
    namespace = {"__name__": "api.fixture"}
    exec(  # noqa: S102
        "async def consume(db, request_secret):\n return await db.scan(0, request_secret, 9)\n",
        namespace,
    )
    assert await namespace["consume"](db, "sensitive-pattern:*") == (0, ["one"])
    assert list(obj.rows) == ["api.fixture:consume"]
    assert "sensitive" not in json.dumps(obj.rows)


async def test_existing_request_tracer_does_not_hide_scan_consumer(monkeypatch):
    from types import MethodType

    from test_database_scan_failover import manager

    from api.infrastructure.observability.redis_op_tracer import _wrap_method

    obj, _, _ = collector(monkeypatch)
    monkeypatch.setattr(diag, "_COLLECTOR", obj)
    db = manager([(0, [b"one"])], [])
    db.redis_backend.scan = MethodType(
        _wrap_method("scan", RedisBackend.scan), db.redis_backend
    )
    namespace = {"__name__": "api.fixture"}
    exec(  # noqa: S102
        "async def consume(db):\n return await db.scan()\n", namespace
    )
    assert await namespace["consume"](db) == (0, ["one"])
    assert list(obj.rows) == ["api.fixture:consume"]
