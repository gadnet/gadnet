from __future__ import annotations

import types

import pytest
from _cov_core_helpers import drain_background_tasks, make_db

from api.core import database
from api.core.health import database as health
from api.core.startup_state import StartupPhase


@pytest.fixture
def db(monkeypatch):
    return make_db(monkeypatch)


async def test_pipeline_batches_and_preserves_order(db, monkeypatch):
    mget_calls, delete_many_calls = [], []
    real_mget, real_delete_many = db.mget, db.delete_many

    async def spy_mget(keys):
        mget_calls.append(list(keys))
        return await real_mget(keys)

    async def spy_delete_many(keys):
        delete_many_calls.append(list(keys))
        return await real_delete_many(keys)

    monkeypatch.setattr(db, "mget", spy_mget)
    monkeypatch.setattr(db, "delete_many", spy_delete_many)
    pipe = db.pipeline()
    (
        pipe.set("p:a", 1)
        .set("p:b", 2, expire=7200)
        .get("p:a")
        .get("p:b")
        .get("p:c")
        .sadd("role_members:p", "x", "y")
        .srem("role_members:p", "x")
        .expire("p:a", 100)
        .get("p:a")
        .delete("p:a")
        .delete("p:b")
    )
    results = await pipe.execute()
    assert results == [True, True, 1, 2, None, 2, 1, True, 1, True, True]
    assert mget_calls == [["p:a", "p:b", "p:c"]]
    assert delete_many_calls == [["p:a", "p:b"]]
    assert pipe.operations == []
    await drain_background_tasks()


async def test_pipeline_unknown_op_and_errors(db, monkeypatch):
    pipe = database.DatabasePipeline(db)
    pipe.operations.append({"op": "bogus", "key": "x"})
    pipe.get("solo")

    async def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(db, "get", boom)
    assert await pipe.execute() == [None, None]


async def test_pipeline_batch_fallbacks(db, monkeypatch):
    await db.set("f:a", "A")

    async def boom(*a, **kw):
        raise RuntimeError("batch down")

    monkeypatch.setattr(db, "mget", boom)
    monkeypatch.setattr(db, "delete_many", boom)
    pipe = db.pipeline().get("f:a").get("f:b").delete("f:a").delete("f:b")
    assert await pipe.execute() == ["A", None, True, False]

    monkeypatch.setattr(db, "get", boom)
    monkeypatch.setattr(db, "delete", boom)
    pipe = db.pipeline().get("f:a").get("f:b").delete("f:a").delete("f:b")
    assert await pipe.execute() == [None, None, None, None]
    await drain_background_tasks()


def test_batchable_get_key_with_prefixes(monkeypatch):
    monkeypatch.setattr(database.DatabasePipeline, "_GET_ONLY_PREFIXES", ("x:",))
    assert database.DatabasePipeline._batchable_get_key("x:1") is False
    assert database.DatabasePipeline._batchable_get_key("y:1") is True
    assert database.DatabasePipeline._batchable_get_key(b"y") is True


def test_get_db_creates_singleton(monkeypatch):
    monkeypatch.setattr(database, "_db_instance", None)
    first = database.get_db()
    assert isinstance(first, database.UnifiedDatabase)
    assert database.get_db() is first


def test_get_db_too_early(monkeypatch):
    import api.core.startup_state as ss

    monkeypatch.setattr(database, "_db_instance", None)
    monkeypatch.setattr(ss, "get_phase", lambda: StartupPhase.ENV_LOADING)
    with pytest.raises(RuntimeError, match="Database accessed too early"):
        database.get_db()


def test_lazy_proxy_forwards_and_guards(monkeypatch):
    proxy = database._LazyDbProxy()
    monkeypatch.setattr(database, "_db_instance", None)
    assert bool(proxy) is False
    assert "NOT INITIALIZED" in repr(proxy)
    assert database.is_db_initialized() is False
    with pytest.raises(RuntimeError, match="accessed before initialization"):
        proxy.get  # noqa: B018
    with pytest.raises(RuntimeError, match="assigned before"):
        proxy.thing = 1
    with pytest.raises(RuntimeError, match="deleted before"):
        del proxy.thing

    class Real:
        value = 1

    real = Real()
    database.set_db(real)
    assert database.is_db_initialized() is True
    assert bool(proxy) is True and proxy.value == 1
    proxy.extra = 5
    assert real.extra == 5
    del proxy.extra
    assert not hasattr(real, "extra")
    assert "proxy" in repr(proxy)


async def test_health_check_database(db, monkeypatch):
    monkeypatch.setattr(health, "db", db)
    res = await health.check_database_health()
    assert res["status"] == "healthy"
    assert res["operations_tested"] == ["set", "get", "delete"]

    async def none_get(key):
        return None

    monkeypatch.setattr(db, "get", none_get)
    res = await health.check_database_health()
    assert res["status"] == "unhealthy"
    assert res["error"] == "Database read/write test failed"

    async def boom(*a, **kw):
        raise RuntimeError("down")

    monkeypatch.setattr(db, "set", boom)
    res = await health.check_database_health()
    assert res["status"] == "unhealthy" and res["error_type"] == "RuntimeError"
    await drain_background_tasks()


async def test_health_degraded_on_slow_operations(db, monkeypatch):
    monkeypatch.setattr(health, "db", db)
    clock = iter([0.0, 5.0, 5.0, 5.0])
    monkeypatch.setattr(health, "time", types.SimpleNamespace(time=lambda: next(clock)))
    res = await health.check_database_health()
    assert res["status"] == "degraded"
    await drain_background_tasks()


async def test_health_degraded_when_breaker_open(db, monkeypatch):
    monkeypatch.setattr(health, "db", db)
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("down")
    for _ in range(database.CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        await db._record_redis_failure()
    res = await health.check_database_health()
    assert res["circuit_breaker"]["state"] == "open"
    assert res["status"] == "degraded"


async def test_check_redis_health(db, monkeypatch):
    monkeypatch.setattr(health, "db", db)
    res = await health.check_redis_health()
    assert res["status"] == "healthy" and res["available"] is True
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("x")
    res = await health.check_redis_health()
    assert res["status"] == "unhealthy" and res["error"] == "x"
    db.use_redis = False
    assert (await health.check_redis_health())["status"] == "disabled"
    assert (await health.check_sqlite_health())["status"] == "healthy"
