from types import SimpleNamespace

import pytest

from api.core import database
from api.core.lifespan_context import LifespanContext
from api.startup import lifespan


@pytest.mark.parametrize("lock_delete_fails", [False, True])
async def test_recovery_preserves_live_heartbeat_and_follows_redis_readiness(
    monkeypatch, lock_delete_fails
):
    state = {"restart:in_progress": "stale", "restart:heartbeat": "active"}
    events = []

    async def ready(ctx, bus, timeout):
        events.append("redis.ready")
        return True

    async def delete(key):
        events.append(f"delete:{key}")
        if lock_delete_fails:
            raise ConnectionError("transient delete failure")
        return state.pop(key, None) is not None

    async def recover():
        events.append("recovery")
        assert state["restart:heartbeat"] == "active"
        return {"recovery_performed": False}

    monkeypatch.setattr(lifespan, "IS_WINDOWS", False)
    monkeypatch.setattr(lifespan, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(lifespan, "_check_redis_connectivity", ready)
    monkeypatch.setattr(
        database, "db", SimpleNamespace(delete=delete, startup_recovery=recover)
    )

    await lifespan._restore_startup_database(LifespanContext(), SimpleNamespace())

    assert events == ["redis.ready", "delete:restart:in_progress", "recovery"]
    assert state["restart:heartbeat"] == "active"
    assert ("restart:in_progress" in state) is lock_delete_fails
