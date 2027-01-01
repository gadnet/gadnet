from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.certificates.network import ip_binding
from api.certificates.network import revocation_recovery as recovery


@pytest.fixture
def env(monkeypatch):
    clock = [1000.0]
    store = {
        "cert_revocation_pending:42": {
            "serial": "42",
            "marker": {"serial": "42", "reason": "key_compromise"},
            "attempts": 0,
            "next_attempt_at": 0,
        },
        "zone_assignment:cert:42": {"is_active": True, "zone_id": "admin"},
    }

    async def get(key):
        return store.get(key)

    async def set_value(key, value, **kwargs):
        store[key] = value
        return True

    async def delete(key):
        store.pop(key, None)

    async def delete_confirmed(key):
        await delete(key)
        return True

    async def scan(cursor, match, count):
        return 0, [key for key in store if key.startswith(recovery.PREFIX)]

    monkeypatch.setattr(
        recovery,
        "db",
        SimpleNamespace(
            get=get,
            set=set_value,
            delete=delete,
            delete_durable=delete_confirmed,
            scan=scan,
        ),
    )
    monkeypatch.setattr(recovery.time, "time", lambda: clock[0])
    manager = SimpleNamespace(
        get_binding=AsyncMock(return_value=object()),
        unbind=AsyncMock(return_value=False),
    )
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    return SimpleNamespace(store=store, clock=clock, manager=manager)


@pytest.mark.asyncio
async def test_failed_teardown_denies_certificate_and_retries_with_backoff(env):
    await recovery.recover_revocations()
    assert "cert_revoked:42" in env.store
    assert env.store["zone_assignment:cert:42"]["is_active"] is False
    assert env.store["cert_revocation_pending:42"]["attempts"] == 1
    await recovery.recover_revocations()
    assert env.manager.unbind.await_count == 1
    env.clock[0] += 3601
    env.manager.unbind.return_value = True
    await recovery.recover_revocations()
    assert "cert_revocation_pending:42" not in env.store
    assert "cert_revoked:42" in env.store


@pytest.mark.asyncio
async def test_already_removed_binding_finishes_revocation(env):
    env.manager.get_binding.return_value = None
    await recovery.recover_revocations()
    env.manager.unbind.assert_not_awaited()
    assert "cert_revocation_pending:42" not in env.store


@pytest.mark.parametrize(
    "stage", ["retry", "marker", "binding", "assignment", "delete"]
)
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_recovery_keeps_retry_after_unconfirmed_ack(env, monkeypatch, stage, ack):
    env.manager.unbind.return_value = ack if stage == "binding" else True
    set_value = recovery.db.set
    targets = {
        "retry": "cert_revocation_pending:42",
        "marker": "cert_revoked:42",
        "assignment": "zone_assignment:cert:42",
    }

    async def checked_set(key, value, **kwargs):
        if key == targets.get(stage):
            return ack
        return await set_value(key, value, **kwargs)

    async def partial_delete(key):
        env.store.pop(key, None)
        return ack

    monkeypatch.setattr(recovery.db, "set", checked_set)
    if stage == "delete":
        monkeypatch.setattr(recovery.db, "delete", partial_delete)
        monkeypatch.setattr(recovery.db, "delete_durable", partial_delete)
    await recovery.recover_revocations()
    assert "cert_revocation_pending:42" in env.store


@pytest.mark.parametrize("record", [{}, False])
async def test_recovery_keeps_job_for_invalid_native_binding(env, monkeypatch, record):
    env.store["cert_ip_binding:42"] = record
    monkeypatch.setattr(ip_binding, "_get_db", lambda: recovery.db)
    monkeypatch.setattr(
        ip_binding, "cert_ip_binding_manager", ip_binding.CertificateIPBindingManager()
    )
    await recovery.recover_revocations()
    assert "cert_revocation_pending:42" in env.store
    assert env.store["cert_ip_binding:42"] == record
