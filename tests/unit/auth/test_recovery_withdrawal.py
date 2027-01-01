import asyncio
import copy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.auth.recovery import withdrawal as w


class JournalDb:
    def __init__(self):
        self.rows = {}
        self.fail_writes = False

    async def get(self, key):
        return copy.deepcopy(self.rows.get(key))

    async def set(self, key, value):
        if self.fail_writes:
            return False
        self.rows[key] = copy.deepcopy(value)
        return True

    async def delete(self, key):
        return self.rows.pop(key, None) is not None

    async def scan_iter(self, *, match, count):
        for key in list(self.rows):
            if key.startswith(w._PREFIX):
                yield key


@pytest.fixture
def journal(monkeypatch):
    from api.infrastructure.logging.audit_logger import audit_logger

    db = JournalDb()
    monkeypatch.setattr(audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(w, "db", db)
    monkeypatch.setattr(w, "_lock", asyncio.Lock())
    return db


async def test_partial_work_is_resumed_without_replaying_confirmed_channels(
    journal, monkeypatch
):
    calls = []
    fail = True

    async def withdraw(channel, username):
        calls.append((channel, username))
        if channel == "ssh" and fail:
            raise RuntimeError("helper failed")
        return (2 if channel == "certificates" else 0), True

    monkeypatch.setattr(w, "_withdraw_channel", withdraw)
    await w.prepare_withdrawal("admin")
    first = await w.run_withdrawal("admin")
    assert first.pending_channels == ["ssh"]
    assert first.cert_bindings_revoked == 2
    assert len(journal.rows) == 1
    fail = False
    calls.clear()
    restarted = JournalDb()
    restarted.rows = copy.deepcopy(journal.rows)
    monkeypatch.setattr(w, "db", restarted)
    monkeypatch.setattr(w, "_lock", asyncio.Lock())
    await w.retry_pending_withdrawals()
    assert calls == [("ssh", "admin")]
    assert restarted.rows == {}


async def test_partial_certificate_count_and_false_result_are_retained(
    journal, monkeypatch
):
    async def withdraw(channel, username):
        return (2, False) if channel == "certificates" else (0, True)

    monkeypatch.setattr(w, "_withdraw_channel", withdraw)
    await w.prepare_withdrawal("admin")
    result = await w.run_withdrawal("admin")
    assert result.complete is False
    assert result.pending_channels == ["certificates"]
    assert (await journal.get(w._key("admin")))["cert_bindings_revoked"] == 2


async def test_unwritable_journal_cannot_be_prepared(journal):
    journal.fail_writes = True
    with pytest.raises(RuntimeError, match="persist"):
        await w.prepare_withdrawal("admin")
    assert journal.rows == {}


async def test_preparing_again_preserves_partial_progress(journal):
    await w.prepare_withdrawal("admin")
    row = await journal.get(w._key("admin"))
    row["completed"] = ["ssh"]
    await journal.set(w._key("admin"), row)
    await w.prepare_withdrawal("admin")
    assert (await journal.get(w._key("admin")))["completed"] == ["ssh"]


async def test_ssh_false_is_an_incomplete_channel(monkeypatch):
    from api.admin.ssh import service

    monkeypatch.setattr(service, "withdraw_all", AsyncMock(return_value=False))
    with pytest.raises(RuntimeError, match="SSH"):
        await w._withdraw_channel("ssh", "admin")


async def test_verified_phrase_is_journaled_before_credentials_are_erased(
    journal, monkeypatch
):
    from api.auth.recovery import manager as m

    manager = m.AdminRecoveryManager()
    db = SimpleNamespace(
        get_user_safe=AsyncMock(return_value={"is_admin": True}),
        get=journal.get,
        set=journal.set,
    )

    async def set_value(key, value, **kwargs):
        return await journal.set(key, value)

    db.set = set_value
    monkeypatch.setattr(m, "db", db)
    monkeypatch.setattr(
        manager, "validate_recovery_seed_hash", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(manager, "_log_recovery_event", AsyncMock())

    async def erase(username):
        assert w._key(username) in journal.rows

    monkeypatch.setattr(manager, "_clear_admin_webauthn_credentials", erase)
    for method in (
        "_invalidate_admin_sessions",
        "_clear_admin_device_fingerprints",
        "_clear_admin_trusted_devices",
        "_invalidate_used_seed",
    ):
        monkeypatch.setattr(manager, method, AsyncMock())
    assert await manager.process_admin_recovery_hash("admin", "ab" * 32) is True


async def test_retry_loop_releases_on_shutdown(journal, monkeypatch):
    entered = asyncio.Event()

    async def retry():
        entered.set()

    monkeypatch.setattr(w, "retry_pending_withdrawals", retry)
    task = asyncio.create_task(w.withdrawal_retry_loop())
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_journal_prefix_is_encrypted():
    from api.core.database import RedisBackend

    backend = RedisBackend.__new__(RedisBackend)
    assert backend._is_sensitive_key(w._key("admin"))


async def test_certificate_snapshot_precedes_deletion_and_deduplicates(monkeypatch):
    from api.certificates.network import ip_binding

    rows = ["A", "B", "C"]
    removed = []

    async def page(limit, cursor):
        if cursor == 0:
            return [SimpleNamespace(certificate_serial=rows[0])], 1
        return [
            SimpleNamespace(certificate_serial=serial) for serial in rows[1:] + ["A"]
        ], 0

    async def unbind(serial):
        rows.remove(serial)
        removed.append(serial)
        return True

    monkeypatch.setattr(
        ip_binding,
        "cert_ip_binding_manager",
        SimpleNamespace(get_all_bindings=page, unbind=unbind),
    )
    assert await w.revoke_certificate_bindings() == (3, True)
    assert removed == ["A", "B", "C"]
