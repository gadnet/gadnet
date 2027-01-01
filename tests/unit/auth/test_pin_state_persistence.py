import asyncio
import hashlib
import importlib
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.security import crypto_utils

module = importlib.import_module("api.auth.services.pin_validator")


def _add_confirmed_reads(provider):
    async def read(key):
        row = await provider.get(key)
        return (deepcopy(row), deepcopy(row)) if isinstance(row, dict) else None

    async def confirm(key, expected):
        return await provider.get(key) == expected

    provider.read_durable_records = AsyncMock(side_effect=read)
    provider.confirm_durable_value = AsyncMock(side_effect=confirm)

    async def replace(key, expected, value):
        if await provider.confirm_durable_value(key, expected) is not True:
            return False
        return await provider.set_durable(key, value)

    provider.replace_matching_durable = AsyncMock(side_effect=replace)


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("correct", [False, True])
@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", "raise", True])
async def test_pin_state_requires_exact_durable_ack(
    monkeypatch, member, correct, legacy, ack
):
    row = {
        "username": "boss",
        "pin_hash": (
            hashlib.sha256(b"1234salt").hexdigest() if legacy else "$argon2id$stored"
        ),
        "attempts": 2,
    }
    if legacy:
        row["pin_salt"] = "salt"
    before = deepcopy(row)
    stored = [row]

    async def persist(key, value):
        if ack == "raise":
            raise OSError("storage unavailable")
        if ack is True:
            stored[0] = deepcopy(value)
        return ack

    provider = SimpleNamespace(
        get=AsyncMock(side_effect=lambda key: stored[0]),
        set=AsyncMock(return_value=True),
        set_durable=AsyncMock(side_effect=persist),
    )
    _add_confirmed_reads(provider)
    monkeypatch.setattr(module, "db", provider)
    monkeypatch.setattr(
        crypto_utils, "verify_password_async", AsyncMock(return_value=correct)
    )
    monkeypatch.setattr(
        crypto_utils,
        "hash_password_async",
        AsyncMock(return_value="$argon2id$upgraded"),
    )
    emit = AsyncMock()
    alerts = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event", emit
    )
    monkeypatch.setattr(
        "api.auth.services.admin_alerts.announce_admin_auth_failure", alerts
    )
    validator = module.PINValidator()
    pin = "1234" if correct else "9999"
    if member:
        result = await validator.validate_member_certificate_pin("S1", pin, "ip")
    else:
        result = await validator.validate_certificate_pin("S1", pin, "ip", "cert")
    confirmed = ack is True
    assert result.is_valid is (confirmed and correct)
    if not confirmed:
        assert result.error_message == "PIN state persistence unavailable"
        assert stored[0] == before
        assert result.is_revoked is False
        emit.assert_not_awaited()
        alerts.assert_not_awaited()
    else:
        assert stored[0]["attempts"] == (0 if correct else 3)
        assert emit.await_count == 1
        assert alerts.await_count == int(not correct and not member)
        if correct and legacy:
            assert stored[0]["pin_hash"] == "$argon2id$upgraded"
            assert "pin_salt" not in stored[0]
    provider.set.assert_not_awaited()
    provider.set_durable.assert_awaited_once()
    provider.replace_matching_durable.assert_awaited_once()
    assert provider.replace_matching_durable.await_args.args[1] == before
    key = "member_cert_pin:S1" if member else "cert_pin:S1"
    assert provider.set_durable.await_args.args[0] == key
    assert row == before


@pytest.mark.parametrize("member", [False, True])
async def test_cancelled_pin_state_write_propagates_without_mutating_provider(
    monkeypatch, member
):
    row = {"username": "boss", "pin_hash": "$argon2id$stored", "attempts": 2}
    before = deepcopy(row)
    provider = SimpleNamespace(
        get=AsyncMock(return_value=row),
        set=AsyncMock(return_value=True),
        set_durable=AsyncMock(side_effect=asyncio.CancelledError()),
    )
    _add_confirmed_reads(provider)
    monkeypatch.setattr(module, "db", provider)
    monkeypatch.setattr(
        crypto_utils, "verify_password_async", AsyncMock(return_value=True)
    )
    validator = module.PINValidator()
    with pytest.raises(asyncio.CancelledError):
        if member:
            await validator.validate_member_certificate_pin("S1", "1234", "ip")
        else:
            await validator.validate_certificate_pin("S1", "1234", "ip", "cert")
    assert row == before
    provider.set.assert_not_awaited()


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("correct", [False, True])
@pytest.mark.parametrize(
    "fault",
    [
        None,
        "redis-nack",
        "file-nack",
        "redis-lying-ack",
        "file-lying-ack",
        "redis-raise",
        "file-raise",
        "redis-stale-readback",
        "file-stale-readback",
    ],
)
async def test_pin_state_uses_native_two_store_confirmation(
    monkeypatch, member, correct, fault
):
    from tests.fingerprint_storage import fingerprint_db

    from api.core.database import UnifiedDatabase

    key = "member_cert_pin:S1" if member else "cert_pin:S1"
    row = {"username": "boss", "pin_hash": "$argon2id$stored", "attempts": 2}
    database = object.__new__(UnifiedDatabase)
    database._get_operation_lock = lambda: None
    database._should_attempt_redis = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database._record_redis_failure = AsyncMock()
    database._ephemeral_cache = SimpleNamespace(get=lambda key: None)
    database.redis_backend = fingerprint_db(initial={key: row})
    database.file_backend = fingerprint_db(initial={key: row})
    if fault is not None:
        backend_name, failure = fault.split("-", 1)
        backend = getattr(database, backend_name + "_backend")
        if failure == "raise":
            backend.set = AsyncMock(side_effect=OSError("offline"))
        elif failure == "stale-readback":
            backend.get = AsyncMock(return_value=deepcopy(row))
        else:
            backend.set = AsyncMock(return_value=failure == "lying-ack")
    monkeypatch.setattr(module, "db", database)
    monkeypatch.setattr(
        crypto_utils, "verify_password_async", AsyncMock(return_value=correct)
    )
    emit = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event", emit
    )
    monkeypatch.setattr(
        "api.auth.services.admin_alerts.announce_admin_auth_failure", AsyncMock()
    )
    validator = module.PINValidator()
    if member:
        result = await validator.validate_member_certificate_pin("S1", "1234", "ip")
    else:
        result = await validator.validate_certificate_pin("S1", "1234", "ip", "cert")
    assert result.is_valid is (fault is None and correct)
    if fault is not None:
        assert result.error_message == "PIN state persistence unavailable"
        emit.assert_not_awaited()
    else:
        assert database.redis_backend.store[key] == database.file_backend.store[key]
        assert database.redis_backend.store[key]["attempts"] == (0 if correct else 3)
        assert emit.await_count == 1


@pytest.mark.parametrize("member,bound", [(False, False), (False, True), (True, False)])
@pytest.mark.parametrize("ack", [False, True])
async def test_tenth_attempt_outcome_events_require_persistence(
    monkeypatch, member, bound, ack
):
    row = {"username": "boss", "pin_hash": "$argon2id$stored", "attempts": 9}
    before = deepcopy(row)
    persisted = []

    async def set_durable(key, value):
        if ack:
            persisted.append(deepcopy(value))
        return ack

    provider = SimpleNamespace(
        get=AsyncMock(return_value=row), set_durable=AsyncMock(side_effect=set_durable)
    )
    _add_confirmed_reads(provider)
    monkeypatch.setattr(module, "db", provider)
    monkeypatch.setattr(
        crypto_utils, "verify_password_async", AsyncMock(return_value=False)
    )
    emit = AsyncMock()
    alerts = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event", emit
    )
    monkeypatch.setattr(
        "api.auth.services.admin_alerts.announce_admin_auth_failure", alerts
    )
    validator = module.PINValidator()
    if member:
        result = await validator.validate_member_certificate_pin("S1", "9999", "ip")
    else:
        result = await validator.validate_certificate_pin(
            "S1", "9999", "ip", "cert", caller_bound=bound
        )
    assert result.is_valid is False
    assert result.is_revoked is (ack and bound)
    assert row == before
    if ack:
        assert persisted[0]["attempts"] == 10
        assert bool(persisted[0]["locked_until"])
        assert (persisted[0].get("status") == "revoked") is bound
        assert emit.await_count == (1 if bound else 2)
        assert alerts.await_count == int(not member)
    else:
        assert result.error_message == "PIN state persistence unavailable"
        assert not persisted
        emit.assert_not_awaited()
        alerts.assert_not_awaited()
