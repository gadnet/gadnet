import asyncio
import importlib
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.core.database import UnifiedDatabase
from api.infrastructure.security import crypto_utils

module = importlib.import_module("api.auth.services.pin_validator")


@pytest.fixture
def environment(monkeypatch):
    def build(member):
        key = "member_cert_pin:S1" if member else "cert_pin:S1"
        row = {"username": "boss", "pin_hash": "$argon2id$stored", "attempts": 1}
        database = object.__new__(UnifiedDatabase)
        database._get_operation_lock = lambda: None
        database._should_attempt_redis = AsyncMock(return_value=True)
        database._record_redis_success = AsyncMock()
        database._record_redis_failure = AsyncMock()
        database._ephemeral_cache = SimpleNamespace(get=lambda key: None)
        database.redis_backend = fingerprint_db(initial={key: row})
        database.file_backend = fingerprint_db(initial={key: row})
        database.replace_matching_durable = AsyncMock(
            wraps=database.replace_matching_durable
        )
        verify = AsyncMock(return_value=True)
        upgrade = AsyncMock()
        emit = AsyncMock()
        monkeypatch.setattr(module, "db", database)
        monkeypatch.setattr(crypto_utils, "verify_password_async", verify)
        monkeypatch.setattr(crypto_utils, "hash_password_async", upgrade)
        monkeypatch.setattr(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            emit,
        )
        monkeypatch.setattr(
            "api.auth.services.admin_alerts.announce_admin_auth_failure", AsyncMock()
        )
        return database, key, verify, upgrade, emit

    return build


async def validate(member):
    validator = module.PINValidator()
    if member:
        return await validator.validate_member_certificate_pin("S1", "1234", "ip")
    return await validator.validate_certificate_pin("S1", "1234", "ip", "cert")


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize(
    "field",
    ["status", "locked_until", "attempts", "pin_hash", "username", "typed_attempts"],
)
async def test_conflicting_pin_copies_deny_before_crypto(
    environment, member, backend, field
):
    database, key, verify, upgrade, emit = environment(member)
    values = {
        "status": "revoked",
        "locked_until": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
        "attempts": 2,
        "pin_hash": "$argon2id$replacement",
        "username": "replacement",
        "typed_attempts": True,
    }
    target = getattr(database, backend).store[key]
    target["attempts" if field == "typed_attempts" else field] = values[field]
    before = (
        deepcopy(database.redis_backend.store),
        deepcopy(database.file_backend.store),
    )
    result = await validate(member)
    assert result.is_valid is False
    assert result.error_message == "PIN state unavailable"
    verify.assert_not_awaited()
    upgrade.assert_not_awaited()
    database.replace_matching_durable.assert_not_awaited()
    emit.assert_not_awaited()
    assert (database.redis_backend.store, database.file_backend.store) == before


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize(
    "fault", ["redis-missing", "file-missing", "redis-down", "file-down"]
)
async def test_missing_or_unavailable_pin_copy_does_not_use_single_copy(
    environment, member, fault
):
    database, key, verify, upgrade, emit = environment(member)
    if fault.endswith("missing"):
        getattr(database, fault.split("-")[0] + "_backend").store.pop(key)
    elif fault == "redis-down":
        database._should_attempt_redis.return_value = False
    else:
        database.file_backend.get = AsyncMock(side_effect=OSError("unreadable"))
    result = await validate(member)
    assert result.is_valid is False
    assert result.error_message == "PIN state unavailable"
    verify.assert_not_awaited()
    database.replace_matching_durable.assert_not_awaited()
    emit.assert_not_awaited()


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("correct", [False, True])
@pytest.mark.parametrize("changed_copy", ["redis_backend", "file_backend", "both"])
@pytest.mark.parametrize("field", ["status", "pin_hash", "username"])
async def test_pin_state_changed_during_crypto_is_not_overwritten(
    environment, member, correct, changed_copy, field
):
    database, key, verify, upgrade, emit = environment(member)
    changed = {
        "status": "revoked",
        "pin_hash": "$argon2id$new",
        "username": "new-owner",
    }

    async def verify_and_change(*args):
        targets = (
            [database.redis_backend, database.file_backend]
            if changed_copy == "both"
            else [getattr(database, changed_copy)]
        )
        for target in targets:
            target.store[key][field] = changed[field]
        return correct

    verify.side_effect = verify_and_change
    result = await validate(member)
    assert result.is_valid is False
    assert result.error_message == "PIN state persistence unavailable"
    verify.assert_awaited_once()
    database.redis_backend.replace_matching_confirmed.assert_not_awaited()
    database.file_backend.replace_matching_confirmed.assert_not_awaited()
    emit.assert_not_awaited()
    targets = (
        [database.redis_backend, database.file_backend]
        if changed_copy == "both"
        else [getattr(database, changed_copy)]
    )
    assert all(target.store[key][field] == changed[field] for target in targets)


@pytest.mark.parametrize("member", [False, True])
async def test_matching_pin_copies_still_verify(environment, member):
    database, key, verify, upgrade, emit = environment(member)
    result = await validate(member)
    assert result.is_valid is True
    verify.assert_awaited_once()
    database.replace_matching_durable.assert_awaited_once()
    assert database.redis_backend.store[key] == database.file_backend.store[key]
    assert emit.await_count == 1


@pytest.mark.parametrize("member", [False, True])
async def test_cancelled_confirmed_pin_read_propagates(environment, member):
    database, key, verify, upgrade, emit = environment(member)
    database.read_durable_records = AsyncMock(side_effect=asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        await validate(member)
    verify.assert_not_awaited()
    database.replace_matching_durable.assert_not_awaited()
    emit.assert_not_awaited()
