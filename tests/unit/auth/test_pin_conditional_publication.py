import importlib
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core.database import UnifiedDatabase
from api.core.db_utils.bytes_json import sync_values_equal
from api.infrastructure.security import crypto_utils

module = importlib.import_module("api.auth.services.pin_validator")


class RevisionStore:
    def __init__(self, key, row):
        self.rows = {key: deepcopy(row)}
        self.before_write = None
        self.plain_writes = 0

    def mutate(self):
        hook, self.before_write = self.before_write, None
        if hook:
            hook()

    async def get(self, key):
        return deepcopy(self.rows.get(key))

    async def set(self, key, value, **kwargs):
        self.mutate()
        self.plain_writes += 1
        self.rows[key] = deepcopy(value)
        return True

    async def replace_matching_confirmed(self, key, expected, value):
        self.mutate()
        if key not in self.rows or not sync_values_equal(self.rows[key], expected):
            return False
        self.rows[key] = deepcopy(value)
        return True


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("correct", [False, True])
@pytest.mark.parametrize("target", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("field", ["status", "pin_hash", "username"])
async def test_concurrent_pin_revision_is_not_overwritten(
    monkeypatch, member, correct, target, field
):
    key = "member_cert_pin:S1" if member else "cert_pin:S1"
    row = {"username": "boss", "pin_hash": "$argon2id$old", "attempts": 1}
    database = object.__new__(UnifiedDatabase)
    database._get_operation_lock = lambda: None
    database._should_attempt_redis = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database._record_redis_failure = AsyncMock()
    database._ephemeral_cache = SimpleNamespace(get=lambda key: None)
    database.redis_backend = RevisionStore(key, row)
    database.file_backend = RevisionStore(key, row)
    selected = getattr(database, target)
    replacement = {
        "status": "revoked",
        "pin_hash": "$argon2id$new",
        "username": "replacement",
    }[field]
    selected.before_write = lambda: selected.rows[key].update({field: replacement})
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
    assert result.is_valid is False
    assert result.error_message == "PIN state persistence unavailable"
    assert selected.rows[key][field] == replacement
    assert (
        database.redis_backend.plain_writes == database.file_backend.plain_writes == 0
    )
    emit.assert_not_awaited()


@pytest.mark.parametrize("member", [False, True])
@pytest.mark.parametrize("target", ["redis_backend", "file_backend"])
async def test_deleted_pin_revision_is_not_recreated(monkeypatch, member, target):
    key = "member_cert_pin:S1" if member else "cert_pin:S1"
    row = {"username": "boss", "pin_hash": "$argon2id$old", "attempts": 1}
    database = object.__new__(UnifiedDatabase)
    database._get_operation_lock = lambda: None
    database._should_attempt_redis = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database._record_redis_failure = AsyncMock()
    database._ephemeral_cache = SimpleNamespace(get=lambda key: None)
    database.redis_backend = RevisionStore(key, row)
    database.file_backend = RevisionStore(key, row)
    selected = getattr(database, target)
    selected.before_write = lambda: selected.rows.pop(key)
    monkeypatch.setattr(module, "db", database)
    monkeypatch.setattr(
        crypto_utils, "verify_password_async", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        AsyncMock(),
    )
    validator = module.PINValidator()
    if member:
        result = await validator.validate_member_certificate_pin("S1", "1234", "ip")
    else:
        result = await validator.validate_certificate_pin("S1", "1234", "ip", "cert")
    assert result.is_valid is False
    assert result.error_message == "PIN state persistence unavailable"
    assert key not in selected.rows
