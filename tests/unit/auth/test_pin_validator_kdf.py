from __future__ import annotations

import hashlib
import sys
from unittest.mock import AsyncMock

import pytest

from api.auth.services.pin_validator import PINValidator

pv_module = sys.modules["api.auth.services.pin_validator"]

SERIAL = "0A1B2C3D4E5F60718293A4B5C6D7E8F9"
PIN = "482913"
SALT = "c0ffee00c0ffee00"


class _FakeDb:
    def __init__(self, record: dict):
        self.store = {f"cert_pin:{SERIAL}": record}

    async def get(self, key):
        return self.store.get(key)

    async def read_durable_records(self, key):
        row = await self.get(key)
        return (row, row) if isinstance(row, dict) else None

    async def confirm_durable_value(self, key, expected):
        return await self.get(key) == expected

    async def replace_matching_durable(self, key, expected, value):
        if await self.confirm_durable_value(key, expected) is not True:
            return False
        return await self.set_durable(key, value) is True

    async def set_durable(self, key, value, **_):
        self.store[key] = value
        return True


def _legacy_record() -> dict:
    return {
        "pin_hash": hashlib.sha256((PIN + SALT).encode()).hexdigest(),
        "pin_salt": SALT,
        "username": "alice",
        "attempts": 0,
        "status": "active",
    }


@pytest.fixture
def harness(monkeypatch):
    def _build(record: dict):
        fdb = _FakeDb(record)
        monkeypatch.setattr(pv_module, "db", fdb)
        import api.infrastructure.logging.audit_logger as al

        monkeypatch.setattr(al.audit_logger, "log_security_event", AsyncMock())
        return PINValidator(), fdb

    return _build


async def test_legacy_sha256_record_is_upgraded_to_argon2id_on_success(harness):
    validator, fdb = harness(_legacy_record())

    result = await validator.validate_certificate_pin(
        SERIAL, PIN, "192.0.2.10", identifier_type="cert"
    )
    assert result.is_valid

    stored = fdb.store[f"cert_pin:{SERIAL}"]
    assert stored["pin_hash"].startswith("$argon2id$")
    assert "pin_salt" not in stored
    assert stored["pin_hash"] != hashlib.sha256((PIN + SALT).encode()).hexdigest()


async def test_upgraded_record_verifies_and_rejects_wrong_pin(harness):
    validator, fdb = harness(_legacy_record())
    assert (
        await validator.validate_certificate_pin(
            SERIAL, PIN, "192.0.2.10", identifier_type="cert"
        )
    ).is_valid

    ok = await validator.validate_certificate_pin(
        SERIAL, PIN, "192.0.2.10", identifier_type="cert"
    )
    assert ok.is_valid
    bad = await validator.validate_certificate_pin(
        SERIAL, "000000", "192.0.2.10", identifier_type="cert"
    )
    assert not bad.is_valid
    assert fdb.store[f"cert_pin:{SERIAL}"]["attempts"] == 1


async def test_wrong_legacy_pin_is_rejected_and_not_upgraded(harness):
    validator, fdb = harness(_legacy_record())
    bad = await validator.validate_certificate_pin(
        SERIAL, "111111", "192.0.2.10", identifier_type="cert"
    )
    assert not bad.is_valid
    stored = fdb.store[f"cert_pin:{SERIAL}"]
    assert not stored["pin_hash"].startswith("$argon2")
    assert stored["pin_salt"] == SALT
