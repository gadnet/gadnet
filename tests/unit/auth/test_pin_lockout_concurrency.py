from __future__ import annotations

import asyncio
import copy
import sys
from unittest.mock import AsyncMock

import pytest

from api.auth.services.pin_validator import PINValidator
from api.infrastructure.security.crypto_utils import hash_password_async

pv_module = sys.modules["api.auth.services.pin_validator"]

SERIAL = "0A1B2C3D4E5F60718293A4B5C6D7E8F9"
PIN = "482913"


class _CopyingDb:
    def __init__(self, key: str, record: dict):
        self.store = {key: record}

    async def get(self, key):
        await asyncio.sleep(0)
        value = self.store.get(key)
        return copy.deepcopy(value)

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
        await asyncio.sleep(0)
        self.store[key] = copy.deepcopy(value)
        return True


@pytest.fixture
def harness(monkeypatch):
    async def _build(key: str):
        record = {
            "pin_hash": await hash_password_async(PIN),
            "username": "alice",
            "attempts": 0,
            "status": "active",
        }
        fdb = _CopyingDb(key, record)
        monkeypatch.setattr(pv_module, "db", fdb)
        import api.infrastructure.logging.audit_logger as al

        monkeypatch.setattr(al.audit_logger, "log_security_event", AsyncMock())
        return PINValidator(), fdb

    return _build


async def test_parallel_wrong_admin_pins_lock_the_certificate(harness):
    key = f"cert_pin:{SERIAL}"
    validator, fdb = await harness(key)

    results = await asyncio.gather(
        *(
            validator.validate_certificate_pin(
                SERIAL, "000000", "192.0.2.10", identifier_type="cert"
            )
            for _ in range(6)
        )
    )

    stored = fdb.store[key]
    assert stored["attempts"] == PINValidator.LOCKOUT_THRESHOLD_MINOR
    assert stored["locked_until"] is not None
    assert not any(r.is_valid for r in results)
    assert (
        sum(1 for r in results if r.is_locked)
        == 6 - PINValidator.LOCKOUT_THRESHOLD_MINOR
    )


async def test_parallel_wrong_member_pins_lock_too(harness):
    key = f"member_cert_pin:{SERIAL}"
    validator, fdb = await harness(key)

    await asyncio.gather(
        *(
            validator.validate_member_certificate_pin(SERIAL, "000000", "192.0.2.10")
            for _ in range(5)
        )
    )

    stored = fdb.store[key]
    assert stored["attempts"] == PINValidator.LOCKOUT_THRESHOLD_MINOR
    assert stored["locked_until"] is not None


async def test_right_pin_still_resets_the_counter(harness):
    key = f"cert_pin:{SERIAL}"
    validator, fdb = await harness(key)

    bad = await validator.validate_certificate_pin(
        SERIAL, "000000", "192.0.2.10", identifier_type="cert"
    )
    assert not bad.is_valid and fdb.store[key]["attempts"] == 1
    ok = await validator.validate_certificate_pin(
        SERIAL, PIN, "192.0.2.10", identifier_type="cert"
    )
    assert ok.is_valid
    assert fdb.store[key]["attempts"] == 0
