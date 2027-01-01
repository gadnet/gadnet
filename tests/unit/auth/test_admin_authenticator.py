from unittest.mock import AsyncMock, MagicMock

import pytest

from api.auth.services.admin_authenticator import (
    AUTHENTICATOR_KINDS,
    admin_authenticator_kind,
)


def _db(store):
    m = MagicMock()
    m.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))
    return m


@pytest.mark.asyncio
async def test_passkey_in_uuid_slot():
    db = _db({"user_webauthn_creds:u1": [{"id": "c"}]})
    row = {"uuid": "u1", "username": "admin", "roles": ["admin"]}
    assert await admin_authenticator_kind(db, row) == "passkey"


@pytest.mark.asyncio
async def test_passkey_in_legacy_username_slot():
    db = _db({"user_webauthn_creds:admin": [{"id": "c"}]})
    row = {"uuid": "u1", "username": "admin", "roles": ["admin"]}
    assert await admin_authenticator_kind(db, row) == "passkey"


@pytest.mark.asyncio
async def test_certificate_with_pin_record():
    db = _db({"cert_pin:S1": {"pin_hash": "x"}})
    row = {
        "uuid": "u1",
        "username": "admin",
        "roles": ["admin"],
        "certificate_serial": "S1",
    }
    assert await admin_authenticator_kind(db, row) == "certificate"


@pytest.mark.asyncio
async def test_certificate_clause_ignores_auth_method():
    db = _db({"cert_pin:S1": {"pin_hash": "x"}})
    row = {
        "uuid": "u1",
        "username": "admin",
        "roles": ["admin"],
        "auth_method": "webauthn",
        "certificate_serial": "S1",
    }
    assert await admin_authenticator_kind(db, row) == "certificate"


@pytest.mark.asyncio
async def test_serial_without_pin_record_is_not_usable():
    db = _db({})
    row = {
        "uuid": "u1",
        "username": "admin",
        "roles": ["admin"],
        "certificate_serial": "S1",
    }
    assert await admin_authenticator_kind(db, row) is None


@pytest.mark.asyncio
async def test_empty_passkey_list_falls_through_to_certificate():
    db = _db({"user_webauthn_creds:u1": [], "cert_pin:S1": {"pin_hash": "x"}})
    row = {
        "uuid": "u1",
        "username": "admin",
        "roles": ["admin"],
        "certificate_serial": "S1",
    }
    assert await admin_authenticator_kind(db, row) == "certificate"


@pytest.mark.asyncio
async def test_nothing_at_all():
    db = _db({})
    assert await admin_authenticator_kind(db, {"uuid": "u1", "username": "x"}) is None


@pytest.mark.asyncio
async def test_redis_error_propagates_to_caller():
    db = MagicMock()
    db.get = AsyncMock(side_effect=ConnectionError("redis down"))
    with pytest.raises(ConnectionError):
        await admin_authenticator_kind(
            db, {"uuid": "u1", "username": "x", "roles": ["admin"]}
        )


@pytest.mark.asyncio
async def test_member_row_is_never_an_admin_whatever_it_holds():
    db = _db(
        {"user_webauthn_creds:u1": [{"id": "c"}], "cert_pin:S1": {"pin_hash": "x"}}
    )
    row = {
        "uuid": "u1",
        "username": "kid",
        "roles": ["user"],
        "certificate_serial": "S1",
    }
    assert await admin_authenticator_kind(db, row) is None
    db.get.assert_not_called()


def test_kinds_constant_names_both_slots():
    assert AUTHENTICATOR_KINDS == ("passkey", "certificate")
