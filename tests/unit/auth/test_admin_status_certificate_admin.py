import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _db(store, keys):
    m = MagicMock()
    m.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))
    m.keys = AsyncMock(return_value=keys)
    return m


async def _call():
    from api.auth.endpoints import admin_status

    response = await admin_status()
    return json.loads(response.body)


@pytest.mark.asyncio
async def test_certificate_admin_has_credentials():
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "auth_method": "certificate",
            "certificate_serial": "S1",
        },
        "cert_pin:S1": {"pin_hash": "x"},
    }
    with patch("api.core.database.db", new=_db(store, ["users:u1"])), patch(
        "api.dev.seed._seed_is_enabled", return_value=False
    ):
        body = await _call()

    assert body["admin_configured"] is True
    assert body["has_credentials"] is True


@pytest.mark.asyncio
async def test_passkey_admin_still_has_credentials():
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "admin"},
        "user_webauthn_creds:u1": [{"id": "c"}],
    }
    with patch("api.core.database.db", new=_db(store, ["users:u1"])), patch(
        "api.dev.seed._seed_is_enabled", return_value=False
    ):
        body = await _call()

    assert body["has_credentials"] is True


@pytest.mark.asyncio
async def test_admin_without_any_authenticator_has_no_credentials():
    store = {
        "system:admin_configured": {"configured": True},
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "auth_method": "certificate",
            "certificate_serial": "S1",
        },
    }
    with patch("api.core.database.db", new=_db(store, ["users:u1"])), patch(
        "api.dev.seed._seed_is_enabled", return_value=False
    ):
        body = await _call()

    assert body["admin_configured"] is True
    assert body["has_credentials"] is False
