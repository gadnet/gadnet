from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _db(store):
    m = MagicMock()
    m.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))
    m.get_user_safe = AsyncMock(
        side_effect=lambda ident: store.get(f"users:{ident}")
        or next(
            (
                row
                for row in store.values()
                if isinstance(row, dict) and row.get("username") == ident
            ),
            None,
        )
    )
    return m


def _user():
    user = MagicMock()
    user.uuid = "u1"
    user.username = "admin"
    user.roles = ["admin"]
    user.is_admin.return_value = True
    return user


async def _summary(store):
    from api.admin.pwa import _admin_credential_summary

    with patch("api.admin.pwa.db", new=_db(store)):
        return await _admin_credential_summary(_user())


@pytest.mark.asyncio
async def test_certificate_admin_has_credentials_but_no_passkey():
    store = {
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "certificate_serial": "S1",
        },
        "cert_pin:S1": {"pin_hash": "x"},
    }
    summary = await _summary(store)
    assert summary == {
        "has_credentials": True,
        "has_passkey": False,
        "authenticator_kind": "certificate",
    }


@pytest.mark.asyncio
async def test_passkey_admin_has_passkey():
    store = {
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "admin"},
        "user_webauthn_creds:u1": [{"id": "c"}],
    }
    summary = await _summary(store)
    assert summary["has_credentials"] is True
    assert summary["has_passkey"] is True
    assert summary["authenticator_kind"] == "passkey"


@pytest.mark.asyncio
async def test_admin_without_any_authenticator_is_credential_less():
    store = {
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "certificate_serial": "S1",
        },
    }
    summary = await _summary(store)
    assert summary["has_credentials"] is False
    assert summary["has_passkey"] is False


@pytest.mark.asyncio
async def test_redis_failure_never_nags():
    from api.admin.pwa import _admin_credential_summary

    broken = MagicMock()
    broken.get_user_safe = AsyncMock(side_effect=RuntimeError("redis down"))
    with patch("api.admin.pwa.db", new=broken):
        summary = await _admin_credential_summary(_user())
    assert summary["has_credentials"] is True


@pytest.mark.asyncio
async def test_session_user_route_carries_the_summary():
    from api.admin.pwa import get_session_user

    store = {
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "certificate_serial": "S1",
        },
        "cert_pin:S1": {"pin_hash": "x"},
    }
    with patch("api.admin.pwa.db", new=_db(store)), patch(
        "api.dev.seed._seed_is_enabled", return_value=False
    ):
        body = await get_session_user(request=_request(), current_user=_user())

    assert body["user"]["has_credentials"] is True
    assert body["user"]["has_passkey"] is False
    assert body["user"]["dev_mock_enabled"] is False
    assert body["certificate_presented"] is None


def _request(tls_cert_verified=None):
    from types import SimpleNamespace

    state = SimpleNamespace()
    if tls_cert_verified is not None:
        state.tls_cert_verified = tls_cert_verified
    return SimpleNamespace(state=state)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("verdict", "expected"),
    [(False, False), (True, True), (None, None)],
)
async def test_session_user_reports_the_certificate_verdict_when_the_listener_asked(
    verdict, expected
):
    from api.admin.pwa import get_session_user

    store = {
        "users:u1": {
            "roles": ["admin"],
            "uuid": "u1",
            "username": "admin",
            "certificate_serial": "S1",
        },
        "cert_pin:S1": {"pin_hash": "x"},
    }
    with patch("api.admin.pwa.db", new=_db(store)), patch(
        "api.dev.seed._seed_is_enabled", return_value=False
    ), patch("api.certificates.mtls_mode.mtls_active", return_value=True):
        body = await get_session_user(request=_request(verdict), current_user=_user())

    assert body["certificate_presented"] is expected


@pytest.mark.asyncio
async def test_session_user_never_flags_a_passkey_admin():
    from api.admin.pwa import get_session_user

    store = {
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "admin"},
        "user_webauthn_creds:u1": [{"id": "cred"}],
    }
    with patch("api.admin.pwa.db", new=_db(store)), patch(
        "api.dev.seed._seed_is_enabled", return_value=False
    ), patch("api.certificates.mtls_mode.mtls_active", return_value=True):
        body = await get_session_user(request=_request(False), current_user=_user())

    assert body["user"]["has_passkey"] is True
    assert body["certificate_presented"] is None
