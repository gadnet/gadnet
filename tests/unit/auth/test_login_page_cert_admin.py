from unittest.mock import AsyncMock, MagicMock, patch

import pytest

ENDPOINTS = "api.auth.endpoints"
SENTINEL = MagicMock(name="passkey-page")


def _db(store, keys):
    m = MagicMock()
    m.get = AsyncMock(side_effect=lambda key, *a, **k: store.get(key))
    m.get_user_safe = AsyncMock(
        side_effect=lambda username, *a, **k: next(
            (
                v
                for k_, v in store.items()
                if k_.startswith("users:") and v.get("username") == username
            ),
            None,
        )
    )
    m.keys = AsyncMock(return_value=keys)
    return m


def _request(accept: str = "text/html") -> MagicMock:
    request = MagicMock()
    request.headers = {"accept": accept}
    request.cookies = {}
    request.scope = {}
    return request


def _no_binding_manager() -> MagicMock:
    manager = MagicMock()
    manager.get_binding = AsyncMock(return_value=None)
    manager.get_identifiers_for_ip = AsyncMock(
        return_value={"device_uuid": None, "certificate_serial": None}
    )
    return manager


async def _login(store, keys, reason="cert_required", redirect="/admin/"):
    from api.auth.endpoints import login_page

    with (
        patch("api.core.database.db", new=_db(store, keys)),
        patch(f"{ENDPOINTS}.get_client_ip", return_value="192.168.1.221"),
        patch(f"{ENDPOINTS}._render_webauthn_login_page", return_value=SENTINEL),
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager",
            new=_no_binding_manager(),
        ),
        patch("api.certificates.network.ip_binding.is_passkey_cert", AsyncMock()),
    ):
        return await login_page(
            _request(), reason=reason, redirect=redirect, reauthenticate=None
        )


_CERT_ADMIN = {
    "roles": ["admin"],
    "uuid": "u1",
    "username": "admin",
    "auth_method": "certificate",
    "certificate_serial": "S1",
}


@pytest.mark.asyncio
async def test_certificate_admin_from_unbound_ip_is_sent_to_verify_pin():
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x", "two_fa_method": "pin"},
    }
    response = await _login(store, ["users:u1"])

    assert response is not SENTINEL, "rendered the passkey page for a PIN admin"
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith(
        "/registration/certificate/verify-pin?cert_serial=S1&reason=rebind"
    )
    assert "redirect=/admin/" in location


@pytest.mark.asyncio
async def test_redirect_target_is_quoted_into_the_verify_pin_url():
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x"},
    }
    response = await _login(store, ["users:u1"], redirect="/admin/api/events?x=1&y=2")

    assert response.status_code == 303
    assert response.headers["location"].endswith(
        "&redirect=/admin/api/events%3Fx%3D1%26y%3D2"
    )


@pytest.mark.asyncio
async def test_passkey_admin_still_gets_the_passkey_page():
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:u1": {"roles": ["admin"], "uuid": "u1", "username": "admin"},
        "user_webauthn_creds:u1": [{"id": "c"}],
    }
    response = await _login(store, ["users:u1"])

    assert response is SENTINEL


@pytest.mark.asyncio
async def test_fallback_scan_routes_a_certificate_admin_without_the_flag():
    store = {
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x"},
    }
    response = await _login(store, ["users:u1"])

    assert response.status_code == 303
    assert "verify-pin?cert_serial=S1" in response.headers["location"]


@pytest.mark.asyncio
async def test_fallback_finds_a_usable_admin_after_one_without_credentials():
    store = {
        "users:without-credentials": {
            "username": "without-credentials",
            "roles": ["admin"],
        },
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x"},
    }

    response = await _login(store, ["users:without-credentials", "users:u1"])

    assert response.status_code == 303
    assert "verify-pin?cert_serial=S1" in response.headers["location"]


@pytest.mark.asyncio
async def test_login_skips_inactive_admin_referenced_by_the_marker():
    store = {
        "system:admin_configured": {"username": "old-admin"},
        "users:old": {
            "roles": ["admin"],
            "uuid": "old",
            "username": "old-admin",
            "is_active": False,
        },
        "user_webauthn_creds:old": [{"id": "c"}],
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x"},
    }

    response = await _login(store, ["users:old", "users:u1"])

    assert response.status_code == 303
    assert "verify-pin?cert_serial=S1" in response.headers["location"]


@pytest.mark.asyncio
async def test_admin_with_no_authenticator_gets_the_recovery_page():
    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:u1": dict(_CERT_ADMIN),
    }
    response = await _login(store, ["users:u1"])

    assert response is not SENTINEL
    assert response.status_code == 200
    assert b"Emergency Recovery" in response.body


def _bound_manager(two_fa_verified: bool) -> MagicMock:
    binding = MagicMock()
    binding.two_fa_verified = two_fa_verified
    manager = MagicMock()
    manager.get_binding = AsyncMock(return_value=binding)
    manager.get_identifiers_for_ip = AsyncMock(
        return_value={"device_uuid": "d1", "certificate_serial": "S1"}
    )
    return manager


async def _login_bound(reason: str, two_fa_verified: bool = True):
    from api.auth.endpoints import login_page

    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x", "two_fa_method": "pin"},
    }
    with (
        patch("api.core.database.db", new=_db(store, ["users:u1"])),
        patch(f"{ENDPOINTS}.get_client_ip", return_value="192.168.1.6"),
        patch(f"{ENDPOINTS}._render_webauthn_login_page", return_value=SENTINEL),
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager",
            new=_bound_manager(two_fa_verified),
        ),
        patch(
            "api.certificates.network.ip_binding.is_passkey_cert",
            AsyncMock(return_value=False),
        ),
    ):
        return await login_page(
            _request(), reason=reason, redirect="/admin/", reauthenticate=None
        )


@pytest.mark.asyncio
async def test_bound_verified_caller_refused_by_middleware_gets_a_dead_end_page():
    response = await _login_bound("certificate_rejected")

    assert response is not SENTINEL
    assert response.status_code == 200
    assert "location" not in response.headers
    assert b"Certificate Rejected" in response.body
    assert b"Emergency Recovery" in response.body
    assert b"verify-pin" not in response.body


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["cert_required", "authentication_failed"])
async def test_bound_verified_caller_with_another_reason_still_goes_to_verify_pin(
    reason,
):
    response = await _login_bound(reason)

    assert response.status_code == 303
    assert "verify-pin?cert_serial=S1" in response.headers["location"]


@pytest.mark.asyncio
async def test_bound_but_unverified_caller_goes_to_verify_pin_even_when_refused():
    response = await _login_bound("certificate_rejected", two_fa_verified=False)

    assert response.status_code == 303
    assert response.headers["location"].startswith(
        "/registration/certificate/verify-pin?cert_serial=S1"
    )


async def _login_bound_plain(reauthenticate=None, minted=True):
    from types import SimpleNamespace

    from api.auth.endpoints import login_page

    store = {
        "system:admin_configured": {"configured": True, "username": "admin"},
        "users:u1": dict(_CERT_ADMIN),
        "cert_pin:S1": {"pin_hash": "x", "two_fa_method": "pin"},
    }
    user = MagicMock()
    user.username = "admin"
    tokens = SimpleNamespace(access_token="acc", refresh_token="ref")
    mint = AsyncMock(return_value=(user, tokens, "certificate") if minted else None)
    with (
        patch("api.core.database.db", new=_db(store, ["users:u1"])),
        patch(f"{ENDPOINTS}.get_client_ip", return_value="192.168.1.7"),
        patch(f"{ENDPOINTS}._render_webauthn_login_page", return_value=SENTINEL),
        patch(f"{ENDPOINTS}._mint_certificate_session", mint),
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager",
            new=_bound_manager(True),
        ),
        patch(
            "api.certificates.network.ip_binding.is_passkey_cert",
            AsyncMock(return_value=False),
        ),
    ):
        response = await login_page(
            _request(), reason=None, redirect="/admin/", reauthenticate=reauthenticate
        )
    return response, mint


@pytest.mark.asyncio
async def test_bound_verified_caller_with_no_reason_gets_a_session_not_the_pin():
    response, mint = await _login_bound_plain()

    assert response.status_code == 303
    assert response.headers["location"] == "/admin/"
    assert "gadnet_access_token=acc" in response.headers.get("set-cookie", "")
    mint.assert_awaited_once()


@pytest.mark.asyncio
async def test_explicit_reauthenticate_still_asks_for_the_pin():
    response, mint = await _login_bound_plain(reauthenticate="1")

    assert response.status_code == 303
    assert "verify-pin?cert_serial=S1" in response.headers["location"]
    mint.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_binding_that_names_no_active_admin_falls_back_to_the_pin():
    response, mint = await _login_bound_plain(minted=False)

    assert response.status_code == 303
    assert "verify-pin?cert_serial=S1" in response.headers["location"]
    mint.assert_awaited_once()
