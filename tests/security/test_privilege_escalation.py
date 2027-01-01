from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

ADMIN_ORIGIN = "https://admin.gadnet.lan:8443"
ROUTER_ORIGIN = "https://gadnet.lan:8443"
LAN_CLIENT = ("192.168.1.50", 40000)
ISOLATION_CLIENT = ("192.168.10.120", 40000)

USERS: dict[str, dict[str, Any]] = {
    "admin": {
        "uuid": "11111111-1111-4111-8111-111111111111",
        "username": "admin",
        "email": "admin@gadnet.lan",
        "full_name": "Admin",
        "hashed_password": "x",
        "roles": ["user", "admin"],
        "is_active": True,
    },
    "kid": {
        "uuid": "22222222-2222-4222-8222-222222222222",
        "username": "kid",
        "email": "kid@gadnet.lan",
        "full_name": "Kid",
        "hashed_password": "x",
        "roles": ["user"],
        "is_active": True,
    },
}


class _Db:

    def __init__(self) -> None:
        self.data: dict[str, Any] = {"system:admin_configured": True}

    async def get(self, key, default=None):
        return self.data.get(key, default)

    async def set(self, key, value, expire=None, **_kw):
        self.data[key] = value
        return True

    async def delete(self, *keys):
        return sum(1 for k in keys if self.data.pop(k, None) is not None)

    async def exists(self, key):
        return key in self.data

    async def mget(self, keys):
        return [self.data.get(k) for k in keys]

    async def keys(self, pattern="*"):
        prefix = pattern.rstrip("*")
        return [k for k in self.data if k.startswith(prefix)]

    async def get_user_by_username(self, username):
        row = USERS.get(username)
        return dict(row) if row else None

    async def get_user_safe(self, identifier):
        for row in USERS.values():
            if identifier in (row["username"], row["uuid"]):
                return dict(row)
        return None

    def __getattr__(self, name):
        return AsyncMock(return_value=None)


@pytest.fixture(scope="module")
def app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    return create_app()


@pytest.fixture
def db():
    from api.auth.dependencies import invalidate_user_lookup_memo
    from api.core import database as _database

    fake = _Db()
    previous = _database._db_instance
    _database.set_db(fake)
    invalidate_user_lookup_memo()
    try:
        yield fake
    finally:
        _database._db_instance = previous
        invalidate_user_lookup_memo()


def _client(app, source=LAN_CLIENT, base_url=ADMIN_ORIGIN):
    from fastapi.testclient import TestClient

    return TestClient(
        app,
        base_url=base_url,
        raise_server_exceptions=False,
        follow_redirects=False,
        client=source,
    )


def _token(username: str = "admin", **extra) -> str:
    from api.auth.tokens import token_manager

    return token_manager.create_token(
        {
            "sub": username,
            "username": username,
            "roles": list(USERS[username]["roles"]),
            "auth_method": "webauthn",
            "2fa_verified": True,
            **extra,
        }
    )


def _session_user(app, token: str):
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.admin.pwa._admin_credential_summary",
            AsyncMock(
                return_value={
                    "has_credentials": True,
                    "has_passkey": True,
                    "authenticator_kind": "passkey",
                }
            ),
        ),
    ):
        return _client(app).get(
            "/admin/api/session-user",
            cookies={"gadnet_access_token": token},
            headers={"Accept": "application/json"},
        )


def test_a_live_admin_passkey_session_opens_the_panel(app, db):
    response = _session_user(app, _token())
    assert response.status_code == 200, response.text
    assert response.json()["user"]["username"] == "admin"


def test_a_token_revoked_by_user_level_blacklist_is_refused(app, db):
    token = _token()
    asyncio.run(
        db.set(
            "user_token_blacklist:admin",
            {
                "reason": "logout",
                "blacklisted_at": (
                    datetime.now(UTC) + timedelta(seconds=5)
                ).isoformat(),
            },
        )
    )
    assert _session_user(app, token).status_code != 200


def test_a_blacklisted_token_id_is_refused(app, db):
    import jwt

    token = _token()
    jti = jwt.decode(token, options={"verify_signature": False})["jti"]
    asyncio.run(db.set(f"token_blacklist:{jti}", {"reason": "logout"}))
    assert _session_user(app, token).status_code != 200


def test_a_household_listener_session_of_an_admin_is_refused(app, db):
    from api.auth.constants import HOUSEHOLD_SESSION_SCOPE, SESSION_SCOPE_CLAIM

    token = _token(**{SESSION_SCOPE_CLAIM: HOUSEHOLD_SESSION_SCOPE})
    assert _session_user(app, token).status_code != 200


def test_a_member_passkey_session_is_refused(app, db):
    response = _session_user(app, _token("kid"))
    assert response.status_code == 403


def test_a_refresh_token_is_not_an_access_token(app, db):
    assert _session_user(app, _token(type="refresh")).status_code != 200


MW = "api.infrastructure.middleware.admin_cert"


def _bound_manager(username: str) -> MagicMock:
    binding = MagicMock()
    binding.expires_at = None
    binding.certificate_serial = "0a1b2c"
    binding.device_uuid = None
    binding.ip_address = "192.168.1.6"
    binding.username = username
    binding.user_uuid = None
    binding.two_fa_verified = True
    binding.zone = "admin"
    manager = MagicMock()
    manager.get_identifiers_for_ip = AsyncMock(
        return_value={"device_uuid": None, "certificate_serial": "0a1b2c"}
    )
    manager.get_binding_by_uuid = AsyncMock(return_value=None)
    manager.get_binding = AsyncMock(return_value=binding)
    manager.touch = AsyncMock()
    manager.PREFIX_IP_TO_CERT = "ip_cert_binding"
    return manager


def _bound_request(path: str = "/admin/api/devices") -> MagicMock:
    request = MagicMock()
    request.url.path = path
    request.headers = {"host": "admin.gadnet.lan", "accept": "application/json"}
    request.cookies = {}
    request.state = MagicMock(spec=[])
    return request


async def _dispatch_bound(row: dict | None):
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    middleware = AdminCertificateMiddleware(app=MagicMock())
    username = row["username"] if row else "ghost"
    with (
        patch(f"{MW}.get_client_ip", return_value="192.168.1.6"),
        patch(f"{MW}.os.environ", {}),
        patch("api.core.config.IS_WINDOWS", False),
        patch(
            "api.certificates.network.cert_ip_binding_manager",
            _bound_manager(username),
        ),
        patch(
            "api.auth.dependencies.get_user_by_username",
            AsyncMock(return_value=row),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_tls_certificate",
            AsyncMock(return_value=(True, None)),
        ),
        patch.object(
            AdminCertificateMiddleware, "_get_tls_peer_cert_pem", return_value=None
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_check_revocation",
            AsyncMock(return_value=False),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_jwt_if_present",
            AsyncMock(return_value=None),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_device_fingerprint",
            AsyncMock(return_value=(False, False)),
        ),
        patch.object(
            AdminCertificateMiddleware,
            "_extend_transition_token_if_setup_ap",
            AsyncMock(),
        ),
        patch(f"{MW}._track_active_admin_bg"),
    ):
        return await middleware.dispatch(
            _bound_request(), AsyncMock(return_value="downstream")
        )


@pytest.mark.asyncio
async def test_a_bound_admin_still_passes():
    assert await _dispatch_bound(dict(USERS["admin"])) == "downstream"


@pytest.mark.asyncio
async def test_a_demoted_admin_with_a_live_binding_is_refused():
    row = dict(USERS["admin"], roles=["user"])
    response = await _dispatch_bound(row)
    assert response != "downstream"
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_a_disabled_admin_with_a_live_binding_is_refused():
    row = dict(USERS["admin"], is_active=False)
    response = await _dispatch_bound(row)
    assert response != "downstream"


@pytest.mark.asyncio
async def test_a_binding_of_a_deleted_user_is_refused():
    assert await _dispatch_bound(None) != "downstream"


def test_demoting_or_disabling_a_user_ends_their_certificate_bindings():
    import inspect

    from api.admin.routes import users

    assert "await _audit_user_privilege_change(" in inspect.getsource(users.update_user)
    for handler in (
        users._audit_user_privilege_change,
        users.disable_user,
        users.delete_user,
    ):
        assert "_unbind_admin_certificates(" in inspect.getsource(
            handler
        ), handler.__name__


@pytest.mark.parametrize("source", [LAN_CLIENT, ISOLATION_CLIENT])
def test_auth_debug_is_not_public(app, db, source):
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
    ):
        response = _client(app, source).get(
            "/health/auth-debug", headers={"Accept": "application/json"}
        )
    assert response.status_code in (401, 403, 404), response.text[:200]
    assert "user_keys_sample" not in response.text


@pytest.mark.parametrize("path", ["/internal/dhcp/event", "/internal/dhcp/leases"])
def test_internal_dhcp_refuses_a_lan_caller_claiming_loopback(app, db, path):
    body = {
        "action": "add",
        "mac_address": "aa:bb:cc:dd:ee:01",
        "ip_address": "192.168.1.77",
        "hostname": "x",
    }
    headers = {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.network.infrastructure.dhcp_events._spawn_bg") as spawn,
    ):
        client = _client(app, base_url=ROUTER_ORIGIN)
        if path.endswith("event"):
            response = client.post(path, json=body, headers=headers)
        else:
            response = client.get(path, headers=headers)
    assert response.status_code == 403, response.text[:200]
    spawn.assert_not_called()
