from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth.models import User

KID = User(
    username="kid",
    full_name="Kid",
    email="kid@gadnet.local",
    hashed_password="",
    roles=["user"],
    policy_roles=["child"],
)

_SESSIONS = [
    {
        "username": "kid",
        "device_mac": "AA:BB:CC:DD:EE:01",
        "ip_address": "10.0.0.31",
        "zone": "guest",
        "is_active": True,
        "session_id": "s1",
        "policy_id": "p",
    },
    {
        "username": "mum",
        "device_mac": "AA:BB:CC:DD:EE:02",
        "ip_address": "10.0.0.32",
        "zone": "trusted",
        "is_active": True,
        "session_id": "s2",
        "policy_id": "p",
    },
    {
        "username": "kid",
        "device_mac": "AA:BB:CC:DD:EE:03",
        "ip_address": "10.0.0.33",
        "zone": "guest",
        "is_active": False,
        "session_id": "s3",
        "policy_id": "p",
    },
]


def _client() -> TestClient:
    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )
    from api.auth.member import member_router

    app = FastAPI()
    app.include_router(member_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: KID
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    return TestClient(app)


@pytest.fixture
def env():
    from api.auth.roles.models import RoleDefinition

    records = {f"active_user_session:{s['device_mac']}": s for s in _SESSIONS}

    async def _db_get(key):
        if key in records:
            return records[key]
        if key.startswith("user_webauthn_creds:"):
            return [{"id": "c1"}, {"id": "c2"}]
        return None

    auth = patch(
        "api.auth.user_context.auth.user_context_authenticator.get_active_session_records",
        AsyncMock(return_value=_SESSIONS),
    )
    terminate = patch(
        "api.auth.user_context.auth.user_context_authenticator.terminate_session",
        AsyncMock(),
    )
    with (
        auth,
        terminate as term,
        patch("api.auth.member.endpoints.db") as db,
        patch(
            "api.auth.roles.role_store.get_role",
            AsyncMock(return_value=RoleDefinition(slug="child", name="Child")),
        ),
        patch(
            "api.devices.ownership.device_ownership_manager.get_user_devices",
            AsyncMock(return_value=["AA:BB:CC:DD:EE:01"]),
        ),
        patch(
            "api.auth.member.endpoints.DatabaseKeys.active_user_session_key",
            side_effect=lambda mac: f"active_user_session:{mac.upper()}",
        ),
        patch("api.auth.member.endpoints.audit_logger.log_security_event", AsyncMock()),
        patch(
            "api.auth.member.overview.me_overview",
            AsyncMock(return_value=({"available": True}, {"available": True}, [])),
        ),
    ):
        db.get = AsyncMock(side_effect=_db_get)
        yield term


def test_me_returns_only_the_callers_own_records(env):
    data = _client().get("/member/api/me").json()
    assert data["username"] == "kid"
    assert data["roles"] == [{"slug": "child", "name": "Child"}]
    assert data["devices"] == ["AA:BB:CC:DD:EE:01"]
    assert [s["device_mac"] for s in data["sessions"]] == ["AA:BB:CC:DD:EE:01"]
    assert data["passkey_count"] == 2
    assert data["is_admin"] is False


def test_member_ends_their_own_sign_in(env):
    resp = _client().post("/member/api/sessions/AA:BB:CC:DD:EE:01/end")
    assert resp.status_code == 200
    ended = env.await_args.args[0]
    assert ended.username == "kid" and ended.device_mac == "AA:BB:CC:DD:EE:01"


@pytest.mark.parametrize(
    "mac",
    ["AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03", "AA:BB:CC:DD:EE:09"],
    ids=["someone-elses", "already-ended", "no-session"],
)
def test_member_cannot_end_anything_else(env, mac):
    resp = _client().post(f"/member/api/sessions/{mac}/end")
    assert resp.status_code == 404
    env.assert_not_awaited()


def test_end_rejects_a_malformed_mac(env):
    assert _client().post("/member/api/sessions/not-a-mac/end").status_code == 422


def test_end_requires_csrf():
    from api.auth.dependencies import get_current_user_from_request
    from api.auth.member import member_router

    app = FastAPI()
    app.include_router(member_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: KID
    resp = TestClient(app).post("/member/api/sessions/AA:BB:CC:DD:EE:01/end")
    assert resp.status_code in (401, 403)


def test_replaced_session_returns_404_instead_of_reporting_success(env):
    env.return_value = False
    assert (
        _client().post("/member/api/sessions/AA:BB:CC:DD:EE:01/end").status_code == 404
    )


@pytest.mark.asyncio
async def test_terminate_user_sessions_ends_only_that_users_sessions():
    from api.auth.user_context.auth import UserContextAuthenticator

    auth = UserContextAuthenticator()
    with (
        patch.object(
            auth, "get_active_session_records", AsyncMock(return_value=_SESSIONS)
        ),
        patch.object(auth, "terminate_session", AsyncMock()) as term,
    ):
        ended = await auth.terminate_user_sessions("kid", "Account deleted")
    assert ended == 1
    assert {c.args[0].username for c in term.await_args_list} == {"kid"}
    assert all(c.args[1] == "Account deleted" for c in term.await_args_list)


@pytest.mark.asyncio
async def test_users_helper_sweeps_portal_sessions_and_survives_failure():
    from api.admin.routes import users

    with patch(
        "api.auth.user_context.auth.user_context_authenticator.terminate_user_sessions",
        AsyncMock(return_value=3),
    ) as sweep:
        assert await users._end_portal_sessions("kid", "Account disabled") == 3
    sweep.assert_awaited_once_with("kid", "Account disabled", strict=False)

    with patch(
        "api.auth.user_context.auth.user_context_authenticator.terminate_user_sessions",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        assert await users._end_portal_sessions("kid", "x") == 0


def test_every_withdrawal_route_calls_the_sweep():
    import inspect

    from api.admin.routes import users

    for fn, reason in (
        (users.delete_user, "Account deleted"),
        (users.disable_user, "Account disabled"),
        (users.reset_user_passkey, "Passkey reset"),
    ):
        src = inspect.getsource(fn)
        assert f'_end_portal_sessions(username, "{reason}"' in src, fn.__name__


def test_member_router_is_mounted_and_bypassed_on_the_admin_host():
    from pathlib import Path

    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    assert "/member/" in AdminCertificateMiddleware.BYPASS_PATHS
    src = (
        Path(__file__).resolve().parents[3]
        / "router/api"
        / "startup"
        / "router_config.py"
    ).read_text(encoding="utf-8")
    assert "app.include_router(member_router)" in src
