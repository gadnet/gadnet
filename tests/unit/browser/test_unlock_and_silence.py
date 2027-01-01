from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import heartbeat

SESSION = {"session_id": "sess-1", "username": "kid", "user_uuid": "u-kid"}


def _request_obj():
    from api.auth.guardian import UnlockRequest

    fields = UnlockRequest.model_fields
    data: dict[str, Any] = {}
    for name in fields:
        data[name] = {
            "request_id": "r1",
            "username": "kid",
            "domain": "example.com",
            "reason": "",
            "status": "pending",
        }.get(name)
    return UnlockRequest.model_construct(**data)


@pytest.fixture
def guardian_mocks():
    with (
        patch(
            "api.auth.guardian.create_request",
            AsyncMock(return_value=(_request_obj(), True)),
        ) as create,
        patch("api.auth.guardian.notify_guardians", AsyncMock()) as notify,
        patch("api.browser.routes.audit_logger.log_security_event", AsyncMock()),
    ):
        yield create, notify


def test_listener_accepts_the_certificate(guardian_mocks):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(create_browser_api_app(), base_url="https://gadnet:8445")
    with patch(
        "api.browser.listener.resolve_certificate", AsyncMock(return_value=SESSION)
    ):
        response = client.post(
            "/browser/unlock-requests", json={"domain": "example.com"}
        )
    assert response.status_code == 201, response.text[:200]
    create, notify = guardian_mocks
    assert create.await_args.args[0] == "kid"
    notify.assert_awaited_once()

    assert (
        client.post("/browser/unlock-requests", json={"domain": "x.com"}).status_code
        == 401
    )


@pytest.fixture(scope="module")
def main_app():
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
def main_client(main_app):
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
    ):
        yield TestClient(
            main_app,
            base_url="https://admin.gadnet:8443",
            raise_server_exceptions=False,
        )


def test_main_app_takes_the_tunnel_token_without_csrf(main_client, guardian_mocks):
    with patch(
        "api.browser.store.verify_tunnel_token", AsyncMock(return_value=dict(SESSION))
    ):
        response = main_client.post(
            "/browser/unlock-requests",
            json={"domain": "example.com"},
            headers={"Authorization": "Bearer opaque", "Accept": "application/json"},
        )
    assert response.status_code == 201, response.text[:300]


def test_main_app_refuses_no_credential(main_client, guardian_mocks):
    response = main_client.post(
        "/browser/unlock-requests",
        json={"domain": "example.com"},
        headers={"Accept": "application/json"},
    )
    assert response.status_code in (401, 403, 303), response.text[:200]
    guardian_mocks[0].assert_not_awaited()


class _DB:
    def __init__(self, now: datetime) -> None:
        self.kv: dict[str, Any] = {}
        self.users: dict[str, dict] = {
            "kid": {"username": "kid", "is_active": True, "policy_roles": ["child"]},
            "adult": {"username": "adult", "is_active": True, "policy_roles": []},
        }
        self.now = now

    def add(self, sid: str, user: str, minutes_ago: int | None, revoked=False):
        self.kv[f"browser:session:{sid}"] = {
            "session_id": sid,
            "username": user,
            "device_label": "Pixel",
            "revoked": revoked,
        }
        if minutes_ago is not None:
            self.kv[f"browser:session_seen:{sid}"] = {
                "at": (self.now - timedelta(minutes=minutes_ago)).isoformat(),
                "ip": "192.168.1.30",
            }

    async def keys(self, pattern):
        prefix = pattern.rstrip("*")
        return [k for k in self.kv if k.startswith(prefix)]

    async def get(self, key):
        return self.kv.get(key)

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def get_user_by_username(self, username):
        return self.users.get(username)


NOW = datetime(2026, 9, 28, 12, 0, tzinfo=UTC)


def _run(db, live=True):
    with (
        patch.object(heartbeat, "db", db),
        patch.object(heartbeat, "grace_minutes", return_value=30),
        patch.object(heartbeat, "address_is_live", AsyncMock(return_value=live)),
        patch.object(heartbeat, "_notify", AsyncMock()) as notify,
    ):
        out = asyncio.run(heartbeat.check_silent_browsers(NOW))
    return out, notify


def test_a_silent_child_browser_at_home_alerts_once():
    db = _DB(NOW)
    db.add("s1", "kid", 45)
    out, notify = _run(db)
    assert out == ["s1"] and notify.await_count == 1
    again, notify2 = _run(db)
    assert again == [] and notify2.await_count == 0


@pytest.mark.parametrize(
    ("user", "minutes", "revoked", "live"),
    [
        ("kid", 10, False, True),
        ("kid", 45, False, False),
        ("kid", 45, True, True),
        ("adult", 45, False, True),
        ("kid", None, False, True),
    ],
)
def test_no_alert(user, minutes, revoked, live):
    db = _DB(NOW)
    db.add("s1", user, minutes, revoked=revoked)
    out, notify = _run(db, live=live)
    assert out == [] and notify.await_count == 0


def test_neighbour_states():
    async def check(stdout: str) -> bool:
        with patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
            AsyncMock(return_value=(0, stdout.encode(), b"")),
        ):
            return await heartbeat.address_is_live("192.168.1.30")

    assert asyncio.run(
        check("192.168.1.30 dev br-lan lladdr aa:bb:cc:dd:ee:ff REACHABLE\n")
    )
    assert not asyncio.run(
        check("192.168.1.30 dev br-lan lladdr aa:bb:cc:dd:ee:ff STALE\n")
    )
    assert not asyncio.run(check(""))
