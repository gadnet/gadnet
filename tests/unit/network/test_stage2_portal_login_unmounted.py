from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

GONE = (
    "/auth/user-context/login",
    "/auth/user-context/login-certificate",
    "/auth/user-context/passkey-challenge",
    "/auth/user-context/passkey-verify",
    "/auth/user-context/heartbeat",
    "/auth/user-context/logout",
    "/captive-portal/device-detected",
    "/captive-portal/detect-device",
)

KEPT = (
    "/captive-portal/portal",
    "/captive-portal/validate-pin-form",
)


def _config_ready() -> None:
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


@pytest.fixture(scope="module")
def app():
    _config_ready()
    from api.app_factory import create_app

    with patch("api.core.config.IS_WINDOWS", False):
        return create_app()


def _paths(app) -> set[str]:
    from api.core.route_inventory import route_paths

    return route_paths(app)


def test_stage2_sign_in_routes_are_not_mounted(app):
    paths = _paths(app)
    mounted = [p for p in GONE if p in paths]
    assert not mounted, f"Stage 2 captive-portal sign-in is mounted again: {mounted}"
    assert not any(p.startswith("/captive-portal/status/") for p in paths)
    assert not any(p.startswith("/auth/user-context/") for p in paths)


def test_stage1_setup_routes_stay(app):
    paths = _paths(app)
    missing = [p for p in KEPT if p not in paths]
    assert not missing, f"Stage 1 setup lost {missing}"


def test_anonymous_user_context_login_reaches_nothing(app):
    authenticate = AsyncMock(return_value=(False, "stub", None))
    origin = "https://setup.gadnet:8443"
    with patch(
        "api.auth.user_context.auth.user_context_authenticator.authenticate_user_context",
        authenticate,
    ):
        client = TestClient(app, base_url=origin, raise_server_exceptions=False)
        page = client.get("/captive-portal/portal")
        token = page.headers.get("X-CSRF-Token") or client.cookies.get(
            "__Host-csrf_token", ""
        )
        client.post(
            "/auth/user-context/login",
            headers={"X-CSRF-Token": token, "Origin": origin},
            json={
                "device_mac": "a4:c3:f0:12:34:56",
                "username": "child1",
                "ip_address": "192.168.1.201",
            },
        )
    authenticate.assert_not_awaited()
