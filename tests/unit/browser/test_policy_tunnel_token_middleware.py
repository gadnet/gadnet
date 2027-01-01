from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

ADMIN_ORIGIN = "https://admin.gadnet:8443"
TUNNEL = {"username": "kid", "session_id": "sess-1", "user_uuid": "u-1"}
SNAPSHOT = {"version": "v1", "username": "kid", "keywords": []}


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
def client(app):
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.auth.middleware.ValidationUtils.validate_network_access_async",
            AsyncMock(return_value=True),
        ),
        patch(
            "api.browser.policy.effective_policy_for_user",
            AsyncMock(return_value=dict(SNAPSHOT)),
        ),
        patch("api.browser.store.policy_poll_seconds", return_value=300),
    ):
        yield TestClient(app, base_url=ADMIN_ORIGIN, raise_server_exceptions=False)


def _get(client, token: str | None):
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return client.get("/browser/policy", headers=headers)


def test_a_live_tunnel_token_reaches_the_snapshot(client):
    verify = AsyncMock(return_value=dict(TUNNEL))
    with patch("api.browser.store.verify_tunnel_token", verify):
        response = _get(client, "opaque-tunnel-token")

    assert response.status_code == 200, response.text[:300]
    assert response.json()["username"] == "kid"
    assert response.json()["poll_seconds"] == 300
    assert verify.await_count == 1
    assert verify.await_args.args[0] == "opaque-tunnel-token"


def test_an_unknown_bearer_is_still_refused(client):
    with patch("api.browser.store.verify_tunnel_token", AsyncMock(return_value=None)):
        response = _get(client, "not-a-token-not-a-jwt")

    assert response.status_code == 401, response.text[:300]


def test_no_credential_at_all_is_still_refused(client):
    response = _get(client, None)
    assert response.status_code in (401, 303), response.text[:300]


def test_the_tunnel_path_is_not_honoured_elsewhere(client):
    with patch(
        "api.browser.store.verify_tunnel_token", AsyncMock(return_value=dict(TUNNEL))
    ):
        response = client.get(
            "/browser/sessions",
            headers={
                "Authorization": "Bearer opaque-tunnel-token",
                "Accept": "application/json",
            },
        )
    assert response.status_code == 401, response.text[:300]
