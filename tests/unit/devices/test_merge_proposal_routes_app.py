from __future__ import annotations

from unittest.mock import patch

import pytest


def _admin_origin() -> str:
    from api.core.config import _get_system_value, router_hostname

    return (
        f"https://admin.{router_hostname()}:{_get_system_value('GADNET_PORT', '8443')}"
    )


PATHS = (
    "/admin/api/devices/merge-proposals",
    "/admin/api/devices/merge-proposals/{mac}/accept",
    "/admin/api/devices/merge-proposals/{mac}/dismiss",
)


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


def _routes(app) -> set[str]:
    found: set[str] = set()

    def walk(route, context) -> None:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            child = route.include_context
            if context is not None:
                child = context.combine(child)
            for sub in inner.routes:
                walk(sub, child)
            return
        path = getattr(route, "path", None)
        if path:
            found.add(context.path_for(route) if context is not None else path)

    for route in app.routes:
        walk(route, None)
    return found


def test_routes_are_registered(app):
    routes = _routes(app)
    for path in PATHS:
        assert path in routes, path


def test_anonymous_callers_are_refused_by_the_stack(app):
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
    ):
        client = TestClient(
            app, base_url=_admin_origin(), raise_server_exceptions=False
        )
        listing = client.get(PATHS[0], follow_redirects=False)
        accept = client.post(
            "/admin/api/devices/merge-proposals/02:00:00:00:00:01/accept",
            follow_redirects=False,
        )
    assert listing.status_code in (401, 403, 303), listing.status_code
    assert accept.status_code in (400, 401, 403), accept.status_code
    if accept.status_code == 400:
        assert accept.json().get("error_code") == "SECURITY_VALIDATION_FAILED"
