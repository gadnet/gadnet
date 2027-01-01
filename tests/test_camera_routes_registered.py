from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import AsyncMock

REPO = Path(__file__).resolve().parents[1]
ADMIN_JS = REPO / "router/api" / "static" / "js" / "admin-cameras.js"


def _mounted_paths(router, _prefix: str = "") -> set[str]:
    found: set[str] = set()
    prefix = _prefix + (getattr(router, "prefix", "") or "")
    for route in getattr(router, "routes", []):
        inner = getattr(route, "original_router", None)
        if inner is not None:
            found |= _mounted_paths(inner, prefix)
            continue
        path = getattr(route, "path", None)
        if not path:
            continue
        found.add(path if path.startswith(prefix) else prefix + path)
    return found


def _camera_routes() -> set[tuple[str, str]]:
    from api.admin.routes.cameras import cameras_router

    found: set[tuple[str, str]] = set()
    for route in cameras_router.routes:
        for method in getattr(route, "methods", set()):
            found.add((method, route.path))
    return found


def test_router_is_mounted_on_the_admin_api():
    from api.admin.api import admin_api_router

    paths = _mounted_paths(admin_api_router)
    assert any(
        p.startswith("/admin/api/cameras") for p in paths
    ), "cameras_router is not included in admin_api_router"
    assert any(
        p.startswith("/admin/api/printing") for p in paths
    ), "route enumeration is broken — it cannot see the printing router either"


def test_the_page_route_exists():
    from api.admin.pwa import pwa_router

    paths = {getattr(r, "path", "") for r in pwa_router.routes}
    assert "/admin/cameras" in paths


def test_sidebar_links_to_the_page():
    header = (
        REPO / "router/api" / "templates" / "partials" / "admin_header.html"
    ).read_text(encoding="utf-8")
    assert "/admin/cameras" in header


def test_state_changing_routes_are_csrf_and_admin_gated():
    from api.admin.routes.cameras import cameras_router
    from api.auth import require_admin
    from api.auth.dependencies import verify_csrf_token_state_changing

    dependencies = {d.dependency for d in cameras_router.dependencies}
    assert verify_csrf_token_state_changing in dependencies, "CSRF dependency missing"
    assert require_admin in dependencies, "admin dependency missing"


def test_every_endpoint_the_frontend_calls_is_registered():
    js = ADMIN_JS.read_text(encoding="utf-8")
    registered = _camera_routes()
    registered_paths = {path for _method, path in registered}

    calls = re.findall(r"send\(\s*'([A-Z]+)'\s*,\s*'([^']+)'", js)
    assert calls, "no send() calls found — did the JS change shape?"

    for method, raw_path in calls:
        path = raw_path.split("?")[0]
        assert ("/cameras" + path) in registered_paths or any(
            p.startswith("/cameras" + path) for p in registered_paths
        ), f"JS calls {method} {path} but no such route is registered"

    for suffix in ("/probe", "/credentials", "/live", "/frame", "/capability"):
        assert any(
            p.endswith(suffix) for p in registered_paths
        ), f"no registered route ends with {suffix}"


def test_live_session_lifecycle_is_completely_wired():
    registered = _camera_routes()
    paths = {p for _m, p in registered}

    assert any(p.endswith("/live") and m == "POST" for m, p in registered)
    assert any(p.endswith("/stream") for p in paths)
    assert any(p.endswith("/keepalive") for p in paths)
    assert any(
        p.endswith("/live/{session_id}") and m == "DELETE" for m, p in registered
    )


async def test_bootstrap_is_called_from_lifespan(monkeypatch):
    from api.core.lifespan_context import LifespanContext
    from api.startup import lifespan

    for name in vars(lifespan):
        if name.startswith("_bootstrap_") or name == "_restore_network_egress":
            monkeypatch.setattr(lifespan, name, AsyncMock())
    ctx = LifespanContext()
    await lifespan._restore_network_feature_policies(ctx)
    lifespan._bootstrap_cameras.assert_awaited_once_with(ctx)


def test_preview_service_is_shut_down_with_the_app():
    lifespan = (REPO / "router/api" / "startup" / "lifespan.py").read_text(
        encoding="utf-8"
    )
    assert "camera_preview_service.shutdown()" in lifespan
