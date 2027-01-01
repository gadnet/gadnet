from __future__ import annotations

import sys
import types

import pytest
from _cov_startup_misc_helpers import FakeAudit, install_audit
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from api.startup import router_config as rc


def _paths(app: FastAPI) -> set[str]:
    from api.core.route_inventory import route_paths

    return route_paths(app)


@pytest.fixture(scope="module")
def full_app():
    app = FastAPI()
    rc.include_routers(app)
    return app


def test_full_mount_exposes_every_surface(full_app):
    paths = _paths(full_app)
    for prefix in (
        "/admin",
        "/auth/",
        "/pki/",
        "/browser/",
        "/member",
        "/captive-portal",
    ):
        assert any(p.startswith(prefix) for p in paths), prefix
    assert "/.well-known/webauthn" in paths
    assert "/ca.crt" in paths
    assert any(p.startswith("/admin/api/printing/") for p in paths)
    assert not any(p.startswith("/auth/user-context/login") for p in paths)


def test_public_app_does_not_mount_printing_job_intake(full_app):
    assert "/admin/internal/printing/incoming-job" not in _paths(full_app)


def test_config_not_ready_refuses_to_start(monkeypatch):
    from api.core import startup_state

    def not_ready():
        raise RuntimeError("phase ENV_LOADING")

    monkeypatch.setattr(startup_state, "assert_config_ready", not_ready)
    app = FastAPI()
    before = len(app.routes)
    with pytest.raises(RuntimeError, match="phase ENV_LOADING"):
        rc.include_routers(app)
    assert len(app.routes) == before


_OPTIONAL_MODULES = [
    "api.admin",
    "api.admin.routes",
    "api.admin.routes.websocket",
    "api.admin.dashboards.security",
    "api.admin.dashboards.anomaly",
    "api.admin.dashboards.wifi_security",
    "api.admin.dashboards.compliance",
    "api.auth.endpoints",
    "api.auth.user_context",
    "api.auth.enrol",
    "api.browser.routes",
    "api.onboarding.routes",
    "api.auth.member",
    "api.auth.emergency",
    "api.routes",
    "api.routes.user_dashboard",
    "api.routes.faq",
    "api.monitoring",
    "api.routes.i18n_routes",
    "api.network.captive_portal",
    "api.registration",
    "api.routes.pki",
    "api.network.captive_portal.ca_downloads",
    "api.routes.scep",
    "api.network.infrastructure.dhcp_events",
    "api.routes.provisioning",
    "api.routes.docs",
    "api.routes.webpush",
]


def test_missing_required_routers_refuses_to_start(full_app, monkeypatch):
    from api.auth.webauthn.related_origins import related_origins_router

    for name in _OPTIONAL_MODULES:
        monkeypatch.setitem(sys.modules, name, None)
    app = FastAPI()
    base = _paths(app)
    with pytest.raises(RuntimeError, match="Required application routes unavailable"):
        rc.include_routers(app)
    added = _paths(app) - base
    assert added == {r.path for r in related_origins_router.routes}


def test_falsy_routers_are_skipped(full_app, monkeypatch):
    import api.admin as admin_pkg
    import api.admin.routes as admin_routes
    import api.admin.routes.websocket as ws
    import api.auth.endpoints as auth_ep
    import api.auth.user_context as uc
    import api.monitoring as mon
    import api.routes as routes_pkg
    import api.routes.user_dashboard as ud

    for mod, names in (
        (admin_pkg, ["admin_router", "admin_api_router"]),
        (admin_routes, ["recovery_public_router"]),
        (ws, ["websocket_router"]),
        (auth_ep, ["auth_router", "me_router"]),
        (uc, ["policy_router"]),
        (routes_pkg, ["dashboard_router", "static_router"]),
        (ud, ["user_dashboard_router"]),
        (mon, ["health_router"]),
    ):
        for n in names:
            monkeypatch.setattr(mod, n, None, raising=False)
    app = FastAPI()
    rc._include_admin_routers(app)
    rc._include_auth_routers(app)
    rc._include_dashboard_routers(app)
    rc._include_user_dashboard_routers(app)
    rc._include_health_router(app)
    paths = _paths(app)
    assert "/admin/emergency-recovery" not in paths
    assert not any(p.startswith("/admin/internal/printing") for p in paths)
    assert "/health" not in paths


@pytest.mark.parametrize(
    "register",
    ["_include_admin_routers", "_include_auth_routers", "_include_health_router"],
)
def test_required_router_family_cannot_be_silently_skipped(
    full_app, monkeypatch, register
):
    monkeypatch.setattr(rc, register, lambda app: None)
    with pytest.raises(RuntimeError, match="Required application routes unavailable"):
        rc.include_routers(FastAPI())


def test_page_path_collision_check(caplog):
    app = FastAPI()

    @app.get("/faq", name="one")
    async def one():
        return {}

    @app.get("/faq", name="two")
    async def two():
        return {}

    import logging

    with caplog.at_level(logging.WARNING):
        rc._warn_on_page_path_collision(app, "FAQ_PAGE_PATH", "/faq")
    assert any("registered by 2 routes" in r.getMessage() for r in caplog.records)

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        rc._warn_on_page_path_collision(app, "X", "/unique")
    assert not caplog.records

    rc._warn_on_page_path_collision(types.SimpleNamespace(routes=None), "X", "/")


def test_webpush_collision_check_tolerates_missing_setting(monkeypatch):
    import api.routes.user_dashboard as ud

    monkeypatch.delattr(ud, "WEBPUSH_PAGE_PATH")
    rc._warn_on_webpush_path_collision(FastAPI())


def _req(path: str, accept: str):
    return types.SimpleNamespace(
        headers={"accept": accept}, url=types.SimpleNamespace(path=path)
    )


@pytest.mark.parametrize(
    ("path", "accept", "html"),
    [
        ("/admin/devices", "text/html,application/xhtml+xml;q=0.9", True),
        ("/admin/api/devices", "text/html", False),
        ("/api/v1/x", "text/html", False),
        ("/auth/login", "text/html", False),
        ("/", "application/json", False),
        ("/", "*/*", False),
    ],
)
def test_wants_html(path, accept, html):
    assert rc._wants_html(_req(path, accept)) is html


@pytest.fixture
def handler_app(monkeypatch):
    from api.core import exceptions as ex

    app = FastAPI()
    rc.configure_exception_handlers(app)

    kinds = {
        "auth": ex.AuthenticationError,
        "authz": ex.AuthorizationError,
        "valid": ex.ValidationError,
        "device": ex.DeviceError,
        "net": ex.NetworkError,
        "store": ex.StorageError,
        "session": ex.SessionCreationError,
        "base": ex.ZeroTrustException,
    }

    @app.get("/raise/{kind}")
    async def raise_kind(kind: str):
        raise kinds[kind]("boom", log_details=False)

    @app.get("/crash")
    async def crash():
        raise RuntimeError("secret-internal-detail")

    @app.get("/page/crash")
    async def page_crash():
        raise RuntimeError("secret-internal-detail")

    @app.get("/records/{name}")
    async def missing_record(name: str):
        raise HTTPException(status_code=404)

    return TestClient(app, raise_server_exceptions=False)


def test_zero_trust_exceptions_dispatch_to_typed_handlers(handler_app):
    from api.core import exceptions as ex
    from api.infrastructure import error_handling as eh

    expected = {
        "auth": eh.handle_authentication_error(
            ex.AuthenticationError("x", log_details=False)
        ),
        "authz": eh.handle_authorization_error(
            ex.AuthorizationError("x", log_details=False)
        ),
        "valid": eh.handle_validation_error(ex.ValidationError("x", log_details=False)),
        "device": eh.handle_device_error(ex.DeviceError("x", log_details=False)),
        "net": eh.handle_network_error(ex.NetworkError("x", log_details=False)),
        "store": eh.handle_storage_error(ex.StorageError("x", log_details=False)),
        "session": eh.handle_session_creation_error(
            ex.SessionCreationError("x", log_details=False)
        ),
        "base": eh.handle_internal_error(ex.ZeroTrustException("x", log_details=False)),
    }
    for kind, resp in expected.items():
        r = handler_app.get(f"/raise/{kind}")
        assert r.status_code == resp.status_code, kind
    assert handler_app.get("/raise/auth").status_code == 401
    assert handler_app.get("/raise/authz").status_code == 403
    assert handler_app.get("/raise/base").status_code == 500


def test_404_json_and_html_with_audit(handler_app, monkeypatch, caplog):
    audit = install_audit(monkeypatch, FakeAudit())
    r = handler_app.get("/no/such", headers={"accept": "application/json"})
    assert r.status_code == 404
    assert r.headers["Cache-Control"] == "no-store"
    assert r.json() == {
        "error": "NOT_FOUND",
        "message": "The requested resource was not found",
    }
    assert audit.events[0]["event_type"] == "endpoint_not_found"
    assert audit.events[0]["details"]["path"] is None

    r = handler_app.get(
        "/records/fixture-path-value?note=fixture-query-value",
        headers={"accept": "application/json", "user-agent": "x" * 150},
    )
    assert r.status_code == 404
    assert r.headers["Cache-Control"] == "no-store"
    details = audit.events[1]["details"]
    assert details["path"] == "/records/{name}"
    assert details["user_agent"] == "x" * 100 + "..."
    logged = [
        record.getMessage() for record in caplog.records if record.name == rc.__name__
    ]
    assert any("/records/{name}" in message for message in logged)
    assert all("fixture-path-value" not in message for message in logged)

    r = handler_app.get("/no/page", headers={"accept": "text/html"})
    assert r.status_code == 404
    assert r.headers["content-type"].startswith("text/html")
    assert r.headers["Cache-Control"] == "no-store"

    install_audit(monkeypatch, FakeAudit(fail=RuntimeError("redis")))
    assert handler_app.get("/x").status_code == 404


def test_500_html_for_browsers_json_for_api(handler_app, caplog):
    r = handler_app.get("/page/crash", headers={"accept": "text/html"})
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("text/html")
    r = handler_app.get("/crash", headers={"accept": "application/json"})
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("application/json")
    assert "secret-internal-detail" not in r.text
    records = [
        record.getMessage()
        for record in caplog.records
        if record.name == "api.infrastructure.error_handling.error_responses"
    ]
    assert len(records) == 1
    assert r.headers["X-Error-ID"] in records[0]
    assert "RuntimeError" in records[0] and "crash" in records[0]
    assert "secret-internal-detail" not in records[0]


def test_typed_error_logs_use_route_template_and_exclude_input(caplog):
    from api.core.exceptions import ValidationError

    app = FastAPI()
    rc.configure_exception_handlers(app)

    @app.get("/records/{name}")
    async def read_record(name: str):
        raise ValidationError(
            "fixture exception message",
            details={"field": "fixture validation detail"},
        )

    response = TestClient(app).get("/records/fixture-path-value?note=fixture-query")
    assert response.status_code == 422
    assert response.json()["error"]["details"]["type"] == "validation_error"
    app_logs = [
        record.getMessage()
        for record in caplog.records
        if record.name.startswith("api.")
    ]
    assert any("/records/{name}" in message for message in app_logs)
    assert any(response.headers["X-Error-ID"] in message for message in app_logs)
    for submitted_value in (
        "fixture-path-value",
        "fixture-query",
        "fixture exception message",
        "fixture validation detail",
    ):
        assert all(submitted_value not in message for message in app_logs)


def test_exception_handlers_degrade_without_error_module(monkeypatch):
    monkeypatch.setitem(sys.modules, "api.infrastructure.error_handling", None)
    app = FastAPI()
    before = dict(app.exception_handlers)
    rc.configure_exception_handlers(app)
    assert app.exception_handlers == before


def test_error_templates_are_cached(monkeypatch):
    monkeypatch.setattr(rc, "_error_templates", None)
    t1 = rc._get_error_templates()
    assert rc._get_error_templates() is t1
