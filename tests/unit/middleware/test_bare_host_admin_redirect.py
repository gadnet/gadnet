from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from api.core import admin_state
from api.core import config as config_module
from api.infrastructure.middleware import domain_routing


@pytest.fixture
def names(monkeypatch):
    real = config_module._get_system_value

    def fake(name, default=None, **kwargs):
        if name == "GADNET_HOSTNAME":
            return "gadnet.lan"
        if name == "LEGACY_HOSTNAME":
            return "gadnet"
        return real(name, default, **kwargs)

    monkeypatch.setattr(config_module, "_get_system_value", fake)


def _client() -> TestClient:
    app = FastAPI()
    middleware = domain_routing.DomainRoutingMiddleware()
    middleware.ALLOWED_HOSTS = domain_routing._build_allowed_hosts()

    @app.middleware("http")
    async def _route(request, call_next):
        return await middleware(request, call_next)

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def _echo(path: str):
        return PlainTextResponse("ok")

    return TestClient(app, base_url="https://gadnet.lan:8443")


def _router_ip() -> str:
    return str(config_module._get_system_value("ROUTER_IP", "192.168.1.1"))


@pytest.mark.parametrize("host", ["gadnet.lan:8443", "www.gadnet.lan:8443", None])
def test_stage2_bare_admin_goes_to_the_admin_host(names, monkeypatch, host) -> None:
    monkeypatch.setattr(admin_state, "household_surface_active", lambda: True)
    host = host or f"{_router_ip()}:8443"
    resp = _client().post(
        "/admin/api/users?x=1", headers={"host": host}, follow_redirects=False
    )
    assert resp.status_code == 308
    assert (
        resp.headers["location"] == "https://admin.gadnet.lan:8443/admin/api/users?x=1"
    )


def test_stage1_keeps_the_bare_host(names, monkeypatch) -> None:
    monkeypatch.setattr(admin_state, "household_surface_active", lambda: False)
    resp = _client().get(
        "/admin/setup", headers={"host": "gadnet.lan:8443"}, follow_redirects=False
    )
    assert resp.status_code == 200


@pytest.mark.parametrize("path", ["/member/", "/administrator", "/admin-help"])
def test_only_the_admin_prefix_moves(names, monkeypatch, path) -> None:
    monkeypatch.setattr(admin_state, "household_surface_active", lambda: True)
    resp = _client().get(
        path, headers={"host": "gadnet.lan:8443"}, follow_redirects=False
    )
    assert resp.status_code != 308


def test_public_emergency_recovery_answers_in_place(names, monkeypatch) -> None:
    monkeypatch.setattr(admin_state, "household_surface_active", lambda: True)
    resp = _client().post(
        "/admin/emergency-recovery",
        headers={"host": "gadnet.lan:8443"},
        follow_redirects=False,
    )
    assert resp.status_code == 200


def test_the_admin_host_itself_is_not_redirected(names, monkeypatch) -> None:
    monkeypatch.setattr(admin_state, "household_surface_active", lambda: True)
    resp = _client().get(
        "/admin/", headers={"host": "admin.gadnet.lan:8443"}, follow_redirects=False
    )
    assert resp.status_code != 308
