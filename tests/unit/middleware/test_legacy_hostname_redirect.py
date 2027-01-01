from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from api.certificates import manager as cert_manager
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
    monkeypatch.setattr(cert_manager, "_get_system_value", fake)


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

    return TestClient(app, base_url="https://admin.gadnet:8443")


def test_router_host_names_carry_both_generations(names) -> None:
    hosts = config_module.router_host_names()
    assert hosts[0] == "gadnet.lan"
    for name in ("admin.gadnet.lan", "setup.gadnet.lan", "onboarding.gadnet.lan"):
        assert name in hosts
    for name in ("gadnet", "admin.gadnet", "setup.gadnet"):
        assert name in hosts
    assert "admin.gadnet" not in config_module.router_host_names(include_legacy=False)


def test_legacy_equal_to_current_is_ignored(monkeypatch) -> None:
    real = config_module._get_system_value
    monkeypatch.setattr(
        config_module,
        "_get_system_value",
        lambda n, d=None, **k: (
            "gadnet" if n in ("GADNET_HOSTNAME", "LEGACY_HOSTNAME") else real(n, d, **k)
        ),
    )
    assert config_module.legacy_router_hostname() == ""


def test_legacy_admin_host_is_redirected_with_its_port_and_method(names) -> None:
    client = _client()
    resp = client.post("/admin/api/x?y=1", follow_redirects=False)
    assert resp.status_code == 308
    assert resp.headers["location"] == "https://admin.gadnet.lan:8443/admin/api/x?y=1"


def test_bare_legacy_host_goes_to_the_bare_new_host(names) -> None:
    resp = _client().get("/", headers={"host": "gadnet:8443"}, follow_redirects=False)
    assert resp.status_code == 308
    assert resp.headers["location"].startswith("https://gadnet.lan:8443/")


@pytest.mark.parametrize("path", ["/.well-known/webauthn", "/pki/ocsp", "/ca.crt"])
def test_fetched_paths_answer_in_place(names, path) -> None:
    resp = _client().get(path, follow_redirects=False)
    assert resp.status_code != 308


def test_new_host_is_not_redirected(names) -> None:
    resp = _client().get(
        "/x", headers={"host": "admin.gadnet.lan:8443"}, follow_redirects=False
    )
    assert resp.status_code != 308


def test_foreign_suffix_is_not_mistaken_for_legacy(names) -> None:
    resp = _client().get(
        "/x", headers={"host": "admin.gadnet.evil.com"}, follow_redirects=False
    )
    assert resp.status_code == 400


def test_certificate_must_name_the_new_hosts(names) -> None:
    required = cert_manager.required_server_sans()
    assert required[:3] == ["gadnet.lan", "admin.gadnet.lan", "setup.gadnet.lan"]
    sans = cert_manager.router_server_san_domains()
    assert set(required) <= set(sans)
    assert {"gadnet", "admin.gadnet", "setup.gadnet"} <= set(sans)
