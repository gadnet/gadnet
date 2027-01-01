from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_middleware_helpers import FakeDb, RaisingDb
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from api.infrastructure.middleware import domain_routing as dr


@pytest.fixture
def env(monkeypatch):
    ns = SimpleNamespace(household=True, db=FakeDb(), debug=False)
    monkeypatch.setattr(dr, "router_hostname", lambda: "gadnet.lan")
    monkeypatch.setattr(dr, "legacy_router_hostname", lambda: "gadnet")
    monkeypatch.setattr(
        "api.core.admin_state.household_surface_active", lambda: ns.household
    )
    monkeypatch.setattr("api.core.database.db", ns.db)
    monkeypatch.setattr(
        dr, "is_onboarding_host", lambda host: host.startswith("onboarding.")
    )
    monkeypatch.setattr(
        dr, "onboarding_https_url", lambda target: f"https://onb.example:8445{target}"
    )
    monkeypatch.setattr(dr, "get_config", lambda: SimpleNamespace(debug_mode=ns.debug))
    from api.network.wireless.setup_ap import setup_ap_manager

    monkeypatch.setattr(setup_ap_manager, "ap_info", None)
    return ns


def _client(base="https://admin.gadnet.lan:8443"):
    app = FastAPI()
    mw = dr.DomainRoutingMiddleware()
    mw.ALLOWED_HOSTS = ["gadnet.lan", "admin.gadnet.lan", "gadnet", "testserver"]

    @app.middleware("http")
    async def _route(request, call_next):
        return await mw(request, call_next)

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def echo(path: str, request: Request):
        return {"path": request.scope["path"]}

    return TestClient(app, base_url=base, follow_redirects=False)


def test_unknown_host_is_400(env):
    resp = _client("https://evil.example").get("/")
    assert resp.status_code == 400
    assert resp.json() == {"error": "Invalid host header"}


def test_suffix_and_private_ip_hosts_are_allowed(env):
    assert _client("https://foo.gadnet.lan").get("/x").status_code == 200
    assert _client("http://172.20.1.1").get("/x").status_code == 200
    assert _client("http://10.1.2.3").get("/x").status_code == 200


def test_any_host_allowed_while_setup_ap_runs(env, monkeypatch):
    from api.network.wireless.setup_ap import setup_ap_manager

    monkeypatch.setattr(
        setup_ap_manager,
        "ap_info",
        SimpleNamespace(status=SimpleNamespace(value="running")),
    )
    assert _client("http://captive.whatever.example").get("/x").status_code == 200


def test_setup_ap_probe_error_falls_back_to_list(env, monkeypatch):
    from api.network.wireless.setup_ap import setup_ap_manager

    monkeypatch.setattr(setup_ap_manager, "ap_info", SimpleNamespace(status=None))
    assert _client("https://evil.example").get("/x").status_code == 400


def test_legacy_redirect_edge_cases(env):
    nested = _client("https://a.b.gadnet").get("/x")
    assert nested.status_code == 200
    bearer = _client("https://admin.gadnet").get(
        "/admin/x", headers={"authorization": "Bearer t"}
    )
    assert bearer.status_code == 200
    resp = _client("https://admin.gadnet").get("/admin/x")
    assert resp.status_code == 308
    assert resp.headers["location"] == "https://admin.gadnet.lan/admin/x"


def test_no_legacy_hostname_disables_redirect(env, monkeypatch):
    monkeypatch.setattr(dr, "legacy_router_hostname", lambda: "")
    assert _client("https://admin.gadnet").get("/admin/x").status_code == 200


def test_onboarding_host_stage1_goes_to_portal(env):
    env.household = False
    resp = _client("http://onboarding.gadnet.lan:80").get("/")
    assert resp.status_code == 302
    assert (
        resp.headers["location"] == "http://onboarding.gadnet.lan/captive-portal/portal"
    )


def test_onboarding_host_stage2_moves_to_household_listener(env):
    from api.onboarding.hosting import ONBOARDING_PREFIX

    resp = _client("http://onboarding.gadnet.lan").get(f"{ONBOARDING_PREFIX}/apps?x=1")
    assert resp.status_code == 308
    assert resp.headers["location"] == "https://onb.example:8445/apps?x=1"


def test_setup_host_root(env):
    resp = _client("https://setup.gadnet.lan:8443").get("/")
    assert resp.status_code == 302
    assert resp.headers["location"].startswith("https://admin.gadnet.lan:")
    env.household = False
    resp = _client("https://setup.gadnet.lan:8443").get("/")
    assert resp.headers["location"] == "http://setup.gadnet.lan/captive-portal/portal"
    assert _client("https://setup.gadnet.lan").get("/other").json() == {
        "path": "/other"
    }


def test_setup_host_household_probe_error(env, monkeypatch):
    def _boom():
        raise RuntimeError("x")

    monkeypatch.setattr("api.core.admin_state.household_surface_active", _boom)
    resp = _client("https://setup.gadnet.lan").get("/")
    assert resp.headers["location"] == "http://setup.gadnet.lan/captive-portal/portal"


def test_admin_host_stage1_is_410(env):
    env.household = False
    resp = _client().get("/admin/")
    assert resp.status_code == 410
    assert resp.json()["error_code"] == "GAD-STAGE-0001-410GONE"


def test_admin_host_plain_http_is_upgraded(env):
    resp = _client("http://admin.gadnet.lan").get("/admin/x")
    assert resp.status_code == 308
    assert resp.headers["location"] == "https://admin.gadnet.lan/admin/x"


def test_admin_host_root_is_rewritten(env):
    assert _client().get("/").json() == {"path": "/admin/"}
    assert _client().get("/admin").json() == {"path": "/admin/"}


def test_user_host_root_goes_to_push_page(env):
    resp = _client("https://user.gadnet.lan").get("/")
    assert resp.status_code == 302
    assert resp.headers["location"] == dr.DomainRoutingMiddleware.WEBPUSH_PAGE_PATH
    assert _client("https://user.gadnet.lan").get("/x").status_code == 200


def test_bare_host_dashboard_and_stage1_portal(env, monkeypatch):
    monkeypatch.setattr(dr, "_get_system_value", lambda k, d=None, *a: "192.168.1.1")
    assert _client("https://gadnet.lan").get("/").json() == {"path": "/dashboard/"}
    resp = _client("http://192.168.1.1").get("/")
    assert resp.status_code == 302
    assert resp.headers["location"] == "/captive-portal/portal"
    env.db.store["system:admin_configured"] = True
    assert _client("http://192.168.1.1").get("/").json() == {"path": "/dashboard/"}


def test_bare_host_db_error_falls_through(env, monkeypatch):
    monkeypatch.setattr(dr, "_get_system_value", lambda k, d=None, *a: "192.168.1.1")
    monkeypatch.setattr("api.core.database.db", RaisingDb())
    assert _client("http://192.168.1.1").get("/").json() == {"path": "/dashboard/"}


def test_build_allowed_hosts_skips_empty_legacy(monkeypatch):
    monkeypatch.setattr(dr, "router_hostname", lambda: "home.lan")
    monkeypatch.setattr(dr, "legacy_router_hostname", lambda: "")
    hosts = dr._build_allowed_hosts()
    assert "admin.home.lan" in hosts and "pki.home.local" in hosts
    assert "" not in hosts


def test_legacy_bare_name_keeps_port_and_passthrough(env):
    resp = _client("https://gadnet:8443").get("/admin/x?y=1")
    assert resp.status_code == 308
    assert resp.headers["location"] == "https://gadnet.lan:8443/admin/x?y=1"
    assert _client("https://gadnet").get("/pki/ca.pem").status_code == 200


def test_bare_admin_path_moves_to_admin_host(env, monkeypatch):
    monkeypatch.setattr(dr, "_get_system_value", lambda k, d=None, *a: "192.168.1.1")
    resp = _client("http://192.168.1.1:8443").get("/admin/users")
    assert resp.status_code == 308
    assert resp.headers["location"] == "https://admin.gadnet.lan:8443/admin/users"
    resp = _client("http://192.168.1.1").get("/admin/emergency-recovery")
    assert resp.status_code == 200
    env.household = False
    assert _client("http://192.168.1.1").get("/admin/users").status_code == 200
