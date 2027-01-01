from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware
from api.wp_agent import plugin_host, tunnel

AGENT = "550e8400-e29b-41d4-a716-446655440001"


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.data[key] = value
        return True

    async def set_nx(self, key, value, expire=None, **_kw):
        if key in self.data:
            return False
        self.data[key] = value
        return True

    async def delete(self, key):
        return self.data.pop(key, None) is not None


@pytest.fixture
def env(monkeypatch):
    conf = {
        "WP_AGENT_ENABLED": True,
        "WP_AGENT_TUNNEL_ENABLED": True,
        "GADNET_HOSTNAME": "gadnet.lan",
        "ROUTER_IP": "10.9.8.1",
    }

    def value(key, default=None, _type=None):
        return conf.get(key, default)

    monkeypatch.setattr("api.core.config._get_system_value", value)
    monkeypatch.setattr(plugin_host, "_get_system_value", value)
    monkeypatch.setattr(plugin_host, "router_hostname", lambda: "gadnet.lan")
    fake = FakeDB()
    monkeypatch.setattr(plugin_host, "db", fake)
    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: True)
    state = SimpleNamespace(conf=conf, db=fake, ip="10.0.0.5", admin=True, sent=[])
    monkeypatch.setattr(
        "api.infrastructure.http.client_ip.get_client_ip", lambda _r: state.ip
    )

    async def is_admin(_username):
        return state.admin

    monkeypatch.setattr(
        AdminCertificateMiddleware, "_is_active_admin", staticmethod(is_admin)
    )

    async def forward(request, agent_id, subpath, *, actor, origin):
        state.sent.append((request.method, agent_id, subpath, actor, origin))
        return PlainTextResponse("wordpress")

    monkeypatch.setattr(tunnel, "forward_wp_admin_request", forward)

    app = FastAPI()

    @app.api_route("/{path:path}", methods=["GET", "POST"])
    async def panel(path: str):
        return PlainTextResponse("panel")

    app.add_middleware(plugin_host.PluginHostMiddleware)
    state.app = app
    return state


async def _open(env) -> tuple[TestClient, str, str]:
    url = await plugin_host.issue_open_url(AGENT, "admin", "10.0.0.5")
    parts = urlsplit(url)
    base = f"{parts.scheme}://{parts.netloc}"
    return TestClient(env.app, base_url=base, follow_redirects=False), base, url


@pytest.mark.asyncio
async def test_ticket_opens_wordpress_once(env) -> None:
    client, base, url = await _open(env)
    label = urlsplit(url).hostname.split(".")[0]
    assert len(label) == 16
    assert urlsplit(url).hostname == f"{label}.plugin.gadnet"

    assert client.get("/wp-admin/").status_code == 401
    opened = client.get(url)
    assert (opened.status_code, opened.headers["location"]) == (303, "/wp-admin/")
    cookie = opened.headers["set-cookie"]
    for attr in ("__Host-gadnet_plugin=", "HttpOnly", "Secure", "SameSite=lax"):
        assert attr in cookie
    assert "Domain" not in cookie

    page = client.get("/wp-admin/")
    assert page.text == "wordpress"
    assert env.sent == [("GET", AGENT, "wp-admin/", "admin", base)]
    assert "object-src 'none'" in page.headers["content-security-policy"]

    other = TestClient(env.app, base_url=base, follow_redirects=False)
    assert other.get(url).status_code == 403


@pytest.mark.asyncio
async def test_label_is_random_per_agent_and_stable(env) -> None:
    first = await plugin_host.host_label(AGENT)
    assert first == await plugin_host.host_label(AGENT)
    assert first != await plugin_host.host_label("another-agent")
    await plugin_host.forget_host_label(AGENT)
    assert first != await plugin_host.host_label(AGENT)


@pytest.mark.asyncio
@pytest.mark.parametrize("cause", ["ip", "role", "user", "address", "disabled"])
async def test_session_ends_with_the_admins_access(env, cause) -> None:
    client, _base, url = await _open(env)
    assert client.get(url).status_code == 303
    assert client.get("/wp-admin/").status_code == 200
    if cause == "ip":
        env.ip = "10.0.0.6"
    elif cause == "role":
        env.admin = False
    elif cause == "user":
        await plugin_host.withdraw_sessions_for_user("admin")
    elif cause == "address":
        await plugin_host.withdraw_sessions_for_address("10.0.0.5")
    else:
        env.conf["WP_AGENT_ENABLED"] = False
    assert client.get("/wp-admin/").status_code in (401, 404)


@pytest.mark.asyncio
async def test_new_ticket_works_after_a_withdrawal(env) -> None:
    await plugin_host.withdraw_sessions_for_user("admin")
    time.sleep(0.02)
    client, _base, url = await _open(env)
    assert client.get(url).status_code == 303
    assert client.get("/wp-admin/").status_code == 200


@pytest.mark.asyncio
async def test_ticket_of_one_site_does_not_open_another(env) -> None:
    _client, _base, url = await _open(env)
    label = await plugin_host.host_label("another-agent")
    parts = urlsplit(url)
    other = TestClient(env.app, base_url=f"https://{label}.plugin.gadnet:8443")
    assert other.get(f"{parts.path}?{parts.query}").status_code == 403


@pytest.mark.asyncio
async def test_writes_need_the_same_origin(env) -> None:
    client, base, url = await _open(env)
    client.get(url)
    evil = {"Origin": "https://ffffffffffffffff.plugin.gadnet:8443"}
    assert client.post("/wp-admin/post.php", headers=evil).status_code == 403
    assert client.post("/wp-admin/post.php").status_code == 403
    assert (
        client.post("/wp-admin/post.php", headers={"Origin": base}).status_code == 200
    )


def test_plugin_host_never_reaches_the_panel(env) -> None:
    for host in ("0123456789abcdef.plugin.gadnet", "plugin.gadnet", "x.plugin.gadnet."):
        client = TestClient(env.app, base_url="https://t")
        response = client.get("/admin/", headers={"Host": host})
        assert (response.status_code, response.text != "panel") == (404, True)
    panel = TestClient(env.app, base_url="https://admin.gadnet.lan")
    assert panel.get("/admin/").text == "panel"


@pytest.mark.parametrize("suffix", ["plugin.gadnet.lan", "gadnet.lan", "bad", "a b.c"])
def test_suffix_sharing_the_panels_site_is_refused(env, suffix) -> None:
    env.conf["PLUGIN_HOST_SUFFIX"] = suffix
    assert plugin_host.plugin_host_suffix() == ""
    assert plugin_host.plugin_dns_lines() == []


def test_dns_and_san_follow_the_switch(env, monkeypatch, tmp_path) -> None:
    assert plugin_host.plugin_dns_lines() == [
        '    local-zone: "plugin.gadnet." redirect',
        '    local-data: "plugin.gadnet. IN A 10.9.8.1"',
    ]
    from api.certificates import internal_ca

    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(b"x")
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(intermediate_ca_cert=ca_file),
    )
    monkeypatch.setattr(plugin_host.x509, "load_pem_x509_certificate", lambda _b: "ca")
    bad: list[str] = []
    monkeypatch.setattr(
        internal_ca.InternalCAManager,
        "_name_constraint_violations",
        staticmethod(lambda _ca, _names: bad),
    )
    assert plugin_host.plugin_san_names() == ["*.plugin.gadnet"]
    bad.append("*.plugin.gadnet")
    assert plugin_host.plugin_san_names() == []
    env.conf["WP_AGENT_ENABLED"] = False
    assert plugin_host.plugin_dns_lines() == []


@pytest.mark.asyncio
async def test_failure_is_closed(env, monkeypatch) -> None:
    monkeypatch.setattr(
        plugin_host, "handle_plugin_request", AsyncMock(side_effect=RuntimeError)
    )
    client = TestClient(env.app, base_url="https://0123456789abcdef.plugin.gadnet")
    assert client.get("/admin/").status_code == 502


@pytest.mark.asyncio
async def test_withdraw_sessions_for_agent_only_affects_that_agent(env) -> None:
    client1, _base1, url1 = await _open(env)
    assert client1.get(url1).status_code == 303
    assert client1.get("/wp-admin/").status_code == 200

    _c_unused, base_unused, url_unused = await _open(env)

    other_agent = "550e8400-e29b-41d4-a716-446655440099"
    url2 = await plugin_host.issue_open_url(other_agent, "admin", "10.0.0.5")
    parts2 = urlsplit(url2)
    client2 = TestClient(
        env.app, base_url=f"{parts2.scheme}://{parts2.netloc}", follow_redirects=False
    )
    assert client2.get(url2).status_code == 303
    assert client2.get("/wp-admin/").status_code == 200

    await plugin_host.withdraw_sessions_for_agent(AGENT)
    assert client1.get("/wp-admin/").status_code == 401
    unused_client = TestClient(env.app, base_url=base_unused, follow_redirects=False)
    assert unused_client.get(url_unused).status_code == 403
    assert client2.get("/wp-admin/").status_code == 200


@pytest.mark.asyncio
async def test_withdraw_all_sessions_invalidates_active_and_allows_new(env) -> None:
    client, _base, url = await _open(env)
    assert client.get(url).status_code == 303
    assert client.get("/wp-admin/").status_code == 200

    await plugin_host.withdraw_all_sessions()
    assert client.get("/wp-admin/").status_code == 401

    time.sleep(0.02)
    client_new, _base_new, url_new = await _open(env)
    assert client_new.get(url_new).status_code == 303
    assert client_new.get("/wp-admin/").status_code == 200
