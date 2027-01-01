from __future__ import annotations

import asyncio
import base64
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from api.wp_agent import stream, tunnel
from api.wp_agent.models import WPAgentRecord

ORIGIN = "https://0123456789abcdef.plugin.gadnet:8443"


def _make_request(
    path: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    tls_cert_verified: bool = False,
    cert_verified: bool = True,
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": b"",
        "headers": raw_headers,
        "state": {
            "cert_verified": cert_verified,
            "tls_cert_verified": tls_cert_verified,
        },
    }
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, receive)


def test_tunnel_helpers_isolation_and_rewriting() -> None:
    assert tunnel._is_valid_subpath("wp-admin/index.php") == (
        True,
        "/wp-admin/index.php",
    )
    assert tunnel._is_valid_subpath("wp-login.php") == (True, "/wp-login.php")
    assert tunnel._is_valid_subpath("wp-admin/../../etc/passwd")[0] is False
    assert tunnel._is_valid_subpath("wp-config.php")[0] is False
    assert tunnel._is_valid_subpath("xmlrpc.php")[0] is False

    assert (
        tunnel._sanitize_actor_header("  admin user\"'\r\n;evil  ") == "adminuserevil"
    )
    assert tunnel._sanitize_actor_header("!!!") == "unknown"
    assert tunnel._sanitize_actor_header("") == "unknown"
    assert len(tunnel._sanitize_actor_header("a" * 100)) == 64

    cleaned = tunnel._strip_gadnet_cookies(
        "__Host-gadnet_session=secret; gadnet_access_token=jwt; csrftoken=c; wordpress_logged_in_abc=ok"
    )
    assert cleaned == "wordpress_logged_in_abc=ok"

    cookie = tunnel._rewrite_set_cookie(
        "wordpress_logged_in_abc=val; Domain=.example.com; Path=/wp-admin; HttpOnly"
    )
    assert "Domain=" not in cookie
    for attr in ("Path=/wp-admin", "Secure", "SameSite=Lax", "HttpOnly"):
        assert attr in cookie
    assert tunnel._rewrite_set_cookie("__Host-gadnet_plugin=x; Path=/") == ""
    assert tunnel._rewrite_set_cookie("gadnet_access_token=x") == ""

    site = "https://blog.example.com"
    assert (
        tunnel._rewrite_location(f"{site}/wp-admin/", ORIGIN, site)
        == f"{ORIGIN}/wp-admin/"
    )
    assert tunnel._rewrite_location(f"{site}/", ORIGIN, site) == f"{site}/"
    assert (
        tunnel._rewrite_location("/wp-login.php?reauth=1", ORIGIN, site)
        == "/wp-login.php?reauth=1"
    )

    html = (
        b'<a href="/wp-admin/plugins.php">P</a>'
        b'<a href="https://blog.example.com/">Visit Site</a>'
        b'<a href="https://blog.example.com/sample-page/">View</a>'
        b'<a href="https://blog.example.com/wp-admin/">Dashboard</a>'
        b'var root="https:\\/\\/blog.example.com\\/wp-json\\/wp\\/v2";'
    )
    out = tunnel._rewrite_html_body(html, ORIGIN, site)
    assert b'href="/wp-admin/plugins.php"' in out
    assert f'href="{ORIGIN}/wp-admin/"'.encode() in out
    assert b'href="https://blog.example.com/"' in out
    assert b'href="https://blog.example.com/sample-page/"' in out
    escaped = ORIGIN.replace("/", "\\/")
    assert f'var root="{escaped}\\/wp-json\\/wp\\/v2"'.encode() in out


@pytest.mark.asyncio
async def test_forward_filters_headers_both_ways(monkeypatch) -> None:
    agent_id = "550e8400-e29b-41d4-a716-446655440001"
    record = WPAgentRecord(
        agent_id=agent_id,
        label="vps-wp",
        site_url="https://blog.example.com",
        status="online",
        created_by="admin",
        created_at="2026-12-27T00:00:00+00:00",
        tunnel_enabled=True,
    )
    conf = {
        "WP_AGENT_ENABLED": True,
        "WP_AGENT_TUNNEL_ENABLED": True,
    }
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: conf.get(k, d),
    )
    monkeypatch.setattr(tunnel.store, "get_agent", AsyncMock(return_value=record))
    monkeypatch.setattr(tunnel, "is_agent_connected", lambda _aid: True)
    audit_mock = AsyncMock()
    monkeypatch.setattr(tunnel.audit_logger, "log_security_event", audit_mock)

    captured: dict[str, object] = {}

    async def _fake_send(aid, **kwargs):
        captured["aid"] = aid
        captured.update(kwargs)
        return stream.TunnelHTTPResponse(
            status=302,
            headers={
                "Content-Type": ["text/html; charset=UTF-8"],
                "Location": ["https://blog.example.com/wp-admin/"],
                "Set-Cookie": ["wordpress_sec=abc; Domain=blog.example.com; Path=/"],
                "Clear-Site-Data": ['"*"'],
                "Access-Control-Allow-Origin": ["*"],
                "Service-Worker-Allowed": ["/"],
                "Strict-Transport-Security": ["max-age=1"],
            },
            body=b'<a href="/wp-admin/index.php">Home</a>',
        )

    monkeypatch.setattr(tunnel, "send_tunnel_request", _fake_send)

    req_mtls = _make_request(
        "/wp-admin/",
        headers={
            "Cookie": "__Host-gadnet_session=x; wp_test=1",
            "X-GADNET-Admin-Tunnel": "forged-secret",
            "X-GADNET-Tunnel-Actor": "spoofed-actor",
            "X-GADNET-Tunnel-Request-Id": "forged-req-id",
            "X-GADNET-Custom": "should-be-stripped",
            "Origin": ORIGIN,
            "Referer": f"{ORIGIN}/wp-admin/post.php",
        },
        tls_cert_verified=True,
        cert_verified=True,
    )
    resp_ok = await tunnel.forward_wp_admin_request(
        req_mtls, agent_id, "wp-admin/", actor="admin", origin=ORIGIN
    )
    assert resp_ok.status_code == 302
    assert captured["headers"]["Cookie"] == "wp_test=1"
    assert "X-GADNET-Admin-Tunnel" not in captured["headers"]
    assert "X-GADNET-Custom" not in captured["headers"]
    assert captured["headers"]["X-GADNET-Tunnel-Actor"] == "admin"
    req_id = captured["headers"]["X-GADNET-Tunnel-Request-Id"]
    assert len(req_id) == 16
    assert int(req_id, 16) >= 0
    assert audit_mock.await_count == 1
    audit_details = audit_mock.await_args.kwargs["details"]
    assert audit_details["actor"] == "admin"
    assert audit_details["tunnel_req_id"] == req_id
    assert captured["headers"]["origin"] == "https://blog.example.com"
    assert (
        captured["headers"]["referer"] == "https://blog.example.com/wp-admin/post.php"
    )
    assert resp_ok.headers["location"] == f"{ORIGIN}/wp-admin/"
    assert "Domain=" not in resp_ok.headers["set-cookie"]
    assert resp_ok.headers["cache-control"] == "no-store"
    for blocked in (
        "clear-site-data",
        "access-control-allow-origin",
        "service-worker-allowed",
        "strict-transport-security",
    ):
        assert blocked not in resp_ok.headers


@pytest.mark.asyncio
async def test_stream_chunked_tunnel_roundtrip_and_disconnect_cancellation() -> None:
    sent_frames: list[dict] = []

    class _FakeWS:
        async def send_json(self, data: dict):
            sent_frames.append(data)

        async def close(self, code: int = 1000, reason: str = ""):
            pass

    agent_id = "agent-chunk-test"
    handle = stream.AgentStreamHandle(ws=_FakeWS())  # type: ignore[arg-type]
    stream._ACTIVE_STREAMS[agent_id] = handle
    try:
        task = asyncio.create_task(
            stream.send_tunnel_request(
                agent_id,
                method="POST",
                path="/wp-admin/post.php",
                query="",
                headers={},
                body=b"A" * 5000,
                timeout_s=5,
                max_frame_bytes=4096,
                max_response_bytes=65536,
            )
        )
        await asyncio.sleep(0.05)
        assert sent_frames[0]["type"] == "tunnel_req"
        assert sent_frames[0]["more"] is True
        req_id = sent_frames[0]["req_id"]

        stream._handle_tunnel_response_frame(
            handle,
            {
                "type": "tunnel_resp",
                "req_id": req_id,
                "status": 200,
                "headers": {"Content-Type": ["text/plain"]},
                "body_b64": base64.b64encode(b"part1-").decode("ascii"),
                "more": True,
            },
        )
        stream._handle_tunnel_response_frame(
            handle,
            {
                "type": "tunnel_resp_chunk",
                "req_id": req_id,
                "seq": 1,
                "body_b64": base64.b64encode(b"part2").decode("ascii"),
                "more": False,
            },
        )
        resp = await task
        assert resp.status == 200
        assert resp.body == b"part1-part2"

        pending_task = asyncio.create_task(
            stream.send_tunnel_request(
                agent_id,
                method="GET",
                path="/wp-admin/",
                query="",
                headers={},
                body=b"",
                timeout_s=5,
                max_frame_bytes=4096,
                max_response_bytes=65536,
            )
        )
        await asyncio.sleep(0.05)
        await stream.close_agent_stream(agent_id, reason="revoked")
        with pytest.raises(stream.WPAgentTunnelError, match="revoked"):
            await pending_task
    finally:
        stream._ACTIVE_STREAMS.pop(agent_id, None)
        _ = SimpleNamespace()


@pytest.mark.asyncio
async def test_tunnel_caches_static_assets_only(
    monkeypatch,
) -> None:
    agent_id = "agent-cache-test"
    rec = WPAgentRecord(
        agent_id=agent_id,
        label="cache-wp",
        site_url="http://localhost:8080",
        transport_mode="relay",
        status="online",
        heartbeat_timeout_s=180,
        created_by="admin",
        created_at="2026-12-27T00:00:00+00:00",
    )
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_TUNNEL_ENABLED": True,
        }.get(k, d),
    )
    monkeypatch.setattr(tunnel.store, "get_agent", AsyncMock(return_value=rec))
    monkeypatch.setattr(tunnel, "is_agent_connected", lambda _id: True)
    audit_mock = AsyncMock()
    monkeypatch.setattr(tunnel.audit_logger, "log_security_event", audit_mock)

    async def _fake_send(_agent_id, **kwargs):
        path = kwargs["path"]
        if path.endswith(".js"):
            return stream.TunnelHTTPResponse(
                status=200,
                headers={"Content-Type": ["application/javascript"]},
                body=b"console.log(1);",
            )
        return stream.TunnelHTTPResponse(
            status=200,
            headers={"Content-Type": ["text/html; charset=utf-8"]},
            body=b"<html></html>",
        )

    monkeypatch.setattr(tunnel, "send_tunnel_request", _fake_send)

    js_req = _make_request("/wp-includes/js/dist/vendor/react-dom.min.js")
    js_resp = await tunnel.forward_wp_admin_request(
        js_req,
        agent_id,
        "wp-includes/js/dist/vendor/react-dom.min.js",
        actor="admin",
        origin=ORIGIN,
    )
    assert js_resp.headers["cache-control"] == "private, max-age=300"

    admin_js_req = _make_request("/wp-admin/js/svg-painter.js")
    admin_js_resp = await tunnel.forward_wp_admin_request(
        admin_js_req,
        agent_id,
        "wp-admin/js/svg-painter.js",
        actor="admin",
        origin=ORIGIN,
    )
    assert admin_js_resp.headers["cache-control"] == "private, max-age=300"
    assert audit_mock.await_count == 0

    for dyn_path in ("wp-admin/update-core.php", "wp-login.php"):
        dyn_req = _make_request(f"/{dyn_path}")
        dyn_resp = await tunnel.forward_wp_admin_request(
            dyn_req, agent_id, dyn_path, actor="admin", origin=ORIGIN
        )
        assert dyn_resp.headers["cache-control"] == "no-store"
    assert audit_mock.await_count == 2
