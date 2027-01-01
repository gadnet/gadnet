from __future__ import annotations

from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from api.infrastructure.middleware import security_headers as sh


def _mw(monkeypatch, **env):
    for key in (
        "ZT_SECURITY_HEADERS",
        "ZT_CSP_NONCE",
        "ZT_WEBSOCKET_ENABLED",
        "ZT_CSP_TRUSTED_DOMAINS",
        "ZT_CSP_REPORT_URI",
        "ZT_HSTS_PRELOAD",
        "ZT_HSTS_SUBDOMAINS",
    ):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return sh.SecurityHeadersMiddleware()


def _client(mw, base="https://admin.gadnet.lan"):
    app = FastAPI()

    @app.get("/plain")
    async def plain(request: Request):
        request.state.csp_frame_extra = "https://nas.lan:5001 'unsafe-inline' https:"
        request.state.csp_connect_extra = "https://admin.gadnet.lan:8443"
        resp = Response("x")
        resp.headers["Server"] = "uvicorn"
        resp.headers["X-Powered-By"] = "py"
        resp.headers["Strict-Transport-Security"] = "max-age=1"
        return resp

    @app.get("/hotspot-detect.html")
    async def probe():
        resp = Response("ok")
        resp.headers["Strict-Transport-Security"] = "max-age=9"
        return resp

    @app.get("/nonce")
    async def nonce(request: Request):
        return {"nonce": getattr(request.state, "csp_nonce", None)}

    app.middleware("http")(mw)
    return TestClient(app, base_url=base)


def test_disabled_middleware_adds_nothing(monkeypatch):
    resp = _client(_mw(monkeypatch, ZT_SECURITY_HEADERS="false")).get("/nonce")
    assert "Content-Security-Policy" not in resp.headers
    assert resp.json() == {"nonce": None}


def test_csp_options_from_environment(monkeypatch):
    mw = _mw(
        monkeypatch,
        ZT_WEBSOCKET_ENABLED="true",
        ZT_CSP_TRUSTED_DOMAINS="https://cdn.example, ,https://x.example",
        ZT_CSP_REPORT_URI="/csp-report",
        ZT_CSP_NONCE="false",
    )
    d = mw.csp_directives
    assert d["connect-src"] == "'self' wss: ws: https://cdn.example https://x.example"
    assert d["script-src"].endswith("https://cdn.example https://x.example")
    assert d["report-uri"] == "/csp-report"
    resp = _client(mw).get("/nonce")
    assert resp.json() == {"nonce": None}
    assert "'nonce-" not in resp.headers["Content-Security-Policy"]


def test_production_adds_upgrade_directives(monkeypatch):
    monkeypatch.setattr(sh, "IS_PRODUCTION", True)
    mw = _mw(monkeypatch)
    assert mw.csp_directives["upgrade-insecure-requests"] == ""
    header = mw._build_csp_header(None, False)
    assert "upgrade-insecure-requests" in header
    assert "block-all-mixed-content" in header
    captive = mw._build_csp_header(None, True)
    assert "upgrade-insecure-requests" not in captive
    assert "connect-src 'self' http: https:" in captive


def test_https_response_headers_and_scrub(monkeypatch):
    mw = _mw(monkeypatch, ZT_HSTS_PRELOAD="true", ZT_HSTS_SUBDOMAINS="true")
    resp = _client(mw).get("/plain")
    h = resp.headers
    assert h["Strict-Transport-Security"] == (
        "max-age=31536000; includeSubDomains; preload"
    )
    csp = h["Content-Security-Policy"]
    assert "frame-src 'self' https://nas.lan:5001 https:" in csp
    assert "'unsafe-inline' https:;" not in csp.split("frame-src")[1].split(";")[0]
    assert "connect-src 'self' https://admin.gadnet.lan:8443" in csp
    assert "Server" not in h and "X-Powered-By" not in h
    assert h["Accept-CH"] == "Sec-CH-UA-Platform-Version"
    assert h["Cross-Origin-Resource-Policy"] == "same-origin"


def test_forwarded_proto_mismatch_suppresses_hsts(monkeypatch):
    resp = _client(_mw(monkeypatch)).get(
        "/plain", headers={"X-Forwarded-Proto": "http"}
    )
    assert "Strict-Transport-Security" not in resp.headers


def test_captive_probe_has_no_hsts_and_announces_api(monkeypatch):
    resp = _client(_mw(monkeypatch), base="http://192.168.1.1").get(
        "/hotspot-detect.html"
    )
    h = resp.headers
    assert "Strict-Transport-Security" not in h
    assert h["Captive-Portal"].startswith("https://setup.")
    assert h["Captive-Portal"].endswith("/.well-known/captive-portal")
    assert h["Cross-Origin-Resource-Policy"] == "cross-origin"
    assert "Accept-CH" not in h


def test_header_errors_are_swallowed(monkeypatch):
    mw = _mw(monkeypatch)

    class _Resp:
        @property
        def headers(self):
            raise RuntimeError("frozen")

    assert mw._add_security_headers(_Resp(), None, None) is None


def test_connect_extra_already_present_is_not_duplicated(monkeypatch):
    mw = _mw(monkeypatch)
    header = mw._build_csp_header(None, False, "'self'", None)
    assert "connect-src 'self';" in header
    assert "camera=(self)" in mw._build_permissions_policy(allow_camera=True)
