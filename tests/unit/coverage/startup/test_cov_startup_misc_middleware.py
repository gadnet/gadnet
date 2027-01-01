from __future__ import annotations

import sys
import types

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.middleware.base import BaseHTTPMiddleware

import api.auth as auth_pkg
import api.infrastructure.middleware as mw_pkg
from api.startup import middleware_config as mc


def _labels(app: FastAPI) -> list[str]:
    out = []
    for m in app.user_middleware:
        if m.cls is BaseHTTPMiddleware:
            d = m.kwargs["dispatch"]
            out.append(
                d.__name__ if isinstance(d, types.FunctionType) else type(d).__name__
            )
        else:
            out.append(m.cls.__name__)
    return out


@pytest.fixture(autouse=True)
def _no_uvicorn_patch(monkeypatch):
    from api.infrastructure.middleware import tls_handshake_telemetry as t

    monkeypatch.setattr(t, "install_uvicorn_transport_scope", lambda: None)


def test_full_stack_order_matches_documented_contract():
    app = FastAPI()
    mc.configure_middleware(app)
    labels = _labels(app)
    assert labels[:7] == [
        "ServerTimingMiddleware",
        "CorrelationIdMiddleware",
        "TLSHandshakeTelemetryMiddleware",
        "AccessLogMiddleware",
        "BodySizeLimitMiddleware",
        "PluginHostMiddleware",
        "HttpConformanceMiddleware",
    ]
    rejecting = [
        "TrustedHostMiddleware",
        "DomainRoutingMiddleware",
        "ReplayProtectionMiddleware",
        "CSRFProtectionMiddleware",
        "AdminCertificateMiddleware",
        "AuthenticationMiddleware",
    ]
    idx = [labels.index(n) for n in rejecting]
    assert idx == sorted(idx)
    assert min(idx) > labels.index("AccessLogMiddleware")
    assert labels.index("TrustedHostMiddleware") < labels.index(
        "DomainRoutingMiddleware"
    )
    assert labels.index("IntegrityPrefetchMiddleware") < labels.index(
        "ReplayProtectionMiddleware"
    )
    assert labels[-3:] == ["GZipMiddleware", "BrotliMiddleware", "asset_cache_handler"]
    assert labels.index("CORSMiddleware") > labels.index("AuthenticationMiddleware")
    from slowapi.errors import RateLimitExceeded

    assert app.state.limiter is not None
    assert RateLimitExceeded in app.exception_handlers


def test_body_size_limit_layer_is_registered_and_enforced():
    app = FastAPI()

    @app.post("/upload")
    async def upload(request: Request):
        return {"n": len(await request.body())}

    mc._configure_body_size_limit(app)
    client = TestClient(app)
    big = b"x" * (11 * 1024 * 1024)
    r = client.post(
        "/upload", content=big, headers={"content-type": "application/octet-stream"}
    )
    assert r.status_code == 413


def test_body_size_limit_spares_the_geoblock_archive_upload():
    app = FastAPI()
    path = "/admin/api/geoblock/database/upload"

    @app.post(path)
    async def upload(request: Request):
        return {"n": len(await request.body())}

    mc._configure_body_size_limit(app)
    big = b"x" * (11 * 1024 * 1024)
    r = TestClient(app).post(
        path, content=big, headers={"content-type": "application/zip"}
    )
    assert r.status_code == 200
    assert r.json() == {"n": len(big)}


def test_cors_wildcard_refuses_to_start(monkeypatch):
    from api.core import config as cfg_mod

    real = cfg_mod.get_config()
    fake = types.SimpleNamespace(
        security=types.SimpleNamespace(CORS_ORIGINS="*"), network=real.network
    )
    monkeypatch.setattr(mc, "get_config", lambda: fake)
    with pytest.raises(RuntimeError, match=r"F5.11"):
        mc._configure_cors(FastAPI())


def test_cors_string_and_list_origins_are_enumerated(monkeypatch):
    for origins, expected in (
        ("https://admin.gadnet.lan", ["https://admin.gadnet.lan"]),
        (None, []),
        (("https://a", "https://b"), ["https://a", "https://b"]),
    ):
        fake = types.SimpleNamespace(
            security=types.SimpleNamespace(CORS_ORIGINS=origins)
        )
        monkeypatch.setattr(mc, "get_config", lambda f=fake: f)
        app = FastAPI()
        mc._configure_cors(app)
        (m,) = app.user_middleware
        assert m.kwargs["allow_origins"] == expected
        assert m.kwargs["allow_credentials"] is True


def test_trusted_hosts_allow_all_switch(monkeypatch):
    for allow_all, hosts, expected in (
        (True, ["gadnet.lan"], ["*"]),
        (False, ["gadnet.lan"], ["gadnet.lan"]),
    ):
        fake = types.SimpleNamespace(
            security=types.SimpleNamespace(
                ALLOW_ALL_HOSTS=allow_all, TRUSTED_HOSTS=hosts
            )
        )
        monkeypatch.setattr(mc, "get_config", lambda f=fake: f)
        app = FastAPI()
        mc._configure_trusted_hosts(app)
        assert app.user_middleware[0].kwargs["allowed_hosts"] == expected


def test_asset_cache_handler_delegates(monkeypatch):
    from api.cache import asset_cache

    seen = []

    class FakeCache:
        async def __call__(self, request, call_next):
            seen.append(request.url.path)
            return await call_next(request)

    monkeypatch.setattr(asset_cache, "AssetCacheMiddleware", FakeCache)
    app = FastAPI()

    @app.get("/ping")
    async def ping():
        return {"ok": True}

    mc._configure_asset_caching(app)
    assert TestClient(app).get("/ping").json() == {"ok": True}
    assert seen == ["/ping"]


def test_optional_layers_missing_are_skipped(monkeypatch):
    from api.cache import asset_cache
    from api.infrastructure.middleware import (
        correlation,
        integrity_prefetch,
        server_timing,
    )

    monkeypatch.delattr(asset_cache, "AssetCacheMiddleware")
    monkeypatch.setitem(sys.modules, "brotli_asgi", None)
    for name in (
        "BodySizeLimitMiddleware",
        "AccessLogMiddleware",
        "MetricsTimingMiddleware",
        "TLSHandshakeTelemetryMiddleware",
        "AdminCertificateMiddleware",
        "ReplayProtectionMiddleware",
    ):
        monkeypatch.delattr(mw_pkg, name)
    monkeypatch.delattr(integrity_prefetch, "IntegrityPrefetchMiddleware")
    monkeypatch.delattr(server_timing, "ServerTimingMiddleware")
    monkeypatch.delattr(correlation, "CorrelationIdMiddleware")

    app = FastAPI()
    for fn in (
        mc._configure_asset_caching,
        mc._configure_brotli_compression,
        mc._configure_body_size_limit,
        mc._configure_access_logging,
        mc._configure_metrics_timing,
        mc._configure_tls_handshake_telemetry,
        mc._configure_admin_certificate,
        mc._configure_replay_protection,
        mc._configure_integrity_prefetch,
        mc._configure_server_timing,
        mc._configure_correlation,
    ):
        fn(app)
    assert app.user_middleware == []


def test_gzip_registration_failure_is_tolerated(monkeypatch):
    app = FastAPI()

    def boom(*a, **k):
        raise RuntimeError("already started")

    monkeypatch.setattr(app, "add_middleware", boom)
    mc._configure_gzip_compression(app)


def test_security_headers_none_and_error_paths(monkeypatch):
    app = FastAPI()
    monkeypatch.setattr(auth_pkg, "security_headers_middleware", None, raising=False)
    mc._configure_security_headers(app)
    assert app.user_middleware == []

    monkeypatch.delattr(auth_pkg, "security_headers_middleware")
    monkeypatch.setitem(
        auth_pkg._LAZY_IMPORTS,
        "security_headers_middleware",
        (".middleware", "no_such_attribute"),
    )
    mc._configure_security_headers(app)
    assert app.user_middleware == []


def test_audit_logging_falls_back_to_class(monkeypatch):
    monkeypatch.delattr(auth_pkg, "audit_log_middleware", raising=False)
    monkeypatch.setitem(
        auth_pkg._LAZY_IMPORTS, "audit_log_middleware", (".middleware", "nope")
    )
    app = FastAPI()
    mc._configure_audit_logging(app)
    assert _labels(app) == ["AuditLogMiddleware"]


def test_limiter_import_failure_builds_local_limiter(monkeypatch):
    from slowapi import Limiter

    monkeypatch.delattr(auth_pkg, "limiter", raising=False)
    monkeypatch.setitem(auth_pkg._LAZY_IMPORTS, "limiter", (".middleware", "nope"))
    lim = mc._import_middleware_components(FastAPI())
    assert isinstance(lim, Limiter)
