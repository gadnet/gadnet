#!/usr/bin/env python3

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from api.infrastructure.middleware.security_headers import SecurityHeadersMiddleware


@pytest.fixture
def app_with_security_headers():
    app = FastAPI()

    middleware = SecurityHeadersMiddleware()

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        return await middleware(request, call_next)

    @app.get("/api/test")
    async def test_endpoint():
        return {"status": "ok"}

    @app.get("/setup/test")
    async def setup_endpoint():
        return JSONResponse(
            {}, headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}
        )

    @app.get("/hotspot-detect.html")
    async def captive_portal_endpoint():
        return {"captive": True}

    @app.get("/generate_204")
    async def captive_generate_204():
        return JSONResponse(content="", status_code=204)

    return app


@pytest.fixture
def client(app_with_security_headers):
    return TestClient(app_with_security_headers)


@pytest.fixture
def https_client(app_with_security_headers):
    return TestClient(app_with_security_headers, base_url="https://testserver")


class TestCSPHeaders:

    def test_csp_header_present(self, client):
        response = client.get("/api/test")
        assert "Content-Security-Policy" in response.headers

    def test_csp_default_src_self(self, client):
        response = client.get("/api/test")
        csp = response.headers["Content-Security-Policy"]
        assert "default-src 'self'" in csp

    def test_csp_frame_ancestors_none(self, client):
        response = client.get("/api/test")
        csp = response.headers["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in csp

    def test_csp_object_src_none(self, client):
        response = client.get("/api/test")
        csp = response.headers["Content-Security-Policy"]
        assert "object-src 'none'" in csp

    def test_csp_base_uri_self(self, client):
        response = client.get("/api/test")
        csp = response.headers["Content-Security-Policy"]
        assert "base-uri 'self'" in csp

    def test_csp_form_action_self(self, client):
        response = client.get("/api/test")
        csp = response.headers["Content-Security-Policy"]
        assert "form-action 'self'" in csp


class TestHSTSHeaders:

    def test_hsts_header_present(self, https_client):
        response = https_client.get("/api/test")
        assert "Strict-Transport-Security" in response.headers

    def test_no_hsts_over_plain_http(self, client):
        response = client.get("/api/test")
        assert "Strict-Transport-Security" not in response.headers

    def test_hsts_max_age(self, https_client):
        response = https_client.get("/api/test")
        hsts = response.headers["Strict-Transport-Security"]
        assert "max-age=" in hsts
        for segment in hsts.split(";"):
            segment = segment.strip()
            if segment.startswith("max-age="):
                max_age = int(segment.split("=")[1])
                assert max_age >= 31536000, f"HSTS max-age {max_age} < 1 year"

    def test_hsts_no_include_subdomains_by_default(self, https_client):
        response = https_client.get("/api/test")
        hsts = response.headers["Strict-Transport-Security"]
        assert "includeSubDomains" not in hsts

    def test_bare_router_host_gets_no_hsts(self, https_client):
        from api.core.config import router_host_names

        for host in router_host_names():
            response = https_client.get("/api/test", headers={"Host": host})
            hsts = response.headers.get("Strict-Transport-Security")
            if host.startswith("admin."):
                assert hsts and hsts != "max-age=0", host
            elif host.startswith("setup."):
                assert hsts is None, host
            else:
                assert hsts == "max-age=0", host

    def test_captive_portal_no_hsts(self, https_client):
        response = https_client.get("/hotspot-detect.html")
        assert "Strict-Transport-Security" not in response.headers

    def test_captive_portal_generate_204_no_hsts(self, https_client):
        response = https_client.get("/generate_204")
        assert "Strict-Transport-Security" not in response.headers

    def test_captive_portal_domain_no_hsts(self, https_client):
        response = https_client.get(
            "/api/test",
            headers={"Host": "setup.gadnet"},
        )
        assert "Strict-Transport-Security" not in response.headers


class TestFrameOptions:

    def test_x_frame_options_deny(self, client):
        response = client.get("/api/test")
        assert response.headers.get("X-Frame-Options") == "DENY"


class TestContentTypeOptions:

    def test_nosniff(self, client):
        response = client.get("/api/test")
        assert response.headers.get("X-Content-Type-Options") == "nosniff"


class TestAdditionalSecurityHeaders:

    def test_xss_protection(self, client):
        response = client.get("/api/test")
        assert response.headers.get("X-XSS-Protection") == "0"
        assert "Content-Security-Policy" in response.headers

    def test_referrer_policy(self, client):
        response = client.get("/api/test")
        assert "Referrer-Policy" in response.headers

    def test_strict_setup_referrer_and_cache_policy_are_preserved(self, client):
        response = client.get("/setup/test")
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert response.headers["Cache-Control"] == "no-store"

    def test_cross_origin_opener_policy(self, client):
        response = client.get("/api/test")
        assert response.headers.get("Cross-Origin-Opener-Policy") == "same-origin"

    def test_permissions_policy(self, client):
        response = client.get("/api/test")
        assert "Permissions-Policy" in response.headers

    def test_server_header_removed(self, client):
        response = client.get("/api/test")
        assert "X-Powered-By" not in response.headers

    def test_gadnet_security_marker(self, client):
        response = client.get("/api/test")
        assert response.headers.get("X-Security-Policy") == "gadnet.pl-zero-trust"
