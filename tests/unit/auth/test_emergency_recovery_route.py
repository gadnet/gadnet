from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

ADMIN_ORIGIN = "https://admin.gadnet.lan:8443"


@pytest.fixture(scope="module")
def app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    return create_app()


@pytest.fixture
def client(app):
    from fastapi.testclient import TestClient

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
    ):
        yield TestClient(app, base_url=ADMIN_ORIGIN, raise_server_exceptions=False)


def _routes(app) -> set[str]:
    found: set[str] = set()

    def walk(route, context) -> None:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            child_context = route.include_context
            if context is not None:
                child_context = context.combine(child_context)
            for child in inner.routes:
                walk(child, child_context)
            return
        path = getattr(route, "path", None)
        if not path:
            return
        found.add(context.path_for(route) if context is not None else path)

    for route in app.routes:
        walk(route, None)
    return found


def test_the_recovery_page_route_exists(app):
    assert "/auth/emergency-recovery" in _routes(app)
    assert "/admin/emergency-recovery" in _routes(app)


def test_every_recovery_link_resolves_to_a_registered_route(app):
    from api.auth import endpoints

    routes = _routes(app)
    sources = {
        "endpoints._LOGIN_ERROR_PAGE": endpoints._LOGIN_ERROR_PAGE,
        "verify_pin.html": Path("router/api/templates/verify_pin.html").read_text(
            encoding="utf-8"
        ),
    }
    for name, html in sources.items():
        hrefs = re.findall(r'href="(/auth/[^"?]+)', html)
        assert "/auth/emergency-recovery" in hrefs, f"{name} lost the recovery link"
        for href in hrefs:
            assert href in routes, f"{name} links to {href}, which is not a route"


def test_the_passkey_login_page_offers_recovery_too():
    from types import SimpleNamespace

    from api.auth.endpoints import _render_webauthn_login_page

    request = SimpleNamespace(state=SimpleNamespace(csp_nonce="n0nce"))
    with patch("api.core.config._get_system_value", return_value="gadnet"):
        response = _render_webauthn_login_page(request, "/admin/", "admin")  # type: ignore[arg-type]
    assert b'href="/auth/emergency-recovery"' in response.body


def test_auth_js_posts_to_the_route_that_exists():
    source = Path("router/api/static/js/auth.js").read_text(encoding="utf-8")
    call = source[source.index("emergency recovery API") :]
    call = call[: call.index("body:")]
    assert "'/admin/emergency-recovery'" in call
    assert "absolute: true" in call
    assert "'/emergency-recovery'" not in call


def test_both_surfaces_share_one_seed_hash_implementation():
    auth_js = Path("router/api/static/js/auth.js").read_text(encoding="utf-8")
    page = Path("router/api/templates/emergency_recovery.html").read_text(
        encoding="utf-8"
    )
    module = Path("router/api/static/js/recovery-hash.js").read_text(encoding="utf-8")

    assert "/static/js/recovery-hash.js" in auth_js
    assert "/static/js/recovery-hash.js" in page
    assert "PBKDF2_ITERATIONS = 600000" in module
    assert "600000" not in auth_js, "a second PBKDF2 copy crept back"
    assert "export async function hashSeedPhrase" in module


def test_head_through_the_real_stack_mirrors_the_get(client):
    response = client.head("/auth/emergency-recovery", headers={"Accept": "text/html"})
    assert response.status_code == 200
    assert response.content == b""
    assert "text/html" in response.headers["content-type"]


def test_duplicate_host_is_refused_by_the_real_stack(app):
    import asyncio

    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": "/auth/emergency-recovery",
        "raw_path": b"/auth/emergency-recovery",
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"admin.gadnet.lan"), (b"host", b"evil.example")],
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 8443),
    }
    asyncio.run(app(scope, receive, send))
    assert sent[0]["status"] == 400


@pytest.mark.parametrize(
    ("prompt", "language"),
    [("Jak odzyskać dostęp do rutera?", "pl"), ("How do I regain admin access?", "en")],
)
def test_anonymous_get_renders_the_form_instead_of_bouncing_to_login(
    client, prompt, language
):
    from api.admin.voice.panel_guide import answer

    path = answer(prompt, language)["details"]["navigation"]["path"]
    response = client.get(path, headers={"Accept": "text/html"}, follow_redirects=False)

    assert response.status_code == 200, response.text[:300]
    assert "text/html" in response.headers["content-type"]
    assert 'id="recovery-form"' in response.text
    assert 'id="seed-word-12"' in response.text
    assert "/admin/emergency-recovery" in response.text
    assert "gadnet_access_token" not in response.headers.get("set-cookie", "")


def test_anonymous_post_reaches_the_recovery_handler(client):
    from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

    recovery = "api.admin.routes.recovery"
    with (
        patch(
            f"{recovery}.redis_rate_limiter.check_rate_limit",
            AsyncMock(return_value=(RateLimitStatus.ALLOWED, {"current_count": 1})),
        ),
        patch(f"{recovery}.db.get_user_safe", AsyncMock(return_value=None)),
        patch(f"{recovery}.audit_logger.log_security_event", AsyncMock()),
    ):
        response = client.post(
            "/admin/emergency-recovery",
            json={"username": "admin", "seed_hash": "ab" * 32},
            headers={
                "Origin": ADMIN_ORIGIN,
                "Sec-Fetch-Site": "same-origin",
                "Accept": "application/json",
            },
        )

    assert response.status_code == 422, response.text[:300]
    assert "recovery" in response.text.lower()


def test_post_without_the_origin_gate_is_still_refused(client):
    response = client.post(
        "/admin/emergency-recovery",
        json={"username": "admin", "seed_hash": "ab" * 32},
        headers={"Accept": "application/json"},
    )

    assert response.status_code == 403, response.text[:300]


@pytest.mark.asyncio
async def test_admin_cert_middleware_bypasses_the_recovery_post():
    from unittest.mock import MagicMock

    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    middleware = AdminCertificateMiddleware(app=MagicMock())
    request = MagicMock()
    request.headers = {"host": "admin.gadnet:8443", "accept": "application/json"}
    request.url.path = "/admin/emergency-recovery"
    request.method = "POST"
    request.cookies = {}
    request.scope = {}
    call_next = AsyncMock(return_value="downstream")
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch.object(
            AdminCertificateMiddleware,
            "_verify_tls_certificate",
            AsyncMock(side_effect=AssertionError("certificate path must not run")),
        ),
    ):
        assert await middleware.dispatch(request, call_next) == "downstream"
