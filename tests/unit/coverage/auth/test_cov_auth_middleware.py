from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db, make_request
from starlette.responses import PlainTextResponse

import api.auth.middleware as mw
from api.auth.constants import HOUSEHOLD_SESSION_SCOPE, SESSION_SCOPE_CLAIM
from api.auth.refusal_counters import count_refusals

NET = "api.infrastructure.validation.validation_utils.ValidationUtils.validate_network_access_async"
VALID = {"valid": True, "threats": [], "warnings": []}


@pytest.fixture
def db(monkeypatch):
    return install_db(monkeypatch)


@pytest.fixture
def sm(monkeypatch):
    mgr = MagicMock()
    mgr.check_enhanced_rate_limit = AsyncMock(return_value=(False, {}))
    mgr.check_rate_limit = AsyncMock(return_value=(False, {}))
    mgr.verify_jwt_token = MagicMock(return_value={"sub": "u"})
    mgr.validate_jwt_token = AsyncMock(
        return_value={"sub": "uuid-1", "username": "boss", "roles": ["admin"]}
    )
    monkeypatch.setattr(mw, "_get_security_manager", lambda: mgr)
    return mgr


@pytest.fixture
def validator(monkeypatch):
    val = MagicMock()
    val.validate_api_request = AsyncMock(return_value=dict(VALID))
    val.log_validation_result = AsyncMock()
    monkeypatch.setattr(mw, "request_validator", val)
    return val


@pytest.fixture
def middleware():
    with patch("api.core.config.ENVIRONMENT", "production"):
        yield mw.AuthenticationMiddleware()


def _next(status=200):
    seen: list = []

    async def call_next(request):
        seen.append(request)
        return PlainTextResponse("ok", status_code=status)

    call_next.seen = seen
    return call_next


def _body(resp):
    return json.loads(resp.body)


async def _refused(kind):
    now = time.time()
    return (await count_refusals(now - 60, now))[kind]


def test_display_identity():
    assert mw._display_identity(None) == "anonymous"
    assert mw._display_identity({"sub": "uuid"}) == "uuid"
    assert mw._display_identity({"sub": "uuid", "username": "boss"}) == "boss"
    assert mw._display_identity({}) == "anonymous"


def test_parse_reset_time():
    assert mw._parse_reset_time(None, default=5.0) == 5.0
    assert mw._parse_reset_time(12) == 12.0
    assert mw._parse_reset_time("1970-01-01T00:01:00Z") == 60.0
    assert mw._parse_reset_time("garbage", default=7.0) == 7.0
    assert mw._parse_reset_time(object(), default=8.0) == 8.0
    assert mw._parse_reset_time(None) > time.time()


def test_readonly_get_audit_mode():
    target = "api.core.config._get_system_value"
    for raw, mode in (("SYNC ", "sync"), ("off", "off"), ("weird", "async")):
        with patch(target, return_value=raw):
            assert mw._readonly_get_audit_mode() == mode
    with patch(target, side_effect=RuntimeError()):
        assert mw._readonly_get_audit_mode() == "async"


async def test_spawn_logging_task_tracks_and_discards():
    done = asyncio.Event()

    async def _work():
        done.set()

    task = mw._spawn_logging_task(_work(), name="t")
    assert task in mw._BACKGROUND_LOG_TASKS
    await task
    await asyncio.sleep(0)
    assert done.is_set() and task not in mw._BACKGROUND_LOG_TASKS


def test_is_exempt_path(middleware):
    middleware.exempt_paths = ["/auth/refresh", "/static/"]
    assert middleware._is_exempt_path("/auth/refresh")
    assert middleware._is_exempt_path("/auth/refresh/x")
    assert not middleware._is_exempt_path("/auth/refresher")
    assert middleware._is_exempt_path("/static/app.js")


def test_device_fingerprint(monkeypatch):
    cfg = SimpleNamespace(security=SimpleNamespace(STRICT_VALIDATION_ENABLED=False))
    with patch.object(mw, "get_config", return_value=cfg):
        assert mw.AuthenticationMiddleware.device_fingerprint(make_request()) is None
    cfg.security.STRICT_VALIDATION_ENABLED = True
    with (
        patch.object(mw, "get_config", return_value=cfg),
        patch.object(
            mw.ValidationUtils, "validate_device_fingerprint", return_value="fp"
        ) as vdf,
    ):
        req = make_request(headers={"User-Agent": "UA"})
        assert mw.AuthenticationMiddleware.device_fingerprint(req) == "fp"
    assert vdf.call_args.args[0]["user_agent"] == "UA"


async def test_authorise_jwt(sm):
    req = make_request()
    with patch.object(
        mw.AuthenticationMiddleware, "device_fingerprint", return_value=None
    ):
        payload = await mw.AuthenticationMiddleware.authorise_jwt_for_request("t", req)
    assert payload["username"] == "boss"
    sm.validate_jwt_token = AsyncMock(
        return_value={"sub": "m", SESSION_SCOPE_CLAIM: HOUSEHOLD_SESSION_SCOPE}
    )
    assert await mw.AuthenticationMiddleware._authorise_jwt("t", None) is None
    sm.validate_jwt_token = AsyncMock(return_value=None)
    assert await mw.AuthenticationMiddleware._authorise_jwt("t", None) is None
    sm.verify_jwt_token = MagicMock(return_value=None)
    assert await mw.AuthenticationMiddleware._authorise_jwt("t", None) is None


def test_admin_prefix_role_gate(middleware):
    req = make_request(path="/member/")
    assert middleware._admin_prefix_role_gate(req, {}) is None
    req = make_request(path="/admin/devices")
    assert middleware._admin_prefix_role_gate(req, {"roles": ["admin"]}) is None
    html = make_request(path="/admin/devices", headers={"Accept": "text/html"})
    resp = middleware._admin_prefix_role_gate(html, {"roles": ["user"], "sub": "m"})
    assert resp.status_code == 303 and resp.headers["location"] == "/member/"
    api = make_request(path="/admin/api/x", headers={"Accept": "text/html"})
    resp = middleware._admin_prefix_role_gate(api, "not-a-dict")
    assert resp.status_code == 403 and _body(resp)["error"] == "admin_role_required"


def test_unauthenticated_response(middleware):
    html = make_request(path="/admin/a b", headers={"Accept": "text/html"})
    resp = middleware._unauthenticated_response(html, reason="invalid_token")
    assert resp.headers["location"] == (
        "/auth/login?reason=invalid_token&redirect=%2Fadmin%2Fa%20b"
    )
    assert middleware._unauthenticated_response(make_request()).status_code == 401


async def test_resolve_browser_tunnel(middleware):
    from api.browser import store as browser_store

    with patch(
        "api.browser.store.verify_tunnel_token", AsyncMock(return_value={"u": 1})
    ) as vt:
        assert await middleware._resolve_browser_tunnel("tok", make_request()) == {
            "u": 1
        }
    vt.assert_awaited_once_with("tok", "192.168.1.50")
    with patch(
        "api.browser.store.verify_tunnel_token",
        AsyncMock(side_effect=browser_store.TokenAddressMismatch()),
    ):
        with pytest.raises(browser_store.TokenAddressMismatch):
            await middleware._resolve_browser_tunnel("tok", make_request())
    with patch(
        "api.browser.store.verify_tunnel_token", AsyncMock(side_effect=OSError())
    ):
        assert await middleware._resolve_browser_tunnel("tok", make_request()) is None


async def test_dev_loopback_bypass_and_rejection(sm, validator, db):
    with patch("api.core.config.ENVIRONMENT", "development"):
        m = mw.AuthenticationMiddleware()
        nxt = _next()
        req = make_request(ip="127.0.0.1")
        assert (await m(req, nxt)).status_code == 200
        assert req.state.user["auth_method"] == "windows_mock"
        with patch(NET, AsyncMock(return_value=True)):
            resp = await m(make_request(path="/api/x"), _next())
    assert resp.status_code == 401


async def test_rate_limited_response(middleware, sm, validator, db):
    sm.check_enhanced_rate_limit = AsyncMock(
        return_value=(
            True,
            {
                "violations": [{"identifier": "ip", "remaining": 0}],
                "blocked_layers": 2,
                "total_layers": 3,
                "reset_time": time.time() + 120,
                "remaining": 0,
            },
        )
    )
    cfg = MagicMock()
    cfg.debug_mode = True
    cfg.is_production = False
    with patch.object(mw, "get_config", return_value=cfg):
        resp = await middleware(make_request(path="/static/app.js"), _next())
    assert resp.status_code == 429
    assert resp.headers["X-RateLimit-Layers-Blocked"] == "2"
    assert _body(resp)["violations"] == [{"layer": "ip", "remaining": 0}]
    assert sm.check_enhanced_rate_limit.await_args.kwargs["limit_type"] == (
        "captive_portal"
    )
    assert await _refused("rate_limited") == 1

    req = make_request(path="/admin/devices")
    req.state.cert_verified = True
    req.state.cert_username = "boss"
    nxt = _next()
    assert (await middleware(req, nxt)).status_code == 200
    assert req.state.user["auth_method"] == "certificate"


@pytest.mark.parametrize("verified, username", [(True, None), (False, "boss")])
async def test_rate_limit_requires_verified_admin_identity(
    middleware, sm, db, verified, username
):
    sm.check_enhanced_rate_limit.return_value = (True, {})
    req = make_request(path="/admin/devices")
    req.state.cert_verified = verified
    req.state.cert_username = username
    nxt = _next()

    response = await middleware(req, nxt)

    assert response.status_code == 429
    assert await _refused("rate_limited") == 1
    assert not nxt.seen


async def test_limit_type_selection(middleware, sm, validator, db):
    middleware.exempt_paths = ["/"]
    for path, kind in (
        ("/auth/refresh", "auth_refresh"),
        ("/auth/csrf-token", "auth_recovery"),
        ("/captive-portal/api/x", "captive_portal_api"),
        ("/captive-portal/portal", "captive_portal"),
        ("/static/api/app.js", "captive_portal"),
        ("/admin/x", "api"),
    ):
        await middleware(make_request(path=path), _next())
        assert sm.check_enhanced_rate_limit.await_args.kwargs["limit_type"] == kind


async def test_validation_failures(middleware, sm, validator, db):
    validator.validate_api_request = AsyncMock(
        return_value={"valid": False, "threats": ["sqli"], "warnings": []}
    )
    resp = await middleware(make_request(path="/api/x"), _next())
    assert resp.status_code == 403
    assert await _refused("threat") == 1

    validator.validate_api_request = AsyncMock(
        return_value={
            "valid": False,
            "threats": [],
            "warnings": ["Rate limit exceeded"],
        }
    )
    assert (await middleware(make_request(path="/api/x"), _next())).status_code == 429

    req = make_request(path="/api/x")
    req.state.request_validated = True
    req.state.validation_result = dict(VALID)
    with patch(NET, AsyncMock(return_value=False)):
        resp = await middleware(req, _next())
    assert resp.status_code == 403 and _body(resp) == {
        "detail": "Network access denied"
    }
    assert await _refused("network_denied") == 1


async def test_jwt_path(middleware, sm, validator, db):
    with patch(NET, AsyncMock(return_value=True)):
        html = make_request(path="/admin/", headers={"Accept": "text/html"})
        resp = await middleware(html, _next())
        assert resp.status_code == 303 and "reason=auth_required" in (
            resp.headers["location"]
        )

        nxt = _next()
        req = make_request(path="/admin/api/x", cookies={"gadnet_access_token": "t"})
        resp = await middleware(req, nxt)
        assert resp.status_code == 200 and req.state.user["username"] == "boss"
        await asyncio.gather(*list(mw._BACKGROUND_LOG_TASKS))
        assert any(k.startswith("api_log:") for k in db.store)
        assert db.sets["index:api_log"]


@pytest.mark.parametrize(
    "path, live_claims, status",
    [("/api/x", None, 401), ("/admin/api/x", {"sub": "m", "roles": ["user"]}, 403)],
    ids=["revoked-session", "member-on-admin-route"],
)
async def test_dispatch_enforces_live_session_and_admin_role(
    middleware, sm, validator, db, path, live_claims, status
):
    sm.verify_jwt_token.return_value = {"sub": "m", "roles": ["admin"]}
    sm.validate_jwt_token.return_value = live_claims
    req = make_request(path=path, headers={"Authorization": "Bearer t"})
    nxt = _next()

    with patch(NET, AsyncMock(return_value=True)):
        response = await middleware(req, nxt)

    sm.validate_jwt_token.assert_awaited_once_with("t", "access")
    assert response.status_code == status
    assert not nxt.seen


async def test_strict_validation_fingerprint_is_used(middleware, sm, validator, db):
    cfg = MagicMock()
    cfg.security.STRICT_VALIDATION_ENABLED = True
    with (
        patch(NET, AsyncMock(return_value=True)),
        patch.object(mw, "get_config", return_value=cfg),
        patch.object(
            mw.ValidationUtils, "validate_device_fingerprint", return_value="fp9"
        ) as fingerprint,
    ):
        resp = await middleware(
            make_request(path="/api/x", headers={"Authorization": "Bearer t"}),
            _next(),
        )
    assert resp.status_code == 200
    fingerprint.assert_called_once()
    assert sm.check_enhanced_rate_limit.await_args.kwargs["device_fingerprint"] == "fp9"
    assert sm.verify_jwt_token.call_args.args == ("t", "fp9")


async def test_browser_tunnel_path(middleware, sm, validator, db):
    from api.browser import store as browser_store

    req = make_request(path="/browser/policy", headers={"Authorization": "Bearer tun"})
    tunnel = {"username": "kid1", "session_id": "s1"}
    with (
        patch(NET, AsyncMock(return_value=True)),
        patch.object(
            middleware, "_resolve_browser_tunnel", AsyncMock(return_value=tunnel)
        ),
    ):
        assert (await middleware(req, _next())).status_code == 200
    assert req.state.user["auth_method"] == "browser_tunnel"
    assert req.state.browser_tunnel is tunnel

    with (
        patch(NET, AsyncMock(return_value=True)),
        patch.object(
            middleware,
            "_resolve_browser_tunnel",
            AsyncMock(side_effect=browser_store.TokenAddressMismatch()),
        ),
    ):
        resp = await middleware(
            make_request(
                path="/browser/filters/x", headers={"Authorization": "Bearer tun"}
            ),
            _next(),
        )
    assert resp.status_code == 401 and _body(resp)["error"] == "token_ip_mismatch"

    with (
        patch(NET, AsyncMock(return_value=True)),
        patch.object(
            middleware, "_resolve_browser_tunnel", AsyncMock(return_value=None)
        ),
    ):
        req = make_request(
            path="/browser/policy", headers={"Authorization": "Bearer tun"}
        )
        assert (await middleware(req, _next())).status_code == 200
    assert req.state.user["username"] == "boss"


async def test_middleware_error_handlers(middleware, sm, validator, db):
    from api.infrastructure.validation.validators import RequestValidationError

    validator.validate_api_request = AsyncMock(
        side_effect=RequestValidationError("bad body", status_code=422)
    )
    resp = await middleware(make_request(path="/api/x"), _next())
    assert resp.status_code == 422
    validator.validate_api_request = AsyncMock(side_effect=RuntimeError())
    resp = await middleware(make_request(path="/api/x"), _next())
    assert resp.status_code == 500


async def test_log_request_and_write_api_log(middleware, db):
    req = make_request(path="/api/x", headers={"User-Agent": "UA"})
    req.state.user = {"username": "boss"}
    await middleware._log_request(
        req,
        PlainTextResponse("x"),
        0.01,
        {"valid": True, "threats": ["xss"], "warnings": []},
    )
    await asyncio.gather(*list(mw._BACKGROUND_LOG_TASKS))
    rows = [v for k, v in db.store.items() if k.startswith("api_log:")]
    assert rows[0]["username"] == "boss" and rows[0]["security_level"] == "high"
    db.set = AsyncMock(side_effect=RuntimeError())
    await mw.AuthenticationMiddleware._write_api_log("k", {}, 1)
    db.set.assert_awaited_once()
    await middleware._log_request(MagicMock(state=None), None, 0.0)


@pytest.fixture
def audit(monkeypatch):
    mock = MagicMock()
    mock.log_security_event = AsyncMock()
    mock.enqueue_security_event = AsyncMock()
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", mock)
    return mock


async def test_audit_log_middleware(audit):
    m = mw.AuditLogMiddleware()
    req = make_request(path="/admin/x", method="POST")
    req.state.user = {"username": "boss"}
    assert (await m(req, _next())).status_code == 200
    assert audit.log_security_event.await_args.kwargs["username"] == "boss"

    with patch.object(mw, "_readonly_get_audit_mode", return_value="async"):
        await m(make_request(path="/auth/x"), _next())
    assert audit.enqueue_security_event.await_count == 1
    with patch.object(mw, "_readonly_get_audit_mode", return_value="off"):
        await m(make_request(path="/auth/x"), _next())
    assert audit.enqueue_security_event.await_count == 1

    await m(make_request(path="/public"), _next())
    assert audit.log_security_event.await_count == 1

    async def _boom(request):
        raise ValueError("handler failed")

    with pytest.raises(ValueError):
        await m(make_request(path="/admin/y"), _boom)
    assert audit.log_security_event.await_args.kwargs["event_type"] == "ERROR"

    audit.log_security_event = AsyncMock(side_effect=RuntimeError())
    await m._log_sensitive_operation(make_request(method="PUT"), _next, 0.1)
    await m._log_security_event(make_request(), "ERROR", "x")
    with patch.object(m, "_log_sensitive_operation", AsyncMock(side_effect=OSError())):
        assert (await m(make_request(path="/admin/z"), _next())).status_code == 200
    with patch.object(m, "_log_security_event", AsyncMock(side_effect=OSError())):
        with pytest.raises(ValueError):
            await m(make_request(path="/admin/y"), _boom)


async def test_rate_limit_middleware(sm):
    m = mw.RateLimitMiddleware()
    assert (await m(make_request(path="/auth/login"), _next())).status_code == 200
    assert sm.check_rate_limit.await_args.kwargs["limit_per_minute"] == 100
    await m(make_request(path="/webauthn/x"), _next())
    await m(make_request(path="/api/x"), _next())
    assert sm.check_rate_limit.await_args.kwargs["limit_per_minute"] == 1000
    sm.check_rate_limit = AsyncMock(return_value=(True, {"remaining": 0}))
    resp = await m(make_request(), _next())
    assert resp.status_code == 429 and resp.headers["Retry-After"] == "60"
    sm.check_rate_limit = AsyncMock(side_effect=RuntimeError())
    assert (await m(make_request(), _next())).status_code == 503
