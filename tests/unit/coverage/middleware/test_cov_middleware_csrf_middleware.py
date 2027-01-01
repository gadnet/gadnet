from __future__ import annotations

import time
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_middleware_helpers import FakeDb, RaisingDb
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

COOKIE = "__Host-csrf_token"
TOKEN = "t" * 43
ORIGIN = "https://admin.example.lan"


@pytest.fixture
def db(monkeypatch):
    fake = FakeDb()
    monkeypatch.setattr("api.core.database.db", fake)
    return fake


@pytest.fixture
def audit():
    fake = MagicMock()
    fake.log_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        yield fake


def _app(origins=None, **kwargs):
    app = FastAPI()

    @app.post("/sets-cookie")
    async def sets_cookie():
        resp = Response("ok")
        resp.set_cookie(COOKIE, "handler-value")
        return resp

    @app.api_route("/{p:path}", methods=["GET", "POST", "PUT"])
    async def echo(p: str, request: Request):
        return {"p": p}

    app.add_middleware(CSRFProtectionMiddleware, **kwargs)
    client = TestClient(app, base_url="https://testserver")
    if origins is not None:
        client.get("/warmup")
        mw = app.middleware_stack
        while not isinstance(mw, CSRFProtectionMiddleware):
            mw = mw.app
        mw._allowed_origins = set(origins)
    return client


def _valid(db, token=TOKEN, created=None):
    db.store[f"csrf_token:{token}"] = {
        "created_at": time.time() if created is None else created
    }


def test_excluded_paths_pass_without_token(db):
    client = _app()
    assert client.post("/health").status_code == 200
    assert client.post("/static/x.js").status_code == 200
    assert client.post("/browser/token").status_code == 200


def test_origin_only_path_accepts_same_origin(db):
    client = _app(origins={ORIGIN})
    resp = client.post(
        "/auth/refresh",
        headers={"origin": ORIGIN, "sec-fetch-site": "same-origin"},
    )
    assert resp.status_code == 200
    assert resp.headers["X-CSRF-Protection"] == "active"
    assert resp.cookies.get(COOKIE)


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"origin": ORIGIN},
        {"origin": ORIGIN, "sec-fetch-site": "cross-site"},
        {"origin": "https://evil.example", "sec-fetch-site": "same-site"},
    ],
)
def test_origin_only_prefix_rejects(db, headers):
    client = _app(origins={ORIGIN})
    resp = client.post("/registration/admin/webauthn/begin", headers=headers)
    assert resp.status_code == 403
    assert resp.json()["error"] == "CSRF_ORIGIN_REJECTED"


def test_allowed_origins_loaded_from_config(db, monkeypatch):
    values = {
        "GADNET_HOSTNAME": "home.lan",
        "ROUTER_IP": "10.9.0.1",
        "GADNET_PORT": "9443",
    }
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, *a: values.get(k, d)
    )
    monkeypatch.setattr("api.core.config.ENVIRONMENT", "testing")
    mw = CSRFProtectionMiddleware(FastAPI())
    origins = mw._load_allowed_origins()
    assert "https://admin.home.lan:9443" in origins
    assert "https://10.9.0.1" in origins
    assert "http://127.0.0.1:8080" in origins
    assert mw._load_allowed_origins() is origins


def test_allowed_origins_config_failure_is_empty(monkeypatch):
    def _boom(*a, **k):
        raise RuntimeError("no config")

    monkeypatch.setattr("api.core.config._get_system_value", _boom)
    mw = CSRFProtectionMiddleware(FastAPI())
    assert mw._load_allowed_origins() == set()


def test_get_mints_token_and_reuses_valid_cookie(db):
    client = _app()
    resp = client.get("/page")
    minted = resp.cookies.get(COOKIE)
    assert minted and resp.headers["X-CSRF-Token"] == minted
    assert f"csrf_token:{minted}" in db.store

    _valid(db)
    client.cookies.set(COOKIE, TOKEN)
    resp = client.get("/page")
    assert resp.headers["X-CSRF-Token"] == TOKEN


def test_handler_cookie_is_not_overwritten(db):
    _valid(db)
    client = _app()
    client.cookies.set(COOKIE, TOKEN)
    resp = client.post("/sets-cookie", headers={"X-CSRF-Token": TOKEN})
    assert resp.status_code == 200
    assert resp.headers.get_list("set-cookie") == [
        f"{COOKIE}=handler-value; Path=/; SameSite=lax"
    ]
    assert "X-CSRF-Token" not in resp.headers


def test_post_with_matching_header_passes(db, monkeypatch):
    _valid(db)
    parse_token = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.middleware.csrf.middleware.read_json_csrf_token",
        parse_token,
    )
    client = _app()
    client.cookies.set(COOKIE, TOKEN)
    resp = client.post(
        "/api/x", headers={"X-CSRFToken": TOKEN}, json={"name": "Router"}
    )
    assert resp.status_code == 200
    parse_token.assert_not_awaited()


def test_post_with_body_token_passes(db):
    _valid(db)
    client = _app()
    client.cookies.set(COOKIE, TOKEN)
    resp = client.post("/api/x", json={"csrf_token": TOKEN})
    assert resp.status_code == 200


def test_post_with_bad_json_body_fails(db, audit):
    _valid(db)
    client = _app()
    client.cookies.set(COOKIE, TOKEN)
    resp = client.post(
        "/api/x", content=b"\xff{", headers={"content-type": "application/json"}
    )
    assert resp.status_code == 403
    assert resp.json()["code"] == "INVALID_CSRF_TOKEN"


def test_post_missing_token_is_403_and_audited(db, audit):
    resp = _app().post("/api/x")
    assert resp.status_code == 403
    kwargs = audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "csrf_protection_violation"
    assert kwargs["details"]["path"] == "/api/x"


def test_csrf_audit_omits_referrer_and_bounds_user_agent(db, audit):
    referer = f"https://testserver/auth/enrol/{TOKEN}"
    resp = _app().post("/api/x", headers={"referer": referer, "user-agent": "x" * 150})

    assert resp.status_code == 403
    details = audit.log_security_event.await_args.kwargs["details"]
    assert "referer" not in details
    assert details["user_agent"] == "x" * 100 + "..."


def test_post_mismatch_and_audit_failure(db, audit):
    _valid(db)
    audit.log_security_event.side_effect = RuntimeError("down")
    client = _app()
    client.cookies.set(COOKIE, TOKEN)
    resp = client.put("/api/x", headers={"Csrf-Token": "u" * 43})
    assert resp.status_code == 403


def test_post_unknown_token_is_invalid_format(db, audit):
    client = _app()
    client.cookies.set(COOKIE, TOKEN)
    resp = client.post("/api/x", headers={"X-CSRF-Token": TOKEN})
    assert resp.status_code == 403


def test_cookie_with_suffix_does_not_match_header(db, audit):
    _valid(db)
    client = _app()
    client.cookies.set(COOKIE, TOKEN + "suffix")
    resp = client.post("/api/x", headers={"X-CSRF-Token": TOKEN})
    assert resp.status_code == 403


def test_dispatch_error_is_500(db, monkeypatch):
    client = _app()
    mw_cls = CSRFProtectionMiddleware
    monkeypatch.setattr(
        mw_cls, "_should_exclude_path", MagicMock(side_effect=RuntimeError("x"))
    )
    resp = client.get("/x")
    assert resp.status_code == 500
    assert resp.json()["error"] == "CSRF_MIDDLEWARE_ERROR"


def test_api_exclusions_set(db):
    mw = CSRFProtectionMiddleware(FastAPI())
    mw.api_exclusions.add("/custom")
    assert mw._should_exclude_path("/custom") is True
    assert mw._should_exclude_path("/other") is False


def _req(prefetch=None):
    return SimpleNamespace(state=SimpleNamespace(integrity_prefetch=prefetch))


@pytest.fixture
def mw(monkeypatch):
    m = CSRFProtectionMiddleware(FastAPI())
    monkeypatch.setattr(m, "_add_security_delay", AsyncMock())
    return m


async def test_format_check_uses_prefetch(mw, db):
    key = f"csrf_token:{TOKEN}"
    good = {key: {"created_at": time.time()}}
    assert await mw._validate_token_format_and_expiry_constant_time(_req(good), TOKEN)
    assert not await mw._validate_token_format_and_expiry_constant_time(
        _req({key: None}), TOKEN
    )


async def test_format_check_iso_string_and_bad_string(mw, db):
    db.store[f"csrf_token:{TOKEN}"] = {"created_at": datetime.now().isoformat()}
    assert await mw._validate_token_format_and_expiry_constant_time(_req(), TOKEN)
    db.store[f"csrf_token:{TOKEN}"] = {"created_at": "not-a-date"}
    assert not await mw._validate_token_format_and_expiry_constant_time(_req(), TOKEN)
    assert f"csrf_token:{TOKEN}" not in db.store


async def test_format_check_non_dict_and_short(mw, db):
    db.store[f"csrf_token:{TOKEN}"] = "legacy"
    assert not await mw._validate_token_format_and_expiry_constant_time(_req(), TOKEN)
    db.store["csrf_token:short"] = {"created_at": time.time()}
    assert not await mw._validate_token_format_and_expiry_constant_time(_req(), "short")


async def test_format_check_db_error(mw, monkeypatch):
    monkeypatch.setattr("api.core.database.db", RaisingDb())
    assert not await mw._validate_token_format_and_expiry_constant_time(_req(), TOKEN)


async def test_existing_cookie_validity(mw, db):
    key = f"csrf_token:{TOKEN}"
    assert not await mw._is_existing_csrf_cookie_valid(_req(), "short")
    assert await mw._is_existing_csrf_cookie_valid(
        _req({key: {"created_at": time.time()}}), TOKEN
    )
    db.store[key] = {"created_at": datetime.now().isoformat()}
    assert await mw._is_existing_csrf_cookie_valid(_req(), TOKEN)
    db.store[key] = {"created_at": "bad"}
    assert not await mw._is_existing_csrf_cookie_valid(_req(), TOKEN)
    db.store[key] = {"created_at": 0}
    assert not await mw._is_existing_csrf_cookie_valid(_req(), TOKEN)
    db.store[key] = "legacy"
    assert not await mw._is_existing_csrf_cookie_valid(_req(), TOKEN)
    assert not await mw._is_existing_csrf_cookie_valid(None, TOKEN)


async def test_validate_csrf_token_exception_returns_false(mw):
    class _Broken:
        @property
        def headers(self):
            raise RuntimeError("x")

    assert await mw._validate_csrf_token(_Broken()) is False


async def test_generate_token_without_request(mw, db):
    token = await mw._generate_csrf_token()
    assert db.store[f"csrf_token:{token}"]["client_ip"] == "unknown"


async def test_generate_token_fallback_on_manager_error(mw, db, monkeypatch):
    from api.infrastructure.middleware.csrf.utils import CSRFTokenManager

    monkeypatch.setattr(
        CSRFTokenManager, "generate_token", AsyncMock(side_effect=RuntimeError("x"))
    )
    token = await mw._generate_csrf_token()
    assert db.store[f"csrf_token:{token}"]["fallback"] is True
    monkeypatch.setattr("api.core.database.db", RaisingDb())
    assert len(await mw._generate_csrf_token()) == 43


async def test_add_token_to_response_survives_errors(mw, monkeypatch):
    class _Resp:
        raw_headers = 5

        def set_cookie(self, **kwargs):
            raise RuntimeError("cannot set")

    monkeypatch.setattr(mw, "_generate_csrf_token", AsyncMock(return_value="tok"))
    req = SimpleNamespace(cookies={}, state=SimpleNamespace())
    assert await mw._add_csrf_token_to_response(req, _Resp()) is None
