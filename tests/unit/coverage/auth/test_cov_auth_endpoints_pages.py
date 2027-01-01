from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db, make_request, make_user, set_cookie_headers

import api.auth.endpoints as ep

BINDING_MGR = "api.certificates.network.ip_binding.cert_ip_binding_manager"
IS_PASSKEY = "api.certificates.network.ip_binding.is_passkey_cert"
KIND = "api.auth.services.admin_authenticator.admin_authenticator_kind"


def _body(resp):
    return json.loads(resp.body)


@pytest.fixture
def db(monkeypatch):
    fake = install_db(monkeypatch)
    fake.get_user_safe = AsyncMock(side_effect=lambda u: fake.users.get(u))
    return fake


def _admin_row(username="boss", **extra):
    row = make_user(username).model_dump()
    row.update(extra)
    return row


def _tokens():
    return SimpleNamespace(
        access_token="acc", refresh_token="ref", token_type="bearer", expires_in=60
    )


def test_render_webauthn_login_page_escapes_inputs():
    req = make_request(path="/auth/login")
    resp = ep._render_webauthn_login_page(req, '/admin/";alert(1)//', "bo'ss")
    html = resp.body.decode()
    assert resp.status_code == 200
    assert '/admin/";alert(1)//' not in html
    assert '/admin/\\";alert(1)//' in html
    assert "/auth/webauthn/authenticate/begin" in html
    assert req.state.csp_nonce and f'nonce="{req.state.csp_nonce}"' in html


def test_render_webauthn_login_page_keeps_existing_nonce():
    req = make_request()
    req.state.csp_nonce = "fixednonce123"
    html = ep._render_webauthn_login_page(req, None, "boss").body.decode()
    assert 'nonce="fixednonce123"' in html
    assert '"/admin/"' in html


def test_render_login_error_page():
    resp = ep._render_login_error_page(
        "T<itle>", "M&sg", primary=("/auth/login?x=1", "Retry")
    )
    html = resp.body.decode()
    assert "T&lt;itle&gt;" in html and "M&amp;sg" in html
    assert 'href="/auth/login?x=1" class="primary">Retry</a>' in html
    plain = ep._render_login_error_page("A", "B").body.decode()
    assert 'class="primary"' not in plain
    assert "/auth/emergency-recovery" in plain


async def test_emergency_recovery_page_renders():
    req = make_request(path="/auth/emergency-recovery")
    req.scope["app"] = MagicMock()
    with patch.object(ep._auth_templates, "TemplateResponse") as tr:
        tr.return_value = "page"
        assert await ep.emergency_recovery_page(req) == "page"
    kwargs = tr.call_args.kwargs
    assert kwargs["name"] == "emergency_recovery.html"
    assert kwargs["context"]["config"] == {"domain": "GADNET"}


async def test_admin_status_paths(db):
    with patch("api.dev.seed._seed_is_enabled", return_value=False):
        body = _body(await ep.admin_status())
        assert body == {
            "admin_configured": False,
            "has_credentials": False,
            "dev_mock_enabled": False,
        }

        db.store["users:boss"] = _admin_row()
        with patch(KIND, AsyncMock(return_value="passkey")):
            body = _body(await ep.admin_status())
        assert body["admin_configured"] is True and body["has_credentials"] is True

        db.store["system:admin_configured"] = {"username": "boss"}
        with patch(KIND, AsyncMock(return_value=None)):
            assert _body(await ep.admin_status())["has_credentials"] is False
        with patch(KIND, AsyncMock(side_effect=RuntimeError())):
            assert _body(await ep.admin_status())["has_credentials"] is True

        db.get = AsyncMock(side_effect=RuntimeError("redis"))
        body = _body(await ep.admin_status())
        assert body["admin_configured"] is True and body["has_credentials"] is True


async def test_admin_status_uses_named_admin_without_enumerating_keys(db):
    db.store["system:admin_configured"] = {"username": "boss"}
    db.users["boss"] = _admin_row()
    db.keys = AsyncMock(wraps=db.keys)

    with patch(KIND, AsyncMock(return_value="passkey")):
        body = _body(await ep.admin_status())

    assert body["admin_configured"] is True and body["has_credentials"] is True
    db.get_user_safe.assert_awaited_once_with("boss")
    db.keys.assert_not_awaited()


async def test_admin_status_legacy_fallback_enumerates_keys_once(db):
    db.store["users:boss"] = _admin_row()
    db.keys = AsyncMock(wraps=db.keys)

    with patch(KIND, AsyncMock(return_value="passkey")):
        body = _body(await ep.admin_status())

    assert body["admin_configured"] is True and body["has_credentials"] is True
    db.keys.assert_awaited_once_with("users:*")


async def test_apply_rate_limit_safely():
    from api.infrastructure.middleware.rate_limiting import RateLimitStatus

    lim = MagicMock()
    lim.check_rate_limit = AsyncMock(
        return_value=(RateLimitStatus.LIMITED, {"retry_after": 9})
    )
    target = "api.infrastructure.middleware.rate_limiting.unified_rate_limiter"
    with patch(target, lim):
        resp = await ep._apply_rate_limit_safely(make_request(), "k", 1, 60)
    assert resp.status_code == 429
    assert lim.check_rate_limit.await_args.kwargs["identifier"] == "k:192.168.1.50"
    lim.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    with patch(target, lim):
        assert await ep._apply_rate_limit_safely(make_request(), "k", 1, 60) is None
    lim.check_rate_limit = AsyncMock(side_effect=RuntimeError())
    with patch(target, lim):
        assert await ep._apply_rate_limit_safely(make_request(), "k", 1, 60) is None


async def test_mint_certificate_session(db, monkeypatch):
    tm = MagicMock()
    tm.create_tokens = AsyncMock(return_value=_tokens())
    monkeypatch.setattr(ep, "token_manager", tm)
    smgr = MagicMock()
    smgr.find_active_admin_session_for_ip = AsyncMock(return_value=None)
    binding = SimpleNamespace(
        two_fa_verified=True, username="boss", certificate_serial="SER"
    )
    req = make_request()
    with patch("api.auth.session.session_manager", smgr):
        assert await ep._mint_certificate_session(req, "ip", None) is None
        assert (
            await ep._mint_certificate_session(
                req, "ip", SimpleNamespace(two_fa_verified=True, username=None)
            )
            is None
        )
        assert await ep._mint_certificate_session(req, "ip", binding) is None
        db.users["boss"] = make_user("boss", roles=["user"]).model_dump()
        assert await ep._mint_certificate_session(req, "ip", binding) is None

        db.users["boss"] = _admin_row()
        user, tokens, method = await ep._mint_certificate_session(req, "ip", binding)
        assert user.username == "boss" and method == "certificate"
        claims = tm.create_tokens.await_args.kwargs["extra_claims"]
        assert claims["certificate_serial"] == "SER"

        smgr.find_active_admin_session_for_ip = AsyncMock(
            return_value=SimpleNamespace(session_id="s1")
        )
        smgr.reissue_tokens_for_session = AsyncMock(return_value=("a2", "r2", True))
        user, tokens, method = await ep._mint_certificate_session(req, "ip", binding)
        assert method == "certificate_reissued" and tokens.access_token == "a2"

    monkeypatch.setattr(ep, "token_manager", None)
    assert await ep._mint_certificate_session(req, "ip", binding) is None


async def test_certificate_session_redirect():
    user = make_user("boss")
    with patch.object(
        ep,
        "_mint_certificate_session",
        AsyncMock(return_value=(user, _tokens(), "certificate")),
    ):
        resp = await ep._certificate_session_redirect(
            make_request(), "ip", object(), "//evil"
        )
    assert resp.status_code == 303 and resp.headers["location"] == "/admin/"
    assert any(c.startswith("gadnet_access_token=") for c in set_cookie_headers(resp))
    with patch.object(ep, "_mint_certificate_session", AsyncMock(return_value=None)):
        assert (
            await ep._certificate_session_redirect(make_request(), "ip", 1, None)
            is None
        )
    with patch.object(
        ep, "_mint_certificate_session", AsyncMock(side_effect=RuntimeError())
    ):
        assert (
            await ep._certificate_session_redirect(make_request(), "ip", 1, None)
            is None
        )


def _cs_binding_mgr(ids, by_uuid=None, by_cert=None):
    mgr = MagicMock()
    mgr.get_identifiers_for_ip = AsyncMock(return_value=ids)
    mgr.get_binding_by_uuid = AsyncMock(return_value=by_uuid)
    mgr.get_binding = AsyncMock(return_value=by_cert)
    return mgr


async def test_cert_session_route(monkeypatch):
    from api.auth.session.manager import SessionStatus

    monkeypatch.setattr(ep, "_apply_rate_limit_safely", AsyncMock(return_value=None))
    req = make_request(method="POST")
    target = "api.certificates.network.cert_ip_binding_manager"
    with patch(target, _cs_binding_mgr({})):
        resp = await ep.cert_session(req)
    assert resp.status_code == 401

    unverified = SimpleNamespace(two_fa_verified=False, username="boss")
    with patch(target, _cs_binding_mgr({"device_uuid": "d"}, by_uuid=unverified)):
        assert (await ep.cert_session(req)).status_code == 401

    good = SimpleNamespace(
        two_fa_verified=True, username="boss", certificate_serial="S"
    )
    with (
        patch(target, _cs_binding_mgr({"certificate_serial": "S"}, by_cert=good)),
        patch.object(ep, "_mint_certificate_session", AsyncMock(return_value=None)),
    ):
        assert (await ep.cert_session(req)).status_code == 401
    with (
        patch(target, _cs_binding_mgr({"certificate_serial": "S"}, by_cert=good)),
        patch.object(
            ep,
            "_mint_certificate_session",
            AsyncMock(return_value=(make_user("boss"), _tokens(), "certificate")),
        ),
    ):
        resp = await ep.cert_session(req)
    assert _body(resp)["auth_method"] == "certificate"
    assert set_cookie_headers(resp)

    smgr = MagicMock()
    smgr.validate_session = AsyncMock(
        return_value=SimpleNamespace(status=SessionStatus.ACTIVE, user_id="boss")
    )
    with patch("api.auth.session.session_manager", smgr):
        resp = await ep.cert_session(
            make_request(method="POST", cookies={"gadnet_access_token": "t"})
        )
    assert _body(resp)["auth_method"] == "existing_session"

    limited = ep.JSONResponse({}, status_code=429)
    monkeypatch.setattr(ep, "_apply_rate_limit_safely", AsyncMock(return_value=limited))
    assert await ep.cert_session(req) is limited
    monkeypatch.setattr(ep, "_apply_rate_limit_safely", AsyncMock(return_value=None))
    monkeypatch.setattr(ep, "token_manager", None)
    assert (await ep.cert_session(req)).status_code == 503


def _login_mgr(serial=None, binding=None, ids=None):
    mgr = MagicMock()
    mgr.get_binding = AsyncMock(return_value=binding)
    mgr.get_identifiers_for_ip = AsyncMock(
        return_value={"certificate_serial": serial, **(ids or {})}
    )
    return mgr


async def _login(mgr, passkey=False, kind=None, accept="text/html", **params):
    req = make_request(path="/auth/login", headers={"accept": accept})
    with (
        patch(BINDING_MGR, mgr),
        patch(IS_PASSKEY, AsyncMock(return_value=passkey)),
        patch(KIND, AsyncMock(return_value=kind)),
    ):
        return await ep.login_page(req, **params)


async def test_login_json_and_reauthenticate(db):
    resp = await _login(_login_mgr(), accept="application/json", redirect="/admin/x")
    body = _body(resp)
    assert body["redirect"] == "/admin/x" and body["error"] == "authentication_required"

    db.store["system:admin_configured"] = {"username": "boss"}
    db.users["boss"] = _admin_row(auth_method="webauthn")
    resp = await _login(_login_mgr(), reauthenticate="1", kind="passkey")
    assert "/auth/webauthn/authenticate/begin" in resp.body.decode()

    resp = await _login(_login_mgr(), reauthenticate="1", kind=None)
    assert "Authentication Required" in resp.body.decode()

    db.get = AsyncMock(side_effect=RuntimeError())
    resp = await _login(_login_mgr(), reauthenticate="1")
    assert "Authentication Required" in resp.body.decode()


async def test_login_json_reauthentication_does_not_query_storage(db):
    db.get = AsyncMock()
    mgr = _login_mgr()
    resp = await _login(mgr, accept="application/json", reauthenticate="1")

    assert _body(resp)["error"] == "authentication_required"
    db.get.assert_not_awaited()
    mgr.get_identifiers_for_ip.assert_not_awaited()


async def test_login_bound_unverified_pin_cert_goes_to_verify_pin(db):
    binding = SimpleNamespace(two_fa_verified=False)
    resp = await _login(_login_mgr("SER1", binding), redirect="/admin/d")
    assert resp.status_code == 303
    assert resp.headers["location"] == ep._verify_pin_url("SER1", "/admin/d")


async def test_login_certificate_rejected_page(db):
    binding = SimpleNamespace(two_fa_verified=True)
    resp = await _login(_login_mgr("SER1", binding), reason="certificate_rejected")
    assert "Certificate Rejected" in resp.body.decode()


async def test_login_bound_verified_mints_session(db):
    binding = SimpleNamespace(two_fa_verified=True)
    minted = ep.RedirectResponse("/admin/", status_code=303)
    with patch.object(
        ep, "_certificate_session_redirect", AsyncMock(return_value=minted)
    ):
        assert await _login(_login_mgr("SER1", binding)) is minted


async def test_login_binding_missing_rebinds_or_falls_through(db):
    resp = await _login(_login_mgr("SER1", None))
    assert resp.headers["location"] == ep._verify_pin_url("SER1", None, reason="rebind")
    resp = await _login(
        _login_mgr("SER1", None, ids={"device_uuid": "dev"}), passkey=True
    )
    assert "Authentication Required" in resp.body.decode()


async def test_login_passkey_device_uuid_with_stale_flag(db):
    db.store["users:boss"] = _admin_row()
    binding = SimpleNamespace(two_fa_verified=False)
    mgr = _login_mgr("SER1", binding, ids={"device_uuid": "dev"})
    calls: list[str] = []

    async def _is_passkey(serial):
        calls.append(serial)
        return serial == "dev"

    req = make_request(path="/auth/login")
    with (
        patch(BINDING_MGR, mgr),
        patch(IS_PASSKEY, _is_passkey),
        patch(KIND, AsyncMock(return_value="passkey")),
    ):
        resp = await ep.login_page(req)
    assert calls == ["SER1", "dev"]
    mgr.get_identifiers_for_ip.assert_awaited_once()
    assert "/auth/webauthn/authenticate/begin" in resp.body.decode()


async def test_login_routes_by_admin_kind(db):
    db.store["system:admin_configured"] = {"username": "boss"}
    db.users["boss"] = _admin_row(certificate_serial="CERT9")
    resp = await _login(_login_mgr(), kind="certificate")
    assert resp.headers["location"] == ep._verify_pin_url(
        "CERT9", None, reason="rebind"
    )
    resp = await _login(_login_mgr(), kind=None)
    assert "Retry Passkey Login" in resp.body.decode()

    del db.store["system:admin_configured"]
    db.store["users:boss"] = _admin_row()
    resp = await _login(_login_mgr(), kind="passkey")
    assert "/auth/webauthn/authenticate/begin" in resp.body.decode()


async def test_login_survives_binding_and_kind_errors(db):
    mgr = _login_mgr()
    mgr.get_identifiers_for_ip.side_effect = RuntimeError()
    db.store["users:boss"] = _admin_row()
    req = make_request(path="/auth/login")
    with (
        patch(BINDING_MGR, mgr),
        patch(KIND, AsyncMock(side_effect=RuntimeError())),
    ):
        resp = await ep.login_page(req)
    assert "Authentication Required" in resp.body.decode()
