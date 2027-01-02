from __future__ import annotations

import datetime as _dt
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import jwt
import pytest
from _cov_auth_helpers import make_request, make_user, set_cookie_headers
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import api.auth.endpoints as ep
from api.core.config import get_config
from api.core.exceptions import HTTPInternalError

JWT_LIKE = "aaaaaaaaaa.bbbbbbbbbb.cccccccccc"


def _body(resp):
    return json.loads(resp.body)


@pytest.fixture
def sm(monkeypatch):
    mgr = MagicMock()
    mgr.record_failed_attempt = AsyncMock()
    mgr.log_security_event = AsyncMock()
    mgr.verify_jwt_token = MagicMock(return_value={"username": "boss"})
    monkeypatch.setattr(ep, "security_manager", mgr)
    monkeypatch.setattr(ep, "_apply_rate_limit", AsyncMock())
    monkeypatch.setattr(ep, "limiter", MagicMock())
    return mgr


@pytest.fixture
def tm(monkeypatch):
    mgr = MagicMock()
    mgr.create_logout_endpoint_handler = AsyncMock(return_value={"success": True})
    mgr.is_token_blacklisted = AsyncMock(return_value=False)
    mgr.verify_token = MagicMock(return_value={"username": "boss", "sid": "s1"})
    mgr.validate_token = AsyncMock(return_value={"auth_method": "webauthn"})
    monkeypatch.setattr(ep, "token_manager", mgr)
    return mgr


def _signed_token(username="boss", expired=False):
    sec = get_config().security
    now = int(time.time())
    claims = {
        "username": username,
        "iat": now - 7200,
        "exp": now - 3600 if expired else now + 3600,
        "aud": sec.JWT_AUDIENCE,
        "iss": sec.JWT_ISSUER,
    }
    return jwt.encode(claims, sec.JWT_SECRET_KEY, algorithm=sec.JWT_ALGORITHM)


def _self_signed_der():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin")])
    now = _dt.datetime.now(_dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(424242)
        .not_valid_before(now)
        .not_valid_after(now + _dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class _Transport:
    def __init__(self, der):
        self._der = der

    def get_extra_info(self, name):
        if name == "peercert":
            return {"subject": "x"}
        if name == "ssl_object":
            return SimpleNamespace(getpeercert=lambda binary_form: self._der)
        return None


def test_build_logout_response_clearing_cookies():
    resp = ep._build_logout_response_clearing_cookies({"ok": 1}, status_code=400)
    assert resp.status_code == 400
    assert resp.headers["Clear-Site-Data"] == '"cache", "cookies"'
    cookies = set_cookie_headers(resp)
    assert any(c.startswith('gadnet_access_token=""') for c in cookies)
    assert any("Path=/auth" in c for c in cookies)


def test_extract_token_from_request():
    assert (
        ep._extract_token_from_request(
            make_request(headers={"Authorization": "Bearer abc"})
        )
        == "abc"
    )
    assert (
        ep._extract_token_from_request(
            make_request(cookies={"gadnet_access_token": "cookie"})
        )
        == "cookie"
    )
    assert ep._extract_token_from_request(make_request()) is None


async def test_revoke_browser_sessions_on_logout(sm):
    req = make_request(headers={"Authorization": "Bearer t"})
    with patch(
        "api.browser.store.revoke_all_for_user", AsyncMock(return_value=3)
    ) as rev:
        assert await ep._revoke_browser_sessions_on_logout(req) == 3
    rev.assert_awaited_once_with("boss", reason="logout")
    assert await ep._revoke_browser_sessions_on_logout(make_request()) == 0
    sm.verify_jwt_token = MagicMock(return_value=None)
    assert await ep._revoke_browser_sessions_on_logout(req) == 0
    sm.verify_jwt_token = MagicMock(side_effect=RuntimeError())
    assert await ep._revoke_browser_sessions_on_logout(req) == 0


def test_logout_token_username_accepts_expired():
    tok = _signed_token(expired=True)
    req = make_request(headers={"Authorization": f"Bearer {tok}"})
    assert ep._logout_token_username(req) == "boss"
    req = make_request(headers={"Authorization": "Bearer garbage"})
    assert ep._logout_token_username(req) is None
    assert ep._logout_token_username(make_request()) is None


def _binding_mgr(ids=None, by_uuid=None, by_cert=None):
    mgr = MagicMock()
    mgr.get_identifiers_for_ip = AsyncMock(return_value=ids)
    mgr.get_binding_by_uuid = AsyncMock(return_value=by_uuid)
    mgr.get_binding = AsyncMock(return_value=by_cert)
    mgr.unbind = AsyncMock(return_value=True)
    mgr.unbind_by_uuid = AsyncMock(return_value=True)
    return mgr


async def test_resolve_logout_binding_variants():
    target = "api.certificates.network.ip_binding.cert_ip_binding_manager"
    req = make_request()
    req.state.cert_serial = "SER"
    assert await ep._resolve_logout_binding(req) == ("cert", "SER")

    req = make_request(headers={"sec-fetch-site": "cross-site"})
    assert await ep._resolve_logout_binding(req) is None

    owner = SimpleNamespace(username="boss")
    with patch(target, _binding_mgr(ids={"device_uuid": "dev"}, by_uuid=owner)):
        assert await ep._resolve_logout_binding(make_request()) == ("uuid", "dev")
    with patch(target, _binding_mgr(ids={"certificate_serial": "S9"}, by_cert=owner)):
        assert await ep._resolve_logout_binding(make_request()) == ("cert", "S9")
    member_req = make_request(
        headers={"Authorization": f"Bearer {_signed_token('member')}"}
    )
    with patch(target, _binding_mgr(ids={"device_uuid": "dev"}, by_uuid=owner)):
        assert await ep._resolve_logout_binding(member_req) is None

    der = _self_signed_der()
    with patch(target, _binding_mgr(ids={})):
        assert await ep._resolve_logout_binding(
            make_request(transport=_Transport(der))
        ) == ("cert", "424242")
        assert await ep._resolve_logout_binding(make_request()) is None


async def test_revoke_cert_binding_on_logout(sm):
    mgr = _binding_mgr()
    target = "api.certificates.network.ip_binding.cert_ip_binding_manager"
    with (
        patch(target, mgr),
        patch.object(
            ep, "_resolve_logout_binding", AsyncMock(return_value=("uuid", "dev"))
        ),
    ):
        assert await ep._revoke_cert_binding_on_logout(make_request(), "logout")
    mgr.unbind_by_uuid.assert_awaited_once_with("dev")
    assert sm.log_security_event.await_args.kwargs["event_type"] == (
        "cert_binding_revoked"
    )
    with (
        patch(target, mgr),
        patch.object(
            ep, "_resolve_logout_binding", AsyncMock(return_value=("cert", "S"))
        ),
    ):
        assert await ep._revoke_cert_binding_on_logout(make_request(), "logout")
    mgr.unbind.assert_awaited_once_with("S")
    with patch.object(ep, "_resolve_logout_binding", AsyncMock(return_value=None)):
        assert not await ep._revoke_cert_binding_on_logout(make_request(), "x")
    with patch.object(
        ep, "_resolve_logout_binding", AsyncMock(side_effect=RuntimeError())
    ):
        assert not await ep._revoke_cert_binding_on_logout(make_request(), "x")


async def test_logout_post(sm, tm, monkeypatch):
    with (
        patch.object(ep, "_revoke_cert_binding_on_logout", AsyncMock()) as rc,
        patch.object(ep, "_revoke_browser_sessions_on_logout", AsyncMock()),
    ):
        resp = await ep.logout(make_request(method="POST"))
        assert _body(resp) == {"success": True, "message": "Logged out"}
        rc.assert_awaited_once()

        req = make_request(method="POST", cookies={"gadnet_access_token": "tok"})
        resp = await ep.logout(req)
        assert resp.status_code == 200
        tm.create_logout_endpoint_handler.assert_awaited_once()

        tm.create_logout_endpoint_handler = AsyncMock(return_value={"success": False})
        assert (await ep.logout(req)).status_code == 400
        tm.create_logout_endpoint_handler = AsyncMock(side_effect=RuntimeError())
        assert (await ep.logout(req)).status_code == 500
        monkeypatch.setattr(ep, "token_manager", None)
        assert (await ep.logout(req)).status_code == 503
    monkeypatch.setattr(ep, "security_manager", None)
    assert (await ep.logout(req)).status_code == 503
    monkeypatch.setattr(ep, "limiter", None)
    assert (await ep.logout(req)).status_code == 503


async def test_logout_get(sm, tm):
    req = make_request(cookies={"gadnet_access_token": "tok"})
    with (
        patch.object(ep, "_revoke_cert_binding_on_logout", AsyncMock()),
        patch.object(ep, "_revoke_browser_sessions_on_logout", AsyncMock()),
    ):
        resp = await ep.logout_get(req)
        tm.create_logout_endpoint_handler = AsyncMock(side_effect=RuntimeError())
        resp2 = await ep.logout_get(req)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/auth/login"
    assert resp2.status_code == 302
    assert any("SameSite=strict" in c for c in set_cookie_headers(resp))
    with patch.object(
        ep, "_revoke_cert_binding_on_logout", AsyncMock(side_effect=RuntimeError())
    ):
        assert (await ep.logout_get(req)).status_code == 302


async def test_extract_refresh_token(sm):
    body_req = SimpleNamespace(refresh_token=JWT_LIKE, device_fingerprint=None)
    tok, err = await ep._extract_refresh_token(make_request(), body_req, "ip")
    assert (tok, err) == (JWT_LIKE, None)
    empty = SimpleNamespace(refresh_token=None, device_fingerprint=None)
    tok, err = await ep._extract_refresh_token(
        make_request(cookies={"gadnet_refresh_token": "ck"}), empty, "ip"
    )
    assert tok == "ck"
    tok, err = await ep._extract_refresh_token(make_request(), empty, "ip")
    assert tok is None and err.status_code == 401
    sm.record_failed_attempt.assert_awaited_with("ip", "refresh_token_missing")


async def test_check_refresh_token_blacklist(sm, tm):
    assert (
        await ep._check_refresh_token_blacklist("t", make_request(), "ip", None) is None
    )
    tm.is_token_blacklisted = AsyncMock(return_value=True)
    resp = await ep._check_refresh_token_blacklist("t", make_request(), "ip", "fp")
    assert resp.status_code == 401
    details = sm.log_security_event.await_args.kwargs["details"]
    assert "fp" not in json.dumps(details)


async def test_build_refresh_success_and_error(sm, tm):
    mon = MagicMock()
    mon.record_token_refreshed = AsyncMock()
    mon.record_failed_refresh = AsyncMock()
    with patch("api.auth.tokens.token_monitor", mon):
        resp = await ep._build_refresh_success_response(
            "acc", "ref", make_request(), "ip", None, time.time()
        )
        assert _body(resp)["access_token"] == "acc"
        mon.record_token_refreshed.assert_awaited_once_with("boss", "s1", "ip")
        cookies = set_cookie_headers(resp)
        assert any(c.startswith("gadnet_refresh_token=ref") for c in cookies)

        resp = await ep._handle_refresh_error(
            ValueError("expired"), make_request(), "ip", "orig"
        )
        assert resp.status_code == 401
        assert _body(resp)["message"] == "Session expired. Please log in again."
        mon.record_failed_refresh.assert_awaited_with("boss", "ip", "expired")
        tm.verify_token = MagicMock(side_effect=RuntimeError())
        await ep._handle_refresh_error(ValueError("e"), make_request(), "ip", "orig")
        mon.record_failed_refresh.assert_awaited_with(None, "ip", "e")


async def test_refresh_get_not_allowed():
    resp = await ep.refresh_token_get_not_allowed(make_request())
    assert resp.status_code == 405


async def test_refresh_token_route(sm, tm, monkeypatch):
    smgr = MagicMock()
    smgr.refresh_tokens = AsyncMock(return_value=("a", "r"))
    req_body = SimpleNamespace(refresh_token=JWT_LIKE, device_fingerprint=None)
    req = make_request(
        method="POST",
        headers={"X-Idle-Seconds": "-5"},
        cookies={"gadnet_access_token": "old"},
    )
    ok = ep.JSONResponse({"ok": 1})
    with (
        patch("api.auth.session.session_manager", smgr),
        patch.object(ep, "_build_refresh_success_response", AsyncMock(return_value=ok)),
    ):
        assert await ep.refresh_token(req, req_body) is ok
        kwargs = smgr.refresh_tokens.await_args.kwargs
        assert kwargs["idle_seconds"] == 0 and kwargs["access_token"] == "old"

        bad_idle = make_request(method="POST", headers={"X-Idle-Seconds": "x"})
        await ep.refresh_token(bad_idle, req_body)
        assert smgr.refresh_tokens.await_args.kwargs["idle_seconds"] is None

        smgr.refresh_tokens = AsyncMock(return_value=(None, None))
        assert (await ep.refresh_token(req, req_body)).status_code == 401

        smgr.refresh_tokens = AsyncMock(side_effect=ValueError("replay"))
        resp = await ep.refresh_token(req, req_body)
        assert resp.status_code == 401 and _body(resp)["message"].startswith(
            "Session expired"
        )

        tm.is_token_blacklisted = AsyncMock(return_value=True)
        assert (await ep.refresh_token(req, req_body)).status_code == 401
        tm.is_token_blacklisted = AsyncMock(side_effect=RuntimeError())
        resp = await ep.refresh_token(req, req_body)
        assert resp.status_code == 500 and "error_id" in _body(resp)

    empty = SimpleNamespace(refresh_token=None, device_fingerprint=None)
    assert (await ep.refresh_token(make_request(), empty)).status_code == 401
    monkeypatch.setattr(ep, "token_manager", None)
    assert (await ep.refresh_token(req, req_body)).status_code == 503
    monkeypatch.setattr(ep, "limiter", None)
    assert (await ep.refresh_token(req, req_body)).status_code == 503


async def test_unlock_challenge(sm, monkeypatch):
    target = "api.auth.dependencies.get_current_user_from_request"
    wm = MagicMock()
    wm.rp_id = "gadnet.lan"
    wm.generate_authentication_options = AsyncMock(
        return_value={"challenge": "ch", "allowCredentials": [{"id": "c"}]}
    )
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    with patch(target, AsyncMock(return_value=make_user("boss"))):
        resp = await ep.get_unlock_challenge(make_request())
    body = _body(resp)
    assert body["challenge"] == "ch" and body["rpId"] == "gadnet.lan"
    assert body["userVerification"] == "required"
    assert set_cookie_headers(resp)
    with patch(target, AsyncMock(side_effect=RuntimeError())):
        assert (await ep.get_unlock_challenge(make_request())).status_code == 401
    with patch(target, AsyncMock(return_value=None)):
        assert (await ep.get_unlock_challenge(make_request())).status_code == 401
    wm.generate_authentication_options = AsyncMock(side_effect=RuntimeError())
    with patch(target, AsyncMock(return_value=make_user("boss"))):
        assert (await ep.get_unlock_challenge(make_request())).status_code == 500


async def test_session_config():
    body = _body(await ep.get_session_config(make_request()))
    sec = get_config().security
    assert body == {
        "lock_screen_timeout_minutes": sec.LOCK_SCREEN_TIMEOUT_MINUTES,
        "lock_screen_max_attempts": sec.LOCK_SCREEN_MAX_ATTEMPTS,
        "session_timeout_minutes": sec.SESSION_TIMEOUT_MINUTES,
        "session_refresh_minutes": sec.SESSION_REFRESH_MINUTES,
        "idle_logout_minutes": sec.SESSION_TIMEOUT_MINUTES,
        "absolute_timeout_minutes": sec.SESSION_ABSOLUTE_TIMEOUT_SECONDS // 60,
    }
    with patch.object(ep, "get_config", side_effect=RuntimeError()):
        assert (await ep.get_session_config(make_request())).status_code == 500


def _unlock_req(body, headers=None, **state):
    req = make_request(method="POST", headers=headers, body=json.dumps(body).encode())
    for k, v in state.items():
        setattr(req.state, k, v)
    return req


async def test_unlock_screen_gates(sm, tm):
    target = "api.auth.dependencies.get_current_user_from_request"
    with patch.object(ep, "_apply_rate_limit", AsyncMock(side_effect=RuntimeError())):
        assert (await ep.unlock_screen(_unlock_req({}))).status_code == 429
    with patch(target, AsyncMock(side_effect=RuntimeError())):
        assert (await ep.unlock_screen(_unlock_req({}))).status_code == 401
    with patch(target, AsyncMock(return_value=None)):
        assert (await ep.unlock_screen(_unlock_req({}))).status_code == 401
    with patch(target, AsyncMock(return_value=make_user("boss"))):
        assert (await ep.unlock_screen(_unlock_req({"pin": "ab"}))).status_code == 400
        assert (await ep.unlock_screen(_unlock_req({"pin": 1234}))).status_code == 400
        resp = await ep.unlock_screen(_unlock_req({}))
        assert _body(resp)["message"] == "No verification data provided"


@pytest.mark.parametrize(
    "headers", [{"Authorization": "Bearer tok"}, {"Cookie": "gadnet_access_token=tok"}]
)
async def test_unlock_screen_webauthn(sm, tm, monkeypatch, headers):
    target = "api.auth.dependencies.get_current_user_from_request"
    wm = MagicMock()
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    body = {
        "credential_id": "cred",
        "client_data_json": "Y2Q",
        "authenticator_data": "YWQ",
        "signature": "c2ln",
    }
    boss = make_user("boss")
    tm.validate_token.return_value = {"username": "boss", "auth_method": "webauthn"}
    with (
        patch(target, AsyncMock(return_value=boss)),
        patch(
            "api.auth.webauthn.WebAuthnAuthenticationResponse",
            MagicMock(return_value="assertion"),
        ),
        patch("api.auth.fresh_proof.record_fresh_proof", AsyncMock()) as proof,
    ):
        wm.verify_authentication = AsyncMock(return_value=(True, boss))
        resp = await ep.unlock_screen(_unlock_req(body, headers=headers))
        assert _body(resp)["success"] is True
        assert wm.verify_authentication.await_args.kwargs["username"] == "boss"
        tm.validate_token.assert_awaited_once_with("tok", "access")
        proof.assert_awaited_once_with("boss", "tok")

        wm.verify_authentication = AsyncMock(return_value=(True, make_user("someone")))
        resp = await ep.unlock_screen(_unlock_req(body, auth_method="webauthn"))
        assert resp.status_code == 401

        wm.verify_authentication = AsyncMock(side_effect=RuntimeError())
        resp = await ep.unlock_screen(_unlock_req(body, auth_method="webauthn"))
        assert _body(resp)["message"] == "Verification failed"

        monkeypatch.setattr(ep, "webauthn_manager", None)
        resp = await ep.unlock_screen(_unlock_req(body, auth_method="webauthn"))
        assert resp.status_code == 503


async def test_unlock_requires_the_current_sessions_verifier(sm, tm, monkeypatch):
    verifier = AsyncMock()
    wm = MagicMock(verify_authentication=AsyncMock())
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    with (
        patch(
            "api.auth.dependencies.get_current_user_from_request",
            AsyncMock(return_value=make_user("boss")),
        ),
        patch(
            "api.auth.services.pin_validator.pin_validator.validate_certificate_pin",
            verifier,
        ),
    ):
        request = _unlock_req(
            {"pin": "1234"}, auth_method="webauthn", cert_serial="SER"
        )
        response = await ep.unlock_screen(request)

    assert response.status_code == 400
    verifier.assert_not_awaited()
    wm.verify_authentication.assert_not_awaited()


async def test_unlock_screen_pin(sm, tm):
    target = "api.auth.dependencies.get_current_user_from_request"
    boss = make_user("boss")
    pv = MagicMock()
    with (
        patch(target, AsyncMock(return_value=boss)),
        patch("api.auth.services.pin_validator.pin_validator", pv),
    ):
        tm.validate_token = AsyncMock(
            return_value={"username": "boss", "auth_method": "certificate"}
        )
        resp = await ep.unlock_screen(
            _unlock_req({"pin": "1234"}, headers={"Authorization": "Bearer t"})
        )
        assert resp.status_code == 400

        tm.validate_token = AsyncMock(
            return_value={"username": "boss", "cert_serial": "SER"}
        )
        pv.validate_certificate_pin = AsyncMock(
            return_value=SimpleNamespace(
                is_valid=True, is_locked=False, error_message=None
            )
        )
        resp = await ep.unlock_screen(
            _unlock_req(
                {"pin": "1234"},
                headers={"Authorization": "Bearer t"},
                auth_method="certificate",
            )
        )
        assert _body(resp)["success"] is True
        pv.validate_certificate_pin.assert_awaited_once_with(
            "SER", "1234", "192.168.1.50", identifier_type="cert"
        )

        pv.validate_certificate_pin = AsyncMock(
            return_value=SimpleNamespace(
                is_valid=False, is_locked=False, error_message="Wrong PIN"
            )
        )
        resp = await ep.unlock_screen(_unlock_req({"pin": "1234"}, cert_serial="SER2"))
        assert resp.status_code == 401 and _body(resp)["message"] == "Wrong PIN"

        pv.validate_certificate_pin = AsyncMock(
            return_value=SimpleNamespace(
                is_valid=False, is_locked=True, error_message="Too many failed attempts"
            )
        )
        resp = await ep.unlock_screen(_unlock_req({"pin": "1234"}, cert_serial="SER2"))
        assert resp.status_code == 429

        pv.validate_certificate_pin = AsyncMock(side_effect=RuntimeError())
        resp = await ep.unlock_screen(_unlock_req({"pin": "1234"}, cert_serial="S"))
        assert _body(resp)["message"] == "Verification failed"

        tm.validate_token = AsyncMock(side_effect=RuntimeError())
        resp = await ep.unlock_screen(
            _unlock_req({"pin": "1234"}, headers={"Authorization": "Bearer t"})
        )
        assert resp.status_code == 400


async def test_token_metrics_routes():
    mon = MagicMock()
    mon.get_metrics = AsyncMock(return_value={"active": 1})
    mon.get_user_token_stats = AsyncMock(return_value={"u": 2})
    with patch("api.auth.tokens.token_monitor", mon):
        resp = await ep.get_token_metrics(make_request(), make_user("boss"))
        assert _body(resp) == {"success": True, "metrics": {"active": 1}}
        resp = await ep.get_user_token_metrics("member", make_user("boss"))
        assert _body(resp)["user_metrics"] == {"u": 2}
        mon.get_metrics = AsyncMock(side_effect=RuntimeError())
        mon.get_user_token_stats = AsyncMock(side_effect=RuntimeError())
        with pytest.raises(HTTPInternalError):
            await ep.get_token_metrics(make_request(), make_user("boss"))
        with pytest.raises(HTTPInternalError):
            await ep.get_user_token_metrics("member", make_user("boss"))


async def test_csrf_token():
    target = "api.infrastructure.middleware.csrf.utils.CSRFTokenManager.generate_token"
    with patch(target, AsyncMock(return_value="tok123")) as gen:
        resp = await ep.get_csrf_token(make_request(headers={"user-agent": "UA"}))
    assert _body(resp) == {"csrf_token": "tok123", "expires_in": 3600}
    assert gen.await_args.kwargs["user_agent"] == "UA"
    assert any(
        c.startswith("__Host-csrf_token=tok123") for c in set_cookie_headers(resp)
    )
    with patch(target, AsyncMock(side_effect=RuntimeError())):
        assert (await ep.get_csrf_token(make_request())).status_code == 500


async def test_auth_status(monkeypatch):
    monkeypatch.setattr(ep, "webauthn_manager", MagicMock())
    monkeypatch.setattr(ep, "limiter", MagicMock())
    body = _body(await ep.auth_status(make_request()))
    assert body["status"] == "healthy"
    monkeypatch.setattr(ep, "limiter", None)
    body = _body(await ep.auth_status(make_request()))
    assert body["status"] == "degraded"
    assert body["managers"]["limiter"] == "NOT INITIALIZED"
