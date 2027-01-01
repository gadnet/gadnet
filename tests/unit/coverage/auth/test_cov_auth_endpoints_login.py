from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import install_db, make_request, make_user
from tests.passkey_binding_fakes import confirmed_passkey_binding

import api.auth.endpoints as ep
from api.core.exceptions import (
    AuthenticationError,
    HTTPAuthenticationError,
    HTTPInternalError,
)

PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
CRED_ID = "cred-0123456789abcdef"


def _body(resp):
    return json.loads(resp.body)


@pytest.fixture
def sm(monkeypatch):
    mgr = MagicMock()
    mgr.record_failed_attempt = AsyncMock()
    mgr.reset_failed_attempts = AsyncMock()
    mgr.log_security_event = AsyncMock()
    mgr.validate_device_binding = AsyncMock(return_value=True)
    mgr.check_rate_limit = AsyncMock(return_value=(False, {}))
    mgr.verify_jwt_token = MagicMock(return_value={"sid": "new-sid"})
    monkeypatch.setattr(ep, "security_manager", mgr)
    monkeypatch.setattr(ep, "_apply_rate_limit", AsyncMock())
    return mgr


@pytest.fixture
def db(monkeypatch):
    return install_db(monkeypatch)


def test_verify_pin_url_and_redirect_validation():
    url = ep._verify_pin_url("AB:CD", "/admin/x y", reason="cert")
    assert url == (
        "/registration/certificate/verify-pin?cert_serial=AB%3ACD"
        "&reason=cert&redirect=/admin/x%20y"
    )
    assert ep._verify_pin_url("S", None) == (
        "/registration/certificate/verify-pin?cert_serial=S"
    )
    assert ep._validate_redirect_url(None) is None
    assert ep._validate_redirect_url("//evil.example") is None
    assert ep._validate_redirect_url("/admin/devices") == "/admin/devices"


def test_check_managers_initialized(monkeypatch):
    assert ep._check_managers_initialized() is None
    monkeypatch.setattr(ep, "token_manager", None)
    monkeypatch.setattr(ep, "two_fa_manager", None)
    resp = ep._check_managers_initialized()
    assert resp.status_code == 503


def test_rate_limit_endpoint_name():
    req = make_request()
    assert ep._rate_limit_endpoint_name(req) == (ep.__name__, "_rate_check")
    req.scope["endpoint"] = ep.logout
    assert ep._rate_limit_endpoint_name(req) == ("api.auth.endpoints", "logout")


async def test_apply_rate_limit_registers_once_and_replaces(monkeypatch):
    calls: list[str] = []

    class _Limiter:
        def __init__(self):
            self._route_limits = {}

        def limit(self, limit_string):
            calls.append(limit_string)

            def _decorate(fn):
                async def _wrapped(request):
                    return await fn(request)

                return _wrapped

            return _decorate

    lim = _Limiter()
    monkeypatch.setattr(ep, "limiter", lim)
    monkeypatch.setattr(ep, "_RATE_LIMIT_WRAPPERS", {})
    req = make_request()
    req.scope["endpoint"] = ep.logout
    await ep._apply_rate_limit(req, "5 per minute")
    await ep._apply_rate_limit(req, "5 per minute")
    assert calls == ["5 per minute"]
    lim._route_limits["api.auth.endpoints.logout"] = ["old"]
    await ep._apply_rate_limit(req, "9 per minute")
    assert calls == ["5 per minute", "9 per minute"]
    assert "api.auth.endpoints.logout" not in lim._route_limits
    assert list(ep._RATE_LIMIT_WRAPPERS) == [
        ("api.auth.endpoints.logout", "9 per minute")
    ]


def _cert_req(username="boss", cert=None, fp=None):
    return SimpleNamespace(
        username=username,
        certificate=cert if cert is not None else base64.b64encode(PEM.encode()),
        device_fingerprint=fp,
    )


async def test_validate_and_decode_certificate(sm):
    user, pem, fp, err = await ep._validate_and_decode_certificate(
        _cert_req(fp="ab" * 16), "1.2.3.4"
    )
    assert (user, pem, fp, err) == ("boss", PEM, "ab" * 16, None)
    with pytest.raises(HTTPAuthenticationError):
        await ep._validate_and_decode_certificate(_cert_req(cert=""), "1.2.3.4")
    with pytest.raises(HTTPAuthenticationError):
        await ep._validate_and_decode_certificate(_cert_req("9bad"), "1.2.3.4")
    sm.record_failed_attempt.assert_awaited_with(
        "1.2.3.4", "certificate_invalid_username"
    )
    bad = base64.b64encode(b"not a pem")
    with pytest.raises(HTTPAuthenticationError):
        await ep._validate_and_decode_certificate(_cert_req(cert=bad), "1.2.3.4")
    sm.record_failed_attempt.assert_awaited_with("1.2.3.4", "certificate_decode_error")


async def test_verify_certificate_for_user(sm):
    ok = SimpleNamespace(valid=True, certificate_serial="S1", failure_reason=None)
    sm.verify_certificate_enhanced = AsyncMock(return_value=ok)
    assert await ep._verify_certificate_for_user(PEM, "boss", "1.2.3.4", None) is ok
    bad = SimpleNamespace(valid=False, certificate_serial="S1", failure_reason="exp")
    sm.verify_certificate_enhanced = AsyncMock(return_value=bad)
    with pytest.raises(HTTPAuthenticationError):
        await ep._verify_certificate_for_user(PEM, "boss", "1.2.3.4", None)
    sm.record_failed_attempt.assert_awaited_with("1.2.3.4", "certificate_exp")
    assert (
        sm.log_security_event.await_args.kwargs["event_type"]
        == "certificate_authentication_failed"
    )


async def test_get_and_validate_user_for_cert(sm, db):
    rows = {}
    db.get_user_safe = AsyncMock(side_effect=lambda u: rows.get(u))
    with pytest.raises(HTTPAuthenticationError):
        await ep._get_and_validate_user_for_cert("ghost", "ip", "S1")
    sm.record_failed_attempt.assert_awaited_with("ip", "certificate_user_not_found")

    rows["member"] = make_user("member", roles=["user"]).model_dump()
    with pytest.raises(HTTPAuthenticationError):
        await ep._get_and_validate_user_for_cert("member", "ip", "S1")

    rows["boss"] = make_user("boss").model_dump()
    with pytest.raises(HTTPAuthenticationError):
        await ep._get_and_validate_user_for_cert("boss", "ip", "S1")
    sm.record_failed_attempt.assert_awaited_with("ip", "user_has_no_certificates")

    rows["boss"]["certificate_serial"] = "S2"
    with pytest.raises(HTTPAuthenticationError):
        await ep._get_and_validate_user_for_cert("boss", "ip", "S1")
    sm.record_failed_attempt.assert_awaited_with("ip", "certificate_not_bound_to_user")

    user = await ep._get_and_validate_user_for_cert("boss", "ip", "S2")
    assert user.username == "boss"


async def test_create_certificate_auth_response(sm, db, monkeypatch):
    from api.auth.services.two_fa_manager import TwoFANotConfiguredError

    tfa = MagicMock()
    tfa.verify_2fa_required = AsyncMock(side_effect=TwoFANotConfiguredError("x"))
    monkeypatch.setattr(ep, "two_fa_manager", tfa)
    user = make_user("boss")
    resp = await ep._create_certificate_auth_response(user, "ip", "SERIAL", None)
    assert resp.status_code == 403
    assert (
        sm.log_security_event.await_args.kwargs["event_type"]
        == "certificate_login_denied_no_2fa"
    )

    tfa.verify_2fa_required = AsyncMock(return_value=True)
    tfa.get_2fa_status = AsyncMock(
        return_value=SimpleNamespace(method=SimpleNamespace(value="passkey"))
    )
    resp = await ep._create_certificate_auth_response(user, "ip", "SERIAL", "fp")
    body = _body(resp)
    assert body["requires_2fa"] is True
    assert body["verify_url"] == "/registration/certificate/verify-passkey"
    partial = db.store[f"cert_partial_auth:{body['partial_token']}"]
    assert partial["username"] == "boss" and partial["device_fingerprint"] == "fp"
    assert db.expires[f"cert_partial_auth:{body['partial_token']}"] == 300

    tfa.get_2fa_status = AsyncMock(return_value=SimpleNamespace(method=None))
    body = _body(await ep._create_certificate_auth_response(user, "ip", "S", None))
    assert body["two_fa_method"] == "pin"
    assert body["verify_url"] == "/registration/certificate/verify-pin"


async def test_certificate_login_flow(sm, monkeypatch):
    req = make_request(method="POST", path="/auth/certificate")
    monkeypatch.setattr(ep, "limiter", None)
    assert (await ep.certificate_login(req, _cert_req())).status_code == 503
    monkeypatch.setattr(ep, "limiter", MagicMock())
    monkeypatch.setattr(ep, "token_manager", None)
    assert (await ep.certificate_login(req, _cert_req())).status_code == 503
    monkeypatch.setattr(ep, "token_manager", MagicMock())

    ok = SimpleNamespace(valid=True, certificate_serial="S1")
    user = make_user("boss")
    final = MagicMock(name="final-response")
    with (
        patch.object(ep, "_verify_certificate_for_user", AsyncMock(return_value=ok)),
        patch.object(
            ep, "_get_and_validate_user_for_cert", AsyncMock(return_value=user)
        ),
        patch.object(
            ep, "_create_certificate_auth_response", AsyncMock(return_value=final)
        ) as create,
    ):
        assert await ep.certificate_login(req, _cert_req(fp="ab" * 16)) is final
        create.assert_awaited_once_with(user, "192.168.1.50", "S1", "ab" * 16)
        sm.validate_device_binding = AsyncMock(return_value=False)
        with pytest.raises(HTTPAuthenticationError):
            await ep.certificate_login(req, _cert_req(fp="ab" * 16))

    with patch.object(
        ep, "_verify_certificate_for_user", AsyncMock(side_effect=KeyError("boom"))
    ):
        with pytest.raises(HTTPInternalError):
            await ep.certificate_login(req, _cert_req())
    assert (
        sm.log_security_event.await_args.kwargs["event_type"]
        == "certificate_authentication_system_error"
    )


async def test_webauthn_diagnostics(sm):
    req = make_request(headers={"origin": "https://admin.gadnet.lan"})
    with patch(
        "api.auth.dependencies.get_current_user_from_request",
        AsyncMock(side_effect=RuntimeError()),
    ):
        assert (await ep.webauthn_diagnostics(req)).status_code == 401
    with patch(
        "api.auth.dependencies.get_current_user_from_request",
        AsyncMock(return_value=make_user("member", roles=["user"])),
    ):
        assert (await ep.webauthn_diagnostics(req)).status_code == 403
    with patch(
        "api.auth.dependencies.get_current_user_from_request",
        AsyncMock(return_value=make_user("boss")),
    ):
        data = await ep.webauthn_diagnostics(req)
    assert data["client_ip"] == "192.168.1.50"
    assert data["is_https"] is True
    assert data["origin"] == "https://admin.gadnet.lan"
    assert data["host"] == "admin.gadnet.lan"


async def test_webauthn_auth_begin(sm, monkeypatch):
    from starlette.responses import Response

    req = make_request(method="POST")
    wm = MagicMock()
    wm.generate_authentication_options = AsyncMock(return_value={"challenge": "c"})
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    resp = Response()
    out = await ep.webauthn_auth_begin(req, resp, username="boss_1")
    assert out == {"success": True, "options": {"challenge": "c"}}
    binding = wm.generate_authentication_options.await_args.kwargs["ceremony_binding"]
    assert binding and any(binding in v for v in _cookies(resp))

    with pytest.raises(HTTPAuthenticationError):
        await ep.webauthn_auth_begin(req, Response(), username="x" * 65)
    with pytest.raises(HTTPAuthenticationError):
        await ep.webauthn_auth_begin(req, Response(), username="bad name!")
    sm.record_failed_attempt.assert_awaited_with(
        "192.168.1.50", "webauthn_invalid_username"
    )
    wm.generate_authentication_options = AsyncMock(side_effect=RuntimeError())
    with pytest.raises(HTTPInternalError):
        await ep.webauthn_auth_begin(req, Response(), username=None)
    monkeypatch.setattr(ep, "webauthn_manager", None)
    with pytest.raises(HTTPInternalError):
        await ep.webauthn_auth_begin(req, Response())
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    monkeypatch.setattr(ep, "security_manager", None)
    with pytest.raises(HTTPInternalError):
        await ep.webauthn_auth_begin(req, Response())


def _cookies(resp):
    return [v.decode() for k, v in resp.raw_headers if k == b"set-cookie"]


def _wa_req(cred=CRED_ID, response=None):
    return SimpleNamespace(
        id=cred,
        rawId=cred,
        raw_id=cred,
        response=response if response is not None else {"clientDataJSON": "x"},
        type="public-key",
    )


async def test_validate_webauthn_request_and_rate_limit(sm):
    assert await ep._validate_webauthn_request(_wa_req(), "ip") is None
    assert (
        await ep._validate_webauthn_request(_wa_req(response={}), "ip")
    ).status_code == 401
    assert (
        await ep._validate_webauthn_request(_wa_req("short"), "ip")
    ).status_code == 401
    sm.record_failed_attempt.assert_awaited_with("ip", "webauthn_invalid_credential_id")

    assert await ep._check_webauthn_rate_limit("ip") is None
    sm.check_rate_limit = AsyncMock(return_value=(True, {"retry_after": 7}))
    resp = await ep._check_webauthn_rate_limit("ip")
    assert resp.status_code == 429


async def test_convert_webauthn_response(sm):
    from api.core.exceptions import ValidationError

    with patch(
        "api.auth.webauthn.WebAuthnAuthenticationResponse",
        MagicMock(return_value="converted"),
    ):
        assert await ep._convert_webauthn_response(_wa_req(), "ip") == (
            "converted",
            None,
        )
    with patch(
        "api.auth.webauthn.WebAuthnAuthenticationResponse",
        MagicMock(side_effect=ValidationError("bad")),
    ):
        out, err = await ep._convert_webauthn_response(_wa_req(), "ip")
    assert out is None and err.status_code == 401


async def test_invalid_assertion_is_rejected_without_logging_its_values(sm, caplog):
    marker = "demo-invalid-assertion"
    out, error = await ep._convert_webauthn_response(_wa_req(response=marker), "ip")

    assert out is None and error.status_code == 401
    sm.record_failed_attempt.assert_awaited_with("ip", "webauthn_validation_error")
    assert "WebAuthn data validation failed" in caplog.text
    assert marker not in caplog.text


async def test_verify_webauthn_authentication(sm, monkeypatch):
    from api.core.exceptions import AuthenticationError

    audit = MagicMock()
    audit.log_auth_attempt = AsyncMock(side_effect=RuntimeError("audit down"))
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", audit)
    wm = MagicMock()
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    req = make_request()
    user = make_user("boss")

    wm.verify_authentication = AsyncMock(return_value=(True, user))
    assert await ep._verify_webauthn_authentication("r", req, "ip") == (
        True,
        user,
        None,
    )
    wm.verify_authentication = AsyncMock(return_value=(False, None))
    assert await ep._verify_webauthn_authentication("r", req, "ip") == (
        False,
        None,
        None,
    )
    wm.verify_authentication = AsyncMock(side_effect=AuthenticationError("nope"))
    ok, u, err = await ep._verify_webauthn_authentication("r", req, "ip")
    assert ok is False and err.status_code == 401
    wm.verify_authentication = AsyncMock(side_effect=RuntimeError("x"))
    ok, u, err = await ep._verify_webauthn_authentication("r", req, "ip")
    assert ok is False and err.status_code == 500
    sm.record_failed_attempt.assert_awaited_with(
        "ip", "webauthn_verification_exception"
    )
    assert audit.log_auth_attempt.await_count == 4


async def test_validate_user_and_device(sm):
    req = make_request(headers={"X-Device-Fingerprint": "fp"})
    inactive = make_user("boss", is_active=False)
    assert (await ep._validate_user_and_device(inactive, req, "ip")).status_code == 401
    user = make_user("boss")
    cfg = SimpleNamespace(security=SimpleNamespace(DEVICE_FINGERPRINTING_ENABLED=True))
    with patch.object(ep, "get_config", return_value=cfg):
        assert await ep._validate_user_and_device(user, req, "ip") is None
        sm.validate_device_binding = AsyncMock(return_value=False)
        resp = await ep._validate_user_and_device(user, req, "ip")
    assert resp.status_code == 401
    sm.record_failed_attempt.assert_awaited_with("ip", "webauthn_device_binding_failed")


def _binding_mgr(ids=None, cert_binding=None):
    mgr = MagicMock()
    mgr.get_identifiers_for_ip = AsyncMock(return_value=ids)
    mgr.get_binding = AsyncMock(return_value=cert_binding)
    mgr.get_owned_binding = AsyncMock(return_value=None)
    mgr.bind = AsyncMock(side_effect=confirmed_passkey_binding)
    return mgr


async def test_zone_assignment_keeps_certificate_binding(db):
    mgr = _binding_mgr(
        ids={"certificate_serial": "CERTSER", "device_uuid": "dev-1"},
        cert_binding=SimpleNamespace(username="boss"),
    )
    with patch("api.certificates.network.cert_ip_binding_manager", mgr):
        out = await ep._assign_current_webauthn_zone(
            make_user("boss"), "192.168.1.50", {}, credential_id=CRED_ID
        )
    assert out is None
    mgr.bind.assert_not_awaited()


async def test_zone_assignment_binds_credential_and_provisions(db):
    mgr = _binding_mgr(ids=None)
    prov = {}
    with (
        patch("api.certificates.network.cert_ip_binding_manager", mgr),
        patch(
            "api.auth.services.passkey_rebind.provisioning_for",
            AsyncMock(return_value={"mac": "m"}),
        ) as pf,
    ):
        await ep._assign_current_webauthn_zone(
            make_user("boss"), "192.168.1.50", prov, credential_id=CRED_ID
        )
    assert prov == {"mac": "m"}
    assert pf.await_args.kwargs["enroll_if_missing"] is True
    assert db.store[f"cert_pin:{CRED_ID}"]["two_fa_method"] == "passkey"
    kwargs = mgr.bind.await_args.kwargs
    assert kwargs["certificate_serial"] == CRED_ID
    assert kwargs["two_fa_method"] == "webauthn"


async def test_zone_assignment_second_key_keeps_device_identity(db):
    db.store["cert_pin:dev-1"] = {
        "username": "boss",
        "two_fa_method": "passkey",
        "status": "active",
    }
    mgr = _binding_mgr(ids={"device_uuid": "dev-1", "certificate_serial": "dev-1"})
    with patch("api.certificates.network.cert_ip_binding_manager", mgr):
        await ep._assign_current_webauthn_zone(
            make_user("boss"), "192.168.1.50", None, credential_id=CRED_ID
        )
    assert mgr.bind.await_args.kwargs["certificate_serial"] == "dev-1"


async def test_zone_assignment_resolves_single_credential(db, monkeypatch):
    wm = MagicMock()
    wm.get_user_credentials = AsyncMock(
        return_value=[SimpleNamespace(credential_id="only-cred")]
    )
    monkeypatch.setattr(ep, "webauthn_manager", wm)
    mgr = _binding_mgr(ids={})
    with patch("api.certificates.network.cert_ip_binding_manager", mgr):
        await ep._assign_current_webauthn_zone(make_user("boss"), "192.168.1.50")
    assert mgr.bind.await_args.kwargs["certificate_serial"] == "only-cred"

    wm.get_user_credentials = AsyncMock(side_effect=RuntimeError())
    mgr = _binding_mgr(ids={})
    with patch("api.certificates.network.cert_ip_binding_manager", mgr):
        await ep._assign_current_webauthn_zone(make_user("boss"), "192.168.1.50")
    mgr.bind.assert_not_awaited()

    mgr = MagicMock()
    mgr.get_identifiers_for_ip = AsyncMock(side_effect=RuntimeError())
    with patch("api.certificates.network.cert_ip_binding_manager", mgr):
        assert (
            await ep._assign_current_webauthn_zone(make_user("boss"), "192.168.1.50")
            is None
        )


async def test_revoke_prior_webauthn_sessions(sm):
    smgr = MagicMock()
    smgr.revoke_other_user_sessions = AsyncMock(return_value=2)
    with patch("api.auth.session.session_manager", smgr):
        await ep._revoke_prior_webauthn_sessions("boss", "ip", "tok")
        smgr.revoke_other_user_sessions.assert_awaited_once_with(
            "boss",
            keep_session_id="new-sid",
            reason="webauthn_reauth_invalidates_prior",
        )
        sm.verify_jwt_token = MagicMock(side_effect=ValueError())
        await ep._revoke_prior_webauthn_sessions("boss", "ip", "tok")
        assert smgr.revoke_other_user_sessions.await_count == 1
        sm.verify_jwt_token = MagicMock(return_value={"sid": "s"})
        smgr.revoke_other_user_sessions = AsyncMock(side_effect=RuntimeError())
        await ep._revoke_prior_webauthn_sessions("boss", "ip", "tok")


async def test_create_webauthn_success_response_sets_cookies(sm):
    tokens = SimpleNamespace(
        access_token="acc", refresh_token="ref", token_type="bearer", expires_in=900
    )
    sm.create_tokens = AsyncMock(return_value=tokens)
    user = make_user("boss")
    req = make_request(headers={"user-agent": "UA"})
    with (
        patch.object(ep, "_revoke_prior_webauthn_sessions", AsyncMock()) as rev,
        patch(
            "api.auth.services.admin_alerts.announce_admin_sign_in", AsyncMock()
        ) as ann,
    ):
        resp = await ep._create_current_webauthn_success_response(
            user,
            req,
            "ip",
            CRED_ID,
            time.time(),
            vlan_transition_data={"x": 1},
            extra_claims={"session_scope": "household"},
        )
    body = _body(resp)
    assert body["access_token"] == "acc" and body["vlan_transition"] == {"x": 1}
    claims = sm.create_tokens.await_args.kwargs["extra_claims"]
    assert (
        claims["session_scope"] == "household" and claims["auth_method"] == "webauthn"
    )
    rev.assert_awaited_once_with("boss", "ip", "acc")
    ann.assert_awaited_once()
    cookies = _cookies(resp)
    assert any(c.startswith("gadnet_access_token=acc") for c in cookies)
    assert any(c.startswith("gadnet_refresh_token=ref") for c in cookies)


async def test_webauthn_auth_complete_paths(sm, monkeypatch):
    req = make_request(method="POST")
    ok_resp = ep.JSONResponse({"ok": True})
    user = make_user("boss")

    def _patches(**over):
        base = {
            "_validate_webauthn_request": AsyncMock(return_value=None),
            "_check_webauthn_rate_limit": AsyncMock(return_value=None),
            "_convert_webauthn_response": AsyncMock(return_value=("wa", None)),
            "_verify_webauthn_authentication": AsyncMock(
                return_value=(True, user, None)
            ),
            "_validate_user_and_device": AsyncMock(return_value=None),
            "_handle_webauthn_zone_assignment": AsyncMock(return_value=None),
            "_create_webauthn_success_response": AsyncMock(return_value=ok_resp),
        }
        base.update(over)
        return [patch.object(ep, k, v) for k, v in base.items()]

    async def _run(**over):
        ps = _patches(**over)
        for p in ps:
            p.start()
        try:
            return await ep.webauthn_auth_complete(req, _wa_req())
        finally:
            for p in reversed(ps):
                p.stop()

    assert await _run() is ok_resp
    sm.reset_failed_attempts.assert_awaited_with(ep.get_client_ip(req))
    err = ep.JSONResponse({"e": 1}, status_code=401)
    assert await _run(_validate_webauthn_request=AsyncMock(return_value=err)) is err
    assert await _run(_check_webauthn_rate_limit=AsyncMock(return_value=err)) is err
    assert (
        await _run(_convert_webauthn_response=AsyncMock(return_value=(None, err)))
        is err
    )
    assert (
        await _run(
            _verify_webauthn_authentication=AsyncMock(return_value=(False, None, err))
        )
        is err
    )
    resp = await _run(
        _verify_webauthn_authentication=AsyncMock(return_value=(False, None, None))
    )
    assert resp.status_code == 401
    sm.record_failed_attempt.assert_awaited_with(
        "192.168.1.50", "webauthn_auth_failed_unknown"
    )
    assert await _run(_validate_user_and_device=AsyncMock(return_value=err)) is err
    resp = await _run(
        _create_webauthn_success_response=AsyncMock(
            side_effect=AuthenticationError("account unavailable")
        )
    )
    assert resp.status_code == 401
    assert not resp.headers.getlist("set-cookie")
    resp = await _run(
        _create_webauthn_success_response=AsyncMock(side_effect=RuntimeError())
    )
    assert resp.status_code == 500
    resp = await _run(_check_webauthn_rate_limit=AsyncMock(side_effect=KeyError()))
    assert resp.status_code == 503

    async def _fill(user, ip, provisioning_out=None, credential_id=None):
        provisioning_out["mac"] = "m"

    with patch(
        "api.registration.certificate.verification_routes._attach_admin_provisioning"
    ) as attach:
        resp = await _run(_handle_webauthn_zone_assignment=_fill)
    attach.assert_called_once_with(ok_resp, mac="m")

    monkeypatch.setattr(ep, "security_manager", None)
    assert (await ep.webauthn_auth_complete(req, _wa_req())).status_code == 503
