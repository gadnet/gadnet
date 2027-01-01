from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    install_db,
    json_body,
    make_request,
    self_signed_cert,
    with_peer_cert,
)

from api.auth.services.pin_validator import PINValidationResult
from api.auth.services.session_validator import SessionValidationResult
from api.registration.certificate import tls_probe
from api.registration.certificate import verification_routes as vr
from api.registration.certificate.schemas import (
    AssertionOptionsRequest,
    CertificatePasskeyVerifyRequest,
    CertificatePinVerifyRequest,
    ExportClientErrorRequest,
)

ADMIN_ROW = {
    "uuid": "uuid-admin-1",
    "username": "chief",
    "full_name": "Chief",
    "email": "chief@example.com",
    "hashed_password": "x",
    "roles": ["admin"],
}
PARTIAL = "p" * 40


@pytest.fixture
def env(monkeypatch):
    from api.auth import tokens
    from api.auth.services import admin_alerts
    from api.certificates import mtls_mode
    from api.certificates.network import ip_binding, rebind_cleanup

    fake = install_db(monkeypatch, FakeDb(users={"chief": dict(ADMIN_ROW)}))
    audit = audit_mock()
    monkeypatch.setattr(vr, "audit_logger", audit)
    limiter = SimpleNamespace(
        check_auth_rate_limit=AsyncMock(return_value=(True, {})),
        record_auth_failure=AsyncMock(),
        record_auth_success=AsyncMock(),
    )
    monkeypatch.setattr(vr, "_PIN_RATE_LIMITER", limiter)
    pins = SimpleNamespace(
        validate_certificate_pin=AsyncMock(
            return_value=PINValidationResult(is_valid=True, username="chief")
        ),
        get_pin_status=AsyncMock(return_value={"configured": True}),
    )
    monkeypatch.setattr(vr, "pin_validator", pins)
    binding_mgr = ip_binding.cert_ip_binding_manager

    async def owned_binding(identifier, **kwargs):
        return await binding_mgr.get_binding(identifier)

    monkeypatch.setattr(
        binding_mgr, "get_owned_binding", AsyncMock(side_effect=owned_binding)
    )
    monkeypatch.setattr(
        binding_mgr, "get_identifiers_for_ip", AsyncMock(return_value={})
    )
    monkeypatch.setattr(binding_mgr, "get_binding", AsyncMock(return_value=None))
    monkeypatch.setattr(
        binding_mgr,
        "bind",
        AsyncMock(side_effect=lambda **kw: ip_binding.CertificateIPBinding(**kw)),
    )
    monkeypatch.setattr(binding_mgr, "mark_2fa_verified", AsyncMock(return_value=True))
    monkeypatch.setattr(mtls_mode, "mtls_active", lambda: False)
    purge = AsyncMock()
    monkeypatch.setattr(rebind_cleanup, "purge_stale_certificate_artifacts", purge)
    monkeypatch.setattr(
        tokens.token_manager,
        "create_tokens",
        AsyncMock(
            return_value=SimpleNamespace(
                access_token="acc", refresh_token="ref", expires_in=600
            )
        ),
    )
    announce = AsyncMock()
    monkeypatch.setattr(admin_alerts, "announce_admin_sign_in", announce)
    vlan = AsyncMock(return_value={"target_zone": "admin"})
    monkeypatch.setattr(vr, "handle_vlan_transition", vlan)
    descriptor = AsyncMock(return_value={"pending": True})
    monkeypatch.setattr(vr, "build_admin_migration_descriptor", descriptor)
    return SimpleNamespace(
        db=fake,
        audit=audit,
        limiter=limiter,
        pins=pins,
        binding=binding_mgr,
        mtls=mtls_mode,
        purge=purge,
        announce=announce,
        vlan=vlan,
        descriptor=descriptor,
        tokens=tokens,
    )


def test_safe_redirect_and_limiter_singleton(monkeypatch):
    assert vr._safe_redirect(None) is None
    assert vr._safe_redirect("/admin/devices") == "/admin/devices"
    assert vr._safe_redirect("//evil.example/") is None
    monkeypatch.setattr(vr, "_PIN_RATE_LIMITER", None)
    first = vr._pin_rate_limiter()
    assert vr._pin_rate_limiter() is first


@pytest.mark.asyncio
async def test_serial_for_identifier_and_caller_bound(env):
    device = "12345678-1234-1234-1234-123456789012"
    env.db.store[f"cert_pin:device:{device}"] = {"certificate_serial": 99}
    assert await vr._serial_for_identifier(device) == "99"
    assert await vr._serial_for_identifier("4242") == "4242"
    env.db.fail_get.add("cert_pin:device:" + "a" * 8 + "-1234-1234-1234-123456789012")
    bad = "a" * 8 + "-1234-1234-1234-123456789012"
    assert await vr._serial_for_identifier(bad) == bad

    assert await vr._caller_is_bound("1.1.1.1") is False
    env.binding.get_identifiers_for_ip.return_value = {"certificate_serial": "5"}
    assert await vr._caller_is_bound("1.1.1.1") is True
    env.binding.get_identifiers_for_ip.side_effect = RuntimeError("x")
    assert await vr._caller_is_bound("1.1.1.1") is False


@pytest.mark.asyncio
async def test_peer_cert_gate_paths(env, monkeypatch):
    monkeypatch.setattr(env.mtls, "mtls_active", lambda: True)
    assert await vr._peer_cert_gate(make_request(), "5", True) == (False, None)
    assert await vr._peer_cert_gate(make_request(), "5", False) == (
        True,
        "certificate_required",
    )
    _pem, cert, _key = self_signed_cert("chief")
    request = with_peer_cert(make_request(), cert)
    assert await vr._peer_cert_gate(request, "5", False) == (
        True,
        "certificate_mismatch",
    )
    serial = str(cert.serial_number)
    assert await vr._peer_cert_gate(request, serial, False) == (
        True,
        "certificate_mismatch",
    )
    env.db.store[f"cert_pin:{serial}"] = {"username": "chief"}
    verify = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.certificates.certificate_manager.verify_certificate", verify
    )
    assert await vr._peer_cert_gate(request, serial, False) == (True, None)
    verify.assert_awaited_once_with(_pem, "chief")


def _page(**kw):
    return make_request("/registration/certificate/verify-pin", method="GET", **kw)


@pytest.mark.asyncio
async def test_verify_pin_page_without_identity_redirects_to_setup(env):
    response = await vr.verify_pin_page(_page(), redirect="/admin/x")
    assert response.status_code == 303
    assert response.headers["location"] == (
        "/registration/certificate/setup?redirect=/admin/x"
    )
    env.binding.get_identifiers_for_ip.side_effect = RuntimeError("down")
    response = await vr.verify_pin_page(_page())
    assert response.headers["location"] == "/registration/certificate/setup"


@pytest.mark.asyncio
async def test_verify_pin_page_renders_pin_form(env, monkeypatch):
    monkeypatch.setattr(env.mtls, "mtls_active", lambda: True)
    env.db.store["cert_pin:777"] = {"pin_hash": "h", "username": "chief"}
    response = await vr.verify_pin_page(
        _page(headers={"user-agent": "Android"}), cert_serial="777", reason="expired"
    )
    assert response.status_code == 200
    ctx = response.context
    assert ctx["device_uuid"] == "777"
    assert ctx["tls_cert_required"] is True
    assert ctx["has_passkey"] is False
    assert ctx["redirect"] == "/admin/"
    assert env.db.store[f"csrf_token:{ctx['csrf_token']}"]["ip"] == "192.168.5.20"


@pytest.mark.asyncio
async def test_verify_pin_page_passkey_only_goes_to_login(env):
    env.binding.get_identifiers_for_ip.return_value = {"device_uuid": "dev-9"}
    env.db.store["cert_pin:dev-9"] = {"two_fa_method": "passkey"}
    response = await vr.verify_pin_page(_page(), redirect="/admin/a")
    assert response.status_code == 303
    assert response.headers["location"] == (
        "/auth/login?reason=session_expired&redirect=/admin/a"
    )
    assert all(not key.startswith("csrf_token:") for key in env.db.store)


@pytest.mark.asyncio
async def test_verify_pin_page_resolves_real_passkey_device(env):
    env.binding.get_identifiers_for_ip.return_value = {"device_uuid": "real-dev"}
    env.db.store["cert_pin:real-dev"] = {"two_fa_method": "passkey"}
    response = await vr.verify_pin_page(_page(), cert_serial="stale-serial")
    assert response.headers["location"] == "/auth/login?reason=session_expired"


@pytest.mark.asyncio
async def test_verify_pin_page_passkey_with_pin_and_lookup_errors(env):
    env.db.store["cert_pin:d1"] = {"two_fa_method": "passkey", "pin_hash": "h"}
    response = await vr.verify_pin_page(_page(), device_uuid="d1")
    assert response.context["has_passkey"] is True

    env.db.fail_get.add("cert_pin:d2")
    env.binding.get_identifiers_for_ip.side_effect = [{}, RuntimeError("x")]
    response = await vr.verify_pin_page(_page(), device_uuid="d2")
    assert response.status_code == 200
    assert response.context["has_passkey"] is False


def _pin_body(**kw):
    data = {"device_uuid": "777", "cert_pin": "1234"}
    data.update(kw)
    return CertificatePinVerifyRequest(**data)


@pytest.mark.asyncio
async def test_verify_pin_throttled(env):
    env.limiter.check_auth_rate_limit.return_value = (False, {"delay_seconds": 30})
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    assert response.status_code == 429
    assert response.headers["retry-after"] == "30"


@pytest.mark.asyncio
async def test_verify_pin_requires_certificate_on_mtls_listener(env, monkeypatch):
    monkeypatch.setattr(env.mtls, "mtls_active", lambda: True)
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    assert response.status_code == 403
    assert json_body(response)["error"] == "certificate_required"
    env.limiter.record_auth_failure.assert_awaited_once_with(
        "192.168.5.20", "certificate", failure_reason="certificate_required"
    )
    env.pins.validate_certificate_pin.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "result,status",
    [
        (
            PINValidationResult(is_valid=False, is_locked=True, remaining_seconds=60),
            429,
        ),
        (PINValidationResult(is_valid=False, is_revoked=True), 403),
        (PINValidationResult(is_valid=False, error_message="Wrong PIN"), 400),
    ],
)
async def test_verify_pin_invalid_results(env, result, status):
    env.pins.validate_certificate_pin.return_value = result
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    assert response.status_code == status
    env.limiter.record_auth_failure.assert_awaited_once_with(
        "192.168.5.20", "certificate", failure_reason="pin_invalid"
    )


@pytest.mark.asyncio
async def test_verify_pin_legacy_flow_binds_new_ip(env):
    env.binding.get_binding.return_value = SimpleNamespace(
        certificate_serial=777, device_uuid="dev-7", ip_address="192.168.5.8"
    )
    env.db.store["cert_pin:777"] = {"roles": ["admin", "operator"]}
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    body = json_body(response)
    assert response.status_code == 200
    assert body["vlan_transition"] == {"pending": True}
    assert body["username"] == "chief"
    bind_kwargs = env.binding.bind.await_args.kwargs
    assert bind_kwargs["certificate_serial"] == "777"
    assert bind_kwargs["device_uuid"] == "dev-7"
    assert bind_kwargs["create_firewall_rule"] is False
    env.purge.assert_awaited_once_with(
        "777", current_ip="192.168.5.20", current_mac=None
    )
    env.binding.mark_2fa_verified.assert_awaited_once_with(
        identifier="777",
        method="pin",
        identifier_type="cert",
        expected_username="chief",
        expected_user_uuid="uuid-admin-1",
    )
    assert response.background is not None
    assert response.background.kwargs["vlan_lookup_key"] == "777"
    assert "gadnet_access_token=acc" in response.headers["set-cookie"]
    assert env.audit.log_security_event.await_args.kwargs["event_type"] == (
        "certificate_pin_verified"
    )
    assert env.announce.await_args.kwargs["new_address"] is True


@pytest.mark.asyncio
async def test_verify_pin_already_bound_uses_vlan_lookup(env):
    env.binding.get_binding.return_value = SimpleNamespace(
        certificate_serial=777, device_uuid="dev-7", ip_address="192.168.5.20"
    )
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    body = json_body(response)
    assert body["vlan_transition"] == {"target_zone": "admin"}
    env.binding.bind.assert_not_awaited()
    assert response.background is None


@pytest.mark.asyncio
async def test_verify_pin_partial_token_flow(env):
    response = await vr.verify_certificate_pin(
        make_request(), _pin_body(partial_token=PARTIAL)
    )
    assert response.status_code == 401

    env.db.store[f"cert_partial_auth:{PARTIAL}"] = {"certificate_serial": "other"}
    response = await vr.verify_certificate_pin(
        make_request(), _pin_body(partial_token=PARTIAL)
    )
    assert json_body(response)["message"] == "Certificate mismatch"

    env.db.store[f"cert_partial_auth:{PARTIAL}"] = {
        "certificate_serial": "777",
        "username": "chief",
        "roles": ["admin"],
        "device_fingerprint": {"ua": "x"},
    }
    env.binding.bind.side_effect = RuntimeError("binding store down")
    response = await vr.verify_certificate_pin(
        make_request(), _pin_body(partial_token=PARTIAL)
    )
    assert response.status_code == 503
    assert f"cert_partial_auth:{PARTIAL}" in env.db.store
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    env.audit.log_security_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_verify_pin_refused_while_keystore_pending(env, monkeypatch):
    monkeypatch.setattr(
        tls_probe,
        "keystore_pending_for_user",
        AsyncMock(return_value={"serial": "777", "username": "chief"}),
    )
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    body = json_body(response)
    assert response.status_code == 409
    assert body["error"] == "certificate_not_installed"
    assert body["resume_url"].startswith("/registration/certificate/setup?")
    env.binding.mark_2fa_verified.assert_not_awaited()

    tls_probe.keystore_pending_for_user.return_value = {
        "serial": "",
        "lookup_failed": True,
    }
    body = json_body(await vr.verify_certificate_pin(make_request(), _pin_body()))
    assert body["resume_url"] is None


@pytest.mark.asyncio
async def test_refuse_pin_pending_resume_failure(env, monkeypatch):
    from api.registration.certificate import core_routes

    monkeypatch.setattr(
        core_routes, "mint_certificate_resume", AsyncMock(side_effect=RuntimeError("x"))
    )
    env.audit.log_security_event.side_effect = RuntimeError("audit down")
    response = await vr._refuse_pin_pending_keystore(
        {"serial": "1"}, "chief", "1.1.1.1", "ident"
    )
    assert response.status_code == 409
    assert json_body(response)["resume_url"] is None


@pytest.mark.asyncio
async def test_verify_pin_unexpected_error(env):
    env.limiter.check_auth_rate_limit.side_effect = RuntimeError("redis")
    response = await vr.verify_certificate_pin(make_request(), _pin_body())
    assert response.status_code == 500


def _passkey_body():
    return CertificatePasskeyVerifyRequest(
        device_uuid="777",
        partial_token=PARTIAL,
        credential={
            "id": "c",
            "rawId": "c",
            "response": {"authenticatorData": "a"},
            "type": "public-key",
        },
    )


@pytest.fixture
def passkey_env(env, monkeypatch):
    from api.auth.webauthn import webauthn_manager

    verify = AsyncMock(
        return_value={"success": True, "user": SimpleNamespace(username="chief")}
    )
    monkeypatch.setattr(webauthn_manager, "verify_authentication_enhanced", verify)
    env.db.store[f"cert_partial_auth:{PARTIAL}"] = {
        "certificate_serial": "777",
        "two_fa_method": "passkey",
        "username": "chief",
        "roles": ["admin"],
    }
    monkeypatch.setattr("api.core.config.is_setup_ap_ip", lambda ip: False)
    from api.certificates.network.ip_binding import CertificateIPBinding

    env.binding.get_binding.return_value = CertificateIPBinding(
        certificate_serial="777",
        ip_address="192.168.5.20",
        username="chief",
        user_uuid=ADMIN_ROW["uuid"],
        zone="admin",
    )
    env.verify = verify
    return env


@pytest.mark.asyncio
async def test_verify_passkey_success(passkey_env):
    env = passkey_env
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    body = json_body(response)
    assert response.status_code == 200
    assert body["vlan_transition"] == {"target_zone": "admin"}
    assert f"cert_partial_auth:{PARTIAL}" not in env.db.store
    env.binding.mark_2fa_verified.assert_awaited_once_with(
        identifier="777",
        method="passkey",
        identifier_type="cert",
        expected_username="chief",
        expected_user_uuid="uuid-admin-1",
    )
    assert env.verify.await_args.kwargs["username"] is None


@pytest.mark.asyncio
async def test_verify_passkey_on_setup_ap_creates_transition(passkey_env, monkeypatch):
    env = passkey_env
    monkeypatch.setattr("api.core.config.is_setup_ap_ip", lambda ip: True)
    await vr.verify_certificate_passkey(make_request(), _passkey_body())
    token = env.db.store["zone_transition:777"]
    assert token["two_fa_method"] == "passkey" and token["status"] == "pending"
    env.binding.bind.assert_not_awaited()

    env.db.store[f"cert_partial_auth:{PARTIAL}"] = {
        "certificate_serial": "777",
        "two_fa_method": "passkey",
        "username": "chief",
        "roles": ["admin"],
    }
    env.db.store["zone_transition:777"] = {"status": "pending", "from_ip": "x"}
    await vr.verify_certificate_passkey(make_request(), _passkey_body())
    assert env.db.store["zone_transition:777"]["two_fa_verified"] is True
    assert env.db.store["zone_transition:777"]["from_ip"] == "x"


@pytest.mark.asyncio
async def test_verify_passkey_rejections(passkey_env):
    env = passkey_env
    env.verify.return_value = {"success": False, "failure_reason": "bad sig"}
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 401

    env.verify.return_value = {
        "success": True,
        "user": SimpleNamespace(username="intruder"),
    }
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 401

    env.verify.side_effect = RuntimeError("ceremony")
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 401

    env.db.store[f"cert_partial_auth:{PARTIAL}"]["two_fa_method"] = "pin"
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 400

    env.db.store[f"cert_partial_auth:{PARTIAL}"]["certificate_serial"] = "9"
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 401

    del env.db.store[f"cert_partial_auth:{PARTIAL}"]
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 401

    env.db.fail_get.add(f"cert_partial_auth:{PARTIAL}")
    assert (
        await vr.verify_certificate_passkey(make_request(), _passkey_body())
    ).status_code == 500


@pytest.mark.asyncio
async def test_verify_assertion_options(env, monkeypatch):
    import importlib

    from api.auth.webauthn import WebAuthnManager

    sv_mod = importlib.import_module("api.auth.services.session_validator")

    validate = AsyncMock(return_value=SessionValidationResult(is_valid=True))
    monkeypatch.setattr(sv_mod.session_validator, "validate_for_webauthn", validate)
    gen = AsyncMock(return_value={"challenge": "abc"})
    monkeypatch.setattr(WebAuthnManager, "generate_authentication_options", gen)
    body = AssertionOptionsRequest(
        device_uuid="d", setup_id="S" * 24, session_token="t" * 40
    )

    assert (
        await vr.get_verify_assertion_options(make_request(), body)
    ).status_code == 400
    env.db.store["setup_challenge:" + "S" * 24] = {"admin_username": "nobody"}
    assert (
        await vr.get_verify_assertion_options(make_request(), body)
    ).status_code == 400
    env.db.store["setup_challenge:" + "S" * 24] = {"admin_username": "chief"}
    response = await vr.get_verify_assertion_options(make_request(), body)
    assert json_body(response) == {"challenge": "abc"}
    binding = gen.await_args.kwargs["ceremony_binding"]
    gen.assert_awaited_once_with("chief", ceremony_binding=binding)
    assert binding and binding in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"

    validate.return_value = SessionValidationResult(is_valid=False, error_message="x")
    assert (
        await vr.get_verify_assertion_options(make_request(), body)
    ).status_code == 400
    validate.side_effect = RuntimeError("down")
    assert (
        await vr.get_verify_assertion_options(make_request(), body)
    ).status_code == 500


@pytest.mark.asyncio
async def test_export_client_error_requires_owner(env):
    token = "v" * 40
    body = ExportClientErrorRequest(
        device_uuid="dev-1",
        verification_token=token,
        error_name="TypeError",
        error_message="no key bag",
    )
    response = await vr.export_client_error(make_request(), body)
    assert response.status_code == 204
    env.audit.log_security_event.assert_not_awaited()

    env.db.store[f"cert_verification:{token}"] = {
        "device_uuid": "dev-1",
        "username": "chief",
    }
    await vr.export_client_error(make_request(), body)
    details = env.audit.log_security_event.await_args.kwargs
    assert details["event_type"] == "admin_p12_export_failure"
    assert details["username"] == "chief"
    assert details["details"]["error_message"] == "no key bag"

    mobile = ExportClientErrorRequest(device_uuid="dev-2", mobile_setup_id="m" * 12)
    env.db.store["mobile_setup:" + "m" * 12] = {
        "device_uuid": "dev-2",
        "admin_username": "phoneadmin",
    }
    await vr.export_client_error(make_request(), mobile)
    assert env.audit.log_security_event.await_args.kwargs["username"] == "phoneadmin"

    env.audit.log_security_event.side_effect = RuntimeError("audit down")
    assert (await vr.export_client_error(make_request(), mobile)).status_code == 204


@pytest.mark.asyncio
async def test_run_admin_provisioning(env, monkeypatch):
    import importlib

    from api.certificates.network import rebind_cleanup

    za_mod = importlib.import_module("api.auth.services.zone_assigner")

    assign = AsyncMock()
    monkeypatch.setattr(za_mod.zone_assigner, "assign_admin_device", assign)
    purge = AsyncMock()
    monkeypatch.setattr(rebind_cleanup, "purge_for_caller", purge)
    await vr._run_admin_provisioning("dev-1", "77", "chief", "1.1.1.1", False)
    assert assign.await_args.kwargs["use_current_ip"] is True
    purge.assert_awaited_once_with("77", "1.1.1.1")
    assert env.vlan.await_args.kwargs["certificate_serial"] == "dev-1"

    await vr._run_admin_provisioning(
        "dev-1", "77", "chief", "1.1.1.1", True, vlan_lookup_key="77"
    )
    assert assign.await_args.kwargs["defer_ip_migration"] is True
    assert purge.await_count == 1
    assert env.vlan.await_args.kwargs["certificate_serial"] == "77"

    assign.side_effect = RuntimeError("no lease")
    await vr._run_admin_provisioning("dev-1", "77", "chief", "1.1.1.1", True)
    assert env.vlan.await_count == 2


@pytest.mark.asyncio
async def test_refresh_setup_proof(env):
    data = {"username": "chief", "user_uuid": "u", "verified_at": "t"}
    assert await vr._refresh_setup_proof(
        client_ip="9.9.9.9", verification_data=data, device_uuid="d"
    )
    assert env.db.store["setup_verified_key:9.9.9.9"]["device_uuid"] == "d"
    env.db.set = AsyncMock(side_effect=RuntimeError("x"))
    assert not await vr._refresh_setup_proof(
        client_ip="9.9.9.9", verification_data=data, device_uuid="d"
    )


def test_attach_admin_provisioning_sets_background():
    from fastapi.responses import JSONResponse

    response = JSONResponse({})
    vr._attach_admin_provisioning(
        response, device_uuid="d", cert_serial="s", username="u", client_ip="1.1.1.1"
    )
    assert response.background.func is vr._run_admin_provisioning
    assert response.background.kwargs["is_on_setup_ap"] is False
    assert json.loads(response.body) == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_passkey_transition_refusal_does_not_report_success_or_mutate_cache(
    passkey_env, monkeypatch, existing, ack
):
    env = passkey_env
    monkeypatch.setattr("api.core.config.is_setup_ap_ip", lambda ip: True)
    original = {"status": "pending", "from_ip": "192.168.100.9"}
    if existing:
        env.db.store["zone_transition:777"] = original
    env.db.set_durable = AsyncMock(return_value=ack)
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    assert response.status_code == 500
    assert original == {"status": "pending", "from_ip": "192.168.100.9"}
    if not existing:
        assert "zone_transition:777" not in env.db.store
    env.db.set_durable.assert_awaited_once()


@pytest.mark.parametrize("ack", [False, None, 1, "ok", RuntimeError("storage")])
@pytest.mark.parametrize("on_setup_ap", [False, True])
async def test_passkey_publication_failure_never_mints_or_creates_authority(
    passkey_env, monkeypatch, ack, on_setup_ap
):
    env = passkey_env
    monkeypatch.setattr("api.core.config.is_setup_ap_ip", lambda ip: on_setup_ap)
    if isinstance(ack, Exception):
        env.binding.mark_2fa_verified.side_effect = ack
    else:
        env.binding.mark_2fa_verified.return_value = ack
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    assert response.status_code >= 400
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    env.binding.bind.assert_not_awaited()
    env.vlan.assert_not_awaited()
    env.audit.log_security_event.assert_not_awaited()
    assert f"cert_partial_auth:{PARTIAL}" in env.db.store
    assert "set-cookie" not in response.headers
    assert "zone_transition:777" not in env.db.store


async def test_passkey_confirms_binding_and_transition_before_minting(
    passkey_env, monkeypatch
):
    env = passkey_env
    events = []
    issue = vr.create_2fa_complete_response

    async def mark(*args, **kwargs):
        events.append("binding")
        return True

    async def transition(*args, **kwargs):
        events.append("transition")
        return {"target_zone": "admin"}

    async def mint(*args, **kwargs):
        events.append("tokens")
        return await issue(*args, **kwargs)

    monkeypatch.setattr(env.binding, "mark_2fa_verified", AsyncMock(side_effect=mark))
    monkeypatch.setattr(vr, "handle_vlan_transition", transition)
    monkeypatch.setattr(vr, "create_2fa_complete_response", mint)
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    assert response.status_code == 200
    assert events == ["binding", "transition", "tokens"]
    env.binding.bind.assert_not_awaited()


@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_passkey_transition_publication_failure_precedes_session(
    passkey_env, monkeypatch, ack
):
    env = passkey_env
    monkeypatch.setattr("api.core.config.is_setup_ap_ip", lambda ip: True)
    monkeypatch.setattr(env.db, "set_durable", AsyncMock(return_value=ack))
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    assert response.status_code == 500
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    env.binding.bind.assert_not_awaited()
    env.vlan.assert_not_awaited()
    assert f"cert_partial_auth:{PARTIAL}" in env.db.store
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("state", ["missing", "disabled", "mismatched"])
async def test_passkey_session_refuses_unavailable_current_account(passkey_env, state):
    env = passkey_env
    if state == "missing":
        env.db.users.pop("chief")
    elif state == "disabled":
        env.db.users["chief"]["is_active"] = False
    else:
        env.db.users["chief"]["username"] = "other"
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    assert response.status_code == 401
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert "set-cookie" not in response.headers
    assert f"cert_partial_auth:{PARTIAL}" in env.db.store


@pytest.mark.parametrize("state", ["missing", "disabled", "mismatched", "non_admin"])
async def test_passkey_checks_account_before_network_authority(passkey_env, state):
    env = passkey_env
    if state == "missing":
        env.db.users.pop("chief")
    elif state == "disabled":
        env.db.users["chief"]["is_active"] = False
    elif state == "mismatched":
        env.db.users["chief"]["username"] = "other"
    else:
        env.db.users["chief"]["roles"] = ["user"]
    response = await vr.verify_certificate_passkey(make_request(), _passkey_body())
    env.binding.mark_2fa_verified.assert_not_awaited()
    env.binding.bind.assert_not_awaited()
    env.vlan.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert response.status_code in (401, 403)
    assert f"cert_partial_auth:{PARTIAL}" in env.db.store


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("state", ["missing", "disabled", "mismatched", "non_admin"])
async def test_pin_checks_account_before_network_authority(env, state, partial):
    if state == "missing":
        env.db.users.pop("chief")
    elif state == "disabled":
        env.db.users["chief"]["is_active"] = False
    elif state == "mismatched":
        env.db.users["chief"]["username"] = "other"
    else:
        env.db.users["chief"]["roles"] = ["user"]
    if partial:
        env.db.store[f"cert_partial_auth:{PARTIAL}"] = {
            "certificate_serial": "dev-1",
            "username": "chief",
            "roles": ["admin"],
        }
    body = _pin_body(partial_token=PARTIAL if partial else None)
    if partial:
        env.db.store[f"cert_partial_auth:{PARTIAL}"][
            "certificate_serial"
        ] = body.device_uuid
    response = await vr.verify_certificate_pin(make_request(), body)
    env.binding.bind.assert_not_awaited()
    env.binding.mark_2fa_verified.assert_not_awaited()
    env.purge.assert_not_awaited()
    env.vlan.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert response.status_code in (401, 403)


@pytest.mark.parametrize("flow", ["pin", "passkey"])
async def test_certificate_login_holds_account_during_network_changes(
    passkey_env, monkeypatch, tmp_path, flow
):
    import asyncio

    from api.auth.security_lock import account_lock

    env = passkey_env
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    entered, release, mutated = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def network_change(*args, **kwargs):
        entered.set()
        await release.wait()
        if flow == "pin":
            from api.certificates.network.ip_binding import CertificateIPBinding

            return CertificateIPBinding(**kwargs)
        return True

    async def mutation():
        async with account_lock("chief"):
            env.db.users["chief"]["roles"] = ["user"]
            mutated.set()

    if flow == "pin":
        env.binding.get_binding.return_value = None
        env.binding.bind.side_effect = network_change
        operation = vr.verify_certificate_pin(make_request(), _pin_body())
    else:
        env.binding.mark_2fa_verified.side_effect = network_change
        operation = vr.verify_certificate_passkey(make_request(), _passkey_body())
    login, changer = asyncio.create_task(operation), None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        changer = asyncio.create_task(mutation())
        await asyncio.sleep(0)
        waited = not mutated.is_set()
        release.set()
        assert (await asyncio.wait_for(login, 3)).status_code == 200
        await asyncio.wait_for(changer, 3)
        assert waited and mutated.is_set()
    finally:
        release.set()
        for task in (login, changer):
            if task is not None:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize(
    "state", ["valid", "missing", "disabled", "non_admin", "new_uuid"]
)
async def test_deferred_provisioning_rechecks_current_account(env, monkeypatch, state):
    import importlib

    from fastapi.responses import JSONResponse

    from api.certificates.network import rebind_cleanup

    monkeypatch.setattr(rebind_cleanup, "purge_for_caller", AsyncMock())
    assign = AsyncMock()
    zone_module = importlib.import_module("api.auth.services.zone_assigner")
    monkeypatch.setattr(zone_module.zone_assigner, "assign_admin_device", assign)
    response = JSONResponse({"success": True})
    vr._attach_admin_provisioning(
        response,
        device_uuid="device",
        cert_serial="serial",
        username="chief",
        client_ip="192.168.5.20",
        user_uuid=env.db.users["chief"]["uuid"],
    )
    if state == "missing":
        env.db.users.pop("chief")
    elif state == "disabled":
        env.db.users["chief"]["is_active"] = False
    elif state == "non_admin":
        env.db.users["chief"]["roles"] = ["user"]
    elif state == "new_uuid":
        env.db.users["chief"]["uuid"] = "new-account"
    await response.background()
    if state == "valid":
        assign.assert_awaited_once()
        env.vlan.assert_awaited_once()
    else:
        assign.assert_not_awaited()
        env.vlan.assert_not_awaited()


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize(
    "operation,ack",
    [
        ("bind", False),
        ("bind", None),
        ("bind", 1),
        ("bind", "ok"),
        ("bind", True),
        ("bind", RuntimeError("bind unavailable")),
        ("mark", False),
        ("mark", None),
        ("mark", 1),
        ("mark", "ok"),
        ("mark", RuntimeError("mark unavailable")),
    ],
)
async def test_pin_unconfirmed_binding_or_second_factor_cannot_issue_session(
    env, operation, ack, partial
):
    from api.certificates.network.ip_binding import CertificateIPBinding

    body = _pin_body(partial_token=PARTIAL if partial else None)
    env.binding.bind.side_effect = None
    env.binding.bind.return_value = CertificateIPBinding(
        certificate_serial=str(body.device_uuid),
        ip_address="192.168.5.20",
        username="chief",
        user_uuid=ADMIN_ROW["uuid"],
        zone="admin",
    )
    if partial:
        env.db.store[f"cert_partial_auth:{PARTIAL}"] = {
            "certificate_serial": body.device_uuid,
            "username": "chief",
            "roles": ["admin"],
        }
    target = env.binding.bind if operation == "bind" else env.binding.mark_2fa_verified
    if isinstance(ack, Exception):
        target.side_effect = ack
    else:
        target.return_value = ack
    response = await vr.verify_certificate_pin(make_request(), body)
    assert response.status_code == 503
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    env.purge.assert_not_awaited()
    env.vlan.assert_not_awaited()
    env.audit.log_security_event.assert_not_awaited()
    env.announce.assert_not_awaited()
    if operation == "bind":
        env.binding.mark_2fa_verified.assert_not_awaited()
    if partial:
        assert f"cert_partial_auth:{PARTIAL}" in env.db.store
    assert response.background is None
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize(
    "field,value",
    [
        ("certificate_serial", "other"),
        ("ip_address", "192.168.5.99"),
        ("username", "other"),
        ("user_uuid", "other-account"),
        ("zone", "isolated"),
        ("device_uuid", "other-device"),
        ("expires_at", "expired"),
        ("expires_at", "naive"),
    ],
)
async def test_pin_refuses_mismatched_binding_publication(env, field, value):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network.ip_binding import CertificateIPBinding

    body = _pin_body()
    env.binding.get_binding.return_value = SimpleNamespace(
        certificate_serial=body.device_uuid,
        device_uuid="device",
        ip_address="192.168.5.8",
    )
    row = {
        "certificate_serial": str(body.device_uuid),
        "device_uuid": "device",
        "ip_address": "192.168.5.20",
        "username": "chief",
        "user_uuid": ADMIN_ROW["uuid"],
        "zone": "admin",
    }
    if value == "expired":
        value = datetime.now(UTC) - timedelta(seconds=1)
    elif value == "naive":
        value = (datetime.now(UTC) + timedelta(hours=1)).replace(tzinfo=None)
    row[field] = value
    env.binding.bind.side_effect = None
    env.binding.bind.return_value = CertificateIPBinding(**row)
    response = await vr.verify_certificate_pin(make_request(), body)
    assert response.status_code == 503
    env.binding.mark_2fa_verified.assert_not_awaited()
    env.purge.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", RuntimeError("mark")])
async def test_pin_existing_caller_requires_second_factor_confirmation(
    env, partial, ack
):
    body = _pin_body(partial_token=PARTIAL if partial else None)
    env.binding.get_binding.return_value = SimpleNamespace(
        certificate_serial=body.device_uuid,
        device_uuid=None,
        ip_address="192.168.5.20",
    )
    if partial:
        env.db.store[f"cert_partial_auth:{PARTIAL}"] = {
            "certificate_serial": body.device_uuid,
            "username": "chief",
            "roles": ["admin"],
        }
    if isinstance(ack, Exception):
        env.binding.mark_2fa_verified.side_effect = ack
    else:
        env.binding.mark_2fa_verified.return_value = ack
    response = await vr.verify_certificate_pin(make_request(), body)
    assert response.status_code == 503
    env.binding.bind.assert_not_awaited()
    env.purge.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    if partial:
        assert f"cert_partial_auth:{PARTIAL}" in env.db.store
