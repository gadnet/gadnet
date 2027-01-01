from __future__ import annotations

import base64
import plistlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    build_ca,
    install_db,
    json_body,
    make_custom_csr,
    make_request,
    shared_rsa_key,
)
from cryptography import x509

from api.auth.services.session_validator import SessionValidationResult
from api.auth.services.user_factory import UserCreationResult
from api.registration.certificate import mobile_routes as mr
from api.registration.certificate import network_routes as nr

MOBILE_ID = "mobile-0001"
SETUP_ID = "M" * 24
TOKEN = "q" * 40
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


@pytest.fixture
def env(monkeypatch):
    import importlib

    from api.network import setup_ap_manager

    fake = install_db(monkeypatch, FakeDb())
    audit = audit_mock()
    monkeypatch.setattr("api.infrastructure.logging.audit_logger.audit_logger", audit)
    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(mr, "check_rate_limit", AsyncMock(return_value=None))
    sv_mod = importlib.import_module("api.auth.services.session_validator")
    validate = AsyncMock(return_value=SessionValidationResult(is_valid=True))
    monkeypatch.setattr(sv_mod.session_validator, "validate_for_webauthn", validate)
    return SimpleNamespace(db=fake, audit=audit, ap=setup_ap_manager, validate=validate)


def test_escape_wifi_qr_escapes_special_characters():
    assert mr._escape_wifi_qr('a;b,c:d"e\\f') == 'a\\;b\\,c\\:d\\"e\\\\f'


def test_qr_png_base64_is_png():
    assert base64.b64decode(mr._qr_png_base64("hello")).startswith(PNG_MAGIC)


@pytest.mark.asyncio
async def test_setup_ap_join_data_states(env, monkeypatch):
    from api.network.wireless.setup_ap import APStatus

    monkeypatch.setattr(env.ap, "ap_info", None, raising=False)
    assert await mr._setup_ap_join_data() is None
    monkeypatch.setattr(
        env.ap,
        "ap_info",
        SimpleNamespace(
            ssid="GadNet-Setup-ab", password="PW;1", status=APStatus.STOPPED
        ),
        raising=False,
    )
    assert await mr._setup_ap_join_data() is None
    env.ap.ap_info.status = APStatus.RUNNING
    data = await mr._setup_ap_join_data()
    assert data["qr"] == "WIFI:T:WPA;S:GadNet-Setup-ab;P:PW\\;1;H:false;;"


def _qr_body():
    return mr.MobileQRRequest(setup_id=SETUP_ID, session_token=TOKEN)


@pytest.mark.asyncio
async def test_generate_mobile_qr_with_wifi_panel(env, monkeypatch):
    from api.network.wireless.setup_ap import APStatus

    monkeypatch.setattr(
        env.ap,
        "ap_info",
        SimpleNamespace(
            ssid="GadNet-Setup-1", password="SECRET22", status=APStatus.RUNNING
        ),
        raising=False,
    )
    response = await mr.generate_mobile_certificate_qr(make_request(), _qr_body())
    body = json_body(response)
    assert body["mobile_url"].endswith(
        f"/registration/certificate/mobile/{body['mobile_setup_id']}"
    )
    assert base64.b64decode(body["qr_code"]).startswith(PNG_MAGIC)
    assert base64.b64decode(body["wifi_qr_code"]).startswith(PNG_MAGIC)
    assert body["wifi_ssid"] == "GadNet-Setup-1"
    session = env.db.store[f"mobile_setup:{body['mobile_setup_id']}"]
    assert session["parent_setup_id"] == SETUP_ID and session["completed"] is False
    assert env.audit.log_security_event.await_args.kwargs["event_type"] == (
        "setup_mobile_handoff_issued"
    )


@pytest.mark.asyncio
async def test_generate_mobile_qr_requires_saved_handoff(env, monkeypatch):
    monkeypatch.setattr(env.db, "set", AsyncMock(return_value=False))
    render = AsyncMock()
    monkeypatch.setattr(mr, "_qr_png_base64", render)
    response = await mr.generate_mobile_certificate_qr(make_request(), _qr_body())
    assert response.status_code == 500
    render.assert_not_called()
    env.audit.log_security_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_generate_mobile_qr_rejections(env, monkeypatch):
    monkeypatch.setattr(env.ap, "ap_info", None, raising=False)
    env.validate.return_value = SessionValidationResult(
        is_valid=False, error_message="x"
    )
    assert (
        await mr.generate_mobile_certificate_qr(make_request(), _qr_body())
    ).status_code == 400

    env.validate.side_effect = RuntimeError("down")
    assert (
        await mr.generate_mobile_certificate_qr(make_request(), _qr_body())
    ).status_code == 500

    limited = AsyncMock(return_value=mr.APIResponseHelper.rate_limit_error("slow"))
    monkeypatch.setattr(mr, "check_rate_limit", limited)
    assert (
        await mr.generate_mobile_certificate_qr(make_request(), _qr_body())
    ).status_code == 429

    env.ap.is_admin_configured.return_value = True
    assert (
        await mr.generate_mobile_certificate_qr(make_request(), _qr_body())
    ).status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ua,platform",
    [("iPhone OS 17", "ios"), ("Linux; Android 14", "android"), ("Firefox", "unknown")],
)
async def test_mobile_page_detects_platform(env, ua, platform):
    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"parent_setup_id": SETUP_ID}
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"admin_username": "chief"}
    response = await mr.mobile_certificate_page(
        MOBILE_ID, make_request(method="GET", headers={"user-agent": ua})
    )
    assert response.status_code == 200
    assert response.context["platform"] == platform
    assert response.context["admin_username"] == "chief"


@pytest.mark.asyncio
async def test_mobile_page_expired_completed_and_error(env):
    response = await mr.mobile_certificate_page(MOBILE_ID, make_request(method="GET"))
    assert response.status_code == 403
    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"completed": True}
    assert (
        await mr.mobile_certificate_page(MOBILE_ID, make_request(method="GET"))
    ).status_code == 400
    env.db.fail_get.add(f"mobile_setup:{MOBILE_ID}")
    assert (
        await mr.mobile_certificate_page(MOBILE_ID, make_request(method="GET"))
    ).status_code == 500


@pytest.mark.asyncio
async def test_mobile_status_polling(env, monkeypatch):
    body = json_body(await mr.get_mobile_setup_status(MOBILE_ID, make_request()))
    assert body["expired"] is True and body["completed"] is False

    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {
        "completed": True,
        "auth_method": "passkey",
        "verification_token": "vt",
        "device_uuid": "dev",
    }
    body = json_body(await mr.get_mobile_setup_status(MOBILE_ID, make_request()))
    assert body == {
        "completed": True,
        "auth_method": "passkey",
        "verification_token": "vt",
        "device_uuid": "dev",
        "vlan_transition": None,
        "expired": False,
    }

    env.db.fail_get.add(f"mobile_setup:{MOBILE_ID}")
    body = json_body(await mr.get_mobile_setup_status(MOBILE_ID, make_request()))
    assert body["error"] == "Status check failed"

    limited = AsyncMock(return_value=mr.APIResponseHelper.rate_limit_error("slow"))
    monkeypatch.setattr(mr, "check_rate_limit", limited)
    assert (
        await mr.get_mobile_setup_status(MOBILE_ID, make_request())
    ).status_code == 429


@pytest.mark.asyncio
async def test_complete_mobile_setup(env):
    body = mr.MobileCompleteRequest(status="certificate_installed")
    assert (
        await mr.complete_mobile_setup(MOBILE_ID, make_request(), body)
    ).status_code == 400

    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"completed": False}
    response = await mr.complete_mobile_setup(
        MOBILE_ID, make_request(ip="10.9.9.9"), body
    )
    assert json_body(response)["message"] == "Setup completed successfully"
    session = env.db.store[f"mobile_setup:{MOBILE_ID}"]
    assert (
        session["auth_method"] == "certificate"
        and session["completed_ip"] == "10.9.9.9"
    )

    again = await mr.complete_mobile_setup(MOBILE_ID, make_request(), body)
    assert json_body(again)["message"] == "Already completed"

    env.db.fail_get.add(f"mobile_setup:{MOBILE_ID}")
    assert (
        await mr.complete_mobile_setup(MOBILE_ID, make_request(), body)
    ).status_code == 500


@pytest.mark.asyncio
async def test_mdm_signing_status_route(env, monkeypatch):
    from api.registration import mdm_profile

    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PATH", "")
    body = json_body(await mr.get_mdm_signing_status(make_request()))
    assert body["success"] is True and body["mdm_signing"]["available"] is False

    def _boom():
        raise RuntimeError("x")

    monkeypatch.setattr(mdm_profile, "get_mdm_signing_status", _boom)
    response = await mr.get_mdm_signing_status(make_request())
    assert response.status_code == 500


@pytest.fixture
def ca_env(env, monkeypatch, tmp_path):
    ca_manager, _root, inter, _ = build_ca(tmp_path)
    ca_manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
    ca_manager.ensure_ca_bundle = AsyncMock()
    ca_manager._get_next_serial_number = AsyncMock(return_value=5150)

    monkeypatch.setattr(
        "api.certificates.internal_ca.InternalCAManager", lambda: ca_manager
    )
    factory = SimpleNamespace(
        create_admin_user=AsyncMock(return_value=UserCreationResult(success=True))
    )
    monkeypatch.setattr(mr, "admin_user_factory", factory)
    env.db.store[f"mobile_setup:{MOBILE_ID}"] = {"parent_setup_id": SETUP_ID}
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"admin_username": "chief"}
    env.ca = ca_manager
    env.inter = inter
    env.factory = factory
    env.tmp = tmp_path
    return env


def _csr_body(csr=None):
    return mr.MobileCertificateCSRRequest(
        csr_pem=csr or make_custom_csr(shared_rsa_key(), subject="chief")[0],
        cert_pin_hash="a" * 64,
        cert_pin_salt="b" * 32,
    )


@pytest.mark.asyncio
async def test_generate_mobile_certificate_success(ca_env):
    env = ca_env
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(headers={"user-agent": "iPad"}), _csr_body()
    )
    body = json_body(response)
    assert body["platform"] == "ios"
    assert body["serial_number"] == "5150"
    leaf = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
    assert leaf.issuer == env.inter.subject
    assert env.db.store["cert_pin:5150"]["username"] == "chief"
    assert env.db.store[f"mobile_setup:{MOBILE_ID}"]["certificate_data"][
        "serial_number"
    ] == ("5150")
    assert (
        env.factory.create_admin_user.await_args.kwargs["certificate_serial"] == "5150"
    )


@pytest.mark.asyncio
async def test_generate_mobile_certificate_failures(ca_env):
    from cryptography.hazmat.primitives.asymmetric import rsa

    env = ca_env
    bad = make_custom_csr(shared_rsa_key(), bad_signature=True)[0]
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(), _csr_body(bad)
    )
    assert "Invalid CSR" in response.body.decode()

    weak = make_custom_csr(
        rsa.generate_private_key(public_exponent=65537, key_size=1024)
    )[0]
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(), _csr_body(weak)
    )
    assert "at least 2048" in response.body.decode()

    env.factory.create_admin_user.return_value = UserCreationResult(
        success=False, error_message="dup"
    )
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(), _csr_body()
    )
    assert "Failed to create admin user" in response.body.decode()

    env.ca.intermediate_ca_key = env.tmp / "gone.key"
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(), _csr_body()
    )
    assert "Failed to generate certificate" in response.body.decode()

    env.ca.ensure_ca_infrastructure.return_value = {"success": False}
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(), _csr_body()
    )
    assert "Certificate authority not available" in response.body.decode()

    del env.db.store[f"mobile_setup:{MOBILE_ID}"]
    response = await mr.generate_mobile_certificate(
        MOBILE_ID, make_request(), _csr_body()
    )
    assert "Session expired" in response.body.decode()

    env.db.fail_get.add(f"mobile_setup:{MOBILE_ID}")
    assert (
        await mr.generate_mobile_certificate(MOBILE_ID, make_request(), _csr_body())
    ).status_code == 500


@pytest.mark.asyncio
async def test_network_status(env, monkeypatch):
    monkeypatch.setattr(
        "api.core.config.is_setup_ap_ip", lambda ip: ip.startswith("10.")
    )
    assert (
        await nr.get_network_transition_status("short", make_request())
    ).status_code == 400

    device = "device-uuid-0001"
    env.db.store[f"zone_transition:{device}"] = {
        "status": "pending",
        "target_zone": "admin",
    }
    body = json_body(
        await nr.get_network_transition_status(device, make_request(ip="10.0.0.2"))
    )
    assert body["on_setup_ap"] is True
    assert body["transition_pending"] is True and body["target_zone"] == "admin"
    assert body["current_ip"] == "10.0.0.2"

    env.db.fail_get.add(f"zone_transition:{device}")
    assert (
        await nr.get_network_transition_status(device, make_request())
    ).status_code == 500


@pytest.mark.asyncio
async def test_transition_status_paths(env, monkeypatch):
    from api.certificates.network import ip_binding
    from api.network.infrastructure import vlan_transition

    manager = vlan_transition.vlan_transition_manager
    status = AsyncMock(return_value=None)
    monkeypatch.setattr(manager, "get_transition_status", status)
    binding = ip_binding.cert_ip_binding_manager
    monkeypatch.setattr(
        binding,
        "get_binding_by_uuid",
        AsyncMock(return_value=SimpleNamespace(certificate_serial="77")),
    )
    monkeypatch.setattr(
        binding, "get_reserved_static_ip", AsyncMock(return_value="192.168.5.20")
    )
    device = "device-uuid-0002"
    assert (await nr.get_transition_status(make_request(), "short")).status_code == 400

    body = json_body(await nr.get_transition_status(make_request(), device))
    assert body["found"] is False
    assert body["target_ip"] == "192.168.5.20" and body["at_target_ip"] is True

    binding.get_binding_by_uuid.return_value = None
    body = json_body(await nr.get_transition_status(make_request(), device))
    assert body["target_ip"] is None and body["at_target_ip"] is False
    binding.get_binding_by_uuid.side_effect = RuntimeError("x")
    assert (
        json_body(await nr.get_transition_status(make_request(), device))["target_ip"]
        is None
    )

    status.return_value = {"status": "pending", "target_ip": "192.168.5.9"}
    body = json_body(await nr.get_transition_status(make_request(), device))
    assert body["found"] is True and body["completed"] is False
    assert body["at_target_ip"] is False and "redirect_url" not in body

    status.return_value = {"status": "completed", "target_ip": "192.168.5.20"}
    body = json_body(await nr.get_transition_status(make_request(), device))
    assert body["completed"] is True and body["redirect_url"].endswith("/admin/")

    status.side_effect = RuntimeError("redis")
    assert (await nr.get_transition_status(make_request(), device)).status_code == 500


def _scep_body():
    return nr.SCEPProfileRequest(
        username="chief",
        setup_id=SETUP_ID,
        session_token=TOKEN,
        scep_url="https://setup.gadnet.lan:8443/scep",
        challenge_password="c" * 32,
        ca_thumbprint="ab" * 32,
    )


@pytest.mark.asyncio
async def test_scep_profile(env, monkeypatch):
    for session in (None, {"ok": True}):
        if session is not None:
            env.db.store[f"setup_session:{TOKEN}"] = session
        response = await nr.generate_scep_profile(make_request(), _scep_body())
        assert response.status_code == 410
        assert json_body(response) == {"success": False, "error": "scep_not_supported"}
    env.audit.log_security_event.assert_not_awaited()
