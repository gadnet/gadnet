from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import cbor2
import pytest
from _cov_registration_helpers import (
    FakeDb,
    audit_mock,
    build_ca,
    install_db,
    json_body,
    make_none_attestation,
    make_request,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from api.auth.services.session_validator import SessionValidationResult
from api.auth.services.user_factory import UserCreationResult
from api.auth.services.zone_assigner import ZoneAssignmentResult
from api.registration.certificate import tpm_routes as tr

SETUP_ID = "T" * 24
TOKEN = "s" * 40
CHALLENGE = "tpm-challenge-0123456789"


def _client_data(**changes):
    data = {
        "type": "webauthn.create",
        "challenge": CHALLENGE,
        "origin": "https://setup.gadnet.lan:8443",
        "crossOrigin": False,
    }
    data.update(changes)
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


CLIENT_DATA = _client_data()


def _signed_attestation(client_data, *, rp_id="gadnet.lan", flags=0x45):
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    cose = {
        1: 2,
        3: -7,
        -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }
    credential_id = b"signed-tpm-credential"
    auth_data = (
        hashlib.sha256(rp_id.encode()).digest()
        + bytes([flags])
        + struct.pack(">I", 1)
        + b"\x00" * 16
        + struct.pack(">H", len(credential_id))
        + credential_id
        + cbor2.dumps(cose)
    )
    client_hash = hashlib.sha256(base64.urlsafe_b64decode(client_data + "==")).digest()
    signature = key.sign(auth_data + client_hash, ec.ECDSA(hashes.SHA256()))
    attestation = cbor2.dumps(
        {
            "fmt": "packed",
            "authData": auth_data,
            "attStmt": {"alg": -7, "sig": signature},
        }
    )
    return base64.urlsafe_b64encode(attestation).decode().rstrip("="), numbers


@pytest.fixture
def env(monkeypatch, tmp_path):
    from api.admin import setup as admin_setup
    from api.auth.webauthn import manager as wa_manager
    from api.devices import fingerprinting
    from api.network import setup_ap_manager
    from api.startup import first_boot

    fake = install_db(monkeypatch, FakeDb())
    audit = audit_mock()
    monkeypatch.setattr(tr, "audit_logger", audit)
    monkeypatch.setattr(
        setup_ap_manager, "is_admin_configured", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        setup_ap_manager, "is_client_on_setup_ap", MagicMock(return_value=False)
    )
    validator = SimpleNamespace(
        validate_for_certificate=AsyncMock(
            return_value=SessionValidationResult(is_valid=True)
        )
    )
    monkeypatch.setattr(tr, "session_validator", validator)
    factory = SimpleNamespace(
        create_admin_user=AsyncMock(return_value=UserCreationResult(success=True))
    )
    monkeypatch.setattr(tr, "admin_user_factory", factory)
    zones = SimpleNamespace(
        assign_admin_device=AsyncMock(return_value=ZoneAssignmentResult(success=True))
    )
    monkeypatch.setattr(tr, "zone_assigner", zones)
    pins = SimpleNamespace(cleanup=AsyncMock())
    monkeypatch.setattr(tr, "setup_pin_manager", pins)
    monkeypatch.setattr(first_boot, "mark_first_boot_complete", lambda: None)
    monkeypatch.setattr(
        admin_setup.setup_manager, "complete_initial_admin_setup", AsyncMock()
    )
    monkeypatch.setattr(
        fingerprinting.device_fingerprint_manager,
        "register_fingerprint",
        AsyncMock(return_value=True),
    )
    save = AsyncMock()
    monkeypatch.setattr(wa_manager.WebAuthnManager, "_save_user_credentials", save)

    ca_manager, _root, inter, _recorded = build_ca(tmp_path)
    ca_manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
    ca_manager.ensure_ca_bundle = AsyncMock()
    ca_manager._get_next_serial_number = AsyncMock(return_value=31337)

    monkeypatch.setattr(
        "api.certificates.internal_ca.InternalCAManager", lambda: ca_manager
    )
    fake.store[f"tpm_keygen_challenge:{SETUP_ID}"] = {"challenge": CHALLENGE}
    return SimpleNamespace(
        db=fake,
        audit=audit,
        ap=setup_ap_manager,
        validator=validator,
        factory=factory,
        zones=zones,
        pins=pins,
        save=save,
        ca=ca_manager,
        inter=inter,
        fingerprinting=fingerprinting,
        tmp=tmp_path,
    )


def _body(attestation=None, **kw):
    data = {
        "setup_id": SETUP_ID,
        "session_token": TOKEN,
        "admin_username": "Chief",
        "attestation_object": attestation or make_none_attestation()[0],
        "client_data_json": CLIENT_DATA,
        "challenge": CHALLENGE,
        "cert_pin_hash": "EF" * 32,
        "cert_pin_salt": "01" * 16,
        "key_storage_method": "tpm_webauthn",
        "device_fingerprint": {"ua_family": "Edge", "display_class": "large"},
    }
    data.update(kw)
    return tr.TpmCertificateGenerateRequest(**data)


def _renewed_body(env):
    nonce = CHALLENGE + "-fresh"
    env.db.store[f"tpm_keygen_challenge:{SETUP_ID}"] = {"challenge": nonce}
    return _body(challenge=nonce, client_data_json=_client_data(challenge=nonce))


@pytest.mark.asyncio
async def test_challenge_issued_and_stored(env):
    body = tr.TpmKeygenChallengeRequest(setup_id=SETUP_ID, session_token=TOKEN)
    response = await tr.tpm_keygen_challenge(body, make_request())
    challenge = json_body(response)["challenge"]
    assert env.db.store[f"tpm_keygen_challenge:{SETUP_ID}"]["challenge"] == challenge
    assert env.db.expires[f"tpm_keygen_challenge:{SETUP_ID}"] == 300

    env.validator.validate_for_certificate.return_value = SessionValidationResult(
        is_valid=False, error_message="expired"
    )
    assert (await tr.tpm_keygen_challenge(body, make_request())).status_code == 400
    env.ap.is_admin_configured.return_value = True
    assert (await tr.tpm_keygen_challenge(body, make_request())).status_code == 403
    env.ap.is_admin_configured.side_effect = RuntimeError("x")
    assert (await tr.tpm_keygen_challenge(body, make_request())).status_code == 500


def test_request_validators():
    assert _body().cert_pin_hash == "ef" * 32
    with pytest.raises(ValidationError, match="hex-encoded"):
        _body(cert_pin_hash="g" * 64)
    with pytest.raises(ValidationError, match="base64url"):
        _body(attestation="+" * 60)


@pytest.mark.asyncio
async def test_generate_signs_attested_key(env):
    attestation, numbers = make_none_attestation(b"cred-xyz")
    response = await tr.tpm_keygen_generate(_body(attestation), make_request())
    body = json_body(response)
    assert response.status_code == 200, body
    leaf = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
    assert leaf.public_key().public_numbers() == numbers
    assert leaf.issuer == env.inter.subject
    cred_b64 = base64.urlsafe_b64encode(b"cred-xyz").rstrip(b"=").decode()
    assert body["credential_id"] == cred_b64

    store = env.db.store
    assert f"tpm_keygen_challenge:{SETUP_ID}" not in store
    used_key = f"tpm_keygen_used:{SETUP_ID}:{CHALLENGE}"
    assert store[used_key] is True
    assert env.db.expires[used_key] > 300
    assert store["cert_pin:31337"]["key_storage_method"] == "tpm_webauthn"
    assert store["setup_verified_key:192.168.5.20"]["context"] == "first_boot_setup_tpm"
    assert "device_auth_pending:31337" not in store
    verification = store[f"cert_verification:{body['verification_token']}"]
    assert verification["credential_id_b64url"] == cred_b64
    pin = store["cert_pin:31337"]
    proof = store["setup_verified_key:192.168.5.20"]
    assert store[f"cert_pin:device:{body['device_uuid']}"] == pin
    for record in (pin, proof, verification):
        assert record["device_uuid"] == body["device_uuid"]
        assert (
            record["user_uuid"]
            == env.factory.create_admin_user.await_args.kwargs["user_uuid"]
        )
        assert record["username"] == "Chief"
    assert verification["cert_serial"] == str(pin["certificate_serial"])
    assert verification["public_key_pem"] == pin["public_key_pem"]
    saved_creds = env.save.await_args.args[1]
    assert saved_creds[0].credential_id == cred_b64
    env.pins.cleanup.assert_awaited_once_with(SETUP_ID)
    env.fingerprinting.device_fingerprint_manager.register_fingerprint.assert_awaited_once()
    assert env.audit.log_security_event.await_args.kwargs["event_type"] == (
        "admin_certificate_generated"
    )


@pytest.mark.asyncio
async def test_generate_rejects_bad_attestation(env):
    response = await tr.tpm_keygen_generate(_body("A" * 60), make_request())
    assert response.status_code == 400
    assert "Invalid attestation" in response.body.decode()
    assert env.audit.log_security_event.await_args.kwargs["event_type"] == (
        "webauthn_attestation_rejected"
    )


@pytest.mark.asyncio
async def test_generate_early_rejections(env):
    env.db.store[f"tpm_keygen_challenge:{SETUP_ID}"] = {"challenge": "other"}
    response = await tr.tpm_keygen_generate(_body(), make_request())
    assert "Challenge mismatch" in response.body.decode()

    del env.db.store[f"tpm_keygen_challenge:{SETUP_ID}"]
    response = await tr.tpm_keygen_generate(_body(), make_request())
    assert "Challenge expired" in response.body.decode()

    env.validator.validate_for_certificate.return_value = SessionValidationResult(
        is_valid=False, error_message="bad"
    )
    assert (await tr.tpm_keygen_generate(_body(), make_request())).status_code == 400
    env.ap.is_admin_configured.return_value = True
    assert (await tr.tpm_keygen_generate(_body(), make_request())).status_code == 403
    env.ca.ensure_ca_infrastructure.assert_not_awaited()
    env.factory.create_admin_user.assert_not_awaited()
    assert not any(key.startswith("tpm_keygen_used:") for key in env.db.store)


@pytest.mark.asyncio
async def test_generate_ca_and_signing_failures(env):
    env.ca.ensure_ca_infrastructure.return_value = {"success": False, "errors": ["x"]}
    assert (await tr.tpm_keygen_generate(_body(), make_request())).status_code == 500

    renewed_body = _renewed_body(env)
    env.ca.ensure_ca_infrastructure.return_value = {"success": True}
    env.ca.intermediate_ca_cert = env.tmp / "missing.crt"
    response = await tr.tpm_keygen_generate(renewed_body, make_request())
    assert "Failed to generate certificate" in response.body.decode()


@pytest.mark.asyncio
async def test_generate_user_and_proof_failures(env):
    env.factory.create_admin_user.return_value = UserCreationResult(
        success=False, error_message="exists"
    )
    response = await tr.tpm_keygen_generate(_body(), make_request())
    assert "Failed to create admin user" in response.body.decode()

    env.factory.create_admin_user.return_value = UserCreationResult(success=True)
    renewed_body = _renewed_body(env)
    original_set = env.db.set

    async def _set(key, value, expire=None, **kw):
        if key.startswith("setup_verified_key:"):
            raise RuntimeError("redis full")
        return await original_set(key, value, expire=expire)

    env.db.set = _set
    response = await tr.tpm_keygen_generate(renewed_body, make_request())
    assert "Failed to record setup verification" in response.body.decode()


@pytest.mark.asyncio
async def test_generate_tolerates_side_failures(env, monkeypatch):
    from api.startup import first_boot

    env.db.users["Chief"] = {"uuid": "existing-user-uuid", "username": "Chief"}
    env.save.side_effect = RuntimeError("credential store down")

    def _marker():
        raise OSError("EPERM")

    monkeypatch.setattr(first_boot, "mark_first_boot_complete", _marker)
    env.zones.assign_admin_device.return_value = ZoneAssignmentResult(success=False)
    env.fingerprinting.device_fingerprint_manager.register_fingerprint.side_effect = (
        RuntimeError("fp")
    )
    data = _body(
        device_fingerprint={"ua_family": "Edge", "display_class": "unknown"},
        key_storage_method="secure_enclave_webauthn",
    )
    response = await tr.tpm_keygen_generate(data, make_request())
    assert response.status_code == 200
    assert env.db.store["cert_pin:31337"]["user_uuid"] == "existing-user-uuid"
    assert env.db.store["device_auth_pending:31337"]["status"] == "pending"


@pytest.mark.asyncio
async def test_generate_without_credential_id(env, monkeypatch):
    monkeypatch.setattr(
        tr, "parse_credential_id", MagicMock(side_effect=ValueError("no id"))
    )
    response = await tr.tpm_keygen_generate(
        _body(device_fingerprint=None), make_request()
    )
    body = json_body(response)
    assert body["credential_id"] is None
    env.save.assert_not_awaited()


@pytest.mark.asyncio
async def test_generate_unexpected_error_is_500(env):
    env.db.get_user_safe = AsyncMock(side_effect=RuntimeError("db"))
    response = await tr.tpm_keygen_generate(_body(), make_request())
    assert response.status_code == 500


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes,rp_id,flags",
    [
        ({"challenge": CHALLENGE + "-old"}, "gadnet.lan", 0x45),
        ({"type": "webauthn.get"}, "gadnet.lan", 0x45),
        ({"origin": "https://attacker.invalid"}, "gadnet.lan", 0x45),
        ({"crossOrigin": True}, "gadnet.lan", 0x45),
        ({"challenge": None}, "gadnet.lan", 0x45),
        ({}, "attacker.invalid", 0x45),
        ({}, "gadnet.lan", 0x44),
        ({}, "gadnet.lan", 0x41),
        ({}, "gadnet.lan", 0x55),
    ],
)
async def test_signed_attestation_requires_fresh_ceremony(
    env, changes, rp_id, flags, monkeypatch
):
    from api.core.config import get_config

    monkeypatch.setattr(
        get_config().security, "WEBAUTHN_REQUIRE_USER_VERIFICATION", True
    )
    monkeypatch.setattr(
        get_config().security, "WEBAUTHN_ALLOW_CROSS_ORIGIN_IFRAME", False
    )
    client_data = _client_data(**changes)
    attestation, _ = _signed_attestation(client_data, rp_id=rp_id, flags=flags)

    response = await tr.tpm_keygen_generate(
        _body(attestation, client_data_json=client_data), make_request()
    )

    assert response.status_code == 400
    env.ca.ensure_ca_infrastructure.assert_not_awaited()
    env.factory.create_admin_user.assert_not_awaited()
    env.save.assert_not_awaited()


@pytest.mark.asyncio
async def test_signed_current_ceremony_is_accepted(env):
    parsed = json.loads(base64.urlsafe_b64decode(CLIENT_DATA + "=="))
    raw = json.dumps(parsed, indent=2).encode() + b"\n"
    client_data = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    attestation, numbers = _signed_attestation(client_data)

    response = await tr.tpm_keygen_generate(
        _body(attestation, client_data_json=client_data), make_request()
    )

    assert response.status_code == 200, json_body(response)
    leaf = x509.load_pem_x509_certificate(
        json_body(response)["certificate_pem"].encode()
    )
    assert leaf.public_key().public_numbers() == numbers


@pytest.mark.asyncio
async def test_concurrent_generate_consumes_challenge_once(env):
    original_get = env.db.get
    both_read = asyncio.Event()
    readers = 0

    async def snapshot_get(key, *args, **kwargs):
        nonlocal readers
        value = await original_get(key, *args, **kwargs)
        if key == f"tpm_keygen_challenge:{SETUP_ID}":
            readers += 1
            if readers == 2:
                both_read.set()
            await both_read.wait()
        return value

    env.db.get = snapshot_get
    responses = await asyncio.wait_for(
        asyncio.gather(
            *(tr.tpm_keygen_generate(_body(), make_request()) for _ in range(2))
        ),
        timeout=5,
    )

    assert sorted(response.status_code for response in responses) == [200, 400]
    env.ca.ensure_ca_infrastructure.assert_awaited_once()
    env.save.assert_awaited_once()


@pytest.mark.asyncio
async def test_refused_challenge_claim_never_reaches_ca(env):
    env.db.set_nx = AsyncMock(return_value=False)

    response = await tr.tpm_keygen_generate(_body(), make_request())

    assert response.status_code == 400
    env.ca.ensure_ca_infrastructure.assert_not_awaited()
    env.factory.create_admin_user.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
async def test_challenge_issuance_requires_confirmed_storage(env, stored):
    env.db.set = AsyncMock(return_value=stored)
    body = tr.TpmKeygenChallengeRequest(setup_id=SETUP_ID, session_token=TOKEN)

    response = await tr.tpm_keygen_challenge(body, make_request())

    assert response.status_code == 500
    assert "challenge" not in json_body(response)


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [False, None])
@pytest.mark.parametrize(
    "prefix",
    [
        "device_uuid:",
        "webauthn_credential:",
        "cert_pin:31337",
        "cert_pin:device:",
        "setup_verified_key:",
        "device_auth_pending:",
        "cert_verification:",
    ],
)
async def test_generate_stops_on_refused_required_write(env, prefix, stored):
    original_set = env.db.set
    writes = []

    async def refused_set(key, value, *args, **kwargs):
        writes.append(key)
        if key.startswith(prefix):
            return stored
        return await original_set(key, value, *args, **kwargs)

    env.db.set = refused_set
    response = await tr.tpm_keygen_generate(_body(), make_request())

    assert response.status_code == 500
    assert writes[-1].startswith(prefix)
    assert "certificate_pem" not in json_body(response)
    env.audit.log_security_event.assert_not_awaited()
    if prefix in {
        "device_uuid:",
        "webauthn_credential:",
        "cert_pin:31337",
        "cert_pin:device:",
    }:
        env.factory.create_admin_user.assert_not_awaited()
    if prefix != "cert_verification:":
        env.zones.assign_admin_device.assert_not_awaited()
        env.pins.cleanup.assert_not_awaited()
