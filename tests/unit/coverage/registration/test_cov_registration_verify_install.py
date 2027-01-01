from __future__ import annotations

import base64
import hashlib
import shutil
import tempfile
from pathlib import Path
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
    shared_rsa_key,
    with_peer_cert,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding

from api.auth.services.pin_validator import PINValidationResult
from api.registration.certificate import tls_probe
from api.registration.certificate import verification_routes as vr
from api.registration.certificate.schemas import VerifyInstallationRequest

TOKEN = "t" * 40
CHALLENGE = "challenge-for-install-1234"
DEVICE = "dev-0001"


def _pub_pem(key) -> str:
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )


def _rsa_signature(challenge=CHALLENGE) -> str:
    sig = shared_rsa_key().sign(challenge.encode(), padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


@pytest.fixture
def env(monkeypatch):
    from api.auth import tokens
    from api.certificates import internal_ca
    from api.certificates.network import ip_binding
    from api.network import setup_ap_manager

    issuer = SimpleNamespace(
        get_certificate_by_serial=AsyncMock(return_value={"status": "active"})
    )
    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", lambda: issuer)
    fake = install_db(
        monkeypatch,
        FakeDb(
            users={
                "chief": {
                    "uuid": "u-1",
                    "username": "chief",
                    "full_name": "Chief",
                    "email": "chief@example.com",
                    "hashed_password": "x",
                    "roles": ["admin"],
                    "is_active": True,
                }
            }
        ),
    )
    audit = audit_mock()
    monkeypatch.setattr(vr, "audit_logger", audit)
    pins = SimpleNamespace(
        validate_certificate_pin=AsyncMock(
            return_value=PINValidationResult(is_valid=True, username="chief")
        ),
        get_pin_status=AsyncMock(return_value={"configured": False}),
    )
    monkeypatch.setattr(vr, "pin_validator", pins)
    mgr = ip_binding.cert_ip_binding_manager

    async def owned_binding(identifier, **kwargs):
        return await mgr.get_binding(identifier)

    monkeypatch.setattr(mgr, "get_owned_binding", AsyncMock(side_effect=owned_binding))
    monkeypatch.setattr(mgr, "get_binding", AsyncMock(return_value=None))
    monkeypatch.setattr(mgr, "bind", AsyncMock(return_value=True))
    monkeypatch.setattr(mgr, "mark_2fa_verified", AsyncMock(return_value=True))
    monkeypatch.setattr(
        setup_ap_manager, "is_client_on_setup_ap", lambda ip: ip.startswith("10.")
    )
    monkeypatch.setattr(
        tokens.token_manager,
        "create_tokens",
        AsyncMock(
            return_value=SimpleNamespace(
                access_token="acc", refresh_token="ref", expires_in=900
            )
        ),
    )
    vlan = AsyncMock(return_value={"zone": "x"})
    monkeypatch.setattr(vr, "handle_vlan_transition", vlan)
    monkeypatch.setattr(
        vr, "build_admin_migration_descriptor", AsyncMock(return_value={"pending": 1})
    )
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: True)
    return SimpleNamespace(
        db=fake,
        audit=audit,
        pins=pins,
        binding=mgr,
        vlan=vlan,
        tokens=tokens,
        issuer=issuer,
    )


def _record(**kw):
    data = {
        "cert_serial": "4242",
        "device_uuid": DEVICE,
        "username": "chief",
        "user_uuid": "u-1",
        "context": "first_boot_setup",
        "verified": False,
        "public_key_pem": _pub_pem(shared_rsa_key()),
    }
    data.update(kw)
    return data


def _body(**kw):
    data = {
        "device_uuid": DEVICE,
        "verification_token": TOKEN,
        "challenge": CHALLENGE,
        "cert_pin": "1234",
        "signature": _rsa_signature(),
    }
    data.update(kw)
    return VerifyInstallationRequest(**data)


async def _call(env, body=None, ip="192.168.5.20", request=None):
    from http.cookies import SimpleCookie

    from starlette.requests import Request

    from api.registration.certificate.schemas import InstallationChallengeRequest

    body = body or _body()
    request = request or make_request(ip=ip)
    record = env.db.store.get(f"cert_verification:{body.verification_token}")
    if (
        record
        and record.get("device_uuid") == body.device_uuid
        and record.get("key_storage_method", "software") == "software"
        and body.challenge == CHALLENGE
    ):
        issued = await vr.get_installation_challenge(
            request,
            InstallationChallengeRequest(
                device_uuid=body.device_uuid, verification_token=body.verification_token
            ),
        )
        if issued.status_code == 200:
            challenge = json_body(issued)["challenge"]
            updates = {"challenge": challenge}
            if body.signature == _rsa_signature():
                updates["signature"] = _rsa_signature(challenge)
            body = body.model_copy(update=updates)
            cookies = SimpleCookie()
            cookies.load(issued.headers["set-cookie"])
            merged = {
                **request.cookies,
                **{key: value.value for key, value in cookies.items()},
            }
            headers = [
                (key, value)
                for key, value in request.scope["headers"]
                if key.lower() != b"cookie"
            ]
            headers.append(
                (
                    b"cookie",
                    "; ".join(
                        f"{key}={value}" for key, value in merged.items()
                    ).encode(),
                )
            )
            request = Request({**request.scope, "headers": headers})
    return await vr.verify_certificate_installation(request, body)


@pytest.mark.asyncio
async def test_first_boot_software_install_verified(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    response = await _call(env)
    body = json_body(response)
    assert response.status_code == 200
    assert body["access_token"] == "acc" and body["expires_in"] == 900
    assert body["vlan_transition"] == {"pending": 1}
    assert body["keystore_reason"] == "waived"
    record = env.db.store[f"cert_verification:{TOKEN}"]
    assert record["verified"] is True and record["verified_ip"] == "192.168.5.20"
    assert env.db.store[f"cert_pin:{DEVICE}"]["installation_verified"] is True
    assert env.db.store["setup_verified_key:192.168.5.20"]["username"] == "chief"
    bind = env.binding.bind.await_args.kwargs
    assert (bind["zone"], bind["certificate_serial"], bind["duration_hours"]) == (
        "admin",
        "4242",
        8,
    )
    env.binding.mark_2fa_verified.assert_awaited_once_with(
        DEVICE, "pin", expected_username="chief", expected_user_uuid="u-1"
    )
    assert response.background.kwargs["is_on_setup_ap"] is False
    assert response.background.kwargs["cert_serial"] == "4242"
    assert "gadnet_access_token=acc" in response.headers["set-cookie"]


@pytest.mark.asyncio
async def test_invalid_token_and_already_verified(env):
    response = await _call(env)
    assert json_body(response)["error"] == "invalid_token"
    assert env.audit.log_security_event.await_args.kwargs["details"]["reason"] == (
        "invalid_token"
    )

    env.db.store[f"cert_verification:{TOKEN}"] = _record(
        verified=True, verified_at="2026-10-13T00:00:00"
    )
    body = json_body(await _call(env))
    assert body["already_verified"] is True
    assert body["verified_at"] == "2026-10-13T00:00:00"


@pytest.mark.asyncio
async def test_device_mismatch_and_missing_key(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record(device_uuid="other")
    assert json_body(await _call(env))["error"] == "device_uuid_mismatch"

    env.db.store[f"cert_verification:{TOKEN}"] = _record(public_key_pem=None)
    assert json_body(await _call(env))["error"] == "missing_public_key"

    env.db.store[f"cert_pin:device:{DEVICE}"] = {
        "public_key_pem": _pub_pem(shared_rsa_key())
    }
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    assert (await _call(env)).status_code == 200


@pytest.mark.asyncio
async def test_signature_failures(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    assert json_body(await _call(env, _body(signature=None)))["error"] == (
        "missing_signature"
    )
    bad = _body(signature=_rsa_signature("different-challenge-xyz"))
    assert json_body(await _call(env, bad))["error"] == "invalid_signature"
    env.db.store[f"cert_verification:{TOKEN}"] = _record(public_key_pem="not a pem")
    assert json_body(await _call(env))["error"] == "signature_error"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "result,status",
    [
        (PINValidationResult(is_valid=False, is_locked=True), 429),
        (PINValidationResult(is_valid=False, is_revoked=True), 403),
        (PINValidationResult(is_valid=False), 400),
    ],
)
async def test_pin_failures(env, result, status):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.pins.validate_certificate_pin.return_value = result
    response = await _call(env)
    assert response.status_code == status
    assert json_body(response)["error"] == "pin_verification_failed"


@pytest.mark.asyncio
async def test_pin_required_or_not_configured(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.pins.get_pin_status.return_value = {"configured": True}
    assert json_body(await _call(env, _body(cert_pin=None)))["error"] == "pin_required"
    env.pins.get_pin_status.return_value = None
    assert json_body(await _call(env, _body(cert_pin=None)))["error"] == (
        "pin_not_configured"
    )


@pytest.mark.asyncio
async def test_revoked_certificate_refused(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.store["cert_revoked:4242"] = {"reason": "x"}
    assert json_body(await _call(env))["error"] == "certificate_revoked"


@pytest.mark.asyncio
async def test_non_first_boot_uses_existing_zone(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record(context="relogin")
    env.binding.get_binding.return_value = SimpleNamespace(
        zone="trusted", device_uuid=None, certificate_serial="4242"
    )
    response = await _call(env)
    body = json_body(response)
    assert "access_token" not in body
    assert body["vlan_transition"] == {"zone": "x"}
    assert env.binding.bind.await_args.kwargs["zone"] == "trusted"
    env.binding.mark_2fa_verified.assert_not_awaited()
    assert response.background is None

    env.binding.get_binding.return_value = None
    env.db.store[f"cert_verification:{TOKEN}"]["verified"] = False
    await _call(env)
    assert env.binding.bind.await_args.kwargs["zone"] == "setup_ap"


@pytest.mark.asyncio
async def test_optional_certificate_metadata_failure_is_tolerated(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.fail_get.add(f"cert_pin:{DEVICE}")
    response = await _call(env, ip="10.5.5.5")
    assert response.status_code == 200
    assert response.background.kwargs["is_on_setup_ap"] is True


@pytest.mark.asyncio
async def test_token_creation_failure_is_500(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.tokens.token_manager.create_tokens.side_effect = RuntimeError("signing")
    response = await _call(env)
    assert response.status_code == 500
    assert json_body(response)["error"] == "token_creation_failed"


@pytest.mark.asyncio
async def test_unexpected_error_is_500(env):
    env.db.fail_get.add(f"cert_verification:{TOKEN}")
    assert (await _call(env)).status_code == 500


@pytest.mark.asyncio
async def test_tpm_path_verifies_assertion_without_pin(env, installation_ceremony):
    body, request = await installation_ceremony.build()
    response = await _call(env, body, request=request)
    assert response.status_code == 200
    assert json_body(response)["keystore_reason"] == "not_applicable"
    tampered = body.model_copy(update={"webauthn_signature": _b64url(b"invalid")})
    assert (
        json_body(await _call(env, tampered, request=request))["error"]
        == "invalid_signature"
    )
    env.db.store[f"cert_verification:{TOKEN}"]["public_key_pem"] = "garbage"
    assert (
        json_body(await _call(env, body, request=request))["error"] == "signature_error"
    )
    assert (
        json_body(await _call(env, _body(cert_pin=None, signature=None)))["error"]
        == "missing_webauthn_data"
    )


@pytest.mark.asyncio
async def test_tpm_first_boot_skips_signature_check(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record(
        key_storage_method="secure_enclave_webauthn",
        context="first_boot_setup_mobile",
    )
    response = await _call(env, _body(cert_pin=None, signature=None))
    assert response.status_code == 200
    env.issuer.get_certificate_by_serial.assert_awaited_once_with(4242, strict=True)
    env.binding.mark_2fa_verified.assert_awaited_once_with(
        DEVICE, "passkey", expected_username="chief", expected_user_uuid="u-1"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("context", ["first_boot_setup_tpm", "first_boot_setup_mobile"])
@pytest.mark.parametrize("revoked", [False, True])
async def test_passkey_only_installation_does_not_query_issuer(env, context, revoked):
    record = _record(key_storage_method="tpm_webauthn", context=context)
    del record["cert_serial"]
    env.db.store[f"cert_verification:{TOKEN}"] = record
    if revoked:
        env.db.store[f"cert_revoked:{DEVICE}"] = True

    response = await _call(env, _body(cert_pin=None, signature=None))

    assert response.status_code == (400 if revoked else 200)
    if revoked:
        env.binding.bind.assert_not_awaited()
    env.issuer.get_certificate_by_serial.assert_not_awaited()


@pytest.fixture
def proof_env(env, monkeypatch):
    monkeypatch.setattr(tls_probe, "keystore_proof_waived", lambda: False)

    async def verify_peer_cert_for(pem, serial, username):
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            return False, "invalid_certificate"
        common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        matches_user = bool(common_names and common_names[0].value == username)
        return (
            (True, "verified")
            if str(cert.serial_number) == serial and matches_user
            else (False, "certificate_mismatch")
        )

    monkeypatch.setattr(
        "api.certificates.tls_peer.verify_peer_cert_for", verify_peer_cert_for
    )
    return env


def _probe(token, pem, presented=True, attestation=None):
    return {
        "presented": presented,
        "cert_pem": pem,
        "attestation": attestation or tls_probe.attest(token, pem),
    }


@pytest.mark.asyncio
async def test_keystore_proof_reasons(proof_env):
    env = proof_env
    pem, cert, _ = self_signed_cert("chief")
    serial = str(cert.serial_number)
    data = {"cert_serial": serial, "username": "chief"}
    request = make_request()

    ok, reason, err = await vr._evaluate_keystore_proof(request, _body(), data, False)
    assert (ok, reason, err) == (False, "probe_missing", None)

    forged = _body(tls_probe=_probe(TOKEN, pem, attestation="0" * 64))
    ok, reason, err = await vr._evaluate_keystore_proof(request, forged, data, False)
    assert reason == "probe_attestation_invalid" and err.status_code == 400

    absent = _body(tls_probe=_probe(TOKEN, None, presented=False))
    ok, reason, _ = await vr._evaluate_keystore_proof(request, absent, data, False)
    assert (ok, reason) == (False, "certificate_not_installed")

    other_pem, _, _ = self_signed_cert("other")
    mismatch = _body(tls_probe=_probe(TOKEN, other_pem))
    ok, reason, _ = await vr._evaluate_keystore_proof(request, mismatch, data, False)
    assert (ok, reason) == (False, "certificate_mismatch")

    good = _body(tls_probe=_probe(TOKEN, pem))
    ok, reason, _ = await vr._evaluate_keystore_proof(request, good, data, False)
    assert (ok, reason) == (True, "verified")
    assert env.db.store[tls_probe.keystore_verified_key(serial)]["client_ip"] == (
        "192.168.5.20"
    )

    ok, reason, _ = await vr._evaluate_keystore_proof(request, _body(), data, False)
    assert (ok, reason) == (True, "already_verified")


@pytest.mark.asyncio
async def test_keystore_proof_from_own_handshake(proof_env):
    env = proof_env
    pem, cert, _ = self_signed_cert("chief")
    serial = str(cert.serial_number)
    env.db.store[tls_probe.KEYSTORE_PENDING_KEY] = {"serial": serial}
    request = with_peer_cert(make_request(), cert)
    ok, reason, _ = await vr._evaluate_keystore_proof(
        request, _body(), {"cert_serial": serial, "username": "chief"}, False
    )
    assert (ok, reason) == (True, "verified")
    assert tls_probe.KEYSTORE_PENDING_KEY not in env.db.store
    assert env.audit.log_security_event.await_args.kwargs["details"]["source"] == (
        "main_listener"
    )


@pytest.mark.asyncio
async def test_verify_installation_forged_probe_is_400(proof_env):
    env = proof_env
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    pem, _, _ = self_signed_cert("chief")
    response = await _call(
        env, _body(tls_probe=_probe(TOKEN, pem, attestation="1" * 64))
    )
    assert response.status_code == 400
    assert json_body(response)["error"] == "probe_attestation_invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize("verified", [False, True])
@pytest.mark.parametrize("unavailable", [False, True])
@pytest.mark.parametrize("ip", ["192.168.5.20", "10.5.5.5"])
async def test_revocation_gate_precedes_proof_and_all_installation_effects(
    env, monkeypatch, verified, unavailable, ip
):
    record = _record(verified=verified)
    env.db.store[f"cert_verification:{TOKEN}"] = record.copy()
    if unavailable:
        env.db.fail_get.add("cert_revoked:4242")
    else:
        env.db.store["cert_revoked:4242"] = {"reason": "withdrawn"}
    proof = AsyncMock(return_value=(True, "verified", None))
    monkeypatch.setattr(vr, "_evaluate_keystore_proof", proof)
    mint = AsyncMock()
    monkeypatch.setattr(vr, "create_2fa_complete_response", mint)
    response = await _call(env, ip=ip)
    assert response.status_code == (503 if unavailable else 400)
    assert json_body(response)["error"] == (
        "revocation_check_unavailable" if unavailable else "certificate_revoked"
    )
    assert env.db.store[f"cert_verification:{TOKEN}"] == record
    assert f"setup_verified_key:{ip}" not in env.db.store
    proof.assert_not_awaited()
    mint.assert_not_awaited()
    env.binding.bind.assert_not_awaited()
    env.binding.mark_2fa_verified.assert_not_awaited()
    assert response.background is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "row",
    [None, {}, {"status": "revoked"}, {"status": "expired"}, {"status": "unknown"}],
)
async def test_issuer_must_confirm_active_certificate_even_without_deny_marker(
    env, row
):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.issuer.get_certificate_by_serial.return_value = row
    response = await _call(env)
    assert response.status_code != 200
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False
    env.binding.bind.assert_not_awaited()


@pytest.mark.asyncio
async def test_issuer_failure_preserves_token_for_retry(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.issuer.get_certificate_by_serial.side_effect = OSError("ledger unavailable")
    response = await _call(env)
    assert response.status_code == 503
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False
    env.binding.bind.assert_not_awaited()
    env.issuer.get_certificate_by_serial.side_effect = None
    response = await _call(env)
    assert response.status_code == 200
    env.issuer.get_certificate_by_serial.assert_awaited_with(4242, strict=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("ledger_state", ["active", "revoked", "missing", "corrupt"])
async def test_installation_reads_real_issuer_ledger(
    env, monkeypatch, tmp_path, ledger_state
):
    import json

    from api.certificates import internal_ca

    reader = object.__new__(internal_ca.InternalCAManager)
    reader.cert_db = tmp_path / "certificates.json"
    if ledger_state == "corrupt":
        reader.cert_db.write_text("{invalid", encoding="utf-8")
    else:
        rows = {} if ledger_state == "missing" else {"4242": {"status": ledger_state}}
        reader.cert_db.write_text(json.dumps({"certificates": rows}), encoding="utf-8")
    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", lambda: reader)
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    response = await _call(env)
    if ledger_state == "active":
        assert response.status_code == 200
        env.binding.bind.assert_awaited_once()
    else:
        assert response.status_code == (400 if ledger_state == "revoked" else 503)
        assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False
        env.binding.bind.assert_not_awaited()
        assert "setup_verified_key:192.168.5.20" not in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        "binding_error",
        "binding_false",
        "factor_false",
        "token_error",
        "commit_false",
        "commit_error",
    ],
)
async def test_failed_installation_can_complete_on_retry(env, monkeypatch, failure):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    original_set = env.db.set
    if failure == "binding_error":
        env.binding.bind.side_effect = RuntimeError("binding unavailable")
    elif failure == "binding_false":
        env.binding.bind.return_value = None
    elif failure == "factor_false":
        env.binding.mark_2fa_verified.return_value = False
    elif failure == "token_error":
        env.tokens.token_manager.create_tokens.side_effect = RuntimeError(
            "session unavailable"
        )
    else:

        async def failing_set(key, value, **kwargs):
            if key == f"cert_verification:{TOKEN}":
                if failure == "commit_error":
                    raise OSError("storage unavailable")
                return False
            return await original_set(key, value, **kwargs)

        monkeypatch.setattr(env.db, "set", failing_set)
    failed = await _call(env)
    assert failed.status_code >= 500
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False
    assert "set-cookie" not in failed.headers
    assert failed.background is None
    assert "setup_verified_key:192.168.5.20" not in env.db.store
    successes = [
        call
        for call in env.audit.log_security_event.await_args_list
        if call.kwargs["event_type"] == "certificate_installation_verified"
    ]
    assert successes == []
    env.binding.bind.side_effect = None
    env.binding.bind.return_value = True
    env.binding.mark_2fa_verified.return_value = True
    env.tokens.token_manager.create_tokens.side_effect = None
    monkeypatch.setattr(env.db, "set", original_set)
    response = await _call(env)
    assert response.status_code == 200
    assert json_body(response)["access_token"] == "acc"
    assert "gadnet_access_token=acc" in response.headers["set-cookie"]
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is True
    assert response.background is not None


@pytest.mark.asyncio
async def test_completed_installation_retry_restores_cookie(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    first = await _call(env)
    verified_at = json_body(first)["verified_at"]
    response = await _call(env)
    body = json_body(response)
    assert body["already_verified"] is True
    assert body["verified_at"] == verified_at
    assert "gadnet_access_token=acc" in response.headers["set-cookie"]
    assert env.pins.validate_certificate_pin.await_count == 2
    assert env.tokens.token_manager.create_tokens.await_count == 2
    assert response.background is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", ["device", "signature", "pin"])
async def test_completed_installation_retry_requires_proof_again(env, invalid):
    env.db.store[f"cert_verification:{TOKEN}"] = _record(verified=True)
    if invalid == "device":
        body = _body(device_uuid="different-device")
    elif invalid == "signature":
        body = _body(signature=base64.b64encode(b"invalid").decode())
    else:
        body = _body()
        env.pins.validate_certificate_pin.return_value = PINValidationResult(
            is_valid=False
        )
    response = await _call(env, body)
    assert response.status_code == 400
    env.binding.bind.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_completion_audit_failure_keeps_confirmed_response(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.audit.log_security_event.side_effect = RuntimeError("audit sink unavailable")
    response = await _call(env)
    assert response.status_code == 200
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is True
    assert "gadnet_access_token=acc" in response.headers["set-cookie"]
    assert response.background is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [{"configured": False}, {"username": "chief"}])
async def test_software_installation_without_pin_configuration_is_refused(env, status):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.pins.get_pin_status.return_value = status
    response = await _call(env, _body(cert_pin=None))
    assert response.status_code == 400
    assert json_body(response)["error"] == "pin_not_configured"
    env.binding.bind.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False


@pytest.mark.asyncio
async def test_device_mismatch_precedes_keystore_proof(env, monkeypatch):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    proof = AsyncMock(return_value=(True, "verified", None))
    monkeypatch.setattr(vr, "_evaluate_keystore_proof", proof)
    response = await _call(env, _body(device_uuid="different-device"))
    assert json_body(response)["error"] == "device_uuid_mismatch"
    proof.assert_not_awaited()
    env.binding.bind.assert_not_awaited()


@pytest.fixture
def installation_ceremony(env, monkeypatch):
    import importlib
    import json
    from datetime import UTC, datetime, timedelta
    from http.cookies import SimpleCookie

    from api.auth import webauthn
    from api.auth.models import WebAuthnCredential
    from api.auth.services.session_validator import SessionValidationResult
    from api.auth.webauthn.manager import WebAuthnManager
    from api.auth.webauthn.utils import CEREMONY_COOKIE_NAME
    from api.core.config import get_config
    from api.registration.certificate.schemas import AssertionOptionsRequest

    key = ec.generate_private_key(ec.SECP256R1())
    credential_id = _b64url(b"installation-credential")
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    credential = WebAuthnCredential(
        credential_id=credential_id,
        public_key=base64.b64encode(der).decode(),
        algorithm=-7,
        user_id="chief",
        sign_count=0,
    )
    env.db.store[f"webauthn_credential:{credential_id}"] = credential.model_dump(
        mode="json"
    )
    env.db.store["user_webauthn_creds:11111111-2222-3333-4444-555555555555"] = [
        {"credential_id": credential_id}
    ]
    env.db.users["chief"] = {
        "uuid": "11111111-2222-3333-4444-555555555555",
        "username": "chief",
        "full_name": "Chief Admin",
        "email": "chief@example.test",
        "hashed_password": "x" * 32,
        "roles": ["admin"],
        "is_active": True,
    }
    env.db.store[f"cert_verification:{TOKEN}"] = _record(
        key_storage_method="tpm_webauthn",
        context="relogin",
        user_uuid=env.db.users["chief"]["uuid"],
        public_key_pem=_pub_pem(key),
        credential_id_b64url=credential_id,
    )
    manager = WebAuthnManager()
    manager.rp_id = "gadnet.lan"
    monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock(return_value=True))
    monkeypatch.setattr(
        manager, "_get_user_credentials", AsyncMock(return_value=[credential])
    )
    monkeypatch.setattr(manager, "_persist_authenticated_credential", AsyncMock())
    monkeypatch.setattr(webauthn, "WebAuthnManager", lambda: manager)
    monkeypatch.setattr(
        get_config().security,
        "WEBAUTHN_ALLOWED_ORIGINS",
        ["https://setup.gadnet.lan:8443"],
    )
    sessions = importlib.import_module("api.auth.services.session_validator")
    monkeypatch.setattr(
        sessions.session_validator,
        "validate_for_webauthn",
        AsyncMock(return_value=SessionValidationResult(is_valid=True)),
    )
    setup_id = "S" * 24
    env.db.store[f"setup_challenge:{setup_id}"] = {"admin_username": "chief"}

    async def build(flaw=None):
        response = await vr.get_verify_assertion_options(
            make_request(),
            AssertionOptionsRequest(
                device_uuid=DEVICE, setup_id=setup_id, session_token="s" * 40
            ),
        )
        assert response.status_code == 200
        options = json_body(response)
        cookies = SimpleCookie()
        cookies.load(response.headers["set-cookie"])
        cookie = cookies[CEREMONY_COOKIE_NAME].value
        challenge = options["challenge"]
        client = {
            "type": "webauthn.get",
            "origin": "https://setup.gadnet.lan:8443",
            "challenge": challenge,
        }
        flags = 0x05
        rp_id = "gadnet.lan"
        if flaw == "origin":
            client["origin"] = "https://attacker.example"
        if flaw == "type":
            client["type"] = "webauthn.create"
        if flaw == "rp":
            rp_id = "attacker.example"
        if flaw == "up":
            flags = 0x04
        if flaw == "uv":
            flags = 0x01
        if flaw == "missing_challenge":
            del env.db.store[f"webauthn_challenge:chief:{challenge}"]
        if flaw == "expired_challenge":
            env.db.store[f"webauthn_challenge:chief:{challenge}"]["created_at"] = (
                datetime.now(UTC) - timedelta(days=1)
            ).isoformat()
        if flaw == "unbound_challenge":
            env.db.store[f"webauthn_challenge:chief:{challenge}"].pop("binding", None)
        if flaw == "owner":
            env.db.store[f"webauthn_credential:{credential_id}"][
                "user_id"
            ] = "someone-else"
        if flaw == "disabled":
            env.db.users["chief"]["is_active"] = False
        client_bytes = json.dumps(client).encode()
        auth = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([flags])
            + (1).to_bytes(4, "big")
        )
        signature = key.sign(
            auth + hashlib.sha256(client_bytes).digest(), ec.ECDSA(hashes.SHA256())
        )
        body = _body(
            cert_pin=None,
            signature=None,
            credential_id=(
                "different-credential" if flaw == "credential" else credential_id
            ),
            authenticator_data=_b64url(auth),
            client_data_json=_b64url(client_bytes),
            webauthn_signature=_b64url(signature),
        )
        request = make_request(
            cookies={CEREMONY_COOKIE_NAME: "foreign" if flaw == "cookie" else cookie}
        )
        if flaw == "missing_cookie":
            request = make_request()
        return body, request

    return SimpleNamespace(build=build, manager=manager, key=key)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "flaw",
    [
        "missing_challenge",
        "expired_challenge",
        "origin",
        "type",
        "rp",
        "up",
        "uv",
        "cookie",
        "missing_cookie",
        "owner",
        "disabled",
        "credential",
        "unbound_challenge",
    ],
)
async def test_installation_requires_complete_webauthn_ceremony(
    env, installation_ceremony, flaw
):
    body, request = await installation_ceremony.build(flaw)
    response = await _call(env, body, request=request)
    assert response.status_code == 400
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False
    env.binding.bind.assert_not_awaited()


@pytest.mark.asyncio
async def test_installation_assertion_is_not_replayable(env, installation_ceremony):
    body, request = await installation_ceremony.build()
    response = await _call(env, body, request=request)
    assert response.status_code == 200
    env.binding.bind.reset_mock()
    response = await _call(env, body, request=request)
    assert response.status_code == 400
    env.binding.bind.assert_not_awaited()


@pytest.mark.asyncio
async def test_foreign_cookie_does_not_consume_installation_challenge(
    env, installation_ceremony
):
    from api.auth.webauthn.utils import CEREMONY_COOKIE_NAME

    body, request = await installation_ceremony.build()
    foreign = make_request(cookies={CEREMONY_COOKIE_NAME: "foreign-browser"})
    assert (await _call(env, body, request=foreign)).status_code == 400
    assert (await _call(env, body, request=request)).status_code == 200


@pytest.mark.asyncio
async def test_hardware_retry_after_binding_failure_gets_new_ceremony(
    env, installation_ceremony
):
    body, request = await installation_ceremony.build()
    env.binding.bind.side_effect = RuntimeError("binding temporarily unavailable")
    assert (await _call(env, body, request=request)).status_code == 503
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False
    env.binding.bind.side_effect = None
    assert (await _call(env, body, request=request)).status_code == 400
    body, request = await installation_ceremony.build()
    assert (await _call(env, body, request=request)).status_code == 200


@pytest.mark.asyncio
async def test_installation_assertion_must_match_issued_certificate_key(
    env, installation_ceremony
):
    body, request = await installation_ceremony.build()
    other_key = ec.generate_private_key(ec.SECP256R1())
    env.db.store[f"cert_verification:{TOKEN}"]["public_key_pem"] = _pub_pem(other_key)
    assert (await _call(env, body, request=request)).status_code == 400
    installation_ceremony.manager._persist_authenticated_credential.assert_not_awaited()
    env.binding.bind.assert_not_awaited()


@pytest.mark.asyncio
async def test_software_signature_requires_server_challenge(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    response = await vr.verify_certificate_installation(make_request(), _body())
    assert response.status_code == 400
    assert json_body(response)["error"] == "invalid_challenge"
    env.binding.bind.assert_not_awaited()


@pytest.mark.parametrize("state", ["missing", "disabled", "mismatched"])
async def test_first_boot_session_refuses_unavailable_current_account(env, state):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    if state == "missing":
        env.db.users.pop("chief")
    elif state == "disabled":
        env.db.users["chief"]["is_active"] = False
    else:
        env.db.users["chief"]["username"] = "other"
    response = await _call(env)
    assert response.status_code == 401
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert "set-cookie" not in response.headers
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False


@pytest.mark.parametrize("state", ["missing", "disabled", "mismatched", "non_admin"])
async def test_installation_checks_account_before_binding_authority(env, state):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    if state == "missing":
        env.db.users.pop("chief")
    elif state == "disabled":
        env.db.users["chief"]["is_active"] = False
    elif state == "mismatched":
        env.db.users["chief"]["username"] = "other"
    else:
        env.db.users["chief"]["roles"] = ["user"]
    response = await _call(env)
    env.binding.bind.assert_not_awaited()
    env.binding.mark_2fa_verified.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    assert response.status_code in (401, 403)
    assert env.db.store[f"cert_verification:{TOKEN}"]["verified"] is False


@pytest.mark.parametrize("zone,status", [("user", 200), ("admin", 403)])
async def test_non_admin_installation_never_creates_admin_authority(env, zone, status):
    env.db.users["chief"]["roles"] = ["user"]
    env.db.store[f"cert_verification:{TOKEN}"] = _record(context="relogin")
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    env.binding.get_binding.return_value = SimpleNamespace(
        zone=zone, device_uuid=None, certificate_serial="4242"
    )
    response = await _call(env)
    assert response.status_code == status
    env.vlan.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()
    if status == 200:
        assert env.binding.bind.await_args.kwargs["zone"] == "user"
    else:
        env.binding.bind.assert_not_awaited()


async def test_installation_cannot_use_recreated_account_identity(env):
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    env.db.users["chief"]["uuid"] = "new-account"
    response = await _call(env)
    assert response.status_code == 401
    env.binding.bind.assert_not_awaited()
    env.tokens.token_manager.create_tokens.assert_not_awaited()


async def test_installation_holds_account_through_binding_and_session(
    env, monkeypatch, request
):
    import asyncio

    from api.auth.security_lock import account_lock

    lock_dir = tempfile.mkdtemp(prefix="gadnet-test-locks-", dir="/tmp")
    request.addfinalizer(lambda: shutil.rmtree(lock_dir, ignore_errors=True))
    monkeypatch.setattr(
        "api.auth.security_lock._lock_directory", lambda: Path(lock_dir)
    )
    env.db.store[f"cert_verification:{TOKEN}"] = _record()
    env.db.store[f"cert_pin:{DEVICE}"] = {"pin_hash": "h"}
    entered, release, mutated = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def bind(*args, **kwargs):
        entered.set()
        await release.wait()
        return True

    async def mutation():
        async with account_lock("chief"):
            env.db.users["chief"]["is_active"] = False
            mutated.set()

    env.binding.bind.side_effect = bind
    install, changer = asyncio.create_task(_call(env)), None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        changer = asyncio.create_task(mutation())
        await asyncio.sleep(0)
        waited = not mutated.is_set()
        release.set()
        assert (await asyncio.wait_for(install, 3)).status_code == 200
        await asyncio.wait_for(changer, 3)
        assert waited and mutated.is_set()
    finally:
        release.set()
        for task in (install, changer):
            if task is not None:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)
