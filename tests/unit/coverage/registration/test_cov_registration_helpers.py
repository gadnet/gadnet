from __future__ import annotations

import base64
import hashlib
import json
import plistlib
import struct
from threading import get_ident
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import cbor2
import pytest
from _cov_registration_helpers import (
    FakeDb,
    build_ca,
    install_db,
    make_custom_csr,
    make_request,
    self_signed_cert,
    shared_rsa_key,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi.responses import JSONResponse

from api.registration.certificate._helpers import csr_parser, token_utils
from api.registration.certificate._helpers import webauthn_attestation_parser as wap
from api.registration.certificate._helpers.certificate_signer import (
    resolve_admin_client_cert_validity_days,
    sign_client_certificate,
)

def test_validate_client_public_key_accepts_rsa_2048_and_p256():
    assert csr_parser.validate_client_public_key(shared_rsa_key().public_key()) is None
    p256 = ec.generate_private_key(ec.SECP256R1()).public_key()
    assert csr_parser.validate_client_public_key(p256) is None


def test_validate_client_public_key_rejects_small_rsa_and_foreign_curves():
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    assert "at least 2048" in csr_parser.validate_client_public_key(small.public_key())
    k1 = ec.generate_private_key(ec.SECP256K1()).public_key()
    assert (
        csr_parser.validate_client_public_key(k1) == "Unsupported EC curve: secp256k1"
    )
    ed = ed25519.Ed25519PrivateKey.generate().public_key()
    assert "Unsupported key type" in csr_parser.validate_client_public_key(ed)


def test_validate_client_public_key_rejects_oversized_rsa():
    big = MagicMock(spec=rsa.RSAPublicKey)
    big.key_size = 16384
    assert "exceeds maximum" in csr_parser.validate_client_public_key(big)


def test_validate_client_public_key_rejects_dsa():
    key = dsa.generate_private_key(key_size=1024).public_key()
    assert "Unsupported key type" in csr_parser.validate_client_public_key(key)


@pytest.mark.parametrize("pem", [False, True])
def test_parse_custom_csr_round_trip(pem):
    csr, key = make_custom_csr(shared_rsa_key(), subject="bob", pem=pem)
    public_key, subject, challenge, signature = csr_parser.parse_custom_csr(csr)
    assert subject == "bob"
    assert challenge.startswith("challenge-")
    assert public_key.public_numbers() == key.public_key().public_numbers()
    assert len(signature) == 256


def test_parse_custom_csr_wraps_non_value_errors():
    spki = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    payload = json.dumps(
        {
            "publicKey": base64.b64encode(spki).decode(),
            "subject": "a",
            "challenge": "c",
            "signature": "AA==",
        }
    )
    with pytest.raises(ValueError, match="Failed to parse CSR"):
        csr_parser.parse_custom_csr(payload)


def test_parse_custom_csr_rejects_bad_signature():
    csr, _ = make_custom_csr(shared_rsa_key(), bad_signature=True)
    with pytest.raises(ValueError, match="does not own private key"):
        csr_parser.parse_custom_csr(csr)


@pytest.mark.parametrize(
    "payload,message",
    [
        ("plain text", "PEM or JSON"),
        ("{not json", "Invalid JSON"),
        ('{"publicKey": "AA=="}', "Missing required field: subject"),
        (
            '{"publicKey": "AAAA", "subject": "a", "challenge": "c", "signature": "AA=="}',
            "Could not deserialize key data",
        ),
    ],
)
def test_parse_custom_csr_rejects_malformed(payload, message):
    with pytest.raises(ValueError, match=message):
        csr_parser.parse_custom_csr(payload)


def test_get_csrf_token_from_request_reads_host_cookie():
    request = make_request(cookies={"__Host-csrf_token": "tok123"})
    assert token_utils.get_csrf_token_from_request(request) == "tok123"
    assert token_utils.get_csrf_token_from_request(make_request()) == ""


@pytest.mark.asyncio
async def test_check_rate_limit_limited_and_allowed(monkeypatch):
    from api.infrastructure.middleware import rate_limiting

    limiter = AsyncMock()
    limiter.check_rate_limit = AsyncMock(
        return_value=(rate_limiting.RateLimitStatus.LIMITED, {"retry_after": 42})
    )
    monkeypatch.setattr(rate_limiting, "unified_rate_limiter", limiter)
    response = await token_utils.check_rate_limit(make_request(ip="10.0.0.9"), "qr")
    assert response.status_code == 429
    limiter.check_rate_limit.assert_awaited_once_with(
        identifier="qr:10.0.0.9", max_requests=10, window_seconds=60
    )

    limiter.check_rate_limit = AsyncMock(
        return_value=(rate_limiting.RateLimitStatus.ALLOWED, {})
    )
    assert await token_utils.check_rate_limit(make_request(), "qr") is None


@pytest.mark.asyncio
async def test_check_rate_limit_fallback_counts_in_db(monkeypatch):
    from api.infrastructure.middleware import rate_limiting

    limiter = AsyncMock()
    limiter.check_rate_limit = AsyncMock(side_effect=RuntimeError("redis down"))
    monkeypatch.setattr(rate_limiting, "unified_rate_limiter", limiter)
    fake = install_db(monkeypatch)
    monkeypatch.setattr(token_utils, "db", fake)
    request = make_request(ip="10.0.0.7")
    assert await token_utils.check_rate_limit(request, "p", max_requests=2) is None
    assert fake.store["p:10.0.0.7"] == {"count": 1}
    assert await token_utils.check_rate_limit(request, "p", max_requests=2) is None
    limited = await token_utils.check_rate_limit(request, "p", max_requests=2)
    assert limited.status_code == 429


def test_generate_webauthn_registration_options_shape():
    options = token_utils.generate_webauthn_registration_options("root", "chal", "uh")
    assert options["challenge"] == "chal"
    assert options["user"] == {
        "id": "uh",
        "name": "root",
        "displayName": "root (Admin)",
    }
    assert {p["alg"] for p in options["pubKeyCredParams"]} == {-7, -257}
    assert options["authenticatorSelection"]["residentKey"] == "required"


@pytest.mark.asyncio
async def test_create_2fa_complete_response_requires_stored_user(monkeypatch):
    from api.auth import tokens

    fake = FakeDb(
        users={
            "alice": {
                "username": "alice",
                "full_name": "Alice",
                "email": "alice@example.com",
                "hashed_password": "x",
                "roles": ["admin"],
            }
        }
    )
    monkeypatch.setattr(token_utils, "db", fake)
    token_response = SimpleNamespace(
        access_token="acc", refresh_token="ref", expires_in=600
    )
    create = AsyncMock(return_value=token_response)
    monkeypatch.setattr(tokens.token_manager, "create_tokens", create)

    response, returned = await token_utils.create_2fa_complete_response(
        "alice", ["admin"], "10.0.0.1", 77, "certificate_2fa", {"ua": "x"}
    )
    body = response.body.decode()
    assert returned is token_response
    assert '"access_token":"acc"' in body and '"username":"alice"' in body
    kwargs = create.await_args.kwargs
    assert kwargs["user"].username == "alice"
    assert kwargs["extra_claims"]["certificate_serial"] == "77"
    assert kwargs["extra_claims"]["2fa_verified"] is True
    assert kwargs["extra_claims"]["device_fingerprint"] == {"ua": "x"}
    assert kwargs["access_token_ttl_minutes"] == 480

    from api.core.exceptions import AuthenticationError

    create.reset_mock()
    with pytest.raises(AuthenticationError):
        await token_utils.create_2fa_complete_response(
            "ghost", ["admin"], "10.0.0.1", 1, "certificate_2fa_passkey"
        )
    create.assert_not_awaited()


def test_set_auth_cookie_with_token_object_and_string():
    response = JSONResponse({})
    token_utils.set_auth_cookie(
        response, SimpleNamespace(access_token="AAA", refresh_token="RRR")
    )
    cookies = response.headers.getlist("set-cookie")
    assert any(c.startswith("gadnet_access_token=AAA") for c in cookies)
    assert any(
        c.startswith("gadnet_refresh_token=RRR") and "Path=/auth" in c for c in cookies
    )

    plain = JSONResponse({})
    token_utils.set_auth_cookie(plain, "BBB")
    cookies = plain.headers.getlist("set-cookie")
    assert len(cookies) == 1 and cookies[0].startswith("gadnet_access_token=BBB")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _ec_cose(curve=1, x=None, y=None):
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    return {
        1: 2,
        3: -7,
        -1: curve,
        -2: x if x is not None else numbers.x.to_bytes(32, "big"),
        -3: y if y is not None else numbers.y.to_bytes(32, "big"),
    }, numbers


def _auth_data(cose_key, flags=0x45, cred_id=b"credential-id-01"):
    tail = b""
    if cose_key is not None:
        tail = cbor2.dumps(cose_key)
    return (
        hashlib.sha256(b"gadnet.lan").digest()
        + bytes([flags])
        + struct.pack(">I", 1)
        + b"\x00" * 16
        + struct.pack(">H", len(cred_id))
        + cred_id
        + tail
    )


def _attestation(auth_data, fmt="none", att_stmt=None):
    return _b64url(
        cbor2.dumps({"fmt": fmt, "attStmt": att_stmt or {}, "authData": auth_data})
    )


_CDH = hashlib.sha256(b"{}").digest()


@pytest.mark.asyncio
async def test_parse_attestation_returns_ec_key():
    cose, numbers = _ec_cose()
    key = await wap.parse_attestation_public_key(_attestation(_auth_data(cose)), _CDH)
    assert key.public_numbers() == numbers


@pytest.mark.asyncio
async def test_parse_attestation_returns_rsa_key():
    numbers = shared_rsa_key().public_key().public_numbers()
    cose = {
        1: 3,
        3: -257,
        -1: numbers.n.to_bytes(256, "big"),
        -2: numbers.e.to_bytes(3, "big"),
    }
    key = await wap.parse_attestation_public_key(_attestation(_auth_data(cose)), _CDH)
    assert key.public_numbers() == numbers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "build,message",
    [
        (lambda: "!!!notbase64", "Failed to decode attestation"),
        (lambda: _b64url(cbor2.dumps([1, 2])), "not a CBOR map"),
        (lambda: _b64url(cbor2.dumps({"fmt": "none"})), "Missing or invalid authData"),
        (lambda: _b64url(cbor2.dumps({"authData": b"short"})), "authData too short"),
        (
            lambda: _b64url(cbor2.dumps({"authData": _auth_data(None)})),
            "missing fmt or attStmt",
        ),
        (
            lambda: _attestation(_auth_data(None), fmt="packed"),
            "signature verification",
        ),
        (lambda: _attestation(_auth_data(None, flags=0x05)), r"\(AT\) not set"),
        (lambda: _attestation(_auth_data(None)[:40]), "too short for attested"),
        (
            lambda: _attestation(_auth_data(None, cred_id=b"x" * 10)[:-5]),
            "too short for credential ID",
        ),
        (lambda: _attestation(_auth_data(None)), "No COSE key data"),
        (lambda: _attestation(_auth_data(None) + b"\x1c"), "Failed to decode COSE"),
        (lambda: _attestation(_auth_data([1, 2])), "COSE key is not a CBOR map"),
        (lambda: _attestation(_auth_data({1: 1, -1: 6})), "Unsupported COSE key type"),
        (
            lambda: _attestation(_auth_data(_ec_cose(curve=2)[0])),
            "only P-256 supported",
        ),
        (
            lambda: _attestation(_auth_data(_ec_cose(x="nope")[0])),
            "Missing or invalid EC key coordinates",
        ),
        (
            lambda: _attestation(_auth_data(_ec_cose(x=b"\x01" * 31)[0])),
            "Invalid EC coordinate lengths",
        ),
        (
            lambda: _attestation(_auth_data({1: 3, -1: "n", -2: b"\x01"})),
            "Missing or invalid RSA",
        ),
        (
            lambda: _attestation(
                _auth_data({1: 3, -1: b"\xff" * 128, -2: b"\x01\x00\x01"})
            ),
            "RSA modulus too small",
        ),
    ],
)
async def test_parse_attestation_rejects(build, message):
    with pytest.raises(ValueError, match=message):
        await wap.parse_attestation_public_key(build(), _CDH)


@pytest.mark.asyncio
async def test_parse_attestation_rejects_bad_client_data_hash():
    payload = _attestation(_auth_data(_ec_cose()[0]))
    with pytest.raises(ValueError, match="must be bytes"):
        await wap.parse_attestation_public_key(payload, "text")
    with pytest.raises(ValueError, match="must be 32 bytes"):
        await wap.parse_attestation_public_key(payload, b"\x00" * 5)


def test_parse_credential_id_extracts_raw_id():
    payload = _attestation(_auth_data(_ec_cose()[0], cred_id=b"my-cred-id"))
    assert wap.parse_credential_id(payload) == b"my-cred-id"


def test_resolve_validity_days_clamps_and_reads_config():
    assert resolve_admin_client_cert_validity_days(1) == 30
    assert resolve_admin_client_cert_validity_days(5000) == 825
    assert resolve_admin_client_cert_validity_days(100) == 100
    assert 30 <= resolve_admin_client_cert_validity_days(None) <= 825


@pytest.mark.asyncio
async def test_sign_client_certificate_rsa_with_extra_sans(tmp_path):
    ca_manager, root, inter, recorded = build_ca(tmp_path)
    ca_manager._get_next_serial_number = AsyncMock(return_value=4242)
    result = await sign_client_certificate(
        ca_manager,
        shared_rsa_key().public_key(),
        "browser-user",
        extra_san_uris=["urn:gadnet:browser:s1"],
        organizational_unit="Household Browsers",
        certificate_type="browser",
        validity_days=60,
    )
    assert result["success"] is True
    assert result["serial_number"] == 4242
    assert "user_uuid" not in result and "device_uuid" not in result
    leaf = x509.load_pem_x509_certificate(result["certificate_pem"].encode())
    ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.key_encipherment is True and ku.key_agreement is False
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.UniformResourceIdentifier) == [
        "urn:gadnet:browser:s1"
    ]
    assert recorded[0][1]["certificate_type"] == "browser"
    assert result["ca_chain_pem"].count("BEGIN CERTIFICATE") == 2


@pytest.mark.asyncio
async def test_sign_client_certificate_missing_intermediate(tmp_path):
    ca_manager, *_ = build_ca(tmp_path)
    ca_manager.intermediate_ca_key = tmp_path / "missing.key"
    result = await sign_client_certificate(
        ca_manager, shared_rsa_key().public_key(), "x"
    )
    assert result == {"success": False, "error": "Intermediate CA not found"}


@pytest.mark.asyncio
async def test_sign_client_certificate_refuses_paths_outside_ca_dir(tmp_path):
    ca_manager, *_ = build_ca(tmp_path)
    outside = tmp_path / "ca-backup"
    outside.mkdir()
    (outside / "i.crt").write_bytes(ca_manager.intermediate_ca_cert.read_bytes())
    (outside / "i.key").write_bytes(ca_manager.intermediate_ca_key.read_bytes())

    ca_manager.intermediate_ca_cert = outside / "i.crt"
    result = await sign_client_certificate(
        ca_manager, shared_rsa_key().public_key(), "x"
    )
    assert result["error"] == "Invalid certificate path"

    ca_manager2, *_ = build_ca(tmp_path / "second")
    ca_manager2.intermediate_ca_key = outside / "i.key"
    result = await sign_client_certificate(
        ca_manager2, shared_rsa_key().public_key(), "x"
    )
    assert result["error"] == "Invalid key path"


@pytest.mark.asyncio
async def test_sign_client_certificate_skips_root_outside_dir_and_reports_errors(
    tmp_path,
):
    ca_manager, root, *_ = build_ca(tmp_path)
    ca_manager._get_next_serial_number = AsyncMock(return_value=7)
    ca_backup = tmp_path / "ca-backup"
    ca_backup.mkdir()
    foreign_root = ca_backup / "root_ca.crt"
    foreign_root.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    ca_manager.root_ca_cert = foreign_root
    result = await sign_client_certificate(
        ca_manager, ec.generate_private_key(ec.SECP256R1()).public_key(), "x"
    )
    assert result["success"] is True
    assert result["ca_chain_pem"].count("BEGIN CERTIFICATE") == 1

    ca_manager._get_next_serial_number = AsyncMock(
        side_effect=RuntimeError("no serial")
    )
    failed = await sign_client_certificate(
        ca_manager, shared_rsa_key().public_key(), "x"
    )
    assert failed == {"success": False, "error": "no serial"}


@pytest.mark.asyncio
@pytest.mark.parametrize("part", ["key", "root"])
async def test_sign_client_certificate_rejects_mismatched_issuer(tmp_path, part):
    ca_manager, _, _, recorded = build_ca(tmp_path)
    foreign, *_ = build_ca(tmp_path / "foreign")
    if part == "key":
        ca_manager.intermediate_ca_key.write_bytes(
            foreign.intermediate_ca_key.read_bytes()
        )
        error = "Intermediate CA certificate and key do not match"
    else:
        ca_manager.root_ca_cert.write_bytes(foreign.root_ca_cert.read_bytes())
        error = "Intermediate CA does not match root CA"

    result = await sign_client_certificate(
        ca_manager, shared_rsa_key().public_key(), "x"
    )

    assert result == {"success": False, "error": error}
    assert recorded == []


@pytest.mark.asyncio
async def test_chain_uses_issuer_snapshot_even_if_file_changes(tmp_path):
    ca_manager, _, issuer, recorded = build_ca(tmp_path)
    foreign, *_ = build_ca(tmp_path / "foreign")

    async def next_serial():
        ca_manager.intermediate_ca_cert.write_bytes(
            foreign.intermediate_ca_cert.read_bytes()
        )
        return 42

    ca_manager._get_next_serial_number = next_serial
    result = await sign_client_certificate(
        ca_manager, shared_rsa_key().public_key(), "x"
    )

    assert result["success"] is True
    returned_issuer = x509.load_pem_x509_certificate(result["ca_chain_pem"].encode())
    assert returned_issuer == issuer
    leaf = x509.load_pem_x509_certificate(result["certificate_pem"].encode())
    leaf.verify_directly_issued_by(returned_issuer)
    assert recorded[0][1]["certificate_pem"] == result["certificate_pem"]


@pytest.mark.asyncio
async def test_signer_does_not_return_leaf_if_worker_cannot_record_it(tmp_path):
    ca_manager, *_ = build_ca(tmp_path)
    event_loop_thread = get_ident()
    worker_threads = []

    def fail_record(_serial, _record):
        worker_threads.append(get_ident())
        raise OSError("ledger unavailable")

    ca_manager._record_issued_certificate = fail_record
    result = await sign_client_certificate(
        ca_manager, shared_rsa_key().public_key(), "x"
    )

    assert result == {"success": False, "error": "ledger unavailable"}
    assert len(worker_threads) == 1
    assert worker_threads[0] != event_loop_thread


def _write_p12(tmp_path, password: bytes | None):
    _pem, cert, key = self_signed_cert("MDM Signer")
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    path = tmp_path / "signer.p12"
    path.write_bytes(
        pkcs12.serialize_key_and_certificates(b"mdm", key, cert, None, encryption)
    )
    return path, cert


def test_mdm_signing_unavailable_paths(monkeypatch, tmp_path):
    from api.registration import mdm_profile

    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PATH", "")
    assert mdm_profile.is_mdm_signing_available() is False
    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PATH", str(tmp_path / "nope"))
    assert mdm_profile._load_mdm_signing_credentials() == (None, None)
    assert mdm_profile._sign_profile_with_mdm(b"data") is None
    status = mdm_profile.get_mdm_signing_status()
    assert status["available"] is False and status["certificate_info"] is None


def test_mdm_signing_with_real_p12(monkeypatch, tmp_path):
    from api.registration import mdm_profile

    path, cert = _write_p12(tmp_path, b"pw")
    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PATH", str(path))
    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PASSWORD", "pw")
    status = mdm_profile.get_mdm_signing_status()
    assert status["available"] is True
    assert status["certificate_info"]["serial_number"] == str(cert.serial_number)

    data, signed, content_type = mdm_profile.generate_scep_mobileconfig(
        "admin", "https://r/scep", "secret", "ab" * 32, key_type="RSA", signed=True
    )
    assert signed is True
    assert content_type == "application/x-apple-aspen-config"
    assert data[:1] == b"\x30"


def test_mdm_signing_bad_password_and_sign_failure(monkeypatch, tmp_path):
    from api.registration import mdm_profile

    path, _ = _write_p12(tmp_path, b"pw")
    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PATH", str(path))
    monkeypatch.setattr(mdm_profile, "MDM_SIGNING_CERT_PASSWORD", "wrong")
    assert mdm_profile._load_mdm_signing_credentials() == (None, None)
    data, signed, _ct = mdm_profile.generate_scep_mobileconfig(
        "admin", "https://r/scep", "secret", "", signed=True
    )
    assert signed is False
    assert plistlib.loads(data)["PayloadContent"][0]["URL"] == "https://r/scep"

    monkeypatch.setattr(
        mdm_profile,
        "_load_mdm_signing_credentials",
        lambda: ("not-a-key", self_signed_cert()[1]),
    )
    assert mdm_profile._sign_profile_with_mdm(b"x") is None


def test_generate_scep_profile_unsigned_contents():
    from api.registration import mdm_profile

    data, signed, _ = mdm_profile.generate_scep_mobileconfig(
        "boss", "https://router/scep", "otp", "0f" * 32, key_size=4096
    )
    profile = plistlib.loads(data)
    payload = profile["PayloadContent"][0]
    assert signed is False
    assert payload["KeyIsExtractable"] is False
    assert payload["Keysize"] == 4096
    assert payload["CAFingerprint"] == bytes.fromhex("0f" * 32)
    assert payload["Subject"][0] == [["CN", "boss"]]


def test_generate_root_ca_profile_names_generation():
    from api.registration import mdm_profile

    pem, cert, _ = self_signed_cert("Root")
    profile = plistlib.loads(mdm_profile.generate_root_ca_profile(pem, "Org"))
    inner = profile["PayloadContent"][0]
    tag = x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest.hex()[:8]
    assert inner["PayloadDisplayName"] == f"GADNET Root CA ({tag})"
    assert inner["PayloadContent"] == cert.public_bytes(serialization.Encoding.DER)
    assert profile["PayloadOrganization"] == "Org"
    assert mdm_profile._root_ca_generation("garbage") == ""


def test_scep_install_instructions_shape():
    from api.registration import mdm_profile

    info = mdm_profile.get_scep_install_instructions()
    assert info["title"].startswith("Install Certificate via SCEP")
    assert len(info["steps"]) == 7


def test_registration_package_lazy_routers(monkeypatch):
    import api.registration as pkg
    from api.registration import core
    from api.registration.certificate import certificate_setup_router

    monkeypatch.setattr(pkg, "_certificate_setup_router", None)
    monkeypatch.setattr(pkg, "_core_router", None)
    assert pkg.certificate_setup_router is certificate_setup_router
    assert pkg.core_router is certificate_setup_router
    with pytest.raises(AttributeError):
        pkg.does_not_exist  # noqa: B018

    monkeypatch.setattr(core, "_certificate_setup_router", None)
    assert core.certificate_setup_router is certificate_setup_router
    with pytest.raises(AttributeError):
        core.nothing_here  # noqa: B018


@pytest.mark.asyncio
async def test_certificate_root_redirect_keeps_only_local_paths():
    from api.registration.certificate import certificate_root_redirect

    response = await certificate_root_redirect(make_request(), redirect="/admin/x?y=1")
    assert response.status_code == 303
    location = response.headers["location"]
    assert location.startswith("/registration/certificate/setup?redirect=")
    assert "%3F" in location

    response = await certificate_root_redirect(
        make_request(), redirect="https://evil.example/"
    )
    assert response.headers["location"] == "/registration/certificate/setup"
