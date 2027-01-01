from __future__ import annotations

import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import cbor2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from api.auth.models import User, WebAuthnCredential
from api.auth.schemas import (
    WebAuthnAuthenticationResponse,
    WebAuthnRegistrationResponse,
)
from api.auth.tokens.manager import TokenManager, token_kind_ok
from api.auth.webauthn import WebAuthnError, WebAuthnManager
from api.auth.webauthn.manager import _sanitize_transports
from api.core.config import get_config
from api.core.database import db


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _auth_data(
    flags: int, cred_id: bytes = b"", *, sign_count: int = 0, cose_key: bytes = b"\xa0"
) -> bytes:
    rp_hash = hashlib.sha256(get_config().pwa.RP_ID.encode()).digest()
    body = rp_hash + bytes([flags]) + sign_count.to_bytes(4, "big")
    if cred_id:
        body += b"\x00" * 16 + len(cred_id).to_bytes(2, "big") + cred_id + cose_key
    return body


@pytest.fixture
def manager():
    return WebAuthnManager()


@pytest.fixture
def registration_user():
    return User(
        username="alice",
        full_name="Alice",
        email="a@gadnet.pl",
        hashed_password="x",
        roles=["user"],
        is_active=True,
    )


@pytest.mark.asyncio
async def test_registration_challenge_is_deleted_and_claimed_for_its_lifetime(
    manager,
    registration_user,
):
    challenge = _b64(secrets.token_bytes(32))
    client_data = _b64(
        json.dumps({"type": "webauthn.create", "challenge": challenge}).encode()
    )
    response = WebAuthnRegistrationResponse(
        id="A" * 22, rawId="A" * 22, response={"clientDataJSON": client_data}
    )
    sec = get_config().security
    with (
        patch.object(db, "get", AsyncMock(return_value={"type": "registration"})),
        patch.object(db, "set_nx", AsyncMock(return_value=True)) as set_nx,
        patch.object(db, "delete", AsyncMock(return_value=True)) as delete,
        patch.object(manager, "_log_failed_registration", AsyncMock()),
        pytest.raises(WebAuthnError),
    ):
        await manager.verify_registration_no_persist(registration_user, response)
    set_nx.assert_awaited_once_with(
        f"webauthn_used_challenge:{challenge}",
        "1",
        expire=max(
            sec.WEBAUTHN_CHALLENGE_TIMEOUT,
            sec.webauthn_registration_timeout_effective,
        ),
    )
    delete.assert_any_await(f"webauthn_challenge:alice:{challenge}")


@pytest.mark.asyncio
async def test_registration_session_binding_is_checked_before_challenge_consumption(
    manager, registration_user
):
    client_data = _b64(
        json.dumps({"type": "webauthn.create", "challenge": "other-ceremony"}).encode()
    )
    response = WebAuthnRegistrationResponse(
        id="A" * 22, rawId="A" * 22, response={"clientDataJSON": client_data}
    )
    with (
        patch.object(
            manager, "_consume_registration_challenge", AsyncMock()
        ) as consume,
        patch.object(manager, "_log_failed_registration", AsyncMock()) as audit,
        pytest.raises(WebAuthnError, match="Registration challenge mismatch"),
    ):
        await manager.verify_registration_no_persist(
            registration_user, response, expected_challenge="expected-ceremony"
        )
    consume.assert_not_awaited()
    audit.assert_awaited_once_with("alice", "challenge_mismatch")


@pytest.mark.asyncio
@pytest.mark.parametrize("client_data", [[], {}, {"challenge": []}, {"challenge": ""}])
async def test_registration_rejects_invalid_client_data_before_challenge_lookup(
    manager, registration_user, client_data
):
    response = WebAuthnRegistrationResponse(
        id="A" * 22,
        rawId="A" * 22,
        response={"clientDataJSON": _b64(json.dumps(client_data).encode())},
    )
    with (
        patch.object(db, "get", AsyncMock()) as read_challenge,
        patch.object(manager, "_log_failed_registration", AsyncMock()) as audit,
        pytest.raises(WebAuthnError, match="Invalid client data"),
    ):
        await manager.verify_registration_no_persist(registration_user, response)
    read_challenge.assert_not_awaited()
    audit.assert_awaited_once_with("alice", "challenge_extraction_failed")


@pytest.mark.asyncio
async def test_registration_checks_client_data_size_before_decoding(
    manager, registration_user
):
    max_size = get_config().security.WEBAUTHN_MAX_CLIENT_DATA_SIZE
    response = WebAuthnRegistrationResponse(
        id="A" * 22,
        rawId="A" * 22,
        response={"clientDataJSON": "A" * (((max_size + 2) // 3) * 4 + 1)},
    )
    with (
        patch.object(db, "get", AsyncMock()) as read_challenge,
        patch.object(manager, "_log_failed_registration", AsyncMock()),
        patch("api.auth.webauthn.manager.base64.urlsafe_b64decode") as decode,
        pytest.raises(WebAuthnError, match="Invalid client data"),
    ):
        await manager.verify_registration_no_persist(registration_user, response)
    decode.assert_not_called()
    read_challenge.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("has_live_credential", [False, True])
async def test_registration_preserves_client_data_hash_and_authenticator_state(
    manager, registration_user, has_live_credential
):
    challenge = _b64(secrets.token_bytes(32))
    raw_client_data = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": get_config().security.WEBAUTHN_ALLOWED_ORIGINS[0],
        },
        indent=2,
    ).encode()
    credential_id = secrets.token_bytes(32)
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    cose_key = {
        1: 2,
        3: -7,
        -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }
    auth_data = _auth_data(
        0x5D, credential_id, sign_count=17, cose_key=cbor2.dumps(cose_key)
    )
    attestation = _b64(
        cbor2.dumps({"fmt": "none", "authData": auth_data, "attStmt": {}})
    )
    response = WebAuthnRegistrationResponse(
        id=_b64(credential_id),
        rawId=_b64(credential_id),
        response={
            "clientDataJSON": _b64(raw_client_data),
            "attestationObject": attestation,
        },
        transports=["internal", "unknown"],
    )
    live_credentials = []
    if has_live_credential:
        live_credentials.append(
            WebAuthnCredential(
                credential_id="existing",
                public_key="AAAA",
                user_id="alice",
                name="Passkey",
            )
        )
    with (
        patch.object(db, "get", AsyncMock(return_value={"type": "registration"})),
        patch.object(db, "set_nx", AsyncMock(return_value=True)),
        patch.object(db, "delete", AsyncMock()),
        patch.object(manager, "_validate_origin", AsyncMock(return_value=True)),
        patch.object(
            manager, "_get_user_credentials", AsyncMock(return_value=live_credentials)
        ),
        patch.object(
            manager,
            "_validate_attestation_object",
            wraps=manager._validate_attestation_object,
        ) as verify,
    ):
        credential = await manager.verify_registration_no_persist(
            registration_user, response
        )
    verify.assert_awaited_once_with(
        attestation,
        hashlib.sha256(raw_client_data).digest(),
        expected_attestation_pref="none",
    )
    assert credential.credential_id == response.id
    assert credential.algorithm == -7
    assert credential.sign_count == 17
    assert credential.backup_eligible and credential.backup_state
    assert credential.is_primary is (not has_live_credential)
    assert credential.transports == ["internal"]


def test_bs_without_be_is_refused(manager):
    up_uv = 0x01 | 0x04
    assert manager._validate_authenticator_data(_auth_data(up_uv)) is True
    assert manager._validate_authenticator_data(_auth_data(up_uv | 0x08 | 0x10))
    assert manager._validate_authenticator_data(_auth_data(up_uv | 0x10)) is False


def test_attested_credential_id_is_read_from_auth_data(manager):
    cred = secrets.token_bytes(32)
    assert manager._attested_credential_id(_auth_data(0x45, cred)) == cred
    assert manager._attested_credential_id(_auth_data(0x05, cred)) is None
    assert manager._attested_credential_id(_auth_data(0x45, cred)[:60]) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra",
    [{"topOrigin": "https://evil.example"}, {"crossOrigin": True}],
)
async def test_cross_origin_registration_is_refused(manager, extra):
    origin = get_config().security.WEBAUTHN_ALLOWED_ORIGINS[0]
    client_data = {
        "type": "webauthn.create",
        "challenge": _b64(secrets.token_bytes(32)),
        "origin": origin,
        **extra,
    }
    encoded = _b64(json.dumps(client_data).encode())
    with patch.object(manager, "_validate_origin", AsyncMock(return_value=True)):
        result = await manager._validate_client_data_json(encoded, "webauthn.create")
        assert result.is_valid is False
        client_data.pop("topOrigin", None)
        client_data["crossOrigin"] = False
        ok = await manager._validate_client_data_json(
            _b64(json.dumps(client_data).encode()), "webauthn.create"
        )
    assert ok.is_valid is True


def test_authentication_checks_encoded_size_before_decoding(manager):
    max_size = get_config().security.WEBAUTHN_MAX_CLIENT_DATA_SIZE
    response = WebAuthnAuthenticationResponse(
        id="A" * 22,
        rawId="A" * 22,
        response={"clientDataJSON": "A" * (((max_size + 2) // 3) * 4 + 1)},
    )
    with (
        patch("api.auth.webauthn.manager.base64.urlsafe_b64decode") as decode,
        pytest.raises(WebAuthnError, match="Invalid clientDataJSON"),
    ):
        manager._decode_authentication_client_data(response, "alice")
    decode.assert_not_called()


@pytest.mark.asyncio
async def test_authentication_applies_iframe_policy_to_cross_origin_flag(manager):
    security = get_config().security
    origin = security.WEBAUTHN_ALLOWED_ORIGINS[0]
    client_data = {"type": "webauthn.get", "origin": origin, "crossOrigin": True}
    with (
        patch.object(security, "WEBAUTHN_ALLOW_CROSS_ORIGIN_IFRAME", False),
        patch.object(manager, "_validate_origin", AsyncMock(return_value=True)),
        pytest.raises(WebAuthnError, match="Cross-origin iframe"),
    ):
        await manager._validate_authentication_origin(client_data, "alice")


@pytest.mark.asyncio
async def test_authentication_rejects_non_text_challenge_before_lookup(manager):
    with (
        patch.object(db, "get", AsyncMock()) as read_challenge,
        pytest.raises(WebAuthnError, match="Missing challenge"),
    ):
        await manager._consume_authentication_challenge(
            {"challenge": ["invalid input"]}, "alice", None
        )
    read_challenge.assert_not_awaited()


def test_transports_are_sanitised():
    assert _sanitize_transports(["internal", "hybrid", "x", 3, "internal"]) == [
        "hybrid",
        "internal",
    ]
    assert _sanitize_transports("usb") is None
    assert _sanitize_transports([]) is None


def test_allowed_origins_hold_no_ip_literal():
    origins = get_config().security.WEBAUTHN_ALLOWED_ORIGINS
    hosts = [o.split("://", 1)[1].split(":")[0] for o in origins]
    assert not any(h.replace(".", "").isdigit() for h in hosts)


def _legacy(claims: dict) -> str:
    sec = get_config().security
    now = datetime.now(UTC)
    payload = {
        "exp": now + timedelta(minutes=5),
        "iat": now,
        "aud": sec.JWT_AUDIENCE,
        "iss": sec.JWT_ISSUER,
        **claims,
    }
    return jwt.encode(payload, sec.JWT_SECRET_KEY, algorithm=sec.JWT_ALGORITHM)


def test_new_tokens_carry_an_explicit_typ():
    tm = TokenManager()
    access = tm.create_token({"sub": "u", "type": "access"})
    refresh = tm.create_token({"sub": "u", "type": "refresh"})
    assert jwt.get_unverified_header(access)["typ"] == "at+jwt"
    assert jwt.get_unverified_header(refresh)["typ"] == "gadnet-refresh+jwt"
    assert tm.verify_token(access, expected_type="access")
    assert tm.verify_token(refresh, expected_type="access") is None
    assert tm.verify_token(refresh, expected_type="refresh")


def test_legacy_tokens_keep_working_by_their_type_claim():
    tm = TokenManager()
    access = _legacy({"sub": "u", "type": "access"})
    refresh = _legacy({"sub": "u", "type": "refresh"})
    assert tm.verify_token(access, expected_type="access")
    assert tm.verify_token(refresh, expected_type="access") is None
    assert tm.verify_token(refresh, expected_type="refresh")


def test_typ_header_disagreeing_with_the_claim_is_refused():
    sec = get_config().security
    now = datetime.now(UTC)
    token = jwt.encode(
        {
            "exp": now + timedelta(minutes=5),
            "iat": now,
            "aud": sec.JWT_AUDIENCE,
            "iss": sec.JWT_ISSUER,
            "type": "access",
        },
        sec.JWT_SECRET_KEY,
        algorithm=sec.JWT_ALGORITHM,
        headers={"typ": "gadnet-refresh+jwt"},
    )
    assert TokenManager().verify_token(token) is None
    assert token_kind_ok(token, {"type": "access"}, None) is False


@pytest.mark.asyncio
async def test_validate_session_refuses_a_refresh_token():
    from api.auth.session import manager as session_mod

    payload = {"type": "refresh", "sid": "s1", "sub": "u"}
    with (
        patch.object(
            session_mod.security_manager, "verify_jwt_token", return_value=payload
        ),
        patch.object(
            session_mod.session_manager, "_get_session", AsyncMock()
        ) as get_session,
    ):
        result = await session_mod.session_manager.validate_session("t", "10.0.0.2")
    assert result is None
    get_session.assert_not_awaited()


def test_jwt_algorithm_is_an_allowlist():
    from typing import get_args

    from api.core.config import SecurityConfig

    annotation = SecurityConfig.model_fields["JWT_ALGORITHM"].annotation
    assert set(get_args(annotation)) == {"HS256", "HS384", "HS512"}
