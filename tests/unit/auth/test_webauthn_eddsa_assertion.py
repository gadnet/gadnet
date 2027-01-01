import base64
import hashlib
import json
import struct
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

import api.auth.webauthn.manager as manager_module
from api.auth.schemas import WebAuthnAuthenticationResponse
from api.auth.webauthn.manager import WebAuthnManager

RP_ID = "gadnet.local"
ORIGIN = "https://admin.gadnet.local"
USERNAME = "testadmin"
CHALLENGE = "c" * 43
CRED_ID = "Y3JlZC1pZC0wMDAxLWFiY2RlZg"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


class _FakeDb:
    def __init__(self, credential: dict):
        self.store: dict[str, object] = {
            f"webauthn_challenge:anonymous:{CHALLENGE}": {
                "created_at": datetime.now(UTC).isoformat(),
                "type": "authentication",
                "username": None,
            },
            f"webauthn_credential:{CRED_ID}": credential,
            f"user_webauthn_creds:{USERNAME}": [{"credential_id": CRED_ID}],
        }
        self.user = {
            "uuid": "11111111-2222-3333-4444-555555555555",
            "username": USERNAME,
            "full_name": "Test Admin",
            "email": "admin@gadnet.pl",
            "hashed_password": "x" * 32,
            "roles": ["admin"],
            "is_active": True,
        }

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_):
        self.store[key] = value
        return True

    async def set_nx(self, key, value, expire=None, **_):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def exists(self, key):
        return key in self.store

    async def get_user_safe(self, identifier):
        return dict(self.user)


def _spki(priv) -> bytes:
    return priv.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _credential(der: bytes, alg: int) -> dict:
    return {
        "credential_id": CRED_ID,
        "public_key": base64.b64encode(der).decode(),
        "public_key_hash": hashlib.sha256(der).hexdigest(),
        "algorithm": alg,
        "algorithm_hash": hashlib.sha256(str(alg).encode()).hexdigest(),
        "sign_count": 5,
        "user_id": USERNAME,
        "is_active": True,
        "created_at": datetime.now(UTC).isoformat(),
    }


def _sign(priv, alg: int, message: bytes) -> bytes:
    if alg == -8:
        return priv.sign(message)
    if alg == -257:
        return priv.sign(message, padding.PKCS1v15(), hashes.SHA256())
    hash_by_alg = {-7: hashes.SHA256(), -35: hashes.SHA384(), -36: hashes.SHA512()}
    return priv.sign(message, ec.ECDSA(hash_by_alg[alg]))


def _assertion(priv, alg: int) -> WebAuthnAuthenticationResponse:
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": CHALLENGE, "origin": ORIGIN}
    ).encode()
    auth_data = (
        hashlib.sha256(RP_ID.encode()).digest() + bytes([0x05]) + struct.pack(">I", 6)
    )
    signature = _sign(priv, alg, auth_data + hashlib.sha256(client_data).digest())
    return WebAuthnAuthenticationResponse(
        id=CRED_ID,
        rawId=CRED_ID,
        response={
            "clientDataJSON": _b64url(client_data),
            "authenticatorData": _b64url(auth_data),
            "signature": _b64url(signature),
        },
    )


def _keygen(alg: int):
    if alg == -8:
        return ed25519.Ed25519PrivateKey.generate()
    if alg == -257:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    curve = {-7: ec.SECP256R1(), -35: ec.SECP384R1(), -36: ec.SECP521R1()}[alg]
    return ec.generate_private_key(curve)


@pytest.fixture
def build(monkeypatch):
    def _build(priv, alg: int):
        fake_db = _FakeDb(_credential(_spki(priv), alg))
        monkeypatch.setattr(manager_module, "db", fake_db)
        monkeypatch.setattr(
            manager_module, "atomic_update_with_retry", AsyncMock(return_value=True)
        )
        monkeypatch.setattr(
            manager_module.audit_logger, "log_security_event", AsyncMock()
        )
        from api.auth import session as session_pkg

        monkeypatch.setattr(
            session_pkg.session_manager,
            "revoke_all_user_sessions",
            AsyncMock(),
            raising=False,
        )
        mgr = WebAuthnManager()
        mgr.rp_id = RP_ID
        monkeypatch.setattr(mgr, "_check_rate_limit", AsyncMock(return_value=True))
        monkeypatch.setattr(mgr, "_validate_origin", AsyncMock(return_value=True))
        monkeypatch.setattr(manager_module.asyncio, "sleep", AsyncMock())
        return mgr

    return _build


@pytest.mark.parametrize("alg", [-8, -7, -35, -36, -257])
async def test_every_offered_algorithm_verifies(build, alg):
    priv = _keygen(alg)
    mgr = build(priv, alg)
    ok, user = await mgr.verify_authentication(_assertion(priv, alg), username=None)
    assert ok is True, f"COSE alg {alg} was offered at registration but cannot log in"
    assert user is not None and user.username == USERNAME


async def test_eddsa_credential_with_wrong_key_type_is_rejected(build):
    priv = ec.generate_private_key(ec.SECP256R1())
    mgr = build(priv, -8)
    ok, user = await mgr.verify_authentication(_assertion(priv, -7), username=None)
    assert (ok, user) == (False, None)


async def test_eddsa_signature_forged_with_other_key_is_rejected(build):
    priv = ed25519.Ed25519PrivateKey.generate()
    mgr = build(priv, -8)
    forged = _assertion(ed25519.Ed25519PrivateKey.generate(), -8)
    ok, user = await mgr.verify_authentication(forged, username=None)
    assert (ok, user) == (False, None)


@pytest.mark.parametrize(
    "actual_alg,declared_alg",
    [
        (actual, declared)
        for actual in (-8, -7, -35, -36, -257)
        for declared in (-8, -7, -35, -36, -257)
        if actual != declared
    ],
)
async def test_a_valid_signature_cannot_override_the_stored_algorithm(
    build, actual_alg, declared_alg
):
    private_key = _keygen(actual_alg)
    manager = build(private_key, declared_alg)
    ok, user = await manager.verify_authentication(
        _assertion(private_key, actual_alg), username=None
    )
    assert (ok, user) == (False, None)
