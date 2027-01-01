import base64
import hashlib
import json
import struct
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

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
        self.writes: list[tuple[str, object]] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_):
        self.writes.append((key, value))
        self.store[key] = value
        return True

    async def set_nx(self, key, value, expire=None, **_):
        if key in self.store:
            return False
        self.writes.append((key, value))
        self.store[key] = value
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def exists(self, key):
        return key in self.store

    async def get_user_safe(self, identifier):
        return dict(self.user)


@pytest.fixture
def keypair():
    priv = ec.generate_private_key(ec.SECP256R1())
    der = priv.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, der


def _credential(der: bytes, sign_count: int) -> dict:
    pub_b64 = base64.b64encode(der).decode()
    return {
        "credential_id": CRED_ID,
        "public_key": pub_b64,
        "public_key_hash": hashlib.sha256(der).hexdigest(),
        "algorithm": -7,
        "algorithm_hash": hashlib.sha256(b"-7").hexdigest(),
        "sign_count": sign_count,
        "user_id": USERNAME,
        "is_active": True,
        "created_at": datetime.now(UTC).isoformat(),
    }


def _assertion(priv, *, flags: int, counter: int, rp_id: str = RP_ID, auth_data=None):
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": CHALLENGE, "origin": ORIGIN}
    ).encode()
    if auth_data is None:
        auth_data = (
            hashlib.sha256(rp_id.encode()).digest()
            + bytes([flags])
            + struct.pack(">I", counter)
        )
    signature = priv.sign(
        auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
    )
    return WebAuthnAuthenticationResponse(
        id=CRED_ID,
        rawId=CRED_ID,
        response={
            "clientDataJSON": _b64url(client_data),
            "authenticatorData": _b64url(auth_data),
            "signature": _b64url(signature),
        },
    )


@pytest.fixture
def harness(monkeypatch, keypair):
    priv, der = keypair

    def build(sign_count: int):
        fake_db = _FakeDb(_credential(der, sign_count))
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
        return mgr, fake_db

    return build, priv


async def test_valid_assertion_with_uv_and_incremented_counter_passes(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6), username=None
    )
    assert ok is True
    assert user is not None and user.username == USERNAME


async def test_windows_hello_zero_counter_is_accepted(harness):
    build, priv = harness
    mgr, _ = build(sign_count=0)
    ok, _user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=0), username=None
    )
    assert ok is True


async def test_missing_uv_flag_is_rejected_despite_valid_signature(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x01, counter=6), username=None
    )
    assert (ok, user) == (False, None)


async def test_missing_up_flag_is_rejected(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x04, counter=6), username=None
    )
    assert (ok, user) == (False, None)


async def test_foreign_rp_id_hash_is_rejected(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6, rp_id="evil.example"), username=None
    )
    assert (ok, user) == (False, None)


async def test_sign_counter_regression_is_rejected_and_credential_disabled(
    harness, monkeypatch
):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    _commit_latest_credential(monkeypatch, fake_db, lambda _current: None)
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=3), username=None
    )
    assert (ok, user) == (False, None)
    stored = fake_db.store[f"webauthn_credential:{CRED_ID}"]
    assert stored["is_active"] is False


async def test_unsigned_counter_claim_cannot_disable_a_credential(harness):
    from api.auth import session as session_pkg

    build, private_key = harness
    manager, fake_db = build(sign_count=5)
    response = _assertion(private_key, flags=0x05, counter=3)
    response.response["signature"] = _b64url(b"invalid-signature")
    assert await manager.verify_authentication(response) == (False, None)
    stored = fake_db.store[f"webauthn_credential:{CRED_ID}"]
    assert stored["is_active"] is True
    session_pkg.session_manager.revoke_all_user_sessions.assert_not_awaited()


@pytest.mark.parametrize("missing", ["id", "raw_id", "response"])
async def test_missing_required_fields_use_the_common_failure_padding(
    harness, monkeypatch, missing
):
    build, private_key = harness
    manager, _ = build(sign_count=5)
    monkeypatch.setattr(manager_module, "monotonic", lambda: 100.0)
    response = _assertion(private_key, flags=0x05, counter=6)
    setattr(response, missing, {} if missing == "response" else "")
    assert await manager.verify_authentication(response) == (False, None)
    manager_module.asyncio.sleep.assert_awaited_once()
    assert 0 < manager_module.asyncio.sleep.await_args.args[0] <= 0.250


def _commit_latest_credential(monkeypatch, fake_db, mutate):
    async def atomic_update(key, update):
        current = dict(fake_db.store[key])
        mutate(current)
        fake_db.store[key] = current
        committed = update(current)
        fake_db.store[key] = (
            json.loads(committed) if isinstance(committed, str) else committed
        )
        return committed

    monkeypatch.setattr(manager_module, "atomic_update_with_retry", atomic_update)
    monkeypatch.setattr(manager_module.CryptoUtils, "encrypt_data", lambda value: value)


@pytest.mark.parametrize("change", ["removed", "reassigned", "counter_advanced"])
async def test_regression_does_not_disable_a_changed_credential(
    harness, monkeypatch, change
):
    from api.auth import session as session_pkg
    from api.auth.webauthn.atomic import AtomicKeyMissing

    build, private_key = harness
    manager, fake_db = build(sign_count=5)
    key = f"webauthn_credential:{CRED_ID}"

    if change == "removed":

        async def update_missing(storage_key, _callback):
            del fake_db.store[storage_key]
            raise AtomicKeyMissing("Key not found")

        monkeypatch.setattr(manager_module, "atomic_update_with_retry", update_missing)
    else:
        fields = (
            {"user_id": "other-account"}
            if change == "reassigned"
            else {"sign_count": 6}
        )
        _commit_latest_credential(
            monkeypatch, fake_db, lambda current: current.update(fields)
        )

    result = await manager.verify_authentication(
        _assertion(private_key, flags=0x05, counter=3)
    )
    assert result == (False, None)
    if change == "removed":
        assert key not in fake_db.store
    else:
        assert fake_db.store[key]["is_active"] is True
    session_pkg.session_manager.revoke_all_user_sessions.assert_not_awaited()


async def test_concurrent_counter_update_cannot_be_overwritten_by_a_stale_assertion(
    harness, monkeypatch
):
    build, private_key = harness
    manager, fake_db = build(sign_count=5)
    _commit_latest_credential(
        monkeypatch, fake_db, lambda current: current.update(sign_count=7)
    )
    assert await manager.verify_authentication(
        _assertion(private_key, flags=0x05, counter=6)
    ) == (False, None)
    assert fake_db.store[f"webauthn_credential:{CRED_ID}"]["sign_count"] == 7


@pytest.mark.parametrize(
    "changed_field", ["is_active", "user_id", "public_key", "algorithm"]
)
async def test_a_credential_changed_during_verification_cannot_authenticate(
    harness, monkeypatch, changed_field
):
    build, private_key = harness
    manager, fake_db = build(sign_count=5)

    def mutate(current):
        if changed_field == "is_active":
            current["is_active"] = False
        elif changed_field == "user_id":
            current["user_id"] = "different-user"
        elif changed_field == "algorithm":
            current["algorithm"] = -35
            current["algorithm_hash"] = hashlib.sha256(b"-35").hexdigest()
        else:
            replacement = (
                ec.generate_private_key(ec.SECP256R1())
                .public_key()
                .public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            current["public_key"] = base64.b64encode(replacement).decode()
            current["public_key_hash"] = hashlib.sha256(replacement).hexdigest()

    _commit_latest_credential(monkeypatch, fake_db, mutate)
    assert await manager.verify_authentication(
        _assertion(private_key, flags=0x05, counter=6)
    ) == (False, None)


async def test_verified_backup_flags_are_persisted(harness, monkeypatch):
    build, private_key = harness
    manager, fake_db = build(sign_count=0)
    _commit_latest_credential(monkeypatch, fake_db, lambda current: None)
    ok, user = await manager.verify_authentication(
        _assertion(private_key, flags=0x1D, counter=0)
    )
    assert ok is True and user is not None
    stored = fake_db.store[f"webauthn_credential:{CRED_ID}"]
    assert stored["backup_eligible"] is True
    assert stored["backup_state"] is True


async def test_backup_state_without_eligibility_is_rejected(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x15, counter=6), username=None
    )
    assert (ok, user) == (False, None)


async def test_truncated_authenticator_data_is_rejected(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    short = hashlib.sha256(RP_ID.encode()).digest() + bytes([0x05])
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6, auth_data=short), username=None
    )
    assert (ok, user) == (False, None)


async def test_challenge_cannot_be_consumed_twice(harness):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    assertion = _assertion(priv, flags=0x05, counter=6)
    ok1, _ = await mgr.verify_authentication(assertion, username=None)
    assert ok1 is True
    fake_db.store[f"webauthn_challenge:anonymous:{CHALLENGE}"] = {
        "created_at": datetime.now(UTC).isoformat(),
        "type": "authentication",
        "username": None,
    }
    ok2, _ = await mgr.verify_authentication(assertion, username=None)
    assert ok2 is False


def _bind(fake_db, cookie_value: str) -> None:
    from api.auth.webauthn.utils import hash_ceremony_binding

    fake_db.store[f"webauthn_challenge:anonymous:{CHALLENGE}"]["binding"] = (
        hash_ceremony_binding(cookie_value)
    )


async def test_bound_challenge_accepts_matching_cookie(harness):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    _bind(fake_db, "cookie-A")
    ok, _ = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6),
        username=None,
        ceremony_binding="cookie-A",
    )
    assert ok is True


async def test_bound_challenge_rejects_missing_cookie(harness):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    _bind(fake_db, "cookie-A")
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6), username=None
    )
    assert (ok, user) == (False, None)
    assert f"webauthn_challenge:anonymous:{CHALLENGE}" in fake_db.store
    assert f"webauthn_used_challenge:{CHALLENGE}" not in fake_db.store


async def test_bound_challenge_rejects_foreign_cookie(harness):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    _bind(fake_db, "cookie-A")
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6),
        username=None,
        ceremony_binding="cookie-B",
    )
    assert (ok, user) == (False, None)


async def test_generate_options_stores_only_the_binding_hash(harness):
    from api.auth.webauthn.utils import hash_ceremony_binding

    build, _priv = harness
    mgr, fake_db = build(sign_count=5)
    options = await mgr.generate_authentication_options(
        USERNAME, ceremony_binding="cookie-A"
    )
    row = fake_db.store[f"webauthn_challenge:{USERNAME}:{options['challenge']}"]
    assert row["binding"] == hash_ceremony_binding("cookie-A")
    assert "cookie-A" not in json.dumps(row)
    alias = fake_db.store[f"webauthn_challenge:anonymous:{options['challenge']}"]
    assert alias["binding"] == row["binding"]


def test_ceremony_cookie_is_httponly_strict_and_ttl_bound():
    from api.auth.webauthn.utils import (
        CEREMONY_COOKIE_NAME,
        issue_ceremony_cookie,
        read_ceremony_cookie,
    )
    from api.core.config import get_config

    response = MagicMock()
    value = issue_ceremony_cookie(response)
    assert len(value) >= 32
    kwargs = response.set_cookie.call_args.kwargs
    assert kwargs["key"] == CEREMONY_COOKIE_NAME
    assert kwargs["value"] == value
    assert kwargs["httponly"] is True
    assert kwargs["samesite"] == "strict"
    assert kwargs["max_age"] == get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT

    request = MagicMock()
    request.cookies = {CEREMONY_COOKIE_NAME: value}
    assert read_ceremony_cookie(request) == value
    request.cookies = {}
    assert read_ceremony_cookie(request) is None


async def test_username_bound_challenge_rejects_another_users_credential(harness):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    fake_db.store[f"webauthn_challenge:someone-else:{CHALLENGE}"] = {
        "created_at": datetime.now(UTC).isoformat(),
        "type": "authentication",
        "username": "someone-else",
    }
    ok, user = await mgr.verify_authentication(
        _assertion(priv, flags=0x05, counter=6), username="someone-else"
    )
    assert (ok, user) == (False, None)


async def test_discoverable_flow_rejects_userhandle_of_another_account(harness):
    build, priv = harness
    mgr, _ = build(sign_count=5)
    assertion = _assertion(priv, flags=0x05, counter=6)
    assertion.response["userHandle"] = _b64url(
        hashlib.sha256(b"some-other-uuid").digest()
    )
    ok, user = await mgr.verify_authentication(assertion, username=None)
    assert (ok, user) == (False, None)


async def test_discoverable_flow_accepts_matching_userhandle(harness):
    build, priv = harness
    mgr, fake_db = build(sign_count=5)
    assertion = _assertion(priv, flags=0x05, counter=6)
    assertion.response["userHandle"] = _b64url(
        hashlib.sha256(fake_db.user["uuid"].encode()).digest()
    )
    ok, user = await mgr.verify_authentication(assertion, username=None)
    assert ok is True and user.username == USERNAME
