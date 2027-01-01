#!/usr/bin/env python3

import base64
import hashlib
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.recovery import AdminRecoveryManager


def _client_pbkdf2_hash(seed_phrase: str, username: str) -> str:
    salt = hashlib.sha256(f"gadnet.recovery.{username}".encode()).digest()
    return hashlib.pbkdf2_hmac(
        "sha256", seed_phrase.encode("utf-8"), salt, 600000, dklen=32
    ).hex()


@pytest.fixture
def manager():
    return AdminRecoveryManager()


def _stored_record(manager: AdminRecoveryManager, username: str, seed_phrase: str):
    import secrets

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    salt = secrets.token_bytes(32)
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000
    ).derive(username.encode())
    iv = secrets.token_bytes(16)
    data = seed_phrase.encode()
    pad = 16 - len(data) % 16
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(data + bytes([pad]) * pad) + enc.finalize()
    return {
        "encrypted_seed": base64.b64encode(iv + ct).decode(),
        "salt": base64.b64encode(salt).decode(),
        "created_at": "2026-06-24T00:00:00+00:00",
        "expires_at": "2027-06-24T00:00:00+00:00",
    }


@pytest.mark.asyncio
async def test_client_pbkdf2_hash_validates(manager):
    username = "admin"
    seed_phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident"
    record = _stored_record(manager, username, seed_phrase)

    mock_db = AsyncMock()
    mock_db.get_user_safe.return_value = {"is_admin": True, "is_active": True}

    async def mock_get(key):
        if key == f"admin_recovery:{username}":
            return record
        return None

    mock_db.get.side_effect = mock_get

    with patch("api.auth.recovery.manager.db", mock_db):
        provided = _client_pbkdf2_hash(seed_phrase, username)
        ok = await manager.validate_recovery_seed_hash(username, provided)

    assert ok is True


@pytest.mark.asyncio
async def test_legacy_sha256_replay_is_rejected(manager):
    username = "admin"
    seed_phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident"
    record = _stored_record(manager, username, seed_phrase)

    mock_db = AsyncMock()
    mock_db.get_user_safe.return_value = {"is_admin": True, "is_active": True}

    async def mock_get(key):
        if key == f"admin_recovery:{username}":
            return record
        return None

    mock_db.get.side_effect = mock_get

    legacy_replay_value = hashlib.sha256(seed_phrase.encode()).hexdigest()

    with patch("api.auth.recovery.manager.db", mock_db):
        ok = await manager.validate_recovery_seed_hash(username, legacy_replay_value)

    assert ok is False


@pytest.mark.asyncio
async def test_admin_recovery_record_has_no_seed_hash_field(manager):
    username = "admin"
    stored = {}

    mock_db = AsyncMock()
    mock_db.get_user_safe.return_value = {
        "roles": ["admin"],
        "is_admin": True,
        "is_active": True,
    }

    async def mock_get(key):
        if key == f"users:{username}":
            return {"roles": ["admin"], "is_admin": True, "is_active": True}
        return None

    async def mock_set(key, value, *args, **kwargs):
        stored[key] = value
        return True

    mock_db.get.side_effect = mock_get
    mock_db.set.side_effect = mock_set

    with patch("api.auth.recovery.manager.db", mock_db):
        await manager.generate_admin_seed_phrase(username)

    record = stored.get(f"admin_recovery:{username}")
    assert record is not None
    assert "seed_hash" not in record
    assert "encrypted_seed" not in record and "salt" not in record
    assert record["verifier_words"].startswith("$argon2id$")
    assert record["verifier_hash"].startswith("$argon2id$")


@pytest.mark.asyncio
async def test_admin_recovery_alert_dispatches(manager):
    sent = {}

    class _FakeNotifier:
        async def send_admin_security_alert(self, **kwargs):
            sent.update(kwargs)
            return True

    with patch(
        "api.infrastructure.notifications.notification_system.notification_system",
        _FakeNotifier(),
    ):
        await manager._send_admin_recovery_alert(
            "admin", 11, "recovery_hash_limit_exceeded", "test"
        )

    assert sent, "alert was not dispatched (import path still broken?)"
    assert "admin" in sent.get("message", "")
