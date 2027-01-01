from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import api.auth.recovery.manager as recovery_module
from api.auth.recovery.manager import (
    BIP39_ENGLISH_WORDS,
    SEED_RECORD_FORMAT,
    AdminRecoveryManager,
)

USERNAME = "gadadmin"


def _client_pbkdf2_hash(seed_phrase: str, username: str) -> str:
    salt = hashlib.sha256(f"gadnet.recovery.{username}".encode()).digest()
    return hashlib.pbkdf2_hmac(
        "sha256", seed_phrase.encode("utf-8"), salt, 600000, dklen=32
    ).hex()


def _legacy_record(username: str, seed_phrase: str) -> dict:
    salt = secrets.token_bytes(32)
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000
    ).derive(username.encode())
    iv = secrets.token_bytes(16)
    data = seed_phrase.encode()
    pad = 16 - len(data) % 16
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(data + bytes([pad]) * pad) + enc.finalize()
    now = datetime.now(UTC)
    return {
        "encrypted_seed": base64.b64encode(iv + ct).decode(),
        "salt": base64.b64encode(salt).decode(),
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(days=365)).isoformat(),
    }


class _FakeDb:
    def __init__(self, records: dict | None = None):
        self.store: dict = dict(records or {})
        self.sets: list[tuple[str, object]] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_):
        self.sets.append((key, value))
        self.store[key] = value
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def get_user_safe(self, identifier):
        return {
            "username": USERNAME,
            "roles": ["admin"],
            "is_admin": True,
            "is_active": True,
        }


@pytest.fixture
def fake_db(monkeypatch):
    fdb = _FakeDb()
    monkeypatch.setattr(recovery_module, "db", fdb)
    monkeypatch.setattr(recovery_module.audit_logger, "log_security_event", AsyncMock())
    import asyncio

    monkeypatch.setattr(asyncio, "sleep", AsyncMock())
    return fdb


@pytest.fixture
def manager():
    return AdminRecoveryManager()


def _words_of(record_words: list[str]) -> list[str]:
    assert all(w in BIP39_ENGLISH_WORDS for w in record_words)
    return record_words


async def test_generated_record_holds_no_recoverable_seed(manager, fake_db):
    words, _instructions = await manager.generate_admin_seed_phrase(USERNAME)
    record = fake_db.store[f"admin_recovery:{USERNAME}"]

    assert record["format"] == SEED_RECORD_FORMAT
    assert "encrypted_seed" not in record and "salt" not in record
    assert record["verifier_words"].startswith("$argon2id$")
    assert record["verifier_hash"].startswith("$argon2id$")

    seed = " ".join(words)
    for value in record.values():
        assert seed not in str(value)
        assert str(value) != _client_pbkdf2_hash(seed, USERNAME)
        assert str(value) != hashlib.sha256(seed.encode()).hexdigest()


async def test_words_path_accepts_right_words_and_rejects_wrong_ones(manager, fake_db):
    words, _ = await manager.generate_admin_seed_phrase(USERNAME)
    assert await manager.validate_recovery_seed(USERNAME, [w.upper() for w in words])
    wrong = list(words)
    wrong[0] = BIP39_ENGLISH_WORDS[(BIP39_ENGLISH_WORDS.index(wrong[0]) + 1) % 2048]
    assert not await manager.validate_recovery_seed(USERNAME, wrong)


async def test_hash_path_accepts_client_prehash_and_refuses_replays(
    manager, fake_db, monkeypatch
):
    words, _ = await manager.generate_admin_seed_phrase(USERNAME)
    seed = " ".join(words)
    record = fake_db.store[f"admin_recovery:{USERNAME}"]
    client_value = _client_pbkdf2_hash(seed, USERNAME)

    def _no_pbkdf2(*_a, **_k):
        raise AssertionError("PBKDF2 ran on the event loop in the hash path")

    monkeypatch.setattr(recovery_module.hashlib, "pbkdf2_hmac", _no_pbkdf2)

    assert await manager.validate_recovery_seed_hash(USERNAME, client_value.upper())
    assert not await manager.validate_recovery_seed_hash(
        USERNAME, hashlib.sha256(seed.encode()).hexdigest()
    )
    assert not await manager.validate_recovery_seed_hash(
        USERNAME, record["verifier_hash"]
    )


async def test_legacy_encrypted_record_is_migrated_on_first_use(manager, fake_db):
    words = [BIP39_ENGLISH_WORDS[i * 97 % 2048] for i in range(12)]
    seed = " ".join(words)
    legacy = _legacy_record(USERNAME, seed)
    fake_db.store[f"admin_recovery:{USERNAME}"] = dict(legacy)

    assert await manager.validate_recovery_seed_hash(
        USERNAME, _client_pbkdf2_hash(seed, USERNAME)
    )

    migrated = fake_db.store[f"admin_recovery:{USERNAME}"]
    assert migrated["format"] == SEED_RECORD_FORMAT
    assert "encrypted_seed" not in migrated
    assert migrated["created_at"] == legacy["created_at"]
    assert migrated["expires_at"] == legacy["expires_at"]
    assert await manager.validate_recovery_seed(USERNAME, words)


async def test_legacy_record_with_tampered_ciphertext_does_not_validate(
    manager, fake_db
):
    words = [BIP39_ENGLISH_WORDS[i * 53 % 2048] for i in range(12)]
    legacy = _legacy_record(USERNAME, " ".join(words))
    raw = bytearray(base64.b64decode(legacy["encrypted_seed"]))
    raw[20] ^= 0xFF
    legacy["encrypted_seed"] = base64.b64encode(bytes(raw)).decode()
    fake_db.store[f"admin_recovery:{USERNAME}"] = legacy

    assert not await manager.validate_recovery_seed(USERNAME, words)
