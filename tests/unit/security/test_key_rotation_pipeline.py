from __future__ import annotations

import inspect
import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.security.key_manager import SecureKeyManager

km_module = sys.modules["api.security.key_manager"]


class _FakeDb:
    def __init__(self):
        self.store: dict = {}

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

    async def keys(self, pattern):
        prefix = pattern.rstrip("*")
        return [k for k in self.store if k.startswith(prefix)]


@pytest.fixture
def km(tmp_path, monkeypatch):
    monkeypatch.setattr(km_module, "db", _FakeDb())
    return SecureKeyManager(key_store_path=str(tmp_path / "keys"))


def _age_key(km: SecureKeyManager, name: str, days: int) -> None:
    path = km.key_store_path / f"{name}.key"
    info = json.loads(km._fernet.decrypt(path.read_bytes()).decode())
    past = datetime.now(UTC) - timedelta(days=days)
    info["created_at"] = past.isoformat()
    info["expires_at"] = (past + timedelta(hours=1)).isoformat()
    path.write_bytes(km._fernet.encrypt(json.dumps(info).encode()))


def test_get_or_create_key_returns_a_string_after_expiry(km):
    first = km.get_or_create_key("audit_pii_hmac", 32)
    assert isinstance(first, str) and first

    _age_key(km, "audit_pii_hmac", days=400)

    rotated = km.get_or_create_key("audit_pii_hmac", 32)
    assert not inspect.iscoroutine(rotated), "expired key returned a coroutine"
    assert isinstance(rotated, str) and rotated != first
    assert (km.key_store_path / "audit_pii_hmac.old.key").exists()
    assert km.get_or_create_key("audit_pii_hmac", 32) == rotated


async def test_auto_rotate_reports_rotated_key_names(km):
    km.get_or_create_key("audit_pii_hmac", 32)
    km.get_or_create_key("some_other_key", 32)
    _age_key(km, "audit_pii_hmac", days=400)

    results = await km.auto_rotate_expired_keys()

    names = [e["key_name"] for e in results["rotated_keys"]]
    assert names == ["audit_pii_hmac"]
    assert results["failed_rotations"] == []


async def test_scheduler_job_never_touches_the_file_backend(km, monkeypatch):
    import api.scheduling.scheduler as sched
    from api.infrastructure.persistence import encrypted_file_backend as efb_mod

    km.get_or_create_key("audit_pii_hmac", 32)
    _age_key(km, "audit_pii_hmac", days=400)

    monkeypatch.setattr(km_module, "key_manager", km)
    fake_db = _FakeDb()
    monkeypatch.setattr(sys.modules["api.core.database"], "db", fake_db)

    def _boom(*_a, **_k):
        raise AssertionError("file backend re-encryption must not be attempted")

    monkeypatch.setattr(
        efb_mod.encrypted_file_backend, "rotate_encryption_key", _boom, raising=False
    )
    monkeypatch.setattr(
        efb_mod.encrypted_file_backend, "reload_encryption_key", _boom, raising=False
    )

    await sched.auto_rotate_expired_keys()

    assert "scheduler:key_rotation_lock" not in fake_db.store
    assert (km.key_store_path / "audit_pii_hmac.old.key").exists()


async def test_redis_master_key_rotation_refuses_without_persistence(monkeypatch):
    from types import SimpleNamespace

    from api.core.config import get_config
    from api.core.database import UnifiedDatabase

    monkeypatch.setattr(get_config().security, "ENCRYPT_REDIS_DATA", True)
    monkeypatch.setattr(km_module.key_manager, "rotate_key", AsyncMock())
    assert await UnifiedDatabase.rotate_encryption_keys(SimpleNamespace()) is False
    km_module.key_manager.rotate_key.assert_not_awaited()


async def test_the_backup_of_a_rotated_key_is_not_rotated(km):
    km.get_or_create_key("audit_pii_hmac", 32)
    _age_key(km, "audit_pii_hmac", days=400)
    km.get_or_create_key("audit_pii_hmac", 32)

    assert list(km.list_keys()) == ["audit_pii_hmac"]
    assert (await km.auto_rotate_expired_keys())["rotated_keys"] == []
    names = sorted(p.name for p in km.key_store_path.glob("*.key"))
    assert [n for n in names if not n.startswith(".")] == [
        "audit_pii_hmac.key",
        "audit_pii_hmac.old.key",
    ]


async def test_an_old_backup_is_wiped_without_a_redis_record(km):
    km.get_or_create_key("audit_pii_hmac", 32)
    _age_key(km, "audit_pii_hmac", days=400)
    current = km.get_or_create_key("audit_pii_hmac", 32)
    backup = km.key_store_path / "audit_pii_hmac.old.key"

    assert (await km.cleanup_old_keys())["cleaned_keys"] == []
    assert backup.exists(), "the transition day must pass first"

    past = time.time() - 86400 - 60
    os.utime(backup, (past, past))
    cleaned = (await km.cleanup_old_keys())["cleaned_keys"]
    assert [c["backup_file"] for c in cleaned] == [str(backup)]
    assert not backup.exists()
    assert km.get_or_create_key("audit_pii_hmac", 32) == current


def test_the_audit_hash_follows_a_rotation(km, monkeypatch):
    import hashlib
    import hmac

    from api.infrastructure.logging import audit_logger as al

    monkeypatch.setattr(km_module, "key_manager", km)
    monkeypatch.setattr(al, "_AUDIT_PII_HMAC_KEY", None)

    def expected() -> str:
        key = km.get_or_create_key("audit_pii_hmac", 32).encode()
        return hmac.new(key, b"fingerprint", hashlib.sha256).hexdigest()

    before = al.hash_pii_for_audit("fingerprint")
    assert before == expected() == al.hash_pii_for_audit("fingerprint")

    path = km.key_store_path / "audit_pii_hmac.key"
    os.utime(path, (1, 1))
    al.hash_pii_for_audit("fingerprint")
    km._rotate_key_files("audit_pii_hmac", 32)

    after = al.hash_pii_for_audit("fingerprint")
    assert after == expected() != before


def test_the_audit_hash_reads_the_key_file_once(km, monkeypatch):
    from api.infrastructure.logging import audit_logger as al

    monkeypatch.setattr(km_module, "key_manager", km)
    monkeypatch.setattr(al, "_AUDIT_PII_HMAC_KEY", None)
    first = al.hash_pii_for_audit("a")
    monkeypatch.setattr(km, "get_or_create_key", None)
    assert al.hash_pii_for_audit("a") == first
