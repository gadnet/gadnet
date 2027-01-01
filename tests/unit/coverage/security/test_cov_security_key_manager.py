from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_security_helpers import FakeDb

from api.infrastructure.logging import audit_logger as audit_mod
from api.infrastructure.security import tpm_seal
from api.security.key_manager import SecureKeyManager

km_mod = importlib.import_module("api.security.key_manager")


@pytest.fixture
def store(tmp_path):
    return tmp_path / "keys"


@pytest.fixture
def km(store, monkeypatch):
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", False)
    return SecureKeyManager(str(store))


@pytest.fixture
def fake_db(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(km_mod, "db", db)
    return db


@pytest.fixture
def audit(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr(audit_mod.audit_logger, "log_security_event", mock)
    return mock


def _read_key_info(km: SecureKeyManager, name: str) -> dict:
    data = (km.key_store_path / f"{name}.key").read_bytes()
    return json.loads(km._fernet.decrypt(data).decode())


def _write_key_info(km: SecureKeyManager, name: str, info: dict) -> None:
    (km.key_store_path / f"{name}.key").write_bytes(
        km._fernet.encrypt(json.dumps(info).encode())
    )


def test_fresh_init_writes_sealed_master_salt_and_integrity(km, store):
    master = (store / ".master.key").read_bytes()
    assert tpm_seal.is_sealed_blob(master)
    assert len((store / ".salt").read_bytes()) == 32
    with km._master_key_unsealed() as buf:
        plain = bytes(buf)
    assert (store / ".integrity").read_bytes() == hashlib.sha256(plain).digest()
    assert km._master_key_hash == hashlib.sha256(plain).digest()
    assert km._access_log[-1]["operation"] == "master_key_init"
    assert km.key_rotation_days == 90


def test_reload_keeps_same_fernet_and_keys(km, store, monkeypatch):
    key = km.get_or_create_key("api")
    unseal = MagicMock(wraps=tpm_seal.unsealed_context)
    monkeypatch.setattr(tpm_seal, "unsealed_context", unseal)
    again = SecureKeyManager(str(store))
    unseal.assert_called_once()
    assert again.get_or_create_key("api") == key


def test_configured_rotation_interval(store, monkeypatch):
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", False)
    monkeypatch.setattr(km_mod, "_get_system_value", lambda *a, **k: 7)
    km = SecureKeyManager(str(store))
    assert km.key_rotation_days == 7
    assert km.max_key_age_hours == 168


def test_env_store_path(tmp_path, monkeypatch):
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", False)
    monkeypatch.setenv("ZT_KEY_STORE_PATH", str(tmp_path / "envkeys"))
    km = SecureKeyManager()
    assert km.key_store_path == tmp_path / "envkeys"
    assert (tmp_path / "envkeys" / ".master.key").exists()


def test_short_salt_is_regenerated(store, monkeypatch):
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", False)
    store.mkdir(parents=True)
    (store / ".salt").write_bytes(b"short")
    SecureKeyManager(str(store))
    assert len((store / ".salt").read_bytes()) == 32


def test_legacy_plaintext_master_is_sealed_in_place(store, monkeypatch):
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", False)
    store.mkdir(parents=True)
    legacy = os.urandom(32)
    (store / ".master.key").write_bytes(legacy)
    km = SecureKeyManager(str(store))
    on_disk = (store / ".master.key").read_bytes()
    assert tpm_seal.is_sealed_blob(on_disk)
    with km._master_key_unsealed() as buf:
        assert bytes(buf) == legacy
    assert (store / ".integrity").read_bytes() == hashlib.sha256(legacy).digest()


def test_corrupted_integrity_falls_back_in_development(km, store, monkeypatch):
    (store / ".integrity").write_bytes(b"\x00" * 32)
    fresh = SecureKeyManager(str(store))
    assert fresh._sealed_master_key is not None
    assert fresh._master_key_hash != km._master_key_hash
    assert fresh._access_log == []


def test_corrupted_integrity_raises_in_production(km, store, monkeypatch):
    (store / ".integrity").write_bytes(b"\x00" * 32)
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", True)
    with pytest.raises(RuntimeError, match="production"):
        SecureKeyManager(str(store))


def test_unseal_without_master_raises(km):
    km._sealed_master_key = None
    with pytest.raises(RuntimeError, match="not initialised"):
        with km._master_key_unsealed():
            pass


def test_verify_integrity_error_returns_false(km):
    km._sealed_master_key = b"garbage"
    assert km._verify_master_key_integrity() is False


def test_chmod_failure_is_tolerated(store, monkeypatch):
    monkeypatch.setattr(km_mod, "IS_PRODUCTION", False)
    real_chmod = os.chmod

    def flaky(path, mode):
        if str(path) == str(store):
            raise PermissionError("nope")
        return real_chmod(path, mode)

    monkeypatch.setattr(km_mod.os, "chmod", flaky)
    km = SecureKeyManager(str(store))
    assert km._fernet is not None


def test_entropy_and_quality(km):
    assert km._calculate_entropy(b"") == 0.0
    assert km._calculate_entropy(b"\x00" * 32) == 0.0
    assert km._calculate_entropy(bytes(range(32))) == pytest.approx(5.0)
    assert km._verify_key_quality(b"\x01" * 16) is False
    assert km._verify_key_quality(b"\x00" * 32) is False
    assert km._verify_key_quality(bytes(range(16)) * 4) is False
    assert km._verify_key_quality(os.urandom(32)) is True


def test_master_key_generation_retries_then_accepts(km, monkeypatch):
    calls = []

    def never_good(key):
        calls.append(key)
        return False

    monkeypatch.setattr(km, "_verify_key_quality", never_good)
    key = km._generate_secure_master_key(max_retries=2)
    assert len(key) == 32
    assert len(calls) == 3


def test_generate_secure_key_replaces_poor_key(km, monkeypatch):
    monkeypatch.setattr(km, "_verify_key_quality", lambda k: len(k) >= 64)
    key = km._generate_secure_key(48)
    import base64

    assert len(base64.urlsafe_b64decode(key)) == 48


def test_get_or_create_key_creates_and_reloads(km, store):
    key = km.get_or_create_key("svc", 24)
    info = _read_key_info(km, "svc")
    assert info["key"] == key
    assert info["key_length"] == 24
    assert info["integrity_hash"] == km._calculate_key_integrity_hash(key)
    assert km.get_or_create_key("svc", 24) == key


def test_get_or_create_key_rotates_expired(km):
    old = km.get_or_create_key("svc")
    info = _read_key_info(km, "svc")
    info["expires_at"] = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    _write_key_info(km, "svc", info)
    new = km.get_or_create_key("svc")
    assert new != old
    rotated = _read_key_info(km, "svc")
    assert rotated["rotation_reason"] == "scheduled_rotation"
    assert rotated["previous_key_hash"] == hashlib.sha256(old.encode()).hexdigest()
    backup = json.loads(
        km._fernet.decrypt((km.key_store_path / "svc.old.key").read_bytes())
    )
    assert backup["key"] == old


def test_get_or_create_key_bad_integrity_dev_regenerates(km):
    old = km.get_or_create_key("svc")
    info = _read_key_info(km, "svc")
    info["integrity_hash"] = "0" * 64
    _write_key_info(km, "svc", info)
    new = km.get_or_create_key("svc")
    assert new != old
    assert _read_key_info(km, "svc")["key"] == new


def test_get_or_create_key_bad_integrity_prod_falls_back_for_noncritical(km):
    km.get_or_create_key("svc")
    info = _read_key_info(km, "svc")
    info["integrity_hash"] = "0" * 64
    _write_key_info(km, "svc", info)
    km.is_production = True
    fallback = km.get_or_create_key("svc")
    assert fallback != info["key"]
    assert km._failed_access_attempts == 1
    assert _read_key_info(km, "svc")["integrity_hash"] == "0" * 64


def test_get_or_create_key_prod_critical_raises(km):
    (km.key_store_path / "JWT_SECRET_KEY.key").write_bytes(b"undecryptable")
    km.is_production = True
    with pytest.raises(RuntimeError, match="Critical key access failed"):
        km.get_or_create_key("JWT_SECRET_KEY")


def test_get_or_create_key_rate_limited(km):
    km._failed_access_attempts = 5
    km._last_failed_access = __import__("time").time()
    key = km.get_or_create_key("svc")
    assert not (km.key_store_path / "svc.key").exists()
    assert isinstance(key, str) and key
    assert km._failed_access_attempts == 6


def test_rate_limit_resets_after_an_hour(km):
    km._failed_access_attempts = 9
    km._last_failed_access = 0
    assert km._is_rate_limited() is False
    assert km._failed_access_attempts == 0


def test_access_log_is_capped(km):
    km._access_log = [{"timestamp": 0}] * 1000
    km._log_access("op", {})
    assert len(km._access_log) == 1000
    assert km._access_log[-1]["operation"] == "op"


def test_is_key_expired_variants(km):
    now = datetime.now(UTC)
    assert km._is_key_expired({}) is False
    assert km._is_key_expired({"created_at": now.isoformat()}) is False
    old = (now - timedelta(hours=km.max_key_age_hours + 1)).isoformat()
    assert km._is_key_expired({"created_at": old}) is True
    assert km._is_key_expired({"expires_at": "garbage"}) is False
    assert km._is_key_expired({"expires_at": "2000-01-01T00:00:00Z"}) is True


def test_integrity_hash_helpers(km):
    assert km._verify_key_integrity_hash({"key": "x"}) is True
    km._master_key_hash = None
    h = km._calculate_key_integrity_hash("x")
    import hmac as _hmac

    assert h == _hmac.new(b"default_hmac_key", b"x", hashlib.sha256).hexdigest()


def test_delete_key(km):
    km.get_or_create_key("svc")
    assert km.delete_key("svc") is True
    assert not (km.key_store_path / "svc.key").exists()
    assert km.delete_key("svc") is False


def test_delete_key_error(km, monkeypatch):
    km.get_or_create_key("svc")
    monkeypatch.setattr(km_mod.os, "fsync", MagicMock(side_effect=OSError("io")))
    assert km.delete_key("svc") is False


def test_list_keys_and_verify(km):
    km.get_or_create_key("good", 16)
    (km.key_store_path / "bad.key").write_bytes(b"junk")
    listing = km.list_keys()
    assert listing["good"]["key_length"] == 16
    assert listing["good"]["algorithm"] == "enhanced_secure_random"
    assert listing["bad"] == {"error": "metadata_read_failed"}
    assert ".master" not in listing

    assert km.verify_key_integrity("good") is True
    assert km.verify_key_integrity("bad") is False
    assert km.verify_key_integrity("missing") is False
    _write_key_info(km, "nofields", {"key": "abc"})
    assert km.verify_key_integrity("nofields") is False
    _write_key_info(km, "badb64", {"key": "a", "created_at": "x", "key_length": 1})
    assert km.verify_key_integrity("badb64") is False


def test_list_keys_glob_error(km, monkeypatch):
    km.key_store_path = MagicMock()
    km.key_store_path.glob.side_effect = OSError("gone")
    assert km.list_keys() == {}


def test_security_status_classifies_keys(km):
    now = datetime.now(UTC)
    km.get_or_create_key("fresh")
    _write_key_info(
        km,
        "expired",
        {
            "key": "a",
            "created_at": (now - timedelta(hours=km.max_key_age_hours + 5)).isoformat(),
        },
    )
    _write_key_info(
        km,
        "soon",
        {
            "key": "a",
            "created_at": (now - timedelta(hours=km.max_key_age_hours - 2)).isoformat(),
        },
    )
    _write_key_info(km, "weird", {"key": "a", "created_at": "not-a-date"})
    (km.key_store_path / "broken.key").write_bytes(b"x")
    km._failed_access_attempts = 1
    km._last_failed_access = __import__("time").time()

    status = km.get_security_status()
    assert status["total_keys"] == 5
    assert status["key_health"] == {
        "fresh": "healthy",
        "expired": "expired",
        "soon": "expiring_soon",
        "weird": "unknown",
        "broken": "error",
    }
    assert status["expired_keys"] == 1
    assert status["expiring_soon"] == 1
    assert status["master_key_healthy"] is True
    recs = status["security_recommendations"]
    assert "Rotate 1 expired keys immediately" in recs
    assert "Schedule rotation for 1 keys expiring soon" in recs
    assert "Investigate failed key access attempts" in recs
    assert "Verify production key rotation schedule" in recs


def test_security_status_error(km, monkeypatch):
    monkeypatch.setattr(km, "list_keys", MagicMock(side_effect=RuntimeError("x")))
    status = km.get_security_status()
    assert status["status"] == "unhealthy"
    assert status["error"] == "x"


async def test_rotate_key_records_cleanup_and_audit(km, fake_db, audit):
    old = km.get_or_create_key("svc")
    new = await km.rotate_key("svc")
    assert new != old
    cleanup = fake_db.store["key_cleanup:svc"]
    assert cleanup["backup_file"] == str(km.key_store_path / "svc.old.key")
    assert fake_db.expires["key_cleanup:svc"] == 86400
    assert fake_db.store["key_rotation_limit:svc"] == 1
    audit.assert_awaited_once()
    kwargs = audit.await_args.kwargs
    assert kwargs["event_type"] == "key_rotation_completed"
    assert kwargs["details"]["rotation_reason"] == "manual_rotation"
    assert kwargs["details"]["old_key_created"] is not None


async def test_rotate_new_key_without_previous(km, fake_db, audit):
    await km.rotate_key("fresh")
    assert "key_cleanup:fresh" not in fake_db.store
    assert audit.await_args.kwargs["details"]["old_key_created"] is None


async def test_rotate_unreadable_existing_key(km, fake_db, audit):
    (km.key_store_path / "svc.key").write_bytes(b"junk")
    new = await km.rotate_key("svc")
    assert _read_key_info(km, "svc")["key"] == new
    assert "key_cleanup:svc" not in fake_db.store


async def test_rotate_key_rate_limited(km, fake_db, audit):
    fake_db.store["key_rotation_limit:svc"] = 3
    with pytest.raises(RuntimeError, match="rate limit"):
        await km.rotate_key("svc")
    audit.assert_not_awaited()


async def test_rotate_master_invalidates_escrow(km, fake_db, audit, monkeypatch):
    proc = MagicMock()
    proc.communicate = AsyncMock(return_value=(b"", b""))
    spawn = AsyncMock(return_value=proc)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    await km.rotate_key("master")
    assert spawn.await_args.args == (
        "doas",
        "/usr/local/sbin/gadnet-key-escrow.sh",
        "--invalidate",
    )
    events = [c.kwargs["event_type"] for c in audit.await_args_list]
    assert events == ["key_rotation_completed", "escrow_invalidated_by_rotation"]


async def test_rotate_master_escrow_failure_tolerated(km, fake_db, audit, monkeypatch):
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", AsyncMock(side_effect=OSError("no doas"))
    )
    await km.rotate_key("master_key")
    assert [c.kwargs["event_type"] for c in audit.await_args_list] == [
        "key_rotation_completed"
    ]


async def test_log_key_rotation_error_swallowed(km, monkeypatch):
    monkeypatch.setattr(
        audit_mod.audit_logger,
        "log_security_event",
        AsyncMock(side_effect=RuntimeError("audit down")),
    )
    await km._log_key_rotation(
        "svc",
        {
            "rotation_id": "r",
            "rotation_reason": "manual_rotation",
            "created_at": "now",
            "environment": "development",
        },
        None,
    )


async def test_auto_rotate_expired_keys(km, fake_db, audit):
    km.get_or_create_key("fresh")
    km.get_or_create_key("stale", 16)
    info = _read_key_info(km, "stale")
    info["expires_at"] = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    _write_key_info(km, "stale", info)
    (km.key_store_path / "broken.key").write_bytes(b"x")

    result = await km.auto_rotate_expired_keys()
    assert [r["key_name"] for r in result["rotated_keys"]] == ["stale"]
    assert result["skipped_keys"] == [
        {"key_name": "broken", "reason": "Key error: metadata_read_failed"}
    ]
    assert result["failed_rotations"] == []


async def test_auto_rotate_records_failures(km, fake_db, audit):
    km.get_or_create_key("stale")
    info = _read_key_info(km, "stale")
    info["expires_at"] = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    _write_key_info(km, "stale", info)
    fake_db.store["key_rotation_limit:stale"] = 5
    result = await km.auto_rotate_expired_keys()
    assert result["failed_rotations"][0]["key_name"] == "stale"
    assert "rate limit" in result["failed_rotations"][0]["error"]


async def test_auto_rotate_outer_error(km, monkeypatch):
    monkeypatch.setattr(km, "list_keys", MagicMock(side_effect=RuntimeError("x")))
    result = await km.auto_rotate_expired_keys()
    assert result["status"] == "failed"


async def test_cleanup_old_keys(km, fake_db, tmp_path):
    backup = tmp_path / "svc.old.key"
    backup.write_bytes(b"secret")
    fake_db.store["key_cleanup:svc"] = {"backup_file": str(backup), "rotation_id": "r"}
    fake_db.store["key_cleanup:gone"] = {
        "backup_file": str(tmp_path / "missing"),
        "rotation_id": "r2",
    }
    fake_db.store["key_cleanup:empty"] = None
    result = await km.cleanup_old_keys()
    assert result["cleaned_keys"] == [{"backup_file": str(backup), "rotation_id": "r"}]
    assert not backup.exists()
    assert "key_cleanup:svc" not in fake_db.store
    assert "key_cleanup:gone" not in fake_db.store
    assert result["failed_cleanups"] == []


async def test_cleanup_old_keys_errors(km, fake_db, monkeypatch):
    fake_db.store["key_cleanup:bad"] = "not-a-dict"
    result = await km.cleanup_old_keys()
    assert result["failed_cleanups"][0]["cleanup_key"] == "key_cleanup:bad"

    fake_db.fail.add("keys")
    result = await km.cleanup_old_keys()
    assert result["status"] == "failed"
