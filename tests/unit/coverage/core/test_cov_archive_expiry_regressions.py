from __future__ import annotations

import asyncio
import time

import pytest
from _cov_core_helpers import drain_background_tasks, make_db

from api.core import database
from api.core.config import get_config


async def test_encrypted_archive_roundtrip_preserves_temporary_key_expiry(
    tmp_path, monkeypatch
):
    backup_dir = tmp_path / "backups"
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(backup_dir))
    source = make_db(monkeypatch)
    await source.redis_backend.set("plain:temporary", "synthetic", expire=120)
    assert await source.backup_to_file() is True
    archive = next(backup_dir.glob("gadnet_backup_*.json.gz.enc"))
    target = make_db(monkeypatch)
    try:
        assert await target.restore_from_encrypted_backup(archive) is True
        ttl = await target.redis_backend.client.ttl("plain:temporary")
        assert 0 < ttl <= 120, f"Temporary archived value became persistent: TTL={ttl}"
    finally:
        await drain_background_tasks()


async def test_absolute_restore_deadline_survives_redis_write_delay(monkeypatch):
    db = make_db(monkeypatch)
    original = db.redis_backend.client.set

    async def delayed(*args, **kwargs):
        await asyncio.sleep(0.08)
        return await original(*args, **kwargs)

    monkeypatch.setattr(db.redis_backend.client, "set", delayed)
    deadline = time.time() + 10
    try:
        assert await db.set("plain:deadline", "synthetic", expire_at=deadline)
        assert db.redis_backend.client.expiry["plain:deadline"] <= deadline
        assert db._ephemeral_cache._data["plain:deadline"][1] <= deadline
    finally:
        await drain_background_tasks()


async def test_legacy_archive_without_expiry_is_rejected_before_writes(
    tmp_path, monkeypatch
):
    db = make_db(monkeypatch)
    path = tmp_path / "legacy.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {"backup_version": "2.0.0", "data": {"plain:unknown": "synthetic"}},
            get_config().security.ENCRYPTION_KEY,
        )
    )
    seen = []

    async def save(*args, **kwargs):
        seen.append(args)
        return True

    monkeypatch.setattr(db, "set", save)
    assert await db.restore_from_encrypted_backup(path) is False
    assert seen == []


@pytest.mark.parametrize("expiry", [-1, True, "tomorrow", float("nan"), float("inf")])
async def test_invalid_archive_expiry_is_rejected_before_any_write(
    tmp_path, monkeypatch, expiry
):
    db = make_db(monkeypatch)
    path = tmp_path / "invalid.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "backup_version": "3.0.0",
                "data": {"plain:good": 1, "plain:bad": 2},
                "expires_at": {"plain:good": None, "plain:bad": expiry},
            },
            get_config().security.ENCRYPTION_KEY,
        )
    )
    seen = []

    async def save(*args, **kwargs):
        seen.append(args)
        return True

    monkeypatch.setattr(db, "set", save)
    assert await db.restore_from_encrypted_backup(path) is False
    assert seen == []


async def test_expired_archive_record_is_not_written(tmp_path, monkeypatch):
    db = make_db(monkeypatch)
    path = tmp_path / "expired.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "backup_version": "3.0.0",
                "data": {"plain:expired": 1, "plain:good": 2},
                "expires_at": {"plain:expired": time.time() - 1, "plain:good": None},
            },
            get_config().security.ENCRYPTION_KEY,
        )
    )
    seen = []

    async def save(*args, **kwargs):
        seen.append(args)
        return True

    monkeypatch.setattr(db, "set", save)
    assert await db.restore_from_encrypted_backup(path) is True
    assert seen == [("plain:good", 2)]


@pytest.mark.parametrize(
    "version,metadata",
    [
        ("3.0.0", None),
        ("3.0.0", {}),
        ("3.0.0", {"plain:good": None, "plain:extra": None}),
        ("2.0.0", {"plain:good": None}),
    ],
)
async def test_incomplete_or_unsupported_schema_is_rejected_before_writes(
    tmp_path, monkeypatch, version, metadata
):
    db = make_db(monkeypatch)
    path = tmp_path / "schema.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "backup_version": version,
                "data": {"plain:good": 1},
                "expires_at": metadata,
            },
            get_config().security.ENCRYPTION_KEY,
        )
    )
    seen = []

    async def save(*args, **kwargs):
        seen.append(args)
        return True

    monkeypatch.setattr(db, "set", save)
    assert await db.restore_from_encrypted_backup(path) is False
    assert seen == []


async def test_snapshot_failure_aborts_archive_creation(tmp_path, monkeypatch):
    db = make_db(monkeypatch)
    directory = tmp_path / "backups"
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(directory))

    async def fail(key):
        raise OSError("synthetic authenticated snapshot failure")

    monkeypatch.setattr(db.file_backend, "get_with_expiry", fail)
    assert await db._create_encrypted_backup(data={"plain:good": 1}) is False
    assert list(directory.glob("*.enc")) == []


async def test_archive_and_legacy_restore_exclude_session_authority(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(tmp_path))
    source = make_db(monkeypatch)
    key = "plain:persistent"
    session_keys = [
        "session:sid",
        "access_token:hash",
        "refresh_token:hash",
        "refresh_replay:hash",
    ]
    await source.redis_backend.set(key, "keep")
    for excluded in session_keys:
        await source.redis_backend.set(excluded, {"revision": "stale"}, expire=7200)
        await source.file_backend.set(excluded, {"revision": "stale"})

    def read_archive(path):
        import gzip
        import json

        decrypted = database.CryptoUtils.decrypt_data(
            path.read_text(), get_config().security.ENCRYPTION_KEY
        )
        return json.loads(gzip.decompress(decrypted.encode("latin-1")))

    redis_only = "session:redis-only"
    await source.redis_backend.set(redis_only, {"revision": "live"}, expire=7200)
    assert await source.backup_to_file() is True
    archive = next(tmp_path.glob("gadnet_backup_*.json.gz.enc"))
    assert read_archive(archive)["data"] == {key: "keep"}
    assert await source.file_backend.get(redis_only) is None
    archive.unlink()
    assert await source._create_encrypted_backup() is True
    archive = next(tmp_path.glob("gadnet_backup_*.json.gz.enc"))
    assert read_archive(archive)["data"] == {key: "keep"}

    old_data = {key: "restore", **dict.fromkeys(session_keys, "old")}
    legacy = tmp_path / "legacy-session.enc"
    legacy.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "backup_version": "3.0.0",
                "data": old_data,
                "expires_at": dict.fromkeys(old_data),
            },
            get_config().security.ENCRYPTION_KEY,
        )
    )
    restored = make_db(monkeypatch)
    try:
        assert await restored.restore_from_encrypted_backup(legacy) is True
        assert await restored.get(key) == "restore"
        for excluded in session_keys:
            assert await restored.get(excluded) is None
    finally:
        await drain_background_tasks()
