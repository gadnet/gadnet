from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from _cov_persist_config_helpers import install_fast_kdf

from api.infrastructure.persistence import encrypted_file_backend as efb_mod
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.fixture
def backend(tmp_path, monkeypatch):
    install_fast_kdf(monkeypatch)
    return EncryptedFileBackend(data_dir=tmp_path)


def _past() -> float:
    return datetime.now(UTC).timestamp() - 100


@pytest.mark.parametrize(
    ("key", "bucket"),
    [
        ("users:alice", "users"),
        ("devices:aa", "devices"),
        ("session:abc", "session"),
        ("refresh_token:x", "session"),
        ("access_token:y", "session"),
        ("device_info:aa:bb", "device-cache"),
        ("policies:p1", "policies"),
        ("emergency_code", "emergency"),
        ("misc:thing", "general"),
    ],
)
def test_file_path_bucket_per_prefix(backend, key, bucket):
    path = backend._get_file_path(key)
    assert path.parent.name == bucket
    assert path.parent.is_dir()
    assert path.name == key.replace(":", "_") + ".enc"


def test_long_key_is_hashed_but_keeps_readable_prefix(backend):
    key = "general:" + "z" * 300
    path = backend._get_file_path(key)
    stem = path.stem
    assert len(stem) == 40 + 1 + 64
    assert stem.startswith("general_zzz")
    assert backend._HASHED_STEM_RE.search(stem)


def test_spool_temp_path_lives_in_spool_dir(backend):
    target = backend._get_file_path("users:bob")
    temp = backend._make_spool_temp_path(target)
    assert temp.parent == backend.spool_dir
    assert temp.name.startswith("users_bob.") and temp.suffix == ".tmp"
    assert backend._make_spool_temp_path(target) != temp


async def test_set_get_roundtrip_is_encrypted_on_disk(backend):
    assert await backend.set("users:alice", {"name": "alice", "n": 1}) is True
    assert await backend.get("users:alice") == {"name": "alice", "n": 1}
    raw = backend._get_file_path("users:alice").read_bytes()
    assert b"alice" not in raw


async def test_get_missing_key_returns_none(backend):
    assert await backend.get("users:nobody") is None
    assert await backend.exists("users:nobody") is False
    assert await backend.ttl_seconds("users:nobody") is None


async def test_bytes_values_survive_roundtrip(backend):
    await backend.set("misc:blob", {"b": b"\x00\x01binary"})
    assert await backend.get("misc:blob") == {"b": b"\x00\x01binary"}


async def test_ttl_semantics(backend):
    await backend.set("misc:forever", "v")
    assert await backend.ttl_seconds("misc:forever") == -1
    await backend.set("misc:soon", "v", ex=3600)
    ttl = await backend.ttl_seconds("misc:soon")
    assert 3500 < ttl <= 3600
    assert await backend.exists("misc:soon") is True


async def test_expired_key_is_hidden_by_get_and_exists(backend):
    path = backend._get_file_path("misc:old")
    await backend._save_encrypted_file(
        path, {"misc:old": "v", "misc:old:expires": _past()}
    )
    assert await backend.get("misc:old") is None
    assert await backend.exists("misc:old") is False
    assert await backend.ttl_seconds("misc:old") < 0


async def test_single_item_file_is_served_whole(backend):
    path = backend._get_file_path("misc:single")
    await backend._save_encrypted_file(path, ["a", "b"])
    assert await backend.get("misc:single") == ["a", "b"]
    assert await backend.exists("misc:single") is True
    assert await backend.ttl_seconds("misc:single") == -1


async def test_dict_file_without_the_key_is_returned_whole(backend):
    path = backend._get_file_path("misc:other")
    await backend._save_encrypted_file(path, {"foreign": 1})
    assert await backend.get("misc:other") == {"foreign": 1}
    assert await backend.exists("misc:other") is False


async def test_set_over_non_dict_file_wraps_existing_value(backend):
    path = backend._get_file_path("misc:wrap")
    await backend._save_encrypted_file(path, "legacy")
    assert await backend.set("misc:wrap", "new") is True
    data = await backend._load_encrypted_file(path)
    assert data == {"misc:wrap": "new"}


async def test_delete_removes_key_and_expiry_and_file(backend):
    await backend.set("misc:del", "v", ex=60)
    path = backend._get_file_path("misc:del")
    assert path.exists()
    assert await backend.delete("misc:del") is True
    assert not path.exists()
    assert await backend.delete("misc:del") is True


async def test_delete_keeps_other_keys_sharing_a_file(backend):
    path = backend._get_file_path("misc:pair")
    await backend._save_encrypted_file(
        path, {"misc:pair": 1, "misc:pair:expires": 9e12, "x": 2}
    )
    assert await backend.delete("misc:pair") is True
    assert await backend._load_encrypted_file(path) == {"x": 2}


async def test_delete_single_item_file_in_lbu_excluded_bucket(backend):
    path = backend._get_file_path("session:abc")
    await backend._save_encrypted_file(path, "plain-session")
    assert await backend.delete("session:abc") is True
    assert not path.exists()


async def test_unlink_guarded_tolerates_missing_file(backend, tmp_path):
    missing = tmp_path / "encrypted" / "general" / "nothing.enc"
    await EncryptedFileBackend._unlink_guarded(missing)
    excluded = tmp_path / "encrypted" / "session" / "nothing.enc"
    await EncryptedFileBackend._unlink_guarded(excluded)
    assert not missing.exists() and not excluded.exists()


async def test_get_and_set_swallow_path_errors(backend, monkeypatch):
    def boom(key):
        raise OSError("disk gone")

    monkeypatch.setattr(backend, "_get_file_path", boom)
    assert await backend.get("misc:x") is None
    assert await backend.set("misc:x", 1) is False
    assert await backend.delete("misc:x") is False
    assert await backend.exists("misc:x") is False
    assert await backend.ttl_seconds("misc:x") is None


async def test_corrupted_file_is_moved_to_backup(backend):
    path = backend._get_file_path("misc:corrupt")
    path.write_bytes(b"not-a-valid-envelope-at-all-but-long-enough-to-try")
    old_backup = path.with_suffix(".enc.bak")
    old_backup.write_bytes(b"older backup")
    assert await backend.get("misc:corrupt") is None
    assert not path.exists()
    assert old_backup.exists()
    assert old_backup.read_bytes() != b"older backup"
    assert str(path) not in backend._failed_files


async def test_corrupted_file_after_dir_recovery_is_deleted(backend):
    path = backend._get_file_path("misc:stale")
    path.write_bytes(b"garbage-garbage-garbage-garbage-garbage-garbage")
    backend._recovered_dirs.add(str(path.parent))
    assert await backend._load_encrypted_file(path) is None
    assert not path.exists()
    assert not path.with_suffix(".enc.bak").exists()


async def test_failed_file_short_circuits_and_empty_file_is_none(backend):
    path = backend._get_file_path("misc:known-bad")
    path.write_bytes(b"x")
    backend._failed_files.add(str(path))
    assert await backend._load_encrypted_file(path) is None
    assert path.exists()
    empty = backend._get_file_path("misc:empty")
    empty.write_bytes(b"")
    assert await backend._load_encrypted_file(empty) is None


async def test_unlocked_loader_handles_vanishing_file(backend, tmp_path):
    ghost = tmp_path / "encrypted" / "general" / "ghost.enc"
    assert await backend._load_encrypted_file_unlocked(ghost) is None


async def test_key_mismatch_blocks_reads_and_writes(backend):
    await backend.set("misc:k", 1)
    backend._key_mismatch_detected = True
    assert await backend._load_encrypted_file(backend._get_file_path("misc:k")) is None
    assert await backend.set("misc:k", 2) is False
    with pytest.raises(RuntimeError, match="mismatch"):
        backend._decrypt_data_sync(b"anything")


def test_encrypt_sync_reraises_crypto_errors(backend):
    from api.core.exceptions import SecurityError

    backend._encryption_key = b"too-short"
    with pytest.raises(SecurityError):
        backend._encrypt_data_sync({"a": 1})


async def test_save_returns_false_when_encryption_fails(backend):
    path = backend._get_file_path("misc:unserialisable")
    backend._encryption_key = b"too-short"
    assert await backend._save_encrypted_file(path, {"o": 1}) is False
    assert not path.exists()


async def test_save_cleans_spool_file_on_generic_write_error(backend, monkeypatch):
    def broken_write(temp_path, file_path, payload):
        Path(temp_path).write_bytes(payload)
        raise OSError("disk full")

    monkeypatch.setattr(backend, "_write_atomic_sync", broken_write)
    path = backend._get_file_path("misc:full")
    assert await backend._save_encrypted_file(path, {"a": 1}) is False
    assert list(backend.spool_dir.iterdir()) == []


async def test_save_mkdir_permission_error_without_doas_fix(backend, monkeypatch):
    path = backend._get_file_path("misc:perm")
    path.parent.chmod(0o755)
    monkeypatch.setattr(efb_mod.os, "chmod", _raise(PermissionError("nope")))
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: False),
    )
    assert await backend._save_encrypted_file(path, {"a": 1}) is False


async def test_save_recovers_after_missing_directory(backend, monkeypatch):
    real_write = backend._write_atomic_sync
    calls = {"n": 0}

    def flaky_write(temp_path, file_path, payload):
        calls["n"] += 1
        if calls["n"] == 1:
            raise FileNotFoundError("dentry lost")
        return real_write(temp_path, file_path, payload)

    fixes: list[Path] = []
    monkeypatch.setattr(backend, "_write_atomic_sync", flaky_write)
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: fixes.append(p) or True),
    )
    path = backend._get_file_path("misc:recover")
    assert await backend._save_encrypted_file(path, {"v": 7}) is True
    assert fixes == [path.parent]
    assert str(path.parent) in backend._recovered_dirs
    assert await backend._load_encrypted_file(path) == {"v": 7}

    calls["n"] = 0
    assert await backend._save_encrypted_file(path, {"v": 8}) is True
    assert fixes == [path.parent]


async def test_save_recovery_retries_once_on_stale_dentry(backend, monkeypatch):
    real_write = backend._write_atomic_sync
    calls = {"n": 0}

    def flaky_write(temp_path, file_path, payload):
        calls["n"] += 1
        if calls["n"] <= 2:
            raise FileNotFoundError("still stale")
        return real_write(temp_path, file_path, payload)

    monkeypatch.setattr(backend, "_write_atomic_sync", flaky_write)
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: True),
    )
    path = backend._get_file_path("misc:retry")
    assert await backend._save_encrypted_file(path, [1, 2]) is True
    assert calls["n"] == 3


async def test_save_recovery_fails_when_doas_fails(backend, monkeypatch):
    monkeypatch.setattr(
        backend, "_write_atomic_sync", _raise(FileNotFoundError("gone"))
    )
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: False),
    )
    path = backend._get_file_path("misc:nodoas")
    assert await backend._save_encrypted_file(path, 1) is False
    assert str(path.parent) not in backend._recovered_dirs


async def test_save_recovery_gives_up_when_retry_also_fails(backend, monkeypatch):
    monkeypatch.setattr(
        backend, "_write_atomic_sync", _raise(FileNotFoundError("gone"))
    )
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: True),
    )
    path = backend._get_file_path("misc:hopeless")
    assert await backend._save_encrypted_file(path, 1) is False
    assert str(path.parent) not in backend._recovered_dirs


async def test_save_recovery_rejects_unwritable_dir(backend, monkeypatch):
    monkeypatch.setattr(
        backend, "_write_atomic_sync", _raise(FileNotFoundError("gone"))
    )
    monkeypatch.setattr(
        EncryptedFileBackend,
        "_fix_directory_permissions_with_doas",
        staticmethod(lambda p: True),
    )
    real_access = os.access

    def no_write(path, mode, *a, **k):
        if mode == os.W_OK:
            return False
        return real_access(path, mode, *a, **k)

    monkeypatch.setattr(efb_mod.os, "access", no_write)
    path = backend._get_file_path("misc:ro")
    assert await backend._save_encrypted_file(path, 1) is False


def _raise(exc):
    def _f(*args, **kwargs):
        raise exc

    return _f


async def test_set_operations(backend):
    assert await backend.sadd("misc:set", "a", "b") == 2
    assert await backend.sadd("misc:set", "b", "c") == 1
    assert await backend.smembers("misc:set") == {"a", "b", "c"}
    assert await backend.sismember("misc:set", "c") is True
    assert await backend.srem("misc:set", "a", "zzz") == 1
    assert await backend.smembers("misc:set") == {"b", "c"}
    assert await backend.srem("misc:empty", "x") == 0
    assert await backend.smembers("misc:empty") == set()


async def test_set_operations_on_scalar_values(backend):
    await backend.set("misc:scalar", "only")
    assert await backend.smembers("misc:scalar") == {"only"}
    assert await backend.sadd("misc:scalar", "x") == 1
    assert await backend.smembers("misc:scalar") == {"x"}
    await backend.set("misc:scalar2", "only")
    assert await backend.srem("misc:scalar2", "only") == 0


async def test_set_operations_swallow_errors(backend, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(backend, "_get_file_lock", boom)
    monkeypatch.setattr(backend, "smembers", boom)
    assert await backend.sadd("k", "a") == 0
    assert await backend.srem("k", "a") == 0
    assert await backend.sismember("k", "a") is False


async def test_smembers_swallows_errors(backend, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(backend, "get", boom)
    assert await backend.smembers("k") == set()


async def test_keys_and_delete_pattern(backend):
    await backend.set("users:alice", 1)
    await backend.set("users:bob", 2, ex=60)
    await backend.set("misc:keep", 3)
    single = backend._get_file_path("misc:lone")
    await backend._save_encrypted_file(single, "scalar")
    (backend.data_dir / "stray-file.txt").write_text("not a dir")

    assert await backend.keys("users:*") == ["users:alice", "users:bob"]
    every = await backend.keys("*")
    assert {"users:alice", "users:bob", "misc:keep", "misc:lone"} <= set(every)
    assert await backend.keys("misc:lo*") == ["misc:lone"]
    assert backend._matches_pattern("abc", "*") is True
    assert backend._matches_pattern("abc", "a*c") is True
    assert backend._matches_pattern("abc", "a*b*c") is False
    assert backend._matches_pattern("abc", "abc") is True

    assert await backend.delete_pattern("users:*") == 2
    assert await backend.keys("users:*") == []
    assert await backend.delete_pattern("nothing:*") == 0


async def test_keys_returns_empty_list_on_error(backend, monkeypatch):
    monkeypatch.setattr(backend, "data_dir", backend.data_dir / "missing")
    assert await backend.keys("*") == []
    assert await backend.cleanup_expired_keys() == 0


async def test_delete_pattern_swallow(backend, monkeypatch):
    async def boom(pattern):
        raise RuntimeError("x")

    monkeypatch.setattr(backend, "keys", boom)
    assert await backend.delete_pattern("a:*") == 0


async def test_keys_skips_unreadable_files(backend, monkeypatch):
    await backend.set("users:alice", 1)

    async def boom(path):
        raise RuntimeError("read failed")

    monkeypatch.setattr(backend, "_load_encrypted_file", boom)
    assert await backend.keys("users:*") == []
    assert await backend.cleanup_expired_keys() == 0


async def test_cleanup_expired_keys(backend):
    shared = backend._get_file_path("misc:a")
    await backend._save_encrypted_file(
        shared,
        {
            "misc:a": 1,
            "misc:a:expires": _past(),
            "misc:b": 2,
            "misc:b:expires": 9e12,
        },
    )
    alone = backend._get_file_path("misc:c")
    await backend._save_encrypted_file(alone, {"misc:c": 1, "misc:c:expires": _past()})
    orphan = backend._get_file_path("misc:d")
    await backend._save_encrypted_file(orphan, {"misc:z:expires": _past()})
    await backend._save_encrypted_file(backend._get_file_path("misc:e"), "scalar")

    assert await backend.cleanup_expired_keys() == 2
    assert await backend._load_encrypted_file(shared) == {
        "misc:b": 2,
        "misc:b:expires": 9e12,
    }
    assert not alone.exists()
    assert not orphan.exists()


async def test_find_and_delete_user_files_is_anchored(backend):
    await backend.set("users:admin", {"u": 1})
    await backend.set("users:admin2", {"u": 2})
    await backend.set("webauthn_credentials:admin:cred1", {"c": 1})
    found = {p.name for p in await backend.find_user_files("admin")}
    assert found == {"users_admin.enc", "webauthn_credentials_admin_cred1.enc"}

    result = await backend.delete_user_files("admin")
    assert result["username"] == "admin"
    assert len(result["deleted_files"]) == 2
    assert result["failed_deletions"] == []
    assert result["total_size_deleted"] > 0
    assert await backend.get("users:admin2") == {"u": 2}
    assert await backend.get("users:admin") is None


async def test_delete_user_files_none_found(backend):
    result = await backend.delete_user_files("ghost")
    assert result["deleted_files"] == [] and result["total_size_deleted"] == 0


async def test_delete_user_files_records_per_file_failure(backend, monkeypatch):
    await backend.set("users:carol", 1)

    async def boom(path):
        raise OSError("busy")

    monkeypatch.setattr(EncryptedFileBackend, "_unlink_guarded", staticmethod(boom))
    result = await backend.delete_user_files("carol")
    assert result["deleted_files"] == []
    assert result["failed_deletions"][0]["error"] == "busy"


async def test_user_file_helpers_survive_errors(backend, monkeypatch):
    monkeypatch.setattr(backend, "data_dir", backend.data_dir / "missing")
    assert await backend.find_user_files("x") == []

    async def boom(username):
        raise RuntimeError("index broken")

    monkeypatch.setattr(backend, "find_user_files", boom)
    result = await backend.delete_user_files("x")
    assert result["error"] == "index broken"


async def test_rotate_encryption_key_keeps_store_readable(backend):
    await backend.set("users:alice", {"n": 1})
    assert await backend.rotate_encryption_key(os.urandom(32)) is True
    assert await backend.get("users:alice") == {"n": 1}


async def test_re_encrypt_all_data_then_adopt_key(backend, tmp_path):
    await backend.set("users:alice", {"n": 1})
    await backend.set("misc:x", [1, 2])
    (backend.data_dir / "general" / "empty.enc").write_bytes(b"")
    old_key = backend._encryption_key
    new_key = os.urandom(32)

    result = await backend.re_encrypt_all_data(old_key, new_key, batch_size=1)
    assert result["total_files"] == 4
    assert result["re_encrypted"] == 2
    assert result["skipped"] == 2
    assert result["failed"] == 0

    (backend.data_dir / ".key_canary.enc").unlink()
    other = EncryptedFileBackend(data_dir=tmp_path)
    other._key_mismatch_detected = True
    (backend.data_dir / ".key_canary.enc").unlink()
    assert other.reload_encryption_key(new_key) is True
    assert other._key_mismatch_detected is False
    assert await other.get("misc:x") == [1, 2]
    assert await other.get("users:alice") == {"n": 1}


async def test_rotate_rolls_back_on_failure(backend):
    import base64

    await backend.set("users:alice", {"n": 1})
    bad = backend.data_dir / "general" / "broken.enc"
    bad.write_bytes(base64.b64encode(os.urandom(48)))
    old_key = backend._encryption_key

    assert await backend.rotate_encryption_key(os.urandom(32)) is False
    assert backend._encryption_key == old_key
    assert await backend.get("users:alice") == {"n": 1}


async def test_rotate_without_key_and_with_exception(backend, monkeypatch):
    old = backend._encryption_key
    backend._encryption_key = None
    assert await backend.rotate_encryption_key(os.urandom(32)) is False
    backend._encryption_key = old

    async def boom(*a, **k):
        raise RuntimeError("io")

    monkeypatch.setattr(backend, "re_encrypt_all_data", boom)
    assert await backend.rotate_encryption_key(os.urandom(32)) is False
    assert backend._encryption_key == old


def test_reload_encryption_key_refuses_empty(backend):
    key = backend._encryption_key
    assert backend.reload_encryption_key("") is False
    assert backend._encryption_key == key


def test_reload_encryption_key_survives_canary_error(backend, monkeypatch):
    def boom():
        raise RuntimeError("canary")

    monkeypatch.setattr(backend, "_verify_or_create_key_canary", boom)
    new_key = os.urandom(32)
    assert backend.reload_encryption_key(new_key) is True
    assert backend._encryption_key == new_key


async def test_locks_lock_recreated_for_new_loop(backend):
    import asyncio

    stale = asyncio.Lock()
    stale._loop = object()
    backend._locks_lock = stale
    backend._file_locks["x"] = asyncio.Lock()
    lock = backend._get_locks_lock()
    assert lock is not stale
    assert backend._file_locks == {}


def test_locks_lock_outside_a_loop(backend):
    backend._locks_lock = None
    lock = backend._get_locks_lock()
    assert lock is backend._locks_lock
