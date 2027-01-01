import gzip
import json

from _cov_core_helpers import make_db

from api.core.config import get_config
from api.infrastructure.security.crypto_utils import CryptoUtils


async def test_archive_consumes_unchanged_snapshot_once(tmp_path, monkeypatch):
    db = make_db(monkeypatch)
    directory = tmp_path / "backups"
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(directory))
    db.file_backend.data["plain:x"] = "fresh revision"
    monkeypatch.setattr(
        type(db.file_backend),
        "validate_archive_snapshot",
        lambda self, key: None,
        raising=False,
    )
    snapshots = {"plain:x": ({"binary": b"\x00\xff"}, None)}
    reads = []
    original = db.file_backend.get_with_expiry

    async def read(key):
        reads.append(key)
        return await original(key)

    monkeypatch.setattr(db.file_backend, "get_with_expiry", read)
    assert await db._create_encrypted_backup(
        data={"plain:x": "unused"}, unchanged_snapshots=snapshots
    )
    assert snapshots == {} and reads == []
    archive = next(directory.glob("*.enc"))
    plain = CryptoUtils.decrypt_data(
        archive.read_text(), get_config().security.ENCRYPTION_KEY
    )
    from api.core.db_utils.bytes_json import bytes_object_hook

    payload = json.loads(
        gzip.decompress(plain.encode("latin-1")), object_hook=bytes_object_hook
    )
    assert payload["data"]["plain:x"] == {"binary": b"\x00\xff"}
    assert await db._create_encrypted_backup(
        data={"plain:x": "unused"}, unchanged_snapshots=snapshots
    )
    assert reads == ["plain:x"]


async def test_archive_refuses_snapshot_outside_collected_keys(tmp_path, monkeypatch):
    db = make_db(monkeypatch)
    directory = tmp_path / "backups"
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(directory))
    assert not await db._create_encrypted_backup(
        data={"plain:x": 1}, unchanged_snapshots={"plain:other": (1, None)}
    )
    assert list(directory.glob("*.enc")) == []


async def test_subclass_policy_override_is_not_bypassed(monkeypatch):
    db = make_db(monkeypatch)

    class Parent:
        async def set_if_changed_with_snapshot(self, *args):
            return True, ("must not bypass policy", None)

    class Child(Parent):
        async def set_if_changed(self, *args):
            return False

    db.file_backend = Child()
    snapshots = {}
    assert not await db._file_set("plain:x", 1, None, snapshots)
    assert snapshots == {}


async def test_new_key_mismatch_refuses_previously_captured_snapshot(
    tmp_path, monkeypatch
):
    db = make_db(monkeypatch)
    directory = tmp_path / "backups"
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(directory))

    def invalid(self, key):
        raise ValueError("synthetic key mismatch after capture")

    monkeypatch.setattr(
        type(db.file_backend), "validate_archive_snapshot", invalid, raising=False
    )
    assert not await db._create_encrypted_backup(
        data={"plain:x": 1}, unchanged_snapshots={"plain:x": (1, None)}
    )
    assert list(directory.glob("*.enc")) == []
