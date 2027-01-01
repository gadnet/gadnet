import time

from test_archive_absolute_expiry import backend


async def test_unchanged_snapshot_preserves_bytes_deadline_and_copy(tmp_path):
    deadline = time.time() + 7200
    shared = {"key": {"nested": [b"\x00\xff"]}, "key:expires": deadline}
    obj = backend(tmp_path, shared)
    obj._load_encrypted_file_unlocked.side_effect = lambda _: shared
    ok, record = await obj.set_if_changed_with_snapshot(
        "key", {"nested": [b"\x00\xff"]}, deadline - time.time()
    )
    assert ok and record == ({"nested": [b"\x00\xff"]}, deadline)
    shared["key"]["nested"].append(b"later mutation")
    assert record == ({"nested": [b"\x00\xff"]}, deadline)
    obj._load_encrypted_file_unlocked.assert_awaited_once()
    obj._load_encrypted_file.assert_not_awaited()
    obj._save_encrypted_file_unlocked.assert_not_awaited()


async def test_changed_write_does_not_certify_an_unread_new_ciphertext(tmp_path):
    data = {"key": "old"}
    obj = backend(tmp_path, data)
    ok, record = await obj.set_if_changed_with_snapshot("key", "new")
    assert ok and record is None
    assert await obj.get_with_expiry("key") == ("new", None)
    obj._load_encrypted_file.assert_awaited_once()
    obj._save_encrypted_file_unlocked.assert_awaited_once()


async def test_failed_write_does_not_supply_snapshot(tmp_path):
    obj = backend(tmp_path, {"key": "old"})
    obj._save_encrypted_file_unlocked.side_effect = None
    obj._save_encrypted_file_unlocked.return_value = False
    assert await obj.set_if_changed_with_snapshot("key", "new") == (False, None)


async def test_failed_file_state_does_not_certify_unchanged_data(tmp_path):
    obj = backend(tmp_path, {"key": "unchanged"})
    obj._failed_files.add(str(tmp_path / "synthetic.enc"))
    assert await obj.set_if_changed_with_snapshot("key", "unchanged") == (False, None)
    obj._save_encrypted_file_unlocked.assert_not_awaited()
