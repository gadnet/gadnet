import asyncio
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.core.exceptions import NetworkError
from api.network.zones import isolation_fingerprint as fp
from api.network.zones.services import device_service as devices

MAC = "aa:bb:cc:dd:ee:01"
ROTATED = "aa:bb:cc:dd:ee:02"
FLAG = "device_isolation_fp:hash"
POINTER = "device_isolation_fp_mac:hash"


def pair():
    return {FLAG: {"mac": MAC, "revision": "old"}, POINTER: {"mac": MAC}}


async def test_service_removes_owned_orphan_pointer(monkeypatch):
    database = fingerprint_db(
        initial={
            f"device_info:{MAC}": {"dhcp_fp": "hash"},
            POINTER: {"mac": MAC},
        }
    )
    monkeypatch.setattr(devices, "db", database)
    await devices.DeviceService({})._sync_isolation_fingerprint(MAC, False)
    assert POINTER not in database.store


async def test_service_preserves_rotated_holder_when_original_mac_is_approved(
    monkeypatch,
):
    initial = pair()
    initial[POINTER] = {"mac": ROTATED}
    initial[f"device_info:{MAC}"] = {"dhcp_fp": "hash"}
    database = fingerprint_db(initial=initial)
    monkeypatch.setattr(devices, "db", database)
    await devices.DeviceService({})._sync_isolation_fingerprint(MAC, False)
    assert database.store == initial
    database.delete.assert_not_awaited()


@pytest.mark.parametrize("result", [False, None])
async def test_rejected_write_cannot_publish_pointer(result):
    database = fingerprint_db()
    database.set = AsyncMock(return_value=result)
    with pytest.raises(NetworkError, match="write unconfirmed"):
        await fp.sync_fingerprint(database, "hash", MAC, isolated=True)
    assert database.set.await_count == 1
    assert not database.store


async def test_success_without_readback_is_not_confirmed():
    database = fingerprint_db()
    database.set = AsyncMock(return_value=True)
    with pytest.raises(NetworkError, match="write unconfirmed"):
        await fp.sync_fingerprint(database, "hash", MAC, isolated=True)


async def test_partial_deletion_is_retryable_from_owned_orphan():
    database = fingerprint_db(initial=pair())
    delete = database.delete

    async def reject_pointer(key):
        return False if key == POINTER else await delete(key)

    database.delete = AsyncMock(side_effect=reject_pointer)
    with pytest.raises(NetworkError, match="deletion unconfirmed"):
        await fp.sync_fingerprint(database, "hash", MAC, isolated=False)
    assert FLAG not in database.store and POINTER in database.store
    database.delete = delete
    assert await fp.sync_fingerprint(database, "hash", MAC, isolated=False)
    assert not database.store


async def test_partial_creation_can_retry_to_complete_pair():
    database = fingerprint_db()
    write = database.set

    async def reject_pointer(key, value):
        return False if key == POINTER else await write(key, value)

    database.set = AsyncMock(side_effect=reject_pointer)
    with pytest.raises(NetworkError, match="write unconfirmed"):
        await fp.sync_fingerprint(database, "hash", MAC, isolated=True)
    assert FLAG in database.store and POINTER not in database.store
    database.set = write
    assert await fp.sync_fingerprint(database, "hash", MAC, isolated=True)
    assert database.store[POINTER]["mac"] == MAC
    assert database.store[FLAG]["revision"]


@pytest.mark.parametrize("replacement", [None, {"mac": MAC, "revision": "new"}])
async def test_stale_observer_cannot_restore_cleared_or_replaced_pair(replacement):
    database = fingerprint_db(initial=pair())
    snapshot = await fp.read_snapshot(database, "hash")
    if replacement is None:
        await fp.sync_fingerprint(database, "hash", MAC, isolated=False)
    else:
        database.store[FLAG] = replacement
    expected = dict(database.store)
    assert await fp.refresh_pointer(database, "hash", snapshot, ROTATED) is False
    assert database.store == expected


@pytest.mark.parametrize("record", [True, [], {}, {"mac": MAC, "extra": {}}])
async def test_malformed_metadata_is_preserved(record):
    database = fingerprint_db(initial={FLAG: record})
    with pytest.raises(NetworkError, match="Invalid isolation fingerprint"):
        await fp.sync_fingerprint(database, "hash", MAC, isolated=False)
    database.delete.assert_not_awaited()
    assert database.store[FLAG] == record


@pytest.mark.parametrize("isolated", [False, True])
async def test_foreign_holder_is_never_overwritten(isolated):
    initial = pair()
    initial[POINTER] = {"mac": ROTATED}
    database = fingerprint_db(initial=initial)
    assert await fp.sync_fingerprint(database, "hash", MAC, isolated=isolated) is False
    assert database.store == initial
    database.set.assert_not_awaited()
    database.delete.assert_not_awaited()


async def test_creation_and_release_cannot_interleave():
    database = fingerprint_db()
    started, resume = asyncio.Event(), asyncio.Event()
    write = database.set

    async def pause_after_flag(key, value):
        result = await write(key, value)
        if key == FLAG:
            started.set()
            await resume.wait()
        return result

    database.set = AsyncMock(side_effect=pause_after_flag)
    creation = asyncio.create_task(
        fp.sync_fingerprint(database, "hash", MAC, isolated=True)
    )
    release = None
    try:
        async with asyncio.timeout(5):
            await started.wait()
            release = asyncio.create_task(
                fp.sync_fingerprint(database, "hash", MAC, isolated=False)
            )
            await asyncio.sleep(0)
            assert not release.done()
            resume.set()
            await asyncio.gather(creation, release)
        assert not database.store
    finally:
        resume.set()
        await asyncio.gather(
            creation, *([release] if release else []), return_exceptions=True
        )


async def test_stale_observer_cannot_steal_newer_rotation():
    database = fingerprint_db(initial=pair())
    snapshot = await fp.read_snapshot(database, "hash")
    database.store[POINTER] = {"mac": "aa:bb:cc:dd:ee:03"}
    assert await fp.refresh_pointer(database, "hash", snapshot, ROTATED) is False
    assert database.store[POINTER]["mac"] == "aa:bb:cc:dd:ee:03"


async def test_refresh_requires_the_observed_pair_in_both_backends():
    database = fingerprint_db(initial=pair())
    snapshot = await fp.read_snapshot(database, "hash")
    database.confirm_durable_value = AsyncMock(return_value=False)
    with pytest.raises(NetworkError, match="copies are unconfirmed"):
        await fp.refresh_pointer(database, "hash", snapshot, ROTATED)
    database.set.assert_not_awaited()
