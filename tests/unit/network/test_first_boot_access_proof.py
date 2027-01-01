import asyncio
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.core import admin_state
from api.core.database import UnifiedDatabase
from api.network.zones import manager as zone_module
from api.network.zones.models import NetworkTopology

KEY = admin_state.ADMIN_CONFIGURED_KEY


@pytest.fixture
def access_env(monkeypatch, tmp_path):
    marker = tmp_path / ".setup-complete"

    def setting(key, default=None, *args, **kwargs):
        return str(marker) if key == "SETUP_COMPLETE_MARKER" else default

    monkeypatch.setattr("api.core.config._get_system_value", setting)
    database = object.__new__(UnifiedDatabase)
    monkeypatch.setattr(database, "_get_operation_lock", lambda: None)
    monkeypatch.setattr(database, "_should_attempt_redis", AsyncMock(return_value=True))
    database.redis_backend = fingerprint_db()
    database.file_backend = fingerprint_db()
    monkeypatch.setattr(database, "get", AsyncMock(return_value=None))
    monkeypatch.setattr(zone_module, "db", database)
    manager = object.__new__(zone_module.ZoneManager)
    manager._topology = NetworkTopology.FLAT_NETWORK
    manager.base_interface = "br-lan"
    manager._firewall_svc = AsyncMock()

    return manager, database, marker


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "completed_marker",
        "divergent_false",
        "unconfirmed_absence",
        "missing_file",
        "redis_offline",
        "hidden_true",
        "read_error",
    ],
)
async def test_unproven_first_boot_access_cannot_install_permits(access_env, fault):
    manager, database, marker = access_env

    if fault == "completed_marker":
        marker.write_text("1")
    elif fault == "divergent_false":
        database.get.return_value = False
        database.redis_backend.store[KEY] = False
        database.file_backend.store[KEY] = True
    elif fault == "unconfirmed_absence":
        database.file_backend.absence_confirmed.return_value = False
        database.file_backend.absence_confirmed.side_effect = None
    elif fault == "missing_file":
        database.file_backend = None
    elif fault == "redis_offline":
        database._should_attempt_redis.return_value = False
    elif fault == "hidden_true":
        database.file_backend.store[KEY] = True
    else:
        database.get.side_effect = OSError("state unavailable")
    await manager._ensure_first_boot_zone_access()
    manager._firewall_svc.nft_refresh_shared_chains.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", [None, False, {"configured": False}])
async def test_confirmed_first_boot_preserves_initial_access(access_env, flag):
    manager, database, _marker = access_env

    database.get.return_value = flag
    if flag is not None:
        database.redis_backend.store[KEY] = flag
        database.file_backend.store[KEY] = flag
    await manager._ensure_first_boot_zone_access()
    manager._firewall_svc.nft_refresh_shared_chains.assert_awaited_once_with(True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "flag", [True, {}, [], 0, "", "false", {"configured": 0}, {"configured": None}]
)
async def test_invalid_or_configured_state_never_uses_a_permissive_proof(
    access_env, monkeypatch, flag
):
    _manager, database, _marker = access_env
    database.get.return_value = flag
    confirm = AsyncMock(return_value=True)
    monkeypatch.setattr(database, "confirm_durable_value", confirm)
    assert await admin_state.pre_admin_access_confirmed(database) is False
    confirm.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [None, "", "relative-marker"])
async def test_invalid_setup_marker_path_denies_new_permits(
    access_env, monkeypatch, value
):
    _manager, database, _marker = access_env
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda *args, **kwargs: value
    )
    assert await admin_state.pre_admin_access_confirmed(database) is False
    database.get.assert_not_awaited()


@pytest.mark.asyncio
async def test_unreadable_setup_marker_denies_new_permits(access_env, monkeypatch):
    _manager, database, marker = access_env
    stat = admin_state.os.lstat

    def unreadable(path, *args, **kwargs):
        if str(path) == str(marker):
            raise PermissionError("marker unavailable")
        return stat(path, *args, **kwargs)

    monkeypatch.setattr(admin_state.os, "lstat", unreadable)
    assert await admin_state.pre_admin_access_confirmed(database) is False
    database.get.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["directory", "dangling_symlink"])
async def test_any_marker_entry_blocks_new_first_boot_access(access_env, kind):
    _manager, database, marker = access_env
    if kind == "directory":
        marker.mkdir()
    else:
        marker.symlink_to("missing-target")
    assert await admin_state.pre_admin_access_confirmed(database) is False
    database.get.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("ack", [False, None, 1])
async def test_first_boot_proof_requires_literal_confirmation(
    access_env, monkeypatch, ack
):
    _manager, database, _marker = access_env
    monkeypatch.setattr(database, "confirm_durable_value", AsyncMock(return_value=ack))
    assert await admin_state.pre_admin_access_confirmed(database) is False


@pytest.mark.asyncio
async def test_setup_finishing_during_storage_confirmation_blocks_new_permits(
    access_env, monkeypatch
):
    _manager, database, marker = access_env

    async def confirm(*args):
        marker.write_text("1")
        return True

    monkeypatch.setattr(database, "confirm_durable_value", confirm)
    assert await admin_state.pre_admin_access_confirmed(database) is False


@pytest.mark.asyncio
async def test_cancelled_first_boot_proof_cannot_install_permits(
    access_env, monkeypatch
):
    manager, database, _marker = access_env
    monkeypatch.setattr(
        database, "confirm_durable_value", AsyncMock(side_effect=asyncio.CancelledError)
    )
    with pytest.raises(asyncio.CancelledError):
        await manager._ensure_first_boot_zone_access()
    manager._firewall_svc.nft_refresh_shared_chains.assert_not_awaited()


@pytest.mark.asyncio
async def test_pre_admin_proof_uses_the_default_database_when_not_injected(
    access_env, monkeypatch
):
    _manager, database, _marker = access_env
    monkeypatch.setattr(admin_state, "db", database)
    assert await admin_state.pre_admin_access_confirmed() is True


@pytest.mark.asyncio
async def test_actual_encrypted_file_corruption_cannot_confirm_first_boot(
    access_env, tmp_path
):
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    _manager, database, _marker = access_env
    database.file_backend = EncryptedFileBackend(data_dir=tmp_path / "state")
    assert await admin_state.pre_admin_access_confirmed(database) is True
    path = database.file_backend._get_file_path(KEY)
    corrupt = b"corrupt encrypted admin state"
    path.write_bytes(corrupt)
    assert await admin_state.pre_admin_access_confirmed(database) is False
    assert path.read_bytes() == corrupt
    database.redis_backend.set.assert_not_awaited()
