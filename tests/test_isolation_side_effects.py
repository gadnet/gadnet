from __future__ import annotations

from copy import copy
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core import database
from api.core.config import get_config
from api.network.zones.services.device_service import DeviceService


def _cfg(*, fingerprint=True, eviction=True, zone_change_eviction=False):
    config = copy(get_config())
    config.network = config.network.model_copy(
        update={
            "ISOLATION_FINGERPRINT_ENABLED": fingerprint,
            "ISOLATION_ACTIVE_EVICTION_ENABLED": eviction,
            "ZONE_CHANGE_ACTIVE_EVICTION_ENABLED": zone_change_eviction,
        }
    )
    return config


def _install_db(fake):
    prev = database._db_instance
    database.set_db(fake)
    return prev


@pytest.mark.asyncio
async def test_reconcile_invoked_on_every_assignment():
    fw = MagicMock()
    fw.reconcile_isolation_rules = AsyncMock(return_value=(True, "ok"))
    svc = DeviceService({}, firewall_svc=fw)

    fake_db = MagicMock()
    fake_db.keys = AsyncMock(return_value=[])
    fake_db.get = AsyncMock(return_value=None)
    prev = _install_db(fake_db)
    try:
        with patch(
            "api.core.config.get_config",
            return_value=_cfg(fingerprint=False, eviction=False),
        ):
            await svc._apply_isolation_side_effects(
                "F6:4D:59:11:22:33", "phone", "trusted"
            )
    finally:
        database._db_instance = prev

    fw.reconcile_isolation_rules.assert_awaited_once()


@pytest.mark.asyncio
async def test_eviction_runs_only_for_isolation():
    fw = MagicMock()
    fw.reconcile_isolation_rules = AsyncMock(return_value=(True, "ok"))
    svc = DeviceService({}, firewall_svc=fw)

    fake_db = MagicMock()
    fake_db.keys = AsyncMock(return_value=[])
    fake_db.get = AsyncMock(return_value=None)
    fake_db.set = AsyncMock(return_value=True)
    prev = _install_db(fake_db)

    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0))
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=_cfg(fingerprint=False, eviction=True),
            ),
            patch(
                "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
                new=exec_mock,
            ),
        ):
            await svc._apply_isolation_side_effects(
                "F6:4D:59:11:22:33", "phone", "trusted"
            )
            assert exec_mock.await_count == 0
            await svc._apply_isolation_side_effects(
                "F6:4D:59:11:22:33", "phone", "isolation"
            )
    finally:
        database._db_instance = prev

    assert exec_mock.await_count == 1
    cmd = exec_mock.await_args.kwargs["cmd"]
    assert cmd == ["hostapd_cli", "-i", "wlan0", "disassociate", "f6:4d:59:11:22:33"]


@pytest.mark.asyncio
async def test_eviction_skipped_when_disabled():
    fw = MagicMock()
    fw.reconcile_isolation_rules = AsyncMock(return_value=(True, "ok"))
    svc = DeviceService({}, firewall_svc=fw)

    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=None)
    prev = _install_db(fake_db)
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0))
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=_cfg(fingerprint=False, eviction=False),
            ),
            patch(
                "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command",
                new=exec_mock,
            ),
        ):
            await svc._apply_isolation_side_effects(
                "F6:4D:59:11:22:33", "phone", "isolation"
            )
    finally:
        database._db_instance = prev

    assert exec_mock.await_count == 0


@pytest.mark.asyncio
async def test_fingerprint_flagged_on_isolate_and_cleared_on_release():
    svc = DeviceService({}, firewall_svc=None)

    sets: dict = {}
    deletes: list = []

    async def fake_get(key):
        if key.startswith("device_isolation_fp"):
            return sets.get(key)
        return {"hostname": "Michals-iPhone", "dhcp_fp": "FPHASH123"}

    async def fake_set(key, value, **kw):
        sets[key] = value
        return True

    async def fake_delete(key):
        deletes.append(key)
        sets.pop(key, None)
        return True

    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=fake_get)
    fake_db.set = AsyncMock(side_effect=fake_set)
    fake_db.set_durable = fake_db.set

    async def confirm(key, value):
        return await fake_db.get(key) == value

    fake_db.confirm_durable_value = AsyncMock(side_effect=confirm)
    fake_db.delete = AsyncMock(side_effect=fake_delete)
    fake_db.delete_durable = fake_db.delete
    prev = _install_db(fake_db)
    try:
        await svc._sync_isolation_fingerprint("F6:4D:59:11:22:33", is_isolation=True)
        assert "device_isolation_fp:FPHASH123" in sets
        assert "device_isolation_fp_mac:FPHASH123" in sets

        await svc._sync_isolation_fingerprint("F6:4D:59:11:22:33", is_isolation=False)
        assert "device_isolation_fp:FPHASH123" in deletes
        assert "device_isolation_fp_mac:FPHASH123" in deletes
    finally:
        database._db_instance = prev


@pytest.mark.asyncio
async def test_fingerprint_cleared_before_reconcile_on_move_out():
    order: list = []
    fw = MagicMock()

    async def _reconcile():
        order.append("reconcile")
        return (True, "ok")

    fw.reconcile_isolation_rules = AsyncMock(side_effect=_reconcile)
    svc = DeviceService({}, firewall_svc=fw)

    async def _sync_fp(mac, is_isolation, **_kw):
        order.append(("fingerprint", is_isolation))

    fake_db = MagicMock()
    fake_db.keys = AsyncMock(return_value=[])
    fake_db.get = AsyncMock(return_value=None)
    prev = _install_db(fake_db)
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=_cfg(fingerprint=True, eviction=False),
            ),
            patch.object(
                svc,
                "_sync_isolation_fingerprint",
                new=AsyncMock(side_effect=_sync_fp),
            ),
        ):
            await svc._apply_isolation_side_effects(
                "F6:4D:59:11:22:33", "phone", "trusted"
            )
    finally:
        database._db_instance = prev

    assert order == [("fingerprint", False), "reconcile"]


def _fp_db(store: dict):

    async def fake_get(key):
        if key.startswith("device_info:"):
            return {"hostname": "Chromecast-Living", "dhcp_fp": "FPSHARED"}
        return store.get(key)

    async def fake_set(key, value, **kw):
        store[key] = value
        return True

    async def fake_delete(key):
        store.pop(key, None)
        return True

    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=fake_get)
    fake_db.set = AsyncMock(side_effect=fake_set)
    fake_db.set_durable = fake_db.set

    async def confirm(key, value):
        return await fake_db.get(key) == value

    fake_db.confirm_durable_value = AsyncMock(side_effect=confirm)
    fake_db.delete = AsyncMock(side_effect=fake_delete)
    fake_db.delete_durable = fake_db.delete
    return fake_db


@pytest.mark.asyncio
async def test_default_isolation_of_a_new_lease_flags_nothing():
    svc = DeviceService({}, firewall_svc=None)
    store: dict = {}
    prev = _install_db(_fp_db(store))
    try:
        await svc._sync_isolation_fingerprint(
            "AA:BB:CC:00:00:02", is_isolation=True, assigned_by="system-auto"
        )
    finally:
        database._db_instance = prev
    assert store == {}


@pytest.mark.asyncio
async def test_releasing_a_twin_keeps_the_isolated_devices_flag():
    svc = DeviceService({}, firewall_svc=None)
    store: dict = {
        "device_isolation_fp:FPSHARED": {"mac": "AA:BB:CC:00:00:01"},
        "device_isolation_fp_mac:FPSHARED": {"mac": "AA:BB:CC:00:00:01"},
    }
    prev = _install_db(_fp_db(store))
    try:
        await svc._sync_isolation_fingerprint(
            "AA:BB:CC:00:00:02", is_isolation=False, assigned_by="admin"
        )
        assert "device_isolation_fp:FPSHARED" in store
        await svc._sync_isolation_fingerprint(
            "aabbcc000001", is_isolation=False, assigned_by="admin"
        )
    finally:
        database._db_instance = prev
    assert store == {}


@pytest.mark.asyncio
async def test_side_effects_pass_the_assigner_to_the_fingerprint_sync():
    svc = DeviceService({}, firewall_svc=None)
    seen: list = []

    async def _sync_fp(mac, is_isolation, assigned_by=None):
        seen.append(assigned_by)

    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=None)
    prev = _install_db(fake_db)
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=_cfg(fingerprint=True, eviction=False),
            ),
            patch.object(
                svc, "_sync_isolation_fingerprint", new=AsyncMock(side_effect=_sync_fp)
            ),
        ):
            await svc._apply_isolation_side_effects(
                "F6:4D:59:11:22:33", "plug", "isolation", assigned_by="system-auto"
            )
    finally:
        database._db_instance = prev
    assert seen == ["system-auto"]
