from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.core import database
from api.devices.device_fingerprint import compute_dhcp_fingerprint
from api.network.infrastructure.dhcp_events import DHCPEventHandler


@pytest.fixture(autouse=True)
def isolated_security_locks(tmp_path, monkeypatch):
    import api.auth.security_lock as locks

    monkeypatch.setattr(
        locks,
        "get_config",
        lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
    )


@pytest.mark.asyncio
async def test_rotated_mac_is_reisolated_by_fingerprint():
    new_mac = "F6:4D:59:AA:BB:CC"
    hostname = "Michals-iPhone"
    fp = compute_dhcp_fingerprint(mac=new_mac, hostname=hostname, nic_vendor=None)
    assert fp

    async def fake_get(key):
        if key == f"device_isolation_fp:{fp}":
            return {"mac": "AA:BB:CC:DD:EE:01", "flagged_at": "x"}
        if key.startswith("device_info:"):
            return {"hostname": hostname}
        return None

    fake_db = fingerprint_db(fake_get)
    prev = database._db_instance
    database.set_db(fake_db)

    fake_zone_manager = SimpleNamespace(
        get_device_zone=AsyncMock(return_value="trusted"),
        assign_device_to_zone=AsyncMock(),
        _firewall_svc=MagicMock(reconcile_isolation_rules=AsyncMock()),
    )

    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=SimpleNamespace(
                    network=SimpleNamespace(ISOLATION_FINGERPRINT_ENABLED=True)
                ),
            ),
            patch(
                "api.core.admin_state.pre_admin_access_confirmed",
                new=AsyncMock(return_value=False),
            ),
            patch("api.network.zones.zone_manager", fake_zone_manager),
            patch(
                "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
                new=AsyncMock(),
            ),
        ):
            handler = DHCPEventHandler()
            await handler._match_isolation_fingerprint(
                new_mac, "192.168.1.21", hostname, client_id=None
            )
    finally:
        database._db_instance = prev

    fake_zone_manager.assign_device_to_zone.assert_awaited_once()
    kwargs = fake_zone_manager.assign_device_to_zone.await_args.kwargs
    assert kwargs["device_mac"] == new_mac
    assert kwargs["zone_id"] == "isolation"


@pytest.mark.asyncio
async def test_unflagged_fingerprint_is_left_alone():
    mac = "F6:4D:59:AA:BB:CC"

    async def fake_get(key):
        if key.startswith("device_info:"):
            return {"hostname": "Michals-iPhone"}
        return None

    fake_db = fingerprint_db(fake_get)
    prev = database._db_instance
    database.set_db(fake_db)

    fake_zone_manager = SimpleNamespace(
        get_device_zone=AsyncMock(return_value="trusted"),
        assign_device_to_zone=AsyncMock(),
        _firewall_svc=MagicMock(reconcile_isolation_rules=AsyncMock()),
    )
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=SimpleNamespace(
                    network=SimpleNamespace(ISOLATION_FINGERPRINT_ENABLED=True)
                ),
            ),
            patch(
                "api.core.admin_state.pre_admin_access_confirmed",
                new=AsyncMock(return_value=False),
            ),
            patch("api.network.zones.zone_manager", fake_zone_manager),
        ):
            handler = DHCPEventHandler()
            await handler._match_isolation_fingerprint(
                mac, "192.168.1.21", "Michals-iPhone", client_id=None
            )
    finally:
        database._db_instance = prev

    fake_zone_manager.assign_device_to_zone.assert_not_awaited()


async def _run_match(mac, hostname, fake_get, zone):
    fake_db = fingerprint_db(fake_get)
    prev = database._db_instance
    database.set_db(fake_db)
    fake_zone_manager = SimpleNamespace(
        get_device_zone=AsyncMock(return_value=zone),
        assign_device_to_zone=AsyncMock(),
        _firewall_svc=MagicMock(reconcile_isolation_rules=AsyncMock()),
    )
    audit = AsyncMock()
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=SimpleNamespace(
                    network=SimpleNamespace(ISOLATION_FINGERPRINT_ENABLED=True)
                ),
            ),
            patch(
                "api.core.admin_state.pre_admin_access_confirmed",
                new=AsyncMock(return_value=False),
            ),
            patch("api.network.zones.zone_manager", fake_zone_manager),
            patch(
                "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
                new=audit,
            ),
        ):
            await DHCPEventHandler()._match_isolation_fingerprint(
                mac, "192.168.1.40", hostname, client_id=None
            )
    finally:
        database._db_instance = prev
    return fake_zone_manager, fake_db, audit


@pytest.mark.asyncio
async def test_an_approved_twin_is_not_reisolated_by_a_shared_hash():
    approved = "AA:BB:CC:00:00:01"
    hostname = "Chromecast"
    fp = compute_dhcp_fingerprint(mac=approved, hostname=hostname)

    async def fake_get(key):
        if key == f"device_isolation_fp:{fp}":
            return {"mac": "AA:BB:CC:00:00:02"}
        if key == "zone_assignment:AABBCC000001_iot":
            return {"zone_id": "iot", "assigned_by": "admin"}
        if key.startswith("device_info:"):
            return {"hostname": hostname}
        return None

    zm, fake_db, audit = await _run_match(approved, hostname, fake_get, "iot")

    zm.assign_device_to_zone.assert_not_awaited()
    pointer_writes = [
        c
        for c in fake_db.set.await_args_list
        if c.args[0] == f"device_isolation_fp_mac:{fp}"
    ]
    assert pointer_writes == []
    assert audit.await_args.kwargs["event_type"] == "isolation_fingerprint_collision"


@pytest.mark.asyncio
async def test_a_system_assignment_does_not_shield_a_rotated_mac():
    mac = "F6:4D:59:AA:BB:CD"
    hostname = "Michals-iPhone"
    fp = compute_dhcp_fingerprint(mac=mac, hostname=hostname)

    async def fake_get(key):
        if key == f"device_isolation_fp:{fp}":
            return {"mac": "AA:BB:CC:DD:EE:01"}
        if key == "zone_assignment:F64D59AABBCD_guest":
            return {"zone_id": "guest", "assigned_by": "system"}
        if key.startswith("device_info:"):
            return {"hostname": hostname}
        return None

    zm, _db, _audit = await _run_match(mac, hostname, fake_get, "guest")
    zm.assign_device_to_zone.assert_awaited_once()
