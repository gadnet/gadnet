from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.smart_home.mdns_reflector import MDNSReflectorConfigManager
from api.network.zones.models import DeviceZoneAssignment
from api.network.zones.services.firewall_service import FirewallService


def _assignment(mac: str, zone_id: str) -> DeviceZoneAssignment:
    return DeviceZoneAssignment(
        assignment_id=f"a-{mac.replace(':', '')}",
        device_mac=mac,
        device_name=f"dev-{mac}",
        zone_id=zone_id,
        assigned_by="test",
        assigned_at=datetime.now(UTC),
        is_active=True,
        cast_receiver=True,
    )


def test_mdns_emitter_returns_disabled_stub_in_stage_one():
    zones_dict = {"iot": MagicMock(bridge_name="br-iot", zone_id="iot")}
    mgr = MDNSReflectorConfigManager(
        device_service=MagicMock(),
        zones_dict=zones_dict,
    )
    text = mgr.generate_avahi_daemon_config(
        devices=[_assignment("AA:BB:CC:DD:EE:01", "iot")],
        admin_configured=False,
    )
    assert "enable-reflector=no" in text
    assert "Stage 1" in text


@pytest.mark.asyncio
async def test_firewall_applier_noops_in_stage_one():
    zones_dict = {"iot": MagicMock(bridge_name="br-iot")}
    svc = FirewallService(zones_dict=zones_dict)

    with patch(
        "api.core.admin_state.is_admin_configured",
        new=AsyncMock(return_value=False),
    ):
        ok, msg = await svc.apply_smart_home_firewall_rules(
            devices=[_assignment("AA:BB:CC:DD:EE:01", "iot")],
        )
    assert ok is True
    assert msg == "stage-1 noop"


@pytest.mark.asyncio
async def test_apply_configuration_short_circuits_in_stage_one():
    zones_dict = {"iot": MagicMock(bridge_name="br-iot", zone_id="iot")}
    mgr = MDNSReflectorConfigManager(
        device_service=MagicMock(),
        zones_dict=zones_dict,
    )

    with (
        patch(
            "api.network.smart_home.mdns_reflector.is_admin_configured",
            new=AsyncMock(return_value=False),
        ),
        patch(
            "api.core.config._resolve_mdns_reflector_enabled",
            return_value=True,
        ),
        patch.object(mgr, "generate_avahi_daemon_config") as render,
        patch(
            "api.network.smart_home.mdns_reflector.atomic_write",
            new=AsyncMock(),
        ) as write,
    ):
        ok, msg = await mgr.apply_configuration()

    assert ok is True
    assert msg == "stage-1 noop"
    render.assert_not_called()
    write.assert_not_called()
