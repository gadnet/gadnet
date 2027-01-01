from __future__ import annotations

import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.zones.models import DeviceZoneAssignment
from api.network.zones.services.firewall_service import FirewallService


def _assignment(
    mac: str,
    zone_id: str,
    *,
    receiver: bool = False,
    discoverer: bool = False,
    printer_target: bool = False,
    printer_consumer: bool = False,
) -> DeviceZoneAssignment:
    return DeviceZoneAssignment(
        assignment_id=f"a-{mac.replace(':', '')}",
        device_mac=mac,
        device_name=f"dev-{mac}",
        zone_id=zone_id,
        assigned_by="test",
        assigned_at=datetime.now(UTC),
        is_active=True,
        cast_receiver=receiver,
        cast_discoverer=discoverer,
        printer_target=printer_target,
        printer_consumer=printer_consumer,
    )


def test_knob_override_reaches_the_consumers(tmp_path, monkeypatch):
    from api.network.smart_home import knobs

    override = tmp_path / "mdns_knobs.json"
    override.write_text(
        json.dumps(
            {
                "avahi_log_level": "debug",
                "mdns_filter_drop_log_limit": "1/sec",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("MDNS_KNOBS_OVERRIDE_PATH", str(override))

    resolved = knobs.resolve_mdns_knobs()
    assert resolved["source"] == "override"
    assert knobs.avahi_log_level() == "debug"
    assert knobs.mdns_filter_drop_log_limit() == "1/sec"


def test_absent_override_falls_back_to_system_conf(tmp_path, monkeypatch):
    from api.network.smart_home import knobs

    monkeypatch.setenv(
        "MDNS_KNOBS_OVERRIDE_PATH", str(tmp_path / "does-not-exist.json")
    )
    resolved = knobs.resolve_mdns_knobs()
    assert resolved["source"] == "system.conf"
    assert set(resolved["values"]) == set(knobs.DEFAULTS)


def test_corrupt_override_does_not_break_resolution(tmp_path, monkeypatch):
    from api.network.smart_home import knobs

    override = tmp_path / "mdns_knobs.json"
    override.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("MDNS_KNOBS_OVERRIDE_PATH", str(override))

    resolved = knobs.resolve_mdns_knobs()
    assert resolved["source"] == "system.conf"
    assert resolved["values"]["mdns_filter_drop_log_limit"]


@pytest.mark.asyncio
async def test_empty_rule_set_tears_the_chain_down():
    service = FirewallService(zones_dict={"iot": MagicMock(bridge_name="br-iot")})
    tear_down = AsyncMock(return_value=(True, "torn down"))
    restore = AsyncMock()

    with (
        patch.object(service, "tear_down_smart_home_firewall_rules", tear_down),
        patch(
            "api.network.zones.services.firewall_service.is_admin_configured",
            AsyncMock(return_value=True),
            create=True,
        ),
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        ok, msg = await service.apply_smart_home_firewall_rules(devices=[])

    assert ok is True
    tear_down.assert_awaited_once()
    restore.assert_not_awaited()
    assert "cleared" in msg


def _zone_manager(devices: list[DeviceZoneAssignment]) -> MagicMock:
    device_service = MagicMock()
    device_service.get_zone_devices = AsyncMock(
        side_effect=lambda zone_id: [d for d in devices if d.zone_id == zone_id]
    )
    zm = MagicMock()
    zm.device_service = device_service
    zm.zones = {"iot": MagicMock(bridge_name="br-iot")}
    return zm


@pytest.mark.asyncio
async def test_smart_home_candidates_include_unflagged_devices():
    from api.admin.routes.smart_home import _collect_capability_devices

    unflagged = _assignment("AA:BB:CC:DD:EE:01", "iot")
    with patch(
        "api.network.zones.manager.zone_manager", new=_zone_manager([unflagged])
    ):
        flagged_only = await _collect_capability_devices()
        candidates = await _collect_capability_devices(include_candidates=True)

    assert flagged_only == []
    assert [e.device_mac for e in candidates] == ["AA:BB:CC:DD:EE:01"]
    assert candidates[0].cast_receiver is False


@pytest.mark.asyncio
async def test_printing_candidates_include_unflagged_devices():
    from api.admin.routes.printing import _collect_printer_devices

    unflagged = _assignment("AA:BB:CC:DD:EE:02", "iot")
    with patch(
        "api.network.zones.manager.zone_manager", new=_zone_manager([unflagged])
    ):
        flagged_only = await _collect_printer_devices()
        candidates = await _collect_printer_devices(include_candidates=True)

    assert flagged_only == []
    assert [e.device_mac for e in candidates] == ["AA:BB:CC:DD:EE:02"]
    assert candidates[0].printer_target is False


@pytest.mark.asyncio
async def test_printer_target_bridge_reaches_the_reflector():
    from api.network.smart_home.capabilities import _printer_bridges

    printer = _assignment("AA:BB:CC:DD:EE:03", "iot", printer_target=True)
    zm = _zone_manager([printer])
    bridges = await _printer_bridges(zm.device_service, zm.zones)
    assert bridges == ["br-iot"]
