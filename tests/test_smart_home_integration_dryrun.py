from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.i18n import init_i18n
from api.network.smart_home.capabilities import reapply_smart_home_artefacts
from api.network.zones.models import DeviceZoneAssignment


@pytest.fixture(autouse=True, scope="module")
def _init_i18n_for_module():
    init_i18n()


def _zone(zone_id: str, bridge_name: str) -> MagicMock:
    z = MagicMock()
    z.zone_id = zone_id
    z.bridge_name = bridge_name
    return z


def _assignment(
    mac: str, zone_id: str, *, receiver: bool = False, discoverer: bool = False
):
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
    )


@pytest.mark.asyncio
async def test_dryrun_writes_avahi_conf_with_expected_bridges(tmp_path):
    target_conf = tmp_path / "avahi-daemon.conf"

    zones = {
        "trusted": _zone("trusted", "br-trusted"),
        "iot": _zone("iot", "br-iot"),
        "guest": _zone("guest", "br-guest"),
    }
    devices_iot = [
        _assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True),
        _assignment("AA:BB:CC:DD:EE:02", "iot", receiver=True),
    ]
    devices_trusted = [_assignment("11:22:33:44:55:66", "trusted", discoverer=True)]

    device_service = MagicMock()

    async def _get_zone_devices(zone_id):
        if zone_id == "iot":
            return devices_iot
        if zone_id == "trusted":
            return devices_trusted
        return []

    device_service.get_zone_devices = AsyncMock(side_effect=_get_zone_devices)

    firewall_service = MagicMock()
    firewall_service.apply_smart_home_firewall_rules = AsyncMock(
        return_value=(True, "v4=4 v6=4 rules applied")
    )

    with (
        patch(
            "api.network.smart_home.mdns_reflector._AVAHI_CONF_PATH",
            new=target_conf,
        ),
        patch(
            "api.network.smart_home.capabilities.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.core.config._resolve_mdns_reflector_enabled",
            return_value=True,
        ),
        patch(
            "api.network.smart_home.mdns_reflector.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        ok, msg = await reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zones,
            reason="dryrun_test",
        )

    assert ok is True, f"orchestrator returned not-ok: {msg}"
    assert target_conf.exists(), "avahi-daemon.conf was not written"

    text = target_conf.read_text(encoding="utf-8")
    assert "enable-reflector=yes" in text
    assert "allow-interfaces=br-iot,br-trusted" in text
    assert "br-guest" not in text
    assert "reflect-ipv=yes" in text
    firewall_service.apply_smart_home_firewall_rules.assert_awaited_once()
    fw_kwargs = firewall_service.apply_smart_home_firewall_rules.await_args.kwargs
    assert len(fw_kwargs["devices"]) == 3


@pytest.mark.asyncio
async def test_dryrun_master_off_writes_disabled_stub(tmp_path):
    target_conf = tmp_path / "avahi-daemon.conf"

    zones = {"iot": _zone("iot", "br-iot")}
    devices_iot = [_assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True)]

    device_service = MagicMock()
    device_service.get_zone_devices = AsyncMock(return_value=devices_iot)

    firewall_service = MagicMock()
    firewall_service.apply_smart_home_firewall_rules = AsyncMock(
        return_value=(True, "no devices")
    )

    with (
        patch(
            "api.network.smart_home.mdns_reflector._AVAHI_CONF_PATH",
            new=target_conf,
        ),
        patch(
            "api.network.smart_home.capabilities.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.core.config._resolve_mdns_reflector_enabled",
            return_value=False,
        ),
        patch(
            "api.network.smart_home.mdns_reflector.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        ok, _msg = await reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zones,
            reason="dryrun_master_off",
        )

    assert ok is True
    text = target_conf.read_text(encoding="utf-8")
    assert "enable-reflector=no" in text
    assert "GADNET mDNS reflector" in text
    assert "allow-interfaces=br-iot" in text
    assert "disable-publishing=yes" in text


@pytest.mark.asyncio
async def test_dryrun_idempotent_skips_second_write(tmp_path):
    target_conf = tmp_path / "avahi-daemon.conf"

    zones = {"iot": _zone("iot", "br-iot")}
    devices_iot = [_assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True)]

    device_service = MagicMock()
    device_service.get_zone_devices = AsyncMock(return_value=devices_iot)

    firewall_service = MagicMock()
    firewall_service.apply_smart_home_firewall_rules = AsyncMock(
        return_value=(True, "applied")
    )

    with (
        patch(
            "api.network.smart_home.mdns_reflector._AVAHI_CONF_PATH",
            new=target_conf,
        ),
        patch(
            "api.network.smart_home.capabilities.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.core.config._resolve_mdns_reflector_enabled",
            return_value=True,
        ),
        patch(
            "api.network.smart_home.mdns_reflector.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        await reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zones,
            reason="dryrun_first",
        )
        mtime1 = target_conf.stat().st_mtime_ns
        await reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zones,
            reason="dryrun_second",
        )
        mtime2 = target_conf.stat().st_mtime_ns

    assert mtime1 == mtime2
