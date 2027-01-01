from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.admin.routes.smart_home import (
    CapabilityUpdateRequest,
    ReflectorToggleRequest,
    _collect_capability_devices,
    _resolve_status_with_source,
    set_device_capability,
    toggle_reflector,
)
from api.i18n import init_i18n
from api.network.zones.models import DeviceZoneAssignment


@pytest.fixture(autouse=True, scope="module")
def _init_i18n_for_module():
    init_i18n()


def _assignment(
    mac: str | None,
    zone_id: str,
    *,
    receiver: bool = False,
    discoverer: bool = False,
    active: bool = True,
) -> DeviceZoneAssignment:
    return DeviceZoneAssignment(
        assignment_id=f"a-{(mac or 'cert').replace(':', '')}_{zone_id}",
        device_mac=mac,
        device_name=f"dev-{mac or 'cert'}",
        zone_id=zone_id,
        assigned_by="test",
        assigned_at=datetime.now(UTC),
        is_active=active,
        cast_receiver=receiver,
        cast_discoverer=discoverer,
    )


def _user(name: str = "alice") -> SimpleNamespace:
    return SimpleNamespace(username=name, role="admin")


def _zone_manager_mock(device_service=None, firewall_service=None, zones=None):
    zm = MagicMock()
    zm.device_service = device_service
    zm.firewall_service = firewall_service
    zm.zones = zones if zones is not None else {}
    return zm


def test_resolve_status_override_file_wins(tmp_path):
    override = tmp_path / "mdns_override"
    override.write_text("1", encoding="utf-8")
    with (
        patch(
            "api.core.config._get_mdns_reflector_override_path",
            return_value=str(override),
        ),
        patch(
            "api.core.config._get_system_value",
            return_value="false",
        ),
    ):
        r = _resolve_status_with_source()
    assert r == {"enabled": True, "source": "override"}


def test_resolve_status_falls_through_to_system_conf(tmp_path):
    override = tmp_path / "absent_override"
    with (
        patch(
            "api.core.config._get_mdns_reflector_override_path",
            return_value=str(override),
        ),
        patch("api.core.config._get_system_value", return_value="true"),
    ):
        r = _resolve_status_with_source()
    assert r == {"enabled": True, "source": "system.conf"}


def test_resolve_status_default_when_sysconf_unset(tmp_path):
    override = tmp_path / "absent_override"
    with (
        patch(
            "api.core.config._get_mdns_reflector_override_path",
            return_value=str(override),
        ),
        patch("api.core.config._get_system_value", return_value=None),
    ):
        r = _resolve_status_with_source()
    assert r == {"enabled": False, "source": "default"}


@pytest.mark.asyncio
async def test_collect_skips_devices_without_mac_or_flag():
    iot_devs = [
        _assignment("AA:BB:CC:DD:EE:01", "iot", receiver=True),
        _assignment(None, "iot", receiver=True),
        _assignment("11:22:33:44:55:66", "iot"),
    ]
    trusted_devs = [_assignment("99:88:77:66:55:44", "trusted", discoverer=True)]

    device_service = MagicMock()

    async def _get(zone_id):
        return iot_devs if zone_id == "iot" else trusted_devs

    device_service.get_zone_devices = AsyncMock(side_effect=_get)

    fake_zm = _zone_manager_mock(
        device_service=device_service,
        zones={"iot": MagicMock(), "trusted": MagicMock()},
    )

    with patch("api.network.zones.manager.zone_manager", new=fake_zm):
        entries = await _collect_capability_devices()

    macs = sorted([e.device_mac for e in entries])
    assert macs == ["99:88:77:66:55:44", "AA:BB:CC:DD:EE:01"]


@pytest.mark.asyncio
async def test_collect_returns_empty_when_no_device_service():
    fake_zm = _zone_manager_mock(device_service=None, zones={"iot": MagicMock()})

    with patch("api.network.zones.manager.zone_manager", new=fake_zm):
        entries = await _collect_capability_devices()

    assert entries == []


@pytest.mark.asyncio
async def test_set_capability_persists_and_calls_reapply():
    target = _assignment("AA:BB:CC:DD:EE:01", "iot", receiver=False, discoverer=False)

    device_service = MagicMock()
    device_service.find_active_device_by_mac = AsyncMock(return_value=("iot", target))
    firewall_service = MagicMock()

    fake_zm = _zone_manager_mock(
        device_service=device_service,
        firewall_service=firewall_service,
        zones={"iot": MagicMock()},
    )

    db_set = AsyncMock()
    db_sadd = AsyncMock()
    reapply = AsyncMock(return_value=(True, "reapplied"))
    audit = AsyncMock()

    with (
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        patch("api.core.database.db", new=MagicMock(set=db_set, sadd=db_sadd)),
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=reapply,
        ),
        patch(
            "api.admin.routes.smart_home.audit_logger",
            new=MagicMock(log_security_event=audit),
        ),
    ):
        resp = await set_device_capability(
            request=CapabilityUpdateRequest(cast_receiver=True, cast_discoverer=True),
            device_mac="AA:BB:CC:DD:EE:01",
            current_user=_user("alice"),
        )

    assert resp.cast_receiver is True
    assert resp.cast_discoverer is True
    db_set.assert_awaited_once()
    db_sadd.assert_awaited_once()
    reapply.assert_awaited_once()
    audit.assert_awaited_once()
    audit_kwargs = audit.await_args.kwargs
    assert audit_kwargs["event_type"] == "smart_home:capability_changed"
    assert audit_kwargs["details"]["cast_receiver"] is True


@pytest.mark.asyncio
async def test_set_capability_returns_404_when_mac_unknown():
    from api.core.exceptions import HTTPNotFoundError

    device_service = MagicMock()
    device_service.find_active_device_by_mac = AsyncMock(return_value=(None, None))
    fake_zm = _zone_manager_mock(
        device_service=device_service,
        firewall_service=MagicMock(),
        zones={"iot": MagicMock()},
    )

    with patch("api.network.zones.manager.zone_manager", new=fake_zm):
        with pytest.raises(HTTPNotFoundError):
            await set_device_capability(
                request=CapabilityUpdateRequest(
                    cast_receiver=True, cast_discoverer=False
                ),
                device_mac="DE:AD:BE:EF:00:00",
                current_user=_user("alice"),
            )


@pytest.mark.asyncio
async def test_toggle_on_writes_override_and_calls_reapply(tmp_path):
    override = tmp_path / "mdns_override"

    fake_zm = _zone_manager_mock(
        device_service=MagicMock(), firewall_service=MagicMock(), zones={}
    )
    reapply = AsyncMock(return_value=(True, "reapplied"))
    disable = AsyncMock(return_value=(True, "disabled"))
    audit = AsyncMock()

    with (
        patch(
            "api.core.config._get_mdns_reflector_override_path",
            return_value=str(override),
        ),
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=reapply,
        ),
        patch(
            "api.network.smart_home.capabilities.disable_smart_home_artefacts",
            new=disable,
        ),
        patch(
            "api.admin.routes.smart_home.audit_logger",
            new=MagicMock(log_security_event=audit),
        ),
    ):
        resp = await toggle_reflector(
            request=ReflectorToggleRequest(enabled=True),
            current_user=_user("alice"),
        )

    assert resp.enabled is True
    assert resp.success is True
    assert override.read_text(encoding="utf-8") == "1"
    reapply.assert_awaited_once()
    disable.assert_not_awaited()
    audit.assert_awaited_once()
    audit_kwargs = audit.await_args.kwargs
    assert audit_kwargs["event_type"] == "smart_home:reflector_toggled"
    assert audit_kwargs["details"]["enabled"] is True
    assert audit_kwargs["severity"] == "high"


@pytest.mark.asyncio
async def test_toggle_off_calls_disable_path(tmp_path):
    override = tmp_path / "mdns_override"

    fake_zm = _zone_manager_mock(
        device_service=MagicMock(), firewall_service=MagicMock(), zones={}
    )
    reapply = AsyncMock(return_value=(True, "reapplied"))
    disable = AsyncMock(return_value=(True, "disabled"))

    with (
        patch(
            "api.core.config._get_mdns_reflector_override_path",
            return_value=str(override),
        ),
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=reapply,
        ),
        patch(
            "api.network.smart_home.capabilities.disable_smart_home_artefacts",
            new=disable,
        ),
        patch(
            "api.admin.routes.smart_home.audit_logger",
            new=MagicMock(log_security_event=AsyncMock()),
        ),
    ):
        resp = await toggle_reflector(
            request=ReflectorToggleRequest(enabled=False),
            current_user=_user("alice"),
        )

    assert resp.enabled is False
    assert override.read_text(encoding="utf-8") == "0"
    disable.assert_awaited_once()
    reapply.assert_not_awaited()
