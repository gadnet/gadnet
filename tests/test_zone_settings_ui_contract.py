from unittest.mock import AsyncMock

import pytest
from tests.test_zone_create_flat_route_2026_09_12 import (
    _request,
    flat_manager,
)  # noqa: F401
from tests.test_zone_lifecycle_fixes_2026_09_12 import _zone, harness  # noqa: F401

from api.admin.routes import zones as routes
from api.core.exceptions import NetworkError, ValidationError
from api.network.zones.models import NetworkTopology, ZoneUpdateRequest
from api.network.zones.services.dhcp_service import DHCPService


async def test_create_preserves_dns_lease_and_domain(flat_manager):
    request = _request(
        dns_servers=["10.0.0.53"], dhcp_lease_time="30m", dhcp_domain_name="devices.lan"
    )
    await routes.create_zone_from_request(request)
    created = flat_manager.created["zone"]
    assert created.dns_servers == ["10.0.0.53"]
    assert created.dhcp_lease_time == "30m"
    assert created.dhcp_domain_name == "devices.lan"


@pytest.mark.parametrize(
    "fields",
    [
        {"dns_servers": ["invalid"]},
        {"dhcp_lease_time": "12h\nserver=evil"},
        {"dhcp_domain_name": "a,option:x"},
        {"dhcp_max_leases": 0},
    ],
)
def test_create_rejects_invalid_dhcp_options(fields):
    with pytest.raises(ValueError):
        _request(**fields)


async def test_dns_only_update_regenerates_dhcp(harness):
    await harness.mgr.update_zone("guest", {"dns_servers": ["10.0.0.53"]})
    harness.mgr._dhcp_svc.update_zone_dhcp.assert_awaited_once()
    assert harness.mgr.zones["guest"].dns_servers == ["10.0.0.53"]


async def test_name_and_dhcp_toggle_survive_model_and_manager(harness):
    request = ZoneUpdateRequest(zone_name="Visitors", dhcp_enabled=False)
    await harness.mgr.update_zone("guest", request)
    zone = harness.mgr.zones["guest"]
    assert zone.zone_name == "Visitors"
    assert zone.dhcp_enabled is False
    harness.mgr._dhcp_svc.update_zone_dhcp.assert_awaited_once()
    harness.mgr._persistence_svc.sync_zone_to_file_and_redis.assert_awaited_once()


async def test_shared_onboarding_dhcp_cannot_be_disabled(harness):
    with pytest.raises(ValidationError, match="onboarding"):
        await harness.mgr.update_zone("isolation", {"dhcp_enabled": False})
    harness.mgr._dhcp_svc.update_zone_dhcp.assert_not_awaited()


async def test_flat_dhcp_max_is_not_reported_as_applied(harness):
    with pytest.raises(ValidationError, match="shared limit"):
        await harness.mgr.update_zone("guest", {"dhcp_max_leases": 15})


async def test_vlan_dhcp_max_is_applied(harness):
    harness.mgr._topology = NetworkTopology.VLAN_MANAGED
    await harness.mgr.update_zone("guest", {"dhcp_max_leases": 15})
    assert harness.mgr.zones["guest"].dhcp_max_leases == 15
    harness.mgr._dhcp_svc.update_zone_dhcp.assert_awaited_once()


async def test_disabling_dhcp_removes_existing_fragment(tmp_path):
    fragment = tmp_path / "guest.conf"
    fragment.write_text("dhcp-range=192.168.1.51,192.168.1.100,12h")
    service = DHCPService()
    service.DHCP_CONFIG_DIR = str(tmp_path)
    service.restart_dnsmasq = AsyncMock(return_value=True)
    await service.update_zone_dhcp(_zone("guest", dhcp_enabled=False), flat_mode=True)
    assert not fragment.exists()
    service.restart_dnsmasq.assert_awaited_once()


async def test_dhcp_restart_failure_is_not_success(tmp_path):
    fragment = tmp_path / "guest.conf"
    fragment.write_text("old")
    service = DHCPService()
    service.DHCP_CONFIG_DIR = str(tmp_path)
    service.restart_dnsmasq = AsyncMock(return_value=False)
    with pytest.raises(NetworkError, match="restart"):
        await service.update_zone_dhcp(
            _zone("guest", dhcp_enabled=False), flat_mode=True
        )


def test_gateway_and_lease_limit_are_visible_in_api():
    result = _zone(
        "guest", default_gateway="192.168.1.1", dhcp_max_leases=20
    ).to_api_dict()
    assert result["default_gateway"] == "192.168.1.1"
    assert result["dhcp_max_leases"] == 20
