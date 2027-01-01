#!/usr/bin/env python3

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.admin.models.requests import ZoneCreateRequest
from api.admin.routes import zones as zones_route
from api.core.exceptions import HTTPValidationError
from api.infrastructure.logging.audit_logger import audit_logger
from api.network.zones.models import NetworkTopology

pytestmark = pytest.mark.asyncio


def _existing_zone(zone_id: str, vlan_id: int):
    return SimpleNamespace(
        zone_id=zone_id,
        zone_name=zone_id.title(),
        vlan_id=vlan_id,
        subnet="192.168.1.0/24",
        to_api_dict=lambda: {"zone_id": zone_id},
    )


@pytest.fixture
def flat_manager(monkeypatch):
    created: dict = {}

    async def _create_zone(zone, **_kw):
        created["zone"] = zone
        return True

    mgr = SimpleNamespace(
        topology=NetworkTopology.FLAT_NETWORK,
        zones={},
        get_zone_info=AsyncMock(return_value=None),
        list_zones=AsyncMock(
            return_value=[
                _existing_zone("admin", 5),
                _existing_zone("trusted", 10),
                _existing_zone("guest", 20),
                _existing_zone("iot", 30),
                _existing_zone("isolation", 40),
            ]
        ),
        create_zone=_create_zone,
    )
    monkeypatch.setattr(zones_route, "zone_manager", mgr)
    monkeypatch.setattr(zones_route, "_enforce_zone_rate_limit", AsyncMock())
    monkeypatch.setattr(audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        zones_route,
        "db",
        MagicMock(
            get=AsyncMock(return_value=None),
            set=AsyncMock(return_value=True),
            delete=AsyncMock(return_value=True),
        ),
    )
    return SimpleNamespace(mgr=mgr, created=created)


def _request(**overrides) -> ZoneCreateRequest:
    payload = {
        "zone_id": "lab",
        "zone_name": "Lab Zone",
        "subnet": "192.168.1.0/24",
        "flat_mode_ip_start": "192.168.1.160",
        "flat_mode_ip_end": "192.168.1.170",
        "subnet_v6": "fd12:3456:789a:40::/64",
        "dhcp_enabled": False,
    }
    payload.update(overrides)
    return ZoneCreateRequest(**payload)


def _user():
    return SimpleNamespace(username="admin", uuid="u-1", roles=["admin"])


async def test_flat_zone_is_created_without_a_vlan_id(flat_manager):
    await zones_route.create_zone(
        _request(), accept_ipv6_unprotected=True, current_user=_user()
    )

    zone = flat_manager.created["zone"]
    assert zone.zone_id == "lab"
    assert zone.flat_mode_ip_start == "192.168.1.160"
    assert zone.flat_mode_ip_end == "192.168.1.170"


@pytest.mark.parametrize("accept_unprotected", [False, True])
async def test_ipv6_notice_respects_admin_override(flat_manager, accept_unprotected):
    zones_route.db.get.return_value = True
    _, notice = await zones_route.create_zone_from_request(
        _request(), accept_ipv6_unprotected=accept_unprotected
    )

    if accept_unprotected:
        assert notice is None
        zones_route.db.get.assert_not_awaited()
    else:
        assert notice and "Zone 'lab'" in notice
        zones_route.db.get.assert_awaited_once_with("zone_ipv6_unprotected:lab")


async def test_allocated_vlan_id_does_not_collide(flat_manager):
    await zones_route.create_zone(
        _request(), accept_ipv6_unprotected=True, current_user=_user()
    )

    zone = flat_manager.created["zone"]
    assert zone.vlan_id not in {5, 10, 20, 30, 40}
    assert 1 <= zone.vlan_id <= 4094


async def test_flat_zone_lands_on_the_shared_bridge(flat_manager):
    await zones_route.create_zone(
        _request(), accept_ipv6_unprotected=True, current_user=_user()
    )

    zone = flat_manager.created["zone"]
    assert zone.bridge_name == "br-lan"
    assert zone.interface_name == "br-lan"


async def test_explicit_vlan_id_is_still_honoured(flat_manager):
    await zones_route.create_zone(
        _request(vlan_id=77), accept_ipv6_unprotected=True, current_user=_user()
    )

    assert flat_manager.created["zone"].vlan_id == 77


async def test_vlan_mode_still_requires_a_vlan_id(flat_manager):
    flat_manager.mgr.topology = NetworkTopology.VLAN_MANAGED

    with pytest.raises(HTTPValidationError) as exc:
        await zones_route.create_zone(
            _request(), accept_ipv6_unprotected=True, current_user=_user()
        )

    assert "vlan_id" in str(exc.value.detail)
    assert "zone" not in flat_manager.created


async def test_request_model_refuses_neither_identity() -> None:
    with pytest.raises(ValueError, match="vlan_id is required"):
        ZoneCreateRequest(
            zone_id="lab",
            zone_name="Lab Zone",
            subnet="192.168.1.0/24",
        )
