from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

def _make_zone(
    zone_id: str,
    subnet: str,
    *,
    subnet_v6: str | None = None,
    flat_start: str | None = None,
    flat_end: str | None = None,
):
    from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType

    now = datetime.now(UTC)
    return NetworkZone(
        zone_id=zone_id,
        zone_name=zone_id,
        zone_type=ZoneType.ADMIN if zone_id == "admin" else ZoneType.GUEST,
        vlan_id=10 if zone_id == "admin" else 20,
        subnet=subnet,
        interface_name="br-lan",
        bridge_name="br-lan",
        flat_mode_ip_start=flat_start,
        flat_mode_ip_end=flat_end,
        subnet_v6=subnet_v6,
        status=ZoneStatus.ACTIVE,
        created_at=now,
        last_modified=now,
    )


def _real_zone_manager_with(zones: dict):
    from api.network.zones.manager import ZoneManager

    zm = ZoneManager()
    zm.zones = zones
    zm._initialized = True
    zm._device_svc = MagicMock()
    zm._device_svc.get_zone_device_count = AsyncMock(return_value=0)
    return zm


class TestGetZoneForIp:
    @pytest.mark.asyncio
    async def test_matches_admin_subnet(self, monkeypatch):
        zm = _real_zone_manager_with(
            {
                "admin": _make_zone("admin", "192.168.1.0/24"),
                "guest": _make_zone("guest", "192.168.2.0/24"),
            }
        )
        monkeypatch.setattr(zm, "_is_flat_mode", lambda: False)
        assert await zm.get_zone_for_ip("192.168.1.76") == "admin"
        assert await zm.get_zone_for_ip("192.168.2.5") == "guest"

    @pytest.mark.asyncio
    async def test_returns_none_when_no_zone_matches(self, monkeypatch):
        zm = _real_zone_manager_with({"admin": _make_zone("admin", "192.168.1.0/24")})
        monkeypatch.setattr(zm, "_is_flat_mode", lambda: False)
        assert await zm.get_zone_for_ip("10.99.99.1") is None

    @pytest.mark.asyncio
    async def test_returns_none_for_garbage_ip(self):
        zm = _real_zone_manager_with({"admin": _make_zone("admin", "192.168.1.0/24")})
        assert await zm.get_zone_for_ip("not-an-ip") is None

    @pytest.mark.asyncio
    async def test_flat_mode_uses_ip_range_not_subnet(self, monkeypatch):
        zm = _real_zone_manager_with(
            {
                "admin": _make_zone(
                    "admin",
                    "192.168.1.0/24",
                    flat_start="192.168.1.10",
                    flat_end="192.168.1.49",
                ),
                "guest": _make_zone(
                    "guest",
                    "192.168.1.0/24",
                    flat_start="192.168.1.50",
                    flat_end="192.168.1.99",
                ),
            }
        )
        monkeypatch.setattr(zm, "_is_flat_mode", lambda: True)
        assert await zm.get_zone_for_ip("192.168.1.20") == "admin"
        assert await zm.get_zone_for_ip("192.168.1.75") == "guest"
        assert await zm.get_zone_for_ip("192.168.1.200") is None

    @pytest.mark.asyncio
    async def test_ipv6_subnet_containment(self, monkeypatch):
        zm = _real_zone_manager_with(
            {
                "admin": _make_zone(
                    "admin", "192.168.1.0/24", subnet_v6="fd00:0:0:1::/64"
                ),
                "guest": _make_zone(
                    "guest", "192.168.2.0/24", subnet_v6="fd00:0:0:2::/64"
                ),
            }
        )
        monkeypatch.setattr(zm, "_is_flat_mode", lambda: False)
        assert await zm.get_zone_for_ip("fd00:0:0:1::1234") == "admin"
        assert await zm.get_zone_for_ip("fd00:0:0:2::55") == "guest"


class TestResolveZoneDelegation:
    @pytest.mark.asyncio
    async def test_delegates_to_zone_manager_get_zone_for_ip(self):
        from api.network.dns_filter.conditional_manager import (
            ConditionalBlockManager,
        )

        mgr = ConditionalBlockManager()
        mgr._initialized = True

        with patch(
            "api.network.zones.manager.zone_manager.get_zone_for_ip",
            new=AsyncMock(return_value="admin"),
        ) as fake:
            zone_id = await mgr._resolve_zone("192.168.1.76")

        assert zone_id == "admin"
        fake.assert_awaited_once_with("192.168.1.76")

    @pytest.mark.asyncio
    async def test_returns_none_on_zone_manager_exception(self):
        from api.network.dns_filter.conditional_manager import (
            ConditionalBlockManager,
        )

        mgr = ConditionalBlockManager()
        mgr._initialized = True

        with patch(
            "api.network.zones.manager.zone_manager.get_zone_for_ip",
            new=AsyncMock(side_effect=RuntimeError("boom")),
        ):
            zone_id = await mgr._resolve_zone("192.168.1.76")

        assert zone_id is None
