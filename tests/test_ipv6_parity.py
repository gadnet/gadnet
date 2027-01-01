from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from api.core.config import get_config
from api.network.zones import (
    NetworkTopology,
    NetworkZone,
    ZoneStatus,
    ZoneType,
    zone_manager,
)


def test_ipv6_mode_default_is_ula_nat() -> None:
    assert get_config().network.IPV6_MODE == "ula-nat"


def test_ipv6_mode_accepts_documented_values() -> None:
    accepted = {"off", "ula-nat", "routed-pd"}
    assert get_config().network.IPV6_MODE in accepted


def test_get_zone_ipv6_subnet_returns_default_mapping() -> None:
    net = get_config().network
    prefix = net.get_or_generate_ula_prefix()
    if not prefix:
        pytest.skip("ULA prefix unavailable in this environment")
    admin = net.get_zone_ipv6_subnet("admin")
    isolation = net.get_zone_ipv6_subnet("isolation")
    assert admin.endswith(":5::/64")
    assert isolation.endswith(":a::/64")


def test_get_zone_ipv6_subnet_custom_zones_get_unique_stable_ids() -> None:
    net = get_config().network
    prefix = net.get_or_generate_ula_prefix()
    if not prefix:
        pytest.skip("ULA prefix unavailable in this environment")
    a1 = net.get_zone_ipv6_subnet("lab")
    a2 = net.get_zone_ipv6_subnet("lab")
    b = net.get_zone_ipv6_subnet("cameras")
    assert a1 == a2
    assert a1 != b
    assert not a1.endswith(":ff::/64")
    assert not b.endswith(":ff::/64")
    for default_id in (":5::/64", ":a::/64", ":14::/64", ":19::/64", ":1e::/64"):
        assert not a1.endswith(default_id)
        assert not b.endswith(default_id)


def _make_zone(zone_id: str = "lab", subnet_v6: str | None = None) -> NetworkZone:
    return NetworkZone(
        zone_id=zone_id,
        zone_name=f"Test {zone_id}",
        zone_type=ZoneType.CUSTOM,
        vlan_id=500,
        subnet="192.168.50.0/24",
        interface_name="eth0.500",
        bridge_name=f"br-{zone_id}",
        dhcp_enabled=False,
        dhcp_range_start="192.168.50.10",
        dhcp_range_end="192.168.50.50",
        internet_access=True,
        inter_zone_access={},
        qos_priority=0,
        bandwidth_limit_mbps=None,
        subnet_v6=subnet_v6,
        gateway_v6=None,
        ipv6_enabled=True,
        status=ZoneStatus.PENDING,
        device_count=0,
        created_at=datetime.now(UTC),
        last_modified=datetime.now(UTC),
    )


@pytest.mark.asyncio
async def test_create_zone_auto_fills_subnet_v6_when_missing() -> None:
    zone = _make_zone("lab_autofill", subnet_v6=None)

    with (
        patch.object(zone_manager, "_initialized", True),
        patch.object(zone_manager, "_topology", NetworkTopology.VLAN_MANAGED),
        patch.object(zone_manager, "zones", {}),
        patch.object(
            zone_manager,
            "_validate_zone_config",
            return_value=None,
        ),
        patch.object(
            zone_manager,
            "_assert_inter_zone_symmetry",
            return_value=None,
        ),
        patch.object(
            zone_manager,
            "_interface_svc",
            create=True,
        ) as iface_svc,
        patch.object(
            zone_manager,
            "_dhcp_svc",
            create=True,
        ),
        patch.object(
            zone_manager,
            "_qos_svc",
            create=True,
        ),
        patch.object(
            zone_manager,
            "_firewall_svc",
            create=True,
        ) as fw_svc,
        patch.object(
            zone_manager,
            "_persistence_svc",
            create=True,
        ) as persist,
        patch.object(zone_manager, "_verify_gateway_ip", return_value=None),
        patch.object(zone_manager, "_verify_gateway_ipv6", return_value=None),
        patch.object(zone_manager, "_invalidate_firewall_zone_cache"),
        patch(
            "api.core.config.AppConfig.network",
            create=True,
        ),
        patch(
            "api.network.zones.manager.get_config",
            return_value=type(
                "FakeAppCfg",
                (),
                {
                    "network": type(
                        "FakeNet",
                        (),
                        {
                            "get_zone_ipv6_subnet": staticmethod(
                                lambda zid: "fd99:abcd:ef00:200::/64"
                            ),
                            "VLAN_BASE_INTERFACE": "eth0",
                            "ROUTER_INTERFACE": "br-lan",
                            "ROUTER_IP": "192.168.1.1",
                        },
                    )()
                },
            )(),
        ),
    ):
        from unittest.mock import AsyncMock

        iface_svc.create_vlan_interface = AsyncMock()
        iface_svc.check_interface_exists = AsyncMock(return_value=False)
        iface_svc.create_bridge = AsyncMock()
        iface_svc.configure_flat_zone = AsyncMock()
        fw_svc.create_firewall_rules_for_zone = AsyncMock()
        fw_svc.create_ipv6_firewall_rules_for_zone = AsyncMock()
        fw_svc.ensure_ra_guard = AsyncMock()
        persist.sync_zone_to_file_and_redis = AsyncMock()

        assert await zone_manager.create_zone(zone, skip_dnsmasq_restart=True)

    assert zone.subnet_v6 == "fd99:abcd:ef00:200::/64"


@pytest.mark.asyncio
async def test_create_zone_preserves_operator_supplied_subnet_v6() -> None:
    explicit = "fd33:dead:beef:42::/64"
    zone = _make_zone("lab_explicit", subnet_v6=explicit)

    with (
        patch.object(zone_manager, "_initialized", True),
        patch.object(zone_manager, "_topology", NetworkTopology.VLAN_MANAGED),
        patch.object(zone_manager, "zones", {}),
        patch.object(zone_manager, "_validate_zone_config", return_value=None),
        patch.object(zone_manager, "_assert_inter_zone_symmetry", return_value=None),
        patch.object(zone_manager, "_interface_svc", create=True) as iface_svc,
        patch.object(zone_manager, "_dhcp_svc", create=True),
        patch.object(zone_manager, "_qos_svc", create=True),
        patch.object(zone_manager, "_firewall_svc", create=True) as fw_svc,
        patch.object(zone_manager, "_persistence_svc", create=True) as persist,
        patch.object(zone_manager, "_verify_gateway_ip", return_value=None),
        patch.object(zone_manager, "_verify_gateway_ipv6", return_value=None),
        patch.object(zone_manager, "_invalidate_firewall_zone_cache"),
    ):
        from unittest.mock import AsyncMock

        iface_svc.create_vlan_interface = AsyncMock()
        iface_svc.check_interface_exists = AsyncMock(return_value=False)
        iface_svc.create_bridge = AsyncMock()
        iface_svc.configure_flat_zone = AsyncMock()
        fw_svc.create_firewall_rules_for_zone = AsyncMock()
        fw_svc.create_ipv6_firewall_rules_for_zone = AsyncMock()
        fw_svc.ensure_ra_guard = AsyncMock()
        persist.sync_zone_to_file_and_redis = AsyncMock()

        assert await zone_manager.create_zone(zone, skip_dnsmasq_restart=True)

    assert zone.subnet_v6 == explicit
