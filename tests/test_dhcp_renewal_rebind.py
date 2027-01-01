from __future__ import annotations

import pytest

from api.network.zones.services.dhcp_service import DHCPService


class _Zone:
    def __init__(
        self,
        *,
        zone_id="trusted",
        zone_name="trusted",
        bridge_name="br-trusted",
        subnet="192.168.20.0/24",
        dhcp_range_start="192.168.20.10",
        dhcp_range_end="192.168.20.200",
        default_gateway="192.168.20.1",
        dns_servers=None,
        dhcp_lease_time="12h",
        dhcp_max_leases=None,
        dhcp_domain_name="gadnet.local",
        flat_mode_ip_start=None,
        flat_mode_ip_end=None,
    ):
        self.zone_id = zone_id
        self.zone_name = zone_name
        self.bridge_name = bridge_name
        self.subnet = subnet
        self.dhcp_range_start = dhcp_range_start
        self.dhcp_range_end = dhcp_range_end
        self.default_gateway = default_gateway
        self.dns_servers = dns_servers or []
        self.dhcp_lease_time = dhcp_lease_time
        self.dhcp_max_leases = dhcp_max_leases
        self.dhcp_domain_name = dhcp_domain_name
        self.flat_mode_ip_start = flat_mode_ip_start
        self.flat_mode_ip_end = flat_mode_ip_end


@pytest.mark.parametrize(
    "lease,expected_t1,expected_t2",
    [
        ("12h", 12 * 3600 // 2, (12 * 3600) * 7 // 8),
        ("30m", 30 * 60 // 2, (30 * 60) * 7 // 8),
        ("86400", 86400 // 2, 86400 * 7 // 8),
        ("1d", 86400 // 2, 86400 * 7 // 8),
    ],
)
def test_lease_time_to_seconds(lease, expected_t1, expected_t2):
    secs = DHCPService._lease_time_to_seconds(lease)
    assert secs is not None
    assert secs // 2 == expected_t1
    assert (secs * 7) // 8 == expected_t2


def test_infinite_lease_skips_timers():
    assert DHCPService._lease_time_to_seconds("infinite") is None


def test_vlan_config_contains_t1_t2_options():
    svc = DHCPService()
    config = svc._generate_vlan_dhcp_config(_Zone(dhcp_lease_time="12h"))
    t1 = (12 * 3600) // 2
    t2 = (12 * 3600 * 7) // 8
    assert (
        f"dhcp-option=tag:zone_{_Zone().zone_id},tag:{_Zone().bridge_name},58,{t1}"
        in config
    )
    assert (
        f"dhcp-option=tag:zone_{_Zone().zone_id},tag:{_Zone().bridge_name},59,{t2}"
        in config
    )


def test_vlan_config_omits_t1_t2_for_infinite():
    svc = DHCPService()
    config = svc._generate_vlan_dhcp_config(_Zone(dhcp_lease_time="infinite"))
    assert ",58," not in config
    assert ",59," not in config
