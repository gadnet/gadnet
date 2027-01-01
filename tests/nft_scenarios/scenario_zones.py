from __future__ import annotations

import contextlib
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from api.core.config import get_config
from api.network.nat_manager import NATManager, NATRule, NATType
from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType
from api.network.zones.services.firewall_service import FirewallService

_LL = "fe80::1"


def _flat_zones() -> dict[str, NetworkZone]:
    net = get_config().network
    subnet = net.ROUTER_SUBNET
    ranges = {
        "admin": ("192.168.1.2", "192.168.1.9"),
        "trusted": ("192.168.1.10", "192.168.1.99"),
        "guest": ("192.168.1.100", "192.168.1.149"),
        "iot": ("192.168.1.150", "192.168.1.199"),
        "isolation": ("192.168.1.200", "192.168.1.250"),
    }
    out: dict[str, NetworkZone] = {}
    for i, (zid, (start, end)) in enumerate(ranges.items()):
        out[zid] = NetworkZone(
            zone_id=zid,
            zone_name=zid.title(),
            zone_type=ZoneType(zid),
            vlan_id=10 + i,
            subnet=subnet,
            interface_name="br-lan",
            bridge_name="br-lan",
            flat_mode_ip_start=start,
            flat_mode_ip_end=end,
            subnet_v6=f"fd12:3456:789a:{i + 1}::/64",
            internet_access=zid != "isolation",
            inter_zone_access={o: (zid == "admin") for o in ranges if o != zid},
            status=ZoneStatus.ACTIVE,
            created_at=datetime.now(UTC),
            last_modified=datetime.now(UTC),
        )
    return out


def _vlan_zones() -> dict[str, NetworkZone]:
    specs = {
        "admin": (99, "10.10.99.0/24"),
        "trusted": (20, "10.10.20.0/24"),
        "guest": (30, "10.10.30.0/24"),
        "iot": (40, "10.10.40.0/24"),
        "isolation": (50, "10.10.50.0/24"),
        "lab-net": (60, "10.10.60.0/24"),
    }
    out: dict[str, NetworkZone] = {}
    for zid, (vid, subnet) in specs.items():
        zone_type = ZoneType(zid) if zid != "lab-net" else ZoneType.GUEST
        out[zid] = NetworkZone(
            zone_id=zid,
            zone_name=zid.title(),
            zone_type=zone_type,
            vlan_id=vid,
            subnet=subnet,
            interface_name=f"eth0.{vid}",
            bridge_name=f"br-{zid.replace('-', '')}"[:15],
            subnet_v6=None if zid == "iot" else f"fd00:{vid}::/64",
            internet_access=zid != "isolation",
            inter_zone_access={
                o: zid == "admin" or (zid == "trusted" and o == "iot")
                for o in specs
                if o != zid
            },
            status=ZoneStatus.ACTIVE,
            created_at=datetime.now(UTC),
            last_modified=datetime.now(UTC),
        )
    return out


class _Overlay:

    def __init__(self, base, **overrides) -> None:
        self._base = base
        self._overrides = overrides

    def __getattr__(self, name):
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._base, name)


class _FakeDb:

    def __init__(self, topology: str) -> None:
        self.topology = topology

    async def get(self, key, *a, **kw):
        if key == "system:network_topology":
            return {"mode": self.topology}
        return None

    async def set(self, *a, **kw) -> bool:
        return True

    async def delete(self, *a, **kw) -> int:
        return 1

    async def keys(self, *a, **kw) -> list:
        return []

    async def scan(self, cursor=0, **kw):
        return 0, []


@contextlib.contextmanager
def _env(admin: bool = True, topology: str = "flat") -> Iterator[None]:
    fake = _FakeDb(topology)
    with (
        patch(
            "api.core.admin_state.is_admin_configured",
            AsyncMock(return_value=admin),
        ),
        patch(
            "api.network.zones.services.firewall_service.FirewallService."
            "_get_router_link_local",
            AsyncMock(return_value=_LL),
        ),
        patch(
            "api.network.zones.services.firewall_service.FirewallService."
            "_flag_zone_ipv6_unprotected",
            AsyncMock(),
        ),
        patch(
            "api.network.zones.services.firewall_service._execute_validated_command",
            AsyncMock(return_value=(0, "", "")),
        ),
        patch("api.core.database.db", fake),
        patch("api.network.nat_manager.db", fake),
        patch(
            "api.infrastructure.system.privileged.priv_arp_pin_sync_async",
            AsyncMock(return_value="OK"),
        ),
    ):
        yield


def _svc(zones: dict[str, NetworkZone]) -> FirewallService:
    svc = FirewallService(zones)
    svc._wan_detected = True
    svc.wan_interface = "eth0"
    return svc


async def flat_zone_create() -> None:
    zones = _flat_zones()
    svc = _svc({})
    with _env(admin=True, topology="flat"):
        for zone in zones.values():
            await svc.create_firewall_rules_for_zone(zone, flat_mode=True)
            await svc.create_ipv6_firewall_rules_for_zone(zone, flat_mode=True)
            svc._zones[zone.zone_id] = zone
            await svc.ensure_ra_guard(zone.bridge_name)


async def flat_stage1_first_boot_permits() -> None:
    zones = _flat_zones()
    svc = _svc(zones)
    with _env(admin=False, topology="flat"):
        for zone in zones.values():
            await svc.create_firewall_rules_for_zone(zone, flat_mode=True)
        await svc.nft_refresh_shared_chains(True)


async def vlan_zone_create_and_delete() -> None:
    zones = _vlan_zones()
    svc = _svc({})
    with _env(admin=True, topology="vlan"):
        for zone in zones.values():
            await svc.create_firewall_rules_for_zone(zone, flat_mode=False)
            svc._zones[zone.zone_id] = zone
        lab = zones["lab-net"]
        await svc.remove_zone_firewall_rules(lab)
        await svc.remove_ipv6_firewall_rules(lab)
        del svc._zones["lab-net"]
        await svc.remove_zone_firewall_rules(zones["guest"])
        await svc.create_firewall_rules_for_zone(zones["guest"], flat_mode=False)


async def flat_pinning_sync() -> None:
    pins = {
        "192.168.1.5": ("aa:bb:cc:dd:ee:01", "admin"),
        "192.168.1.20": ("aa:bb:cc:dd:ee:02", "trusted"),
        "192.168.1.210": ("aa:bb:cc:dd:ee:03", "isolation"),
        "bad-ip": ("aa:bb:cc:dd:ee:04", "trusted"),
    }
    svc = _svc(_flat_zones())
    with (
        _env(admin=True, topology="flat"),
        patch.object(svc, "_collect_lease_pins", AsyncMock(return_value=pins)),
    ):
        ok, msg = await svc.reconcile_mac_ip_pinning()
        assert ok, msg


async def flat_pinning_ipv6_prefixes() -> None:
    pins = {
        "192.168.1.5": ("aa:bb:cc:dd:ee:01", "admin"),
        "192.168.1.20": ("aa:bb:cc:dd:ee:02", "trusted"),
    }
    svc = _svc(_flat_zones())
    with (
        _env(admin=True, topology="flat"),
        patch.object(get_config().network, "IPV6_ENABLED", True),
        patch.object(svc, "_collect_lease_pins", AsyncMock(return_value=pins)),
    ):
        ok, msg = await svc.reconcile_mac_ip_pinning()
        assert ok, msg


async def vlan_pinning_admin_bridge() -> None:
    pins = {"10.10.99.10": ("aa:bb:cc:dd:ee:10", "admin")}
    net = get_config().network
    svc = _svc(_vlan_zones())
    fake_cfg = SimpleNamespace(
        network=_Overlay(
            net, VLAN_PINNING_ENABLED=True, ADMIN_BRIDGE_MAC_ALLOWLIST=True
        )
    )
    with (
        _env(admin=True, topology="vlan"),
        patch.object(svc, "_collect_lease_pins", AsyncMock(return_value=pins)),
        patch.object(
            svc,
            "_admin_bridge_macs",
            AsyncMock(return_value={"aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:11"}),
        ),
        patch("api.core.config.get_config", return_value=fake_cfg),
    ):
        ok, msg = await svc.reconcile_mac_ip_pinning()
        assert ok, msg


async def isolation_set() -> None:
    svc = _svc(_flat_zones())
    with _env(admin=True):
        ok, msg = await svc.apply_isolation_firewall_rules(
            ["AA:BB:CC:DD:EE:01", "aa-bb-cc-dd-ee-02", "garbage", "aa:bb:cc:dd:ee:01"]
        )
        assert ok, msg
        ok, msg = await svc.apply_isolation_firewall_rules([])
        assert ok, msg


async def mdns_filter() -> None:
    zones = _vlan_zones()
    svc = _svc(zones)
    devices = [
        SimpleNamespace(
            device_mac="aa:bb:cc:dd:ee:21",
            zone_id="trusted",
            cast_receiver=True,
            cast_discoverer=False,
            is_active=True,
        ),
        SimpleNamespace(
            device_mac="aa:bb:cc:dd:ee:22",
            zone_id="iot",
            cast_receiver=False,
            cast_discoverer=True,
            is_active=True,
        ),
        SimpleNamespace(
            device_mac=None,
            zone_id="iot",
            cast_receiver=True,
            cast_discoverer=False,
            is_active=True,
        ),
    ]
    with _env(admin=True):
        ok, msg = await svc.apply_smart_home_firewall_rules(devices)
        assert ok, msg
        ok, msg = await svc.apply_smart_home_firewall_rules([])
        assert ok, msg


async def portscan() -> None:
    svc = _svc(_flat_zones())
    with _env(admin=True):
        ok, msg = await svc.reconcile_portscan_chain()
        assert ok, msg


async def nat_manager_rules() -> None:
    mgr = NATManager()
    mgr._rules_loaded = True
    with _env(admin=True):
        await _nat_body(mgr)


async def _nat_body(mgr: NATManager) -> None:
    mgr.rules = {
        "cross_bridge_admin_192_168_1_76": NATRule(
            name="cross_bridge_admin_192_168_1_76",
            nat_type=NATType.MASQUERADE,
            source_address="192.168.1.76/32",
            out_interface="eth0",
        ),
        "web": NATRule(
            name="web",
            nat_type=NATType.DNAT,
            protocol="tcp",
            destination_port=8080,
            in_interface="eth0",
            translated_address="192.168.1.20",
            translated_port=80,
        ),
        "v6fwd": NATRule(
            name="v6fwd",
            nat_type=NATType.DNAT,
            protocol="udp",
            destination_port=51820,
            translated_address="fd12:3456:789a:2::20",
            translated_port=51820,
        ),
        "snat1": NATRule(
            name="snat1",
            nat_type=NATType.SNAT,
            source_address="10.10.20.0/24",
            out_interface="eth0",
            translated_address="203.0.113.7",
        ),
        "broken": NATRule(
            name="broken",
            nat_type=NATType.DNAT,
            protocol="icmp",
            destination_port=1,
            translated_address="192.168.1.9",
        ),
    }
    await mgr.setup_nat_chains()
    await mgr.apply_all_rules()
    await mgr.remove_rule("web")


SCENARIOS = [
    ("flat_zone_create", flat_zone_create),
    ("flat_stage1_first_boot_permits", flat_stage1_first_boot_permits),
    ("vlan_zone_create_and_delete", vlan_zone_create_and_delete),
    ("flat_pinning_sync", flat_pinning_sync),
    ("flat_pinning_ipv6_prefixes", flat_pinning_ipv6_prefixes),
    ("vlan_pinning_admin_bridge", vlan_pinning_admin_bridge),
    ("isolation_set", isolation_set),
    ("mdns_filter", mdns_filter),
    ("portscan", portscan),
    ("nat_manager_rules", nat_manager_rules),
]
