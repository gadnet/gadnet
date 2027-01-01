from datetime import UTC, datetime
from unittest.mock import patch

import pytest

from api.network.zones.models import NetworkZone, ZoneType
from api.network.zones.services import qos_service as qos_mod
from api.network.zones.services.qos_service import QoSService

ROOT_RATE = 10000
V6_HOSTS = ["2001:db8:1::51", "2001:db8:2::51", "fe80::51"]
PORTS = {"br-lan": ["eth1", "wlan0"], "br-guest": ["eth0.20"]}


def _zone(**over) -> NetworkZone:
    now = datetime.now(UTC)
    data = {
        "zone_id": "guest",
        "zone_name": "Guest",
        "zone_type": ZoneType.GUEST,
        "vlan_id": 20,
        "subnet": "192.168.1.0/24",
        "interface_name": "br-lan",
        "bridge_name": "br-lan",
        "bandwidth_limit_mbps": 50,
        "flat_mode_ip_start": "192.168.1.51",
        "flat_mode_ip_end": "192.168.1.100",
        "created_at": now,
        "last_modified": now,
    }
    data.update(over)
    return NetworkZone(**data)


def _dual_stack_zone(**over) -> NetworkZone:
    return _zone(
        ipv6_enabled=True,
        ipv6_shared=True,
        subnet_v6="2001:db8:2::/64",
        ipv6_prefixes=["2001:db8:1::/64", "2001:db8:2::/64"],
        ipv6_hosts=V6_HOSTS,
        **over,
    )


class _Recorder:
    def __init__(
        self, failures: dict[tuple[str, ...], tuple[int, str, str]] | None = None
    ):
        self.calls: list[list[str]] = []
        self.failures = failures or {}
        self.filter_show = ""
        self.qdisc_show_all = "qdisc htb 1: dev br-lan root refcnt 2"
        self.ingress_filters: dict[str, str] = {}

    async def __call__(self, cmd, ignore_errors=False):
        self.calls.append(list(cmd))
        for prefix, result in self.failures.items():
            if tuple(cmd[: len(prefix)]) == prefix:
                return result
        if cmd == ["tc", "qdisc", "show"]:
            return 0, self.qdisc_show_all, ""
        if cmd[:2] == ["tc", "qdisc"] and "show" in cmd:
            return 0, "qdisc noqueue 0: root", ""
        if cmd[:2] == ["tc", "filter"] and "show" in cmd and "ffff:" in cmd:
            return 0, self.ingress_filters.get(cmd[4], ""), ""
        if cmd[:2] == ["tc", "filter"] and "show" in cmd:
            return 0, self.filter_show, ""
        return 0, "", ""

    def mutating(self) -> list[str]:
        return [" ".join(c) for c in self.calls if "show" not in c]


def _patched(r: "_Recorder", ports: dict[str, list[str]] | None = None):
    table = PORTS if ports is None else ports
    return (
        patch.object(qos_mod, "_execute_validated_command", r),
        patch.object(qos_mod, "_get_system_value", lambda k, d=None, t=str: ROOT_RATE),
        patch.object(
            QoSService, "_bridge_ports", staticmethod(lambda b: list(table.get(b, [])))
        ),
    )


@pytest.fixture
def rec():
    r = _Recorder()
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        yield r


def _tree(dev: str) -> list[str]:
    return [
        f"tc qdisc replace dev {dev} root handle 1: htb default 9999",
        f"tc class replace dev {dev} parent 1: classid 1:fffe htb rate "
        f"{ROOT_RATE}mbit ceil {ROOT_RATE}mbit quantum 60000",
        f"tc class replace dev {dev} parent 1:fffe classid 1:9999 htb rate "
        f"1mbit ceil {ROOT_RATE}mbit quantum 60000",
        f"tc qdisc replace dev {dev} parent 1:9999 fq_codel",
    ]


def _zone_class(dev: str, parent: str, mbps: int) -> list[str]:
    return [
        f"tc class replace dev {dev} parent {parent} classid 1:20 htb rate "
        f"{mbps}mbit ceil {mbps}mbit quantum 60000",
        f"tc qdisc replace dev {dev} parent 1:20 fq_codel",
    ]


CIDRS = [
    "192.168.1.51/32",
    "192.168.1.52/30",
    "192.168.1.56/29",
    "192.168.1.64/27",
    "192.168.1.96/30",
    "192.168.1.100/32",
]


def _filters(dev: str, direction: str) -> list[str]:
    out = [f"tc filter del dev {dev} parent 1: protocol ip prio 20"]
    out += [
        f"tc filter add dev {dev} parent 1: protocol ip prio 20 u32 match ip "
        f"{direction} {c} flowid 1:20"
        for c in CIDRS
    ]
    out.append(f"tc filter del dev {dev} parent 1: protocol ipv6 prio 4116")
    return out


def _port_redirect(port: str, ifb: str) -> list[str]:
    return [
        f"tc qdisc add dev {port} handle ffff: ingress",
        f"tc filter del dev {port} parent ffff: prio 100",
        f"tc filter add dev {port} parent ffff: protocol all prio 100 matchall "
        f"action mirred egress redirect dev {ifb}",
    ]


IFB_SETUP = [
    "tc qdisc del dev br-lan ingress",
    "/sbin/ip link add ifb-lan type ifb",
    "/sbin/ip link set dev ifb-lan up",
]


def test_cidr_cover_is_exact():
    import ipaddress

    cidrs = QoSService._zone_cidrs(_zone())
    assert cidrs == CIDRS
    covered = sum(ipaddress.ip_network(c).num_addresses for c in cidrs)
    assert covered == 50


@pytest.mark.asyncio
async def test_flat_mode_shapes_download_by_dst_and_upload_by_src(rec):
    await QoSService().configure_qos(_zone(), flat_mode=True)

    expected = (
        _tree("br-lan")
        + _zone_class("br-lan", "1:fffe", 50)
        + _filters("br-lan", "dst")
        + IFB_SETUP
        + _tree("ifb-lan")
        + _zone_class("ifb-lan", "1:fffe", 50)
        + _filters("ifb-lan", "src")
        + _port_redirect("eth1", "ifb-lan")
        + _port_redirect("wlan0", "ifb-lan")
    )
    assert rec.mutating() == expected
    assert not any("match ip src" in c and "br-lan" in c for c in rec.mutating())


@pytest.mark.asyncio
async def test_flat_mode_reapply_is_identical(rec):
    svc = QoSService()
    await svc.configure_qos(_zone(), flat_mode=True)
    first = rec.mutating()
    rec.calls.clear()
    await svc.configure_qos(_zone(), flat_mode=True)
    assert rec.mutating() == first


@pytest.mark.parametrize("limit", [1, 30, 50, 1000])
async def test_flat_dual_stack_shares_one_budget_per_direction(rec, limit):
    await QoSService().configure_qos(
        _dual_stack_zone(bandwidth_limit_mbps=limit), flat_mode=True, strict=True
    )
    for dev, direction in (("br-lan", "dst"), ("ifb-lan", "src")):
        filters = [
            c
            for c in rec.calls
            if c[:5] == ["tc", "filter", "add", "dev", dev] and "u32" in c
        ]
        assert len(filters) == len(CIDRS) + len(V6_HOSTS)
        assert {c[-1] for c in filters} == {"1:20"}
        assert all(c[c.index("match") + 2] == direction for c in filters)
        v6 = [c for c in filters if c[c.index("protocol") + 1] == "ipv6"]
        assert {c[c.index("ip6") + 2] for c in v6} == {
            f"{host}/128" for host in V6_HOSTS
        }
        assert {c[c.index("prio") + 1] for c in v6} == {"4116"}
        classes = [
            c
            for c in rec.calls
            if c[:5] == ["tc", "class", "replace", "dev", dev]
            and c[c.index("classid") + 1] == "1:20"
        ]
        assert len(classes) == 1
        assert classes[0][classes[0].index("rate") + 1] == f"{limit}mbit"
        assert classes[0][classes[0].index("ceil") + 1] == f"{limit}mbit"


async def test_privacy_address_refresh_removes_expired_hosts_and_keeps_other_zones(rec):
    svc = QoSService()
    zone = _dual_stack_zone()
    await svc.configure_qos(zone, flat_mode=True, strict=True)
    rec.calls.clear()
    zone.ipv6_hosts = ["2001:db8:2::99"]
    await svc.configure_qos(zone, flat_mode=True, strict=True)
    commands = rec.mutating()
    for dev, direction in (("br-lan", "dst"), ("ifb-lan", "src")):
        delete = f"tc filter del dev {dev} parent 1: protocol ipv6 prio 4116"
        add = (
            f"tc filter add dev {dev} parent 1: protocol ipv6 prio 4116 "
            f"u32 match ip6 {direction} 2001:db8:2::99/128 flowid 1:20"
        )
        assert commands.index(delete) < commands.index(add)
    assert not any(host in c for c in commands for host in V6_HOSTS)
    assert not any("/64" in c for c in commands)
    assert not any(" root" in c and "del" in c for c in commands)


async def test_disabling_ipv6_clears_its_filters_but_preserves_ipv4(rec):
    zone = _dual_stack_zone()
    zone.ipv6_enabled = False
    await QoSService().configure_qos(zone, flat_mode=True, strict=True)
    commands = rec.mutating()
    assert not any("match ip6" in c for c in commands)
    for dev in ("br-lan", "ifb-lan"):
        assert f"tc filter del dev {dev} parent 1: protocol ipv6 prio 4116" in commands
    assert sum("match ip " in c for c in commands) == 2 * len(CIDRS)


async def test_ipv6_filter_failure_propagates_to_guarded_reconciliation():
    r = _Recorder(
        failures={
            (
                "tc",
                "filter",
                "add",
                "dev",
                "br-lan",
                "parent",
                "1:",
                "protocol",
                "ipv6",
            ): (2, "", "filter rejected"),
        }
    )
    p1, p2, p3 = _patched(r)
    with p1, p2, p3, pytest.raises(qos_mod.NetworkError, match="IPv6 QoS filter"):
        await QoSService().configure_qos(
            _dual_stack_zone(), flat_mode=True, strict=True
        )


async def test_ipv6_filter_cleanup_failure_does_not_install_a_partial_snapshot():
    r = _Recorder(
        failures={
            (
                "tc",
                "filter",
                "del",
                "dev",
                "br-lan",
                "parent",
                "1:",
                "protocol",
                "ipv6",
            ): (2, "", "Operation not permitted"),
        }
    )
    p1, p2, p3 = _patched(r)
    with p1, p2, p3, pytest.raises(qos_mod.NetworkError, match="Cannot clear IPv6"):
        await QoSService().configure_qos(
            _dual_stack_zone(), flat_mode=True, strict=True
        )
    assert not any("ip6" in command for command in r.calls)


@pytest.mark.parametrize(
    "message",
    [
        "Error: Cannot find specified filter chain.",
        "Error: Filter with specified priority/protocol not found.",
        "RTNETLINK answers: No such file or directory",
    ],
)
async def test_ipv6_first_apply_accepts_absent_filter_diagnostics(message):
    r = _Recorder(
        failures={
            (
                "tc",
                "filter",
                "del",
                "dev",
                "br-lan",
                "parent",
                "1:",
                "protocol",
                "ipv6",
            ): (2, "", message),
        }
    )
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        await QoSService().configure_qos(
            _dual_stack_zone(), flat_mode=True, strict=True
        )
    assert any("ip6" in command for command in r.calls)


@pytest.mark.parametrize("vlan_id", [1, 20, 4094])
async def test_ipv6_priority_cannot_collide_with_any_ipv4_zone(rec, vlan_id):
    await QoSService().configure_qos(
        _dual_stack_zone(vlan_id=vlan_id), flat_mode=True, strict=True
    )
    v6 = [c for c in rec.calls if "ip6" in c]
    assert v6
    assert all(4094 < int(c[c.index("prio") + 1]) <= 8190 for c in v6)


async def test_removal_keeps_a_remaining_ipv6_only_zone(rec):
    rec.filter_show = "filter protocol ipv6 pref 4126 u32 flowid 1:30"
    await QoSService().remove_zone_class(_dual_stack_zone())
    commands = rec.mutating()
    assert not any("qdisc del" in c for c in commands)
    for dev in ("br-lan", "ifb-lan"):
        assert commands.index(
            f"tc filter del dev {dev} parent 1: protocol ipv6 prio 4116"
        ) < commands.index(f"tc class del dev {dev} classid 1:20")


@pytest.mark.asyncio
async def test_vlan_mode_default_class_is_the_zone(rec):
    zone = _zone(
        bridge_name="br-guest",
        interface_name="eth0.20",
        subnet="192.168.25.0/24",
        flat_mode_ip_start=None,
        flat_mode_ip_end=None,
    )
    await QoSService().configure_qos(zone, flat_mode=False)

    ifb = "ifb-guest"
    expected = [
        "tc qdisc replace dev br-guest root handle 1: htb default 20",
        *_zone_class("br-guest", "1:", 50),
        "tc qdisc del dev br-guest ingress",
        f"/sbin/ip link add {ifb} type ifb",
        f"/sbin/ip link set dev {ifb} up",
        f"tc qdisc replace dev {ifb} root handle 1: htb default 20",
        *_zone_class(ifb, "1:", 50),
        *_port_redirect("eth0.20", ifb),
    ]
    assert rec.mutating() == expected
    assert not any("filter add" in c and "u32" in c for c in rec.mutating())


@pytest.mark.parametrize("flat_mode", [False, True])
async def test_upload_shaping_failure_never_attaches_new_redirects(flat_mode):
    if flat_mode:
        zone = _zone()
        failed_command = ("tc", "filter", "add", "dev", "ifb-lan")
    else:
        zone = _zone(
            bridge_name="br-guest",
            interface_name="eth0.20",
            subnet="192.168.25.0/24",
            flat_mode_ip_start=None,
            flat_mode_ip_end=None,
        )
        failed_command = ("tc", "class", "replace", "dev", "ifb-guest")
    r = _Recorder(failures={failed_command: (2, "", "Permission denied")})
    p1, p2, p3 = _patched(r)
    with p1, p2, p3, pytest.raises(qos_mod.NetworkError, match="Permission denied"):
        await QoSService().configure_qos(zone, flat_mode=flat_mode, strict=True)

    assert any(tuple(cmd[: len(failed_command)]) == failed_command for cmd in r.calls)
    assert not any("mirred" in command for command in r.calls)


@pytest.mark.asyncio
async def test_missing_ifb_keeps_download_shaping():
    r = _Recorder(
        failures={("/sbin/ip", "link", "add"): (2, "", "Error: Unknown device type.")}
    )
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        await QoSService().configure_qos(_zone(), flat_mode=True)
    cmds = r.mutating()
    assert cmds[: len(_tree("br-lan"))] == _tree("br-lan")
    assert any("match ip dst 192.168.1.64/27" in c for c in cmds)
    assert not any(
        "ifb-lan" in c for c in cmds if not c.startswith("/sbin/ip link add")
    )


@pytest.mark.asyncio
async def test_remove_zone_class_cleans_both_sides_filters_first(rec):
    rec.filter_show = "filter protocol ip pref 30 u32 ... flowid 1:30"
    await QoSService().remove_zone_class(_zone())
    assert rec.mutating() == [
        "tc filter del dev br-lan parent 1: protocol ip prio 20",
        "tc filter del dev br-lan parent 1: protocol ipv6 prio 4116",
        "tc class del dev br-lan classid 1:20",
        "tc filter del dev ifb-lan parent 1: protocol ip prio 20",
        "tc filter del dev ifb-lan parent 1: protocol ipv6 prio 4116",
        "tc class del dev ifb-lan classid 1:20",
    ]


@pytest.mark.asyncio
async def test_removing_last_limited_zone_tears_the_shaper_down(rec):
    rec.filter_show = ""
    await QoSService().remove_zone_class(_zone())
    assert rec.mutating()[-5:] == [
        "tc qdisc del dev br-lan root",
        "tc qdisc del dev br-lan ingress",
        "tc qdisc del dev eth1 ingress",
        "tc qdisc del dev wlan0 ingress",
        "/sbin/ip link del ifb-lan",
    ]


@pytest.mark.asyncio
async def test_vlan_id_1_does_not_collide_with_the_root_class(rec):
    zone = _zone(zone_id="custom", zone_type=ZoneType.CUSTOM, vlan_id=1)
    await QoSService().configure_qos(zone, flat_mode=True)
    cmds = rec.mutating()
    assert (
        "tc class replace dev br-lan parent 1:fffe classid 1:1 htb rate 50mbit "
        "ceil 50mbit quantum 60000" in cmds
    )
    assert (
        "tc class replace dev ifb-lan parent 1:fffe classid 1:1 htb rate 50mbit "
        "ceil 50mbit quantum 60000" in cmds
    )
    assert not any("classid 1:1 " in c and "parent 1: " in c for c in cmds)
    assert not any("parent 1:1 classid" in c for c in cmds)
    assert "tc qdisc replace dev br-lan parent 1:1 fq_codel" in cmds
    assert any("match ip dst 192.168.1.64/27 flowid 1:1" in c for c in cmds)

    rec.calls.clear()
    rec.filter_show = "filter protocol ip pref 20 u32 flowid 1:20"
    await QoSService().remove_zone_class(zone)
    assert rec.mutating() == [
        "tc filter del dev br-lan parent 1: protocol ip prio 1",
        "tc filter del dev br-lan parent 1: protocol ipv6 prio 4097",
        "tc class del dev br-lan classid 1:1",
        "tc filter del dev ifb-lan parent 1: protocol ip prio 1",
        "tc filter del dev ifb-lan parent 1: protocol ipv6 prio 4097",
        "tc class del dev ifb-lan classid 1:1",
    ]


@pytest.mark.asyncio
async def test_vlan_mode_refuses_to_cap_the_shared_base_bridge(rec):
    await QoSService(base_interface="br-lan").configure_qos(_zone(), flat_mode=False)
    assert not any("htb" in c or "ifb" in c for c in rec.mutating())


@pytest.mark.parametrize(
    ("output", "mbps", "found"),
    [
        ("class htb 1:20 root rate 50Mbit ceil 50Mbit burst 1600b", 50, True),
        ("class htb 1:fffe root rate 1500Mbit ceil 1500Mbit", 1500, True),
        ("class htb 1:fffe root rate 1.5Gbit ceil 1.5Gbit", 1500, True),
        ("class htb 1:fffe root rate 10Gbit ceil 10Gbit", 10000, True),
        ("class htb 1:20 root rate 500Kbit ceil 500Kbit", 1, False),
        ("class htb 1:20 root rate 20Mbit ceil 20Mbit", 50, False),
        ("class htb 1:20 root rate 250Mbit ceil 250Mbit", 25, False),
    ],
)
def test_rate_parsing_handles_units_and_fractions(output, mbps, found):
    assert QoSService._rate_in_tc_output(output, mbps) is found


@pytest.mark.asyncio
async def test_remove_tc_rules_cleans_egress_ingress_and_ifb(rec):
    await QoSService().remove_tc_rules("br-guest")
    assert rec.mutating() == [
        "tc qdisc del dev br-guest root",
        "tc qdisc del dev br-guest ingress",
        "tc qdisc del dev eth0.20 ingress",
        "/sbin/ip link del ifb-guest",
    ]


@pytest.mark.asyncio
async def test_reapply_all_rebuilds_flat_tree(rec):
    zones = [
        _zone(),
        _zone(
            zone_id="trusted",
            zone_name="Trusted",
            zone_type=ZoneType.TRUSTED,
            vlan_id=10,
            bandwidth_limit_mbps=None,
            flat_mode_ip_start="192.168.1.11",
            flat_mode_ip_end="192.168.1.50",
        ),
    ]
    n = await QoSService().reapply_all(zones, flat_mode=True, base_interface="br-lan")
    assert n == 1
    cmds = rec.mutating()
    assert cmds[:5] == [
        "tc qdisc del dev br-lan root",
        "tc qdisc del dev br-lan ingress",
        "tc qdisc del dev eth1 ingress",
        "tc qdisc del dev wlan0 ingress",
        "/sbin/ip link del ifb-lan",
    ]
    assert not any("classid 1:10 " in c for c in cmds)


@pytest.mark.asyncio
async def test_reapply_all_vlan_skips_zone_on_base_bridge(rec):
    n = await QoSService().reapply_all(
        [_zone()], flat_mode=False, base_interface="br-lan"
    )
    assert n == 0
    assert not any("htb" in c for c in rec.mutating())


@pytest.mark.asyncio
async def test_update_limit_change_flat_replaces_in_place(rec):
    zone = _zone(bandwidth_limit_mbps=30)
    await QoSService().update_bandwidth_limit(zone, old_limit=50, flat_mode=True)
    cmds = rec.mutating()
    assert (
        "tc class replace dev br-lan parent 1:fffe classid 1:20 htb rate 30mbit ceil 30mbit quantum 60000"
        in cmds
    )
    assert (
        "tc class replace dev ifb-lan parent 1:fffe classid 1:20 htb rate 30mbit ceil 30mbit quantum 60000"
        in cmds
    )
    assert not any(" root" in c and "del" in c for c in cmds)


def test_ifb_name_fits_ifnamsiz():
    assert QoSService.ifb_device_name("br-lan") == "ifb-lan"
    long_name = QoSService.ifb_device_name("br-averylongnm")
    assert len(long_name) <= 15
    assert long_name == QoSService.ifb_device_name("br-averylongnm")


def test_commands_pass_the_real_validator():
    import asyncio

    from api.infrastructure.validation.validators.command_validator import (
        CommandValidator,
    )

    r = _Recorder()
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        svc = QoSService()
        asyncio.run(svc.configure_qos(_dual_stack_zone(), flat_mode=True))
        asyncio.run(svc.remove_zone_class(_zone()))
        asyncio.run(svc.remove_tc_rules("br-lan"))
    validator = CommandValidator()
    for cmd in r.calls:
        res = validator.validate_command(cmd)
        assert res.is_valid, (cmd, res.errors)


@pytest.mark.asyncio
@pytest.mark.parametrize("flat_mode", [True, False])
async def test_the_bridge_device_itself_never_carries_the_redirect(rec, flat_mode):
    bridge = "br-lan" if flat_mode else "br-guest"
    zone = _zone() if flat_mode else _zone(bridge_name="br-guest")
    await QoSService().configure_qos(zone, flat_mode=flat_mode)
    cmds = rec.mutating()
    assert f"tc qdisc add dev {bridge} handle ffff: ingress" not in cmds
    assert not any(
        c.startswith(f"tc filter add dev {bridge} parent ffff:") for c in cmds
    )
    assert f"tc qdisc del dev {bridge} ingress" in cmds
    for port in PORTS[bridge]:
        assert (
            f"tc filter add dev {port} parent ffff: protocol all prio 100 matchall "
            f"action mirred egress redirect dev {QoSService.ifb_device_name(bridge)}"
        ) in cmds


@pytest.mark.asyncio
async def test_bridge_without_ports_shapes_download_only():
    r = _Recorder()
    p1, p2, p3 = _patched(r, ports={})
    with p1, p2, p3:
        await QoSService().configure_qos(_zone(), flat_mode=True)
    cmds = r.mutating()
    assert any("match ip dst 192.168.1.64/27" in c for c in cmds)
    assert not any("ifb-lan" in c for c in cmds)
    assert not any("ffff:" in c for c in cmds)


@pytest.mark.asyncio
async def test_teardown_unhooks_a_port_outside_the_bridge_before_the_ifb(rec):
    rec.qdisc_show_all = (
        "qdisc htb 1: dev br-lan root refcnt 2 r2q 10 default 0x9999\n"
        "qdisc ingress ffff: dev wlan1 parent ffff:fff1 ----------------\n"
        "qdisc ingress ffff: dev eth0.20 parent ffff:fff1 ----------------\n"
    )
    rec.ingress_filters = {
        "wlan1": "action order 1: mirred (Egress Redirect to device ifb-lan) stolen",
        "eth0.20": "action order 1: mirred (Egress Redirect to device ifb-guest) stolen",
    }
    await QoSService().remove_tc_rules("br-lan")
    cmds = rec.mutating()
    assert "tc qdisc del dev wlan1 ingress" in cmds
    assert "tc qdisc del dev eth0.20 ingress" not in cmds
    assert cmds.index("tc qdisc del dev wlan1 ingress") < cmds.index(
        "/sbin/ip link del ifb-lan"
    )
    assert cmds[-1] == "/sbin/ip link del ifb-lan"


def test_bridge_ports_reads_sysfs_and_drops_odd_names(tmp_path, monkeypatch):
    brif = tmp_path / "br-lan" / "brif"
    brif.mkdir(parents=True)
    for name in ("wlan0", "eth1", "bad;name"):
        (brif / name).mkdir()
    monkeypatch.setattr(qos_mod, "_SYSFS_NET", str(tmp_path))
    assert QoSService._bridge_ports("br-lan") == ["eth1", "wlan0"]
    assert QoSService._bridge_ports("br-missing") == []


class _KernelTc(_Recorder):

    def __init__(self) -> None:
        super().__init__()
        self.htb_default: dict[str, int] = {}

    async def __call__(self, cmd, ignore_errors=False):
        if cmd[:2] == ["tc", "qdisc"] and cmd[-1] == "root" and "show" in cmd:
            self.calls.append(list(cmd))
            dev = cmd[4]
            if dev in self.htb_default:
                return (
                    0,
                    "qdisc htb 1: root refcnt 2 r2q 10 default "
                    f"0x{self.htb_default[dev]:x} direct_packets_stat 0",
                    "",
                )
            return 0, "qdisc noqueue 0: root refcnt 2", ""
        if cmd[:2] == ["tc", "qdisc"] and "root" in cmd and "htb" in cmd:
            self.calls.append(list(cmd))
            dev, verb = cmd[4], cmd[2]
            if dev in self.htb_default:
                if verb == "replace":
                    return (
                        2,
                        "",
                        "Error: Change operation not supported by specified qdisc.",
                    )
                return 2, "", "Error: Exclusivity flag on, cannot modify."
            self.htb_default[dev] = int(cmd[cmd.index("default") + 1], 16)
            return 0, "", ""
        if cmd[:2] == ["tc", "qdisc"] and cmd[2] == "del" and cmd[-1] == "root":
            self.calls.append(list(cmd))
            self.htb_default.pop(cmd[4], None)
            return 0, "", ""
        return await super().__call__(cmd, ignore_errors)


@pytest.fixture
def kernel():
    r = _KernelTc()
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        yield r


def _iot() -> NetworkZone:
    return _zone(
        zone_id="iot",
        zone_name="IoT",
        zone_type=ZoneType.IOT,
        vlan_id=30,
        bandwidth_limit_mbps=20,
        flat_mode_ip_start="192.168.1.101",
        flat_mode_ip_end="192.168.1.150",
    )


@pytest.mark.asyncio
async def test_second_flat_zone_gets_its_class_on_the_shared_root(kernel):
    svc = QoSService()
    await svc.configure_qos(_zone(), flat_mode=True)
    await svc.configure_qos(_iot(), flat_mode=True)

    cmds = kernel.mutating()
    for dev in ("br-lan", "ifb-lan"):
        assert any(f"dev {dev} parent 1:fffe classid 1:20 " in c for c in cmds), dev
        assert any(f"dev {dev} parent 1:fffe classid 1:30 " in c for c in cmds), dev
        assert f"tc qdisc del dev {dev} root" not in cmds
    assert kernel.htb_default == {"br-lan": 0x9999, "ifb-lan": 0x9999}


@pytest.mark.asyncio
async def test_root_with_another_default_is_rebuilt(kernel):
    kernel.htb_default["br-guest"] = 0x9999

    await QoSService()._htb_root("br-guest", "20")

    assert kernel.mutating() == [
        "tc qdisc del dev br-guest root",
        "tc qdisc add dev br-guest root handle 1: htb default 20",
    ]
    assert kernel.htb_default["br-guest"] == 0x20


@pytest.mark.parametrize(
    "stderr",
    [
        "RTNETLINK answers: File exists",
        "Error: Exclusivity flag on, cannot modify.",
    ],
)
def test_existing_ingress_qdisc_is_recognised_in_both_wordings(stderr):
    assert qos_mod._qdisc_already_present(stderr)
    assert not qos_mod._qdisc_already_present("Error: Specified qdisc kind is unknown.")


@pytest.mark.asyncio
async def test_existing_ingress_qdisc_still_gets_the_redirect_filter():
    r = _Recorder(
        failures={
            ("tc", "qdisc", "add", "dev", "wlan0"): (
                2,
                "",
                "Error: Exclusivity flag on, cannot modify.",
            )
        }
    )
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        await QoSService().configure_qos(_zone(), flat_mode=True)
    assert (
        "tc filter add dev wlan0 parent ffff: protocol all prio 100 matchall "
        "action mirred egress redirect dev ifb-lan"
    ) in r.mutating()


@pytest.mark.parametrize("priority_field", [" pref 100", ""])
@pytest.mark.parametrize(
    ("target", "extra_line", "rewrite"),
    [
        ("ifb-lan", "", False),
        ("ifb-guest", "", True),
        ("ifb-lan", "action order 2: gact action drop\n", None),
        ("ifb-lan", "filter protocol ip pref 2 u32 chain 0\n", None),
    ],
)
async def test_existing_redirect_is_kept_only_if_it_matches(
    target, extra_line, rewrite, priority_field
):
    r = _Recorder(
        failures={("tc", "qdisc", "add", "dev", "wlan0"): (2, "", "File exists")}
    )
    r.ingress_filters["wlan0"] = (
        f"filter protocol all{priority_field} matchall chain 0\n"
        f"filter protocol all{priority_field} matchall chain 0 handle 0x1\n"
        "  not_in_hw\n"
        f"\taction order 1: mirred (Egress Redirect to device {target}) stolen\n"
        "\tindex 1 ref 1 bind 1\n" + extra_line
    )
    p1, p2, p3 = _patched(r)
    with p1, p2, p3:
        if rewrite is None:
            with pytest.raises(
                qos_mod.NetworkError, match="Unrecognized ingress filter"
            ):
                await QoSService().configure_qos(_zone(), flat_mode=True, strict=True)
        else:
            await QoSService().configure_qos(_zone(), flat_mode=True, strict=True)

    assert ("tc filter del dev wlan0 parent ffff: prio 100" in r.mutating()) is bool(
        rewrite
    )
    assert (_port_redirect("wlan0", "ifb-lan")[-1] in r.mutating()) is bool(rewrite)
