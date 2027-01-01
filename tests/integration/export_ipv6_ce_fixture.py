import hashlib
import importlib.util
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import tests.conftest  # noqa: E402,F401
from tests.unit.coverage.zones._cov_zones_helpers import make_zone  # noqa: E402

from api.network.ipv6_ce_firewall import rules  # noqa: E402
from api.network.zones.models import ZoneType  # noqa: E402
from api.network.zones.services import firewall_nft as fw  # noqa: E402

OLD, NEW = "2001:4860:1::/64", "2001:4860:2::/64"


def export():
    zones = [
        make_zone(
            zid,
            bridge_name="br-lan",
            subnet_v6=NEW,
            ipv6_prefixes=[OLD, NEW],
            ipv6_shared=True,
            ipv6_macs=[f"aa:bb:cc:00:00:0{i}"],
        )
        for i, zid in enumerate(("admin", "guest"), 1)
    ]
    vlan = make_zone(
        "trusted", bridge_name="br-lan", subnet_v6=NEW, ipv6_hosts=["fe80::20"]
    )
    bindings = {
        "2001:4860:1::30": zones[0].ipv6_macs[0],
        "2001:4860:1::20": zones[1].ipv6_macs[0],
        "2001:4860:2::20": zones[1].ipv6_macs[0],
    }
    result = {
        "zones": {z.zone_id: z.model_dump(mode="json") for z in [*zones, vlan]},
        "guards": {
            "2": rules(zones, bindings, ready=True)[0],
            "vlan": rules([vlan], {}, ready=True)[0],
        },
        "chains": {z.zone_id: fw.zone_input_chain_name(z.zone_id) for z in zones},
        "input": {
            z.zone_id: fw.zone_input_rules(
                z,
                admin_port=8443,
                privileged_types=[ZoneType.ADMIN],
                isolated_type=ZoneType.ISOLATED,
                dns_front_port=5335,
            )
            for z in zones
        },
        "dispatch": fw.zone_input_dispatch_rules(zones, flat_mode=True),
    }
    for z in zones:
        z.ipv6_prefixes = [NEW]
    del bindings["2001:4860:1::20"]
    result["guards"]["1"] = rules(zones, bindings, ready=True)[0]
    spec = importlib.util.spec_from_file_location(
        "ce_helper_export",
        Path(__file__).resolve().parents[2]
        / "router/scripts/network/ipv6-ce-helper.py",
    )
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    result["dhcpcd"] = helper.configuration(
        {"wan": "ce-wan", "zones": {"br-lan": 0}},
        "ce-wan",
        "00:04:" + ":".join(["11"] * 16),
    )
    from api.network import ipv6_ce as ce
    from api.network.zones.services.dhcp_service import DHCPService

    ce.flat_ra_owner = "admin"
    ce.default_route = True
    ce.lease_state = {"admin": [{"prefix": OLD, "valid": 90, "preferred": 60}]}
    result["dnsmasq"] = DHCPService.__new__(DHCPService)._ce_ra_config(
        zones[0], flat=True
    )
    peers = {}
    for i, zid in enumerate(("admin", "guest"), 1):
        host = "30" if zid == "admin" else "20"
        peers[zid] = make_zone(
            zid,
            bridge_name="br-lan",
            subnet_v6="2001:4860:200::/64",
            ipv6_prefixes=["2001:4860:100::/64", "2001:4860:200::/64"],
            ipv6_shared=True,
            ipv6_macs=[f"aa:bb:cc:00:00:0{i}"],
            ipv6_hosts=[f"2001:4860:100::{host}", f"2001:4860:200::{host}"],
            flat_mode_ip_start="192.168.1.2" if zid == "admin" else "192.168.1.51",
            flat_mode_ip_end="192.168.1.10" if zid == "admin" else "192.168.1.100",
            internet_access=False,
            inter_zone_access={"guest" if zid == "admin" else "admin": zid == "admin"},
        )
    result["flat_bridge"] = {
        "guard": rules(
            list(peers.values()),
            {
                address: z.ipv6_macs[0]
                for z in peers.values()
                for address in z.ipv6_hosts
            },
            ready=True,
        )[0],
        "dispatch": fw.zone_dispatch_rules(
            list(peers.values()),
            flat_mode=True,
            router_ip="192.168.1.1",
            first_boot_iface=None,
            ra_guard_lls=[],
        ),
        "deny": {
            zid: fw.zone_forward_rules(
                z,
                peers,
                flat_mode=True,
                router_ip="192.168.1.1",
                router_ll=None,
                dot_reject=False,
                doh_reject=False,
            )
            for zid, z in peers.items()
        },
    }
    peers["guest"].inter_zone_access = {"admin": True}
    result["flat_bridge"]["allow_guest"] = fw.zone_forward_rules(
        peers["guest"],
        peers,
        flat_mode=True,
        router_ip="192.168.1.1",
        router_ll=None,
        dot_reject=False,
        doh_reject=False,
    )

    root = Path(__file__).resolve().parents[2]
    result["source_sha256"] = {
        name: hashlib.sha256((root / "router" / name).read_bytes()).hexdigest()
        for name in (
            "api/network/ipv6_ce.py",
            "api/network/ipv6_ce_firewall.py",
            "api/network/ipv6_policy.py",
            "api/network/zones/services/firewall_nft.py",
            "api/network/zones/services/firewall_service.py",
            "api/network/zones/services/dhcp_service.py",
            "scripts/network/ipv6-ce-helper.py",
        )
    }
    Path(sys.argv[1]).write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    export()
