import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from api.network.zones.models import ZoneType
from api.network.zones.services import firewall_nft as nftz


def zone(**overrides):
    values = {
        "zone_id": "admin",
        "zone_name": "Admin",
        "zone_type": ZoneType.ADMIN,
        "bridge_name": "br-admin",
        "subnet_v6": "fd42:5::/64",
        "ipv6_shared": False,
        "dhcp_enabled": True,
        "internet_access": True,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("shared", [False, True])
def test_flat_ipv6_dispatch_requires_configured_lan_even_with_trusted_identity(shared):
    z = zone(ipv6_shared=shared, device_macs=["02:00:00:00:00:05"])
    z.ipv6_macs = ["02:00:00:00:00:05"]
    rules = nftz.zone_input_dispatch_rules(
        [z], flat_mode=True, flat_interface="br-home"
    )
    assert rules
    assert all('iifname "br-home"' in r for r in rules)
    assert all('iifname "br-admin"' not in r for r in rules)
    assert all("ZONE6_IN_ADMIN" in r for r in rules)


def test_vlan_dispatch_uses_zone_bridge_and_invalid_ingress_is_rejected():
    assert nftz.zone_input_dispatch_rules([zone()], flat_mode=False) == [
        'meta nfproto ipv6 iifname "br-admin" counter jump ZONE6_IN_ADMIN'
    ]
    with pytest.raises(ValueError):
        from api.network.netfilter import expr

        expr.ifname('bad"; accept')
    assert (
        nftz.zone_input_dispatch_rules(
            [zone()], flat_mode=True, flat_interface='bad"; accept'
        )
        == []
    )


@pytest.mark.integration
def test_real_kernel_packets_across_wan_and_recovery_interfaces():
    if sys.platform != "linux" or os.geteuid() != 0:
        pytest.skip("run as root on Linux; probe creates isolated namespaces")
    if not all(shutil.which(c) for c in ("nft", "ip", "unshare", "nsenter")):
        pytest.skip("Linux firewall and namespace tools required")
    fixtures = {}
    for mode in ("flat-prefix", "flat-shared", "vlan"):
        z = zone(ipv6_shared=mode == "flat-shared", ipv6_macs=["02:00:00:00:00:05"])
        flat = mode != "vlan"
        fixtures[mode] = {
            "dispatch": nftz.zone_input_dispatch_rules(
                [z], flat_mode=flat, flat_interface="br-home"
            ),
            "zone": nftz.zone_input_rules(
                z,
                admin_port=8443,
                privileged_types=(ZoneType.ADMIN,),
                isolated_type=ZoneType.ISOLATED,
            ),
        }
    probe = (
        Path(__file__).resolve().parents[2] / "integration/wan_ingress_kernel_probe.py"
    )
    proc = subprocess.run(
        ["unshare", "-n", sys.executable, str(probe)],
        input=json.dumps(fixtures),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-6000:]
    result = json.loads(proc.stdout)
    assert result["failed"] == 0 and result["passed"] >= 200
    if destination := os.environ.get("GADNET_WAN_PROBE_REPORT"):
        Path(destination).write_text(json.dumps(result, indent=2), encoding="utf-8")
