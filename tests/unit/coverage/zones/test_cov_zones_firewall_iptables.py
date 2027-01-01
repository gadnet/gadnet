from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_zones_helpers import FakeCmd, FakeDb, make_zone

from api.core.exceptions import ValidationError
from api.network.zones.services import firewall_service as fs_mod

CHAIN_LISTING = "Chain\nhdr\nr1\nr2\nr3\nr4\nr5\n"


@pytest.fixture
def fw(monkeypatch):
    cmd = FakeCmd()
    monkeypatch.setattr(fs_mod, "_execute_validated_command", cmd)

    svc = fs_mod.FirewallService({})
    svc._wan_detected = True
    svc.wan_interface = "eth0"
    svc.cmd = cmd
    return svc


@pytest.fixture
def fake_db(monkeypatch):
    fake = FakeDb()
    monkeypatch.setattr("api.core.database.db", fake)
    return fake


def _flat(zone_id="guest", start="192.168.1.51", end="192.168.1.100", **kw):
    return make_zone(
        zone_id,
        subnet="192.168.1.0/24",
        bridge_name="br-lan",
        interface_name="br-lan",
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
        **kw,
    )


def test_module_helpers():
    assert fs_mod._stage1_pool(SimpleNamespace()) is None
    pool = fs_mod._stage1_pool(
        SimpleNamespace(SETUP_LAN_DHCP_START="10.0.0.5", SETUP_LAN_DHCP_END="10.0.0.9")
    )
    assert fs_mod._in_stage1_pool("10.0.0.6", pool) is True
    assert fs_mod._in_stage1_pool("bad", pool) is False
    assert fs_mod._in_stage1_pool("10.0.0.6", None) is False
    assert fs_mod._zone_dns_is_router(make_zone("a", dns_servers=[])) is True
    assert fs_mod._zone_dns_is_router(make_zone("a", dns_servers=["router"])) is True
    assert fs_mod._zone_dns_is_router(make_zone("a", dns_servers=["1.1.1.1"])) is False
    zone = SimpleNamespace(zone_id="guest", dns_servers=["nonsense"])
    assert fs_mod._zone_dns_is_router(zone) is False
    assert fs_mod.flat_multicast_dropped(zone, False) is False
    assert fs_mod.flat_multicast_dropped(zone, True) is True


async def test_detect_wan_interface(fw, monkeypatch):
    fw._wan_detected = False
    answers = iter(["end0", "eth9"])
    monkeypatch.setattr(
        fs_mod, "resolve_wan_interface", lambda use_cache=True: next(answers)
    )
    fw.cmd.on("ip", "link", "show", "end0", rc=1)
    await fw._detect_wan_interface()
    assert fw.wan_interface == "eth9" and fw._wan_detected is True
    await fw._detect_wan_interface()
    assert len(fw.cmd.calls) == 2

    fw._wan_detected = False
    fw.wan_interface = "eth0"
    monkeypatch.setattr(fs_mod, "resolve_wan_interface", lambda use_cache=True: "end0")
    await fw._detect_wan_interface()
    assert fw._wan_detected is False and fw.wan_interface == "eth0"

    def boom(use_cache=True):
        raise RuntimeError("sysfs")

    monkeypatch.setattr(fs_mod, "resolve_wan_interface", boom)
    await fw._detect_wan_interface()
    assert fw._wan_detected is False


async def test_ipv6_rules_flat_without_subnet_flags_zone(fw, fake_db):
    fw.cmd.on("ip6tables", "-L", out=CHAIN_LISTING)
    fw._persist_ip6tables = AsyncMock()
    zone = _flat("guest")
    zone.subnet_v6 = None
    await fw.create_ipv6_firewall_rules_for_zone(zone, flat_mode=True)
    assert fake_db.store["zone_ipv6_unprotected:guest"]["reason"] == "subnet_v6_unset"
    assert "guest" in fake_db.sets["zones:ipv6_unprotected:index"]


async def test_flag_zone_ipv6_unprotected_tolerates_db_error(fw, fake_db):
    fake_db.set = AsyncMock(side_effect=RuntimeError("redis"))
    await fw._flag_zone_ipv6_unprotected(make_zone("iot"))
    assert fake_db.sets == {}


async def test_bridge_mac(fw):
    assert await fw._bridge_mac("") is None
    assert await fw._bridge_mac("bad name!") is None
    fw.cmd.on("ip", "link", out="link/ether AA:BB:CC:DD:EE:FF brd ff")
    assert await fw._bridge_mac("br-lan") == "aa:bb:cc:dd:ee:ff"
    fw.cmd.on("ip", "link", exc=RuntimeError("x"))
    assert await fw._bridge_mac("br-lan") == "aa:bb:cc:dd:ee:ff"
    assert await fw._bridge_mac("br-iot") is None
    fw.cmd.on("ip", "link", rc=1)
    assert await fw._bridge_mac("br-iot") is None


@pytest.mark.parametrize("backend", ["iptables", "nftables"])
@pytest.mark.parametrize("invalid_scope", ["source", "target"])
async def test_flat_missing_range_refuses_before_firewall_mutation(
    fw, monkeypatch, backend, invalid_scope
):

    fw._nft_install_zone = AsyncMock()
    zone = _flat("isolation" if invalid_scope == "source" else "trusted")
    target = _flat("guest", start="192.168.1.101", end="192.168.1.150")
    zone.inter_zone_access = {"guest": True}
    fw._zones["guest"] = target
    broken = zone if invalid_scope == "source" else target
    broken.flat_mode_ip_end = None
    with pytest.raises(ValidationError, match="flat"):
        await fw.create_firewall_rules_for_zone(zone, flat_mode=True)
    assert not fw.cmd.calls
    fw._nft_install_zone.assert_not_awaited()
