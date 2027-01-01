from __future__ import annotations

import re
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.nft_rules import chain, verdict

from api.network.netfilter import nft
from api.network.zones.services.firewall_service import FirewallService

_MAC_A = "08:be:ac:00:53:87"
_MAC_B = "aa:bb:cc:dd:ee:01"


def _service() -> FirewallService:
    return FirewallService(zones_dict={"isolation": MagicMock(bridge_name="br-lan")})


class _FakeDb:

    def __init__(
        self,
        leases: dict[str, str],
        zones: dict[str, str] | None = None,
        mode: str = "flat",
        assignments: dict[str, dict] | None = None,
    ):
        self._leases = leases
        self._zones = zones or {}
        self._mode = mode
        self._assignments = assignments or {}

    async def get(self, key):
        if key == "system:network_topology":
            return {"mode": self._mode}
        if key in self._assignments:
            return self._assignments[key]
        if key.startswith("dhcp_lease:"):
            mac = key.split(":", 1)[1]
            return {"ip_address": self._leases[mac]} if mac in self._leases else None
        if key.startswith("device_info:"):
            mac = key.split(":", 1)[1]
            return {"zone": self._zones[mac]} if mac in self._zones else None
        return None

    async def scan(self, cursor, match="", count=100):
        if match == "dhcp_lease:*":
            return (0, [f"dhcp_lease:{m}" for m in self._leases])
        if match == "zone_assignment:*":
            return (0, list(self._assignments))
        return (0, [])

    async def mget(self, keys):
        return [await self.get(key) for key in keys]

    async def mget_primary(self, keys):
        return await self.mget(keys)

    async def mget_durable_copies(self, keys):
        return await self.mget_primary(keys), [None] * len(keys)


def _run(
    svc,
    *,
    db,
    lease_files=None,
    extra=None,
    arp_enabled=True,
    allowlist=True,
    arp_sync=None,
    vlan_pinning=True,
):
    rec = nft.Captured()
    arp_sync = arp_sync if arp_sync is not None else AsyncMock(return_value="OK 0")

    async def fake_read(path, *, max_age=0.0):
        return (lease_files or {}).get(path)

    cfg = SimpleNamespace(
        network=SimpleNamespace(
            DHCP_LEASE_FILES=list((lease_files or {}).keys()),
            ARP_PINNING_ENABLED=arp_enabled,
            LEASE_ALLOWLIST_ENFORCED=allowlist,
            ROUTER_IP="192.168.1.1",
            ROUTER_SUBNET="192.168.1.0/24",
            FLAT_ADMIN_IP_START="192.168.1.2",
            FLAT_ADMIN_IP_END="192.168.1.10",
            GADNET_PORT=8443,
            VLAN_PINNING_ENABLED=vlan_pinning,
            ADMIN_BRIDGE_MAC_ALLOWLIST=True,
            ADMIN_BRIDGE="br-admin",
            ADMIN_SUBNET="192.168.5.0/24",
            ADMIN_GATEWAY="192.168.5.1",
            TRUSTED_BRIDGE="br-trusted",
            TRUSTED_SUBNET="192.168.20.0/24",
            TRUSTED_GATEWAY="192.168.20.1",
            GUEST_BRIDGE="br-guest",
            GUEST_SUBNET="192.168.25.0/24",
            GUEST_GATEWAY="192.168.25.1",
            IOT_BRIDGE="br-iot",
            IOT_SUBNET="192.168.30.0/24",
            IOT_GATEWAY="192.168.30.1",
            ISOLATION_BRIDGE="br-isolation",
            ISOLATION_SUBNET="192.168.10.0/24",
            ISOLATION_GATEWAY="192.168.10.1",
        )
    )

    async def go():
        with (
            patch(
                "api.core.admin_state.is_admin_configured",
                new=AsyncMock(return_value=True),
            ),
            patch("api.core.database.db", db),
            patch("api.core.config.get_config", return_value=cfg),
            patch(
                "api.network.infrastructure.lease_lookup.read_lease_file", new=fake_read
            ),
            patch(
                "api.infrastructure.system.privileged.priv_arp_pin_sync_async",
                new=arp_sync,
            ),
            nft.capture() as seen,
        ):
            result = await svc.reconcile_mac_ip_pinning(extra_pins=extra)
        rec.scripts.extend(seen.scripts)
        return result

    return go, rec


def _pinned_macs(rules: list[str]) -> set[tuple[str, str]]:
    return set(
        re.findall(
            r"^ip saddr (\S+) ether saddr (\S+) .*return$",
            "\n".join(rules),
            re.MULTILINE,
        )
    )


def _arp_pins(rec) -> dict[str, str]:
    rules = chain(rec, "GADNET_ARP_PIN", "arp gadnet_arp")
    pins = {}
    for rule in rules:
        m = re.fullmatch(
            r"arp saddr ip (\S+) arp saddr ether != (\S+) counter drop", rule
        )
        assert m, rule
        pins[m[1]] = m[2]
    return pins


@pytest.mark.asyncio
async def test_stale_l3_pin_is_gone_after_rebuild():
    go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}))
    ok, msg = await go()

    assert ok, msg
    assert "flush chain inet gadnet MAC_IP_PINNING\n" in rec.scripts[0]
    rules = chain(rec, "MAC_IP_PINNING")
    assert _pinned_macs(rules) == {("192.168.1.4", _MAC_A)}
    assert verdict(rules, saddr="192.168.1.4", mac=_MAC_A) == "return"
    assert verdict(rules, saddr="192.168.1.4", mac=_MAC_B) == "drop"
    assert verdict(rules, saddr="192.168.1.76", mac=_MAC_A) == "drop"
    assert verdict(rules, saddr="192.168.1.1", mac=_MAC_B) == "return"
    assert any("UNLEASED_SRC:" in r for r in rules)


@pytest.mark.asyncio
async def test_arp_pin_installed_per_lease_at_both_hooks():
    sync = AsyncMock(return_value="OK 2")
    leases = {_MAC_A: "192.168.1.4", _MAC_B: "192.168.1.203"}
    go, rec = _run(_service(), db=_FakeDb(leases), arp_sync=sync)
    ok, msg = await go()
    assert ok, msg
    pins = {ip: mac for mac, ip in leases.items()}
    assert _arp_pins(rec) == pins
    sync.assert_awaited_once_with(pins)


@pytest.mark.asyncio
async def test_bridge_sync_refusal_keeps_the_l3_and_input_pins():
    from api.infrastructure.system.privileged import PrivilegedOperationError

    sync = AsyncMock(
        side_effect=[
            PrivilegedOperationError("arp_pin_sync", 1, "nft unavailable"),
            "OK 1",
        ]
    )
    go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}), arp_sync=sync)
    ok, msg = await go()
    assert not ok
    assert "ARP FORWARD sync refused (rc=1)" in msg
    assert _pinned_macs(chain(rec, "MAC_IP_PINNING"))
    assert _arp_pins(rec) == {"192.168.1.4": _MAC_A}

    assert await go() == (True, "1 lease pin(s)")
    assert sync.await_count == 2


@pytest.mark.asyncio
async def test_extra_pin_wins_over_lease_file_for_same_ip():
    stale_file = {
        "/var/lib/dhcp/dhcpd.leases": [SimpleNamespace(mac=_MAC_B, ip="192.168.1.4")]
    }
    go, rec = _run(
        _service(),
        db=_FakeDb({}),
        lease_files=stale_file,
        extra=[(_MAC_A, "192.168.1.4", "admin")],
    )
    ok, msg = await go()
    assert ok, msg
    rules = chain(rec, "MAC_IP_PINNING")
    assert _pinned_macs(rules) == {("192.168.1.4", _MAC_A)}
    assert any("MAC_SPOOF_admin:" in r for r in rules)


@pytest.mark.asyncio
async def test_malformed_lease_entries_never_reach_the_kernel():
    bad = {
        "/var/lib/dhcp/dhcpd.leases": [
            SimpleNamespace(mac="not-a-mac", ip="192.168.1.9"),
            SimpleNamespace(mac=_MAC_B, ip="999.1.1.1"),
            SimpleNamespace(mac=_MAC_A, ip="192.168.1.4"),
        ]
    }
    go, rec = _run(_service(), db=_FakeDb({}), lease_files=bad)
    ok, msg = await go()
    assert ok, msg
    assert msg == "1 lease pin(s)"
    assert _arp_pins(rec) == {"192.168.1.4": _MAC_A}
    assert "not-a-mac" not in rec.text and "999.1.1.1" not in rec.text


@pytest.mark.asyncio
async def test_no_leases_still_installs_the_allowlist_tail():
    go, rec = _run(_service(), db=_FakeDb({}))
    ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING")
    assert _pinned_macs(rules) == set()
    assert verdict(rules, saddr="192.168.1.1", mac=_MAC_A) == "return"
    assert verdict(rules, saddr="192.168.1.30", mac=_MAC_A) == "drop"


@pytest.mark.asyncio
async def test_no_leases_and_no_allowlist_flushes_l3_chain():
    go, rec = _run(_service(), db=_FakeDb({}), allowlist=False)
    ok, _ = await go()
    assert ok
    assert "flush chain inet gadnet MAC_IP_PINNING\n" in rec.text
    assert chain(rec, "MAC_IP_PINNING") == []


@pytest.mark.asyncio
async def test_static_ip_squatter_is_dropped_by_the_allowlist_tail():
    go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}))
    ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING")
    assert verdict(rules, saddr="192.168.1.30", mac=_MAC_B) == "drop"


@pytest.mark.asyncio
async def test_arp_layer_is_skipped_when_disabled():
    sync = AsyncMock()
    go, rec = _run(
        _service(),
        db=_FakeDb({_MAC_A: "192.168.1.4"}),
        arp_enabled=False,
        arp_sync=sync,
    )
    ok, _ = await go()
    assert ok
    assert "gadnet_arp" not in rec.text
    sync.assert_not_awaited()


@pytest.mark.asyncio
async def test_stage_one_is_a_noop():
    with (
        patch(
            "api.core.admin_state.is_admin_configured",
            new=AsyncMock(return_value=False),
        ),
        nft.capture() as rec,
    ):
        ok, msg = await _service().reconcile_mac_ip_pinning()
    assert (ok, msg) == (True, "stage-1 noop")
    assert rec.scripts == []


_SQUATTER = "02:00:00:00:00:99"


@pytest.mark.asyncio
async def test_unleased_admin_range_source_is_refused_on_management_ports():
    go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}))
    ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING_INPUT")

    def tcp(src: str, mac: str, port: str) -> str | None:
        return verdict(rules, iif="br-lan", saddr=src, mac=mac, proto="tcp", dport=port)

    assert tcp("192.168.1.5", _SQUATTER, "8443") == "drop"
    assert tcp("192.168.1.5", _SQUATTER, "22") == "drop"
    assert tcp("192.168.1.5", _SQUATTER, "80") is None
    assert tcp("192.168.1.4", _MAC_A, "8443") == "return"


@pytest.mark.asyncio
async def test_unleased_source_loses_the_routers_dns_but_not_dhcp_or_portal():
    go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}))
    ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING_INPUT")

    def walk(src: str, mac: str, proto: str, port: str, iif: str = "br-lan"):
        return verdict(rules, iif=iif, saddr=src, mac=mac, proto=proto, dport=port)

    for proto, port in (("udp", "53"), ("tcp", "53"), ("udp", "5335"), ("tcp", "853")):
        assert walk("192.168.1.30", _SQUATTER, proto, port) == "drop", (proto, port)
    for proto, port in (("udp", "67"), ("tcp", "80"), ("tcp", "8445")):
        assert walk("192.168.1.30", _SQUATTER, proto, port) is None, (proto, port)
    assert walk("192.168.1.4", _MAC_A, "udp", "53") == "return"
    assert walk("192.168.1.30", _SQUATTER, "udp", "53", iif="lo") == "return"
    assert walk("192.168.1.1", _SQUATTER, "udp", "53") == "return"
    assert any("UNLEASED_DNS_SRC:" in r for r in rules)


@pytest.mark.asyncio
async def test_dns_tail_follows_its_own_switch():
    with patch.object(
        FirewallService, "_lease_only_dns_ports", staticmethod(lambda net: [])
    ):
        go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}))
        ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING_INPUT")
    assert rules
    assert not any("UNLEASED_DNS_SRC:" in r or "iifname lo" in r for r in rules)


@pytest.mark.asyncio
async def test_input_tail_is_absent_without_the_allowlist():
    go, rec = _run(_service(), db=_FakeDb({_MAC_A: "192.168.1.4"}), allowlist=False)
    ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING_INPUT")
    assert rules and all("ip saddr 192.168.1.4 " in r for r in rules)


_ADMIN_MAC = "02:ad:00:00:00:01"
_STRANGER = "02:00:00:00:00:66"


def _vlan_db(assign_admin: bool = True) -> _FakeDb:
    assignments = {}
    if assign_admin:
        assignments["zone_assignment:02ad00000001_admin"] = {
            "zone_id": "admin",
            "device_mac": _ADMIN_MAC,
            "is_active": True,
        }
    return _FakeDb(
        {_ADMIN_MAC: "192.168.5.10", _MAC_A: "192.168.20.40"},
        zones={_ADMIN_MAC: "admin", _MAC_A: "trusted"},
        mode="vlan",
        assignments=assignments,
    )


@pytest.mark.asyncio
async def test_vlan_mode_pins_leases_and_drops_unleased_per_bridge():
    go, rec = _run(_service(), db=_vlan_db())
    ok, _ = await go()
    assert ok
    rules = chain(rec, "MAC_IP_PINNING")

    def walk(bridge: str, src: str, mac: str) -> str | None:
        return verdict(rules, iif=bridge, saddr=src, mac=mac)

    assert walk("br-trusted", "192.168.20.40", _MAC_A) == "return"
    assert walk("br-trusted", "192.168.20.40", _STRANGER) == "drop"
    for bridge, net in (
        ("br-trusted", "192.168.20"),
        ("br-admin", "192.168.5"),
        ("br-isolation", "192.168.10"),
    ):
        assert walk(bridge, f"{net}.1", _STRANGER) == "return"
        assert walk(bridge, f"{net}.77", _STRANGER) == "drop"
    assert "192.168.1.0/24" not in "\n".join(rules)


@pytest.mark.asyncio
async def test_vlan_admin_bridge_forwards_only_admin_macs():
    go, rec = _run(_service(), db=_vlan_db())
    ok, _ = await go()
    assert ok
    fwd = chain(rec, "ADMIN_BRIDGE_MACS")
    inp = chain(rec, "ADMIN_BRIDGE_MACS_INPUT")
    for src in ("192.168.5.10", "fd00:5::10"):
        assert verdict(fwd, iif="br-admin", saddr=src, mac=_ADMIN_MAC) == "return"
        assert verdict(fwd, iif="br-admin", saddr=src, mac=_STRANGER) == "drop"
        assert verdict(fwd, iif="br-trusted", saddr=src, mac=_STRANGER) == "return"
    for proto, port in (("udp", "67"), ("udp", "53"), ("tcp", "8443")):
        assert (
            verdict(
                inp,
                iif="br-admin",
                saddr="192.168.5.77",
                mac=_STRANGER,
                proto=proto,
                dport=port,
            )
            == "return"
        ), port
    assert (
        verdict(
            inp,
            iif="br-admin",
            saddr="192.168.5.77",
            mac=_STRANGER,
            proto="tcp",
            dport="22",
        )
        == "drop"
    )


@pytest.mark.asyncio
async def test_vlan_admin_bridge_fails_open_without_admin_macs():
    go, rec = _run(_service(), db=_vlan_db(assign_admin=False))
    ok, _ = await go()
    assert ok
    assert "flush chain inet gadnet ADMIN_BRIDGE_MACS\n" in rec.text
    assert chain(rec, "ADMIN_BRIDGE_MACS") == []


@pytest.mark.asyncio
async def test_vlan_pinning_can_be_switched_off():
    go, rec = _run(_service(), db=_vlan_db(), vlan_pinning=False)
    ok, detail = await go()
    assert ok and detail == "vlan pinning disabled"
    assert rec.scripts == []


@pytest.mark.asyncio
async def test_unknown_topology_is_still_a_noop():
    db = _vlan_db()
    db._mode = "bogus"
    go, rec = _run(_service(), db=db)
    ok, detail = await go()
    assert ok and "noop" in detail
    assert rec.scripts == []
