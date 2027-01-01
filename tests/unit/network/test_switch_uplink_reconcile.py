from __future__ import annotations

import asyncio
import ipaddress
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.switch import assignments
from api.network.switch import orchestrator as orch_mod
from api.network.switch.base_driver import SwitchReadError
from api.network.switch.drivers.snmp_qbridge import SnmpQBridgeDriver
from api.network.switch.models import (
    PortStatus,
    SwitchCapability,
    SwitchInfo,
    SwitchVlan,
    VlanAssignment,
)

pytestmark = pytest.mark.asyncio

MAC = "AA:BB:CC:00:00:01"
ROUTER_MAC = "02:00:00:00:00:01"


class _Db:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        return True

    async def delete(self, key):
        return self.data.pop(key, None) is not None


class FakeSwitch:

    SAVES_CONFIG = True

    def __init__(self, ports: int = 8) -> None:
        self.ports = ports
        self.vlans: dict[int, dict[int, bool]] = {
            1: dict.fromkeys(range(1, ports + 1), False)
        }
        self.pvid: dict[int, int] = dict.fromkeys(range(1, ports + 1), 1)
        self.fdb: dict[str, int] = {}
        self.writes: list[tuple] = []
        self.read_fails = False
        self.saved = 0

    async def find_port_for_macs(self, macs):
        found = {self.fdb[m] for m in macs if m in self.fdb}
        return found.pop() if len(found) == 1 else None

    async def get_vlans(self):
        if self.read_fails:
            raise SwitchReadError("session expired")
        return [
            SwitchVlan(
                vlan_id=vid,
                ports=[VlanAssignment(port=p, tagged=t) for p, t in sorted(m.items())],
            )
            for vid, m in sorted(self.vlans.items())
        ]

    async def get_port_status(self):
        return [PortStatus(port=p, vlan_id=v) for p, v in self.pvid.items()]

    async def create_vlan(self, vid, name, tagged_ports=()):
        self.writes.append(("create", vid, tuple(tagged_ports)))
        self.vlans[vid] = dict.fromkeys(tagged_ports, True)
        return True

    async def delete_vlan(self, vid):
        self.writes.append(("delete", vid))
        self.vlans.pop(vid, None)
        return True

    async def set_port_vlan(self, port, vid, tagged):
        self.writes.append(("member", port, vid, tagged))
        self.vlans[vid][port] = tagged
        return True

    async def remove_port_vlan(self, port, vid):
        self.writes.append(("remove", port, vid))
        self.vlans.get(vid, {}).pop(port, None)
        return True

    async def set_port_pvid(self, port, vid):
        self.writes.append(("pvid", port, vid))
        self.pvid[port] = vid
        return True

    async def set_access_port(self, port, vid):
        self.writes.append(("access", port, vid))
        self.vlans[vid][port] = False
        self.pvid[port] = vid
        for other, members in self.vlans.items():
            if other != vid:
                members.pop(port, None)
        return True

    async def apply_config(self):
        self.saved += 1
        return True

    async def disconnect(self):
        return None


@pytest.fixture
def env(monkeypatch):
    db = _Db()
    monkeypatch.setattr(orch_mod, "db", db)
    monkeypatch.setattr(assignments, "db", db)

    async def macs():
        return {ROUTER_MAC}

    async def vlan_map(_ip):
        return {
            "iot": {"vlan_id": 30, "name": "IoT"},
            "guest": {"vlan_id": 20, "name": "Guest"},
        }

    monkeypatch.setattr(orch_mod, "router_macs", macs)
    monkeypatch.setattr(orch_mod, "switch_vlan_map", vlan_map)
    monkeypatch.setattr(
        orch_mod, "zone_vlan_map", lambda *_a: {"iot": {"vlan_id": 30, "name": "IoT"}}
    )
    monkeypatch.setattr(orch_mod, "access_vlan_refusal", lambda _v, _m=None: None)
    orch = orch_mod.SwitchOrchestrator()
    switch = FakeSwitch()
    orch._switches[MAC] = SwitchInfo(
        ip="192.168.1.2",
        mac=MAC,
        model="TL-SG108E",
        ports=8,
        capabilities=[SwitchCapability.VLAN_802_1Q],
        driver_id="tplink_easy_smart",
    )
    orch._drivers[MAC] = switch  # type: ignore[assignment]
    return SimpleNamespace(db=db, orch=orch, switch=switch)


async def test_unknown_uplink_refuses_every_write(env) -> None:
    report = await env.orch.sync_switch(MAC)
    assert report.refusal == "uplink_unknown" and report.success is False
    assert env.switch.writes == []
    assert env.orch._switches[MAC].uplink_port is None


async def test_uplink_found_in_the_fdb_and_followed_when_the_cable_moves(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 5
    report = await env.orch.sync_switch(MAC)
    assert report.success is True and report.uplink["effective"] == 5
    assert env.switch.vlans[30] == {5: True} and env.switch.vlans[20] == {5: True}
    assert ("create", 30, (5,)) in env.switch.writes

    env.switch.fdb[ROUTER_MAC] = 7
    env.switch.writes.clear()
    assert (await env.orch.sync_switch(MAC)).success is True
    assert env.switch.vlans[30] == {7: True} and env.switch.vlans[20] == {7: True}
    assert ("remove", 5, 30) in env.switch.writes
    assert env.switch.vlans[1][5] is False


async def test_admin_choice_wins_and_a_contradicting_fdb_blocks(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 5
    state = await env.orch.set_uplink_override(MAC, 2)
    assert (state.effective, state.mismatch, state.refusal) == (2, False, None)
    assert env.db.data[orch_mod.SWITCH_UPLINK_KEY][MAC] == {
        "port": 2,
        "ack_detected": 5,
    }

    env.switch.fdb[ROUTER_MAC] = 6
    report = await env.orch.sync_switch(MAC)
    assert report.refusal == "uplink_mismatch" and env.switch.writes == []
    with pytest.raises(orch_mod.SwitchWriteRefused) as err:
        await env.orch.set_device_port_vlan(MAC, 3, 30)
    assert err.value.code == "uplink_mismatch"

    state = await env.orch.set_uplink_override(MAC, None)
    assert (state.override, state.effective) == (None, 6)


async def test_ambiguous_fdb_is_unknown(env, monkeypatch) -> None:
    env.switch.fdb.update({ROUTER_MAC: 1, "02:00:00:00:00:02": 4})

    async def two():
        return {ROUTER_MAC, "02:00:00:00:00:02"}

    monkeypatch.setattr(orch_mod, "router_macs", two)
    state = await env.orch.resolve_uplink(MAC)
    assert state.detected is None and state.refusal == "uplink_unknown"


async def test_first_sync_adopts_existing_access_ports(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    env.switch.vlans[30] = {1: True, 3: False}
    env.switch.vlans[1].pop(3)
    env.switch.pvid[3] = 30
    env.switch.vlans[30][4] = False

    report = await env.orch.sync_switch(MAC)
    assert report.success is True and report.adopted == 1
    assert await assignments.ports_of(MAC) == {3: {"vlan_id": 30, "zone_id": "iot"}}
    assert env.switch.vlans[30] == {1: True, 3: False, 4: False}
    assert ("access", 3, 30) not in env.switch.writes
    assert not any(w[0] == "remove" for w in env.switch.writes)
    assert await assignments.switch_ports_using_zone("iot") == ["TL-SG108E port 3"]


async def test_stored_port_restored_and_hand_made_trunk_survives(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    await assignments.replace(
        MAC,
        {
            3: {"vlan_id": 30, "zone_id": "iot"},
            4: {"vlan_id": 20, "zone_id": "guest"},
        },
        "SW",
    )
    env.switch.vlans[30] = {1: True, 4: False, 6: False, 7: True}
    env.switch.vlans[20] = {1: True, 7: True}

    assert (await env.orch.sync_switch(MAC)).success is True
    assert env.switch.vlans[30] == {1: True, 3: False, 6: False, 7: True}
    assert env.switch.vlans[20] == {1: True, 4: False, 7: True}
    assert env.switch.pvid[3] == 30 and env.switch.pvid[4] == 20
    assert ("remove", 7, 30) not in env.switch.writes
    assert ("remove", 7, 20) not in env.switch.writes


async def test_uplink_move_takes_the_zone_tags_off_the_old_port(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    env.switch.vlans[30] = {7: True}
    assert (await env.orch.sync_switch(MAC)).success is True
    assert env.db.data[orch_mod.SWITCH_UPLINK_KEY][MAC]["last_effective"] == 1
    assert env.switch.vlans[30] == {1: True, 7: True}

    env.switch.fdb[ROUTER_MAC] = 2
    assert (await env.orch.sync_switch(MAC)).success is True
    assert env.switch.vlans[30] == {2: True, 7: True}
    assert env.switch.vlans[20] == {2: True}
    assert env.switch.vlans[1][1] is False and env.switch.pvid[1] == 1
    assert env.db.data[orch_mod.SWITCH_UPLINK_KEY][MAC]["last_effective"] == 2


async def test_uplink_kept_untagged_in_vlan_1_with_pvid_1(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 2
    env.switch.vlans[1][2] = True
    env.switch.pvid[2] = 30
    env.switch.vlans[30] = {2: False}
    await assignments.replace(MAC, {2: {"vlan_id": 30, "zone_id": "iot"}}, "SW")

    assert (await env.orch.sync_switch(MAC)).success is True
    assert env.switch.vlans[1][2] is False and env.switch.pvid[2] == 1
    assert env.switch.vlans[30] == {2: True}
    assert await assignments.ports_of(MAC) == {}


async def test_unreadable_vlan_table_writes_nothing(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    env.switch.read_fails = True
    report = await env.orch.sync_switch(MAC)
    assert report.success is False
    assert env.switch.writes == [] and env.switch.saved == 0


async def test_vlan_1_never_a_zone_vlan(monkeypatch) -> None:
    from api.network.zones.manager import zone_manager

    monkeypatch.setattr(
        zone_manager,
        "zones",
        {
            "lan": SimpleNamespace(vlan_id=1, zone_name="LAN"),
            "iot": SimpleNamespace(vlan_id=30, zone_name="IoT"),
        },
    )
    assert orch_mod.zone_vlan_map() == {"iot": {"vlan_id": 30, "name": "IoT"}}
    trunk = SimpleNamespace(tagged={"iot": 130, "lan": 1, "gone": 50})
    assert orch_mod.zone_vlan_map(trunk) == {"iot": {"vlan_id": 130, "name": "IoT"}}


async def test_snmp_sync_reports_that_the_switch_must_be_saved(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    env.switch.SAVES_CONFIG = False
    report = await env.orch.sync_switch(MAC)
    assert report.success is True and report.save_required is True
    assert SnmpQBridgeDriver.SAVES_CONFIG is False


async def test_port_move_is_recorded_and_vlan_1_forgets_it(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    assert await env.orch.set_device_port_vlan(MAC, 4, 30) is True
    assert env.switch.vlans[30] == {1: True, 4: False}
    assert await assignments.ports_of(MAC) == {4: {"vlan_id": 30, "zone_id": "iot"}}

    assert await env.orch.set_device_port_vlan(MAC, 4, 1) is True
    assert env.switch.pvid[4] == 1
    assert await assignments.ports_of(MAC) == {}


async def test_release_returns_every_stored_port_to_vlan_1(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    await env.orch.set_device_port_vlan(MAC, 3, 30)
    await env.orch.set_device_port_vlan(MAC, 5, 30)
    await assignments.record("11:22:33:44:55:66", 2, 30, "iot", "Gone")

    results = await env.orch.release_zone_ports()
    assert results == {MAC: True, "11:22:33:44:55:66": False}
    assert env.switch.pvid[3] == 1 and env.switch.pvid[5] == 1
    assert env.switch.vlans[30] == {1: True}
    assert await assignments.load_all() == {
        MAC: {},
        "11:22:33:44:55:66": {2: {"vlan_id": 30, "zone_id": "iot"}},
    }


async def test_zone_delete_keeps_a_vlan_an_access_port_uses(env, monkeypatch) -> None:
    monkeypatch.setattr(orch_mod, "auto_sync_allowed", lambda: True)
    env.switch.fdb[ROUTER_MAC] = 1
    await env.orch.set_device_port_vlan(MAC, 3, 30)

    async def without_iot(_ip):
        return {"guest": {"vlan_id": 20, "name": "Guest"}}

    async def no_trunk(_ip):
        return None

    monkeypatch.setattr(orch_mod, "switch_vlan_map", without_iot)
    monkeypatch.setattr(orch_mod, "_router_trunk", no_trunk)
    env.switch.writes.clear()
    assert await env.orch.on_zone_deleted("iot", 30) is False
    assert env.switch.writes == []
    await assignments.forget(MAC, 3)
    assert await env.orch.on_zone_deleted("iot", 30) is False
    assert env.switch.writes == [("remove", 1, 30)] and 30 in env.switch.vlans
    env.switch.vlans[30] = {1: True}
    assert await env.orch.on_zone_deleted("iot", 30) is True
    assert 30 not in env.switch.vlans


async def test_zone_created_tags_the_resolved_uplink(env, monkeypatch) -> None:
    monkeypatch.setattr(orch_mod, "auto_sync_allowed", lambda: True)
    env.switch.fdb[ROUTER_MAC] = 6
    assert await env.orch.on_zone_created("iot", 30, "IoT") is True
    assert env.switch.vlans[30] == {6: True}
    env.switch.fdb.clear()
    assert await env.orch.on_zone_created("guest", 20, "Guest") is False
    assert 20 not in env.switch.vlans


async def test_initialize_runs_once_under_concurrency(monkeypatch) -> None:
    scans: list[int] = []

    async def scan():
        scans.append(1)
        await asyncio.sleep(0)
        return []

    db = _Db()
    monkeypatch.setattr(orch_mod, "db", db)
    monkeypatch.setattr(orch_mod.SwitchDiscovery, "scan", scan)
    orch = orch_mod.SwitchOrchestrator()
    await asyncio.gather(orch.initialize(), orch.initialize(), orch.initialize())
    assert scans == [1] and orch._initialized is True


async def test_sync_survives_a_concurrent_unregister(env) -> None:
    env.switch.fdb[ROUTER_MAC] = 1
    env.db.data[orch_mod.SWITCH_REGISTERED_KEY] = {MAC: {}}
    results, removed = await asyncio.gather(
        env.orch.sync_zones_to_switch(), env.orch.unregister_switch(MAC)
    )
    assert removed is True
    assert set(results) <= {MAC}


async def test_switch_off_at_boot_is_retried_with_backoff(env, monkeypatch) -> None:
    env.orch._drivers.clear()
    env.orch._initialized = True
    attempts: list[int] = []
    outcome = {"driver": None}

    async def connect(_switch, _creds=None):
        attempts.append(1)
        return outcome["driver"]

    async def scan():
        return []

    monkeypatch.setattr(env.orch, "_connect_switch", connect)
    monkeypatch.setattr(orch_mod.SwitchDiscovery, "scan", scan)
    await env.orch.reconnect_missing()
    await env.orch.reconnect_missing()
    assert attempts == [1]

    env.orch._retry_at[MAC] = 0.0
    outcome["driver"] = env.switch
    await env.orch.reconnect_missing()
    assert attempts == [1, 1] and MAC in env.orch._drivers


async def test_snmp_fdb_lookup(monkeypatch) -> None:
    driver = SnmpQBridgeDriver()
    driver._ports = 8

    class Client:
        def __init__(self, tables):
            self.tables = tables

        async def walk(self, oid):
            return self.tables.get(oid, {})

    driver._client = Client(  # type: ignore[assignment]
        {
            "1.3.6.1.2.1.17.7.1.2.2.1.2": {
                "1.2.0.0.0.0.1": 3,
                "30.2.0.0.0.0.1": 3,
                "1.170.187.204.0.0.9": 5,
            }
        }
    )
    assert await driver.find_port_for_macs([ROUTER_MAC]) == 3
    assert await driver.find_port_for_macs(["02:00:00:00:00:77"]) is None
    assert await driver.find_port_for_macs([ROUTER_MAC, "AA:BB:CC:00:00:09"]) is None

    driver._client = Client(  # type: ignore[assignment]
        {"1.3.6.1.2.1.17.4.3.1.2": {"2.0.0.0.0.1": 7}}
    )
    assert await driver.find_port_for_macs([ROUTER_MAC]) == 7


async def test_snmp_unreadable_vlan_table_raises(monkeypatch) -> None:
    from api.network.switch.drivers.snmp_client import SnmpError

    driver = SnmpQBridgeDriver()

    class Client:
        async def walk(self, oid):
            raise SnmpError("timeout")

    driver._client = Client()  # type: ignore[assignment]
    with pytest.raises(SwitchReadError):
        await driver.get_vlans()


async def test_discovery_reads_only_lan_side_arp(monkeypatch) -> None:
    from api.network import utilities
    from api.network.switch import discovery

    table = (
        b"IP address HW type Flags HW address Mask Device\n"
        b"192.168.1.2 0x1 0x2 a0:57:e3:00:00:01 * br-lan\n"
        b"100.64.0.1 0x1 0x2 a0:57:e3:00:00:02 * eth0\n"
    )

    async def run(*_a, **_k):
        return 0, table, b""

    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", run
    )
    monkeypatch.setattr(
        discovery,
        "read_neighbours",
        lambda: [
            ("192.168.1.2", "A0:57:E3:00:00:01", "br-lan"),
            ("100.64.0.1", "A0:57:E3:00:00:02", "eth0"),
        ],
    )
    monkeypatch.setattr(
        discovery,
        "_management_net",
        lambda: ("br-lan", ipaddress.IPv4Network("192.168.1.0/24")),
    )
    probed: list[str] = []

    async def probe(ip):
        probed.append(ip)

    monkeypatch.setattr(discovery, "_mac_matches_switch_oui", lambda _m: "TP-Link")
    monkeypatch.setattr(discovery, "_probe_http_fingerprint", probe)
    assert await discovery.SwitchDiscovery.scan() == []
    assert probed == ["192.168.1.2"]
    entries = await utilities.get_all_arp_entries()
    assert set(entries) == {"192.168.1.2", "100.64.0.1"}


async def test_discovery_identifies_unlisted_mac_by_http(monkeypatch) -> None:
    from api.network.switch import discovery

    monkeypatch.setattr(
        discovery,
        "read_neighbours",
        lambda: [("192.168.1.48", "12:34:56:78:9A:BC", "br-lan")],
    )
    monkeypatch.setattr(
        discovery, "on_management_network", lambda ip, dev: dev == "br-lan"
    )
    probe = AsyncMock(
        return_value={
            "driver_id": "tplink_easy_smart",
            "manufacturer": "TP-Link",
            "model": "TL-SG105E",
        }
    )
    monkeypatch.setattr(discovery, "_probe_http_fingerprint", probe)
    monkeypatch.setattr(discovery.SwitchDiscovery, "_cache_results", AsyncMock())

    assert discovery._mac_matches_switch_oui("12:34:56:78:9A:BC") is None
    (switch,) = await discovery.SwitchDiscovery.scan()
    assert switch.mac == "12:34:56:78:9A:BC"
    assert switch.ports == 5
    assert switch.managed
    probe.assert_awaited_once_with("192.168.1.48")


async def test_discovery_retries_after_the_first_switch_is_known(env, monkeypatch):
    env.orch._initialized = True
    new = SwitchInfo(
        mac="6C:4C:BC:00:53:30",
        ip="192.168.1.48",
        model="TL-SG105E",
        driver_id="tplink_easy_smart",
    )
    scan = AsyncMock(return_value=[env.orch._switches[MAC], new])
    monkeypatch.setattr(orch_mod.SwitchDiscovery, "scan", scan)
    monkeypatch.setattr(env.orch, "_connect_or_backoff", AsyncMock())

    await env.orch.reconnect_missing()
    await env.orch.reconnect_missing()

    assert set(env.orch._switches) == {MAC, new.mac}
    scan.assert_awaited_once()


async def test_switch_rebinds_to_a_new_address_after_dhcp_renewal(env, monkeypatch):
    env.orch._initialized = True
    previous = env.orch._switches[MAC]
    renewed = previous.model_copy(
        update={"ip": "10.42.6.18"},
    )
    previous.ip = "10.42.6.217"
    previous.driver_id = renewed.driver_id = "tplink_easy_smart"
    monkeypatch.setattr(
        orch_mod.SwitchDiscovery, "scan", AsyncMock(return_value=[renewed])
    )
    connect = AsyncMock(return_value=env.switch)
    monkeypatch.setattr(env.orch, "_connect_switch", connect)

    await env.orch.reconnect_missing()

    connect.assert_awaited_once_with(renewed)
    assert env.orch._switches[MAC].ip == "10.42.6.18"


async def test_discovery_uses_the_other_routers_configured_lan(monkeypatch):
    from api.core import config
    from api.network.switch import discovery

    monkeypatch.setattr(config, "_get_system_value", lambda key, default: "br-admin")
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(ROUTER_SUBNET="10.42.6.0/24")),
    )
    monkeypatch.setattr(
        discovery,
        "read_neighbours",
        lambda: [
            ("10.42.6.17", "50:C7:BF:12:34:56", "br-admin"),
            ("10.42.6.18", "50:C7:BF:12:34:57", "wan1"),
            ("10.42.7.19", "50:C7:BF:12:34:58", "br-admin"),
        ],
    )
    probe = AsyncMock(
        return_value={
            "driver_id": "tplink_easy_smart",
            "manufacturer": "TP-Link",
            "model": "TL-SG108E",
        }
    )
    monkeypatch.setattr(discovery, "_probe_http_fingerprint", probe)
    monkeypatch.setattr(discovery.SwitchDiscovery, "_cache_results", AsyncMock())

    (switch,) = await discovery.SwitchDiscovery.scan()
    assert switch.ip == "10.42.6.17"
    assert switch.ports == 8
    probe.assert_awaited_once_with("10.42.6.17")


async def test_verify_http_switch_prefers_lease_and_checks_mac(monkeypatch):
    import ipaddress

    from api.network.infrastructure import lease_lookup
    from api.network.switch import discovery

    mac = "50:C7:BF:12:34:56"
    switch = SwitchInfo(ip="10.42.6.217", mac=mac, driver_id="tplink_easy_smart")
    monkeypatch.setattr(
        discovery,
        "_management_net",
        lambda: ("br-admin", ipaddress.IPv4Network("10.42.6.0/24")),
    )
    monkeypatch.setattr(
        lease_lookup, "lease_file_candidates", lambda: ("/test/primary.leases",)
    )
    monkeypatch.setattr(
        lease_lookup,
        "read_lease_file",
        AsyncMock(
            return_value=[
                lease_lookup.LeaseEntry(mac.lower(), "10.42.7.2", None, None),
                lease_lookup.LeaseEntry(mac.lower(), "10.42.6.19", None, None),
                lease_lookup.LeaseEntry(mac.lower(), "10.42.6.18", None, None),
            ]
        ),
    )
    neighbours = {
        "10.42.6.19": ("50:C7:BF:12:34:57", "br-admin"),
    }

    async def refresh(ip):
        if ip == "10.42.6.18":
            neighbours[ip] = (mac, "br-admin")

    monkeypatch.setattr(
        discovery,
        "read_neighbours",
        lambda: [(ip, owner, device) for ip, (owner, device) in neighbours.items()],
    )
    monkeypatch.setattr("api.network.utilities.refresh_arp_entry", refresh)
    probe = AsyncMock(return_value={"driver_id": "tplink_easy_smart"})
    monkeypatch.setattr(discovery, "_probe_http_fingerprint", probe)

    assert await discovery.verified_http_switch_address(switch) == "10.42.6.18"
    probe.assert_awaited_once_with("10.42.6.18")
