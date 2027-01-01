from __future__ import annotations

import asyncio
import ipaddress
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from tests.unit.network.test_switch_snmp_registry import _creds
from tests.unit.network.test_switch_snmp_registry import _Driver as SnmpDriver
from tests.unit.network.test_switch_uplink_reconcile import (
    MAC,
    ROUTER_MAC,
    FakeSwitch,
)

import api.admin.routes.switch as sw
from api.detection import spoof_tail as st
from api.network.switch import assignments, discovery
from api.network.switch import orchestrator as orch_mod
from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver
from api.network.switch.models import (
    SwitchCapability,
    SwitchInfo,
    SwitchVlan,
    VlanAssignment,
)
from api.network.zones.services import firewall_service as fs_mod

pytestmark = pytest.mark.asyncio

OTHER = "AA:BB:CC:00:00:02"
PIN = "AA:BB:CC:00:00:99"


class _Db:

    def __init__(self) -> None:
        self.data: dict[str, object] = {}
        self.broken: set[str] = set()
        self.sets: list[str] = []

    async def get(self, key):
        await asyncio.sleep(0)
        if key in self.broken:
            raise ConnectionError("redis down")
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        await asyncio.sleep(0)
        self.sets.append(key)
        self.data[key] = value
        return True

    async def delete(self, key):
        return self.data.pop(key, None) is not None


def _info(mac: str, ip: str = "192.168.1.2", driver: str = "tplink_easy_smart"):
    return SwitchInfo(
        ip=ip,
        mac=mac,
        model="TL-SG108E",
        ports=8,
        capabilities=[SwitchCapability.VLAN_802_1Q],
        driver_id=driver,
    )


@pytest.fixture
def env(monkeypatch):
    db = _Db()
    monkeypatch.setattr(orch_mod, "db", db)
    monkeypatch.setattr(assignments, "db", db)

    async def macs():
        return {ROUTER_MAC}

    async def vlan_map(_ip):
        return {"iot": {"vlan_id": 30, "name": "IoT"}}

    async def no_refresh(*_a, **_k):
        return None

    async def neighbour(ip):
        return (PIN, "br-lan") if ip == "192.168.1.2" else None

    monkeypatch.setattr(orch_mod, "router_macs", macs)
    monkeypatch.setattr(orch_mod, "switch_vlan_map", vlan_map)
    monkeypatch.setattr(orch_mod, "access_vlan_refusal", lambda _v, _m=None: None)
    monkeypatch.setattr(orch_mod, "_refresh_firewall_pins", no_refresh)
    monkeypatch.setattr(orch_mod, "neighbour_of", neighbour)
    monkeypatch.setattr("api.network.utilities.refresh_arp_entry", AsyncMock())

    async def verify_address(switch):
        return switch.ip

    monkeypatch.setattr(orch_mod, "verified_http_switch_address", verify_address)
    orch = orch_mod.SwitchOrchestrator()
    switches = {MAC: FakeSwitch(), OTHER: FakeSwitch()}
    for mac, fake in switches.items():
        orch._switches[mac] = _info(mac)
        orch._drivers[mac] = fake  # type: ignore[assignment]
    return SimpleNamespace(db=db, orch=orch, switches=switches)


async def test_unreadable_assignments_abort_the_write(env) -> None:
    env.db.data[assignments.SWITCH_ASSIGNMENTS_KEY] = {
        OTHER: {"label": "x", "ports": {"2": {"vlan_id": 30, "zone_id": "iot"}}}
    }
    env.db.broken.add(assignments.SWITCH_ASSIGNMENTS_KEY)
    for call in (
        assignments.record(MAC, 3, 30, "iot", "sw"),
        assignments.forget(MAC, 3),
        assignments.replace(MAC, {}, "sw"),
        assignments.ports_of(MAC),
    ):
        with pytest.raises(assignments.SwitchStateUnreadable):
            await call
    assert env.db.sets == []
    assert OTHER in env.db.data[assignments.SWITCH_ASSIGNMENTS_KEY]  # type: ignore[operator]


async def test_unreadable_uplink_choices_abort_the_write(env) -> None:
    env.db.data[orch_mod.SWITCH_UPLINK_KEY] = {OTHER: {"port": 4}}
    env.db.broken.add(orch_mod.SWITCH_UPLINK_KEY)
    with pytest.raises(orch_mod.SwitchStateUnreadable):
        await env.orch.set_uplink_override(MAC, 2)
    with pytest.raises(orch_mod.SwitchStateUnreadable):
        await env.orch.resolve_uplink(MAC)
    report = await env.orch.sync_switch(MAC)
    assert report is not None and report.refusal == "state_unreadable"
    assert env.db.sets == [] and env.switches[MAC].writes == []


async def test_unreadable_registry_aborts_register_and_unregister(
    env, monkeypatch
) -> None:
    monkeypatch.setattr(orch_mod, "SnmpQBridgeDriver", SnmpDriver)
    SnmpDriver.outcome, SnmpDriver.mac, SnmpDriver.instances = None, MAC, []
    env.db.data[orch_mod.SWITCH_REGISTERED_KEY] = {OTHER: {"mac": OTHER}}
    env.db.broken.add(orch_mod.SWITCH_REGISTERED_KEY)
    with pytest.raises(orch_mod.SwitchRegistrationError) as err:
        await env.orch.register_snmp_switch("192.168.1.2", None, _creds())
    assert err.value.code == "state_unreadable"
    assert SnmpDriver.instances[-1].closed is True
    with pytest.raises(orch_mod.SwitchStateUnreadable):
        await env.orch.unregister_switch(OTHER)
    assert env.db.sets == []


async def test_uplink_choices_of_two_switches_both_survive(env) -> None:
    await asyncio.gather(
        env.orch.set_uplink_override(MAC, 2),
        env.orch.set_uplink_override(OTHER, 5),
    )
    stored = env.db.data[orch_mod.SWITCH_UPLINK_KEY]
    assert stored[MAC]["port"] == 2 and stored[OTHER]["port"] == 5  # type: ignore[index]


async def test_routes_answer_503_when_the_state_is_unreadable(monkeypatch) -> None:
    orch = SimpleNamespace(
        get_all_switches=AsyncMock(return_value=[_info(MAC)]),
        set_uplink_override=AsyncMock(side_effect=orch_mod.SwitchStateUnreadable("k")),
        unregister_switch=AsyncMock(side_effect=orch_mod.SwitchStateUnreadable("k")),
    )
    monkeypatch.setattr(sw, "switch_orchestrator", orch)
    monkeypatch.setattr(sw, "_require_fresh_proof", AsyncMock())
    user = SimpleNamespace(username="admin")
    with pytest.raises(HTTPException) as exc:
        await sw.set_switch_uplink.__wrapped__(  # type: ignore[attr-defined]
            mac=MAC,
            request=sw.UplinkRequest(port=2),
            http_request=None,
            current_user=user,
        )
    assert exc.value.status_code == 503
    with pytest.raises(HTTPException) as exc:
        await sw.remove_switch.__wrapped__(  # type: ignore[attr-defined]
            mac=MAC, http_request=None, current_user=user
        )
    assert exc.value.status_code == 503


async def test_release_keeps_a_refused_port_recorded(env) -> None:
    fake = env.switches[MAC]
    fake.fdb[ROUTER_MAC] = 1
    await env.orch.set_device_port_vlan(MAC, 3, 30)
    await env.orch.set_device_port_vlan(MAC, 5, 30)
    original = fake.set_access_port

    async def refuse_5(port, vid):
        return False if port == 5 else await original(port, vid)

    fake.set_access_port = refuse_5
    results = await env.orch.release_zone_ports()
    assert results[MAC] is False
    assert await assignments.ports_of(MAC) == {5: {"vlan_id": 30, "zone_id": "iot"}}


async def test_discovery_probes_only_the_management_network(monkeypatch) -> None:
    monkeypatch.setattr(
        discovery,
        "read_neighbours",
        lambda: [
            ("192.168.1.2", "A0:57:E3:00:00:01", "br-lan"),
            ("192.168.30.7", "A0:57:E3:00:00:02", "br-iot"),
            ("192.168.30.8", "A0:57:E3:00:00:03", "br-lan"),
            ("100.64.0.1", "A0:57:E3:00:00:04", "eth0"),
        ],
    )
    monkeypatch.setattr(
        discovery,
        "_management_net",
        lambda: ("br-lan", ipaddress.IPv4Network("192.168.1.0/24")),
    )
    monkeypatch.setattr(discovery, "_mac_matches_switch_oui", lambda _m: "TP-Link")
    probed: list[str] = []

    async def probe(ip):
        probed.append(ip)

    monkeypatch.setattr(discovery, "_probe_http_fingerprint", probe)
    assert await discovery.SwitchDiscovery.scan() == []
    assert probed == ["192.168.1.2"]


async def test_no_subnet_means_no_management_network(monkeypatch) -> None:
    monkeypatch.setattr(discovery, "_management_net", lambda: ("br-lan", None))
    assert discovery.on_management_network("192.168.1.2", "br-lan") is False


async def test_global_password_never_leaves_the_management_network(
    env, monkeypatch
) -> None:
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: {
            "SWITCH_ADMIN_USERNAME": "admin",
            "SWITCH_ADMIN_PASSWORD": "secret",
        }.get(key, default),
    )
    monkeypatch.setattr(
        orch_mod, "on_management_network", lambda ip, dev: dev == "br-lan"
    )

    supported_mac = "6C:4C:BC:00:53:30"

    async def neighbour(ip):
        return {
            "192.168.1.2": (supported_mac, "br-lan"),
            "192.168.1.3": (PIN, "br-lan"),
            "192.168.1.4": (MAC, "br-lan"),
            "192.168.30.7": (supported_mac, "br-iot"),
        }.get(ip)

    monkeypatch.setattr(orch_mod, "neighbour_of", neighbour)
    inside = await env.orch._get_credentials(_info(supported_mac, "192.168.1.2"))
    assert inside is not None and inside.password == "secret"
    assert await env.orch._get_credentials(_info(supported_mac, "192.168.1.3")) is None
    assert await env.orch._get_credentials(_info(MAC, "192.168.1.4")) is None
    assert await env.orch._get_credentials(_info(supported_mac, "192.168.30.7")) is None
    assert await env.orch._get_credentials(_info(supported_mac, "192.168.1.99")) is None
    env.db.data[orch_mod.SWITCH_CREDENTIALS_KEY.format(mac=MAC)] = {
        "ip": "192.168.30.7",
        "username": "admin",
        "password": "own",
    }
    own = await env.orch._get_credentials(_info(MAC, "192.168.30.7"))
    assert own is not None and own.password == "own"


async def test_tplink_without_session_is_not_connected() -> None:
    driver = TPLinkEasySmartDriver()
    assert driver.connected is False
    driver._session = object()  # type: ignore[assignment]
    assert driver.connected is True


async def test_dead_driver_is_reported_and_replaced(env, monkeypatch) -> None:
    dead = env.switches[MAC]
    dead.connected = False  # type: ignore[attr-defined]
    assert MAC not in env.orch.connected_macs() and OTHER in env.orch.connected_macs()
    status = await env.orch.get_switch_status(MAC)
    assert status is not None and status.connected is False
    assert await env.orch.sync_switch(MAC) is None and dead.writes == []

    env.orch._initialized = True
    fresh = FakeSwitch()

    async def connect(_switch, _creds=None):
        return fresh

    async def scan():
        return []

    monkeypatch.setattr(env.orch, "_connect_switch", connect)
    monkeypatch.setattr(orch_mod.SwitchDiscovery, "scan", scan)
    env.orch._retry_at.clear()
    await env.orch.reconnect_missing()
    assert env.orch._drivers[MAC] is fresh and MAC in env.orch.connected_macs()


async def test_credentials_stored_only_after_a_connect(env, monkeypatch) -> None:
    outcome: dict[str, object] = {"driver": None}

    async def connect(_switch, _creds=None):
        return outcome["driver"]

    monkeypatch.setattr(env.orch, "_connect_switch", connect)
    key = orch_mod.SWITCH_CREDENTIALS_KEY.format(mac=MAC)
    assert await env.orch.update_credentials(MAC, "admin", "typo") is False
    assert key not in env.db.data
    assert env.orch._drivers[MAC] is env.switches[MAC]
    outcome["driver"] = FakeSwitch()
    assert await env.orch.update_credentials(MAC, "admin", "right") is True
    assert env.db.data[key]["password"] == "right"  # type: ignore[index]


async def test_failed_credential_storage_keeps_the_previous_session(
    env, monkeypatch
) -> None:
    driver = FakeSwitch()
    disconnect = AsyncMock()
    monkeypatch.setattr(driver, "disconnect", disconnect)
    monkeypatch.setattr(env.orch, "_connect_switch", AsyncMock(return_value=driver))
    monkeypatch.setattr(env.db, "set", AsyncMock(return_value=False))

    with pytest.raises(orch_mod.SwitchCredentialsStorageError):
        await env.orch.update_credentials(MAC, "admin", "new")

    assert env.orch._drivers[MAC] is env.switches[MAC]
    disconnect.assert_awaited_once()


async def test_unreachable_switch_does_not_receive_new_credentials(env, monkeypatch):
    monkeypatch.setattr(
        orch_mod, "verified_http_switch_address", AsyncMock(return_value=None)
    )
    connect = AsyncMock()
    monkeypatch.setattr(env.orch, "_connect_switch", connect)

    with pytest.raises(orch_mod.SwitchManagementUnreachable):
        await env.orch.update_credentials(MAC, "admin", "new")

    connect.assert_not_awaited()
    assert env.orch._drivers[MAC] is env.switches[MAC]
    assert not env.db.sets


async def test_password_change_uses_verified_renewed_address(env, monkeypatch):
    monkeypatch.setattr(
        orch_mod, "verified_http_switch_address", AsyncMock(return_value="192.168.1.33")
    )
    connect = AsyncMock(return_value=FakeSwitch())
    monkeypatch.setattr(env.orch, "_connect_switch", connect)

    assert await env.orch.update_credentials(MAC, "admin", "new")

    target, credentials = connect.await_args.args
    assert target.ip == credentials.ip == "192.168.1.33"
    assert env.orch._switches[MAC].ip == "192.168.1.33"


async def test_snmp_switch_is_pinned_on_its_address_mac(env, monkeypatch) -> None:
    monkeypatch.setattr(orch_mod, "SnmpQBridgeDriver", SnmpDriver)
    SnmpDriver.outcome, SnmpDriver.mac, SnmpDriver.instances = None, MAC, []
    await env.orch.register_snmp_switch("192.168.1.2", None, _creds())
    record = env.db.data[orch_mod.SWITCH_REGISTERED_KEY][MAC]  # type: ignore[index]
    assert record["mac"] == MAC and record["pin_mac"] == PIN
    assert await fs_mod.registered_switch_addresses(env.db) == [
        (PIN.lower(), "192.168.1.2")
    ]


async def test_unknown_pin_mac_is_backfilled_or_not_pinned(env, monkeypatch) -> None:
    env.db.data[orch_mod.SWITCH_REGISTERED_KEY] = {
        MAC: {"mac": MAC, "ip": "192.168.1.2"},
        OTHER: {"mac": OTHER, "ip": "192.168.1.3"},
    }
    assert await fs_mod.registered_switch_addresses(env.db) == []
    assert await orch_mod._backfill_pin_macs() is True
    registry = env.db.data[orch_mod.SWITCH_REGISTERED_KEY]
    assert registry[MAC]["pin_mac"] == PIN  # type: ignore[index]
    assert "pin_mac" not in registry[OTHER]  # type: ignore[index]
    assert await fs_mod.registered_switch_addresses(env.db) == [
        (PIN.lower(), "192.168.1.2")
    ]


@pytest.mark.parametrize(
    ("mac", "src", "alerted"),
    [
        (PIN, "192.168.1.2", False),
        (MAC, "192.168.1.2", False),
        (PIN, "192.168.1.77", True),
        (MAC, "192.168.1.77", True),
        (None, "192.168.1.2", True),
    ],
)
async def test_spoof_alert_needs_mac_and_address(mac, src, alerted) -> None:
    prod = st.SpoofAlertProducer()
    alert = AsyncMock()
    cand = st.SpoofCandidate(src, mac, st.KIND_UNLEASED, None, 0.0, 30.0, 12)
    with (
        patch.object(prod, "_firewall_service", return_value=None),
        patch.object(prod, "_alert", alert),
        patch(
            "api.network.zones.services.firewall_service.registered_switches",
            AsyncMock(return_value=[(MAC.lower(), PIN.lower(), "192.168.1.2")]),
        ),
    ):
        assert await prod.handle(cand) is True
    assert alert.await_count == (1 if alerted else 0)


async def test_uplink_verified_only_when_the_fdb_agrees() -> None:
    assert orch_mod.UplinkState(override=2).as_dict()["uplink_verified"] is False
    assert orch_mod.UplinkState(detected=2).as_dict()["uplink_verified"] is True
    state = orch_mod.UplinkState(detected=5, override=2, acknowledged=5)
    assert state.verified is False


async def test_tplink_unknown_port_count_refuses_writes() -> None:
    driver = TPLinkEasySmartDriver()
    driver._session = object()  # type: ignore[assignment]
    driver._fetch = AsyncMock(return_value="")  # type: ignore[method-assign]
    vlan = SwitchVlan(vlan_id=30, ports=[VlanAssignment(port=1, tagged=True)])
    assert await driver.create_vlan(30, "IoT", tagged_ports=[1]) is False
    assert await driver._write_membership(vlan, 3, 1) is False
    assert await driver._write_pvid(3, 30) is False
    driver._fetch.assert_not_called()
    assert (await driver.get_info()).ports == 0
