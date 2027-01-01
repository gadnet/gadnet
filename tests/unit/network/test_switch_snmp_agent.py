from __future__ import annotations

import socket

import pytest

pytest.importorskip("pysnmp")
pytest.importorskip("cryptography.hazmat.decrepit.ciphers.modes")

from pysnmp.carrier.asyncio.dgram import udp  # noqa: E402
from pysnmp.entity import config, engine  # noqa: E402
from pysnmp.entity.rfc3413 import cmdrsp, context  # noqa: E402
from pysnmp.proto import rfc1902, rfc1905  # noqa: E402
from pysnmp.smi import error as smi_error  # noqa: E402
from pysnmp.smi import instrum  # noqa: E402

from api.core import config as gadnet_config  # noqa: E402
from api.network.switch.drivers import snmp_qbridge as q  # noqa: E402
from api.network.switch.models import SwitchCredentials  # noqa: E402

USER, AUTH_KEY, PRIV_KEY = "gadnet", "auth-key-123", "priv-key-123"
PORTS = 8


def _oid(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split("."))


def _bitmap(*ports: int) -> rfc1902.OctetString:
    out = bytearray(1)
    for p in ports:
        out[(p - 1) // 8] |= 0x80 >> ((p - 1) % 8)
    return rfc1902.OctetString(bytes(out))


def _members(value) -> set[int]:
    raw = bytes(value.asOctets())
    return {
        i * 8 + b + 1 for i, o in enumerate(raw) for b in range(8) if o & (0x80 >> b)
    }


class QBridgeTable(instrum.AbstractMibInstrumController):

    def __init__(self, qbridge: bool = True) -> None:
        self.mib: dict[tuple[int, ...], object] = {
            _oid(q.SYS_DESCR): rfc1902.OctetString(b"GS1900-8 managed switch\nV2.80"),
            _oid(q.SYS_OBJECT_ID): rfc1902.ObjectName("1.3.6.1.4.1.890.1.15"),
            _oid(q.SYS_NAME): rfc1902.OctetString(b"rack-switch"),
            _oid(q.BRIDGE_ADDRESS): rfc1902.OctetString(bytes.fromhex("bcaec5010203")),
            _oid(q.BRIDGE_NUM_PORTS): rfc1902.Integer32(PORTS),
        }
        if qbridge:
            self.mib[_oid(q.QBRIDGE_VERSION)] = rfc1902.Integer32(1)
        self._row(
            1, b"default", _bitmap(*range(1, PORTS + 1)), _bitmap(*range(1, PORTS + 1))
        )
        self._row(30, b"IoT", _bitmap(1), _bitmap())
        for p in range(1, PORTS + 1):
            self.mib[_oid(f"{q.PORT_PVID}.{p}")] = rfc1902.Unsigned32(1)
            self.mib[_oid(f"{q.BRIDGE_PORT_IFINDEX}.{p}")] = rfc1902.Integer32(100 + p)
            self.mib[_oid(f"{q.IF_OPER_STATUS}.{100 + p}")] = rfc1902.Integer32(
                1 if p in (1, 3) else 2
            )
            self.mib[_oid(f"{q.IF_HIGH_SPEED}.{100 + p}")] = rfc1902.Gauge32(1000)

    def _row(self, vid, name, egress, untagged) -> None:
        self.mib[_oid(f"{q.VLAN_NAME}.{vid}")] = rfc1902.OctetString(name)
        self.mib[_oid(f"{q.VLAN_EGRESS}.{vid}")] = egress
        self.mib[_oid(f"{q.VLAN_UNTAGGED}.{vid}")] = untagged
        self.mib[_oid(f"{q.VLAN_ROW_STATUS}.{vid}")] = rfc1902.Integer32(1)

    def vlan(self, vid: int) -> tuple[set[int], set[int]] | None:
        egress = self.mib.get(_oid(f"{q.VLAN_EGRESS}.{vid}"))
        if egress is None:
            return None
        return _members(egress), _members(self.mib[_oid(f"{q.VLAN_UNTAGGED}.{vid}")])

    def pvid(self, port: int) -> int:
        return int(self.mib[_oid(f"{q.PORT_PVID}.{port}")])

    def read_variables(self, *var_binds, **_ctx):
        return [
            (n, self.mib.get(tuple(n), rfc1905.noSuchObject)) for n, _v in var_binds
        ]

    def read_next_variables(self, *var_binds, **_ctx):
        out = []
        keys = sorted(self.mib)
        for name, _v in var_binds:
            nxt = next((k for k in keys if k > tuple(name)), None)
            if nxt is None:
                out.append((name, rfc1905.endOfMibView))
            else:
                out.append((rfc1902.ObjectName(nxt), self.mib[nxt]))
        return out

    def write_variables(self, *var_binds, **_ctx):
        staged = dict(self.mib)
        egress_col = _oid(q.VLAN_EGRESS)
        for idx, (name, value) in enumerate(var_binds):
            key = tuple(name)
            if key[:-1] == _oid(q.VLAN_ROW_STATUS):
                vid = key[-1]
                if int(value) == q.ROW_CREATE_AND_GO:
                    staged[_oid(f"{q.VLAN_NAME}.{vid}")] = rfc1902.OctetString(b"")
                    staged[_oid(f"{q.VLAN_EGRESS}.{vid}")] = _bitmap()
                    staged[_oid(f"{q.VLAN_UNTAGGED}.{vid}")] = _bitmap()
                    staged[key] = rfc1902.Integer32(1)
                elif int(value) == q.ROW_DESTROY:
                    for col in (
                        q.VLAN_NAME,
                        q.VLAN_EGRESS,
                        q.VLAN_UNTAGGED,
                        q.VLAN_ROW_STATUS,
                    ):
                        staged.pop(_oid(f"{col}.{vid}"), None)
                continue
            if key not in staged:
                raise smi_error.NoCreationError(name=name, idx=idx)
            if key[:-1] == _oid(q.PORT_PVID):
                untagged = staged[_oid(f"{q.VLAN_UNTAGGED}.{int(value)}")]
                if key[-1] not in _members(untagged):
                    raise smi_error.InconsistentValueError(name=name, idx=idx)
            staged[key] = value
        for key, value in staged.items():
            if key[:-1] == egress_col:
                vid = key[-1]
                for p in range(1, PORTS + 1):
                    if int(
                        staged[_oid(f"{q.PORT_PVID}.{p}")]
                    ) == vid and p not in _members(value):
                        raise smi_error.InconsistentValueError(idx=0)
        self.mib = staged
        return list(var_binds)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def agent(monkeypatch):
    def start(qbridge: bool = True) -> QBridgeTable:
        port = _free_port()
        snmp = engine.SnmpEngine()
        config.add_transport(
            snmp,
            udp.DOMAIN_NAME,
            udp.UdpTransport().open_server_mode(("127.0.0.1", port)),
        )
        config.add_v3_user(
            snmp,
            USER,
            config.USM_AUTH_HMAC192_SHA256,
            AUTH_KEY,
            config.USM_PRIV_CFB128_AES,
            PRIV_KEY,
        )
        ctx = context.SnmpContext(snmp)
        table = QBridgeTable(qbridge)
        ctx.unregister_context_name(b"")
        ctx.register_context_name(b"", table)
        for responder in (
            cmdrsp.GetCommandResponder,
            cmdrsp.NextCommandResponder,
            cmdrsp.BulkCommandResponder,
            cmdrsp.SetCommandResponder,
        ):
            responder(snmp, ctx)
        engines.append(snmp)
        settings = {
            "SWITCH_SNMP_PORT": str(port),
            "SWITCH_SNMP_TIMEOUT_SECONDS": "1",
            "SWITCH_SNMP_RETRIES": "0",
        }
        monkeypatch.setattr(
            gadnet_config,
            "_get_system_value",
            lambda key, default=None: settings.get(key, default),
        )
        return table

    engines: list = []
    yield start
    for snmp in engines:
        snmp.close_dispatcher()


def _creds(auth_key: str = AUTH_KEY) -> SwitchCredentials:
    return SwitchCredentials(
        ip="127.0.0.1",
        username=USER,
        password="",
        snmp_auth_protocol="sha256",
        snmp_auth_key=auth_key,
        snmp_priv_protocol="aes128",
        snmp_priv_key=PRIV_KEY,
    )


async def test_probe_reads_the_switch(agent) -> None:
    agent()
    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds()) is True
    info = await driver.get_info()
    assert (info.manufacturer, info.model, info.ports) == (
        "Zyxel",
        "GS1900-8 managed switch",
        8,
    )
    assert info.mac == "BC:AE:C5:01:02:03"
    vlans = {v.vlan_id: v for v in await driver.get_vlans()}
    assert [(a.port, a.tagged) for a in vlans[30].ports] == [(1, True)]
    assert all(not a.tagged for a in vlans[1].ports) and len(vlans[1].ports) == 8
    await driver.disconnect()


async def test_access_port_over_snmp(agent) -> None:
    table = agent()
    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds())

    assert await driver.set_access_port(3, 30) is True
    assert table.vlan(30) == ({1, 3}, {3})
    assert table.pvid(3) == 30
    egress_1, untagged_1 = table.vlan(1)
    assert 3 not in egress_1 and 3 not in untagged_1 and 4 in egress_1

    status = {p.port: p for p in await driver.get_port_status()}
    assert status[3].vlan_id == 30 and status[3].state.value == "up"
    assert status[2].state.value == "down" and status[1].speed.value == "1G"
    await driver.disconnect()


@pytest.mark.parametrize(
    ("enterprise", "manufacturer"), [(890, "Zyxel"), (14988, "MikroTik")]
)
async def test_port_details_use_standard_interface_mibs(
    agent, enterprise, manufacturer
):
    table = agent()
    table.mib[_oid(q.SYS_OBJECT_ID)] = rfc1902.ObjectName(
        f"1.3.6.1.4.1.{enterprise}.1.15"
    )
    table.mib[_oid(f"{q.IF_NAME}.101")] = rfc1902.OctetString("ether1")
    table.mib[_oid(f"{q.IF_ADMIN_STATUS}.101")] = rfc1902.Integer32(1)
    table.mib[_oid(f"{q.ETHERNET_DUPLEX}.101")] = rfc1902.Integer32(3)
    table.mib[_oid(f"{q.IF_HIGH_SPEED}.101")] = rfc1902.Gauge32(10000)
    table.mib[_oid(f"{q.IF_HC_IN_OCTETS}.101")] = rfc1902.Counter64(
        9_007_199_254_740_993
    )
    table.mib[_oid(f"{q.IF_IN_OCTETS}.101")] = rfc1902.Counter32(100)
    table.mib[_oid(f"{q.IF_OUT_OCTETS}.101")] = rfc1902.Counter32(2450)
    table.mib[_oid(f"{q.IF_IN_ERRORS}.101")] = rfc1902.Counter32(0)
    table.mib[_oid(f"{q.IF_OUT_DISCARDS}.101")] = rfc1902.Counter32(7)
    del table.mib[_oid(f"{q.IF_HIGH_SPEED}.103")]
    table.mib[_oid(f"{q.IF_SPEED}.103")] = rfc1902.Gauge32(100_000_000)

    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds())
    try:
        assert (await driver.get_info()).manufacturer == manufacturer
        ports = {port.port: port for port in await driver.get_port_details()}
        first = ports[1]
        assert first.interface_name == "ether1"
        assert first.enabled is True and first.duplex == "full"
        assert first.speed_mbps == 10000 and first.vlan_id == 1
        assert first.packets is None
        assert first.interface_counters is not None
        assert first.interface_counters.rx_octets == "9007199254740993"
        assert first.interface_counters.tx_octets == "2450"
        assert first.interface_counters.rx_errors == 0
        assert first.interface_counters.tx_discards == 7
        assert first.interface_counters.tx_errors is None
        assert ports[2].interface_counters is None
        assert ports[2].state.value == "down"
        assert ports[3].speed_mbps == 100
    finally:
        await driver.disconnect()


async def test_create_and_delete_vlan(agent) -> None:
    table = agent()
    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds())
    assert await driver.create_vlan(40, "Cameras") is True
    assert table.vlan(40) == (set(), set())
    assert await driver.set_port_vlan(1, 40, tagged=True) is True
    assert table.vlan(40) == ({1}, set())
    assert await driver.delete_vlan(40) is True
    assert table.vlan(40) is None
    assert await driver.delete_vlan(1) is False
    await driver.disconnect()


async def test_refused_pvid_is_rolled_back(agent) -> None:
    table = agent()
    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds())
    original = table.write_variables

    def refuse_pvid(*var_binds, **ctx):
        if any(tuple(n)[:-1] == _oid(q.PORT_PVID) for n, _v in var_binds):
            raise smi_error.InconsistentValueError(idx=0)
        return original(*var_binds, **ctx)

    table.write_variables = refuse_pvid  # type: ignore[method-assign]
    assert await driver.set_access_port(3, 30) is False
    assert table.vlan(30) == ({1}, set())
    assert table.pvid(3) == 1 and 3 in table.vlan(1)[0]
    await driver.disconnect()


async def test_wrong_key_and_missing_qbridge(agent) -> None:
    agent()
    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds("wrong-key-99")) is False
    assert driver.last_error == "unreachable"

    agent(qbridge=False)
    driver = q.SnmpQBridgeDriver()
    assert await driver.connect_with("127.0.0.1", _creds()) is False
    assert driver.last_error == "no_qbridge"
