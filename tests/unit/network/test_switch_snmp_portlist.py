from __future__ import annotations

import pytest

from api.network.switch.drivers import snmp_qbridge as qb
from api.network.switch.drivers.snmp_client import SnmpError


class _Client:

    def __init__(self, vlans: dict[int, tuple[bytes, bytes]], refuse_multi=False):
        self.vlans = {vid: [eg, un] for vid, (eg, un) in vlans.items()}
        self.pvid: dict[int, int] = {}
        self.sets: list[tuple] = []
        self.refuse_multi = refuse_multi

    async def walk(self, oid):
        if oid == qb.VLAN_NAME:
            return {str(v): b"" for v in self.vlans}
        if oid == qb.VLAN_EGRESS:
            return {str(v): r[0] for v, r in self.vlans.items()}
        if oid == qb.VLAN_UNTAGGED:
            return {str(v): r[1] for v, r in self.vlans.items()}
        return {}

    async def set(self, *items):
        if self.refuse_multi and len(items) > 2:
            raise SnmpError("tooBig")
        self.sets.append(items)
        for oid, _kind, value in items:
            column, _, index = oid.rpartition(".")
            if column == qb.VLAN_EGRESS:
                self.vlans[int(index)][0] = value
            elif column == qb.VLAN_UNTAGGED:
                self.vlans[int(index)][1] = value
            elif column == qb.PORT_PVID:
                self.pvid[int(index)] = value


def _driver(client: _Client, ports: int = 8) -> qb.SnmpQBridgeDriver:
    d = qb.SnmpQBridgeDriver()
    d._client = client  # type: ignore[assignment]
    d._ports = ports
    d._ip = "192.0.2.2"
    return d


def _bits(*ports: int, width: int = 64) -> bytes:
    return qb._bitmap_of(set(ports), width)


@pytest.mark.asyncio
async def test_lag_port_beyond_num_ports_survives_a_write() -> None:
    client = _Client(
        {1: (_bits(1, 3, 289), _bits(1, 3, 289)), 40: (_bits(289), b"\0" * 64)}
    )
    assert await _driver(client).set_access_port(3, 40)
    assert 289 in qb._ports_of(client.vlans[1][0])
    assert 289 in qb._ports_of(client.vlans[40][0])
    assert 3 not in qb._ports_of(client.vlans[1][0])


@pytest.mark.asyncio
async def test_access_port_is_one_set_request() -> None:
    client = _Client({1: (_bits(1, 3), _bits(1, 3)), 40: (_bits(1), b"\0" * 64)})
    assert await _driver(client).set_access_port(3, 40)
    assert len(client.sets) == 1
    assert client.pvid == {3: 40}
    assert qb._ports_of(client.vlans[40][1]) == {3}
    assert qb._ports_of(client.vlans[1][0]) == {1}


@pytest.mark.asyncio
async def test_refused_combined_set_falls_back_stepwise() -> None:
    client = _Client(
        {1: (_bits(1, 3), _bits(1, 3)), 40: (_bits(1), b"\0" * 64)},
        refuse_multi=True,
    )
    assert await _driver(client).set_access_port(3, 40)
    assert len(client.sets) == 3
    assert client.pvid == {3: 40}
    assert 3 not in qb._ports_of(client.vlans[1][0])


def test_vlan_name_is_cut_on_octets_not_characters() -> None:
    raw = qb._admin_string("Źródło" * 10, 32)
    assert len(raw) <= 32
    raw.decode("utf-8")


class _SlowClient(_Client):

    async def walk(self, oid):
        import asyncio

        await asyncio.sleep(0)
        return await super().walk(oid)


@pytest.mark.asyncio
async def test_concurrent_writes_to_one_switch_keep_both_ports() -> None:
    import asyncio

    client = _SlowClient({40: (_bits(1), b"\0" * 64)})
    first, second = _driver(client), _driver(client)
    results = await asyncio.gather(
        first.set_port_vlan(5, 40, tagged=True),
        second.set_port_vlan(6, 40, tagged=True),
    )
    assert results == [True, True]
    assert qb._ports_of(client.vlans[40][0]) == {1, 5, 6}
