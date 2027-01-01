#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from ....infrastructure.logging.logger_factory import get_module_logger
from ..base_driver import SwitchDriver, SwitchReadError
from ..models import (
    PortInterfaceCounters,
    PortSpeed,
    PortState,
    PortStatus,
    SwitchCapability,
    SwitchCredentials,
    SwitchInfo,
    SwitchVlan,
    VlanAssignment,
)
from .snmp_client import (
    INTEGER,
    OCTETS,
    UNSIGNED,
    SnmpError,
    SnmpV3Client,
    SnmpV3Settings,
)

_logger = get_module_logger(__name__)

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
BRIDGE_ADDRESS = "1.3.6.1.2.1.17.1.1.0"
BRIDGE_NUM_PORTS = "1.3.6.1.2.1.17.1.2.0"
BRIDGE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"
QBRIDGE_VERSION = "1.3.6.1.2.1.17.7.1.1.1.0"
VLAN_STATIC = "1.3.6.1.2.1.17.7.1.4.3.1"
VLAN_NAME = VLAN_STATIC + ".1"
VLAN_EGRESS = VLAN_STATIC + ".2"
VLAN_UNTAGGED = VLAN_STATIC + ".4"
VLAN_ROW_STATUS = VLAN_STATIC + ".5"
PORT_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
QBRIDGE_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
BRIDGE_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
IF_ENTRY = "1.3.6.1.2.1.2.2.1"
IF_X_ENTRY = "1.3.6.1.2.1.31.1.1.1"
IF_ADMIN_STATUS = IF_ENTRY + ".7"
IF_OPER_STATUS = IF_ENTRY + ".8"
IF_SPEED = IF_ENTRY + ".5"
IF_HIGH_SPEED = IF_X_ENTRY + ".15"
IF_NAME = IF_X_ENTRY + ".1"
IF_IN_OCTETS = IF_ENTRY + ".10"
IF_OUT_OCTETS = IF_ENTRY + ".16"
IF_HC_IN_OCTETS = IF_X_ENTRY + ".6"
IF_HC_OUT_OCTETS = IF_X_ENTRY + ".10"
IF_IN_DISCARDS = IF_ENTRY + ".13"
IF_IN_ERRORS = IF_ENTRY + ".14"
IF_OUT_DISCARDS = IF_ENTRY + ".19"
IF_OUT_ERRORS = IF_ENTRY + ".20"
ETHERNET_DUPLEX = "1.3.6.1.2.1.10.7.2.1.19"
_IF_DETAIL_OIDS = (
    IF_NAME,
    IF_ADMIN_STATUS,
    IF_SPEED,
    ETHERNET_DUPLEX,
    IF_HC_IN_OCTETS,
    IF_HC_OUT_OCTETS,
    IF_IN_OCTETS,
    IF_OUT_OCTETS,
    IF_IN_ERRORS,
    IF_OUT_ERRORS,
    IF_IN_DISCARDS,
    IF_OUT_DISCARDS,
)
_DETAIL_BATCH_SIZE = 2

ROW_CREATE_AND_GO = 4
ROW_DESTROY = 6
IF_UP = 1

ENTERPRISES: dict[int, str] = {
    9: "Cisco",
    11: "HPE",
    171: "D-Link",
    674: "Dell",
    890: "Zyxel",
    1916: "Extreme Networks",
    2011: "Huawei",
    2636: "Juniper",
    4526: "Netgear",
    6027: "Dell",
    11863: "TP-Link",
    14823: "Aruba",
    14988: "MikroTik",
    25506: "HPE",
    41112: "Ubiquiti",
}

_RMW_LOCKS: dict[str, asyncio.Lock] = {}


def _rmw_lock(ip: str) -> asyncio.Lock:
    lock = _RMW_LOCKS.get(ip)
    if lock is None:
        lock = _RMW_LOCKS[ip] = asyncio.Lock()
    return lock


_SPEEDS = {
    10: PortSpeed.SPEED_10M,
    100: PortSpeed.SPEED_100M,
    1000: PortSpeed.SPEED_1G,
    2500: PortSpeed.SPEED_2_5G,
}


def _counter(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _octets(high_capacity: Any, legacy: Any) -> str | None:
    value = _counter(high_capacity)
    if value is None:
        value = _counter(legacy)
    return str(value) if value is not None else None


class SnmpQBridgeDriver(SwitchDriver):

    DRIVER_ID = "snmp_qbridge"
    SAVES_CONFIG = False

    def __init__(self) -> None:
        self._client: SnmpV3Client | None = None
        self._ip = ""
        self._ports = 0
        self._port_ids: set[int] = set()
        self._mac = ""
        self._model = ""
        self._manufacturer = "SNMP"
        self._firmware: str | None = None
        self.last_error: str | None = None

    async def connect(self, ip: str, username: str, password: str) -> bool:
        self.last_error = "snmp_credentials_required"
        return False

    async def connect_with(self, ip: str, credentials: SwitchCredentials) -> bool:
        from ....core.config import _get_system_value

        c = credentials
        if not (c.snmp_auth_protocol and c.snmp_auth_key):
            self.last_error = "snmp_credentials_required"
            return False
        try:
            client = SnmpV3Client(
                SnmpV3Settings(
                    ip=ip,
                    username=c.username,
                    auth_protocol=c.snmp_auth_protocol,
                    auth_key=c.snmp_auth_key,
                    priv_protocol=c.snmp_priv_protocol or "",
                    priv_key=c.snmp_priv_key or "",
                    port=int(_get_system_value("SWITCH_SNMP_PORT", "161")),
                    timeout=float(
                        _get_system_value("SWITCH_SNMP_TIMEOUT_SECONDS", "3")
                    ),
                    retries=int(_get_system_value("SWITCH_SNMP_RETRIES", "1")),
                )
            )
        except ValueError as e:
            _logger.warning(f"SNMP settings for {ip} refused: {e}")
            self.last_error = "snmp_credentials_required"
            return False
        return await self._probe(ip, client)

    async def _probe(self, ip: str, client: SnmpV3Client) -> bool:
        try:
            info = await client.get(
                SYS_DESCR,
                SYS_OBJECT_ID,
                SYS_NAME,
                BRIDGE_ADDRESS,
                BRIDGE_NUM_PORTS,
                QBRIDGE_VERSION,
            )
        except SnmpError as e:
            _logger.warning(f"SNMP switch at {ip} not reachable: {e}")
            client.close()
            self.last_error = "unreachable"
            return False

        if info.get(QBRIDGE_VERSION) is None or not info.get(BRIDGE_NUM_PORTS):
            _logger.warning(f"Switch at {ip} answers SNMP but has no Q-BRIDGE-MIB")
            client.close()
            self.last_error = "no_qbridge"
            return False

        self._client = client
        self._ip = ip
        self._ports = int(info[BRIDGE_NUM_PORTS])
        address = info.get(BRIDGE_ADDRESS) or b""
        self._mac = ":".join(f"{b:02X}" for b in address) if len(address) == 6 else ""
        descr = (info.get(SYS_DESCR) or b"").decode("utf-8", "replace").strip()
        self._model = (descr.splitlines() or [""])[0][:64] or str(
            (info.get(SYS_NAME) or b"").decode("utf-8", "replace")
        )
        self._manufacturer = _manufacturer(str(info.get(SYS_OBJECT_ID) or ""))
        try:
            port_map = await client.walk(BRIDGE_PORT_IFINDEX)
            self._port_ids = {int(k) for k in port_map if k.isdigit()}
        except SnmpError as e:
            _logger.debug(f"dot1dBasePortIfIndex unreadable on {ip}: {e}")
            self._port_ids = set()
        self.last_error = None
        _logger.info(
            f"Connected over SNMPv3 to {self._manufacturer} {self._model} at {ip} "
            f"({self._ports} bridge ports)"
        )
        return True

    async def disconnect(self) -> None:
        if self._client:
            self._client.close()
            self._client = None

    @property
    def connected(self) -> bool:
        return self._client is not None

    @property
    def bridge_mac(self) -> str:
        return self._mac

    async def get_info(self) -> SwitchInfo:
        now = datetime.now(UTC).isoformat()
        return SwitchInfo(
            ip=self._ip,
            mac=self._mac,
            manufacturer=self._manufacturer,
            model=self._model,
            firmware=self._firmware,
            ports=self._ports,
            capabilities=[SwitchCapability.VLAN_802_1Q],
            driver_id=self.DRIVER_ID,
            managed=True,
            discovered_at=now,
            last_seen=now,
        )

    async def get_vlans(self) -> list[SwitchVlan]:
        table = await self._read_vlans()
        return [
            SwitchVlan(
                vlan_id=vid,
                name=row["name"],
                ports=[
                    VlanAssignment(port=p, tagged=p not in row["untagged"])
                    for p in sorted(row["egress"] & self._known_ports())
                ],
            )
            for vid, row in sorted(table.items())
        ]

    async def create_vlan(
        self, vlan_id: int, name: str, tagged_ports: Sequence[int] = ()
    ) -> bool:
        if not self._client:
            return False
        try:
            await self._client.set(
                (f"{VLAN_ROW_STATUS}.{vlan_id}", INTEGER, ROW_CREATE_AND_GO)
            )
        except SnmpError as e:
            try:
                exists = vlan_id in await self._read_vlans()
            except SwitchReadError:
                exists = False
            if not exists:
                _logger.warning(f"Failed to create VLAN {vlan_id} on {self._ip}: {e}")
                return False
        try:
            await self._client.set(
                (f"{VLAN_NAME}.{vlan_id}", OCTETS, _admin_string(name, 32))
            )
        except SnmpError as e:
            _logger.info(f"VLAN {vlan_id} created on {self._ip} without a name: {e}")
        results = [
            await self.set_port_vlan(port, vlan_id, tagged=True)
            for port in tagged_ports
        ]
        return all(results)

    async def delete_vlan(self, vlan_id: int) -> bool:
        if not self._client or vlan_id == 1:
            return False
        try:
            await self._client.set(
                (f"{VLAN_ROW_STATUS}.{vlan_id}", INTEGER, ROW_DESTROY)
            )
        except SnmpError as e:
            _logger.warning(f"Failed to delete VLAN {vlan_id} on {self._ip}: {e}")
            return False
        return True

    async def set_port_vlan(self, port: int, vlan_id: int, tagged: bool) -> bool:
        async with _rmw_lock(self._ip):
            table = await self._read_vlans()
            if vlan_id not in table:
                _logger.warning(
                    f"VLAN {vlan_id} not found on {self._ip} — create it first"
                )
                return False
            return await self._write_member(
                vlan_id, table[vlan_id], port, not tagged, True
            )

    async def remove_port_vlan(self, port: int, vlan_id: int) -> bool:
        async with _rmw_lock(self._ip):
            table = await self._read_vlans()
            row = table.get(vlan_id)
            if row is None or port not in row["egress"]:
                return True
            return await self._write_member(vlan_id, row, port, False, False)

    async def set_port_pvid(self, port: int, vlan_id: int) -> bool:
        if not self._client:
            return False
        try:
            await self._client.set((f"{PORT_PVID}.{port}", UNSIGNED, vlan_id))
        except SnmpError as e:
            _logger.warning(f"Failed to set PVID {vlan_id} on port {port}: {e}")
            return False
        return True

    async def find_port_for_macs(self, macs: Iterable[str]) -> int | None:
        wanted = {k for m in macs if (k := _mac_key(m)) is not None}
        if not self._client or not wanted:
            return None
        ports: set[int] = set()
        for oid, mac_at in ((QBRIDGE_FDB_PORT, 1), (BRIDGE_FDB_PORT, 0)):
            try:
                table = await self._client.walk(oid)
            except SnmpError as e:
                _logger.debug(f"FDB {oid} unreadable on {self._ip}: {e}")
                continue
            for index, value in table.items():
                parts = index.split(".")[mac_at:]
                if len(parts) != 6 or tuple(parts) not in wanted:
                    continue
                try:
                    port = int(value)
                except (TypeError, ValueError):
                    continue
                if port in self._known_ports():
                    ports.add(port)
            if ports:
                break
        if len(ports) == 1:
            return ports.pop()
        if ports:
            _logger.warning(
                f"Router MACs learnt on ports {sorted(ports)} of {self._ip} - "
                "uplink not determined"
            )
        return None

    async def set_access_port(self, port: int, vlan_id: int) -> bool:
        if not self._client:
            return False
        async with _rmw_lock(self._ip):
            return await self._set_access_port_locked(port, vlan_id)

    async def _set_access_port_locked(self, port: int, vlan_id: int) -> bool:
        if not self._client:
            return False
        table = await self._read_vlans()
        row = table.get(vlan_id)
        if row is None:
            _logger.warning(f"VLAN {vlan_id} not found on {self._ip} — create it first")
            return False

        if await self._set_access_atomic(table, port, vlan_id):
            _logger.info(
                f"Port {port} is an access port of VLAN {vlan_id} on {self._ip}"
            )
            return True

        table = await self._read_vlans()
        row = table.get(vlan_id)
        if row is None:
            return False
        was_member = port in row["egress"]
        was_untagged = port in row["untagged"]
        if not await self._write_member(vlan_id, row, port, True, True):
            return False

        try:
            await self._client.set((f"{PORT_PVID}.{port}", UNSIGNED, vlan_id))
        except SnmpError as e:
            _logger.warning(f"Failed to set PVID {vlan_id} on port {port}: {e}")
            await self._write_member(vlan_id, row, port, was_untagged, was_member)
            return False

        removed_all = True
        for vid, other in sorted(table.items()):
            if vid == vlan_id or port not in other["egress"]:
                continue
            if not await self._write_member(vid, other, port, False, False):
                _logger.warning(
                    f"Port {port} is still a member of VLAN {vid} on {self._ip}"
                )
                removed_all = False
        if removed_all:
            _logger.info(
                f"Port {port} is an access port of VLAN {vlan_id} on {self._ip}"
            )
        return removed_all

    async def set_uplink_trunk(self, port: int, vlan_ids: list[int]) -> bool:
        results = [await self.set_port_vlan(port, vid, tagged=True) for vid in vlan_ids]
        return all(results)

    async def get_port_status(self) -> list[PortStatus]:
        return await self._get_port_snapshot()

    async def get_port_details(self) -> list[PortStatus]:
        return await self._get_port_snapshot(details=True)

    async def _get_port_snapshot(self, *, details: bool = False) -> list[PortStatus]:
        if not self._client:
            return []
        try:
            if_index = await self._client.walk(BRIDGE_PORT_IFINDEX)
        except SnmpError as exc:
            _logger.debug("Cannot map bridge ports on %s: %s", self._ip, exc)
            return []
        oper = await self._port_column(IF_OPER_STATUS)
        speed = await self._port_column(IF_HIGH_SPEED)
        pvid = await self._port_column(PORT_PVID)
        if not (if_index or oper or speed or pvid):
            return []
        indices = {
            port: str(index)
            for port in sorted(self._known_ports())
            if (index := _counter(if_index.get(str(port))))
        }
        extra = (
            await self._interface_rows(list(dict.fromkeys(indices.values())))
            if details
            else {}
        )
        ports = []
        for port in sorted(self._known_ports()):
            idx = indices.get(port, "")
            row = extra.get(idx, {})
            field = row.get

            enabled = _counter(field(IF_ADMIN_STATUS))
            oper_status = _counter(oper.get(idx))
            state = PortState.UNKNOWN
            if oper_status == IF_UP:
                state = PortState.UP
            elif oper_status in (2, 6, 7):
                state = PortState.DOWN
            mbps = _counter(speed.get(idx))
            if not mbps:
                bits = _counter(field(IF_SPEED))
                if bits is not None and 1_000_000 <= bits < 4_294_967_295:
                    mbps = bits // 1_000_000
            name = field(IF_NAME)
            if isinstance(name, bytes):
                name = name.decode("utf-8", errors="replace")
            counters = {
                "rx_octets": _octets(field(IF_HC_IN_OCTETS), field(IF_IN_OCTETS)),
                "tx_octets": _octets(field(IF_HC_OUT_OCTETS), field(IF_OUT_OCTETS)),
                "rx_errors": _counter(field(IF_IN_ERRORS)),
                "tx_errors": _counter(field(IF_OUT_ERRORS)),
                "rx_discards": _counter(field(IF_IN_DISCARDS)),
                "tx_discards": _counter(field(IF_OUT_DISCARDS)),
            }
            ports.append(
                PortStatus(
                    port=port,
                    state=state,
                    speed=_SPEEDS.get(mbps or 0, PortSpeed.UNKNOWN),
                    speed_mbps=mbps or None,
                    interface_name=(
                        name.strip() or None if isinstance(name, str) else None
                    ),
                    duplex={2: "half", 3: "full"}.get(
                        field(ETHERNET_DUPLEX), "unknown"
                    ),
                    enabled=(enabled == IF_UP) if enabled in (1, 2) else None,
                    vlan_id=_counter(pvid.get(str(port))),
                    interface_counters=(
                        PortInterfaceCounters.model_validate(counters)
                        if any(value is not None for value in counters.values())
                        else None
                    ),
                )
            )
        return ports

    async def _port_column(self, oid: str) -> dict[str, Any]:
        assert self._client is not None
        try:
            return await self._client.walk(oid)
        except SnmpError as exc:
            _logger.debug("Cannot read %s from %s: %s", oid, self._ip, exc)
            return {}

    async def _interface_rows(self, indices: list[str]) -> dict[str, dict[str, Any]]:
        assert self._client is not None
        rows = {}
        for offset in range(0, len(indices), _DETAIL_BATCH_SIZE):
            batch = indices[offset : offset + _DETAIL_BATCH_SIZE]
            try:
                values = await self._client.get(
                    *(f"{oid}.{idx}" for idx in batch for oid in _IF_DETAIL_OIDS)
                )
            except SnmpError as exc:
                _logger.debug(
                    "Optional port information unavailable on %s: %s", self._ip, exc
                )
                break
            for idx in batch:
                rows[idx] = {oid: values.get(f"{oid}.{idx}") for oid in _IF_DETAIL_OIDS}
        return rows

    async def apply_config(self) -> bool:
        return self._client is not None

    @staticmethod
    async def fingerprint(ip: str) -> str | None:
        return None

    def _known_ports(self) -> set[int]:
        return self._port_ids or set(range(1, self._ports + 1))

    async def _set_access_atomic(
        self, table: dict[int, dict], port: int, vlan_id: int
    ) -> bool:
        if not self._client:
            return False
        items: list[tuple[str, str, object]] = []
        for vid, row in sorted(table.items()):
            egress = set(row["egress"])
            plain = set(row["untagged"])
            if vid == vlan_id:
                egress.add(port)
                plain.add(port)
            elif port in egress or port in plain:
                egress.discard(port)
                plain.discard(port)
            else:
                continue
            items.append(
                (f"{VLAN_EGRESS}.{vid}", OCTETS, _bitmap_of(egress, row["width"]))
            )
            items.append(
                (f"{VLAN_UNTAGGED}.{vid}", OCTETS, _bitmap_of(plain, row["width"]))
            )
        items.append((f"{PORT_PVID}.{port}", UNSIGNED, vlan_id))
        try:
            await self._client.set(*items)
        except SnmpError as e:
            _logger.info(
                f"Combined access-port SET refused by {self._ip} ({e}); "
                "falling back to one VLAN at a time"
            )
            return False
        return True

    async def _read_vlans(self) -> dict[int, dict]:
        if not self._client:
            raise SwitchReadError(f"no SNMP session with {self._ip}")
        try:
            names = await self._client.walk(VLAN_NAME)
            egress = await self._client.walk(VLAN_EGRESS)
            untagged = await self._client.walk(VLAN_UNTAGGED)
        except SnmpError as e:
            _logger.warning(f"Failed to read VLANs from {self._ip}: {e}")
            raise SwitchReadError(f"VLAN table of {self._ip}: {e}") from e

        table: dict[int, dict] = {}
        for index, bitmap in egress.items():
            if not index.isdigit():
                continue
            vid = int(index)
            raw_untagged = untagged.get(index, b"")
            table[vid] = {
                "name": bytes(names.get(index, b"")).decode("utf-8", "replace"),
                "egress": _ports_of(bitmap),
                "untagged": _ports_of(raw_untagged),
                "width": max(len(bitmap), len(raw_untagged), (self._ports + 7) // 8),
            }
        return table

    async def _write_member(
        self, vlan_id: int, row: dict, port: int, untagged: bool, member: bool
    ) -> bool:
        if not self._client:
            return False
        egress = set(row["egress"])
        plain = set(row["untagged"])
        egress.discard(port)
        plain.discard(port)
        if member:
            egress.add(port)
            if untagged:
                plain.add(port)
        width = row["width"]
        try:
            await self._client.set(
                (f"{VLAN_EGRESS}.{vlan_id}", OCTETS, _bitmap_of(egress, width)),
                (f"{VLAN_UNTAGGED}.{vlan_id}", OCTETS, _bitmap_of(plain, width)),
            )
        except SnmpError as e:
            _logger.warning(
                f"Failed to set port {port} on VLAN {vlan_id} at {self._ip}: {e}"
            )
            return False
        return True


def _ports_of(bitmap: bytes) -> set[int]:
    ports: set[int] = set()
    for i, octet in enumerate(bytes(bitmap)):
        for bit in range(8):
            if octet & (0x80 >> bit):
                ports.add(i * 8 + bit + 1)
    return ports


def _admin_string(text: str, octets: int) -> bytes:
    raw = text.encode("utf-8")[:octets]
    return raw.decode("utf-8", "ignore").encode("utf-8")


def _bitmap_of(ports: set[int], width: int) -> bytes:
    out = bytearray(width)
    for port in ports:
        if 1 <= port <= width * 8:
            out[(port - 1) // 8] |= 0x80 >> ((port - 1) % 8)
    return bytes(out)


def _mac_key(mac: str) -> tuple[str, ...] | None:
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        return None
    try:
        return tuple(str(int(p, 16)) for p in parts)
    except ValueError:
        return None


def _manufacturer(sys_object_id: str) -> str:
    prefix = "1.3.6.1.4.1."
    if sys_object_id.startswith(prefix):
        head = sys_object_id[len(prefix) :].split(".", 1)[0]
        if head.isdigit():
            return ENTERPRISES.get(int(head), "SNMP")
    return "SNMP"


__all__ = ["SnmpQBridgeDriver"]
