#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import time
import weakref
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from . import assignments
from .assignments import SwitchStateUnreadable
from .base_driver import SwitchDriver, SwitchReadError
from .discovery import (
    SwitchDiscovery,
    _mac_matches_switch_oui,
    neighbour_of,
    on_management_network,
    verified_http_switch_address,
)
from .drivers.snmp_qbridge import SnmpQBridgeDriver
from .drivers.tplink_easy_smart import TPLinkEasySmartDriver
from .models import (
    SwitchCapability,
    SwitchCredentials,
    SwitchInfo,
    SwitchStatus,
    SwitchVlan,
)

_audit_silent_logger = get_module_logger(__name__)

_logger = get_module_logger(__name__)

SWITCH_CREDENTIALS_KEY = "system:switch_credentials:{mac}"
SWITCH_STATUS_KEY = "system:switch_status:{mac}"
SWITCH_REGISTERED_KEY = "system:switch_registered"
SWITCH_UPLINK_KEY = "system:switch_uplink"

MANAGEMENT_VLAN = 1
_SCAN_KEY = "__discovery__"

_LOOP_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)


def _registry_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _LOOP_LOCKS.get(loop)
    if lock is None:
        lock = _LOOP_LOCKS[loop] = asyncio.Lock()
    return lock


DRIVER_REGISTRY: dict[str, type[SwitchDriver]] = {
    "tplink_easy_smart": TPLinkEasySmartDriver,
    SnmpQBridgeDriver.DRIVER_ID: SnmpQBridgeDriver,
}


def _is_live(driver: SwitchDriver) -> bool:
    return bool(getattr(driver, "connected", True))


class SwitchRegistrationError(Exception):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class SwitchManagementUnreachable(Exception):
    pass


class SwitchCredentialsStorageError(Exception):
    pass


class SwitchWriteRefused(Exception):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _zone_vid(vlan_id: Any, zone_id: str) -> int | None:
    if not isinstance(vlan_id, int) or not 1 <= vlan_id <= 4094:
        return None
    if vlan_id == MANAGEMENT_VLAN:
        _logger.warning(
            f"Zone {zone_id} uses VLAN 1, the switch's untagged management VLAN "
            "(br-lan) - not written to any switch"
        )
        return None
    return vlan_id


def zone_vlan_map(trunk: Any = None) -> dict[str, dict]:
    try:
        from ..zones.manager import zone_manager

        zones = dict(zone_manager.zones)
    except Exception:  # noqa: BLE001
        return {}
    out: dict[str, dict] = {}
    if trunk is not None:
        for zone_id, raw_vid in dict(getattr(trunk, "tagged", {}) or {}).items():
            zone = zones.get(zone_id)
            vlan_id = _zone_vid(raw_vid, zone_id) if zone is not None else None
            if vlan_id is not None:
                out[zone_id] = {
                    "vlan_id": vlan_id,
                    "name": str(getattr(zone, "zone_name", None) or zone_id),
                }
        return out
    for zone_id, zone in zones.items():
        vlan_id = _zone_vid(getattr(zone, "vlan_id", None), zone_id)
        if vlan_id is not None:
            out[zone_id] = {
                "vlan_id": vlan_id,
                "name": str(getattr(zone, "zone_name", None) or zone_id),
            }
    return out


async def _router_trunk(ip: str | None) -> Any:
    if not ip:
        return None
    try:
        from ..ports import service as port_service
        from ..ports import store
        from ..ports import zones as zones_mod
        from ..ports.inventory import list_ports

        found = await port_service.admin_attachment(ip)
        if found is not None and found.vid is None:
            ports = await asyncio.to_thread(list_ports)
            port = next((p for p in ports if p.name == found.port), None)
            trunks = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY))
            if port is not None and port.mac in trunks:
                return trunks[port.mac]
    except Exception as e:  # noqa: BLE001
        _logger.debug(f"Router port of switch {ip} unknown: {e}")
    return None


async def switch_vlan_map(ip: str | None) -> dict[str, dict]:
    trunk = await _router_trunk(ip)
    return zone_vlan_map(trunk) if trunk is not None else zone_vlan_map()


def access_vlan_refusal(vlan_id: int, vlan_map: dict | None = None) -> str | None:
    if vlan_id == MANAGEMENT_VLAN:
        return None
    try:
        from ..zones.manager import zone_manager

        flat = zone_manager._is_flat_mode()
    except Exception:  # noqa: BLE001
        flat = True
    if flat:
        return "flat_mode"
    vmap = zone_vlan_map() if vlan_map is None else vlan_map
    if vlan_id not in {z["vlan_id"] for z in vmap.values()}:
        return "vlan_not_a_zone"
    return None


def auto_sync_allowed() -> bool:
    from ...core.config import _get_system_value

    if str(_get_system_value("SWITCH_AUTO_SYNC", "false")).lower() != "true":
        return False
    try:
        from ..zones.manager import zone_manager

        return not zone_manager._is_flat_mode()
    except Exception:  # noqa: BLE001
        return False


async def router_macs() -> set[str]:

    def _read() -> set[str]:
        from ..ports import service as port_service
        from ..ports import zones as zones_mod
        from ..ports.inventory import list_ports

        macs = {p.mac.upper() for p in list_ports() if p.mac}
        for bridge in [port_service.bridge_name(), *zones_mod.zone_bridges()]:
            try:
                with open(f"/sys/class/net/{bridge}/address", encoding="ascii") as fh:
                    macs.add(fh.read().strip().upper())
            except OSError:
                continue
        return {m for m in macs if m and m != "00:00:00:00:00:00"}

    return await asyncio.to_thread(_read)


async def _read_key(key: str) -> dict[str, dict]:
    try:
        data = await db.get(key)
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"Switch state {key} unreadable: {e}")
        raise SwitchStateUnreadable(key) from e
    return dict(data) if isinstance(data, dict) else {}


async def resolve_pin_mac(ip: str) -> str | None:
    found = await neighbour_of(ip)
    if found is None:
        from ..utilities import refresh_arp_entry

        await refresh_arp_entry(ip)
        found = await neighbour_of(ip)
    return found[0] if found else None


async def _backfill_pin_macs() -> bool:
    async with _registry_lock():
        try:
            registry = await _read_key(SWITCH_REGISTERED_KEY)
        except SwitchStateUnreadable:
            return False
        changed = False
        for mac, record in registry.items():
            if not isinstance(record, dict) or record.get("pin_mac"):
                continue
            ip = str(record.get("ip") or "")
            pin = await resolve_pin_mac(ip) if ip else None
            if pin:
                record["pin_mac"] = pin
                changed = True
            else:
                _logger.warning(
                    f"Switch {mac}: address {ip} not in the neighbour table - "
                    "not pinned until it is"
                )
        if changed:
            await db.set(SWITCH_REGISTERED_KEY, registry)
        return changed


async def _refresh_firewall_pins(backfill: bool = True) -> None:
    if backfill:
        try:
            await _backfill_pin_macs()
        except Exception as e:  # noqa: BLE001
            _logger.warning(f"Switch pin MACs not resolved: {e}")
    try:
        from ..zones.services.firewall_service import refresh_infrastructure_pins

        ok, msg = await refresh_infrastructure_pins()
        if not ok:
            _logger.warning(f"Switch pin refresh failed: {msg}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"Switch pin refresh failed: {e}")


def _reconnect_window() -> tuple[float, float]:
    from ...core.config import _get_system_value

    try:
        low = float(_get_system_value("SWITCH_RECONNECT_MIN_SECONDS", "60"))
        high = float(_get_system_value("SWITCH_RECONNECT_MAX_SECONDS", "900"))
    except (TypeError, ValueError):
        low, high = 60.0, 900.0
    low = max(low, 5.0)
    return low, max(high, low)


@dataclass
class UplinkState:

    detected: int | None = None
    override: int | None = None
    acknowledged: int | None = None

    @property
    def effective(self) -> int | None:
        return self.override if self.override is not None else self.detected

    @property
    def mismatch(self) -> bool:
        return (
            self.override is not None
            and self.detected is not None
            and self.detected not in (self.override, self.acknowledged)
        )

    @property
    def refusal(self) -> str | None:
        if self.effective is None:
            return "uplink_unknown"
        if self.mismatch:
            return "uplink_mismatch"
        return None

    @property
    def verified(self) -> bool:
        return self.detected is not None and self.effective == self.detected

    def as_dict(self) -> dict[str, Any]:
        return {
            "detected": self.detected,
            "override": self.override,
            "effective": self.effective,
            "mismatch": self.mismatch,
            "refusal": self.refusal,
            "uplink_verified": self.verified,
            "source": (
                "admin"
                if self.override is not None
                else "detected" if self.detected is not None else None
            ),
        }


@dataclass
class SyncReport:

    success: bool = False
    refusal: str | None = None
    save_required: bool = False
    uplink: dict[str, Any] = field(default_factory=dict)
    adopted: int = 0


def _adopt(
    vlans: list[SwitchVlan],
    pvids: dict[int, int],
    zone_of_vid: dict[int, tuple[str, str]],
    uplink: int,
) -> dict[int, dict[str, Any]]:
    untagged: dict[int, set[int]] = defaultdict(set)
    for vlan in vlans:
        for member in vlan.ports:
            if not member.tagged:
                untagged[member.port].add(vlan.vlan_id)
    out: dict[int, dict[str, Any]] = {}
    for port, vids in untagged.items():
        zone_vids = [v for v in vids if v in zone_of_vid]
        if port == uplink or len(zone_vids) != 1:
            continue
        vid = zone_vids[0]
        pvid = pvids.get(port)
        if pvid == vid or (pvid is None and MANAGEMENT_VLAN not in vids):
            out[port] = {"vlan_id": vid, "zone_id": zone_of_vid[vid][0]}
    return out


def _clean_map(vlan_map: dict) -> dict[int, tuple[str, str]]:
    out: dict[int, tuple[str, str]] = {}
    for zone_id, info in vlan_map.items():
        vid = _zone_vid(info.get("vlan_id"), zone_id)
        if vid is not None:
            out[vid] = (zone_id, str(info.get("name") or zone_id))
    return out


class SwitchOrchestrator:

    def __init__(self) -> None:
        self._switches: dict[str, SwitchInfo] = {}
        self._drivers: dict[str, SwitchDriver] = {}
        self._initialized = False
        self._lock = asyncio.Lock()
        self._switch_locks: dict[str, asyncio.Lock] = {}
        self._retry_at: dict[str, float] = {}
        self._retry_delay: dict[str, float] = {}
        self._reconnect_task: asyncio.Task[None] | None = None

    def _switch_lock(self, mac: str) -> asyncio.Lock:
        return self._switch_locks.setdefault(mac.upper(), asyncio.Lock())

    @property
    def has_managed_switch(self) -> bool:
        return any(
            SwitchCapability.VLAN_802_1Q in s.capabilities
            for s in list(self._switches.values())
        )

    async def initialize(self) -> None:
        async with self._lock:
            if self._initialized:
                return
            _logger.info("Initializing switch orchestrator")
            discovered = await SwitchDiscovery.scan()
            if not discovered:
                _logger.info("No managed switches found on LAN by discovery")
            self._backoff(_SCAN_KEY)
            for switch in discovered:
                self._switches[switch.mac.upper()] = switch
            for switch in discovered:
                await self._connect_or_backoff(switch)
            await self._load_registered()
            self._initialized = True

        try:
            if await _backfill_pin_macs():
                await _refresh_firewall_pins(backfill=False)
        except Exception as e:  # noqa: BLE001
            _logger.warning(f"Switch pin MACs not resolved: {e}")
        _logger.info(
            f"Switch orchestrator initialized: {len(self._drivers)}/"
            f"{len(self._switches)} switches connected"
        )

    async def shutdown(self) -> None:
        self._initialized = False
        if self._reconnect_task is not None:
            self._reconnect_task.cancel()
            await asyncio.gather(self._reconnect_task, return_exceptions=True)
            self._reconnect_task = None
        async with self._lock:
            for mac, driver in list(self._drivers.items()):
                try:
                    await driver.disconnect()
                except Exception as e:
                    _logger.debug(f"Error disconnecting switch {mac}: {e}")
            self._drivers.clear()
            self._switches.clear()
            self._initialized = False
        _logger.info("Switch orchestrator shut down")

    async def get_managed_switch(self) -> SwitchInfo | None:
        for switch in list(self._switches.values()):
            if switch.managed and SwitchCapability.VLAN_802_1Q in switch.capabilities:
                return switch
        return None

    async def get_all_switches(self) -> list[SwitchInfo]:
        return list(self._switches.values())

    def _live_driver(self, mac: str) -> SwitchDriver | None:
        driver = self._drivers.get(mac.upper())
        return driver if driver is not None and _is_live(driver) else None

    def connected_macs(self) -> set[str]:
        return {mac.upper() for mac, d in list(self._drivers.items()) if _is_live(d)}

    async def get_switch_status(self, mac: str) -> SwitchStatus | None:
        mac = mac.upper()
        switch = self._switches.get(mac)
        if not switch:
            return None

        try:
            async with self._switch_lock(mac):
                driver = self._live_driver(mac)
                if driver is None:
                    return SwitchStatus(
                        switch=switch,
                        connected=False,
                        error="Not connected — credentials may be incorrect",
                    )
                if isinstance(driver, (TPLinkEasySmartDriver, SnmpQBridgeDriver)):
                    port_status = await driver.get_port_details()
                    if isinstance(driver, TPLinkEasySmartDriver) and not port_status:
                        await driver.disconnect()
                        return SwitchStatus(
                            switch=switch,
                            error="Switch web management is unreachable",
                            error_code="management_unreachable",
                        )
                else:
                    port_status = await driver.get_port_status()
                vlan_error = None
                try:
                    vlans = await driver.get_vlans()
                except SwitchReadError as exc:
                    if not port_status:
                        raise
                    vlans = []
                    vlan_error = str(exc)
            return SwitchStatus(
                switch=switch,
                vlans=vlans,
                port_status=port_status,
                connected=_is_live(driver),
                last_sync=datetime.now(UTC).isoformat(),
                vlan_error=vlan_error,
            )
        except Exception as e:
            return SwitchStatus(
                switch=switch,
                connected=False,
                error=str(e),
            )

    async def _uplink_overrides(self) -> dict[str, dict]:
        return await _read_key(SWITCH_UPLINK_KEY)

    async def resolve_uplink(self, mac: str) -> UplinkState:
        mac = mac.upper()
        switch = self._switches.get(mac)
        record = (await self._uplink_overrides()).get(mac) or {}
        state = UplinkState()
        port = record.get("port") if isinstance(record, dict) else None
        if isinstance(port, int) and port >= 1:
            state.override = port
            ack = record.get("ack_detected")
            state.acknowledged = ack if isinstance(ack, int) else None
        driver = self._live_driver(mac)
        if driver is not None:
            try:
                found = await driver.find_port_for_macs(await router_macs())
            except Exception as e:  # noqa: BLE001
                _logger.debug(f"FDB of switch {mac} unreadable: {e}")
                found = None
            limit = switch.ports if switch is not None else 4096
            if isinstance(found, int) and 1 <= found <= max(limit, 1):
                state.detected = found
        if switch is not None:
            switch.uplink_port = state.effective
        return state

    async def set_uplink_override(self, mac: str, port: int | None) -> UplinkState:
        mac = mac.upper()
        async with self._switch_lock(mac):
            current = await self.resolve_uplink(mac)
            async with _registry_lock():
                data = await self._uplink_overrides()
                registry = await self._registered()
                last = (data.get(mac) or {}).get("last_effective")
                entry: dict[str, Any] = (
                    {}
                    if port is None
                    else {
                        "port": int(port),
                        "ack_detected": current.detected,
                    }
                )
                if isinstance(last, int):
                    entry["last_effective"] = last
                if entry:
                    data[mac] = entry
                else:
                    data.pop(mac, None)
                await db.set(SWITCH_UPLINK_KEY, data)
                if isinstance(registry.get(mac), dict):
                    registry[mac]["uplink_port"] = port
                    await db.set(SWITCH_REGISTERED_KEY, registry)
            _logger.info(f"Uplink of switch {mac} set to {port or 'auto-detect'}")
            return await self.resolve_uplink(mac)

    async def sync_switch(
        self, mac: str, zones: dict | None = None
    ) -> SyncReport | None:
        mac = mac.upper()
        await self.reconnect_missing()
        driver = self._live_driver(mac)
        switch = self._switches.get(mac)
        if driver is None or switch is None:
            return None
        return await self._sync_one(mac, driver, switch, zones)

    async def sync_zones_to_switch(
        self, zones: dict | None = None, only: str | None = None
    ) -> dict[str, bool]:
        results: dict[str, bool] = {}
        if zones is None and not zone_vlan_map():
            _logger.warning("No zone VLANs known - nothing synced to the switch")
            return results
        await self.reconnect_missing()

        for mac, driver in list(self._drivers.items()):
            if only is not None and mac.upper() != only.upper():
                continue
            switch = self._switches.get(mac)
            if not switch or not _is_live(driver):
                continue
            report = await self._sync_one(mac, driver, switch, zones)
            results[mac] = report.success
        return results

    async def _sync_one(
        self,
        mac: str,
        driver: SwitchDriver,
        switch: SwitchInfo,
        zones: dict | None,
    ) -> SyncReport:
        report = SyncReport(save_required=not getattr(driver, "SAVES_CONFIG", True))
        async with self._switch_lock(mac):
            try:
                state = await self.resolve_uplink(mac)
                report.uplink = state.as_dict()
                if state.refusal or state.effective is None:
                    report.refusal = state.refusal
                    _logger.warning(
                        f"Switch {mac} not synced: {state.refusal} "
                        f"(detected {state.detected}, chosen {state.override})"
                    )
                    return report
                uplink = state.effective
                vlan_map = (
                    zones if zones is not None else await switch_vlan_map(switch.ip)
                )
                zone_of_vid = _clean_map(vlan_map)
                label = switch.model or mac

                vlans = await driver.get_vlans()
                pvids = await self._pvids(driver)
                records = await assignments.ports_of(mac)
                if records is None:
                    records = _adopt(vlans, pvids, zone_of_vid, uplink)
                    await assignments.replace(mac, records, label)
                    report.adopted = len(records)
                    if records:
                        _logger.info(
                            f"Adopted access ports {sorted(records)} of {label} "
                            "from its own configuration"
                        )
                dropped_uplink = uplink in records
                if dropped_uplink:
                    _logger.warning(
                        f"Port {uplink} of {label} leads to the router now; its "
                        "access-port record is dropped"
                    )
                    records.pop(uplink)
                    await assignments.forget(mac, uplink, label)

                uplinks = await self._uplink_overrides()
                last = (uplinks.get(mac) or {}).get("last_effective")
                previous = last if isinstance(last, int) and last != uplink else None
                ok = await self._reconcile_vlans(
                    driver, vlans, pvids, zone_of_vid, records, uplink, previous
                )
                ok = (
                    await self._keep_management_vlan(
                        driver, vlans, pvids, uplink, force_pvid=dropped_uplink
                    )
                    and ok
                )
                if not await driver.apply_config():
                    _logger.warning(f"Failed to save config on {switch.model}")
                    ok = False
                report.success = ok
                if ok:
                    async with _registry_lock():
                        uplinks = await self._uplink_overrides()
                        entry = dict(uplinks.get(mac) or {})
                        if entry.get("last_effective") != uplink:
                            entry["last_effective"] = uplink
                            uplinks[mac] = entry
                            await db.set(SWITCH_UPLINK_KEY, uplinks)
                    _logger.info(
                        f"Synced {len(zone_of_vid)} zone VLANs to {switch.model} "
                        f"at {switch.ip} (uplink port {uplink})"
                    )
            except SwitchStateUnreadable as e:
                _logger.error(f"Switch {mac} not synced: {e} unreadable")
                report.refusal = "state_unreadable"
                report.success = False
            except Exception as e:
                _logger.error(f"Error syncing VLANs to {switch.model}: {e}")
                report.success = False
        return report

    @staticmethod
    async def _pvids(driver: SwitchDriver) -> dict[int, int]:
        try:
            statuses = await driver.get_port_status()
        except Exception as e:  # noqa: BLE001
            _logger.debug(f"Port status unreadable: {e}")
            return {}
        out: dict[int, int] = {}
        for p in statuses or []:
            vid = getattr(p, "vlan_id", None)
            if isinstance(vid, int):
                out[p.port] = vid
        return out

    @staticmethod
    async def _reconcile_vlans(
        driver: SwitchDriver,
        vlans: list[SwitchVlan],
        pvids: dict[int, int],
        zone_of_vid: dict[int, tuple[str, str]],
        records: dict[int, dict[str, Any]],
        uplink: int,
        previous_uplink: int | None = None,
    ) -> bool:
        ok = True
        by_id = {v.vlan_id: v for v in vlans}
        for vid, (_zone_id, name) in sorted(zone_of_vid.items()):
            vlan = by_id.get(vid)
            if vlan is None:
                if not await driver.create_vlan(vid, name, tagged_ports=[uplink]):
                    _logger.warning(f"Failed to create VLAN {vid} ({name})")
                    ok = False
                    continue
                members: dict[int, bool] = {uplink: True}
            else:
                members = {a.port: a.tagged for a in vlan.ports}
                if members.get(uplink) is not True and not await driver.set_port_vlan(
                    uplink, vid, tagged=True
                ):
                    _logger.warning(f"Failed to tag uplink {uplink} on VLAN {vid}")
                    ok = False
            for port, rec in sorted(records.items()):
                if rec["vlan_id"] != vid:
                    continue
                if members.get(port) is False and pvids.get(port) == vid:
                    continue
                if not await driver.set_access_port(port, vid):
                    _logger.warning(f"Port {port} not restored as access of VLAN {vid}")
                    ok = False
            for port, tagged in sorted(members.items()):
                if port == uplink:
                    continue
                assigned = records.get(port, {}).get("vlan_id")
                if tagged:
                    if port != previous_uplink:
                        continue
                elif assigned is None or assigned == vid:
                    continue
                done = await driver.remove_port_vlan(port, vid)
                if not done:
                    _logger.warning(f"Port {port} is still a member of VLAN {vid}")
                    ok = False
        return ok

    @staticmethod
    async def _keep_management_vlan(
        driver: SwitchDriver,
        vlans: list[SwitchVlan],
        pvids: dict[int, int],
        uplink: int,
        *,
        force_pvid: bool,
    ) -> bool:
        ok = True
        v1 = next((v for v in vlans if v.vlan_id == MANAGEMENT_VLAN), None)
        if v1 is not None and not any(
            a.port == uplink and not a.tagged for a in v1.ports
        ):
            ok = await driver.set_port_vlan(uplink, MANAGEMENT_VLAN, tagged=False)
        if force_pvid or pvids.get(uplink) not in (None, MANAGEMENT_VLAN):
            ok = await driver.set_port_pvid(uplink, MANAGEMENT_VLAN) and ok
        if not ok:
            _logger.warning(f"Uplink {uplink} is not untagged in VLAN 1 with PVID 1")
        return ok

    async def on_zone_created(self, zone_id: str, vlan_id: int, name: str) -> bool:
        if not self._drivers or not auto_sync_allowed():
            return False
        if _zone_vid(vlan_id, zone_id) is None:
            return False

        any_success = False
        for mac, driver in list(self._drivers.items()):
            switch = self._switches.get(mac)
            if not switch or not _is_live(driver):
                continue
            async with self._switch_lock(mac):
                try:
                    vmap = await switch_vlan_map(switch.ip)
                    vid = vmap.get(zone_id, {}).get("vlan_id")
                    state = await self.resolve_uplink(mac)
                    if vid is None or state.refusal or state.effective is None:
                        _logger.warning(
                            f"VLAN of zone {zone_id} not added to {switch.model}: "
                            f"{state.refusal or 'not carried by its router port'}"
                        )
                        continue
                    uplink = state.effective
                    existing = {v.vlan_id: v for v in await driver.get_vlans()}
                    if vid in existing:
                        done = any(
                            a.port == uplink and a.tagged for a in existing[vid].ports
                        ) or await driver.set_port_vlan(uplink, vid, tagged=True)
                    else:
                        done = await driver.create_vlan(
                            vid, name, tagged_ports=[uplink]
                        )
                    if done:
                        await driver.apply_config()
                        any_success = True
                        _logger.info(
                            f"Created VLAN {vid} ({name}) on "
                            f"{switch.model} for zone {zone_id}"
                        )
                except Exception as e:
                    _logger.warning(
                        f"Failed to create VLAN {vlan_id} on {switch.model}: {e}"
                    )

        return any_success

    async def on_zone_deleted(self, zone_id: str, vlan_id: int) -> bool:
        if not self._drivers or not auto_sync_allowed():
            return False

        any_success = False
        for mac, driver in list(self._drivers.items()):
            switch = self._switches.get(mac)
            if not switch or not _is_live(driver):
                continue
            async with self._switch_lock(mac):
                try:
                    if await self._drop_zone_vlan(
                        mac, driver, switch, zone_id, vlan_id
                    ):
                        any_success = True
                except Exception as e:
                    _logger.warning(
                        f"Failed to remove the VLAN of zone {zone_id} on "
                        f"{switch.model}: {e}"
                    )

        return any_success

    async def _drop_zone_vlan(
        self,
        mac: str,
        driver: SwitchDriver,
        switch: SwitchInfo,
        zone_id: str,
        vlan_id: int,
    ) -> bool:
        label = switch.model or mac
        trunk = await _router_trunk(switch.ip)
        if trunk is not None:
            raw = dict(getattr(trunk, "tagged", {}) or {}).get(zone_id)
            vid = raw if isinstance(raw, int) else None
        else:
            vid = vlan_id
        if vid is None or _zone_vid(vid, zone_id) is None:
            _logger.info(f"Zone {zone_id} has no VLAN on {label} - nothing removed")
            return False
        if vid in {z["vlan_id"] for z in (await switch_vlan_map(switch.ip)).values()}:
            _logger.warning(
                f"VLAN {vid} kept on {label}: another zone still uses it there"
            )
            return False
        if await assignments.vlan_in_use(mac, vid):
            _logger.warning(f"VLAN {vid} kept on {label}: access ports still use it")
            return False
        state = await self.resolve_uplink(mac)
        uplink = state.effective
        if state.refusal or uplink is None:
            _logger.warning(
                f"VLAN {vid} kept on {label}: uplink {state.refusal or 'unknown'}"
            )
            return False
        vlan = next((v for v in await driver.get_vlans() if v.vlan_id == vid), None)
        if vlan is None:
            return False
        others = sorted(a.port for a in vlan.ports if a.port != uplink)
        if others:
            if any(a.port == uplink for a in vlan.ports):
                await driver.remove_port_vlan(uplink, vid)
                await driver.apply_config()
            _logger.warning(
                f"VLAN {vid} kept on {label}: ports {others} are members; only "
                f"the uplink {uplink} left it (zone {zone_id} removed)"
            )
            return False
        if not await driver.delete_vlan(vid):
            return False
        await driver.apply_config()
        _logger.info(f"Deleted VLAN {vid} from {label} (zone {zone_id} removed)")
        return True

    async def set_device_port_vlan(
        self, switch_mac: str, port: int, vlan_id: int
    ) -> bool:
        mac = switch_mac.upper()
        await self.reconnect_missing()
        driver = self._live_driver(mac)
        if not driver:
            _logger.warning(f"Cannot set port VLAN — switch {mac} not connected")
            return False
        switch = self._switches.get(mac)

        async with self._switch_lock(mac):
            vmap = await switch_vlan_map(switch.ip if switch else None)
            refusal = access_vlan_refusal(vlan_id, vmap)
            if refusal:
                _logger.warning(f"Port {port} not moved to VLAN {vlan_id}: {refusal}")
                return False
            state = await self.resolve_uplink(mac)
            if state.refusal:
                raise SwitchWriteRefused(state.refusal)
            uplink = state.effective
            if uplink is None:
                raise SwitchWriteRefused("uplink_unknown")
            if port == uplink:
                raise SwitchWriteRefused("uplink_port")
            zone_of_vid = _clean_map(vmap)

            try:
                if vlan_id != MANAGEMENT_VLAN:
                    vlans = await driver.get_vlans()
                    vlan = next((v for v in vlans if v.vlan_id == vlan_id), None)
                    name = zone_of_vid.get(vlan_id, ("", f"VLAN {vlan_id}"))[1]
                    if vlan is None:
                        if not await driver.create_vlan(
                            vlan_id, name, tagged_ports=[uplink]
                        ):
                            return False
                    elif not any(
                        a.port == uplink and a.tagged for a in vlan.ports
                    ) and not await driver.set_port_vlan(uplink, vlan_id, tagged=True):
                        return False
                if not await driver.set_access_port(port, vlan_id):
                    return False
            except Exception as e:
                _logger.warning(f"Failed to set port {port} to VLAN {vlan_id}: {e}")
                return False

            label = (switch.model if switch else "") or mac
            try:
                if vlan_id == MANAGEMENT_VLAN:
                    await assignments.forget(mac, port, label)
                else:
                    zone_id = zone_of_vid.get(vlan_id, ("", ""))[0]
                    await assignments.record(mac, port, vlan_id, zone_id, label)
            except Exception as e:  # noqa: BLE001
                _logger.error(
                    f"Port {port} of {label} moved to VLAN {vlan_id} but not "
                    f"recorded: {e}"
                )
            await driver.apply_config()
            _logger.info(
                f"Port {port} set to VLAN {vlan_id} (access mode) on switch {mac}"
            )
            return True

    async def release_zone_ports(self) -> dict[str, bool]:
        stored = await assignments.load_all()
        results: dict[str, bool] = {}
        for mac, ports in stored.items():
            if not ports:
                continue
            driver = self._live_driver(mac)
            if driver is None:
                _logger.warning(
                    f"Switch {mac} not connected: ports {sorted(ports)} stay in "
                    "their zone VLANs and stay recorded"
                )
                results[mac] = False
                continue
            released: list[int] = []
            async with self._switch_lock(mac):
                ok = True
                try:
                    uplink = (await self.resolve_uplink(mac)).effective
                    for port in sorted(ports):
                        if port == uplink:
                            released.append(port)
                            continue
                        if await driver.set_access_port(port, MANAGEMENT_VLAN):
                            released.append(port)
                        else:
                            ok = False
                    ok = await driver.apply_config() and ok
                except Exception as e:
                    _logger.warning(f"Failed to release the ports of {mac}: {e}")
                    ok = False
                await assignments.forget_ports(mac, released)
                kept = sorted(set(ports) - set(released))
                if kept:
                    _logger.warning(
                        f"Ports {kept} of {mac} not back on VLAN 1 - still "
                        "recorded in their zone VLANs"
                    )
                results[mac] = ok and not kept
        return results

    async def rediscover(self) -> list[SwitchInfo]:
        _logger.info("Forcing switch re-discovery")
        async with self._lock:
            for mac, driver in list(self._drivers.items()):
                async with self._switch_lock(mac):
                    try:
                        await driver.disconnect()
                    except Exception as _audit_exc:
                        _audit_silent_logger.debug(
                            "Suppressed exception (F3.17 audit best-effort cleanup)",
                            exc_info=_audit_exc,
                        )

            self._drivers.clear()
            self._switches.clear()
            self._retry_at.clear()
            self._retry_delay.clear()

            discovered = await SwitchDiscovery.scan()
            for switch in discovered:
                self._switches[switch.mac.upper()] = switch
                await self._connect_or_backoff(switch)

            self._backoff(_SCAN_KEY)
            await self._load_registered()
            return list(self._switches.values())

    async def reconnect_missing(self) -> None:
        if self._lock.locked() or not self._initialized:
            return
        now = time.monotonic()
        async with self._lock:
            for mac, switch in list(self._switches.items()):
                if self._live_driver(mac) is not None:
                    continue
                if now < self._retry_at.get(mac, 0.0):
                    continue
                if SwitchCapability.VLAN_802_1Q not in switch.capabilities:
                    continue
                await self._drop_dead_driver(mac)
                await self._connect_or_backoff(switch)
            if now < self._retry_at.get(_SCAN_KEY, 0.0):
                return
            found = await SwitchDiscovery.scan()
            discovered = False
            for switch in found:
                mac = switch.mac.upper()
                existing = self._switches.get(mac)
                if existing is not None:
                    if (
                        existing.driver_id != TPLinkEasySmartDriver.DRIVER_ID
                        or existing.ip == switch.ip
                        or switch.driver_id != existing.driver_id
                    ):
                        continue
                    await self._drop_dead_driver(mac)
                self._switches[mac] = switch
                await self._connect_or_backoff(switch)
                discovered = True
            if discovered:
                self._retry_delay.pop(_SCAN_KEY, None)
            self._backoff(_SCAN_KEY)

    def restartable_macs(self) -> set[str]:
        return {
            mac
            for mac in list(self._drivers)
            if isinstance(self._live_driver(mac), TPLinkEasySmartDriver)
        }

    async def restart_switch(self, mac: str) -> bool:
        mac = mac.upper()
        async with self._switch_lock(mac):
            driver = self._live_driver(mac)
            if not isinstance(driver, TPLinkEasySmartDriver):
                return False
            try:
                return await driver.restart()
            except Exception as e:  # noqa: BLE001
                _logger.warning(f"Switch {mac} restart failed: {e}")
                return False

    def refresh_connections_in_background(self) -> bool:
        if not self._initialized:
            return False
        if self._reconnect_task is not None and not self._reconnect_task.done():
            return True
        now = time.monotonic()
        work_due = now >= self._retry_at.get(_SCAN_KEY, 0.0) or any(
            now >= self._retry_at.get(mac, 0.0)
            and SwitchCapability.VLAN_802_1Q in switch.capabilities
            and self._live_driver(mac) is None
            for mac, switch in self._switches.items()
        )
        if not work_due:
            return False
        if not self._lock.locked():
            self._reconnect_task = asyncio.create_task(
                self._refresh_connections(), name="switch-reconnect"
            )
        return True

    async def _refresh_connections(self) -> None:
        try:
            await self.reconnect_missing()
        except Exception as exc:  # noqa: BLE001
            self._backoff(_SCAN_KEY)
            _logger.warning(f"Switch reconnect failed: {exc}")

    async def _drop_dead_driver(self, mac: str) -> None:
        async with self._switch_lock(mac):
            dead = self._drivers.pop(mac, None)
        if dead is not None:
            _logger.info(f"Switch {mac} lost its session - reconnecting")
            try:
                await dead.disconnect()
            except Exception as e:  # noqa: BLE001
                _logger.debug(f"Error closing the dead session of {mac}: {e}")

    def _backoff(self, key: str) -> None:
        low, high = _reconnect_window()
        delay = min(high, max(low, self._retry_delay.get(key, 0.0) * 2))
        self._retry_delay[key] = delay
        self._retry_at[key] = time.monotonic() + delay

    async def _connect_or_backoff(self, switch: SwitchInfo) -> SwitchDriver | None:
        mac = switch.mac.upper()
        if SwitchCapability.VLAN_802_1Q not in switch.capabilities:
            return None
        driver = await self._connect_switch(switch)
        if driver is None:
            self._backoff(mac)
            return None
        self._drivers[mac] = driver
        self._retry_at.pop(mac, None)
        self._retry_delay.pop(mac, None)
        _logger.info(
            f"Connected to {switch.manufacturer} {switch.model} "
            f"at {switch.ip} — VLAN management active"
        )
        return driver

    async def update_credentials(self, mac: str, username: str, password: str) -> bool:
        mac = mac.upper()
        async with self._lock, self._switch_lock(mac):
            switch = self._switches.get(mac)
            if switch is None or switch.driver_id == SnmpQBridgeDriver.DRIVER_ID:
                return False

            if switch.driver_id == TPLinkEasySmartDriver.DRIVER_ID:
                ip = await verified_http_switch_address(switch)
                if ip is None:
                    raise SwitchManagementUnreachable(mac)
                if ip != switch.ip:
                    previous = self._drivers.pop(mac, None)
                    if previous is not None:
                        await previous.disconnect()
                    switch = switch.model_copy(update={"ip": ip})
                    self._switches[mac] = switch
                    self._retry_at.pop(mac, None)

            creds = SwitchCredentials(
                ip=switch.ip, username=username, password=password
            )
            driver = await self._connect_switch(switch, creds)
            if driver is None:
                return False

            stored = False
            try:
                stored = await db.set(
                    SWITCH_CREDENTIALS_KEY.format(mac=mac), creds.model_dump()
                )
            except Exception as exc:
                raise SwitchCredentialsStorageError(mac) from exc
            finally:
                if not stored:
                    await driver.disconnect()
                    _logger.warning("Could not store switch credentials for %s", mac)
            if not stored:
                raise SwitchCredentialsStorageError(mac)

            previous = self._drivers.get(mac)
            self._drivers[mac] = driver
            self._retry_at.pop(mac, None)
            self._retry_delay.pop(mac, None)
            if previous is not None and previous is not driver:
                try:
                    await previous.disconnect()
                except Exception:  # noqa: BLE001
                    _logger.debug("Could not close previous session for %s", mac)
        _logger.info("Saved credentials and reconnected to %s", switch.model)
        return True

    async def register_snmp_switch(
        self, ip: str, uplink_port: int | None, credentials: SwitchCredentials
    ) -> SwitchInfo:
        driver = SnmpQBridgeDriver()
        if not await driver.connect_with(ip, credentials):
            raise SwitchRegistrationError(driver.last_error or "unreachable")

        info = await driver.get_info()
        reason = None
        if not info.mac:
            reason = "no_bridge_address"
        elif uplink_port is not None and not 1 <= uplink_port <= info.ports:
            reason = "uplink_out_of_range"
        if reason:
            await driver.disconnect()
            raise SwitchRegistrationError(reason)

        info.uplink_port = uplink_port
        mac = info.mac.upper()
        info.mac = mac
        pin_mac = await resolve_pin_mac(ip)
        if pin_mac is None:
            _logger.warning(
                f"Switch {mac}: {ip} not in the neighbour table - not pinned yet"
            )
        try:
            async with _registry_lock():
                registry = await self._registered()
                overrides = await self._uplink_overrides()
                await db.set(
                    SWITCH_CREDENTIALS_KEY.format(mac=mac),
                    credentials.model_copy(update={"ip": ip}).model_dump(),
                )
                registry[mac] = {**info.model_dump(), "pin_mac": pin_mac}
                await db.set(SWITCH_REGISTERED_KEY, registry)
                if uplink_port is not None:
                    overrides[mac] = {"port": uplink_port, "ack_detected": None}
                    await db.set(SWITCH_UPLINK_KEY, overrides)
        except SwitchStateUnreadable as e:
            await driver.disconnect()
            raise SwitchRegistrationError("state_unreadable") from e
        except Exception as e:  # noqa: BLE001
            _logger.warning(f"Failed to store SNMP switch {mac}: {e}")
            await driver.disconnect()
            raise SwitchRegistrationError("storage_failed") from e

        async with self._lock:
            async with self._switch_lock(mac):
                old = self._drivers.pop(mac, None)
                if old:
                    await old.disconnect()
            self._switches[mac] = info
            self._drivers[mac] = driver
            self._retry_at.pop(mac, None)
        _logger.info(f"SNMP switch {info.manufacturer} {info.model} ({mac}) added")
        await _refresh_firewall_pins()
        return info

    async def unregister_switch(self, mac: str) -> bool:
        mac = mac.upper()
        async with self._lock:
            async with _registry_lock():
                registry = await self._registered()
                overrides = await self._uplink_overrides()
                if mac not in registry:
                    return False
                registry.pop(mac)
                await db.set(SWITCH_REGISTERED_KEY, registry)
                await db.delete(SWITCH_CREDENTIALS_KEY.format(mac=mac))
                if overrides.pop(mac, None) is not None:
                    await db.set(SWITCH_UPLINK_KEY, overrides)
            async with self._switch_lock(mac):
                driver = self._drivers.pop(mac, None)
                if driver:
                    await driver.disconnect()
            self._switches.pop(mac, None)
            self._retry_at.pop(mac, None)
        _logger.info(f"Switch {mac} removed")
        await _refresh_firewall_pins()
        return True

    async def _registered(self) -> dict[str, dict]:
        return await _read_key(SWITCH_REGISTERED_KEY)

    async def _load_registered(self) -> None:
        try:
            overrides = await self._uplink_overrides()
            registry = await self._registered()
        except SwitchStateUnreadable as e:
            _logger.error(f"Added switches not loaded: {e} unreadable")
            return
        migrated = False
        for mac, record in registry.items():
            mac = mac.upper()
            if mac in self._switches:
                continue
            try:
                switch = SwitchInfo(**record)
            except Exception as e:  # noqa: BLE001
                _logger.warning(f"Skipping switch registry entry {mac}: {e}")
                continue
            if mac not in overrides and isinstance(switch.uplink_port, int):
                overrides[mac] = {"port": switch.uplink_port, "ack_detected": None}
                migrated = True
            choice = overrides.get(mac) or {}
            switch.uplink_port = (
                choice.get("port") if isinstance(choice, dict) else None
            )
            self._switches[mac] = switch
            await self._connect_or_backoff(switch)
        if migrated:
            try:
                async with _registry_lock():
                    current = await self._uplink_overrides()
                    for key, choice in overrides.items():
                        current.setdefault(key, choice)
                    await db.set(SWITCH_UPLINK_KEY, current)
            except Exception as e:  # noqa: BLE001
                _logger.warning(f"Failed to store migrated uplink choices: {e}")

    async def _connect_switch(
        self,
        switch: SwitchInfo,
        credentials: SwitchCredentials | None = None,
    ) -> SwitchDriver | None:
        driver_cls = DRIVER_REGISTRY.get(switch.driver_id)
        if not driver_cls:
            _logger.warning(
                f"No driver registered for {switch.driver_id} "
                f"(switch {switch.model})"
            )
            return None

        if credentials is None:
            credentials = await self._get_credentials(switch)
        if credentials is None:
            return None

        driver = driver_cls()
        if await driver.connect_with(switch.ip, credentials):
            if isinstance(driver, TPLinkEasySmartDriver):
                details = await driver.get_info()
                switch.model = details.model or switch.model
                switch.ports = details.ports or switch.ports
                switch.firmware = details.firmware or switch.firmware
                switch.hardware_version = (
                    details.hardware_version or switch.hardware_version
                )
            return driver

        _logger.warning(
            f"Failed to connect to {switch.model} at {switch.ip} — "
            f"check credentials (default: admin/admin)"
        )
        return None

    async def _get_credentials(self, switch: SwitchInfo) -> SwitchCredentials | None:
        try:
            data = await db.get(SWITCH_CREDENTIALS_KEY.format(mac=switch.mac))
            if data and isinstance(data, dict):
                return SwitchCredentials(**data)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        if not _mac_matches_switch_oui(switch.mac):
            return None

        found = await neighbour_of(switch.ip)
        if found is None:
            from ..utilities import refresh_arp_entry

            await refresh_arp_entry(switch.ip)
            found = await neighbour_of(switch.ip)
        if (
            found is None
            or found[0].upper() != switch.mac.upper()
            or not on_management_network(switch.ip, found[1])
        ):
            _logger.warning(
                "Switch %s at %s does not match a management LAN neighbour",
                switch.mac,
                switch.ip,
            )
            return None

        try:
            from ...core.config import _get_system_value

            conf_user = _get_system_value("SWITCH_ADMIN_USERNAME", "")
            conf_pass = _get_system_value("SWITCH_ADMIN_PASSWORD", "")
            if conf_user and conf_pass:
                return SwitchCredentials(
                    ip=switch.ip, username=conf_user, password=conf_pass
                )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        from .discovery import _load_fingerprint_db

        fp_db = _load_fingerprint_db()
        driver_info = fp_db.get("drivers", {}).get(switch.driver_id, {})
        default_creds = driver_info.get(
            "default_credentials", {"username": "admin", "password": "admin"}
        )
        return SwitchCredentials(
            ip=switch.ip,
            username=default_creds["username"],
            password=default_creds["password"],
        )


switch_orchestrator = SwitchOrchestrator()

__all__ = [
    "SWITCH_UPLINK_KEY",
    "SwitchStateUnreadable",
    "SwitchOrchestrator",
    "SwitchRegistrationError",
    "SwitchWriteRefused",
    "SyncReport",
    "UplinkState",
    "access_vlan_refusal",
    "auto_sync_allowed",
    "resolve_pin_mac",
    "router_macs",
    "switch_orchestrator",
    "switch_vlan_map",
    "zone_vlan_map",
]
