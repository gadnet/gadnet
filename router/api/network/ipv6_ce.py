from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import time

from api.core.config import _get_system_value, get_config
from api.core.database import db
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.system.privileged import _run_async

logger = get_module_logger(__name__)
_task: asyncio.Task | None = None
_active = False
_disabled_cleaned = False
default_route = False
prefixes: dict[str, str] = {}
lease_state: dict[str, list[dict]] = {}
_policy_ready = False
_guard_refreshed = 0.0
_lease_observed_at = 0.0
_delegation_sample: tuple[str, float] | None = None
flat_ra_owner: str | None = None
link_locals: dict[str, str] = {}


def stable_slots(zone_ids: list[str], previous: dict[str, int]) -> dict[str, int]:
    slots = dict(previous)
    if any(type(v) is not int or not 0 <= v <= 65535 for v in slots.values()) or len(
        set(slots.values())
    ) != len(slots):
        raise ValueError("Invalid persisted IPv6 SLA assignments")
    used = set(slots.values())
    for zone in sorted(zone_ids):
        if zone not in slots:
            free = next((i for i in range(65536) if i not in used), None)
            if free is None:
                raise ValueError("No IPv6 SLA IDs available")
            slots[zone] = free
            used.add(free)
    return slots


async def reconcile() -> None:
    global _active, _disabled_cleaned, _delegation_sample
    from api.network.zones import zone_manager
    from api.network.zones.models import NetworkTopology

    config = get_config().network
    manager = zone_manager
    enabled = config.IPV6_ENABLED and config.IPV6_MODE == "routed-pd"
    shared = manager._topology == NetworkTopology.FLAT_NETWORK
    if not enabled:
        _delegation_sample = None
        if _active or not _disabled_cleaned:
            await _run_async("ipv6_ce", [], b'{"enabled":false}', 30)
            if _active:
                await apply_state({}, False)
                await _apply_guard([], {}, ready=False)
            _active = False
            _disabled_cleaned = True
        return
    _disabled_cleaned = False
    previous = await db.get("ipv6_ce:slots")
    saved = (
        json.loads(previous) if isinstance(previous, (str, bytes)) else previous or {}
    )
    slots = stable_slots(list(manager.zones), saved)
    if slots != saved:
        await db.set("ipv6_ce:slots", json.dumps(slots))
    bridges = {
        z.bridge_name: (0 if shared else slots[z.zone_id])
        for z in manager.zones.values()
    }
    if not shared and len(bridges) != len(manager.zones):
        raise ValueError("IPv6 CE zones must use distinct bridges")
    wan = config.WAN_INTERFACE
    payload = json.dumps({"wan": wan, "zones": bridges}).encode()
    raw = await _run_async("ipv6_ce", [], payload, 45)
    _active = True
    result = json.loads(raw)
    link_locals.clear()
    for bridge, value in result.get("link_locals", {}).items():
        if bridge in bridges and ipaddress.IPv6Address(value).is_link_local:
            link_locals[bridge] = str(ipaddress.IPv6Address(value))
    next_leases = {
        z.zone_id: normalize_leases(result.get("prefixes", {}).get(z.bridge_name, []))
        for z in manager.zones.values()
    }
    macs: dict[str, list[str]] = {}
    if shared:
        pins = await manager._firewall_svc._collect_lease_pins()
        candidates: dict[str, set[str]] = {}
        for mac, zid in pins.values():
            candidates.setdefault(mac.lower(), set()).add(zid)
        for zid in manager.zones:
            for device in await manager.get_zone_devices(zid):
                if device.is_active:
                    candidates.setdefault(device.device_mac.lower(), set()).add(zid)
        if "isolation" in manager.zones:
            from types import SimpleNamespace

            from api.network.ipv6_policy import zone_macs

            lan = set(bridges)
            for row in result.get("neighbors", []):
                mac = row.get("lladdr", "").lower()
                if row.get("dev") in lan and mac and mac not in candidates:
                    try:
                        zone_macs(SimpleNamespace(ipv6_macs=[mac]))
                    except ValueError:
                        continue
                    candidates[mac] = {"isolation"}
        for mac, ids in candidates.items():
            if len(ids) == 1:
                macs.setdefault(next(iter(ids)), []).append(mac)
    hosts = neighbor_hosts(
        manager.zones, next_leases, macs, result.get("neighbors", []), shared=shared
    )
    await apply_state(
        next_leases,
        bool(result.get("default_route")),
        shared=shared,
        macs=macs,
        hosts=hosts,
    )
    _delegation_sample = (wan, _lease_observed_at)


def _poll_interval() -> int:
    return max(1, int(_get_system_value("IPV6_CE_POLL_SECONDS", 3, int)))


def delegation_status(wan: str) -> dict[str, int] | None:
    if _delegation_sample != (wan, _lease_observed_at):
        return None
    age = time.monotonic() - _lease_observed_at
    if not 0 <= age < min(120, max(10, 2 * _poll_interval())):
        return None
    networks: set[str] = set()
    preferred: set[str] = set()
    zones = 0
    for leases in lease_state.values():
        valid = {lease["prefix"] for lease in leases if lease["valid"] > age}
        if valid:
            zones += 1
            networks.update(valid)
            preferred.update(
                lease["prefix"] for lease in leases if lease["preferred"] > age
            )
    return {
        "sample_age_seconds": int(age),
        "valid_lan_prefixes": len(networks),
        "preferred_lan_prefixes": len(preferred),
        "zones_with_delegation": zones,
    }


def normalize_leases(values) -> list[dict]:
    if isinstance(values, str):
        values = [{"prefix": values, "preferred": 0xFFFFFFFF, "valid": 0xFFFFFFFF}]
    leases = {}
    for item in values:
        net = ipaddress.IPv6Network(item["prefix"], strict=True)
        valid, preferred = int(item["valid"]), int(item["preferred"])
        if net.prefixlen != 64 or not 0 <= preferred <= valid <= 0xFFFFFFFF:
            raise ValueError("Invalid delegated /64 lifetime")
        if valid:
            leases[str(net)] = {
                "prefix": str(net),
                "preferred": preferred,
                "valid": valid,
            }
    return [leases[p] for p in sorted(leases)]


def neighbor_hosts(
    zones, leases, macs, neighbors, *, shared=True
) -> dict[str, list[str]]:
    candidates: dict[str, set[str]] = {}
    pairs: dict[str, set[str]] = {}
    for row in neighbors:
        state = row.get("state", [])
        if isinstance(state, str):
            state = [state]
        if not set(state).intersection(
            {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}
        ):
            continue
        try:
            address = ipaddress.IPv6Address(row["dst"])
        except (KeyError, ValueError):
            continue
        for zid, zone in zones.items():
            if (
                row.get("dev") != zone.bridge_name
                or not row.get("lladdr")
                or (shared and row["lladdr"].lower() not in macs.get(zid, []))
            ):
                continue
            if address.is_link_local or any(
                address in ipaddress.IPv6Network(p["prefix"])
                for p in leases.get(zid, [])
            ):
                candidates.setdefault(str(address), set()).add(zid)
                pairs.setdefault(str(address), set()).add(row["lladdr"].lower())
    hosts: dict[str, list[str]] = {}
    for ip, ids in candidates.items():
        if len(ids) == 1 and len(pairs[ip]) == 1:
            hosts.setdefault(next(iter(ids)), []).append(ip)
    _neighbor_bindings.clear()
    for address, ids in candidates.items():
        if len(ids) == 1 and len(pairs[address]) == 1:
            _neighbor_bindings[address] = next(iter(pairs[address]))
    return {zid: sorted(values) for zid, values in hosts.items()}


async def apply_state(
    next_prefixes: dict,
    has_default_route: bool,
    *,
    shared: bool = False,
    macs: dict | None = None,
    hosts: dict | None = None,
) -> None:
    global default_route, _policy_ready, flat_ra_owner, _guard_refreshed, _lease_observed_at
    from api.network.zones import zone_manager as manager

    old_owner = flat_ra_owner
    flat_ra_owner = (
        ("admin" if "admin" in manager.zones else min(manager.zones, default=None))
        if shared
        else None
    )
    old_ra = {zid: ra_lifetime(zid) for zid in manager.zones}
    old_route = default_route
    default_route = has_default_route
    normalized = {zid: normalize_leases(value) for zid, value in next_prefixes.items()}
    now = time.monotonic()
    elapsed = max(0.0, now - _lease_observed_at)
    lifetime_changes = {
        zid
        for zid in normalized
        if lease_refresh_needed(lease_state.get(zid, []), normalized[zid], elapsed)
    }
    _lease_observed_at = now
    lease_state.clear()
    lease_state.update(normalized)
    prefixes.clear()
    for zid, zone in manager.zones.items():
        values = normalized.get(zid, [])
        preferred = [p["prefix"] for p in values if p["preferred"]]
        valid = [p["prefix"] for p in values]
        choices = preferred or valid
        previous = getattr(zone, "subnet_v6", None)
        primary = previous if previous in choices else (choices[0] if choices else None)
        if primary:
            prefixes[zid] = primary
    planned = []
    for zone_id, zone in list(manager.zones.items()):
        subnet = prefixes.get(zone_id)
        updates = {
            "subnet_v6": subnet,
            "gateway_v6": (
                str(ipaddress.IPv6Network(subnet).network_address + 1)
                if subnet
                else None
            ),
            "ipv6_enabled": subnet is not None,
            "ipv6_prefixes": [p["prefix"] for p in normalized.get(zone_id, [])],
            "ipv6_shared": shared,
            "ipv6_macs": sorted((macs or {}).get(zone_id, [])),
            "ipv6_hosts": sorted((hosts or {}).get(zone_id, [])),
        }
        if old_route != default_route or any(
            getattr(zone, k, None) != v for k, v in updates.items()
        ):
            planned.append((zone_id, updates))
    if planned or not _policy_ready:
        _policy_ready = False
        await _apply_guard(list(manager.zones.values()), {}, ready=False)
        for zid, updates in planned:
            if not await manager.update_zone(zid, updates):
                raise RuntimeError("IPv6 zone reconciliation failed")
        await _sync_consumers(shared)
        bindings = {}
        for zid, addresses in (hosts or {}).items():
            for address in addresses:
                if address in _neighbor_bindings:
                    bindings[address] = _neighbor_bindings[address]
        await _apply_guard(list(manager.zones.values()), bindings, ready=True)
        _policy_ready = True
        _guard_refreshed = time.monotonic()
    elif time.monotonic() - _guard_refreshed >= 30:
        await _apply_guard(list(manager.zones.values()), _neighbor_bindings, ready=True)
        _guard_refreshed = time.monotonic()
    for zid, zone in manager.zones.items():
        if zid not in {z for z, _ in planned} and (
            old_ra[zid] != ra_lifetime(zid)
            or old_owner != flat_ra_owner
            or zid in lifetime_changes
        ):
            if (
                await manager._dhcp_svc.update_zone_dhcp(zone, flat_mode=shared)
                is False
            ):
                raise RuntimeError("IPv6 RA lifetime update failed")


def lease_refresh_needed(before: list[dict], after: list[dict], elapsed: float) -> bool:
    old = {lease["prefix"]: lease for lease in before}
    for lease in after:
        previous = old.get(lease["prefix"])
        if previous is None:
            continue
        for key in ("preferred", "valid"):
            a, b = previous[key], lease[key]
            if (a == 0) != (b == 0) or (a == 0xFFFFFFFF) != (b == 0xFFFFFFFF):
                return True
            if a != 0xFFFFFFFF and abs(b - max(0, a - elapsed)) > 2:
                return True
    return False


_neighbor_bindings: dict[str, str] = {}


async def _apply_guard(zones, bindings, *, ready):
    from api.network.ipv6_ce_firewall import apply

    await apply(zones, bindings, ready=ready)


async def _sync_consumers(shared: bool) -> None:
    from api.network.zones import zone_manager

    ok, detail = await zone_manager._firewall_svc.reconcile_mac_ip_pinning()
    if not ok:
        raise RuntimeError(f"IPv6 source pins could not be updated: {detail}")
    if get_config().dns.DNS_POLICY_FRONT_ENABLED:
        from api.network.dns_filter.category_manager import category_manager

        ok, detail = await category_manager._trigger_reapply()
        if not ok:
            raise RuntimeError(f"IPv6 DNS policy could not be updated: {detail}")


def ra_lifetime(zone_id: str) -> tuple[int, int]:
    from api.core.config import _get_system_value

    valid = max((p["valid"] for p in lease_state.get(zone_id, [])), default=0)
    lifetime = (
        min(
            valid,
            9000,
            max(0, int(_get_system_value("IPV6_CE_RA_LIFETIME", 1800, int))),
        )
        if default_route
        else 0
    )
    interval = max(3, min(30, lifetime // 3)) if lifetime else 30
    return interval, lifetime if lifetime >= interval else 0


async def start() -> None:
    global _task
    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT or _task is not None:
        return

    async def loop() -> None:
        global _delegation_sample
        while True:
            try:
                await reconcile()
            except Exception:
                _delegation_sample = None
                logger.exception("IPv6 CE reconciliation failed")
                try:
                    if get_config().network.IPV6_MODE == "routed-pd":
                        await apply_state({}, False)
                except Exception:
                    logger.exception("IPv6 CE prefix withdrawal failed")
            await asyncio.sleep(_poll_interval())

    _task = asyncio.create_task(loop(), name="ipv6-ce")


async def stop() -> None:
    global _task, _active, _delegation_sample
    _delegation_sample = None
    if _task:
        _task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _task
        _task = None
        if _active:
            await _run_async("ipv6_ce", [], b'{"enabled":false}', 30)
            await apply_state({}, False)
            await _apply_guard([], {}, ready=False)
            _active = False
