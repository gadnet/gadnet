from __future__ import annotations

import asyncio
import contextlib
import copy
from collections.abc import Awaitable, Callable
from typing import Any

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from . import layout, link_settings, service, store, tx_stall, wan_switch
from .inventory import Port, list_ports, unsupported_adapters
from .suggest import suggest_role

logger = get_module_logger(__name__)

_STATE_RETENTION_SECONDS = 30 * 86400
_link_generations: dict[str, tuple[Any, ...]] = {}
_link_failures: dict[str, tuple[tuple[Any, ...], int]] = {}
LINK_RETRY_SECONDS = 600
_seeded_in_stage2 = False
_wan_dark_since: int | None = None
WAN_DARK_GRACE_SECONDS = 60


async def _audit(event: str, details: dict[str, Any]) -> None:
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_event(event, username="system", details=details)
    except Exception as exc:  # noqa: BLE001
        logger.debug("audit %s not recorded: %s", event, exc)


async def _apply_link(port: Any, wanted: link_settings.LinkSettings) -> str | None:
    if wanted.mtu is not None and port.mtu != wanted.mtu:
        rc, err = await service._ip("link", "set", port.name, "mtu", str(wanted.mtu))
        if rc != 0:
            return f"MTU {wanted.mtu} refused: {err}"
    if wanted.needs_ethtool():
        rc, err = await service._ethtool("-s", port.name, *wanted.ethtool_args())
        if rc != 0:
            return f"link {wanted.link} refused: {err}"
    return None


async def restore_link_settings(ports: list[Any]) -> None:
    settings = link_settings.parse_all(store.read_conf(store.LINK_KEY))
    present = {p.mac for p in ports}
    for cache in (_link_generations, _link_failures):
        for mac in list(cache):
            if mac not in present or mac not in settings:
                cache.pop(mac, None)
    now = store.now()
    for port in ports:
        wanted = settings.get(port.mac)
        if wanted is None:
            continue
        generation = (port.name, port.ifindex, wanted.mtu, wanted.link)
        if _link_generations.get(port.mac) == generation and (
            wanted.mtu is None or port.mtu == wanted.mtu
        ):
            continue
        failed = _link_failures.get(port.mac)
        if failed and failed[0] == generation and now - failed[1] < LINK_RETRY_SECONDS:
            continue
        try:
            error = await _apply_link(port, wanted)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)
        if error:
            _link_failures[port.mac] = (generation, now)
            logger.warning(
                "Port %s (%s) settings not applied: %s", port.name, port.mac, error
            )
            continue
        _link_failures.pop(port.mac, None)
        _link_generations[port.mac] = generation


def _int_setting(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(key, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


async def _notify(alert_id: str, event_key: str, title: str, body: str) -> None:
    from ...infrastructure.notifications.dispatch import notify_admin_alert

    await notify_admin_alert(
        alert_id,
        event_key=event_key,
        title=title,
        body=body,
        severity="medium" if alert_id == "network_port" else "high",
        url="/admin/ports",
    )


async def announce_wan_switch_result() -> None:
    record = await wan_switch.settle()
    if not record:
        return
    result = record.get("result")
    if result == "ok":
        title = "Internet port changed"
        body = (
            f"The router now reaches the internet through {record.get('target_name')}."
        )
    elif result == "rolled_back":
        title = "Internet port change undone"
        body = (
            f"Moving the internet port to {record.get('target_name')} was not "
            f"confirmed in time, so {record.get('previous_name') or 'the previous port'} "
            "is the internet port again."
        )
    else:
        title = "Internet port change failed"
        body = f"The change to {record.get('target_name')} failed: {record.get('detail') or 'unknown error'}."
    await _notify("wan_switch_result", str(record.get("nonce")), title, body)


FAILOVER_ANNOUNCED_KEY = "ports:failover_announced"


async def announce_failover() -> None:
    from . import failover

    status = await asyncio.to_thread(failover.read_status)
    at = status.get("LAST_SWAP_AT", "0")
    if not at.isdigit() or at == "0":
        return
    try:
        seen = await store.db.get(FAILOVER_ANNOUNCED_KEY)
    except Exception:  # noqa: BLE001
        return
    if str(seen or "") == at:
        return
    await store.db.set(FAILOVER_ANNOUNCED_KEY, at)
    if status.get("ON_BACKUP") == "true" or "down" in status.get(
        "LAST_SWAP_REASON", ""
    ):
        title = "Internet moved to the spare link"
        body = (
            f"The main internet link stopped answering; the router now uses "
            f"{status.get('ACTIVE_IFACE') or 'the spare uplink'}."
        )
    else:
        title = "Internet back on the main link"
        body = f"The main link answers again and carries the traffic ({status.get('ACTIVE_IFACE', '')})."
    from ...infrastructure.notifications.dispatch import notify_admin_alert

    await notify_admin_alert(
        "wan_failover",
        event_key=at,
        title=title,
        body=body,
        severity="high",
        url="/admin/ports",
    )


def _uplink_macs(roles: dict[str, str], pins: dict[str, str]) -> dict[str, str]:
    out = {m: r for m, r in pins.items() if r in ("wan", "wan2")}
    recorded = (roles.get("WAN_MAC") or "").lower()
    if recorded and store.MAC_RE.match(recorded) and recorded not in pins:
        out.setdefault(recorded, "wan")
    return out


UPLINK_REAPPLY_MIN_SECONDS = 120
UPLINK_REAPPLY_MAX_SECONDS = 3600


def _reapply_backoff(entry: dict[str, Any], now: int) -> tuple[bool, int]:
    low = _int_setting(
        "PORT_UPLINK_REAPPLY_MIN_SECONDS", UPLINK_REAPPLY_MIN_SECONDS, 30, 3600
    )
    high = _int_setting(
        "PORT_UPLINK_REAPPLY_MAX_SECONDS", UPLINK_REAPPLY_MAX_SECONDS, low, 86400
    )
    last = int(entry.get("reapplied_at") or 0)
    backoff = int(entry.get("reapply_backoff") or 0)
    if not last or now - last >= high:
        return True, low
    if now - last < backoff:
        return False, backoff
    return True, min(max(backoff, low) * 2, high)


def _reapply_request_valid(role: str, mac: str, pins: dict[str, str]) -> bool:
    wan_pins = [m for m, r in pins.items() if r == "wan"]
    if len(wan_pins) != 1:
        return False
    if role == "wan":
        return wan_pins[0] == mac
    return pins.get(mac) == "wan2"


def _uplink_layout_stale(
    port: Port, role: str, roles: dict[str, str], pins: dict[str, str]
) -> bool:
    if role == "wan" and pins.get(port.mac) == "wan":
        return port.name != (roles.get("WAN_IFACE") or "")
    if role == "wan2":
        if port.name == (roles.get("WAN_IFACE") or ""):
            return False
        return port.name != (roles.get("STANDBY_WAN_IFACE") or "")
    return False


async def watch_uplinks(
    ports: list[Port],
    roles: dict[str, str],
    pins: dict[str, str],
    state: dict[str, dict[str, Any]],
    *,
    stage2: bool,
    switching: bool,
) -> bool:
    changed = False
    present = {p.mac: p for p in ports if p.mac}
    now = store.now()
    for mac, role in _uplink_macs(roles, pins).items():
        key = f"uplink:{mac}"
        entry = state.get(key) or {}
        port = present.get(mac)
        if port is None:
            if not entry.get("gone_since"):
                state[key] = {**entry, "gone_since": now, "last_seen": now}
                changed = True
                if stage2:
                    which = "internet (WAN)" if role == "wan" else "spare internet"
                    await _notify(
                        "network_port",
                        f"{key}:{now}",
                        f"The {which} port was unplugged",
                        f"The adapter {mac} is gone. It takes up its role again "
                        "when it is plugged back in.",
                    )
            continue
        if not port.carrier:
            continue
        came_back = bool(entry.get("gone_since"))
        stale = _uplink_layout_stale(port, role, roles, pins)
        if not (came_back or stale):
            continue
        if entry.get("reapplied_ifindex") == port.ifindex and (
            port.ifindex is not None or ("reapplied_ifindex" in entry and not came_back)
        ):
            continue
        if switching:
            continue
        allowed, backoff = _reapply_backoff(entry, now)
        if not allowed:
            continue
        updated = await _reapply_uplink(port, role, key, entry, now, backoff)
        if updated is not None:
            state[key] = updated
            changed = True
    return changed


async def _reapply_uplink(
    observed: Port, role: str, key: str, entry: dict[str, Any], now: int, backoff: int
) -> dict[str, Any] | None:
    async with service._mutation_lock:
        if wan_switch.in_flight(await wan_switch.current()):
            return None
        ports, roles, pins = await service.snapshot()
        mac = observed.mac
        port = next((p for p in ports if p.mac == mac), None)
        if (
            port is None
            or not port.carrier
            or (port.name, port.ifindex) != (observed.name, observed.ifindex)
            or not _reapply_request_valid(role, mac, pins)
        ):
            return None
        if not entry.get("gone_since") and not _uplink_layout_stale(
            port, role, roles, pins
        ):
            return None

        wan = roles.get("WAN_IFACE") or None
        target = port
        if role == "wan2":
            active = next((p for p in ports if p.name == wan), None)
            if active is None or pins.get(active.mac) != "wan":
                return None
            target = active

        updated = {
            **entry,
            "gone_since": None,
            "reapplied_ifindex": port.ifindex,
            "reapplied_at": now,
            "reapply_backoff": backoff,
            "last_seen": now,
        }
        if not await store.put_state_entry(key, updated):
            logger.warning("Uplink %s: could not save reapply state", port.name)
            return None
        try:
            await wan_switch.start(
                pins,
                target_name=target.name,
                target_mac=target.mac,
                previous_name=wan,
                auto_confirm=True,
            )
        except wan_switch.WanSwitchError as exc:
            logger.warning("Uplink %s back but not re-applied: %s", port.name, exc)
            return updated
    await _audit(
        "network_port_uplink_reapplied",
        {"mac": mac, "name": port.name, "role": role},
    )
    return updated


async def _sync_vlan_base_names() -> None:
    try:
        from ..zones.manager import zone_manager

        if not zone_manager.is_initialized or getattr(
            zone_manager, "_read_only", False
        ):
            return
        lock = zone_manager._crud_lock
        if lock.locked():
            return
        async with lock:
            changed = await zone_manager.reconcile_vlan_base_names()
    except Exception as exc:  # noqa: BLE001
        logger.debug("VLAN base names not reconciled: %s", exc)
        return
    if changed:
        logger.info("Zone VLAN subinterfaces follow the renamed base: %s", changed)


async def tick() -> None:
    ports = await asyncio.to_thread(list_ports)
    roles = await asyncio.to_thread(service.read_interface_roles)
    pins = store.read_pins()
    state = await store.load_state()
    base = copy.deepcopy(state)
    changed = False
    now = store.now()
    stage2 = service.household_active()
    grace = _int_setting("IFACE_USB_SETTLE_GRACE_SEC", 20, 0, 300)
    wan = roles.get("WAN_IFACE") or None
    trunk = roles.get("TRUNK_INTERFACE") or None
    wan_port = next((p for p in ports if p.name == wan), None)
    global _wan_dark_since
    if wan_port is not None and wan_port.carrier is False:
        _wan_dark_since = _wan_dark_since or now
    else:
        _wan_dark_since = None
    wan_given_up = wan_port is None or (
        _wan_dark_since is not None and now - _wan_dark_since >= WAN_DARK_GRACE_SECONDS
    )
    switch = await wan_switch.current()
    if wan_switch.is_stale(switch):
        await announce_wan_switch_result()
        switch = await wan_switch.current()
    switching = wan_switch.in_flight(switch)
    global _seeded_in_stage2
    if stage2 and not _seeded_in_stage2 and not switching:
        try:
            async with service._mutation_lock:
                if await service.seed_pins_if_needed():
                    pins = store.read_pins()
            _seeded_in_stage2 = True
        except Exception as exc:  # noqa: BLE001
            logger.warning("Port role pin seeding failed: %s", exc)

    try:
        if await watch_uplinks(
            ports, roles, pins, state, stage2=stage2, switching=switching
        ):
            changed = True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Uplink watch failed: %s", exc)
    try:
        await tx_stall.check(ports, wan, now)
    except Exception as exc:  # noqa: BLE001
        logger.warning("LAN transmit check failed: %s", exc)
    if stage2 and wan_port is not None and service.wan_unapproved(roles, pins):
        key = f"unapproved_wan:{wan_port.mac}"
        if not (state.get(key) or {}).get("notified"):
            state[key] = {"notified": now, "last_seen": now}
            changed = True
            await _notify(
                "network_port",
                key,
                f"Internet port chosen without approval: {wan_port.name}",
                "The router had no internet port, so it uses the port that has a "
                "cable. Approve it on the Ports page, or unplug it if it is not "
                "your modem.",
            )

    if await _observe_new_ports(
        ports,
        pins,
        state,
        wan=wan,
        trunk=trunk,
        wan_port=wan_port,
        stage2=stage2,
        now=now,
        grace=grace,
        wan_given_up=wan_given_up,
        switching=switching,
    ):
        changed = True
    await _reconcile_pinned_ports(ports, wan, switching)
    if stage2 and await _observe_unsupported_adapters(state, now):
        changed = True

    stale = [
        k
        for k, v in state.items()
        if now - int(v.get("last_seen", now)) > _STATE_RETENTION_SECONDS
    ]
    for key in stale:
        state.pop(key, None)
        changed = True
    if changed:
        await store.merge_state(base, state)


async def _update_unassigned_link(
    port: Port, apply: Callable[[Port], Awaitable[object]], *, setup_only: bool = False
) -> bool:
    async with service._mutation_lock:
        if wan_switch.in_flight(await wan_switch.current()):
            return False
        roles = await asyncio.to_thread(service.read_interface_roles)
        if (
            service.effective_role(
                port,
                wan=roles.get("WAN_IFACE"),
                pins=store.read_pins(),
                trunk=roles.get("TRUNK_INTERFACE"),
            )
            != "new"
        ):
            return False
        if setup_only and service.household_active():
            return False
        await apply(port)
        return True


async def _observe_new_ports(
    ports: list[Port],
    pins: dict[str, store.PinRole],
    state: dict[str, Any],
    *,
    wan: str | None,
    trunk: str | None,
    wan_port: Port | None,
    stage2: bool,
    now: int,
    grace: int,
    wan_given_up: bool,
    switching: bool,
) -> bool:
    changed = False
    for port in ports:
        if not port.mac:
            continue
        role = service.effective_role(port, wan=wan, pins=pins, trunk=trunk)
        if role != "new":
            continue
        if port.mac not in state:
            state[port.mac] = {"first_seen": now, "last_seen": now}
            changed = True
        entry: dict[str, Any] = state[port.mac]
        if (
            entry.get("name") != port.name
            or now - int(entry.get("last_seen", 0)) > 3600
        ):
            entry["name"] = port.name
            entry["last_seen"] = now
            changed = True
        if port.carrier is None:
            try:
                if not await _update_unassigned_link(
                    port, lambda current: service.detach(current, down=False)
                ):
                    continue
            except Exception:  # noqa: BLE001
                continue
            if port.master:
                await _audit(
                    "network_port_detached",
                    {"mac": port.mac, "name": port.name, "from": port.master},
                )
            continue
        if not port.master:
            with contextlib.suppress(Exception):
                if not await _update_unassigned_link(
                    port, lambda current: service.isolate_ipv6(current.name)
                ):
                    continue
        if now - int(entry.get("first_seen", now)) < grace:
            continue
        suggestion = suggest_role(port, wan=wan_port)
        if not stage2:
            if not port.carrier:
                continue
            if suggestion.role == "lan":
                try:
                    if not await _update_unassigned_link(
                        port, service.attach_to_lan, setup_only=True
                    ):
                        continue
                except service.PortRoleError:
                    continue
                await _audit(
                    "network_port_auto_attached",
                    {"mac": port.mac, "name": port.name, "stage": "setup"},
                )
            elif not wan_given_up:
                continue
            elif not entry.get("auto_wan_tried") and not switching:
                await _try_setup_wan(port, entry, wan_port)
            continue
        if entry.get("notified") or entry.get("dismissed"):
            continue
        entry["notified"] = now
        changed = True
        label = port.adapter or (f"USB {port.usb_id}" if port.usb_id else port.name)
        proposal = "internet (WAN)" if suggestion.role == "wan" else "LAN"
        await _notify(
            "network_port",
            port.mac,
            f"New network port: {port.name}",
            f"{label} was connected. It stays unused until you choose its role "
            f"on the Ports page (suggested: {proposal}).",
        )
    return changed


async def _try_setup_wan(
    port: Port, entry: dict[str, Any], observed_wan: Port | None
) -> None:
    try:
        applied = await service.try_setup_wan(port, entry, observed_wan)
    except service.PortRoleError as exc:
        logger.warning("Stage 1 uplink on %s not applied: %s", port.name, exc)
        await _audit(
            "network_port_auto_wan_refused",
            {"mac": port.mac, "name": port.name, "reason": exc.code},
        )
    else:
        if not applied:
            return
        await _audit(
            "network_port_auto_wan",
            {"mac": port.mac, "name": port.name, "stage": "setup"},
        )


async def _reconcile_pinned_ports(
    ports: list[Port], wan: str | None, switching: bool
) -> None:
    if not switching:
        async with service._mutation_lock:
            if not wan_switch.in_flight(await wan_switch.current()):
                try:
                    await restore_link_settings(ports)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Port link settings restore failed: %s", exc)
                try:
                    pins = store.read_pins()
                    if pins:
                        await _sync_vlan_base_names()
                        repaired = await layout.reconcile(
                            ports,
                            pins,
                            wan=wan,
                            lan_bridge=service.bridge_name(),
                            strict=False,
                        )
                        if repaired:
                            await _audit(
                                "network_port_layout_repaired",
                                {"changes": repaired},
                            )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Port layout reconcile failed: %s", exc)


async def _observe_unsupported_adapters(state: dict[str, Any], now: int) -> bool:
    changed = False
    for adapter in await asyncio.to_thread(unsupported_adapters):
        key = f"usb:{adapter.usb_id}"
        entry = state.setdefault(key, {"first_seen": now, "last_seen": 0})
        if now - int(entry.get("last_seen", 0)) > 3600:
            entry["last_seen"] = now
            changed = True
        if entry.get("notified"):
            continue
        entry["notified"] = now
        changed = True
        await _notify(
            "network_port",
            key,
            "Network adapter without a driver",
            f"The USB adapter {adapter.product or adapter.usb_id} ({adapter.usb_id}) "
            "is not supported by this router's system. See the Ports page.",
        )
    return changed


class PortWatcher:
    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> bool:
        if IS_WINDOWS or IS_DEVELOPMENT:
            return False
        mode = str(_get_system_value("IFACE_HOTPLUG_MODE", "rescan")).strip().lower()
        if mode != "rescan":
            logger.info("Port watcher disabled (IFACE_HOTPLUG_MODE=%s)", mode)
            return False
        if self._task is not None:
            return True
        self._task = asyncio.create_task(self._run(), name="port-watcher")
        return True

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            self._task = None

    async def _run(self) -> None:
        interval = _int_setting("PORT_WATCH_INTERVAL_SECONDS", 5, 2, 300)
        try:
            await announce_wan_switch_result()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Port watcher start-up step failed: %s", exc)
        while True:
            try:
                await tick()
                await announce_wan_switch_result()
                await announce_failover()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("Port watcher pass failed: %s", exc)
            await asyncio.sleep(interval)


port_watcher = PortWatcher()
