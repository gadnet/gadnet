from __future__ import annotations

import asyncio
from typing import Any
from uuid import uuid4

from ...browser.remote_admission import AdmissionSnapshot, snapshot
from ...browser.remote_config import EXCLUDED_ZONES, relay_url, safe_target
from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged import _is_dev_host
from ..wireguard.service import call
from . import ddns
from .models import (
    AccessRule,
    Grant,
    Peer,
    PeerInput,
    ServerPlan,
    ServerSettings,
    allocate_address,
)

_lock = asyncio.Lock()
_tasks: list[asyncio.Task] = []
_wake = asyncio.Event()
_logger = get_module_logger(__name__)


async def access_rules(plan: ServerPlan) -> list[dict]:
    if not plan.settings.enabled or not plan.peers:
        return []
    live = await snapshot(fresh=True)
    return _access_rules(plan, live)


def _access_rules(plan: ServerPlan, live: Any) -> list[dict]:
    if not plan.settings.enabled:
        return []
    devices = {row["device_mac"]: row for row in live.candidates}
    rules = []
    for peer in plan.peers:
        for grant in peer.grants:
            address = grant_address(grant, devices, live)
            if address is None:
                continue
            rules.append(
                AccessRule(
                    source=peer.address,
                    destination=address,
                    protocol=grant.protocol,
                    port=grant.port,
                ).model_dump()
            )
    return rules


def grant_address(grant: Grant, devices: dict, live: Any) -> str | None:
    device = devices.get(grant.device_mac)
    if not device or device.get("zone_id") in EXCLUDED_ZONES:
        return None
    if any(
        device.get(key) != getattr(grant, key)
        for key in ("assignment_id", "assigned_at", "zone_id")
    ):
        return None
    address = live.leases.get(grant.device_mac)
    if address != device.get("current_ip") or not safe_target(
        address, live.router_addresses
    ):
        return None
    return str(address)


def _commit() -> None:
    from ...browser.events import notify_browser_policy_dirty
    from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

    _wake.set()
    notify_browser_policy_dirty(reason="remote_network")
    schedule_lbu_commit_debounced(reason="remote_network_confirmed")


async def _stage(plan: ServerPlan, actor: str) -> dict:
    rules = await access_rules(plan)
    result = await call(
        "server_apply", {"plan": plan.model_dump(), "rules": rules, "actor": actor}
    )
    return result


async def save_settings(settings: ServerSettings, actor: str) -> dict:
    async with _lock:
        current = ServerPlan(**(await call("server_get"))["plan"])
        withdrawal = current.settings.enabled and not settings.enabled
        if withdrawal:
            result = await call(
                "server_disable", {"settings": settings.model_dump(), "actor": actor}
            )
            _commit()
            return result
        current.settings = settings
        current = ServerPlan(**current.model_dump())
        _wake.set()
        return await _stage(current, actor)


async def create_peer(payload: PeerInput, actor: str) -> dict:
    async with _lock:
        state = await call("server_get")
        if state.get("pending"):
            raise ValueError("Confirm the pending change first")
        plan = ServerPlan(**state["plan"])
        if not plan.settings.enabled:
            raise ValueError("Enable and confirm the server first")
        live = await snapshot(fresh=True)
        devices = {row["device_mac"]: row for row in live.candidates}
        grants = []
        for grant in payload.grants:
            device = devices.get(grant.device_mac)
            if (
                not device
                or device.get("zone_id") in EXCLUDED_ZONES
                or not safe_target(device.get("current_ip"), live.router_addresses)
            ):
                raise ValueError(
                    "Choose an active LAN device outside the admin and isolation zones"
                )
            grants.append(
                Grant(
                    **grant.model_dump(),
                    **{
                        key: device[key]
                        for key in ("assignment_id", "assigned_at", "zone_id")
                    },
                )
            )
        private_key = None
        public_key = payload.public_key
        if not public_key:
            generated = await call("server_create_key")
            private_key, public_key = generated["private_key"], generated["public_key"]
        peer = Peer(
            id=str(uuid4()),
            name=payload.name,
            public_key=public_key,
            address=allocate_address(plan),
            grants=grants,
        )
        plan.peers.append(peer)
        plan = ServerPlan(**plan.model_dump())
        result = await _stage(plan, actor)
        if private_key:
            addresses = sorted(
                {
                    row["destination"]
                    for row in await access_rules(plan)
                    if row["source"] == peer.address
                }
            )
            if not addresses:
                raise ValueError("Device admission changed; undo and try again")
            result["client_config"] = (
                f"[Interface]\nPrivateKey = {private_key}\nAddress = {peer.address}/32\nMTU = {plan.settings.mtu}\n\n"
                f"[Peer]\nPublicKey = {result['public_key']}\n"
                f"Endpoint = {plan.settings.endpoint}:{plan.settings.listen_port}\n"
                f"AllowedIPs = {', '.join(address + '/32' for address in addresses)}\nPersistentKeepalive = 25\n"
            )
        return result


async def delete_peer(identifier: str, actor: str) -> dict:
    async with _lock:
        result = await call("server_revoke", {"id": identifier, "actor": actor})
        _commit()
        return result


async def confirm(nonce: str, actor: str, *, undo: bool = False) -> dict:
    async with _lock:
        result = await call(
            "server_undo" if undo else "server_confirm",
            {"nonce": nonce, "actor": actor},
        )
        _commit()
        return result


async def _server_status(server_available: bool) -> dict:
    if not server_available:
        return {
            "plan": ServerPlan().model_dump(),
            "pending": None,
            "history": [],
            "public_key": "",
            "operational": False,
            "handshakes": {},
        }
    return await call("server_get")


async def _status_admission_snapshot() -> AdmissionSnapshot | None:
    try:
        return await snapshot(fresh=True)
    except Exception:
        return None


async def status() -> dict[str, Any]:
    server_available = not _is_dev_host()
    ddns_status, server, live = await asyncio.gather(
        ddns.status(),
        _server_status(server_available),
        _status_admission_snapshot(),
    )
    result: dict[str, Any] = {
        "ddns": ddns_status,
        "server_available": server_available,
        "server": server,
    }
    settings = result["server"]["plan"]["settings"]
    if not settings["address"]:
        settings["address"] = _get_system_value("WIREGUARD_SERVER_ADDRESS", "")
        settings["listen_port"] = int(_get_system_value("WIREGUARD_SERVER_PORT", 51821))
    result.update(devices=[], devices_available=False, grant_status={})
    if live is not None:
        try:
            plan = ServerPlan(**result["server"]["plan"])
            devices = {row["device_mac"]: row for row in live.candidates}
            grants = {
                peer.id: [
                    {
                        "state": grant_state(
                            plan.settings.enabled, grant, devices, live
                        ),
                        "address": live.leases.get(grant.device_mac),
                    }
                    for grant in peer.grants
                ]
                for peer in plan.peers
            }
            result.update(
                devices=live.candidates, devices_available=True, grant_status=grants
            )
        except Exception:
            _logger.debug("Could not assemble VPN grant status", exc_info=True)
    from ...browser.remote_connector import STATE

    result["relay"] = {
        "connected": bool(STATE.get("connected")),
        "stage": STATE.get("stage", "disabled"),
        "url": relay_url(),
    }
    return result


def grant_state(enabled: bool, grant: Grant, devices: dict, live: Any) -> str:
    if not enabled:
        return "server_disabled"
    if live is None:
        return "unverified"
    return "eligible" if grant_address(grant, devices, live) else "suspended"


async def reconcile() -> bool:
    async with _lock:
        state = await call("server_reconcile_state")
        if state.get("inactive") is True:
            return False
        plan = ServerPlan(**state["plan"])
        if not plan.settings.enabled:
            return False
        try:
            rules = await access_rules(plan)
        except Exception:
            await call("server_reconcile", {"rules": []})
            raise
        await call("server_reconcile", {"rules": rules})
        return True


def _loop_delay(active: bool) -> float:
    if active:
        return max(
            2, min(10, int(_get_system_value("WIREGUARD_SERVER_RECONCILE_SECONDS", 5)))
        )
    return max(10, int(_get_system_value("WIREGUARD_SERVER_IDLE_SECONDS", 60)))


async def _server_loop() -> None:
    while True:
        _wake.clear()
        active = True
        try:
            active = await reconcile()
        except Exception:
            _logger.warning(
                "Direct VPN reconciliation failed; service grants expire automatically"
            )
        try:
            await asyncio.wait_for(_wake.wait(), timeout=_loop_delay(active))
        except TimeoutError:
            pass


async def _ddns_loop() -> None:
    while True:
        try:
            await ddns.update()
        except Exception:
            _logger.warning("DDNS update is unavailable")
        await asyncio.sleep(max(60, int(_get_system_value("DDNS_CHECK_SECONDS", 300))))


async def start() -> None:
    from ...core.admin_state import household_surface_active

    if _tasks or _is_dev_host() or not household_surface_active():
        return
    _tasks.extend(
        [
            asyncio.create_task(_server_loop(), name="direct-vpn"),
            asyncio.create_task(_ddns_loop(), name="ddns"),
        ]
    )


async def stop() -> None:
    for task in _tasks:
        task.cancel()
    await asyncio.gather(*_tasks, return_exceptions=True)
    _tasks.clear()
