from __future__ import annotations

import ipaddress
import json
import secrets
import subprocess
import time
from collections import Counter
from typing import Any

from ...core.config import _get_system_value, resolve_wan_interface
from ..netfilter import nft
from ..wireguard import kernel as K
from ..wireguard.models import wg_key
from .firewall import (
    INTERFACE,
    NFT_DISPATCH,
    has_nft_dispatch,
    nft_rules,
)
from .models import AccessRule, ApplyRequest, ServerPlan, peer_name_key
from .server_state import PENDING_NAME, STATE_NAME, read_plan, read_state

HISTORY_NAME = "server-history.json"
RECENT_HANDSHAKE_SECONDS = 180


def read(name: str, default: Any) -> Any:
    return read_state(K.STATE, name, default)


def write(name: str, value: Any) -> None:
    K.atomic(K.STATE / name, json.dumps(value))


def load() -> ServerPlan:
    return ServerPlan(**read(STATE_NAME, {}))


def history(actor: str, action: str, nonce: str) -> None:
    entries = read(HISTORY_NAME, [])
    entries.append(
        {"actor": actor, "action": action, "id": nonce, "at": int(time.time())}
    )
    write(HISTORY_NAME, entries[-50:])


def _unlink(name: str) -> None:
    (K.STATE / name).unlink(missing_ok=True)


def _peer_key() -> str:
    path = K.STATE / "server.key"
    if not path.exists():
        K.atomic(path, wg_key(K.run("wg", "genkey").strip()) + "\n")
    return wg_key(path.read_text().strip())


def public_key() -> str:
    path = K.STATE / "server.key"
    if not path.exists():
        return ""
    return K.run("wg", "pubkey", stdin=path.read_text()).strip()


def check_network(plan: ServerPlan) -> None:
    if not plan.settings.address:
        return
    tunnel = ipaddress.IPv4Interface(plan.settings.address).network
    for link in json.loads(K.run("ip", "-j", "-4", "address", "show")):
        if link["ifname"] == INTERFACE:
            continue
        for entry in link.get("addr_info", []):
            if entry.get("family") == "inet" and tunnel.overlaps(
                ipaddress.IPv4Network(
                    f"{entry['local']}/{entry['prefixlen']}", strict=False
                )
            ):
                raise ValueError("Tunnel subnet overlaps an existing interface")


async def firewall(plan: ServerPlan, rules: list[AccessRule]) -> None:
    wan = resolve_wan_interface(use_cache=False)
    expires = int(time.time()) + max(
        15, min(60, int(_get_system_value("WIREGUARD_SERVER_GRANT_SECONDS", 30)))
    )
    from ...browser.remote_config import safe_target

    local_addresses = {
        entry["local"]
        for link in json.loads(K.run("ip", "-j", "-4", "address", "show"))
        for entry in link.get("addr_info", [])
        if entry.get("family") == "inet"
    }
    if any(not safe_target(rule.destination, local_addresses) for rule in rules):
        raise ValueError("A VPN service must be a private LAN device")
    for parent, _, _ in NFT_DISPATCH:
        if not has_nft_dispatch(parent, await nft.list_chain(parent)):
            raise RuntimeError("Restart the router to install direct VPN hooks")
    script = nft.NftScript()
    for chain, rows in nft_rules(plan, rules, wan, expires).items():
        script.add_chain(chain).flush_chain(chain)
        for row in rows:
            script.add_rule(chain, row)
    await nft.apply(script)


def tunnel(plan: ServerPlan) -> None:
    existing = K.run("ip", "link", "show", "dev", INTERFACE, check=False)
    owned = (K.STATE / "server-owned").exists()
    if existing and not owned:
        raise ValueError("The reserved VPN interface is already in use")
    if not plan.settings.enabled:
        if owned:
            K.run("ip", "link", "delete", "dev", INTERFACE, check=False)
            _unlink("server-owned")
        return
    if not existing:
        K.run("ip", "link", "add", "dev", INTERFACE, "type", "wireguard")
        K.atomic(K.STATE / "server-owned", "owned\n")
    content = f"[Interface]\nPrivateKey = {_peer_key()}\nListenPort = {plan.settings.listen_port}\n"
    for peer in plan.peers:
        content += (
            f"[Peer]\nPublicKey = {peer.public_key}\nAllowedIPs = {peer.address}/32\n"
        )
    K.atomic(K.STATE / "server-interface.conf", content)
    K.run("wg", "syncconf", INTERFACE, str(K.STATE / "server-interface.conf"))
    current = json.loads(K.run("ip", "-j", "-4", "address", "show", "dev", INTERFACE))
    addresses = [
        f"{a['local']}/{a['prefixlen']}"
        for link in current
        for a in link.get("addr_info", [])
        if a.get("family") == "inet"
    ]
    if addresses != [plan.settings.address]:
        K.run("ip", "-4", "address", "flush", "dev", INTERFACE)
        K.run("ip", "-4", "address", "add", plan.settings.address, "dev", INTERFACE)
    K.run("ip", "link", "set", "dev", INTERFACE, "mtu", str(plan.settings.mtu), "up")


async def apply(plan: ServerPlan, rules: list[AccessRule]) -> None:
    if plan.settings.enabled and K.load().config.enabled:
        raise ValueError(
            "Disable the outgoing WireGuard client before enabling the server"
        )
    check_network(plan)
    await firewall(ServerPlan(), [])
    tunnel(plan)
    await firewall(plan, rules)


async def rollback(pending: dict, *, action: str = "rolled_back") -> None:
    previous = ServerPlan(**pending["previous"])
    await apply(previous, [])
    write(STATE_NAME, previous.model_dump())
    history(pending["actor"], action, pending["nonce"])
    _unlink(PENDING_NAME)


def spawn_watchdog(nonce: str) -> None:
    subprocess.Popen(
        [
            "/bin/sh",
            "/opt/gadnet/scripts/network/wireguard-launch.sh",
            "--server-watch",
            nonce,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


async def stage(request: ApplyRequest) -> dict:
    if read(PENDING_NAME, None):
        raise ValueError("Confirm or undo the pending change first")
    previous = load()
    if not (K.STATE / STATE_NAME).exists():
        write(STATE_NAME, previous.model_dump())
    nonce = secrets.token_hex(16)
    pending = {
        "nonce": nonce,
        "actor": request.actor,
        "deadline": int(time.time())
        + max(
            30, min(300, int(_get_system_value("NETWORK_CHANGE_CONFIRM_SECONDS", 90)))
        ),
        "previous": previous.model_dump(),
    }
    write(PENDING_NAME, pending)
    try:
        await apply(request.plan, request.rules)
        write(STATE_NAME, request.plan.model_dump())
        history(request.actor, "awaiting_confirmation", nonce)
        spawn_watchdog(nonce)
    except Exception:
        await rollback(pending, action="apply_failed")
        raise
    return status()


def _operational(expected_key: str) -> bool:
    actual = K.run("wg", "show", INTERFACE, "public-key", check=False).strip()
    links = json.loads(
        K.run("ip", "-j", "link", "show", "dev", INTERFACE, check=False) or "[]"
    )
    return bool(
        actual
        and actual == expected_key
        and links
        and "UP" in links[0].get("flags", [])
    )


def observe() -> dict:
    plan = load()
    return {
        "enabled": plan.settings.enabled,
        "operational": plan.settings.enabled and _operational(public_key()),
        "pending": read(PENDING_NAME, None) is not None,
    }


def _read_handshakes(*, check: bool) -> dict[str, int]:
    handshakes = {}
    for row in K.run(
        "wg", "show", INTERFACE, "latest-handshakes", check=check
    ).splitlines():
        key, timestamp = row.split()
        handshakes[key] = int(timestamp)
    return handshakes


def observe_handshakes(target: str | None) -> dict:
    plan = load()
    peers = plan.peers
    if target is not None:
        peers = [
            peer for peer in peers if peer_name_key(peer.name) == peer_name_key(target)
        ]
        if len(peers) != 1:
            return {"state": "ambiguous" if peers else "unknown_client"}
    if not plan.settings.enabled:
        return {"state": "disabled"}
    if not _operational(public_key()):
        return {"state": "unavailable"}

    handshakes = _read_handshakes(check=True)
    observed_at = int(time.time())
    counts: Counter[str] = Counter()
    for peer in peers:
        timestamp = handshakes.get(peer.public_key)
        age = None
        if timestamp is None:
            state = "not_loaded"
        elif timestamp == 0:
            state = "never"
        elif 0 < timestamp <= observed_at:
            age = observed_at - timestamp
            state = "recent" if age < RECENT_HANDSHAKE_SECONDS else "older"
        else:
            state = "unavailable"
        if target is not None:
            return {
                "client": peer.name,
                "state": state,
                "last_handshake_age_seconds": age,
            }
        counts[state] += 1
    return {"state": "observed", "client_count": len(peers), "counts": dict(counts)}


def status() -> dict:
    plan = load()
    pending = read(PENDING_NAME, None)
    result = {
        "plan": plan.model_dump(),
        "pending": (
            {key: pending[key] for key in ("nonce", "actor", "deadline")}
            if pending
            else None
        ),
        "history": read(HISTORY_NAME, []),
        "public_key": public_key(),
        "operational": False,
        "handshakes": {},
        "server_time": int(time.time()),
    }
    if plan.settings.enabled:
        result["operational"] = _operational(result["public_key"])
        result["handshakes"] = _read_handshakes(check=False)
    return result


async def execute(operation: str, payload: dict) -> dict:
    if operation == "server_observe":
        return observe()
    if operation == "server_read_handshakes":
        target = payload.get("target")
        if target is not None and (
            not isinstance(target, str) or not 1 <= len(target.strip()) <= 64
        ):
            raise ValueError("Invalid VPN client name")
        return observe_handshakes(target)
    if operation == "server_read_plan":
        return read_plan(K.STATE)
    pending = read(PENDING_NAME, None)
    if operation == "server_maintain":
        if not pending:
            return {"outcome": "idle"}
        if time.time() < pending["deadline"]:
            return {"outcome": "pending"}
        await rollback(pending)
        return {"outcome": "rolled_back"}
    if pending and (operation == "server_boot" or time.time() >= pending["deadline"]):
        await rollback(pending)
    if operation == "server_apply":
        return await stage(ApplyRequest(**payload))
    if operation in ("server_revoke", "server_disable"):
        pending = read(PENDING_NAME, None)
        if pending and operation == "server_disable":
            raise ValueError("Confirm or undo the pending change first")
        plan = load()
        actor = ApplyRequest(plan=plan, actor=payload["actor"]).actor
        removed_key = ""
        if operation == "server_revoke":
            peer = next((p for p in plan.peers if p.id == payload.get("id")), None)
            if peer is None:
                raise ValueError("Unknown VPN client")
            removed_key = peer.public_key
            if pending:
                previous = ServerPlan(**pending["previous"])
                previous.peers = [
                    p for p in previous.peers if p.public_key != removed_key
                ]
                pending["previous"] = previous.model_dump()
                write(PENDING_NAME, pending)
            plan.peers = [p for p in plan.peers if p.id != peer.id]
        else:
            from .models import ServerSettings

            settings = ServerSettings(**payload["settings"])
            if settings.enabled:
                raise ValueError("Withdrawal cannot enable a server")
            if not settings.address:
                settings.address = plan.settings.address
            if not settings.endpoint:
                settings.endpoint = plan.settings.endpoint
            plan.settings = settings
        plan = ServerPlan(**plan.model_dump())
        write(STATE_NAME, plan.model_dump())
        if operation == "server_revoke":
            if (K.STATE / "server-owned").exists():
                K.run("wg", "set", INTERFACE, "peer", removed_key, "remove")
        else:
            tunnel(plan)
        await apply(plan, [])
        history(
            actor,
            "revoked" if operation == "server_revoke" else "disabled",
            secrets.token_hex(16),
        )
        return status()
    if operation in ("server_confirm", "server_undo"):
        pending = read(PENDING_NAME, None)
        if (
            not pending
            or not secrets.compare_digest(
                str(payload.get("nonce", "")), pending["nonce"]
            )
            or payload.get("actor") != pending["actor"]
        ):
            raise ValueError("The pending change no longer matches")
        if operation == "server_undo":
            await rollback(pending)
        else:
            history(pending["actor"], "confirmed", pending["nonce"])
            _unlink(PENDING_NAME)
    elif operation == "server_reconcile":
        rules = [AccessRule(**row) for row in payload.get("rules", [])]
        await firewall(load(), rules)
    elif operation == "server_boot":
        await apply(load(), [])
    elif operation == "server_create_key":
        key = wg_key(K.run("wg", "genkey").strip())
        return {
            "private_key": key,
            "public_key": wg_key(K.run("wg", "pubkey", stdin=key + "\n").strip()),
        }
    elif operation not in (
        "server_get",
        "server_confirm",
        "server_undo",
    ):
        raise ValueError("Unknown direct VPN operation")
    return status()
