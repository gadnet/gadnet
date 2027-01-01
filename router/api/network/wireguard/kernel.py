from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from ..netfilter import nft
from .firewall import (
    BYPASS,
    INTERFACE,
    MARK,
    native_hook_rules,
    nft_rules,
)
from .models import KernelPlan, WireGuardConfig

STATE = Path("/etc/gadnet/wireguard")
TABLE = "470"
PRIORITY = "10470"
VPN_PRIORITY = "10471"
BOOT_CHAIN = "G_WG_BOOT_OUTPUT"
RECENT_HANDSHAKE_SECONDS = 180
DHCP_PRIORITY = "10465"
BYPASS_PRIORITY = "10466"
LOCAL_MAIN_PRIORITY = "10468"
LOCAL_VPN_PRIORITY = "10469"
PRIORITIES = (
    DHCP_PRIORITY,
    BYPASS_PRIORITY,
    LOCAL_MAIN_PRIORITY,
    LOCAL_VPN_PRIORITY,
    PRIORITY,
    VPN_PRIORITY,
)


def run(*args: str, stdin: str | None = None, check: bool = True) -> str:
    try:
        result = subprocess.run(
            list(args),
            input=stdin,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except FileNotFoundError:
        if not check:
            return ""
        raise RuntimeError("Required WireGuard tool is not installed") from None
    if check and result.returncode:
        raise RuntimeError(f"WireGuard operation failed: {args[0]}")
    return result.stdout if not result.returncode else ""


def atomic(path: Path, value: str) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".wg-", dir=STATE)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            directory = os.open(STATE, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load() -> KernelPlan:
    path = STATE / "policy.json"
    if not path.exists():
        return KernelPlan(config=WireGuardConfig())
    return KernelPlan.model_validate_json(path.read_text(encoding="utf-8"))


def bridges() -> list[str]:
    uplinks = set()
    for family in ("-4", "-6"):
        for route in json.loads(run("ip", "-j", family, "route", "show", "default")):
            if route.get("dev"):
                uplinks.add(route["dev"])
    return sorted(
        item["ifname"]
        for item in json.loads(run("ip", "-j", "link", "show", "type", "bridge"))
        if item["ifname"] not in uplinks
    )


async def barrier(plan: KernelPlan, *, quarantine: bool = False) -> None:
    interfaces = bridges()
    if (
        plan.config.enabled
        and native_hook_rules(await nft.list_table(terse=True)) is None
    ):
        raise RuntimeError("Restart the router to install WireGuard firewall hooks")
    script = nft.NftScript()
    for chain, rules in nft_rules(plan, interfaces, quarantine=quarantine).items():
        script.add_chain(chain).flush_chain(chain)
        for rule in rules:
            script.add_rule(chain, rule)
    await nft.apply(script)


def routing_rules() -> tuple:
    return (
        (
            DHCP_PRIORITY,
            ["iif", "lo", "ipproto", "udp", "sport", "68", "dport", "67"],
            ["lookup", "main"],
        ),
        (BYPASS_PRIORITY, ["fwmark", BYPASS], ["lookup", "main"]),
        (
            LOCAL_MAIN_PRIORITY,
            ["iif", "lo"],
            ["lookup", "main", "suppress_prefixlength", "0"],
        ),
        (LOCAL_VPN_PRIORITY, ["iif", "lo"], ["lookup", TABLE]),
        (PRIORITY, ["fwmark", MARK], ["lookup", "main", "suppress_prefixlength", "0"]),
        (VPN_PRIORITY, ["fwmark", MARK], ["lookup", TABLE]),
    )


def rule_matches(rule: dict, selector: list[str], arguments: list[str]) -> bool:
    if str(rule.get("table")) != arguments[1]:
        return False
    for key, value in zip(selector[::2], selector[1::2]):
        actual = rule.get(key)
        if key == "fwmark":
            if (
                actual is None
                or int(str(actual), 0) != int(value, 0)
                or int(str(rule.get("fwmask", "0xffffffff")), 0) != 0xFFFFFFFF
            ):
                return False
        elif str(actual) != value:
            return False
        if (
            key in {"sport", "dport"}
            and int(str(rule.get(key + "_mask", "0xffff")), 0) != 0xFFFF
        ):
            return False
    if "suppress_prefixlength" in arguments and rule.get("suppress_prefixlen") != 0:
        return False
    allowed = {"priority", "table", "protocol", *selector[::2]}
    if "suppress_prefixlength" in arguments:
        allowed.add("suppress_prefixlen")
    if "fwmark" in selector:
        allowed.add("fwmask")
    allowed.update(key + "_mask" for key in selector[::2] if key in {"sport", "dport"})
    return all(
        key in allowed or (key in {"src", "dst"} and value == "all")
        for key, value in rule.items()
    )


def routes() -> None:
    rules = json.loads(run("ip", "-j", "-4", "rule", "show"))
    for priority, selector, arguments in routing_rules():
        existing = [r for r in rules if str(r.get("priority")) == priority]
        if existing:
            matches = len(existing) == 1 and rule_matches(
                existing[0], selector, arguments
            )
            if not matches:
                raise RuntimeError("WireGuard routing priority is already in use")
        else:
            run(
                "ip",
                "-4",
                "rule",
                "add",
                "priority",
                priority,
                *selector,
                *arguments,
            )
    run(
        "ip",
        "-4",
        "route",
        "replace",
        "blackhole",
        "default",
        "table",
        TABLE,
        "metric",
        "32767",
    )


def preflight() -> None:
    rules = json.loads(run("ip", "-j", "-4", "rule", "show"))
    if any(str(rule.get("priority")) in PRIORITIES for rule in rules):
        raise RuntimeError("Reserved WireGuard rule priorities are already in use")
    if run("ip", "link", "show", "dev", INTERFACE, check=False):
        raise RuntimeError("Reserved WireGuard interface is already in use")
    if json.loads(
        run("ip", "-j", "-4", "route", "show", "table", TABLE, check=False) or "[]"
    ):
        raise RuntimeError("Reserved WireGuard routing table is already in use")


def tunnel(config: WireGuardConfig) -> None:
    if config.private_key is None:
        raise ValueError("A private key is required")
    if not run("ip", "link", "show", "dev", INTERFACE, check=False):
        run("ip", "link", "add", "dev", INTERFACE, "type", "wireguard")
    content = (
        "[Interface]\nPrivateKey = "
        + config.private_key.get_secret_value()
        + "\n"
        + f"FwMark = {BYPASS}\n[Peer]\nPublicKey = {config.peer_public_key}\n"
        + (
            f"PresharedKey = {config.preshared_key.get_secret_value()}\n"
            if config.preshared_key
            else ""
        )
        + f"AllowedIPs = 0.0.0.0/0\nEndpoint = {config.endpoint_ip}:{config.endpoint_port}\n"
        + f"PersistentKeepalive = {config.keepalive}\n"
    )
    atomic(STATE / "interface.conf", content)
    run("wg", "setconf", INTERFACE, str(STATE / "interface.conf"))
    run("ip", "-4", "address", "flush", "dev", INTERFACE)
    run("ip", "-4", "address", "add", config.address, "dev", INTERFACE)
    run("ip", "link", "set", "dev", INTERFACE, "mtu", str(config.mtu), "up")
    Path(f"/proc/sys/net/ipv4/conf/{INTERFACE}/rp_filter").write_text("2")
    run(
        "ip",
        "-4",
        "route",
        "replace",
        "default",
        "dev",
        INTERFACE,
        "table",
        TABLE,
        "metric",
        "10",
    )


async def release_boot_guard() -> None:
    tables = json.loads(run("nft", "-j", "list", "tables"))["nftables"]
    if any(
        item.get("table", {}).get("family") == "inet"
        and item.get("table", {}).get("name") == "gadnet_wg_boot"
        for item in tables
    ):
        await nft.apply(nft.NftScript().flush_chain(BOOT_CHAIN, table="gadnet_wg_boot"))


def verify_protection(plan: KernelPlan) -> None:
    from .health import inspect_health

    health = inspect_health(plan, run, bridges, routing_rules())
    if not all(
        health.get(key)
        for key in ("firewall_verified", "routing_verified", "tunnel_verified")
    ):
        raise RuntimeError(
            "WireGuard protection could not be verified; boot OUTPUT guard retained"
        )


def _client_handshake(
    config: WireGuardConfig, *, tunnel_verified: bool
) -> tuple[str, int | None, int | None]:
    if not config.enabled:
        return "disabled", None, None
    if not tunnel_verified:
        return "unavailable", None, None
    try:
        peer, raw_timestamp = run("wg", "show", INTERFACE, "latest-handshakes").split()
        timestamp = int(raw_timestamp)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "unavailable", None, None
    now = int(time.time())
    if peer != config.peer_public_key or not 0 <= timestamp <= now:
        return "unavailable", None, None
    if timestamp == 0:
        return "never", None, None
    age = now - timestamp
    return ("recent" if age < RECENT_HANDSHAKE_SECONDS else "older"), timestamp, age


def public(plan: KernelPlan) -> dict[str, Any]:
    from .health import inspect_health

    health = (
        inspect_health(plan, run, bridges, routing_rules())
        if plan.config.enabled
        else {}
    )
    handshake_state, latest, age = _client_handshake(
        plan.config, tunnel_verified=health.get("tunnel_verified", False)
    )
    return {
        "config": plan.config.public(),
        "protected_devices": plan.macs,
        "status": {
            "state": (
                "disabled"
                if not plan.config.enabled
                else (
                    "degraded"
                    if not all(health.values())
                    else (
                        "connected"
                        if handshake_state == "recent"
                        else "waiting_for_handshake"
                    )
                )
            ),
            "last_handshake": latest,
            "handshake_state": handshake_state,
            "last_handshake_age_seconds": age,
            "kill_switch": health.get("firewall_verified", False),
            "ipv6": (
                ("blocked" if health.get("firewall_verified") else "unverified")
                if plan.config.enabled
                else "unchanged"
            ),
            "router_traffic_via_vpn": bool(health) and all(health.values()),
            **health,
        },
    }


def observe_client() -> dict[str, Any]:
    status = public(load())["status"]
    return {
        key: status[key]
        for key in ("state", "handshake_state", "last_handshake_age_seconds")
        if key in status
    }


def observe_tunnels() -> dict[str, Any]:
    from ..remote_access.kernel import observe as observe_server

    observations: dict[str, Any] = {}
    try:
        observations["server"] = observe_server()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        pass
    try:
        observations["client"] = observe_client()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        pass
    return observations


async def execute(operation: str, payload: dict[str, Any]) -> dict[str, Any]:
    if operation == "observe_client":
        if payload:
            raise ValueError("WireGuard observation accepts no parameters")
        return observe_client()
    if operation == "observe_tunnels":
        if payload:
            raise ValueError("WireGuard observation accepts no parameters")
        return observe_tunnels()
    try:
        previous = load()
    except Exception:
        if operation == "boot":
            await barrier(
                KernelPlan(config=WireGuardConfig(enabled=True, scope="all")),
                quarantine=True,
            )
        raise
    if operation == "get":
        return public(previous)
    if operation == "apply":
        incoming = dict(payload["config"])
        clear_psk = WireGuardConfig(**incoming).clear_preshared_key
        for key in ("private_key", "preshared_key"):
            if incoming.get(key) is None:
                old = getattr(previous.config, key)
                incoming[key] = old.get_secret_value() if old else None
        if clear_psk:
            incoming["preshared_key"] = None
        current = KernelPlan(config=WireGuardConfig(**incoming), macs=payload["macs"])
    elif operation == "reconcile":
        current = KernelPlan(
            config=previous.config,
            macs=sorted(set(previous.macs) | set(payload["macs"])),
        )
    elif operation == "boot":
        current = previous
    else:
        raise ValueError("Unknown WireGuard operation")
    current.config.ready()
    if current.config.enabled and operation == "apply":
        from ..remote_access.kernel import load as load_server

        if load_server().settings.enabled:
            raise ValueError(
                "Disable the direct VPN server before enabling the outgoing tunnel"
            )
    if current.config.enabled:
        if not previous.config.enabled:
            preflight()
        await barrier(current, quarantine=operation != "reconcile")
        atomic(STATE / "policy.json", json.dumps(current.stored()))
        routes()
        if operation != "reconcile" or not run(
            "ip", "link", "show", "dev", INTERFACE, check=False
        ):
            tunnel(current.config)
        await barrier(current)
        verify_protection(current)
        await release_boot_guard()
    else:
        if previous.config.enabled:
            run("ip", "link", "delete", "dev", INTERFACE, check=False)
            for priority in PRIORITIES:
                run("ip", "-4", "rule", "del", "priority", priority, check=False)
            run("ip", "-4", "route", "flush", "table", TABLE, check=False)
        await barrier(current)
        atomic(STATE / "policy.json", json.dumps(current.stored()))
        await release_boot_guard()
    return public(current)
