#!/usr/bin/env python3

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import uuid
from pathlib import Path

STATE = Path("/etc/gadnet/ipv6-ce")
ROLES = Path("/etc/gadnet/network-interfaces.conf")


def prefix_snapshot(interfaces: list[dict]) -> list[dict]:
    candidates = {}
    for interface in interfaces:
        for address in interface.get("addr_info", []):
            ip = ipaddress.IPv6Address(address["local"])
            flags = set(address.get("flags", []))
            valid = address.get("valid_life_time", 0)
            preferred = address.get("preferred_life_time", 0)
            valid = 0xFFFFFFFF if valid == "forever" else int(valid)
            preferred = 0xFFFFFFFF if preferred == "forever" else int(preferred)
            if "deprecated" in flags or address.get("deprecated"):
                preferred = 0
            if (
                (ip.is_global or ip in ipaddress.IPv6Network("fc00::/7"))
                and not ip.is_multicast
                and address["prefixlen"] == 64
                and valid > 0
                and not flags.intersection({"tentative", "dadfailed"})
                and not address.get("tentative")
                and not address.get("dadfailed")
                and int(ip) & ((1 << 64) - 1) == 1
            ):
                prefix = str(ipaddress.IPv6Network((ip, 64), strict=False))
                candidates[prefix] = {
                    "prefix": prefix,
                    "valid": valid,
                    "preferred": min(preferred, valid),
                }
    return [candidates[p] for p in sorted(candidates)]


def withdrawal_packet(
    prefixes: list[str], router_lifetime: int, routes: list[dict] | None = None
) -> bytes:
    packet = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0x40, router_lifetime, 0, 0)
    for prefix in prefixes:
        network = ipaddress.IPv6Network(prefix, strict=True)
        if network.prefixlen != 64:
            raise ValueError("Invalid withdrawal prefix")
        packet += struct.pack(
            "!BBBBIII16s", 3, 4, 64, 0xC0, 0, 0, 0, network.network_address.packed
        )
    for lease in routes or []:
        network = ipaddress.IPv6Network(lease["prefix"], strict=True)
        if lease.get("preferred", 1) == 0:
            packet += struct.pack(
                "!BBBBIII16s",
                3,
                4,
                64,
                0xC0,
                int(lease["valid"]),
                0,
                0,
                network.network_address.packed,
            )
        packet += struct.pack(
            "!BBBBI8s",
            24,
            2,
            64,
            0,
            int(lease["valid"]),
            network.network_address.packed[:8],
        )
    return packet


def advertisement_batches(prefixes: list[str], routes: list[dict]) -> list[tuple]:
    batches = []
    withdrawn, advertised, size = [], [], 16
    for kind, entries in ((0, prefixes), (1, routes)):
        for entry in entries:
            width = 32 if kind == 0 else (48 if entry.get("preferred", 1) == 0 else 16)
            if size + width > 1240:
                batches.append((withdrawn, advertised))
                withdrawn, advertised, size = [], [], 16
            (withdrawn if kind == 0 else advertised).append(entry)
            size += width
    if withdrawn or advertised:
        batches.append((withdrawn, advertised))
    return batches


def advertise_withdrawals(
    bridge: str,
    prefixes: list[str],
    router_lifetime: int,
    routes: list[dict] | None = None,
    sequence: int = 0,
) -> None:
    if not prefixes and not routes:
        return
    index = socket.if_nametoindex(bridge)
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
        sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, bridge.encode() + b"\0"
        )
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        batches = advertisement_batches(prefixes, routes or [])
        withdrawn, advertised = batches[sequence % len(batches)]
        sock.sendto(
            withdrawal_packet(withdrawn, router_lifetime, advertised),
            ("ff02::1", 0, 0, index),
        )


def reconcile_history(
    current: dict[str, list[dict]], history: dict, now: int
) -> tuple[dict, dict[str, list[str]]]:
    updated = {}
    stale = {}
    for bridge in set(history) | set(current):
        alive = {
            p: expiry
            for p, expiry in history.get(bridge, {}).items()
            if expiry + 7200 > now
        }
        for lease in current.get(bridge, []):
            expiry = now + lease["valid"]
            old = alive.get(lease["prefix"])
            alive[lease["prefix"]] = (
                old if old is not None and abs(old - expiry) <= 5 else expiry
            )
        active = {lease["prefix"] for lease in current.get(bridge, [])}
        stale[bridge] = sorted(set(alive) - active)
        if alive:
            updated[bridge] = alive
    return updated, stale


def configuration(payload: dict, wan: str, duid: str) -> str:
    if payload.get("wan") != wan or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", wan
    ):
        raise ValueError("WAN does not match the root-owned role file")
    zones = payload.get("zones")
    if not isinstance(zones, dict) or not 1 <= len(zones) <= 64:
        raise ValueError("Invalid downstream interface count")
    used = set()
    for name, slot in zones.items():
        if (
            not re.fullmatch(r"br-[A-Za-z0-9_.-]{1,12}", name)
            or name == wan
            or type(slot) is not int
            or not 0 <= slot <= 65535
            or slot in used
        ):
            raise ValueError("Invalid or duplicate downstream interface/SLA ID")
        used.add(slot)
    if not re.fullmatch(r"00:04(?::[0-9a-f]{2}){16}", duid):
        raise ValueError("Invalid DUID-UUID")
    lines = [
        "# Generated by the root-owned GADNET IPv6 CE helper",
        "duid " + duid,
        "noipv4",
        "noipv4ll",
        "noipv6rs",
        "nodhcp6",
        "script /bin/true",
        "allowinterfaces " + " ".join([wan, *sorted(zones)]),
        "interface " + wan,
        "  ipv6rs",
        "  dhcp6",
        "  ia_na 1",
        "  option dhcp6_name_servers",
        "  option dhcp6_domain_search",
        "  ia_pd 1 "
        + " ".join(f"{name}/{slot}/64/1" for name, slot in sorted(zones.items())),
    ]
    return "\n".join(lines) + "\n"


def role_wan() -> str:
    values = {}
    for line in ROLES.read_text().splitlines():
        match = re.fullmatch(
            r"(WAN_IFACE|WAN_L3_IFACE)=[\"\']?([A-Za-z0-9_.-]+)[\"\']?", line.strip()
        )
        if match:
            values[match[1]] = match[2]
    return values.get("WAN_L3_IFACE") or values.get("WAN_IFACE", "")


def stale_routes(stale: dict[str, list[str]]) -> None:
    existing = json.loads(
        subprocess.check_output(
            ["/sbin/ip", "-j", "-6", "route", "show", "proto", "242"], timeout=5
        )
    )
    desired = {
        (bridge, prefix)
        for bridge, prefixes in stale.items()
        if (Path("/sys/class/net") / bridge).exists()
        for prefix in prefixes
    }
    managed = {
        (row["dev"], row["dst"])
        for row in existing
        if row.get("metric") == 42760
        and row.get("dev", "").startswith("br-")
        and "dst" in row
    }
    for bridge, prefix in sorted(managed - desired):
        subprocess.run(
            [
                "/sbin/ip",
                "-6",
                "route",
                "del",
                prefix,
                "dev",
                bridge,
                "proto",
                "242",
                "metric",
                "42760",
            ],
            check=True,
            timeout=5,
        )
    for bridge, prefix in sorted(desired - managed):
        subprocess.run(
            [
                "/sbin/ip",
                "-6",
                "route",
                "replace",
                prefix,
                "dev",
                bridge,
                "proto",
                "242",
                "metric",
                "42760",
            ],
            check=True,
            timeout=5,
        )


def validate_link_mtu(
    wan: str, zones: dict, root: Path = Path("/sys/class/net")
) -> None:
    for name in (wan, *zones):
        mtu = int((root / name / "mtu").read_text().strip())
        if mtu < 1280:
            raise ValueError(f"IPv6 requires MTU of at least 1280 on {name}; got {mtu}")


def main() -> None:
    payload = json.loads(sys.stdin.buffer.read(65537))
    if len(json.dumps(payload)) > 65536 or not isinstance(payload, dict):
        raise ValueError("Invalid CE input")
    if payload == {"enabled": False}:
        subprocess.run(
            ["/sbin/rc-service", "gadnet-ipv6-ce", "stop"],
            check=False,
            stdout=subprocess.DEVNULL,
            timeout=20,
        )
        stale_routes({})
        print("{}")
        return
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE, 0o700)
    duid_path = STATE / "duid"
    if not duid_path.exists():
        duid_path.write_text(
            "00:04:" + ":".join(f"{b:02x}" for b in uuid.uuid4().bytes)
        )
        duid_path.chmod(0o600)
    wan = role_wan()
    config = configuration(payload, wan, duid_path.read_text().strip())
    validate_link_mtu(wan, payload["zones"])
    for bridge in payload["zones"]:
        if not (Path("/sys/class/net") / bridge / "bridge").is_dir():
            raise ValueError("Downstream is not an existing bridge")
        (Path("/proc/sys/net/ipv6/conf") / bridge / "accept_ra").write_text("0")
    target = STATE / "dhcpcd.conf"
    changed = not target.exists() or target.read_text() != config
    if changed:
        temporary = STATE / "dhcpcd.conf.new"
        temporary.write_text(config)
        temporary.chmod(0o600)
        temporary.replace(target)
    command = "restart" if changed else "start"
    subprocess.run(
        ["/sbin/rc-service", "gadnet-ipv6-ce", command],
        check=True,
        stdout=subprocess.DEVNULL,
        timeout=20,
    )
    result = {}
    link_locals = {}
    for bridge in payload["zones"]:
        raw = subprocess.check_output(
            ["/sbin/ip", "-j", "-6", "addr", "show", "dev", bridge], timeout=5
        )
        addresses = json.loads(raw)
        result[bridge] = prefix_snapshot(addresses)
        for interface in addresses:
            for address in interface.get("addr_info", []):
                ip = ipaddress.IPv6Address(address["local"])
                if (
                    ip.is_link_local
                    and not address.get("tentative")
                    and not address.get("dadfailed")
                ):
                    link_locals[bridge] = str(ip)
    routes = json.loads(
        subprocess.check_output(
            ["/sbin/ip", "-j", "-6", "route", "show", "default", "dev", payload["wan"]],
            timeout=5,
        )
    )
    has_route = bool(routes)
    history_path = STATE / "prefix-history.json"
    history = json.loads(history_path.read_text()) if history_path.exists() else {}
    updated, stale = reconcile_history(result, history, int(time.time()))
    stale_routes(stale)
    ra_times = Path("/run/gadnet-ipv6-ce-ra.json")
    last_sent = json.loads(ra_times.read_text()) if ra_times.exists() else {}
    changed_ra = False
    now = time.time()
    for bridge, removed in stale.items():
        if not (Path("/sys/class/net") / bridge).exists():
            continue
        current = result.get(bridge, [])
        previous_ra = last_sent.get(bridge, {})
        if not isinstance(previous_ra, dict):
            previous_ra = {"at": previous_ra, "sequence": 0}
        signature = [[p["prefix"], p["preferred"] == 0] for p in current]
        interval = 3 if removed or previous_ra.get("prefixes") != signature else 30
        if now - previous_ra.get("at", 0) < interval:
            continue
        remaining = max((lease["valid"] for lease in current), default=0)
        lifetime = min(1800, remaining) if has_route and remaining >= 3 else 0
        sequence = previous_ra.get("sequence", 0)
        advertise_withdrawals(bridge, removed, lifetime, current, sequence)
        last_sent[bridge] = {"at": now, "sequence": sequence + 1, "prefixes": signature}
        changed_ra = True
    if changed_ra:
        temporary = Path("/run/gadnet-ipv6-ce-ra.json.new")
        temporary.write_text(json.dumps(last_sent))
        temporary.chmod(0o600)
        temporary.replace(ra_times)
    if updated != history:
        temporary = STATE / "prefix-history.json.new"
        temporary.write_text(json.dumps(updated, sort_keys=True))
        temporary.chmod(0o600)
        temporary.replace(history_path)
    neighbors = json.loads(
        subprocess.check_output(["/sbin/ip", "-j", "-6", "neigh", "show"], timeout=5)
    )
    print(
        json.dumps(
            {
                "prefixes": result,
                "default_route": has_route,
                "neighbors": neighbors,
                "link_locals": link_locals,
            }
        )
    )


if __name__ == "__main__":
    import fcntl

    with open("/run/gadnet-ipv6-ce.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        main()
