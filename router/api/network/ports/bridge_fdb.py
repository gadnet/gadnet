from __future__ import annotations

import os
import struct

_FDB_ENTRY = struct.Struct("<6sBBIBBH")


def _arp_mac(ip: str, proc_arp: str = "/proc/net/arp") -> str | None:
    try:
        with open(proc_arp, encoding="utf-8") as fh:
            next(fh, None)
            for line in fh:
                cols = line.split()
                if len(cols) >= 4 and cols[0] == ip and cols[3] != "00:00:00:00:00:00":
                    return cols[3].lower()
    except OSError:
        return None
    return None


def _port_numbers(bridge: str, sysfs_root: str) -> dict[int, str]:
    brif = os.path.join(sysfs_root, "class", "net", bridge, "brif")
    out: dict[int, str] = {}
    try:
        names = os.listdir(brif)
    except OSError:
        return out
    for name in names:
        try:
            with open(os.path.join(brif, name, "port_no"), encoding="utf-8") as fh:
                out[int(fh.read().strip(), 0)] = name
        except (OSError, ValueError):
            continue
    return out


def learned_ports(bridge: str, sysfs_root: str = "/sys") -> dict[str, str] | None:
    path = os.path.join(sysfs_root, "class", "net", bridge, "brforward")
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    numbers = _port_numbers(bridge, sysfs_root)
    out: dict[str, str] = {}
    for offset in range(0, len(raw) - _FDB_ENTRY.size + 1, _FDB_ENTRY.size):
        addr, port_no, is_local, _age, port_hi, _pad, _unused = _FDB_ENTRY.unpack_from(
            raw, offset
        )
        port = numbers.get((port_hi << 8) | port_no)
        if not is_local and port:
            out[addr.hex(":")] = port
    return out


def port_of_mac(bridge: str, mac: str, sysfs_root: str = "/sys") -> str | None:
    return (learned_ports(bridge, sysfs_root) or {}).get(mac.lower())


def neigh_mac(output: str, ip: str) -> str | None:
    for line in output.splitlines():
        cols = line.split()
        if not cols or cols[0].lower() != ip.lower() or "lladdr" not in cols:
            continue
        at = cols.index("lladdr") + 1
        if at < len(cols) and cols[at] != "00:00:00:00:00:00":
            return cols[at].lower()
    return None


def port_of_client(
    bridge: str,
    client_ip: str | None,
    *,
    sysfs_root: str = "/sys",
    proc_arp: str = "/proc/net/arp",
) -> str | None:
    if not client_ip:
        return None
    mac = _arp_mac(client_ip, proc_arp)
    return port_of_mac(bridge, mac, sysfs_root) if mac else None
