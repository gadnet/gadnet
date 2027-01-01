from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_read_cache: dict[str, tuple[float, list[LeaseEntry] | None]] = {}

_denied_paths: set[str] = set()

_FALLBACK_LEASE_FILES: tuple[str, ...] = (
    "/var/lib/dhcp/dhcpd.leases",
    "/var/lib/dhcp/dhcpd-gadnet-setup.leases",
)


LEASE_EVENT_STAMP = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[0-9]{1,12}\.[0-9]{2}$"
)


def has_newer_lease_event(event_stamp: str | None, *rows: Any) -> bool:
    if event_stamp is None or not LEASE_EVENT_STAMP.fullmatch(event_stamp):
        return False
    boot_id, _, uptime = event_stamp.partition(":")
    stamp = int(uptime.replace(".", ""))
    for row in rows:
        observed = row.get("event_stamp") if isinstance(row, dict) else None
        if isinstance(observed, str) and LEASE_EVENT_STAMP.fullmatch(observed):
            observed_boot, _, observed_uptime = observed.partition(":")
            if (
                observed_boot == boot_id
                and int(observed_uptime.replace(".", "")) > stamp
            ):
                return True
    return False


def lease_release_key(mac_address: str, ip_address: str) -> str:
    return f"dhcp_lease_released:{mac_address}:{ip_address}"


def lease_indexes_match(forward: Any, reverse: Any, mac: str, ip: str) -> bool:
    return (
        isinstance(forward, dict)
        and forward.get("ip_address") == ip
        and isinstance(reverse, dict)
        and str(reverse.get("mac_address", "")).lower() == mac
    )


def lease_file_candidates() -> tuple[str, ...]:
    try:
        from ...core.config import get_config

        configured = tuple(get_config().network.DHCP_LEASE_FILES)
    except Exception as e:
        _logger.debug(f"lease_lookup: config unavailable ({e}); using fallback paths")
        return _FALLBACK_LEASE_FILES
    return configured or _FALLBACK_LEASE_FILES


@dataclass(frozen=True)
class LeaseEntry:
    mac: str
    ip: str
    hostname: str | None
    client_id: str | None


def parse_leases(raw: str) -> list[LeaseEntry]:
    out: list[LeaseEntry] = []
    for line in raw.strip().splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        hostname = parts[3] if len(parts) >= 4 and parts[3] != "*" else None
        client_id = parts[4] if len(parts) >= 5 and parts[4] != "*" else None
        out.append(
            LeaseEntry(
                mac=parts[1].lower(),
                ip=parts[2],
                hostname=hostname,
                client_id=client_id,
            )
        )
    return out


async def read_lease_file(
    path: str, *, max_age: float = 0.0
) -> list[LeaseEntry] | None:
    from ...infrastructure.system.privileged import (
        PrivilegedOperationError,
        priv_read_async,
    )

    if path in _denied_paths:
        return None

    if max_age > 0.0:
        cached = _read_cache.get(path)
        if cached is not None and (time.monotonic() - cached[0]) < max_age:
            return cached[1]

    result: list[LeaseEntry] | None
    try:
        raw = await priv_read_async(path)
    except FileNotFoundError:
        result = None
    except PrivilegedOperationError as exc:
        detail = exc.stderr.strip()
        if (
            exc.returncode == 1
            and detail.startswith(f"gadnet-priv: validate_path: '{path}' (canonical '")
            and detail.endswith("') not in allowed directories")
        ):
            _denied_paths.add(path)
            _logger.warning(
                f"lease_lookup: {path} is not on the gadnet-priv read allowlist "
                "(scripts/security/gadnet-priv.sh) - skipping this path for the "
                "life of the process"
            )
        else:
            _logger.debug(f"lease_lookup: cannot read {path}: {exc}")
        result = None
    except Exception as e:
        _logger.debug(f"lease_lookup: cannot read {path}: {e}")
        result = None
    else:
        try:
            result = parse_leases(raw.decode("utf-8", errors="replace"))
        except Exception as e:
            _logger.debug(f"lease_lookup: cannot parse {path}: {e}")
            result = None

    if max_age > 0.0:
        _read_cache[path] = (time.monotonic(), result)
    return result


def clear_lease_cache() -> None:
    _read_cache.clear()
    _denied_paths.clear()


async def resolve_mac_from_ip(client_ip: str) -> str | None:
    if not client_ip or client_ip in ("unknown", "127.0.0.1", "::1"):
        return None

    probed: list[str] = []
    missing: list[str] = []
    for path in lease_file_candidates():
        entries = await read_lease_file(path)
        if entries is None:
            missing.append(path)
            continue
        probed.append(path)
        for entry in entries:
            if entry.ip == client_ip:
                return entry.mac

    _logger.info(
        f"lease_lookup: no lease for {client_ip} "
        f"(read: {probed or 'none'}; unreadable: {missing or 'none'})"
    )
    return None


async def resolve_ips_for_mac(mac: str) -> list[str]:
    mac_lc = mac.lower().strip()
    if not mac_lc:
        return []

    ips: list[str] = []
    for path in lease_file_candidates():
        entries = await read_lease_file(path)
        if entries is None:
            continue
        for entry in entries:
            if entry.mac == mac_lc and entry.ip not in ips:
                ips.append(entry.ip)
    return ips
