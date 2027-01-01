from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel

if TYPE_CHECKING:
    from .reachability import NoteCode
    from .zones.services.dhcp_service import DHCPService


class DHCPDNSCheck(BaseModel):

    scope: Literal["host_file_current_lease_and_local_dns"] = (
        "host_file_current_lease_and_local_dns"
    )
    host_entry: Literal["present", "missing", "unknown", "not_applicable"] = "unknown"
    lease: Literal["matches_zone", "outside_zone", "absent", "unknown"] = "unknown"
    lease_ip: str | None = None
    lease_after_configuration: bool | None = None
    local_dns: Literal["responds", "unavailable", "unknown"] = "unknown"


def host_entry_status(
    path: Path, mac: str, zone: str, *, expected_ipv4: str | None = None
) -> Literal["present", "missing", "unknown"]:
    try:
        content = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "missing"
    except (OSError, UnicodeError):
        return "unknown"
    for raw in content.splitlines():
        line = raw.strip().lower()
        if line.startswith("#"):
            continue
        fields = [field.strip() for field in line.split(",")]
        if len(fields) >= 2 and fields[:2] == [f"set:zone_{zone}", mac]:
            if expected_ipv4 is None or fields[2:3] == [expected_ipv4]:
                return "present"
    return "missing"


@dataclass(frozen=True)
class CurrentDHCPLease:
    ip: str
    expiry: int | None


def _lease_expiry(raw: str) -> int:
    expiry = int(raw)
    if expiry < 0:
        raise ValueError("Invalid DHCP lease expiry")
    return expiry


def leased_ipv4_addresses(raw: str, now: float) -> set[int]:
    addresses = set()
    for line in raw.splitlines():
        fields = line.split()
        if not fields or fields[0] == "duid":
            continue
        if len(fields) < 3:
            raise ValueError("Incomplete DHCP lease record")
        address = ipaddress.ip_address(fields[2])
        if isinstance(address, ipaddress.IPv4Address):
            expiry = _lease_expiry(fields[0])
            if expiry == 0 or expiry > now:
                addresses.add(int(address))
    return addresses


async def read_leased_ipv4_addresses(path: str) -> set[int]:
    from ..infrastructure.system.privileged import priv_read_async

    raw = (await priv_read_async(path, timeout=1)).decode("utf-8")
    return leased_ipv4_addresses(raw, time.time())


def current_lease(raw: str, mac: str, now: float) -> CurrentDHCPLease | None:
    addresses: dict[str, set[int]] = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) < 3 or fields[1].lower() != mac:
            continue
        expiry = _lease_expiry(fields[0])
        address = str(ipaddress.IPv4Address(fields[2]))
        if expiry == 0 or expiry > now:
            addresses.setdefault(address, set()).add(expiry)
    if len(addresses) > 1:
        raise ValueError("Ambiguous DHCP lease evidence")
    if not addresses:
        return None
    ip, expiries = next(iter(addresses.items()))
    return CurrentDHCPLease(ip, next(iter(expiries)) if len(expiries) == 1 else None)


def current_lease_ip(raw: str, mac: str, now: float) -> str | None:
    lease = current_lease(raw, mac, now)
    return lease.ip if lease is not None else None


async def read_current_lease(path: str, mac: str) -> CurrentDHCPLease | None:
    from ..infrastructure.system.privileged import priv_read_async

    raw = (await priv_read_async(path, timeout=1)).decode("utf-8")
    return current_lease(raw, mac, time.time())


def observed_after_configuration(
    info: object, lease: object, ip: str, zone: str
) -> bool | None:
    if not isinstance(info, dict) or not isinstance(lease, dict):
        return None
    application = info.get("zone_application")
    if (
        not isinstance(application, dict)
        or application.get("state") != "configured"
        or application.get("desired_zone") != zone
        or info.get("zone") != zone
        or lease.get("ip_address") != ip
    ):
        return None
    try:
        applied = datetime.fromisoformat(
            application["updated_at"].replace("Z", "+00:00")
        )
        observed = datetime.fromisoformat(lease["last_seen"].replace("Z", "+00:00"))
        if applied.tzinfo is None or observed.tzinfo is None:
            return None
        if max(applied, observed) > datetime.now(UTC):
            return None
        if observed == applied:
            return None
        return observed > applied
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


async def _collect_lease_evidence(
    result: DHCPDNSCheck, service: DHCPService, mac: str, zone: str
) -> None:
    from ..core.database import db
    from ..core.database_keys import DatabaseKeys
    from .zones.manager import zone_manager

    try:
        lease_entry = await read_current_lease(service.DHCP_LEASE_FILE, mac)
        ip = lease_entry.ip if lease_entry else None
        result.lease_ip = ip
        if ip:
            applied_zone = await zone_manager.get_zone_for_ip(ip)
            if applied_zone is not None:
                result.lease = (
                    "matches_zone" if applied_zone == zone else "outside_zone"
                )
            info, lease = await db.mget_primary(
                [DatabaseKeys.device_info_key(mac), DatabaseKeys.dhcp_lease_key(mac)]
            )
            result.lease_after_configuration = observed_after_configuration(
                info, lease, ip, zone
            )
        else:
            result.lease = "absent"
    except Exception:  # noqa: BLE001
        pass


async def check_device_dhcp_dns(
    mac: str, zone: str | None, *, enforced: bool
) -> DHCPDNSCheck:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS
    from ..core.database import db
    from .services.topology_detector import NetworkTopology
    from .zones.models import canonical_zone_id
    from .zones.services.dhcp_service import DHCPService

    result = DHCPDNSCheck()
    if not enforced or zone == "infrastructure":
        result.host_entry = "not_applicable"
        return result
    if IS_DEVELOPMENT or IS_WINDOWS:
        return result
    if zone:
        zone = canonical_zone_id(zone)
    mac = mac.strip().lower().replace("-", ":")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        return result
    if not zone or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", zone):
        return result
    service = DHCPService()
    try:
        async with asyncio.timeout(3):
            try:
                topology = await db.get("system:network_topology")
            except Exception:  # noqa: BLE001
                topology = None
            if (
                isinstance(topology, dict)
                and topology.get("mode") == NetworkTopology.FLAT_NETWORK.value
            ):
                result.host_entry = await asyncio.to_thread(
                    host_entry_status,
                    Path(service.DHCP_HOSTS_DIR) / f"{zone}.conf",
                    mac,
                    zone,
                )
            elif (
                isinstance(topology, dict)
                and topology.get("mode") == NetworkTopology.VLAN_MANAGED.value
            ):
                result.host_entry = "not_applicable"
            await _collect_lease_evidence(result, service, mac, zone)
            try:
                responds = await asyncio.to_thread(service._dnsmasq_dns_responds)
                result.local_dns = "responds" if responds else "unavailable"
            except OSError:
                result.local_dns = "unavailable"
    except Exception:  # noqa: BLE001
        pass
    return result


def dhcp_dns_notes(check: DHCPDNSCheck) -> list[NoteCode]:
    host_notes: dict[str, NoteCode] = {
        "present": "dhcp_host_entry_present",
        "missing": "dhcp_host_entry_missing",
        "unknown": "dhcp_host_entry_unknown",
    }
    lease_notes: dict[str, NoteCode] = {
        "matches_zone": "dhcp_lease_matches_zone",
        "outside_zone": "dhcp_lease_outside_zone",
        "absent": "dhcp_lease_absent",
        "unknown": "dhcp_lease_unknown",
    }
    dns_notes: dict[str, NoteCode] = {
        "responds": "local_dns_responds",
        "unavailable": "local_dns_unavailable",
        "unknown": "local_dns_unknown",
    }
    notes: list[NoteCode] = []
    if host_note := host_notes.get(check.host_entry):
        notes.append(host_note)
    notes.extend((lease_notes[check.lease], dns_notes[check.local_dns]))
    if check.lease == "matches_zone":
        if check.lease_after_configuration is True:
            notes.append("dhcp_lease_after_configuration")
        elif check.lease_after_configuration is False:
            notes.append("dhcp_lease_before_configuration")
    return notes
