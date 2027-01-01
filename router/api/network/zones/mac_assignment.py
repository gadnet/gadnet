from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from api.core.db_utils.constants import REDIS_SCAN_BATCH_SIZE
from api.core.exceptions import NetworkError

if TYPE_CHECKING:
    from .models import DeviceZoneAssignment


async def find_active_device_by_mac(
    device_mac: str,
) -> tuple[str | None, DeviceZoneAssignment | None]:
    from .manager import zone_manager

    device_service = zone_manager.device_service
    if device_service is None:
        return None, None
    return await device_service.find_active_device_by_mac(device_mac)


def _assignment_time(value: Any) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(value) if isinstance(value, str) else value
        return (
            timestamp if isinstance(timestamp, datetime) and timestamp.tzinfo else None
        )
    except ValueError:
        return None


def _active_mac_assignment(row: Any, normalized: str, now: datetime) -> bool:
    if not isinstance(row, dict) or (
        str(row.get("device_mac", "")).lower().replace("-", ":") != normalized
        or not row.get("is_active", True)
        or not row.get("zone_id")
        or row.get("certificate_serial")
        or row.get("assignment_type") == "certificate"
    ):
        return False
    expires = row.get("expires_at")
    deadline = _assignment_time(expires)
    return not expires or (deadline is not None and deadline > now)


async def active_mac_assignments(
    database: Any, mac: str, *, require_confirmed: bool = False
) -> list[dict[str, Any]]:
    normalized = mac.lower().replace("-", ":")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", normalized):
        return []
    compact = normalized.replace(":", "")
    key_mac = "".join(f"[{c}{c.upper()}]" if c.isalpha() else c for c in compact)
    result = []
    now = datetime.now(UTC)
    pattern = f"zone_assignment:{key_mac}_*"
    if require_confirmed:
        keys = await database.read_confirmed_keys(pattern, REDIS_SCAN_BATCH_SIZE)
        rows = await database.mget_confirmed_records(keys) if keys else []
    else:
        keys = await database.keys(pattern) or []
        rows = [await database.get(key) for key in keys]
    for row in rows:
        if _active_mac_assignment(row, normalized, now):
            result.append(row)
    return result


async def active_mac_assignment_zones(database: Any, macs: set[str]) -> dict[str, str]:
    wanted = {}
    for mac in macs:
        normalized = mac.lower().replace("-", ":")
        wanted[normalized.replace(":", "")] = normalized
    if not wanted:
        return {}

    keys = await database.smembers("index:zone_assignment")
    if not keys:
        keys = await database.keys("zone_assignment:*") or []
    candidates = {}
    for raw in keys:
        key = raw.decode(errors="replace") if isinstance(raw, bytes) else raw
        if not isinstance(key, str) or not key.startswith("zone_assignment:"):
            continue
        compact, _, zone = key.removeprefix("zone_assignment:").partition("_")
        mac = wanted.get(compact.lower())
        if mac and zone:
            candidates[key] = (mac, zone)

    latest: dict[str, tuple[datetime, str]] = {}
    now = datetime.now(UTC)
    oldest = datetime.min.replace(tzinfo=UTC)
    keys = list(candidates)
    for offset in range(0, len(keys), REDIS_SCAN_BATCH_SIZE):
        batch = keys[offset : offset + REDIS_SCAN_BATCH_SIZE]
        for key, row in zip(batch, await database.mget(batch), strict=True):
            mac, zone = candidates[key]
            if not _active_mac_assignment(row, mac, now) or row["zone_id"] != zone:
                continue
            candidate = (_assignment_time(row.get("assigned_at")) or oldest, zone)
            if mac not in latest or candidate > latest[mac]:
                latest[mac] = candidate
    return {mac: zone for mac, (_, zone) in latest.items()}


async def clear_discovery_isolation(database: Any, mac: str) -> None:
    from api.network.firewall import firewall_manager

    normalized = mac.lower().replace("-", ":")
    compact = normalized.replace(":", "")
    for key in await database.keys("firewall_rule:device_*_isolation_*") or []:
        row = await database.get(key)
        if not isinstance(row, dict):
            continue
        rule_id = str(row.get("rule_id") or "")
        if (
            str(row.get("source_mac", "")).lower().replace("-", ":") == normalized
            and rule_id.lower().startswith(f"device_{compact}_isolation_")
            and row.get("action") == "DROP"
            and row.get("created_by") == "auto-isolation"
        ):
            if not await firewall_manager.remove_rule_by_id(rule_id):
                raise NetworkError(
                    f"Could not remove discovery isolation rule {rule_id}"
                )
    for spelling in {mac, normalized, normalized.upper()}:
        key = f"device_discovered:{spelling}"
        marker = await database.get(key)
        if isinstance(marker, dict) and marker.get("isolated"):
            await database.delete(key)
