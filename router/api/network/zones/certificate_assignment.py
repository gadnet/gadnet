from datetime import UTC, datetime
from typing import Any

from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

_CERT_PREFIX = "zone_assignment:cert:"
_BATCH_SIZE = 100


def _valid_assignment(data: Any, serial: str) -> dict[str, Any] | None:
    if not isinstance(data, dict) or data.get("is_active") is not True:
        return None
    data = dict(data)
    if data.get("certificate_serial", serial) != serial:
        return None
    if data.get("application_state") not in (None, "configured", "not_requested"):
        return None
    zone = data.get("zone_id")
    if not isinstance(zone, str) or not zone.strip():
        return None
    expiry = data.get("expires_at")
    if expiry is not None:
        try:
            deadline = (
                datetime.fromisoformat(expiry) if isinstance(expiry, str) else expiry
            )
            if not isinstance(deadline, datetime) or deadline.utcoffset() is None:
                return None
            if deadline <= datetime.now(UTC):
                return None
        except (TypeError, ValueError, OverflowError):
            return None
    return data


async def active_certificate_assignment(
    database: Any, serial: str
) -> dict[str, Any] | None:
    if not isinstance(serial, str) or not serial:
        return None
    async with security_lock(IPS_MUTATION_LOCK_KEY):
        key = f"{_CERT_PREFIX}{serial}"
        data = _valid_assignment(await database.get(key), serial)
        if data is None or await database.confirm_durable_value(key, data) is not True:
            return None
        return data


async def active_zone_certificate_assignments(
    database: Any, assignment_keys: list[str], zone_id: str
) -> list[dict[str, Any]]:
    candidates = [key for key in assignment_keys if key.startswith(_CERT_PREFIX)]
    result: list[dict[str, Any]] = []
    for offset in range(0, len(candidates), _BATCH_SIZE):
        keys = candidates[offset : offset + _BATCH_SIZE]
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            for key, row in zip(keys, await database.mget(keys)):
                serial = key.removeprefix(_CERT_PREFIX)
                if (
                    not serial
                    or not isinstance(row, dict)
                    or row.get("zone_id") != zone_id
                ):
                    continue
                data = _valid_assignment(row, serial)
                if (
                    data is not None
                    and await database.confirm_durable_value(key, data) is True
                ):
                    result.append(data)
    return result
