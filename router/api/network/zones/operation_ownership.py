import json
from typing import Any

from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

_OWNED_ACTION = """
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local ok, claim = pcall(cjson.decode, raw)
if not ok or type(claim) ~= 'table' or claim.operation_id ~= ARGV[1] then
    return 0
end
if ARGV[2] == 'delete' then return redis.call('DEL', KEYS[1]) end
redis.call('SET', KEYS[2], ARGV[3], 'EX', ARGV[4])
return 1
"""


_READ_OPERATION = """
return {redis.call('GET', KEYS[1]) or 'null', redis.call('GET', KEYS[2]) or 'null'}
"""


def claim_key(device_id: str) -> str:
    return f"zone_change_inflight:{device_id}"


async def require_claim(database: Any, device_id: str, owner: str) -> None:
    claim = await database.get(claim_key(device_id))
    if not owner or not isinstance(claim, dict) or claim.get("operation_id") != owner:
        raise RuntimeError("Zone change superseded")


async def owned_action(
    database: Any,
    device_id: str,
    owner: str,
    *,
    record: dict[str, Any] | None = None,
    ttl: int = 180,
) -> bool:
    if not isinstance(owner, str) or not owner:
        return False
    result = await database.execute_lua(
        _OWNED_ACTION,
        [claim_key(device_id), f"zone_change_status:{device_id}"],
        [owner, "delete" if record is None else "status", json.dumps(record), str(ttl)],
    )
    return type(result) is int and result == 1


async def require_assignment(
    database: Any, mac: str, zone: str, actor: str, assigned_at: str
) -> None:
    from .services.application_recovery import _matches_assignment, current_key, job_key

    compact = mac.strip().lower().replace(":", "").replace("-", "")
    assignment_key = f"zone_assignment:{compact}_{zone}"
    assignment = await database.get(assignment_key)
    expected = {
        "mac": mac,
        "zone_id": zone,
        "assigned_by": actor,
        "assigned_at": assigned_at,
    }
    if not _matches_assignment(expected, assignment):
        raise RuntimeError("Zone assignment superseded")

    revision = await database.get(current_key(mac))
    if not isinstance(revision, str) or not revision:
        raise RuntimeError("Zone operation revision unavailable")
    intent = await database.get(job_key(mac, revision))
    expected.update(id=revision, assignment_key=assignment_key)
    if not isinstance(intent, dict) or any(
        intent.get(field) != value for field, value in expected.items()
    ):
        raise RuntimeError("Zone assignment superseded")


async def read_operation_snapshot(database: Any, device_id: str) -> tuple[Any, Any]:
    raw = await database.execute_lua(
        _READ_OPERATION,
        [claim_key(device_id), f"zone_change_status:{device_id}"],
        [],
    )
    if not isinstance(raw, (list, tuple)) or len(raw) != 2:
        raise RuntimeError("Zone operation state unconfirmed")
    return json.loads(raw[0]), json.loads(raw[1])


async def read_existing_operation(
    database: Any, device_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    claim, status = await read_operation_snapshot(database, device_id)
    if not isinstance(claim, dict):
        raise RuntimeError("Zone operation claim unconfirmed")
    owner = claim.get("operation_id") or claim.get("recovery_id")
    if not isinstance(owner, str) or not owner:
        raise RuntimeError("Zone operation owner unconfirmed")
    if (
        not isinstance(status, dict)
        or status.get("operation_id") != owner
        or not isinstance(status.get("stage"), str)
        or not status.get("stage")
    ):
        status = {}
    return claim, status


async def retire_ips_metadata(
    database: Any, mac: str, actor: str, revision: str | None
) -> None:
    from .services.application_recovery import current_key, job_key

    async with security_lock(IPS_MUTATION_LOCK_KEY):
        norm = mac.strip().replace("-", ":").lower()
        key = f"ips_isolation:{norm}"
        if await database.get(key) is None:
            return
        if not revision or not actor or actor == "ips_enforcer":
            raise RuntimeError("Manual isolation revision unavailable")
        if await database.get(current_key(norm)) != revision:
            raise RuntimeError("Manual isolation superseded")
        job = await database.get(job_key(norm, revision))
        if not isinstance(job, dict) or not isinstance(job.get("assigned_at"), str):
            raise RuntimeError("Manual isolation intent unavailable")
        await require_assignment(database, norm, "isolation", actor, job["assigned_at"])
        if (
            await database.delete(key) is not True
            and await database.get(key) is not None
        ):
            raise RuntimeError("IPS isolation record deletion unconfirmed")


async def is_current_assignment(database: Any, mac: str, identity: Any) -> bool:
    from .services.application_recovery import (
        _assignment_expired,
        _latest_intent_state,
        _matches_assignment,
    )

    if not isinstance(identity, dict) or any(
        not isinstance(identity.get(field), str) or not identity[field]
        for field in ("id", "zone_id", "assigned_by", "assigned_at", "assignment_key")
    ):
        return False
    if identity.get("mac", mac) != mac:
        return False
    compact = mac.strip().lower().replace(":", "").replace("-", "")
    if identity["assignment_key"] != f"zone_assignment:{compact}_{identity['zone_id']}":
        return False
    job = {**identity, "mac": mac}
    canonical = await database.get(identity["assignment_key"])
    return (
        _matches_assignment(job, canonical)
        and not _assignment_expired(canonical)
        and await _latest_intent_state(job, database=database) == "current"
    )
