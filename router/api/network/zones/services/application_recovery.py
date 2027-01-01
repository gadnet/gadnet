import time
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ....auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from ....core.database import db
from ....core.database_keys import DatabaseKeys
from ....core.exceptions import NetworkError
from ....infrastructure.logging.logger_factory import get_module_logger
from .. import operation_ownership

if TYPE_CHECKING:
    from .device_service import DeviceService

PREFIX = "zone_application_pending:"
CURRENT_PREFIX = "zone_application_current:"
MAX_ATTEMPTS = 5
GRACE_SECONDS = 180


def job_key(mac: str, operation_id: str) -> str:
    return PREFIX + DatabaseKeys.normalize_mac_for_key(mac) + ":" + operation_id


def current_key(mac: str) -> str:
    return CURRENT_PREFIX + DatabaseKeys.normalize_mac_for_key(mac)


async def _notify(record: dict[str, Any]) -> None:
    try:
        from api.admin.routes.websocket import notify_device_change

        public = dict(record)
        public.pop("operation_id", None)
        public.pop("assignment_revision", None)
        await notify_device_change("zone_change_progress", record["mac"], public)
    except Exception as exc:
        get_module_logger(__name__).debug("Zone recovery notification failed: %s", exc)


async def enqueue(assignment, old_zone_ids: list[str], *, database=None) -> None:
    database = database if database is not None else db
    operation_id = uuid.uuid4().hex
    stored = await database.set(
        job_key(assignment.device_mac, operation_id),
        {
            "id": operation_id,
            "mac": assignment.device_mac,
            "zone_id": assignment.zone_id,
            "device_name": assignment.device_name,
            "assigned_by": assignment.assigned_by,
            "assigned_at": assignment.assigned_at.isoformat(),
            "assignment_key": f"zone_assignment:{assignment.assignment_id}",
            "old_zone_ids": old_zone_ids,
            "attempts": 0,
            "next_attempt_at": time.time() + GRACE_SECONDS,
        },
    )
    if (
        stored is not True
        or await database.set(current_key(assignment.device_mac), operation_id)
        is not True
    ):
        raise NetworkError("Could not persist zone application intent")


async def complete(mac: str, operation_id: str, *, database=None) -> None:
    database = database if database is not None else db
    await database.delete(job_key(mac, operation_id))


async def start_attempt(
    mac: str,
    zone_id: str,
    skip_lease_release: bool,
    *,
    database=None,
    operation_id=None,
    record_lease_policy=True,
):
    database = database if database is not None else db
    operation_id = operation_id or await database.get(current_key(mac))
    if not isinstance(operation_id, str):
        return None
    key = job_key(mac, operation_id)
    job = await database.get(key)
    if not isinstance(job, dict) or job.get("zone_id") != zone_id:
        return None
    job = dict(job)
    job["attempts"] = int(job.get("attempts", 0)) + 1
    job["next_attempt_at"] = time.time() + max(
        GRACE_SECONDS, min(3600, 60 * 2 ** min(job["attempts"], 6))
    )
    if record_lease_policy:
        job["skip_lease_release"] = skip_lease_release
    if await database.set(key, job) is not True:
        raise NetworkError("Could not persist zone application attempt")
    return job["id"]


def _valid_job(key: str, job: Any) -> bool:
    if not isinstance(job, dict) or any(
        not isinstance(job.get(field), str)
        for field in (
            "id",
            "mac",
            "zone_id",
            "assignment_key",
            "assigned_at",
            "assigned_by",
            "device_name",
        )
    ):
        return False
    try:
        int(job.get("attempts", 0))
        float(job.get("next_attempt_at", 0))
        return key == job_key(job["mac"], job["id"])
    except (ValueError, TypeError):
        return False


def _same_assignment_time(left: Any, right: Any) -> bool:
    try:
        first = left if isinstance(left, datetime) else datetime.fromisoformat(left)
        second = right if isinstance(right, datetime) else datetime.fromisoformat(right)
    except (TypeError, ValueError):
        return False
    return first.tzinfo is not None and second.tzinfo is not None and first == second


def _matches_assignment(
    job: dict[str, Any], canonical: Any, *, active: bool = True
) -> bool:
    if not isinstance(canonical, dict):
        return False
    return (
        canonical.get("zone_id") == job["zone_id"]
        and canonical.get("device_mac") == job["mac"]
        and canonical.get("assigned_by") == job["assigned_by"]
        and (not active or canonical.get("is_active", True) is True)
        and _same_assignment_time(canonical.get("assigned_at"), job["assigned_at"])
    )


def _assignment_expired(canonical: dict[str, Any]) -> bool:
    expires = canonical.get("expires_at")
    if not expires:
        return False
    try:
        return datetime.fromisoformat(str(expires)) <= datetime.now(UTC)
    except (ValueError, TypeError):
        return True


async def _completed_intent_state(mac: str, revision: str, *, database=None) -> str:
    database = database if database is not None else db
    info = await database.get(DatabaseKeys.device_info_key(mac))
    outcome = info.get("zone_application") if isinstance(info, dict) else None
    if (
        not isinstance(outcome, dict)
        or outcome.get("operation_id") != revision
        or outcome.get("state") != "configured"
        or any(
            not isinstance(outcome.get(field), str)
            for field in (
                "desired_zone",
                "assignment_key",
                "assigned_by",
                "assigned_at",
            )
        )
    ):
        return "unknown"
    compact = mac.strip().lower().replace(":", "").replace("-", "")
    if (
        outcome["assignment_key"]
        != f"zone_assignment:{compact}_{outcome['desired_zone']}"
    ):
        return "unknown"
    latest = {**outcome, "mac": mac, "zone_id": outcome["desired_zone"]}
    canonical = await database.get(outcome["assignment_key"])
    return (
        "superseded"
        if _matches_assignment(latest, canonical, active=False)
        else "unknown"
    )


async def _latest_intent_state(job: dict[str, Any], *, database=None) -> str:
    database = database if database is not None else db
    revision = await database.get(current_key(job["mac"]))
    if revision == job["id"]:
        return "current"
    if not isinstance(revision, str):
        return "unknown"
    key = job_key(job["mac"], revision)
    latest = await database.get(key)
    if latest is None:
        return await _completed_intent_state(job["mac"], revision, database=database)
    if not _valid_job(key, latest) or latest["mac"] != job["mac"]:
        return "unknown"
    canonical = await database.get(latest["assignment_key"])
    if _matches_assignment(latest, canonical, active=False):
        return "superseded"
    if canonical is None or _matches_assignment(job, canonical):
        return "current"
    return "unknown"


async def _publish_outcome(
    mac: str,
    zone: str,
    stage: str,
    owner: str,
    error: Exception | str | None = None,
    *,
    revision: str,
) -> None:
    record = {
        "device_id": mac,
        "mac": mac,
        "zone_id": zone,
        "stage": stage,
        "updated_at": datetime.now(UTC).isoformat(),
        "operation_id": owner,
        "assignment_revision": revision,
    }
    if error is not None:
        record["error"] = str(error)
    if await operation_ownership.owned_action(
        db, mac, owner, record=record, ttl=GRACE_SECONDS
    ):
        await _notify(record)


async def _record_failure(
    service: "DeviceService",
    key: str,
    job: dict[str, Any],
    owner: str,
    error: Exception,
) -> None:
    await operation_ownership.require_claim(db, job["mac"], owner)
    current = await db.get(key)
    canonical = await db.get(job["assignment_key"])
    if (
        not isinstance(current, dict)
        or current.get("id") != job["id"]
        or not _matches_assignment(job, canonical)
        or await _latest_intent_state(job) != "current"
    ):
        return
    if current.get("attempts") == job.get("attempts"):
        await start_attempt(
            job["mac"],
            job["zone_id"],
            False,
            operation_id=job["id"],
            record_lease_policy=False,
        )
    await service._record_zone_application(
        job["mac"], job["zone_id"], "failed", str(error), operation_id=job["id"]
    )
    await _publish_outcome(
        job["mac"], job["zone_id"], "failed", owner, error, revision=job["id"]
    )


async def _run_attempt(
    service: "DeviceService",
    key: str,
    job: dict[str, Any],
    canonical: dict[str, Any],
    owner: str,
) -> None:
    from ..bridge_zone import check_zone_allowed

    mac = job["mac"]
    try:
        await check_zone_allowed(mac, job["zone_id"])
        await operation_ownership.require_claim(db, mac, owner)
        if (
            await db.get(job["assignment_key"]) != canonical
            or await _latest_intent_state(job) != "current"
        ):
            return
        lease = await db.get(DatabaseKeys.dhcp_lease_key(mac))
        await service.apply_zone_network_effects(
            device_mac=mac,
            device_name=job["device_name"],
            zone_id=job["zone_id"],
            assigned_by=job["assigned_by"],
            _operation_id=job["id"],
            old_zone_ids=job.get("old_zone_ids", []),
            skip_lease_release=(
                job.get("skip_lease_release", job["zone_id"] == "admin")
                or not isinstance(lease, dict)
            ),
        )
        await operation_ownership.require_claim(db, mac, owner)
        if (
            not _matches_assignment(job, await db.get(job["assignment_key"]))
            or await _latest_intent_state(job) != "current"
        ):
            return
        await complete(mac, job["id"])
        await _publish_outcome(mac, job["zone_id"], "done", owner, revision=job["id"])
    except Exception as exc:
        service._logger.warning("Zone recovery failed for %s: %s", mac, exc)
        await _record_failure(service, key, job, owner, exc)


async def _recover_job_locked(
    service: "DeviceService", key: str, job: dict[str, Any], owner: str
) -> int:
    mac = job["mac"]
    await operation_ownership.require_claim(db, mac, owner)
    canonical = await db.get(job["assignment_key"])
    if not _matches_assignment(job, canonical) or _assignment_expired(canonical):
        await complete(mac, job["id"])
        return 0
    latest = await _latest_intent_state(job)
    if latest == "superseded":
        await complete(mac, job["id"])
        return 0
    if latest != "current":
        return 0
    if int(job.get("attempts", 0)) >= MAX_ATTEMPTS:
        info = await db.get(DatabaseKeys.device_info_key(mac)) or {}
        outcome = info.get("zone_application") or {}
        if not outcome.get("retry_exhausted") or outcome.get("state") != "failed":
            await operation_ownership.require_claim(db, mac, owner)
            error = "Automatic retry limit reached; reapply the zone after fixing the error."
            await service._record_zone_application(
                mac, job["zone_id"], "failed", error, operation_id=job["id"]
            )
            await _publish_outcome(
                mac, job["zone_id"], "failed", owner, error, revision=job["id"]
            )
        return 0
    await _run_attempt(service, key, job, canonical, owner)
    return 1


async def _recover_job(
    service: "DeviceService", key: str, job: dict[str, Any]
) -> int | None:
    owner = ""
    claimed = False
    try:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            if await db.get(key) != job:
                return 0
            owner = uuid.uuid4().hex
            claimed = (
                await db.set_nx(
                    operation_ownership.claim_key(job["mac"]),
                    {"operation_id": owner, "zone_id": job["zone_id"]},
                    expire=GRACE_SECONDS,
                )
                is True
            )
            if not claimed:
                return 0
            return await _recover_job_locked(service, key, job, owner)
    except Exception as exc:
        service._logger.warning("Zone recovery deferred: %s", exc)
        return None
    finally:
        if claimed:
            try:
                await operation_ownership.owned_action(db, job["mac"], owner)
            except Exception as exc:
                service._logger.warning(
                    "Zone recovery claim cleanup unconfirmed: %s", exc
                )


async def recover(service: "DeviceService") -> None:
    cursor = 0
    visited = 0
    while True:
        cursor, keys = await db.scan(cursor, match=PREFIX + "*", count=100)
        for key in keys:
            job = await db.get(key)
            if (
                not _valid_job(key, job)
                or float(job.get("next_attempt_at", 0)) > time.time()
            ):
                continue
            consumed = await _recover_job(service, key, job)
            if consumed is None:
                return
            visited += consumed
            if visited >= 10:
                return
        if cursor == 0:
            return
