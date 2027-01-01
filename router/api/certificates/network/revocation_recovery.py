import time

from api.core.database import db
from api.infrastructure.logging.logger_factory import get_module_logger

PREFIX = "cert_revocation_pending:"


async def retire_assignment(serial: str, *, database=None) -> None:
    database = database if database is not None else db
    key = f"zone_assignment:cert:{serial}"
    assignment = await database.get(key)
    if isinstance(assignment, dict):
        assignment = dict(assignment)
        assignment["is_active"] = False
        assignment["application_state"] = "revoked"
        if await database.set(key, assignment) is not True:
            raise RuntimeError("Could not retire revoked certificate assignment")


async def recover_revocations() -> None:
    from .ip_binding import cert_ip_binding_manager

    cursor = 0
    attempted = 0
    while True:
        cursor, keys = await db.scan(cursor, match=PREFIX + "*", count=100)
        for key in keys:
            job = await db.get(key)
            if not isinstance(job, dict) or not isinstance(job.get("marker"), dict):
                continue
            try:
                next_attempt = float(job.get("next_attempt_at", 0))
                attempts = int(job.get("attempts", 0))
            except (ValueError, TypeError):
                continue
            if next_attempt > time.time():
                continue
            attempted += 1
            if attempted > 10:
                return
            job = dict(job)
            job["attempts"] = attempts + 1
            job["next_attempt_at"] = time.time() + min(3600, 60 * 2 ** min(attempts, 6))
            try:
                if await db.set(key, job) is not True:
                    continue
                deadline = job.get("deny_expires_at")
                ttl = max(1, int(float(deadline) - time.time())) if deadline else None
                serial = str(job["serial"])
                if (
                    await db.set(f"cert_revoked:{serial}", job["marker"], expire=ttl)
                    is not True
                ):
                    raise RuntimeError("Could not publish certificate deny marker")
                await retire_assignment(serial)
                binding = await cert_ip_binding_manager.get_binding(
                    serial, identifier_type="cert", strict=True
                )
                if (
                    binding is not None
                    and await cert_ip_binding_manager.unbind(serial) is not True
                ):
                    raise RuntimeError("Firewall binding cleanup is incomplete")
                if await db.delete_durable(key) is not True:
                    raise RuntimeError("Revocation retry cleanup was not confirmed")
            except Exception as exc:
                try:
                    if await db.set(key, job) is not True:
                        raise RuntimeError("Revocation retry state was not confirmed")
                except Exception as queue_exc:
                    get_module_logger(__name__).error(
                        "Could not restore revocation retry for %s: %s",
                        job.get("serial"),
                        type(queue_exc).__name__,
                    )
                get_module_logger(__name__).error(
                    "Revocation teardown pending for %s: %s", job.get("serial"), exc
                )
        if cursor == 0:
            return
