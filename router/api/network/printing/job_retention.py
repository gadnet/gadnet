from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from .job_status import PRINT_JOBS_KEY, print_job_key

_logger = get_module_logger(__name__)


async def sweep_expired(*, redis_client) -> tuple[int, int]:
    purged = 0
    errors = 0
    now = datetime.now(UTC)
    try:
        ids: set[bytes | str] = await redis_client.smembers(PRINT_JOBS_KEY) or set()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"printing:jobs SMEMBERS failed: {exc!r}")
        return (0, 1)

    for raw_id in ids:
        job_id = raw_id.decode() if isinstance(raw_id, bytes) else raw_id
        try:
            key = print_job_key(job_id)
            row = await redis_client.hgetall(key)
            if not row:
                await redis_client.srem(PRINT_JOBS_KEY, job_id)
                continue
            row_d = {
                (k.decode() if isinstance(k, bytes) else k): (
                    v.decode() if isinstance(v, bytes) else v
                )
                for k, v in row.items()
            }
            ttl_raw = row_d.get("ttl_expires_at")
            if not ttl_raw:
                continue
            try:
                ttl_at = datetime.fromisoformat(ttl_raw)
            except ValueError:
                ttl_at = datetime.min.replace(tzinfo=UTC)
            if ttl_at > now:
                continue

            encrypted_path = row_d.get("encrypted_path")
            if encrypted_path:
                try:
                    Path(encrypted_path).unlink(missing_ok=True)
                except OSError as exc:
                    _logger.warning(f"job body unlink failed for {job_id}: {exc!r}")
            await redis_client.delete(key)
            await redis_client.srem(PRINT_JOBS_KEY, job_id)
            purged += 1
            await audit_logger.log_event(
                "printing:job_expired_purged",
                details={
                    "job_id": job_id,
                    "owner_mac": row_d.get("owner_mac"),
                    "printer_mac": row_d.get("printer_mac"),
                    "ttl_expires_at": ttl_raw,
                    "encrypted_path": encrypted_path,
                },
                severity="INFO",
            )
        except Exception as exc:  # noqa: BLE001
            errors += 1
            _logger.warning(f"sweep error for job {job_id}: {exc!r}")
    return (purged, errors)


__all__ = ["sweep_expired"]
