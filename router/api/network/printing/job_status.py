from collections import Counter
from datetime import UTC, datetime
from typing import NamedTuple, get_args

from .models import PrintJobState

PRINT_JOBS_KEY = "printing:jobs"
JOB_STATUS_LOOKUP_LIMIT = 256
_SCAN_BATCH = 32
_MAX_SCAN_PAGES = 16
_STATES = frozenset(get_args(PrintJobState))
_FIELDS = ("printer_mac", "created_at", "state", "ttl_expires_at")


def print_job_key(job_id: str) -> str:
    return f"printing:job:{job_id}"


class RecordedPrintJob(NamedTuple):
    created_at: datetime
    state: str


class PrinterJobSummary(NamedTuple):
    latest: RecordedPrintJob | None
    complete: bool


class PrintJobInventory(NamedTuple):
    latest: RecordedPrintJob | None
    counts: dict[str, int]
    complete: bool


def _text(value: bytes | str | None) -> str | None:
    return value.decode("utf-8") if isinstance(value, bytes) else value


def _job_result(
    row: list[bytes | str | None], mac: str | None, now: datetime
) -> tuple[RecordedPrintJob | None, bool]:
    printer_mac, recorded_at, state, expiry = map(_text, row)
    if not any((printer_mac, recorded_at, state, expiry)):
        return None, True
    if mac is not None and (
        not printer_mac or printer_mac.lower().replace("-", ":") != mac
    ):
        return None, True
    if state is None or state not in _STATES or not recorded_at:
        return None, False
    try:
        start = datetime.fromisoformat(recorded_at)
        if start.tzinfo is None or start > now:
            return None, False
        if expiry:
            deadline = datetime.fromisoformat(expiry)
            if deadline.tzinfo is None:
                return None, False
            if deadline <= now:
                return None, True
        return RecordedPrintJob(start.astimezone(UTC), state), True
    except (ValueError, OverflowError):
        return None, False


async def read_latest_printer_job(mac: str) -> PrinterJobSummary | None:
    inventory = await read_print_job_inventory(mac)
    if inventory is None:
        return None
    return PrinterJobSummary(inventory.latest, inventory.complete)


async def read_print_job_inventory(mac: str | None = None) -> PrintJobInventory | None:
    from ...core.database import get_db

    db = get_db()
    if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
        return None
    client = db.redis_backend.client
    now = datetime.now(UTC)
    latest: RecordedPrintJob | None = None
    counts: Counter[str] = Counter()
    complete = True
    cursor = 0
    seen: set[str] = set()
    for _ in range(_MAX_SCAN_PAGES):
        cursor, entries = await client.sscan(PRINT_JOBS_KEY, cursor, count=_SCAN_BATCH)
        unique = dict.fromkeys(_text(entry) for entry in entries)
        remaining = JOB_STATUS_LOOKUP_LIMIT - len(seen)
        keys = [entry for entry in unique if entry and entry not in seen]
        complete = complete and len(keys) <= remaining
        keys = keys[:remaining]
        if keys:
            seen.update(keys)
            async with client.pipeline(transaction=False) as batch:
                for job_id in keys:
                    batch.hmget(print_job_key(job_id), _FIELDS)
                rows = await batch.execute()
            for _, row in zip(keys, rows, strict=True):
                job, usable = _job_result(row, mac, now)
                complete = complete and usable
                if job is not None:
                    counts[job.state] += 1
                    if latest is None or job.created_at > latest.created_at:
                        latest = job
        if cursor == 0:
            return PrintJobInventory(latest, dict(counts), complete)
        if len(seen) == JOB_STATUS_LOOKUP_LIMIT:
            break
    return PrintJobInventory(latest, dict(counts), False)
