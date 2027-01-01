import time
from datetime import datetime
from typing import Any, Literal

from ...core.database import db
from ...core.enforcer_mode import is_separate_enforcer_mode

_SNAPSHOT_KEY = "dns:monitor:runtime_summary"
_JOB_PREVIEW = 5
_SCHEMA_VERSION = 1


async def _refresh_jobs() -> dict | None:
    from .scheduler_tasks import CATEGORY_JOB_ID_PREFIX, get_scheduled_jobs

    try:
        jobs = await get_scheduled_jobs(include_categories=True, require_active=True)
    except Exception:
        return None
    pending = []
    category_jobs = 0
    for job in jobs.values():
        category = job["id"].startswith(CATEGORY_JOB_ID_PREFIX)
        category_jobs += category
        if not job["next_run"]:
            continue
        stamp = datetime.fromisoformat(job["next_run"])
        pending.append(
            (
                stamp,
                {
                    "name": " ".join(job["name"].split())[:100],
                    "kind": "category" if category else "list",
                    "next_run": stamp.isoformat(),
                },
            )
        )
    pending.sort(key=lambda item: item[0])
    return {
        "total": len(jobs),
        "category_jobs": category_jobs,
        "list_jobs": len(jobs) - category_jobs,
        "with_next_run": len(pending),
        "preview": [row for _, row in pending[:_JOB_PREVIEW]],
    }


def _c2_summary() -> dict:
    from .c2_beacon_detector import c2_beacon_detector
    from .dns_query_monitor import dns_query_monitor

    stats = c2_beacon_detector.get_stats()
    suspects = c2_beacon_detector.list_recent(500)
    return {
        "monitor_running": dns_query_monitor.is_running,
        "enabled": c2_beacon_detector.is_enabled(),
        "retained": len(suspects),
        "emitted": stats["suspects_emitted"],
        "interval_patterns": sum(row.get("kind") == "interval" for row in suspects),
        "subdomain_patterns": sum(row.get("kind") == "count" for row in suspects),
    }


async def publish_dns_runtime_summary(
    heartbeat: dict[str, str | int], ttl: int
) -> None:
    data = {
        "version": _SCHEMA_VERSION,
        "run_id": heartbeat["run_id"],
        "observed_at": time.time(),
        "refresh_jobs": await _refresh_jobs(),
        "c2": _c2_summary(),
    }
    await db.set(_SNAPSHOT_KEY, data, expire=ttl, durable=False)


async def read_dns_runtime_summary(
    kind: Literal["refresh_jobs", "c2"],
) -> dict[str, Any] | None:
    if not is_separate_enforcer_mode():
        return await _refresh_jobs() if kind == "refresh_jobs" else _c2_summary()

    from .dns_query_monitor import DNSQueryMonitor

    heartbeat, snapshot = await db.mget_primary(
        [DNSQueryMonitor._HEARTBEAT_KEY, _SNAPSHOT_KEY]
    )
    if not isinstance(heartbeat, dict) or not isinstance(snapshot, dict):
        return None
    run_id = heartbeat.get("run_id")
    observed_at = snapshot.get("observed_at")
    if (
        not isinstance(run_id, str)
        or not run_id
        or run_id != snapshot.get("run_id")
        or snapshot.get("version") != _SCHEMA_VERSION
        or type(observed_at) not in {float, int}
        or not 0 <= time.time() - observed_at < DNSQueryMonitor._HEARTBEAT_TTL_SECONDS
    ):
        return None
    data = snapshot.get(kind)
    return {**data, "observed_at_unix": observed_at} if isinstance(data, dict) else None
