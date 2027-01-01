from __future__ import annotations

import logging
from typing import Any

from api.core.config import _get_system_value

logger = logging.getLogger(__name__)

_last_evicted: list[int] = []


def _counter(value: object) -> int | None:
    if (
        isinstance(value, str)
        and value.isascii()
        and value.isdecimal()
        and len(value) <= 20
    ):
        value = int(value)
    if type(value) is int and 0 <= value < 2**64:
        return value
    return None


async def redis_memory_snapshot(client: Any) -> dict[str, Any]:
    memory = await client.info("memory")
    stats = await client.info("stats")
    used = _counter(memory.get("used_memory"))
    limit = _counter(memory.get("maxmemory"))
    return {
        "used_bytes": used,
        "max_bytes": limit,
        "percent": (
            round(used * 100.0 / limit, 1) if used is not None and limit else None
        ),
        "policy": str(memory.get("maxmemory_policy") or ""),
        "evicted_keys": _counter(stats.get("evicted_keys")),
    }


def memory_findings(
    snapshot: dict[str, Any], previous_evicted: int | None, threshold: float
) -> list[str]:
    findings: list[str] = []
    percent = snapshot.get("percent")
    if percent is not None and percent >= threshold:
        findings.append(f"database memory {percent:.0f}% of its limit")
    evicted = _counter(snapshot.get("evicted_keys"))
    if (
        previous_evicted is not None
        and evicted is not None
        and evicted > previous_evicted
    ):
        findings.append(
            f"{evicted - previous_evicted} key(s) dropped to stay under the limit"
        )
    return findings


async def check_redis_memory(client: Any) -> None:
    try:
        snapshot = await redis_memory_snapshot(client)
    except Exception:  # noqa: BLE001
        logger.debug("redis memory snapshot failed", exc_info=True)
        return
    previous = _last_evicted[0] if _last_evicted else None
    if snapshot["evicted_keys"] is not None:
        _last_evicted[:] = [snapshot["evicted_keys"]]
    threshold = float(_get_system_value("REDIS_MEMORY_ALERT_PERCENT", 85, float))
    findings = memory_findings(snapshot, previous, threshold)
    if not findings:
        return
    from api.infrastructure.notifications.dispatch import notify_admin_alert

    evicting = any("dropped" in f for f in findings)
    await notify_admin_alert(
        "redis_memory",
        event_key="evicting" if evicting else "high",
        title="Router database memory nearly full",
        body=(
            "; ".join(findings)
            + ". Remove old devices or logs, or move to a board with more memory."
        )[:600],
        severity="high" if evicting else "medium",
        cooldown_seconds=21600,
        url="/admin/settings",
    )
