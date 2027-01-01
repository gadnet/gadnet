from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime
from time import monotonic
from typing import Any

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ...monitoring.metrics import time_subprocess

logger = get_module_logger(__name__)

KEY_FIREWALL = "snapshot:firewall"
KEY_ARP_NEIGH = "snapshot:arp_neigh"
KEY_ARP_PROC = "snapshot:arp"

_SNAPSHOT_TTL_SECONDS = 30

SNAPSHOT_INTERVAL_SECONDS = 10

SNAPSHOT_IDLE_INTERVAL_SECONDS = 45

_ADMIN_ACTIVE_KEY = "admin:active_last_5min"


def _snapshot_interval_seconds() -> int:
    from ...core.config import _get_system_value

    return int(
        _get_system_value("SNAPSHOT_INTERVAL_SEC", SNAPSHOT_INTERVAL_SECONDS, int)
    )


def _snapshot_idle_interval_seconds() -> int:
    from ...core.config import _get_system_value

    return int(
        _get_system_value(
            "SNAPSHOT_IDLE_INTERVAL_SEC", SNAPSHOT_IDLE_INTERVAL_SECONDS, int
        )
    )


def _snapshot_ttl_seconds() -> int:
    return max(_SNAPSHOT_TTL_SECONDS, _snapshot_interval_seconds() * 6)


_IPTABLES_TIMEOUT = 4.0
_IP_NEIGH_TIMEOUT = 3.0
_PROC_ARP_TIMEOUT = 2.0


class SnapshotWorker:

    def __init__(self) -> None:
        self.last_run_monotonic: float = 0.0
        self.last_run_ts: str | None = None
        self.last_error: str | None = None
        self.successful_runs: int = 0
        self.failed_runs: int = 0

    async def run_once(self) -> dict[str, Any]:
        start = monotonic()

        try:
            if not await db.exists(_ADMIN_ACTIVE_KEY):
                if (monotonic() - self.last_run_monotonic) < (
                    _snapshot_idle_interval_seconds()
                ):
                    return {"skipped": "idle_no_active_admin"}
        except Exception as exc:
            logger.debug("snapshot idle-gate check failed: %s", exc)

        kinds_refreshed: list[str] = []
        errors: dict[str, str] = {}

        ttl = _snapshot_ttl_seconds()
        firewall_payload, arp_neigh_payload, arp_proc_payload = await asyncio.gather(
            self._snapshot_firewall(errors),
            self._snapshot_arp_neigh(errors),
            self._snapshot_arp_proc(errors),
        )

        for kind, key, payload in (
            ("firewall", KEY_FIREWALL, firewall_payload),
            ("arp_neigh", KEY_ARP_NEIGH, arp_neigh_payload),
            ("arp", KEY_ARP_PROC, arp_proc_payload),
        ):
            if payload is None:
                continue
            try:
                stored = await db.set(key, payload, expire=ttl)
            except Exception:
                logger.debug("snapshot write failed for %s", kind, exc_info=True)
                stored = False
            if stored:
                kinds_refreshed.append(kind)
            else:
                errors[kind] = "storage_unavailable"

        elapsed_ms = (monotonic() - start) * 1000.0
        ts = datetime.now(UTC).isoformat()

        if errors:
            self.failed_runs += 1
            self.last_error = "; ".join(f"{k}={v}" for k, v in errors.items())
            logger.warning(
                "Snapshot tick partial: refreshed=%s errors=%s",
                kinds_refreshed,
                self.last_error,
            )
        else:
            self.successful_runs += 1
            self.last_error = None

        self.last_run_monotonic = monotonic()
        self.last_run_ts = ts

        try:
            from ..routes.websocket import broadcast

            await broadcast(
                "system",
                "snapshot_updated",
                {
                    "kinds": kinds_refreshed,
                    "errors": list(errors.keys()),
                    "elapsed_ms": round(elapsed_ms, 1),
                    "ts": ts,
                },
            )
        except Exception as exc:
            logger.debug("snapshot broadcast failed: %s", exc, exc_info=True)

        return {
            "ts": ts,
            "elapsed_ms": round(elapsed_ms, 1),
            "kinds": kinds_refreshed,
            "errors": errors,
        }

    async def _snapshot_firewall(self, errors: dict[str, str]) -> dict[str, Any] | None:
        return await self._snapshot_firewall_nft(errors)

    async def _snapshot_firewall_nft(
        self, errors: dict[str, str]
    ) -> dict[str, Any] | None:
        from ...monitoring import nft_state

        try:
            with time_subprocess(tool="nft"):
                view = await asyncio.wait_for(
                    nft_state.read_table(), timeout=_IPTABLES_TIMEOUT
                )
        except TimeoutError:
            errors["firewall"] = "timeout"
            logger.warning("snapshot firewall timed out after %.1fs", _IPTABLES_TIMEOUT)
            return None
        except Exception as exc:
            errors["firewall"] = (str(exc).strip()[:200]) or type(exc).__name__
            logger.debug("snapshot firewall (nft) failed", exc_info=True)
            return None
        return {"ts": datetime.now(UTC).isoformat(), **nft_state.filter_summary(view)}

    async def _snapshot_arp_neigh(
        self, errors: dict[str, str]
    ) -> dict[str, Any] | None:
        try:
            from ...infrastructure.system import execute_validated_network_command

            with time_subprocess(tool="ip_neigh"):
                rc, stdout, _ = await asyncio.wait_for(
                    execute_validated_network_command(
                        ["ip", "neigh", "show"], ignore_errors=True
                    ),
                    timeout=_IP_NEIGH_TIMEOUT,
                )
            if rc != 0:
                errors["arp_neigh"] = f"rc={rc}"
                return None
            return _parse_ip_neigh_output(stdout)
        except TimeoutError:
            errors["arp_neigh"] = "timeout"
            logger.warning(
                "snapshot arp_neigh timed out after %.1fs", _IP_NEIGH_TIMEOUT
            )
            return None
        except Exception as exc:
            errors["arp_neigh"] = type(exc).__name__
            logger.debug("snapshot arp_neigh failed", exc_info=True)
            return None

    async def _snapshot_arp_proc(self, errors: dict[str, str]) -> dict[str, Any] | None:
        try:
            from ...infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            with time_subprocess(tool="proc_arp"):
                returncode, stdout_bytes, stderr_bytes = await run_command_with_timeout(
                    ["cat", "/proc/net/arp"], timeout=_PROC_ARP_TIMEOUT
                )
            if returncode != 0:
                errors["arp"] = (
                    stderr_bytes.decode(errors="replace").strip()[:200] or "rc!=0"
                )
                return None
            return _parse_proc_arp_output(stdout_bytes.decode(errors="replace"))
        except Exception as exc:
            errors["arp"] = type(exc).__name__
            logger.debug("snapshot arp failed", exc_info=True)
            return None


def _parse_ip_neigh_output(stdout: str) -> dict[str, Any]:
    entries: dict[str, dict[str, str]] = {}
    for raw in stdout.splitlines():
        parts = raw.split()
        if len(parts) < 4:
            continue
        ip = parts[0]
        record: dict[str, str] = {}
        for i, token in enumerate(parts):
            if token == "dev" and i + 1 < len(parts):
                record["dev"] = parts[i + 1]
            elif token == "lladdr" and i + 1 < len(parts):
                record["mac"] = parts[i + 1].lower()
        for token in reversed(parts):
            if token.isupper():
                record["state"] = token
                break
        entries[ip] = record

    return {
        "ts": datetime.now(UTC).isoformat(),
        "count": len(entries),
        "entries": entries,
    }


_PROC_ARP_HEX_RE = re.compile(r"^[0-9a-fA-F:]{17}$")


def _parse_proc_arp_output(stdout: str) -> dict[str, Any]:
    entries: dict[str, dict[str, str]] = {}
    lines = stdout.strip().split("\n")
    if len(lines) <= 1:
        return {"ts": datetime.now(UTC).isoformat(), "count": 0, "entries": entries}
    for raw in lines[1:]:
        parts = raw.split()
        if len(parts) < 6:
            continue
        ip, _hw_type, _flags, mac, _mask, dev = parts[:6]
        if not _PROC_ARP_HEX_RE.match(mac):
            continue
        if mac == "00:00:00:00:00:00":
            continue
        entries[ip] = {"mac": mac.lower(), "dev": dev}

    return {
        "ts": datetime.now(UTC).isoformat(),
        "count": len(entries),
        "entries": entries,
    }


snapshot_worker = SnapshotWorker()


def register_snapshot_jobs(scheduler: Any) -> None:
    if scheduler is None:
        logger.info("Snapshot worker not registered — scheduler unavailable")
        return

    try:
        from apscheduler.triggers.interval import IntervalTrigger

        interval = _snapshot_interval_seconds()
        scheduler.add_job(
            snapshot_worker.run_once,
            trigger=IntervalTrigger(seconds=interval, jitter=2),
            id="admin_snapshot_worker",
            name="Admin Snapshot Worker (iptables/arp/neigh)",
            replace_existing=True,
        )
        logger.info(
            "Scheduled admin snapshot worker (every %ds, jitter ±2s)",
            interval,
        )
    except Exception as exc:
        logger.error("Failed to register snapshot worker: %s", exc, exc_info=True)
