from __future__ import annotations

import asyncio
import os
import stat
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

USAGE_KEY_PREFIX = "ai_access:usage:"
SOURCES = ("dns", "gateway", "browser")
FLUSH_INTERVAL_SECONDS = 60
_MAX_PENDING = 5000
_ROW_FORMAT = 1
_HISTORY_DIR_DEFAULT = "/var/lib/gadnet/history/ai-usage"
_PRUNE_INTERVAL_SECONDS = 3600


def _normalized(source: str, counts: list[Any]) -> tuple[int, int, float]:
    q, b = int(counts[0]), int(counts[1])
    last = float(counts[2]) if len(counts) > 2 else 0.0
    if source != "dns" and len(counts) < 4:
        q += b
    return q, b, last


def _setting(key: str, default: Any, value_type: type = str) -> Any:
    try:
        from ...core.config import _get_system_value

        return _get_system_value(key, default, value_type)
    except Exception:
        return default


def usage_enabled() -> bool:
    return str(_setting("AI_ACCESS_USAGE_ENABLED", "true")).strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def retention_days() -> int:
    try:
        days = int(_setting("AI_ACCESS_USAGE_RETENTION_DAYS", 7, int))
    except (TypeError, ValueError):
        days = 7
    return max(1, min(90, days))


def _day(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def usage_key(source: str, day: str) -> str:
    return f"{USAGE_KEY_PREFIX}{source}:{day}"


def _history_dir() -> Path | None:
    raw = str(_setting("AI_ACCESS_USAGE_HISTORY_DIR", _HISTORY_DIR_DEFAULT)).strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.parent.parent.is_dir() else None


def _history_file(directory: Path, source: str, day: str) -> Path:
    return directory / f"{source}-{day}.enc"


def _read_history_sync(path: Path) -> dict[str, Any] | None:
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        return None
    from ...infrastructure.persistence.encrypted_file_backend import (
        encrypted_file_backend,
    )

    value = encrypted_file_backend.unseal(blob)
    if not isinstance(value, dict):
        raise ValueError("Invalid AI usage history record")
    return value


def _ensure_history_dir_mode(directory: Path, mode: int = 0o2770) -> None:
    try:
        current_mode = stat.S_IMODE(directory.stat().st_mode)
        if current_mode == mode:
            return
        os.chmod(directory, mode)
    except PermissionError:
        if os.access(directory, os.R_OK | os.W_OK | os.X_OK):
            return
        raise


def _write_history_sync(path: Path, rows: dict[str, list[Any]]) -> None:
    from ...infrastructure.persistence.encrypted_file_backend import (
        encrypted_file_backend,
    )

    blob = encrypted_file_backend.seal(rows)
    path.parent.mkdir(mode=0o2770, parents=True, exist_ok=True)
    _ensure_history_dir_mode(path.parent, 0o2770)
    if path.parent.parent.name == "history":
        _ensure_history_dir_mode(path.parent.parent, 0o2770)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o660)
    os.replace(tmp, path)


def _prune_history_sync(directory: Path, source: str, keep_from: str) -> int:
    removed = 0
    prefix = f"{source}-"
    try:
        names = os.listdir(directory)
    except FileNotFoundError:
        return 0
    for name in names:
        if not (name.startswith(prefix) and name.endswith(".enc")):
            continue
        day = name[len(prefix) : -len(".enc")]
        if len(day) == 10 and day < keep_from:
            try:
                os.unlink(directory / name)
                removed += 1
            except FileNotFoundError:
                pass
    return removed


_pruned_at: dict[str, float] = {}


async def prune_history(source: str) -> None:
    now = time.monotonic()
    last = _pruned_at.get(source)
    if last is not None and now - last < _PRUNE_INTERVAL_SECONDS:
        return
    _pruned_at[source] = now
    directory = _history_dir()
    if directory is None:
        return
    keep_from = (
        datetime.now().date() - timedelta(days=retention_days() - 1)
    ).isoformat()
    try:
        await asyncio.to_thread(_prune_history_sync, directory, source, keep_from)
    except Exception as exc:
        _logger.debug("AI usage (%s) history prune failed: %r", source, exc)


async def _read_history(
    source: str, day: str, *, confirmed: bool = False
) -> dict[str, Any] | None:
    directory = _history_dir()
    if directory is None:
        return None
    try:
        return await asyncio.to_thread(
            _read_history_sync, _history_file(directory, source, day)
        )
    except Exception as exc:
        if confirmed:
            raise
        _logger.debug("AI usage history %s %s unreadable: %s", source, day, exc)
        return None


def _merge_max(source: str, *copies: Any) -> dict[str, list[Any]]:
    merged: dict[str, list[Any]] = {}
    for copy in copies:
        if not isinstance(copy, dict):
            continue
        for field_name, counts in copy.items():
            if not isinstance(counts, list) or len(counts) < 2:
                continue
            try:
                q, b, last = _normalized(source, counts)
            except (TypeError, ValueError):
                continue
            old = merged.get(field_name)
            if old is None:
                merged[field_name] = [q, b, last, _ROW_FORMAT]
            else:
                merged[field_name] = [
                    max(old[0], q),
                    max(old[1], b),
                    max(old[2], last),
                    _ROW_FORMAT,
                ]
    return merged


class AIUsageRecorder:

    def __init__(self, source: str = "dns") -> None:
        if source not in SOURCES:
            raise ValueError(f"unknown AI usage source {source!r}")
        self.source = source
        self._pending: dict[tuple[str, str, str], list[float]] = {}
        self._last_flush = time.monotonic()
        self._enabled_checked_at = 0.0
        self._enabled = True
        self._catalog: Any = None
        self._catalog_checked_at = 0.0
        self._lock = asyncio.Lock()
        self._warned: set[str] = set()

    def _warn_once(self, kind: str, message: str, exc: Exception) -> None:
        if kind in self._warned:
            _logger.debug(message, self.source, exc)
            return
        self._warned.add(kind)
        _logger.warning(message, self.source, exc)

    _CATALOG_RECHECK_SECONDS = 5.0

    def _catalog_now(self) -> Any:
        from .catalog import load_catalog

        now = time.monotonic()
        if (
            self._catalog is None
            or now - self._catalog_checked_at > self._CATALOG_RECHECK_SECONDS
        ):
            self._catalog = load_catalog()
            self._catalog_checked_at = now
        return self._catalog

    def _is_enabled(self) -> bool:
        now = time.monotonic()
        if now - self._enabled_checked_at > 60:
            self._enabled_checked_at = now
            self._enabled = usage_enabled()
        return self._enabled

    def record(
        self,
        source_ip: str,
        qname: str | None,
        *,
        blocked: bool,
        service_id: str | None = None,
        count: int = 1,
    ) -> bool:
        if not source_ip or count < 1 or not self._is_enabled():
            return False
        try:
            catalog = self._catalog_now()
            if service_id is not None:
                if catalog.get(service_id) is None:
                    return False
            elif qname:
                service_id = catalog.classify(qname)
        except Exception as exc:
            self._warn_once("classify", "AI usage (%s) classify failed: %s", exc)
            return False
        if service_id is None:
            return False
        ts = time.time()
        key = (_day(ts), source_ip, service_id)
        entry = self._pending.get(key)
        if entry is None:
            if len(self._pending) >= _MAX_PENDING:
                return False
            entry = self._pending[key] = [0, 0, ts]
        if blocked:
            entry[1] += count
        if not blocked or self.source != "dns":
            entry[0] += count
        entry[2] = ts
        return True

    async def maybe_flush(self) -> None:
        if not self._pending:
            await self._prune_history()
            return
        if time.monotonic() - self._last_flush < FLUSH_INTERVAL_SECONDS:
            return
        await self.flush()

    async def flush(self) -> None:
        async with self._lock:
            self._last_flush = time.monotonic()
            pending, self._pending = self._pending, {}
            if not pending:
                return
            failed: dict[tuple[str, str, str], list[float]] = {}
            from ...core.database import db

            by_day: dict[str, dict[str, list[float]]] = {}
            for (day, ip, service_id), counts in pending.items():
                by_day.setdefault(day, {})[f"{ip}|{service_id}"] = counts
            ttl = retention_days() * 86400
            for day, rows in by_day.items():
                key = usage_key(self.source, day)
                try:
                    current = await db.get(key)
                    merged = _merge_max(
                        self.source, current, await _read_history(self.source, day)
                    )
                    for field_name, (queries, blocked, last) in rows.items():
                        old = merged.get(field_name)
                        old_q, old_b, old_last = (
                            _normalized(self.source, old)
                            if isinstance(old, list) and len(old) >= 2
                            else (0, 0, 0.0)
                        )
                        merged[field_name] = [
                            old_q + int(queries),
                            old_b + int(blocked),
                            max(old_last, float(last)),
                            _ROW_FORMAT,
                        ]
                    await db.set(key, merged, expire=ttl, durable=False)
                except Exception as exc:
                    self._warn_once("flush", "AI usage (%s) flush failed: %s", exc)
                    for field_name, counts in rows.items():
                        ip, _, service_id = field_name.partition("|")
                        failed[(day, ip, service_id)] = counts
                    continue
                await self._save_history(day, merged)
            await self._prune_history()
            for k, counts in failed.items():
                entry = self._pending.get(k)
                if entry is None:
                    if len(self._pending) < _MAX_PENDING:
                        self._pending[k] = list(counts)
                    continue
                entry[0] += counts[0]
                entry[1] += counts[1]
                entry[2] = max(entry[2], counts[2])

    async def _save_history(self, day: str, rows: dict[str, list[Any]]) -> None:
        directory = _history_dir()
        if directory is None:
            return
        try:
            await asyncio.to_thread(
                _write_history_sync,
                _history_file(directory, self.source, day),
                rows,
            )
        except Exception as exc:
            self._warn_once("history", "AI usage (%s) history write failed: %s", exc)

    async def _prune_history(self) -> None:
        await prune_history(self.source)


async def read_usage(days: int) -> list[dict[str, Any]]:
    rows, _daily = await read_usage_with_daily(days)
    return rows


async def read_usage_with_daily(
    days: int,
    *,
    confirmed: bool = False,
    service_id: str | None = None,
    include_rows: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    from ...core.database import db

    if not confirmed:
        for source in SOURCES:
            await prune_history(source)
    days = max(1, min(days, retention_days()))
    today = datetime.now().date()
    dates = [
        (today - timedelta(days=offset)).isoformat()
        for offset in range(days - 1, -1, -1)
    ]
    records = {
        day: [
            *((source, usage_key(source, day), True) for source in SOURCES),
            ("dns", f"{USAGE_KEY_PREFIX}{day}", False),
        ]
        for day in dates
    }
    confirmed_values: dict[str, Any] = {}
    if confirmed:
        keys = [key for entries in records.values() for _, key, _ in entries]
        confirmed_values = dict(
            zip(keys, await db.mget_confirmed_records(keys), strict=True)
        )
    totals: dict[tuple[str, str], list[float]] = {}
    by_source: dict[tuple[str, str], dict[str, list[int]]] = {}
    daily: list[dict[str, Any]] = []
    for day, entries in records.items():
        day_q = day_b = 0
        for source, key, has_history in entries:
            row = confirmed_values[key] if confirmed else await db.get(key)
            if confirmed and row is not None and not isinstance(row, dict):
                raise ValueError("Invalid AI usage storage record")
            if has_history:
                saved = await _read_history(source, day, confirmed=confirmed)
                if saved:
                    row = _merge_max(source, row, saved)
            if not isinstance(row, dict):
                continue
            for field_name, counts in row.items():
                ip, _, row_service = str(field_name).partition("|")
                if (
                    not ip
                    or not row_service
                    or (service_id is not None and row_service != service_id)
                    or not isinstance(counts, list)
                    or len(counts) < 2
                ):
                    continue
                q, b, last = _normalized(source, counts)
                day_q += q
                day_b += b
                if not include_rows:
                    continue
                agg = totals.setdefault((ip, row_service), [0, 0, 0])
                agg[0] += q
                agg[1] += b
                agg[2] = max(agg[2], last)
                per = by_source.setdefault((ip, row_service), {})
                src = per.setdefault(source, [0, 0])
                src[0] += q
                src[1] += b
        daily.append({"day": day, "queries": day_q, "blocked": day_b})
    rows = [
        {
            "ip": ip,
            "service": service_id,
            "queries": int(c[0]),
            "blocked": int(c[1]),
            "last_seen": (
                datetime.fromtimestamp(c[2], UTC).isoformat() if c[2] else None
            ),
            "sources": by_source.get((ip, service_id), {}),
        }
        for (ip, service_id), c in totals.items()
    ]
    rows.sort(key=lambda r: (-r["queries"], r["ip"], r["service"]))
    return rows, daily


async def attach_devices(rows: list[dict[str, Any]]) -> None:
    try:
        from ...devices.manager import device_manager

        devices = await device_manager.get_all_devices()
    except Exception as exc:
        _logger.debug("device list unavailable for AI usage: %s", exc)
        devices = []
    by_ip: dict[str, dict[str, Any]] = {}
    for d in devices:
        ip = d.get("ip_address")
        if ip:
            by_ip[ip] = {
                "device_uuid": d.get("device_uuid") or d.get("uuid"),
                "name": d.get("name") or d.get("custom_name") or d.get("hostname"),
                "owner": d.get("owner") or d.get("username"),
            }
    for row in rows:
        row["device"] = by_ip.get(row["ip"])


def summarise_usage(rows: list[dict[str, Any]], top: int = 10) -> dict[str, Any]:
    by_service: dict[str, dict[str, Any]] = {}
    by_device: dict[str, dict[str, Any]] = {}
    service_devices: dict[str, set[str]] = {}
    for row in rows:
        s = by_service.setdefault(
            row["service"],
            {"service": row["service"], "queries": 0, "blocked": 0, "devices": 0},
        )
        s["queries"] += row["queries"]
        s["blocked"] += row["blocked"]
        device = row.get("device") or {}
        key = device.get("device_uuid") or row["ip"]
        seen = service_devices.setdefault(row["service"], set())
        if key not in seen:
            seen.add(key)
            s["devices"] += 1
        d = by_device.setdefault(
            key,
            {
                "key": key,
                "ip": row["ip"],
                "device": row.get("device"),
                "queries": 0,
                "blocked": 0,
                "services": [],
            },
        )
        d["queries"] += row["queries"]
        d["blocked"] += row["blocked"]
        if row["service"] not in d["services"]:
            d["services"].append(row["service"])

    def _rank(items: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(items.values(), key=lambda x: -x["queries"])[:top]

    return {
        "queries": sum(r["queries"] for r in rows),
        "blocked": sum(r["blocked"] for r in rows),
        "services_used": len(by_service),
        "devices": len(by_device),
        "top_services": _rank(by_service),
        "top_devices": _rank(by_device),
    }


ai_usage_recorder = AIUsageRecorder("dns")
gateway_usage_recorder = AIUsageRecorder("gateway")
browser_usage_recorder = AIUsageRecorder("browser")


__all__ = [
    "SOURCES",
    "USAGE_KEY_PREFIX",
    "AIUsageRecorder",
    "ai_usage_recorder",
    "attach_devices",
    "browser_usage_recorder",
    "gateway_usage_recorder",
    "read_usage",
    "read_usage_with_daily",
    "retention_days",
    "summarise_usage",
    "usage_enabled",
    "usage_key",
]
