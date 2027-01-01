from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import Counter
from dataclasses import dataclass, field

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

WINDOW_HOURS: tuple[int, ...] = (1, 6, 24)
DEFAULT_WINDOW_HOURS = 24
_WINDOW_LAYOUT: dict[int, tuple[int, int]] = {1: (5, 10), 6: (30, 30), 24: (60, 60)}
_SLICE_MIN = 10
_QPS_MINUTES = 5
_SLICE_TOP_CAP = 2000
_SLICE_TOP_KEEP = 500
_TOP_N_DEFAULT = 10
_SNAPSHOT_TOP_N = 50


def normalize_window(hours: int | None) -> int:
    return hours if hours in _WINDOW_LAYOUT else DEFAULT_WINDOW_HOURS


def _window_start_minute(current_minute: int, hours: int) -> int:
    _step, align = _WINDOW_LAYOUT[hours]
    return (current_minute // align - (hours * 60) // align + 1) * align


@dataclass
class _Slice:

    queried: Counter[str] = field(default_factory=Counter)
    blocked: Counter[str] = field(default_factory=Counter)
    by_list: Counter[str] = field(default_factory=Counter)
    types: Counter[str] = field(default_factory=Counter)


def _trim(counter: Counter[str]) -> None:
    if len(counter) > _SLICE_TOP_CAP:
        keep = dict(counter.most_common(_SLICE_TOP_KEEP))
        counter.clear()
        counter.update(keep)


class DNSStatsAggregator:

    def __init__(self) -> None:
        self._buckets: dict[int, list[int]] = {}
        self._slices: dict[int, _Slice] = {}
        self._started_at = time.time()
        self._resumed_at = 0.0
        self._gaps: list[tuple[float, float]] = []
        self._persisted_slices: dict[int, str] = {}
        self._last_persist = 0.0
        self._persist_task: asyncio.Task | None = None
        self._persist_lock = asyncio.Lock()
        self._lifecycle_lock = asyncio.Lock()
        self._persistence_started = False
        self._restore_resolved = False

    def _now_slots(self, now: float | None = None) -> tuple[list[int], _Slice]:
        minute = int((now or time.time()) // 60)
        bucket = self._buckets.get(minute)
        if bucket is None:
            bucket = [0, 0]
            self._buckets[minute] = bucket
            self._prune(minute)
        index = minute // _SLICE_MIN
        sl = self._slices.get(index)
        if sl is None:
            sl = _Slice()
            self._slices[index] = sl
        return bucket, sl

    def _prune(self, current_minute: int) -> None:
        start = _window_start_minute(current_minute, max(WINDOW_HOURS))
        for m in [m for m in self._buckets if m < start]:
            del self._buckets[m]
        first_slice = start // _SLICE_MIN
        for s in [s for s in self._slices if s < first_slice]:
            del self._slices[s]
            self._persisted_slices.pop(s, None)

    def record_query(self, domain: str, rtype: str | None = None) -> None:
        if not domain:
            return
        bucket, sl = self._now_slots()
        bucket[0] += 1
        sl.queried[domain] += 1
        if rtype:
            sl.types[rtype] += 1
        _trim(sl.queried)

    def record_block(
        self, domain: str, count: int = 1, source: str | None = None
    ) -> None:
        if not domain or count <= 0:
            return
        bucket, sl = self._now_slots()
        bucket[1] += count
        sl.blocked[domain] += count
        if source:
            sl.by_list[source] += count
            _trim(sl.by_list)
        _trim(sl.blocked)

    async def get_stats(
        self, top_n: int = _TOP_N_DEFAULT, hours: int = DEFAULT_WINDOW_HOURS
    ) -> dict:
        hours = normalize_window(hours)
        if self.is_empty():
            mirrored = await self.read_snapshot_from_redis(hours)
            if mirrored:
                mirrored = dict(mirrored)
                for key in ("top_queried", "top_blocked", "blocked_by_list"):
                    entries = mirrored.get(key)
                    if isinstance(entries, list):
                        mirrored[key] = entries[:top_n]
                return mirrored
        return self._compute(time.time(), top_n, hours)

    def _volume(self, now: float, hours: int) -> dict:
        current_minute = int(now // 60)
        self._prune(current_minute)
        start = _window_start_minute(current_minute, hours)

        queries = blocked = 0
        for minute, (q, b) in self._buckets.items():
            if minute >= start:
                queries += q
                blocked += b
        return {
            "queries": queries,
            "blocked": blocked,
            "window_hours": hours,
            "window_start": start * 60,
            "coverage_start": round(max(start * 60, self._started_at), 0),
            "gaps": self._window_gaps(start * 60, now),
        }

    def _compute(self, now: float, top_n: int, hours: int) -> dict:
        stats = self._volume(now, hours)
        current_minute = int(now // 60)
        start = stats["window_start"] // 60
        queries, blocked = stats["queries"], stats["blocked"]

        qps_start = current_minute - (_QPS_MINUTES - 1)
        recent_q = recent_b = 0
        for m, (q, b) in self._buckets.items():
            if m >= qps_start:
                recent_q += q
                recent_b += b
        elapsed = max(
            1.0, now - max(qps_start * 60, self._started_at, self._resumed_at)
        )
        qps = round(recent_q / elapsed, 2)

        queried: Counter[str] = Counter()
        blocked_names: Counter[str] = Counter()
        by_list: Counter[str] = Counter()
        types: Counter[str] = Counter()
        first_slice = start // _SLICE_MIN
        for index, sl in self._slices.items():
            if index >= first_slice:
                queried.update(sl.queried)
                blocked_names.update(sl.blocked)
                by_list.update(sl.by_list)
                types.update(sl.types)

        allowed = max(queries - blocked, 0)
        block_rate = round(100.0 * blocked / queries, 1) if queries else 0.0
        step_min, _align = _WINDOW_LAYOUT[hours]
        stats.update(
            {
                "qps": qps,
                "blocked_per_min": round(60.0 * recent_b / elapsed, 2),
                "allowed": allowed,
                "block_rate": min(block_rate, 100.0),
                "blocked_by_list": [
                    {"list": name, "count": c} for name, c in by_list.most_common(top_n)
                ],
                "query_types": [
                    {"type": t, "count": c} for t, c in types.most_common()
                ],
                "timeline": self._timeline(current_minute, hours),
                "timeline_step_sec": step_min * 60,
                "top_queried": [
                    {"domain": d, "count": c} for d, c in queried.most_common(top_n)
                ],
                "top_blocked": [
                    {"domain": d, "count": c}
                    for d, c in blocked_names.most_common(top_n)
                ],
                "since": round(self._started_at, 0),
            }
        )
        if hours == 24:
            stats["queries_24h"] = queries
            stats["blocked_24h"] = blocked
            stats["allowed_24h"] = allowed
        return stats

    def _timeline(
        self, current_minute: int, hours: int = DEFAULT_WINDOW_HOURS
    ) -> list[dict[str, int]]:
        hours = normalize_window(hours)
        step, _align = _WINDOW_LAYOUT[hours]
        start = _window_start_minute(current_minute, hours)
        count = (current_minute - start) // step + 1
        points = [[0, 0] for _ in range(count)]
        for minute, (queries, blocked) in self._buckets.items():
            if start <= minute <= current_minute:
                slot = points[(minute - start) // step]
                slot[0] += queries
                slot[1] += blocked
        result: list[dict[str, int]] = []
        for i, (q, b) in enumerate(points):
            point = {"t": (start + i * step) * 60, "queries": q, "blocked": b}
            if not (q or b) and self._step_in_gap(point["t"], step * 60):
                point["gap"] = 1
            result.append(point)
        return result

    def _window_gaps(self, window_start: float, now: float) -> list[dict[str, int]]:
        out = []
        for gap_start, gap_end in sorted(self._gaps):
            lo, hi = max(gap_start, window_start), min(gap_end, now)
            if hi > lo:
                out.append({"start": int(lo), "end": int(hi)})
        return out

    def _step_in_gap(self, step_start: int, step_sec: int) -> bool:
        step_end = step_start + step_sec
        missed = sum(
            max(0.0, min(gap_end, step_end) - max(gap_start, step_start))
            for gap_start, gap_end in self._gaps
        )
        return missed * 2 >= step_sec

    def _state_payload(self, current_slice: int) -> tuple[dict, dict[int, dict]]:
        minutes = {str(m): v.copy() for m, v in self._buckets.items()}
        slices: dict[int, dict] = {}
        for index, sl in self._slices.items():
            if index != current_slice and index in self._persisted_slices:
                continue
            slices[index] = {
                "q": dict(sl.queried.most_common(_SLICE_TOP_KEEP)),
                "b": dict(sl.blocked.most_common(_SLICE_TOP_KEEP)),
                "l": dict(sl.by_list),
                "t": dict(sl.types),
            }
        state = {
            "minutes": minutes,
            "since": self._started_at,
            "gaps": [[lo, hi] for lo, hi in self._gaps],
        }
        return state, slices

    async def persist_state(self, force: bool = False) -> bool:
        async with self._persist_lock:
            if self._persistence_started and not self._restore_resolved:
                await self.restore_state()
                if not self._restore_resolved:
                    return False
            if self.is_empty():
                return False
            now = time.time()
            if not force and now - self._last_persist < _persist_interval_sec():
                return False
            current_slice = int(now // 60) // _SLICE_MIN
            state, slices = self._state_payload(current_slice)
            state["saved_at"] = now
            current = slices.pop(current_slice, None)
            if current is not None:
                state["current_slice"] = current
            references = dict(self._persisted_slices)
            slice_records = {}
            for index, row in slices.items():
                revision = hashlib.sha256(
                    json.dumps(row, sort_keys=True).encode()
                ).hexdigest()
                references[index] = revision
                slice_records[_versioned_slice_key(index, revision)] = row
            state["slice_refs"] = {
                str(index): revision for index, revision in references.items()
            }
            try:
                await self._write_confirmed_state(slice_records)
                await self._write_confirmed_state({_STATE_KEY: state})
            except Exception as exc:
                _logger.warning("dns_stats: saving the statistics failed: %r", exc)
                return False

            self._persisted_slices = {
                index: revision
                for index, revision in references.items()
                if index in self._slices
            }
            self._last_persist = now
            return True

    @staticmethod
    async def _write_confirmed_state(records: dict[str, dict]) -> None:
        if not records:
            return
        for key, value in records.items():
            if not await db.set(key, value, expire=_STATE_TTL_SEC, durable=False):
                raise RuntimeError("DNS statistics write was declined")
        if await db.mget_primary(list(records)) != list(records.values()):
            raise RuntimeError("DNS statistics write was not confirmed in Redis")

    async def restore_state(self) -> bool:
        try:
            (state,) = await db.mget_primary([_STATE_KEY])
        except Exception as exc:
            _logger.warning("dns_stats: reading the saved statistics failed: %r", exc)
            return False
        if not isinstance(state, dict) or not isinstance(state.get("minutes"), dict):
            self._restore_resolved = True
            return False
        now = time.time()
        current_minute = int(now // 60)
        first = _window_start_minute(current_minute, max(WINDOW_HOURS))
        try:
            slices = await self._read_saved_slices(
                state, first // _SLICE_MIN, current_minute // _SLICE_MIN
            )
        except Exception as exc:
            _logger.warning("dns_stats: reading saved slices failed: %r", exc)
            return False
        for key, value in state["minutes"].items():
            try:
                minute, q, b = int(key), int(value[0]), int(value[1])
            except (TypeError, ValueError, IndexError):
                continue
            if first <= minute <= current_minute:
                bucket = self._buckets.setdefault(minute, [0, 0])
                bucket[0] += q
                bucket[1] += b
        for index, row in slices.items():
            sl = self._slices.setdefault(index, _Slice())
            for field_name, counter in (
                ("q", sl.queried),
                ("b", sl.blocked),
                ("l", sl.by_list),
                ("t", sl.types),
            ):
                values = row.get(field_name)
                if isinstance(values, dict):
                    counter.update(
                        {
                            str(k): int(v)
                            for k, v in values.items()
                            if isinstance(v, int)
                        }
                    )
        self._prune(current_minute)
        self._restore_resolved = True
        if self.is_empty():
            return False
        process_start = self._started_at
        self._resumed_at = process_start
        since = state.get("since")
        if isinstance(since, (int, float)) and since < process_start:
            self._started_at = max(float(since), first * 60.0)
        saved_at = state.get("saved_at")
        if (
            isinstance(saved_at, (int, float))
            and process_start - saved_at > _persist_interval_sec() + 60
        ):
            self._gaps.append((float(saved_at), process_start))
        gaps = state.get("gaps")
        for gap in gaps if isinstance(gaps, list) else []:
            try:
                lo, hi = float(gap[0]), float(gap[1])
            except (TypeError, ValueError, IndexError, KeyError):
                continue
            if hi > first * 60 and (lo, hi) not in self._gaps:
                self._gaps.append((lo, hi))
        _logger.info(
            "dns_stats: loaded saved statistics since %s",
            time.strftime("%Y-%m-%d %H:%M", time.localtime(self._started_at)),
        )
        return True

    @staticmethod
    async def _read_saved_slices(state: dict, first: int, last: int) -> dict[int, dict]:
        if "slice_refs" not in state:
            indexes = range(first, last + 1)
            rows = await db.mget_primary(
                [f"{_STATE_SLICE_PREFIX}{index}" for index in indexes]
            )
            if len(rows) != len(indexes):
                raise RuntimeError("Incomplete legacy DNS statistics checkpoint")
            return {
                index: row for index, row in zip(indexes, rows) if isinstance(row, dict)
            }

        references = state["slice_refs"]
        if not isinstance(references, dict):
            raise ValueError("Invalid DNS statistics slice references")
        keys = {}
        for key, revision in references.items():
            index = int(key)
            if not first <= index <= last:
                continue
            if (
                not isinstance(revision, str)
                or len(revision) != 64
                or any(c not in "0123456789abcdef" for c in revision)
            ):
                raise ValueError("Invalid DNS statistics slice revision")
            keys[index] = _versioned_slice_key(index, revision)
        rows = await db.mget_primary(list(keys.values())) if keys else []
        if len(rows) != len(keys):
            raise RuntimeError("DNS statistics checkpoint references a missing slice")
        slices: dict[int, dict] = {}
        for index, row in zip(keys, rows, strict=True):
            if not isinstance(row, dict):
                raise RuntimeError(
                    "DNS statistics checkpoint references a missing slice"
                )
            slices[index] = row

        if "current_slice" in state:
            saved_at = state["saved_at"]
            index = int(saved_at // 60) // _SLICE_MIN
            current = state["current_slice"]
            if not isinstance(current, dict):
                raise ValueError("Invalid DNS statistics current slice")
            if first <= index <= last:
                slices[index] = current
        return slices

    async def _drop_file_copies(self) -> None:
        backend = getattr(db, "file_backend", None)
        if backend is None:
            return
        try:
            await backend.delete_pattern(f"{_STATE_KEY}*")
        except Exception as exc:
            _logger.debug("dns_stats: dropping old file copies failed: %r", exc)

    async def _persist_loop(self) -> None:
        await self._drop_file_copies()
        while True:
            try:
                await asyncio.sleep(_persist_interval_sec())
                await self.persist_state()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                _logger.warning("dns_stats: periodic save failed: %r", exc)

    async def start_persistence(self) -> None:
        async with self._lifecycle_lock:
            if self._persist_task is not None and not self._persist_task.done():
                return
            async with self._persist_lock:
                self._persistence_started = True
                restored = not self._restore_resolved and await self.restore_state()
            if restored:
                await self.mirror_snapshot_to_redis()
            self._persist_task = asyncio.create_task(
                self._persist_loop(), name="gadnet_dns_stats_persist"
            )

    async def stop_persistence(self) -> None:
        async with self._lifecycle_lock:
            if self._persist_task is not None:
                self._persist_task.cancel()
                await asyncio.gather(self._persist_task, return_exceptions=True)
                self._persist_task = None
            await self.persist_state(force=True)

    def is_empty(self) -> bool:
        return not self._buckets and not self._slices

    async def mirror_snapshot_to_redis(self) -> None:
        if self.is_empty():
            _logger.debug("dns_stats: nothing observed here, snapshot not mirrored")
            return
        now = time.time()
        for hours in WINDOW_HOURS:
            try:
                stats = self._compute(now, _SNAPSHOT_TOP_N, hours)
                await db.set(_snapshot_key(hours), stats, expire=_SNAPSHOT_TTL_SEC)
            except Exception as exc:
                _logger.debug("dns_stats: snapshot mirror failed: %r", exc)

    @staticmethod
    async def read_snapshot_from_redis(
        hours: int = DEFAULT_WINDOW_HOURS,
    ) -> dict | None:
        try:
            raw = await db.get(_snapshot_key(normalize_window(hours)))
            if isinstance(raw, dict):
                return raw
        except Exception as exc:
            _logger.debug("dns_stats: snapshot read failed: %r", exc)
        return None

    async def read_volume(self, hours: int) -> tuple[dict, float, str] | None:
        from .dns_query_monitor import dns_query_monitor

        if dns_query_monitor.is_running:
            now = time.time()
            return self._volume(now, hours), now, "local_monitor"
        return await _read_mirrored_volume(hours)


_SNAPSHOT_KEY = "dns:stats:snapshot"
_SNAPSHOT_TTL_SEC = 300


async def _read_mirrored_volume(hours: int) -> tuple[dict, float, str] | None:
    from ...core.database import get_db

    database = get_db()
    backend = database.redis_backend
    if not database.use_redis or backend is None or backend.client is None:
        return None
    key = _snapshot_key(hours)
    async with backend.client.pipeline(transaction=True) as pipe:
        pipe.get(key)
        pipe.pttl(key)
        raw, remaining_ms = await pipe.execute()
    now = time.time()
    ttl_ms = _SNAPSHOT_TTL_SEC * 1000
    if raw is None or not 0 < remaining_ms <= ttl_ms:
        return None
    stats = await backend._decode_batch_value(key, raw)
    if not isinstance(stats, dict):
        return None
    published_at = now - (ttl_ms - remaining_ms) / 1000
    return stats, published_at, "redis_snapshot"


_STATE_KEY = "dns:stats:state"
_STATE_SLICE_PREFIX = "dns:stats:state:slice:"
_STATE_TTL_SEC = (max(WINDOW_HOURS) + 1) * 3600
_PERSIST_SEC_DEFAULT = 300
_PERSIST_SEC_MIN = 30


def _versioned_slice_key(index: int, revision: str) -> str:
    return f"{_STATE_SLICE_PREFIX}{index}:{revision}"


def _persist_interval_sec() -> int:
    from ...core.config import _get_system_value

    try:
        value = int(
            _get_system_value("DNS_STATS_PERSIST_SEC", _PERSIST_SEC_DEFAULT, int)
        )
    except (TypeError, ValueError):
        value = _PERSIST_SEC_DEFAULT
    return max(_PERSIST_SEC_MIN, value)


def _snapshot_key(hours: int) -> str:
    return (
        _SNAPSHOT_KEY if hours == DEFAULT_WINDOW_HOURS else f"{_SNAPSHOT_KEY}:{hours}"
    )


dns_stats_aggregator = DNSStatsAggregator()
