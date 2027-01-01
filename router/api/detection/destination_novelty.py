from __future__ import annotations

import ipaddress
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import islice
from typing import Any, Protocol

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

EVENT_TYPE = "new_destination_long_session"

_ADDR_FIELD = "d:"
_NET_FIELD = "n:"
_SINCE_FIELD = "_since"
_COUNTRY_FIELD = "c:"
_COUNTRY_SINCE_FIELD = "_country_since"
_COUNTRY_FIELD_COUNT = 676 + 1
_REFRESH_SECONDS = 6 * 3600
_PRUNE_INTERVAL_SECONDS = 6 * 3600
_MAX_TRACKED_FLOWS = 4096
_BASELINE_WRITE_CHUNK = 32


def _always_current() -> bool:
    return True


@dataclass(frozen=True, slots=True)
class Candidate:

    flow_id: str
    src: str
    dst_tag: str
    net_tag: str
    dport: int
    total_bytes: int
    country_code: str | None = None
    country_name: str | None = None


@dataclass(slots=True)
class _Followed:
    device_id: str
    src: str
    dst_tag: str
    dport: int
    first_seen: float
    bytes_at_first_seen: int
    last_bytes: int
    alerted: bool = False
    country_code: str | None = None
    country_name: str | None = None
    country_unfamiliar: bool | None = None


@dataclass(frozen=True, slots=True)
class NoveltySettings:
    baseline_seconds: int
    warmup_seconds: int
    max_per_device: int
    session_seconds: int
    max_bytes_per_second: float
    cooldown_seconds: int

    @classmethod
    def from_config(cls) -> NoveltySettings:
        from ..core.config import get_config

        mon = get_config().monitoring
        return cls(
            baseline_seconds=max(1, int(mon.ML_DEST_NOVELTY_BASELINE_DAYS)) * 86400,
            warmup_seconds=max(0, int(mon.ML_DEST_NOVELTY_WARMUP_DAYS)) * 86400,
            max_per_device=max(16, int(mon.ML_DEST_NOVELTY_MAX_PER_DEVICE)),
            session_seconds=max(1, int(mon.ML_DEST_NOVELTY_SESSION_MINUTES)) * 60,
            max_bytes_per_second=max(
                0.0, float(mon.ML_DEST_NOVELTY_MAX_BYTES_PER_SECOND)
            ),
            cooldown_seconds=max(0, int(mon.ML_DEST_NOVELTY_ALERT_COOLDOWN_MINUTES))
            * 60,
        )


def network_of(dst: str, prefix_v4: int, prefix_v6: int) -> str | None:
    try:
        addr = ipaddress.ip_address(dst)
    except ValueError:
        return None
    if addr.version == 4:
        prefix = min(32, max(8, prefix_v4))
    else:
        prefix = min(128, max(16, prefix_v6))
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def is_public_destination(dst: str) -> bool:
    try:
        addr = ipaddress.ip_address(dst)
    except ValueError:
        return False
    return bool(addr.is_global) and not addr.is_multicast


def candidate_flows(
    flows: Iterable[Any],
    *,
    exclude_sources: frozenset[str] | set[str] = frozenset(),
    prefix_v4: int = 24,
    prefix_v6: int = 48,
    country_lookup: Callable[[str], dict | None] | None = None,
) -> list[Candidate]:
    from ..network.traffic_accounting._crypto import iphash
    from .volumetric import is_router_local_source

    router_sources: dict[str, bool] = {}
    tags: dict[str, tuple[str, str, str | None, str | None] | None] = {}
    out: list[Candidate] = []
    for f in flows:
        if getattr(f, "protocol", "") != "tcp":
            continue
        src = f.orig_src
        dst = f.orig_dst
        if src not in router_sources:
            router_sources[src] = is_router_local_source(src, exclude_sources)
        if router_sources[src]:
            continue
        if dst in exclude_sources:
            continue
        if dst not in tags:
            computed: tuple[str, str, str | None, str | None] | None = None
            if is_public_destination(dst):
                net = network_of(dst, prefix_v4, prefix_v6)
                if net is not None:
                    geo = country_lookup(dst) if country_lookup is not None else None
                    country = (geo or {}).get("country_code")
                    if (
                        not isinstance(country, str)
                        or len(country) != 2
                        or not country.isascii()
                        or not country.isalpha()
                    ):
                        country = None
                    name = (geo or {}).get("country_name")
                    name = (
                        " ".join(name.split())[:80] if isinstance(name, str) else None
                    )
                    computed = (iphash(dst), iphash(f"net:{net}"), country, name)
            tags[dst] = computed
        pair = tags[dst]
        if pair is None:
            continue
        out.append(
            Candidate(
                flow_id=f.flow_id,
                src=src,
                dst_tag=pair[0],
                net_tag=pair[1],
                dport=int(f.orig_dport),
                total_bytes=int(f.orig_bytes) + int(f.reply_bytes),
                country_code=pair[2].upper() if pair[2] is not None else None,
                country_name=pair[3] if pair[2] is not None else None,
            )
        )
    return out


class BaselineStore(Protocol):

    async def load(
        self, fields_by_device: dict[str, list[str]]
    ) -> dict[str, tuple[dict[str, float], int]]:
        ...

    async def save(self, writes: dict[str, dict[str, int]], ttl_seconds: int) -> None:
        ...

    async def prune(self, device_id: str, cutoff: float, cap: int) -> int:
        ...


class RedisBaselineStore:

    def __init__(
        self, client: Any, *, is_current: Callable[[], bool] = _always_current
    ) -> None:
        self._client = client
        self._is_current = is_current

    @staticmethod
    def _key(device_id: str) -> str:
        from ..core.database_keys import DatabaseKeys

        return DatabaseKeys.traffic_dest_novelty_key(device_id)

    async def load(
        self, fields_by_device: dict[str, list[str]]
    ) -> dict[str, tuple[dict[str, float], int]]:
        devices = list(fields_by_device)
        if not devices:
            return {}
        pipe = self._client.pipeline(transaction=False)
        for dev in devices:
            pipe.hmget(self._key(dev), fields_by_device[dev])
            pipe.hlen(self._key(dev))
        raw = await pipe.execute()
        out: dict[str, tuple[dict[str, float], int]] = {}
        for i, dev in enumerate(devices):
            values = raw[2 * i] or []
            length = int(raw[2 * i + 1] or 0)
            present: dict[str, float] = {}
            for field, value in zip(fields_by_device[dev], values, strict=False):
                epoch = _as_epoch(value)
                if epoch is not None:
                    present[field] = epoch
            out[dev] = (present, length)
        return out

    async def save(self, writes: dict[str, dict[str, int]], ttl_seconds: int) -> None:
        pending = ((dev, mapping) for dev, mapping in writes.items() if mapping)
        while chunk := list(islice(pending, _BASELINE_WRITE_CHUNK)):
            if not self._is_current():
                return
            pipe = self._client.pipeline(transaction=True)
            for dev, mapping in chunk:
                key = self._key(dev)
                pipe.hset(key, mapping={k: str(v) for k, v in mapping.items()})
                pipe.expire(key, ttl_seconds)
            await pipe.execute()

    async def prune(self, device_id: str, cutoff: float, cap: int) -> int:
        if not self._is_current():
            return 0
        key = self._key(device_id)
        raw = await self._client.hgetall(key)
        entries: list[tuple[float, str]] = []
        drop: list[str] = []
        for field, value in (raw or {}).items():
            name = field.decode() if isinstance(field, bytes) else str(field)
            if name in (_SINCE_FIELD, _COUNTRY_SINCE_FIELD):
                continue
            epoch = _as_epoch(value)
            if epoch is None or epoch < cutoff:
                drop.append(name)
            elif not name.startswith(_COUNTRY_FIELD):
                entries.append((epoch, name))
        excess = len(entries) - cap
        if excess > 0:
            entries.sort()
            drop.extend(name for _epoch, name in entries[:excess])
        if drop and self._is_current():
            await self._client.hdel(key, *drop)
            return len(drop)
        return 0


def _as_epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class DestinationNoveltyTracker:

    def __init__(self, *, clock: Any = time.time) -> None:
        self._clock = clock
        self._followed: dict[str, _Followed] = {}
        self._last_alert: dict[str, float] = {}
        self._last_prune: dict[str, float] = {}
        self.stats: dict[str, int] = {
            "polls": 0,
            "new_destinations": 0,
            "followed_flows": 0,
            "events": 0,
            "warming_devices": 0,
        }
        self.last_new_destinations: dict[str, int] = {}

    def reset_tracking(self) -> None:
        self._followed.clear()
        self._last_alert.clear()
        self._last_prune.clear()
        self.last_new_destinations.clear()
        self.stats["followed_flows"] = 0
        self.stats["warming_devices"] = 0

    def unfamiliar_destinations(self) -> dict[tuple[str, str], tuple[str, str | None]]:
        return {
            (flow.src, flow.dst_tag): (flow.country_code, flow.country_name)
            for flow in self._followed.values()
            if flow.country_unfamiliar is True and flow.country_code is not None
        }

    async def observe(
        self,
        candidates: list[Candidate],
        device_ids: dict[str, str],
        store: BaselineStore,
        settings: NoveltySettings,
        *,
        is_current: Callable[[], bool] = _always_current,
    ) -> list[dict[str, Any]]:
        if not is_current():
            return []
        now = float(self._clock())
        self.stats["polls"] += 1

        by_device: dict[str, list[Candidate]] = defaultdict(list)
        for cand in candidates:
            dev = device_ids.get(cand.src)
            if dev:
                by_device[dev].append(cand)

        fields_by_device: dict[str, list[str]] = {}
        for dev, cands in by_device.items():
            fields = {_SINCE_FIELD, _COUNTRY_SINCE_FIELD}
            for c in cands:
                fields.add(_ADDR_FIELD + c.dst_tag)
                fields.add(_NET_FIELD + c.net_tag)
                if c.country_code and not dev.startswith("ip:"):
                    fields.add(_COUNTRY_FIELD + c.country_code)
            fields_by_device[dev] = sorted(fields)

        loaded = await store.load(fields_by_device)
        if not is_current():
            return []
        live_owners = {cand.flow_id: device_ids.get(cand.src) for cand in candidates}
        self._followed = {
            flow_id: followed
            for flow_id, followed in self._followed.items()
            if live_owners.get(flow_id) == followed.device_id
        }
        cutoff = now - settings.baseline_seconds
        writes, prune_devices, warming = self._plan_baseline_update(
            by_device, loaded, now, cutoff, settings
        )
        try:
            await store.save(writes, settings.baseline_seconds)
            for dev in prune_devices:
                if not is_current():
                    return []
                try:
                    await store.prune(dev, cutoff, settings.max_per_device)
                except Exception as exc:  # noqa: BLE001
                    _logger.debug(
                        "destination baseline prune failed: %s", type(exc).__name__
                    )
                else:
                    self._last_prune[dev] = now
            if not is_current():
                return []

            for cand in candidates:
                followed = self._followed.get(cand.flow_id)
                if followed is not None:
                    followed.last_bytes = max(followed.last_bytes, cand.total_bytes)

            events = self._judge_followed(now, settings)
        finally:
            self._bound_followed()

        self.stats["warming_devices"] = warming
        self.stats["followed_flows"] = len(self._followed)
        self.stats["events"] += len(events)
        return events

    def _plan_baseline_update(
        self,
        by_device: dict[str, list[Candidate]],
        loaded: dict[str, tuple[dict[str, float], int]],
        now: float,
        cutoff: float,
        settings: NoveltySettings,
    ) -> tuple[dict[str, dict[str, int]], list[str], int]:
        writes: dict[str, dict[str, int]] = {}
        prune_devices: list[str] = []
        warming = 0
        self.last_new_destinations = {}

        for dev, cands in by_device.items():
            present, length = loaded.get(dev, ({}, 0))
            since = present.get(_SINCE_FIELD)
            dev_writes: dict[str, int] = {}
            if since is None:
                since = now
                dev_writes[_SINCE_FIELD] = int(now)
            warm = (now - since) >= settings.warmup_seconds
            if not warm:
                warming += 1

            def _known(field: str) -> bool:
                seen = present.get(field)
                return seen is not None and seen >= cutoff

            new_addrs: set[str] = set()
            country_since = present.get(_COUNTRY_SINCE_FIELD)
            country_warm = (
                country_since is not None
                and now - country_since >= settings.warmup_seconds
            )
            for c in cands:
                addr_field = _ADDR_FIELD + c.dst_tag
                net_field = _NET_FIELD + c.net_tag
                if not _known(addr_field):
                    new_addrs.add(c.dst_tag)
                country_field = None
                if c.country_code and not dev.startswith("ip:"):
                    country_field = _COUNTRY_FIELD + c.country_code
                    if country_since is None:
                        dev_writes[_COUNTRY_SINCE_FIELD] = int(now)
                if warm and c.flow_id not in self._followed and not _known(net_field):
                    self._followed[c.flow_id] = _Followed(
                        device_id=dev,
                        src=c.src,
                        dst_tag=c.dst_tag,
                        dport=c.dport,
                        first_seen=now,
                        bytes_at_first_seen=c.total_bytes,
                        last_bytes=c.total_bytes,
                        country_code=c.country_code,
                        country_name=c.country_name,
                        country_unfamiliar=(
                            not _known(country_field)
                            if country_field is not None and country_warm
                            else None
                        ),
                    )
                for field in (addr_field, net_field, country_field):
                    if field is None:
                        continue
                    seen = present.get(field)
                    if seen is None or now - seen >= _REFRESH_SECONDS:
                        dev_writes[field] = int(now)
            if dev_writes:
                writes[dev] = dev_writes
            self.last_new_destinations[dev] = len(new_addrs)
            self.stats["new_destinations"] += len(new_addrs)

            projected = (
                length
                - int(_SINCE_FIELD in present)
                + sum(
                    field not in (_SINCE_FIELD, _COUNTRY_SINCE_FIELD)
                    and not field.startswith(_COUNTRY_FIELD)
                    and field not in present
                    for field in dev_writes
                )
            )
            cap_with_countries = settings.max_per_device + (
                _COUNTRY_FIELD_COUNT if country_since is not None else 0
            )
            if projected > cap_with_countries or (
                now - self._last_prune.get(dev, 0.0) >= _PRUNE_INTERVAL_SECONDS
            ):
                prune_devices.append(dev)
        return writes, prune_devices, warming

    def _judge_followed(
        self, now: float, settings: NoveltySettings
    ) -> list[dict[str, Any]]:
        qualifying: dict[str, list[tuple[_Followed, float, int]]] = defaultdict(list)
        for followed in self._followed.values():
            if followed.alerted:
                continue
            duration = now - followed.first_seen
            if duration < settings.session_seconds:
                continue
            moved = max(0, followed.last_bytes - followed.bytes_at_first_seen)
            if moved / duration > settings.max_bytes_per_second:
                continue
            qualifying[followed.device_id].append((followed, duration, moved))

        events: list[dict[str, Any]] = []
        stamp = datetime.fromtimestamp(now, tz=UTC)
        for dev, sessions in qualifying.items():
            for followed, _d, _m in sessions:
                followed.alerted = True
            last = self._last_alert.get(dev)
            if last is not None and now - last < settings.cooldown_seconds:
                continue
            self._last_alert[dev] = now
            followed, duration, moved = max(
                sessions, key=lambda s: (s[0].country_unfamiliar is True, s[1])
            )
            minutes = round(duration / 60.0, 1)
            event: dict[str, Any] = {
                "event_type": EVENT_TYPE,
                "source_ip": followed.src,
                "session_minutes": minutes,
                "session_bytes": moved,
                "bytes_per_second": round(moved / duration, 2) if duration else 0.0,
                "dest_port": followed.dport,
                "dest_tag": followed.dst_tag,
                "novel_sessions": len(sessions),
                "new_destinations": self.last_new_destinations.get(dev, 0),
                "metric_name": "session_minutes",
                "value": minutes,
                "timestamp": stamp,
                "source": "traffic_accounting",
            }
            if not dev.startswith("ip:"):
                event["source_mac"] = dev
            if followed.country_code:
                event["destination_country_code"] = followed.country_code
                if followed.country_name:
                    event["destination_country_name"] = followed.country_name
            if followed.country_unfamiliar is not None:
                event["destination_country_unfamiliar"] = followed.country_unfamiliar
                event["country_baseline_days"] = settings.baseline_seconds / 86400
            events.append(event)
        return events

    def _bound_followed(self) -> None:
        excess = len(self._followed) - _MAX_TRACKED_FLOWS
        if excess > 0:
            for flow_id in list(self._followed)[:excess]:
                del self._followed[flow_id]
        if len(self._last_alert) > _MAX_TRACKED_FLOWS:
            for dev in list(self._last_alert)[: len(self._last_alert) // 2]:
                del self._last_alert[dev]
        if len(self._last_prune) > _MAX_TRACKED_FLOWS:
            self._last_prune.clear()

    def get_stats(self) -> dict[str, int]:
        return dict(self.stats)


destination_novelty_tracker = DestinationNoveltyTracker()


__all__ = [
    "EVENT_TYPE",
    "BaselineStore",
    "Candidate",
    "DestinationNoveltyTracker",
    "NoveltySettings",
    "RedisBaselineStore",
    "candidate_flows",
    "destination_novelty_tracker",
    "is_public_destination",
    "network_of",
]
