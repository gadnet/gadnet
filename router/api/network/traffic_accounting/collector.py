from __future__ import annotations

import asyncio
import ipaddress
import platform
from collections import OrderedDict, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import islice
from time import monotonic

from ...core.database_keys import DatabaseKeys
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system import run_command_with_timeout
from ..geoip_service import GEOIP_DB_PATH, GeoIPService
from ._crypto import encrypt_ip, iphash
from .classify import classify_destination, own_addresses
from .observed_reply import INTERNET_REPLY_FIELD
from .parser import ConntrackFlow, parse_conntrack_extended

_logger = get_module_logger(__name__)

_IS_WINDOWS = platform.system() == "Windows"
_PARSE_OFFLOAD_THRESHOLD_BYTES = 64 * 1024
_FLUSH_CHUNK = 500
_SOURCE_LOOKUP_CHUNK = 8
_UNRESOLVED_CACHE_MAX = 4096
_WORKING_SET_TTL_SEC = 6 * 3600
_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"


def _current_boot_id() -> str | None:
    try:
        with open(_BOOT_ID_PATH, encoding="ascii") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def _is_loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


class _Delta:

    __slots__ = ("bytes_in", "bytes_out", "new_conn")

    def __init__(self) -> None:
        self.bytes_out = 0
        self.bytes_in = 0
        self.new_conn = 0


@dataclass(frozen=True)
class _TrafficBuckets:
    timestamp: str
    destination_ttl: int
    flow_ttl: int
    flow_hour: int
    series_bucket: int
    series_interval: int
    mode_epoch: str
    history_ttl: int = 0


class _TrafficAccountingCollector:

    def __init__(self) -> None:
        self._working_set: dict[str, tuple[int, int]] = {}
        self._primed = False
        self._working_set_mode_revision: int | None = None
        self._restored: dict[str, tuple[int, int]] | None = None
        self._restore_checked = False
        self._polls_total = 0
        self._flush_failures = 0
        self._zero_bytes_warned = False
        self._no_byte_accounting = False
        self._flow_paused_bucket: int | None = None
        self._unresolved_until: OrderedDict[str, float] = OrderedDict()
        self._novelty_candidates: list = []
        self._novelty_geoip = GeoIPService()
        self._novelty_geoip_stamp: tuple[int, int, int, int] | None = None
        self._active_connections: dict[str, int] = {}
        self._last_sample_at: float | None = None

    async def poll_once(self) -> None:
        try:
            mode = self._mode()
            revision = self._mode_revision()
            self._prepare_mode_revision(revision)
            if mode == "off" or _IS_WINDOWS:
                return
            if not self._restore_checked:
                await self._restore_working_set()
            if revision != self._mode_revision():
                return
            raw = await self._run_conntrack()
            if raw is None or revision != self._mode_revision():
                return
            sampled_at = monotonic()
            if mode == "per-device" and self._novelty_enabled():
                await self._refresh_novelty_geoip()
            deltas = await self._parse_and_compute(raw)
            previous_sample_at, self._last_sample_at = self._last_sample_at, sampled_at
            if revision != self._mode_revision():
                return
            await self._publish_accounting_state()
            if revision != self._mode_revision():
                return
            resolved: dict[str, str | None] = {}
            if deltas:
                resolved = await self._flush_deltas(
                    deltas, mode=mode, mode_revision=revision
                )
                if revision != self._mode_revision():
                    return
            unfamiliar_destinations = {}
            if mode == "per-device" and self._novelty_enabled():
                try:
                    unfamiliar_destinations = (
                        await self._emit_destination_novelty(revision, resolved) or {}
                    )
                except Exception as nexc:  # noqa: BLE001
                    _logger.debug("destination novelty signal skipped: %s", nexc)
            if revision != self._mode_revision():
                return
            if deltas:
                if mode == "per-device" and self._volumetric_signal_enabled():
                    try:
                        self._emit_volumetric_signal(deltas)
                    except Exception as vexc:  # noqa: BLE001
                        _logger.debug("volumetric signal skipped: %s", vexc)
                if mode == "per-device" and self._device_events_enabled():
                    try:
                        interval = (
                            sampled_at - previous_sample_at
                            if previous_sample_at is not None
                            else self._poll_interval_seconds()
                        )
                        self._emit_device_traffic(
                            deltas,
                            interval_seconds=interval,
                            unfamiliar_destinations=unfamiliar_destinations,
                        )
                    except Exception as dexc:  # noqa: BLE001
                        _logger.debug("device traffic signal skipped: %s", dexc)
            self._polls_total += 1
        except Exception as exc:  # noqa: BLE001
            self._flush_failures += 1
            _logger.warning("traffic accounting poll failed: %s", type(exc).__name__)

    def _mode(self) -> str:
        from ...core.config import get_config

        return get_config().monitoring.TRAFFIC_ACCT_MODE

    def _mode_revision(self) -> int:
        from ...core.config import get_config

        return get_config().monitoring.traffic_acct_mode_revision

    def _mode_epoch(self) -> str:
        from ...core.config import get_config

        return get_config().monitoring.traffic_acct_mode_epoch

    def _prepare_mode_revision(self, revision: int) -> None:
        if self._working_set_mode_revision == revision:
            return
        if self._working_set_mode_revision is not None or revision:
            from ...detection.destination_novelty import destination_novelty_tracker

            self._working_set.clear()
            self._restored = None
            self._primed = False
            self._restore_checked = True
            self._novelty_candidates.clear()
            self._active_connections.clear()
            self._last_sample_at = None
            destination_novelty_tracker.reset_tracking()
        self._working_set_mode_revision = revision

    def _conntrack_bin(self) -> str:
        from ...core.config import get_config

        return get_config().network.CONNTRACK_BIN

    def _retention_seconds(self) -> int:
        from ...core.config import get_config

        return get_config().monitoring.effective_aggregate_ttl_seconds()

    def _history_ttl_seconds(self) -> int:
        from ...core.config import get_config

        days = int(get_config().monitoring.TRAFFIC_ACCT_HISTORY_DAYS)
        return days * 86400 + 3600 if days > 0 else 0

    def _flow_ttl_seconds(self) -> int:
        from ...core.config import get_config

        return get_config().monitoring.effective_flow_ttl_seconds()

    def _bucket_seconds(self) -> int:
        from ...core.config import get_config

        return max(60, int(get_config().monitoring.TRAFFIC_ACCT_BUCKET_SECONDS))

    def _flow_enabled(self) -> bool:
        from ...core.config import get_config

        return get_config().monitoring.flow_enabled

    def _flow_keyspace_cap(self) -> int:
        from ...core.config import get_config

        return int(get_config().monitoring.TRAFFIC_ACCT_FORENSIC_REDIS_KEY_CAP)

    def _max_tracked_flows(self) -> int:
        from ...core.config import get_config

        return max(1024, int(get_config().monitoring.TRAFFIC_ACCT_MAX_TRACKED_FLOWS))

    def _volumetric_signal_enabled(self) -> bool:
        from ...core.config import get_config

        return bool(
            getattr(get_config().monitoring, "DDOS_ANOMALY_SIGNAL_ENABLED", False)
        )

    def _device_events_enabled(self) -> bool:
        from ...core.config import get_config

        return bool(getattr(get_config().monitoring, "ML_DEVICE_EVENTS_ENABLED", True))

    def _novelty_enabled(self) -> bool:
        from ...core.config import get_config

        return bool(getattr(get_config().monitoring, "ML_DEST_NOVELTY_ENABLED", True))

    async def _refresh_novelty_geoip(self) -> None:
        try:
            stat = GEOIP_DB_PATH.stat()
        except FileNotFoundError:
            self._novelty_geoip.close()
            self._novelty_geoip_stamp = None
            return
        except OSError:
            return
        stamp = (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)
        if stamp != self._novelty_geoip_stamp:
            await self._novelty_geoip.reinitialize()
            self._novelty_geoip_stamp = stamp

    async def _emit_destination_novelty(
        self, mode_revision: int, resolved: dict[str, str | None]
    ) -> dict[tuple[str, str], tuple[str, str | None]]:
        from ...core.database import db
        from ...detection.destination_novelty import (
            NoveltySettings,
            RedisBaselineStore,
            destination_novelty_tracker,
        )
        from ...detection.volumetric import publish_detection_events

        def is_current() -> bool:
            return (
                mode_revision == self._mode_revision()
                and self._mode() == "per-device"
                and self._novelty_enabled()
            )

        candidates = self._novelty_candidates
        client = getattr(getattr(db, "redis_backend", None), "client", None)
        if client is None:
            return {}
        sources = {c.src for c in candidates}
        resolved.update(
            await self._resolve_sources(sources.difference(resolved), mode_revision)
        )
        if not is_current():
            return {}
        device_ids = {ip: resolved.get(ip) or f"ip:{ip}" for ip in sources}
        events = await destination_novelty_tracker.observe(
            candidates,
            device_ids,
            RedisBaselineStore(client, is_current=is_current),
            NoveltySettings.from_config(),
            is_current=is_current,
        )
        if events and is_current():
            publish_detection_events(events)
            _logger.info(
                "destination novelty: %d long session(s) to new networks",
                len(events),
            )
        return (
            destination_novelty_tracker.unfamiliar_destinations()
            if is_current()
            else {}
        )

    def _poll_interval_seconds(self) -> float:
        from ...core.config import get_config

        return max(
            1.0,
            float(get_config().monitoring.TRAFFIC_ACCT_POLL_INTERVAL_SECONDS),
        )

    def _router_own_sources(self) -> frozenset[str]:
        try:
            from .classify import own_addresses

            return own_addresses()
        except Exception:  # noqa: BLE001
            return frozenset()

    def _emit_volumetric_signal(self, deltas: dict[tuple[str, str], _Delta]) -> None:
        from ...core.config import get_config
        from ...detection.volumetric import (
            aggregate_by_source,
            publish_volumetric_events,
            volumetric_events,
        )

        mon = get_config().monitoring
        per_source = aggregate_by_source(
            deltas, exclude_sources=self._router_own_sources()
        )
        events = volumetric_events(
            per_source,
            interval_seconds=self._poll_interval_seconds(),
            conn_rate_threshold=float(getattr(mon, "DDOS_ANOMALY_NEW_CONN_RATE", 0.0)),
            bytes_rate_threshold=float(getattr(mon, "DDOS_ANOMALY_BYTES_RATE", 0.0)),
        )
        if events:
            publish_volumetric_events(events)
            _logger.warning(
                "volumetric flood signal: %d device(s) over rate ceiling",
                len(events),
            )

    def _emit_device_traffic(
        self,
        deltas: dict[tuple[str, str], _Delta],
        *,
        interval_seconds: float | None = None,
        unfamiliar_destinations: (
            dict[tuple[str, str], tuple[str, str | None]] | None
        ) = None,
    ) -> None:
        from ...detection.volumetric import (
            device_destination_events,
            publish_detection_events,
        )

        events = device_destination_events(
            deltas,
            router_ips=self._router_own_sources(),
            interval_seconds=(
                self._poll_interval_seconds()
                if interval_seconds is None
                else interval_seconds
            ),
        )
        uploads: dict[str, dict[tuple[str, str | None], int]] = defaultdict(
            lambda: defaultdict(int)
        )
        if unfamiliar_destinations:
            sources = {src for src, _ in unfamiliar_destinations}
            for (src, dst), delta in deltas.items():
                if src not in sources or delta.bytes_out <= 0:
                    continue
                country = unfamiliar_destinations.get((src, iphash(dst)))
                if country is not None:
                    uploads[src][country] += delta.bytes_out
        for event in events:
            active = self._active_connections.get(event["source_ip"])
            if active is not None:
                event["active_connections"] = active
            if countries := uploads.get(event["source_ip"]):
                (code, name), sent = max(countries.items(), key=lambda item: item[1])
                internet_sent = (
                    event["traffic_by_destination"]
                    .get("internet", {})
                    .get("bytes_out", 0)
                )
                if internet_sent > 0 and sent * 2 > internet_sent:
                    event["upload_country"] = {
                        "destination_country_code": code,
                        "destination_country_name": name,
                        "destination_country_unfamiliar": True,
                        "upload_share": round(sent / internet_sent, 3),
                    }
        if events:
            publish_detection_events(events)
            _logger.debug("device traffic signal: %d active device(s)", len(events))

    async def _run_conntrack(self) -> str | None:
        from ..conntrack_broker import snapshot

        shared = await snapshot()
        if shared is not None:
            return shared.raw.decode("ascii")
        cmd = ["doas", self._conntrack_bin(), "-L", "-o", "extended"]
        try:
            rc, stdout, _stderr = await run_command_with_timeout(cmd, timeout=10.0)
        except FileNotFoundError:
            _logger.warning(
                "conntrack binary missing — install conntrack-tools via apk "
                "(image/build-lib/alpine-packages.sh)"
            )
            return None
        if rc not in (0, 1):
            _logger.debug("conntrack -L rc=%d", rc)
            return None
        try:
            return stdout.decode("utf-8", "replace") if stdout else ""
        except Exception:  # noqa: BLE001
            return ""

    async def _parse_and_compute(self, raw: str) -> dict[tuple[str, str], _Delta]:
        if len(raw) >= _PARSE_OFFLOAD_THRESHOLD_BYTES:
            return await asyncio.to_thread(self._parse_and_compute_sync, raw)
        return self._parse_and_compute_sync(raw)

    def _parse_and_compute_sync(self, raw: str) -> dict[tuple[str, str], _Delta]:
        flows = parse_conntrack_extended(raw)
        from collections import Counter

        own = self._router_own_sources()
        self._active_connections = dict(
            Counter(
                f.orig_src
                for f in flows
                if f.orig_dst not in own
                and not _is_loopback(f.orig_src)
                and not _is_loopback(f.orig_dst)
            )
        )
        self._warn_if_no_accounting(flows)
        self._novelty_candidates = self._novelty_reduce(flows)
        return self._compute_deltas(flows)

    def _novelty_reduce(self, flows: list[ConntrackFlow]) -> list:
        try:
            if self._mode() != "per-device" or not self._novelty_enabled():
                return []
            from ...core.config import get_config
            from ...detection.destination_novelty import candidate_flows

            mon = get_config().monitoring
            return candidate_flows(
                flows,
                exclude_sources=self._router_own_sources(),
                prefix_v4=int(mon.ML_DEST_NOVELTY_PREFIX_V4),
                prefix_v6=int(mon.ML_DEST_NOVELTY_PREFIX_V6),
                country_lookup=(
                    self._novelty_geoip.lookup_country
                    if self._novelty_geoip.available
                    else None
                ),
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("destination novelty reduce skipped: %s", exc)
            return []

    def _warn_if_no_accounting(self, flows: list[ConntrackFlow]) -> None:
        if not flows:
            return
        all_zero = all(f.orig_bytes == 0 and f.reply_bytes == 0 for f in flows)
        self._no_byte_accounting = all_zero
        if all_zero and not self._zero_bytes_warned:
            self._zero_bytes_warned = True
            _logger.warning(
                "conntrack reported %d flows but zero bytes on all of them — "
                "the net.netfilter.nf_conntrack_acct sysctl is almost "
                "certainly off. Traffic Destinations will show no volume "
                "until it is enabled (CONNTRACK_ACCT in system.conf, applied "
                "by scripts/deployment/init.d/iptables-base).",
                len(flows),
            )

    async def _publish_accounting_state(self) -> None:
        from ...core.database import db

        try:
            client = db.redis_backend.client
            if client is None:
                return
            key = DatabaseKeys.TRAFFIC_ACCT_NO_BYTES_KEY
            if self._no_byte_accounting:
                ttl = int(self._poll_interval_seconds() * 4) + 60
                await client.set(key, "1", ex=ttl)
            else:
                await client.delete(key)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic accounting state publish failed: %s", exc)

    def _compute_deltas(
        self, flows: list[ConntrackFlow]
    ) -> dict[tuple[str, str], _Delta]:
        new_ws: dict[str, tuple[int, int]] = {}
        out: dict[tuple[str, str], _Delta] = defaultdict(_Delta)
        priming = not self._primed
        restored, self._restored = self._restored, None

        for f in flows:
            if _is_loopback(f.orig_src) or _is_loopback(f.orig_dst):
                continue
            new_ws[f.flow_id] = (f.orig_bytes, f.reply_bytes)
            if priming:
                continue
            prev = self._working_set.get(f.flow_id)
            if prev is None and restored is not None:
                prev = restored.get(iphash(f.flow_id))
            if prev is None:
                d_out, d_in, new_conn = f.orig_bytes, f.reply_bytes, 1
            elif f.orig_bytes < prev[0] or f.reply_bytes < prev[1]:
                d_out, d_in, new_conn = f.orig_bytes, f.reply_bytes, 1
            else:
                d_out = f.orig_bytes - prev[0]
                d_in = f.reply_bytes - prev[1]
                new_conn = 0
            if d_out or d_in or new_conn:
                agg = out[(f.orig_src, f.orig_dst)]
                agg.bytes_out += d_out
                agg.bytes_in += d_in
                agg.new_conn += new_conn

        cap = self._max_tracked_flows()
        if len(new_ws) > cap:
            for key in list(new_ws.keys())[: len(new_ws) - cap]:
                del new_ws[key]

        self._working_set = new_ws
        self._primed = True
        return out

    async def save_working_set(self) -> bool:
        boot_id = _current_boot_id()
        if not self._primed or not self._working_set or boot_id is None:
            return False
        if self._mode() == "off" or self._working_set_mode_revision not in (
            None,
            self._mode_revision(),
        ):
            return False
        from ...core.database import db

        flows = {iphash(fid): list(v) for fid, v in self._working_set.items()}
        try:
            await db.set(
                DatabaseKeys.TRAFFIC_ACCT_WORKING_SET_KEY,
                {
                    "boot_id": boot_id,
                    "mode": self._mode(),
                    "mode_epoch": self._mode_epoch(),
                    "flows": flows,
                },
                expire=_WORKING_SET_TTL_SEC,
                durable=False,
            )
            return True
        except Exception as exc:  # noqa: BLE001
            _logger.warning("traffic accounting working set save failed: %s", exc)
            return False

    async def _restore_working_set(self) -> None:
        self._restore_checked = True
        from ...core.database import db

        key = DatabaseKeys.TRAFFIC_ACCT_WORKING_SET_KEY
        try:
            saved = await db.get(key)
            if saved is not None:
                await db.delete(key)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic accounting working set read failed: %s", exc)
            return
        if not isinstance(saved, dict) or not isinstance(saved.get("flows"), dict):
            return
        boot_id = _current_boot_id()
        if (
            boot_id is None
            or saved.get("boot_id") != boot_id
            or saved.get("mode") != self._mode()
            or saved.get("mode_epoch", "") != self._mode_epoch()
        ):
            return
        restored: dict[str, tuple[int, int]] = {}
        for tag, value in saved["flows"].items():
            try:
                restored[str(tag)] = (int(value[0]), int(value[1]))
            except (TypeError, ValueError, IndexError):
                continue
        if restored:
            self._restored = restored
            self._primed = True
            _logger.info(
                "traffic accounting: resuming %d flows from the previous process",
                len(restored),
            )

    async def _flush_deltas(
        self,
        deltas: dict[tuple[str, str], _Delta],
        *,
        mode: str,
        mode_revision: int | None = None,
    ) -> dict[str, str | None]:
        from ...core.database import db

        aggregate = mode == "aggregate"
        if mode_revision is None:
            mode_revision = self._mode_revision()

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return {}

        if mode_revision != self._mode_revision():
            return {}
        client = db.redis_backend.client
        now = datetime.now(UTC)
        flow_enabled = not aggregate and self._flow_enabled()
        flow_hour = int(now.timestamp() // 3600)
        if flow_enabled:
            await self._maybe_pause_flow_overflow(client, flow_hour)
            if mode_revision != self._mode_revision():
                return {}
            flow_enabled = self._flow_paused_bucket != flow_hour

        interval = self._bucket_seconds()
        buckets = _TrafficBuckets(
            timestamp=now.isoformat(),
            destination_ttl=self._retention_seconds(),
            flow_ttl=self._flow_ttl_seconds() if flow_enabled else 0,
            flow_hour=flow_hour,
            series_bucket=int(now.timestamp()) // interval,
            series_interval=interval,
            mode_epoch=self._mode_epoch(),
            history_ttl=self._history_ttl_seconds(),
        )
        own = own_addresses()

        id_map: dict[str, str | None] = {}
        if not aggregate:
            sources = {src for src, _dst in deltas if src not in own}
            id_map = await self._resolve_sources(sources, mode_revision)

        enc_cache: dict[str, str] = {}
        rows = iter(deltas.items())
        while chunk := list(islice(rows, _FLUSH_CHUNK)):
            if mode_revision != self._mode_revision():
                return {}
            async with client.pipeline(transaction=True) as pipe:
                await pipe.watch(DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY)
                if mode_revision != self._mode_revision():
                    return {}
                pipe.multi()
                self._queue_traffic_chunk(
                    pipe, chunk, buckets, own, id_map, enc_cache, aggregate=aggregate
                )
                await pipe.execute()
        return id_map

    async def _resolve_sources(
        self, sources: Iterable[str], mode_revision: int
    ) -> dict[str, str | None]:
        from ...core.config import get_config

        pool_size = get_config().database.REDIS_MAX_CONNECTIONS
        chunk_size = min(_SOURCE_LOOKUP_CHUNK, max(1, pool_size // 4))
        resolved: dict[str, str | None] = {}
        pending = iter(sources)
        while chunk := list(islice(pending, chunk_size)):
            if mode_revision != self._mode_revision():
                return {}
            async with asyncio.TaskGroup() as group:
                tasks = {
                    ip: group.create_task(self._resolve_device_id(ip)) for ip in chunk
                }
            resolved.update((ip, task.result()) for ip, task in tasks.items())
        return resolved

    def _queue_traffic_chunk(
        self,
        pipe,
        chunk: list[tuple[tuple[str, str], _Delta]],
        buckets: _TrafficBuckets,
        own: frozenset[str],
        id_map: dict[str, str | None],
        enc_cache: dict[str, str],
        *,
        aggregate: bool,
    ) -> None:
        router_id = DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID
        series: dict[tuple[str, str], _Delta] = defaultdict(_Delta)
        for (src, dst), delta in chunk:
            if src in own:
                device_id = router_id
            elif aggregate:
                device_id = DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
            else:
                device_id = id_map.get(src) or f"ip:{src}"
            cls = classify_destination(dst, own)
            agg = series[(device_id, cls)]
            agg.bytes_out += delta.bytes_out
            agg.bytes_in += delta.bytes_in
            agg.new_conn += delta.new_conn
            dst_tag = iphash(dst)
            enc = enc_cache.get(dst)
            if enc is None:
                enc = enc_cache[dst] = encrypt_ip(dst)
            mac = (
                ""
                if aggregate or device_id.startswith("ip:") or device_id == router_id
                else device_id
            )
            self._queue_destination(
                pipe, device_id, dst_tag, delta, buckets, enc, cls, mac
            )

        series_ttl = buckets.destination_ttl + buckets.series_interval
        since_key = DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY
        pipe.set(
            since_key, str(buckets.series_bucket * buckets.series_interval), nx=True
        )
        pipe.expire(since_key, series_ttl)
        for (device_id, cls), delta in series.items():
            key = DatabaseKeys.traffic_series_key(device_id, buckets.series_bucket)
            if delta.bytes_out:
                pipe.hincrby(key, f"{cls}_out", delta.bytes_out)
            if delta.bytes_in:
                pipe.hincrby(key, f"{cls}_in", delta.bytes_in)
                if (
                    cls == "internet"
                    and not aggregate
                    and device_id
                    not in {router_id, DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID}
                    and not device_id.startswith("ip:")
                ):
                    pipe.hset(
                        key,
                        INTERNET_REPLY_FIELD,
                        f"{buckets.mode_epoch}|{buckets.timestamp}",
                    )
            if delta.new_conn:
                pipe.hincrby(key, f"{cls}_conn", delta.new_conn)
            pipe.expire(key, series_ttl)
            if buckets.history_ttl and not device_id.startswith("ip:"):
                hourly = DatabaseKeys.traffic_hourly_key(device_id, buckets.flow_hour)
                if delta.bytes_out:
                    pipe.hincrby(hourly, f"{cls}_out", delta.bytes_out)
                if delta.bytes_in:
                    pipe.hincrby(hourly, f"{cls}_in", delta.bytes_in)
                pipe.expire(hourly, buckets.history_ttl)

    def _queue_destination(
        self,
        pipe,
        device_id: str,
        dst_tag: str,
        delta: _Delta,
        buckets: _TrafficBuckets,
        enc: str,
        cls: str,
        mac: str,
    ) -> None:
        key = DatabaseKeys.traffic_dest_key(device_id, dst_tag)
        index = DatabaseKeys.traffic_dest_index_key(device_id)
        self._queue_destination_counters(pipe, key, delta, buckets.timestamp, enc, mac)
        pipe.hset(key, "cls", cls)
        pipe.expire(key, buckets.destination_ttl)

        total = delta.bytes_out + delta.bytes_in
        if total:
            pipe.zincrby(index, total, dst_tag)
        pipe.expire(index, buckets.destination_ttl)

        if buckets.flow_ttl:
            hour = buckets.flow_hour
            key = DatabaseKeys.traffic_flow_key(device_id, dst_tag, hour)
            index = DatabaseKeys.traffic_flow_index_key(device_id, hour)
            hours = DatabaseKeys.traffic_flow_hours_key(device_id)
            self._queue_destination_counters(
                pipe, key, delta, buckets.timestamp, enc, mac
            )
            pipe.expire(key, buckets.flow_ttl)
            if total:
                pipe.zincrby(index, total, dst_tag)
            pipe.expire(index, buckets.flow_ttl)
            pipe.zadd(hours, {str(hour): float(hour)})
            pipe.expire(hours, buckets.flow_ttl)

    @staticmethod
    def _queue_destination_counters(
        pipe,
        key: str,
        delta: _Delta,
        timestamp: str,
        enc: str,
        mac: str,
    ) -> None:
        if delta.bytes_out:
            pipe.hincrby(key, "bytes_out", delta.bytes_out)
        if delta.bytes_in:
            pipe.hincrby(key, "bytes_in", delta.bytes_in)
        if delta.new_conn:
            pipe.hincrby(key, "conn_count", delta.new_conn)
        pipe.hsetnx(key, "first_seen", timestamp)
        pipe.hset(key, "last_seen", timestamp)
        pipe.hsetnx(key, "ip_enc", enc)
        if mac:
            pipe.hset(key, "mac", mac)
        else:
            pipe.hsetnx(key, "mac", "")

    async def _maybe_pause_flow_overflow(self, client, ts_bucket: int) -> None:
        cap = self._flow_keyspace_cap()
        try:
            size = int(await client.dbsize())
        except Exception:  # noqa: BLE001
            return
        if size >= cap:
            if self._flow_paused_bucket != ts_bucket:
                self._flow_paused_bucket = ts_bucket
                try:
                    from ...infrastructure.logging.audit_logger import audit_logger

                    await audit_logger.log_security_event(
                        event_type="privacy.forensic_paused_overflow",
                        username="system",
                        details={
                            "redis_dbsize": size,
                            "cap": cap,
                            "ts_bucket": ts_bucket,
                        },
                        severity="high",
                    )
                except Exception as exc:  # noqa: BLE001
                    _logger.warning("forensic overflow audit emit failed: %s", exc)
        elif self._flow_paused_bucket is not None:
            self._flow_paused_bucket = None

    async def _resolve_device_id(self, src_ip: str) -> str | None:
        now = monotonic()
        expiry = self._unresolved_until.get(src_ip)
        if expiry is not None:
            if expiry > now:
                return None
            del self._unresolved_until[src_ip]

        mac = await self._mac_from_dhcp_lease(src_ip)
        if mac is None:
            mac = await self._mac_from_arp_snapshot(src_ip)
        if mac is None:
            self._remember_unresolved(src_ip, now)
        return mac

    async def _mac_from_dhcp_lease(self, src_ip: str) -> str | None:
        from ...core.database import db

        try:
            lease = await db.get(f"dhcp_lease_by_ip:{src_ip}")
        except Exception:  # noqa: BLE001
            return None
        if isinstance(lease, dict):
            mac = lease.get("mac_address")
            if isinstance(mac, str) and mac:
                try:
                    return DatabaseKeys.normalize_mac_for_key(mac)
                except ValueError:
                    return None
        return None

    async def _mac_from_arp_snapshot(self, src_ip: str) -> str | None:
        from ..utilities import get_mac_from_ip

        try:
            return await get_mac_from_ip(src_ip, allow_subprocess=False)
        except Exception:  # noqa: BLE001
            return None

    def _remember_unresolved(self, src_ip: str, now: float) -> None:
        interval = float(self._poll_interval_seconds())
        self._unresolved_until[src_ip] = now + max(30.0, interval * 4)
        self._unresolved_until.move_to_end(src_ip)
        if len(self._unresolved_until) > _UNRESOLVED_CACHE_MAX:
            self._unresolved_until.popitem(last=False)

    def get_stats(self) -> dict[str, int]:
        return {
            "polls_total": self._polls_total,
            "flush_failures": self._flush_failures,
            "tracked_flows": len(self._working_set),
        }

    @property
    def no_byte_accounting(self) -> bool:
        return self._no_byte_accounting


traffic_accounting_collector = _TrafficAccountingCollector()


async def no_byte_accounting_reported() -> bool:
    from ...core.database import db

    try:
        client = db.redis_backend.client
        if client is None:
            return False
        return bool(await client.exists(DatabaseKeys.TRAFFIC_ACCT_NO_BYTES_KEY))
    except Exception:  # noqa: BLE001
        return False


__all__ = ["no_byte_accounting_reported", "traffic_accounting_collector"]
