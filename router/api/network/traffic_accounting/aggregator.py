from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from heapq import nlargest
from ipaddress import IPv4Address, IPv6Address
from itertools import islice, product
from operator import itemgetter
from socket import AF_INET6, inet_ntop

from ...infrastructure.logging.logger_factory import get_module_logger
from ._crypto import decrypt_ip, iphash

_logger = get_module_logger(__name__)

CACHE_KEY_PREFIX = "traffic_dashboard_cache:"
_SNI_RECENT_KEY = "sni:observations:recent"
_SNI_RECENT_SCAN = 200
_INDEX_SCAN_MAX = 2000
_SUMMARY_MEMBERS_MAX = 20000
_SUMMARY_CHUNK = 2000
_SUMMARY_INDEX_CHUNK = 4
_TOP_TALKERS = 5

_PRUNE_ORPHAN_DESTINATIONS = """
local removed = 0
for i = 2, #KEYS do
    if redis.call('EXISTS', KEYS[i]) == 0 then
        removed = removed + redis.call('ZREM', KEYS[1], ARGV[i - 1])
    end
end
return removed
"""


def _decode(value: object) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return ""
    return value if isinstance(value, str) else str(value)


def _at_or_after(iso: str, moment: datetime) -> bool:
    try:
        ts = datetime.fromisoformat(iso)
    except ValueError:
        return False
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts >= moment


def _to_int(value: object) -> int:
    try:
        return int(_decode(value))
    except (TypeError, ValueError):
        return 0


def _destination_rank_key(direction: str):
    if direction == "upload":
        return itemgetter("bytes_out")
    if direction == "download":
        return itemgetter("bytes_in")
    return lambda row: row["bytes_out"] + row["bytes_in"]


@dataclass(frozen=True)
class DestinationVolume:
    since: datetime
    until: datetime
    bytes_out: int
    bytes_in: int
    observed_hours: int


class TrafficDestinationsAggregator:

    def _cache_ttl(self) -> int:
        from ...core.config import get_config

        return max(5, int(get_config().monitoring.TRAFFIC_ACCT_CACHE_TTL_SECONDS))

    async def _client(self):
        from ...core.database import db

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return None
        return db.redis_backend.client

    async def _build_sni_map(self, client) -> dict[str, str]:
        out: dict[str, str] = {}
        try:
            raw = await client.lrange(_SNI_RECENT_KEY, 0, _SNI_RECENT_SCAN - 1)
        except Exception:  # noqa: BLE001
            return out
        import json

        from ...infrastructure.security.crypto_utils import CryptoUtils

        for item in raw or []:
            try:
                data = json.loads(CryptoUtils.decrypt_data(_decode(item)))
            except (ValueError, TypeError):
                continue
            if isinstance(data, dict):
                dst = data.get("dst_ip")
                sni = data.get("sni")
                if dst and sni and dst not in out:
                    out[dst] = sni
        return out

    def _enrich(self, dst_ip: str, sni_map: dict[str, str]) -> tuple[str | None, dict]:
        from ..geoip_service import geoip_service

        domain = sni_map.get(dst_ip)
        geo = geoip_service.lookup_country(dst_ip, include_registered=True)
        if geo is None:
            geo = {"country_code": "XX", "country_name": "Local / Private"}
        return domain, geo

    async def _fill_reverse_dns(self, client, items: list[dict]) -> None:
        from ...core.config import get_config

        mon = get_config().monitoring
        if not getattr(mon, "TRAFFIC_ACCT_RDNS_ENABLED", True):
            return
        needed = {it["ip"] for it in items if it.get("ip") and not it.get("domain")}
        if not needed:
            return

        from .reverse_dns import resolve_ptr_batch

        ttl = max(60, int(getattr(mon, "TRAFFIC_ACCT_RDNS_TTL_SECONDS", 21600)))
        neg_ttl = min(ttl, 1800)
        try:
            rmap = await resolve_ptr_batch(client, needed, ttl=ttl, neg_ttl=neg_ttl)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("reverse-dns enrich failed: %s", exc)
            return
        if not rmap:
            return
        for it in items:
            if not it.get("domain"):
                name = rmap.get(it.get("ip"))
                if name:
                    it["domain"] = name

    async def _read_destinations(
        self, client, device_ids: list[str]
    ) -> AsyncIterator[tuple[str, str, dict]]:
        from ...core.database_keys import DatabaseKeys

        for start in range(0, len(device_ids), _SUMMARY_INDEX_CHUNK):
            devices = device_ids[start : start + _SUMMARY_INDEX_CHUNK]
            pipe = client.pipeline(transaction=False)
            for dev in devices:
                pipe.zrevrange(
                    DatabaseKeys.traffic_dest_index_key(dev),
                    0,
                    _SUMMARY_MEMBERS_MAX - 1,
                )
            members_all = await pipe.execute()
            pairs = (
                (dev, _decode(member))
                for dev, members in zip(devices, members_all, strict=False)
                for member in (members or ())
            )
            while chunk := list(islice(pairs, _SUMMARY_CHUNK)):
                async for row in self._read_destination_chunk(client, chunk):
                    yield row

    async def _read_destination_chunk(
        self, client, chunk: list[tuple[str, str]]
    ) -> AsyncIterator[tuple[str, str, dict]]:
        from ...core.database_keys import DatabaseKeys

        pipe = client.pipeline(transaction=False)
        for dev, tag in chunk:
            pipe.hgetall(DatabaseKeys.traffic_dest_key(dev, tag))
        rows = await pipe.execute()
        orphans: dict[str, list[str]] = {}
        for (dev, tag), row in zip(chunk, rows, strict=False):
            if not row:
                orphans.setdefault(dev, []).append(tag)
                continue
            yield dev, tag, {_decode(k): v for k, v in row.items()}

        if orphans:
            try:
                pipe = client.pipeline(transaction=False)
                for dev, tags in orphans.items():
                    index = DatabaseKeys.traffic_dest_index_key(dev)
                    keys = [DatabaseKeys.traffic_dest_key(dev, tag) for tag in tags]
                    pipe.eval(
                        _PRUNE_ORPHAN_DESTINATIONS, len(keys) + 1, index, *keys, *tags
                    )
                await pipe.execute()
            except Exception as exc:  # noqa: BLE001
                _logger.debug(
                    "traffic index orphan cleanup failed: %s", type(exc).__name__
                )

    async def _device_totals(self, client, device_ids: list[str]) -> dict[str, dict]:
        out: dict[str, dict] = {
            dev: {"bytes_out": 0, "bytes_in": 0, "conn_count": 0, "tags": set()}
            for dev in device_ids
        }
        async for dev, tag, h in self._read_destinations(client, device_ids):
            acc = out[dev]
            acc["bytes_out"] += _to_int(h.get("bytes_out"))
            acc["bytes_in"] += _to_int(h.get("bytes_in"))
            acc["conn_count"] += _to_int(h.get("conn_count"))
            acc["tags"].add(tag)
        return out

    async def _household_device_ids(self, client) -> list[str]:
        from ...core.database_keys import DatabaseKeys

        prefix = DatabaseKeys.TRAFFIC_DEST_INDEX_PREFIX
        skip = {
            DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID,
            DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID,
        }
        ids: dict[str, None] = {}
        async for key in client.scan_iter(match=f"{prefix}*", count=256):
            dev = _decode(key)[len(prefix) :]
            if dev and dev not in skip:
                ids[dev] = None
                if len(ids) >= _INDEX_SCAN_MAX:
                    break
        return list(ids)

    async def summarize(
        self,
        device_ids: list[str] | None,
        *,
        hours: int,
        classes: tuple[str, ...],
        limit: int,
        direction: str,
        now: datetime | None = None,
        include_destinations: bool = True,
    ) -> dict:
        from ...core.config import get_config
        from .classify import TRAFFIC_CLASSES

        mon = get_config().monitoring
        retention_hours = mon.effective_retention_hours()
        hours = max(1, min(int(hours), retention_hours))
        bucket_seconds = max(60, int(mon.TRAFFIC_ACCT_BUCKET_SECONDS))
        now = now or datetime.now(UTC)
        now_ts = int(now.timestamp())
        first_bucket = (now_ts - hours * 3600) // bucket_seconds
        last_bucket = now_ts // bucket_seconds
        since = datetime.fromtimestamp(first_bucket * bucket_seconds, UTC)
        selected = tuple(c for c in TRAFFIC_CLASSES if c in classes) or TRAFFIC_CLASSES

        result = self._empty_summary(
            device_ids, hours, since, now, bucket_seconds, retention_hours, selected
        )
        client = await self._client()
        if client is None:
            return result
        result["window"]["history_since"] = await self._series_since(client)
        if device_ids is None:
            device_ids = await self._household_device_ids(client)
        if not device_ids:
            return result

        buckets = range(first_bucket, last_bucket + 1)
        by_class, per_device, series = await self._read_period_totals(
            client, device_ids, buckets, selected
        )
        result["by_class"] = by_class
        result["series"] = [
            {
                "start": datetime.fromtimestamp(b * bucket_seconds, UTC).isoformat(),
                "bytes_out": series[b][0],
                "bytes_in": series[b][1],
            }
            for b in buckets
        ]
        result["summary"].update(
            total_bytes_out=sum(by_class[c]["bytes_out"] for c in selected),
            total_bytes_in=sum(by_class[c]["bytes_in"] for c in selected),
            total_connections=sum(by_class[c]["connections"] for c in selected),
        )
        if not include_destinations:
            return result

        merged = await self._merge_period_destinations(
            client, device_ids, since, selected
        )
        items = await self._period_destination_items(client, merged, limit, direction)

        talkers = sorted(
            ((d, t) for d, t in per_device.items() if t > 0),
            key=lambda kv: kv[1],
            reverse=True,
        )[:_TOP_TALKERS]
        top_talkers = [{"device_id": d, "total_bytes": t} for d, t in talkers]

        result.update(
            {
                "items": items,
                "count": len(items),
                "top_talkers": top_talkers,
            }
        )
        result["summary"]["unique_destinations"] = len(merged)
        result["summary"]["top_talker"] = top_talkers[0] if top_talkers else None
        return result

    async def _read_period_totals(
        self,
        client,
        device_ids: list[str],
        buckets: range,
        selected: tuple[str, ...],
    ) -> tuple[dict[str, dict[str, int]], dict[str, int], dict[int, list[int]]]:
        from ...core.database_keys import DatabaseKeys
        from .classify import TRAFFIC_CLASSES

        by_class = {
            c: {"bytes_out": 0, "bytes_in": 0, "connections": 0}
            for c in TRAFFIC_CLASSES
        }
        per_device: dict[str, int] = {}
        series = {b: [0, 0] for b in buckets}
        keys = product(device_ids, buckets)
        while chunk := list(islice(keys, _SUMMARY_CHUNK)):
            pipe = client.pipeline(transaction=False)
            for dev, b in chunk:
                pipe.hgetall(DatabaseKeys.traffic_series_key(dev, b))
            rows = await pipe.execute()
            for (dev, b), row in zip(chunk, rows, strict=False):
                if not row:
                    continue
                h = {_decode(k): v for k, v in row.items()}
                for c in TRAFFIC_CLASSES:
                    b_out = _to_int(h.get(f"{c}_out"))
                    b_in = _to_int(h.get(f"{c}_in"))
                    by_class[c]["bytes_out"] += b_out
                    by_class[c]["bytes_in"] += b_in
                    by_class[c]["connections"] += _to_int(h.get(f"{c}_conn"))
                    if c in selected:
                        per_device[dev] = per_device.get(dev, 0) + b_out + b_in
                        series[b][0] += b_out
                        series[b][1] += b_in
        return by_class, per_device, series

    async def _merge_period_destinations(
        self, client, device_ids: list[str], since: datetime, selected: tuple[str, ...]
    ) -> dict[str, dict]:
        from .classify import TRAFFIC_CLASSES, classify_destination, own_addresses

        own = own_addresses()
        merged: dict[str, dict] = {}
        async for _dev, tag, h in self._read_destinations(client, device_ids):
            last_seen = _decode(h.get("last_seen"))
            if not last_seen or not _at_or_after(last_seen, since):
                continue
            ip_enc = _decode(h.get("ip_enc"))
            cls = _decode(h.get("cls"))
            if cls not in TRAFFIC_CLASSES:
                ip = decrypt_ip(ip_enc) or ""
                cls = classify_destination(ip, own) if ip else "internet"
            if cls not in selected:
                continue
            m = merged.setdefault(
                tag,
                {
                    "bytes_out": 0,
                    "bytes_in": 0,
                    "conn_count": 0,
                    "first_seen": None,
                    "last_seen": last_seen,
                    "class": cls,
                    "ip_enc": ip_enc,
                },
            )
            m["bytes_out"] += _to_int(h.get("bytes_out"))
            m["bytes_in"] += _to_int(h.get("bytes_in"))
            m["conn_count"] += _to_int(h.get("conn_count"))
            first_seen = _decode(h.get("first_seen")) or None
            if first_seen and (m["first_seen"] is None or first_seen < m["first_seen"]):
                m["first_seen"] = first_seen
            m["last_seen"] = max(m["last_seen"], last_seen)
        return merged

    async def _period_destination_items(
        self, client, merged: dict[str, dict], limit: int, direction: str
    ) -> list[dict]:
        rows = merged.values()
        ranked = nlargest(limit, rows, key=_destination_rank_key(direction))

        sni_map = await self._build_sni_map(client)
        items: list[dict] = []
        for m in ranked:
            dst = decrypt_ip(m["ip_enc"]) or ""
            if not dst:
                continue
            domain, geo = self._enrich(dst, sni_map)
            items.append(
                {
                    "domain": domain,
                    "ip": dst,
                    "class": m["class"],
                    "bytes_out": m["bytes_out"],
                    "bytes_in": m["bytes_in"],
                    "conn_count": m["conn_count"],
                    "first_seen": m["first_seen"],
                    "last_seen": m["last_seen"],
                    **geo,
                }
            )
        await self._fill_reverse_dns(client, items)
        return items

    async def _series_since(self, client) -> str | None:
        from ...core.database_keys import DatabaseKeys

        try:
            raw = await client.get(DatabaseKeys.TRAFFIC_SERIES_SINCE_KEY)
            return datetime.fromtimestamp(int(_decode(raw)), UTC).isoformat()
        except Exception:  # noqa: BLE001
            return None

    def _empty_summary(
        self,
        device_ids: list[str] | None,
        hours: int,
        since: datetime,
        until: datetime,
        bucket_seconds: int,
        retention_hours: int,
        classes: tuple[str, ...],
    ) -> dict:
        from .classify import TRAFFIC_CLASSES

        return {
            "device_id": (
                device_ids[0] if device_ids and len(device_ids) == 1 else "all"
            ),
            "items": [],
            "count": 0,
            "summary": {
                "total_bytes_out": 0,
                "total_bytes_in": 0,
                "unique_destinations": 0,
                "total_connections": 0,
                "top_talker": None,
            },
            "top_talkers": [],
            "by_class": {
                c: {"bytes_out": 0, "bytes_in": 0, "connections": 0}
                for c in TRAFFIC_CLASSES
            },
            "series": [],
            "classes": list(classes),
            "window": {
                "hours": hours,
                "since": since.isoformat(),
                "until": until.isoformat(),
                "bucket_seconds": bucket_seconds,
                "retention_hours": retention_hours,
                "history_since": None,
            },
            "volume_basis": "since_first_seen",
            "aggregated_at": until.isoformat(),
        }

    async def aggregate_for_device(
        self, device_id: str, *, limit: int, direction: str
    ) -> dict:
        from ...core.database_keys import DatabaseKeys

        client = await self._client()
        if client is None:
            return self._empty_result(device_id)

        ikey = DatabaseKeys.traffic_dest_index_key(device_id)
        fetch = min(max(limit * 3, limit), 500)
        try:
            ranked = await client.zrevrange(ikey, 0, fetch - 1, withscores=True)
            unique_destinations = int(await client.zcard(ikey))
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic index read failed for %s: %s", device_id, exc)
            return self._empty_result(device_id)

        dst_tags = [_decode(member) for member, _score in (ranked or [])]
        if not dst_tags:
            return self._empty_result(
                device_id, unique_destinations=unique_destinations
            )

        pipe = client.pipeline(transaction=False)
        for tag in dst_tags:
            pipe.hgetall(DatabaseKeys.traffic_dest_key(device_id, tag))
        rows = await pipe.execute()

        sni_map = await self._build_sni_map(client)

        items: list[dict] = []
        total_out = total_in = total_conn = 0
        for _tag, row in zip(dst_tags, rows, strict=False):
            if not row:
                continue
            h = {_decode(k): v for k, v in row.items()}
            dst = decrypt_ip(_decode(h.get("ip_enc"))) or ""
            bytes_out = _to_int(h.get("bytes_out"))
            bytes_in = _to_int(h.get("bytes_in"))
            conn = _to_int(h.get("conn_count"))
            total_out += bytes_out
            total_in += bytes_in
            total_conn += conn
            domain, geo = self._enrich(dst, sni_map)
            items.append(
                {
                    "domain": domain,
                    "ip": dst,
                    "bytes_out": bytes_out,
                    "bytes_in": bytes_in,
                    "conn_count": conn,
                    "first_seen": _decode(h.get("first_seen")) or None,
                    "last_seen": _decode(h.get("last_seen")) or None,
                    **geo,
                }
            )

        if direction == "upload":
            items.sort(key=lambda i: i["bytes_out"], reverse=True)
        elif direction == "download":
            items.sort(key=lambda i: i["bytes_in"], reverse=True)
        else:
            items.sort(key=lambda i: i["bytes_out"] + i["bytes_in"], reverse=True)
        items = items[:limit]
        await self._fill_reverse_dns(client, items)

        try:
            totals = (await self._device_totals(client, [device_id]))[device_id]
            total_out = totals["bytes_out"]
            total_in = totals["bytes_in"]
            total_conn = totals["conn_count"]
            unique_destinations = len(totals["tags"])
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic totals read failed for %s: %s", device_id, exc)

        return {
            "device_id": device_id,
            "items": items,
            "count": len(items),
            "summary": {
                "total_bytes_out": total_out,
                "total_bytes_in": total_in,
                "unique_destinations": unique_destinations,
                "total_connections": total_conn,
                "top_talker": None,
            },
            "aggregated_at": datetime.now(UTC).isoformat(),
        }

    async def aggregate_all(self, *, limit: int, direction: str) -> dict:
        from ...core.database_keys import DatabaseKeys

        client = await self._client()
        if client is None:
            return self._empty_result("all")

        prefix = DatabaseKeys.TRAFFIC_DEST_INDEX_PREFIX
        batch = await self._read_cross_device_hashes(client, limit)
        if batch is None:
            return self._empty_result("all")
        index_keys, pairs, hash_rows = batch

        merged: dict[str, dict] = {}
        device_totals: dict[str, int] = {}
        for (device_id, _tag), row in zip(pairs, hash_rows, strict=False):
            if not row:
                continue
            h = {_decode(k): v for k, v in row.items()}
            dst = decrypt_ip(_decode(h.get("ip_enc"))) or ""
            if not dst:
                continue
            b_out = _to_int(h.get("bytes_out"))
            b_in = _to_int(h.get("bytes_in"))
            conn = _to_int(h.get("conn_count"))
            m = merged.setdefault(
                dst,
                {"bytes_out": 0, "bytes_in": 0, "conn_count": 0},
            )
            m["bytes_out"] += b_out
            m["bytes_in"] += b_in
            m["conn_count"] += conn
            device_totals[device_id] = device_totals.get(device_id, 0) + b_out + b_in

        items, total_out, total_in, total_conn = (
            await self._rank_cross_device_destinations(client, merged, limit, direction)
        )
        unique_destinations = len(merged)
        try:
            exact = await self._device_totals(
                client, [ikey[len(prefix) :] for ikey in index_keys]
            )
            device_totals = {
                dev: t["bytes_out"] + t["bytes_in"]
                for dev, t in exact.items()
                if t["tags"]
            }
            total_out = sum(t["bytes_out"] for t in exact.values())
            total_in = sum(t["bytes_in"] for t in exact.values())
            total_conn = sum(t["conn_count"] for t in exact.values())
            unique_destinations = len(set().union(*(t["tags"] for t in exact.values())))
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic totals read failed: %s", exc)

        top_talker = None
        if device_totals:
            top_id = max(device_totals, key=lambda k: device_totals[k])
            top_talker = {"device_id": top_id, "total_bytes": device_totals[top_id]}

        return {
            "device_id": "all",
            "items": items,
            "count": len(items),
            "summary": {
                "total_bytes_out": total_out,
                "total_bytes_in": total_in,
                "unique_destinations": unique_destinations,
                "total_connections": total_conn,
                "top_talker": top_talker,
            },
            "aggregated_at": datetime.now(UTC).isoformat(),
        }

    async def _read_cross_device_hashes(self, client, limit: int):
        from ...core.database_keys import DatabaseKeys

        prefix = DatabaseKeys.TRAFFIC_DEST_INDEX_PREFIX
        agg_index = f"{prefix}{DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID}"
        index_keys: list[str] = []
        try:
            async for key in client.scan_iter(match=f"{prefix}*", count=256):
                decoded = _decode(key)
                if decoded == agg_index:
                    continue
                index_keys.append(decoded)
                if len(index_keys) >= _INDEX_SCAN_MAX:
                    break
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic index scan failed: %s", exc)
            return None

        fetch = min(max(limit * 3, 50), 500)
        rank_pipe = client.pipeline(transaction=False)
        for ikey in index_keys:
            rank_pipe.zrevrange(ikey, 0, fetch - 1, withscores=True)
        try:
            ranked_all = await rank_pipe.execute()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic index batch rank failed: %s", exc)
            return None

        pairs: list[tuple[str, str]] = []
        hash_pipe = client.pipeline(transaction=False)
        for ikey, ranked in zip(index_keys, ranked_all, strict=False):
            device_id = ikey[len(prefix) :]
            for member, _score in ranked or []:
                tag = _decode(member)
                pairs.append((device_id, tag))
                hash_pipe.hgetall(DatabaseKeys.traffic_dest_key(device_id, tag))
        if not pairs:
            return None
        try:
            hash_rows = await hash_pipe.execute()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic hash batch read failed: %s", exc)
            return None
        return index_keys, pairs, hash_rows

    async def _rank_cross_device_destinations(
        self, client, merged: dict[str, dict], limit: int, direction: str
    ) -> tuple[list[dict], int, int, int]:
        total_out = total_in = total_conn = 0
        for counts in merged.values():
            total_out += counts["bytes_out"]
            total_in += counts["bytes_in"]
            total_conn += counts["conn_count"]

        destination_key = _destination_rank_key(direction)

        def rank_key(entry: tuple[str, dict]) -> int:
            return destination_key(entry[1])

        entries = merged.items()
        if limit < 0:
            ranked = sorted(entries, key=rank_key, reverse=True)[:limit]
        else:
            ranked = nlargest(limit, entries, key=rank_key)

        items: list[dict] = []
        if ranked:
            sni_map = await self._build_sni_map(client)
            for dst, counts in ranked:
                domain, geo = self._enrich(dst, sni_map)
                items.append(
                    {
                        "domain": domain,
                        "ip": dst,
                        "bytes_out": counts["bytes_out"],
                        "bytes_in": counts["bytes_in"],
                        "conn_count": counts["conn_count"],
                        "first_seen": None,
                        "last_seen": None,
                        **geo,
                    }
                )
            await self._fill_reverse_dns(client, items)
        return items, total_out, total_in, total_conn

    def _empty_result(self, device_id: str, *, unique_destinations: int = 0) -> dict:
        return {
            "device_id": device_id,
            "items": [],
            "count": 0,
            "summary": {
                "total_bytes_out": 0,
                "total_bytes_in": 0,
                "unique_destinations": unique_destinations,
                "total_connections": 0,
                "top_talker": None,
            },
            "aggregated_at": datetime.now(UTC).isoformat(),
        }

    async def read_destination_volume(
        self,
        device_id: str,
        destination: IPv4Address | IPv6Address,
        *,
        hours: int,
        now: datetime | None = None,
    ) -> DestinationVolume:
        from ...core.config import get_config
        from ...core.database_keys import DatabaseKeys

        mon = get_config().monitoring
        if not mon.flow_enabled:
            raise RuntimeError("Forensic flow history is disabled")
        hours = max(1, min(hours, 168, mon.effective_flow_ttl_seconds() // 3600 - 1))
        now = now or datetime.now(UTC)
        last = int(now.timestamp()) // 3600
        first = last - hours
        device_id = DatabaseKeys.normalize_mac_for_key(device_id)
        spellings = [str(destination)]
        if isinstance(destination, IPv6Address):
            spellings.extend(
                [destination.exploded, inet_ntop(AF_INET6, destination.packed)]
            )
        tags = tuple(dict.fromkeys(iphash(value) for value in spellings))

        client = await self._client()
        if client is None:
            raise RuntimeError("Traffic counter storage is unavailable")
        pipe = client.pipeline(transaction=False)
        pairs = list(product(range(first, last + 1), tags))
        for bucket, tag in pairs:
            pipe.hmget(
                DatabaseKeys.traffic_flow_key(device_id, tag, bucket),
                ["bytes_out", "bytes_in"],
            )
        total_out = total_in = 0
        observed: set[int] = set()
        for (bucket, _), (sent, received) in zip(
            pairs, await pipe.execute(), strict=True
        ):
            sent = int(sent) if sent is not None else 0
            received = int(received) if received is not None else 0
            if sent < 0 or received < 0:
                raise ValueError("Invalid traffic byte counters")
            if sent or received:
                observed.add(bucket)
                total_out += sent
                total_in += received
        return DestinationVolume(
            datetime.fromtimestamp(first * 3600, UTC),
            now,
            total_out,
            total_in,
            len(observed),
        )

    async def aggregate_flows_for_device(
        self,
        device_id: str,
        *,
        since_ts: int,
        until_ts: int,
        limit: int,
        direction: str,
    ) -> dict:
        from ...core.database_keys import DatabaseKeys

        client = await self._client()
        if client is None:
            return self._empty_flows_result(device_id, since_ts, until_ts)

        hkey = DatabaseKeys.traffic_flow_hours_key(device_id)
        try:
            buckets_raw = await client.zrangebyscore(hkey, since_ts, until_ts)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic flow hours read failed for %s: %s", device_id, exc)
            return self._empty_flows_result(device_id, since_ts, until_ts)

        buckets: list[int] = []
        for raw in buckets_raw or []:
            try:
                buckets.append(int(_decode(raw)))
            except (ValueError, TypeError):
                continue
        if not buckets:
            return self._empty_flows_result(device_id, since_ts, until_ts)

        fetch = min(max(limit * 3, limit), 500)
        rank_pipe = client.pipeline(transaction=False)
        for bucket in buckets:
            ikey = DatabaseKeys.traffic_flow_index_key(device_id, bucket)
            rank_pipe.zrevrange(ikey, 0, fetch - 1, withscores=True)
            rank_pipe.zcard(ikey)
        try:
            rank_rows = await rank_pipe.execute()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic flow rank batch failed: %s", exc)
            return self._empty_flows_result(device_id, since_ts, until_ts)
        ranked_all = rank_rows[0::2]
        omitted = sum(max(0, _to_int(n) - fetch) for n in rank_rows[1::2])

        pairs: list[tuple[int, str]] = []
        hash_pipe = client.pipeline(transaction=False)
        for bucket, ranked in zip(buckets, ranked_all, strict=False):
            for member, _score in ranked or []:
                tag = _decode(member)
                pairs.append((bucket, tag))
                hash_pipe.hgetall(DatabaseKeys.traffic_flow_key(device_id, tag, bucket))
        if not pairs:
            return self._empty_flows_result(device_id, since_ts, until_ts)
        try:
            hash_rows = await hash_pipe.execute()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic flow hash batch read failed: %s", exc)
            return self._empty_flows_result(device_id, since_ts, until_ts)

        items: list[dict] = []
        total_out = total_in = total_conn = 0
        for (bucket, _tag), row in zip(pairs, hash_rows, strict=False):
            if not row:
                continue
            h = {_decode(k): v for k, v in row.items()}
            bytes_out = _to_int(h.get("bytes_out"))
            bytes_in = _to_int(h.get("bytes_in"))
            conn = _to_int(h.get("conn_count"))
            total_out += bytes_out
            total_in += bytes_in
            total_conn += conn
            dst = decrypt_ip(_decode(h.get("ip_enc"))) or ""
            if not dst:
                continue
            items.append(
                {
                    "ts_bucket": bucket,
                    "ip": dst,
                    "bytes_out": bytes_out,
                    "bytes_in": bytes_in,
                    "conn_count": conn,
                    "first_seen": _decode(h.get("first_seen")) or None,
                    "last_seen": _decode(h.get("last_seen")) or None,
                }
            )

        items.sort(key=_destination_rank_key(direction), reverse=True)
        items = items[:limit]
        if items:
            sni_map = await self._build_sni_map(client)
            for item in items:
                item["bucket_start"] = datetime.fromtimestamp(
                    item["ts_bucket"] * 3600, UTC
                ).isoformat()
                item["domain"], geo = self._enrich(item["ip"], sni_map)
                item.update(geo)
        await self._fill_reverse_dns(client, items)

        return {
            "device_id": device_id,
            "since_ts": since_ts,
            "until_ts": until_ts,
            "buckets_returned": len(buckets),
            "items": items,
            "count": len(items),
            "summary": {
                "total_bytes_out": total_out,
                "total_bytes_in": total_in,
                "unique_buckets": len(buckets),
                "total_connections": total_conn,
                "omitted_destinations": omitted,
            },
            "aggregated_at": datetime.now(UTC).isoformat(),
        }

    def _empty_flows_result(self, device_id: str, since_ts: int, until_ts: int) -> dict:
        return {
            "device_id": device_id,
            "since_ts": since_ts,
            "until_ts": until_ts,
            "buckets_returned": 0,
            "items": [],
            "count": 0,
            "summary": {
                "total_bytes_out": 0,
                "total_bytes_in": 0,
                "unique_buckets": 0,
                "total_connections": 0,
            },
            "aggregated_at": datetime.now(UTC).isoformat(),
        }

    async def get_cached(
        self,
        device_id: str | None,
        *,
        limit: int,
        direction: str,
        hours: int | None = None,
        classes: tuple[str, ...] | None = None,
    ) -> dict:
        from ...core.config import get_config
        from ...core.database import db
        from .classify import TRAFFIC_CLASSES

        target = device_id or "all"
        if hours is None:
            hours = get_config().monitoring.effective_retention_hours()
        picked = tuple(c for c in TRAFFIC_CLASSES if c in (classes or ()))
        picked = picked or TRAFFIC_CLASSES
        cache_key = (
            f"{CACHE_KEY_PREFIX}v2:{target}:{direction}:{limit}:"
            f"{int(hours)}h:{'+'.join(picked)}"
        )
        try:
            cached = await db.get(cache_key)
            if cached:
                return cached
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic cache read failed: %s", exc)

        result = await self.summarize(
            None if target == "all" else [target],
            hours=int(hours),
            classes=picked,
            limit=limit,
            direction=direction,
        )

        if result.get("count", 0) <= 0:
            return result

        try:
            await db.set(cache_key, result, expire=self._cache_ttl())
        except Exception as exc:  # noqa: BLE001
            _logger.debug("traffic cache write failed: %s", exc)
        return result


traffic_destinations_aggregator = TrafficDestinationsAggregator()

__all__ = ["TrafficDestinationsAggregator", "traffic_destinations_aggregator"]
