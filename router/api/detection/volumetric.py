from __future__ import annotations

import ipaddress
import math
from collections import defaultdict, deque
from datetime import UTC, datetime
from typing import Any

from ..network.traffic_accounting.classify import classify_destination

_MAX_PENDING = 500
_PENDING_VOLUMETRIC_EVENTS: deque[dict[str, Any]] = deque(maxlen=_MAX_PENDING)


def is_router_local_source(src: str, router_ips: frozenset[str] | set[str]) -> bool:
    if src in router_ips:
        return True
    try:
        return ipaddress.ip_address(src).is_loopback
    except ValueError:
        return False


def aggregate_by_source(
    deltas: dict[tuple[str, str], Any],
    *,
    exclude_sources: frozenset[str] | set[str] = frozenset(),
) -> dict[str, dict[str, int]]:
    per_source: dict[str, dict[str, int]] = defaultdict(
        lambda: {"bytes": 0, "bytes_out": 0, "new_conn": 0}
    )
    for (src, _dst), d in deltas.items():
        if is_router_local_source(src, exclude_sources):
            continue
        agg = per_source[src]
        _add_delta(agg, d)
    return dict(per_source)


def _add_delta(totals: dict[str, int], delta: Any) -> None:
    upload = int(getattr(delta, "bytes_out", 0))
    totals["bytes"] += int(getattr(delta, "bytes_in", 0)) + upload
    totals["bytes_out"] += upload
    totals["new_conn"] += int(getattr(delta, "new_conn", 0))


def device_destination_events(
    deltas: dict[tuple[str, str], Any],
    *,
    router_ips: frozenset[str],
    interval_seconds: float,
) -> list[dict[str, Any]]:
    totals: dict[str, dict[str, int]] = defaultdict(
        lambda: {"bytes": 0, "bytes_out": 0, "new_conn": 0}
    )
    by_source: dict[str, dict[str, dict[str, int]]] = defaultdict(dict)
    destination_classes: dict[str, str] = {}
    for (src, dst), delta in deltas.items():
        if is_router_local_source(src, router_ips):
            continue
        if dst not in destination_classes:
            destination_classes[dst] = classify_destination(dst, router_ips)
        scope = destination_classes[dst]
        scoped = by_source[src].setdefault(
            scope, {"bytes": 0, "bytes_out": 0, "new_conn": 0, "destinations": 0}
        )
        _add_delta(scoped, delta)
        scoped["destinations"] += 1
        if scope != "router":
            _add_delta(totals[src], delta)

    events = device_traffic_events(totals, interval_seconds=interval_seconds)
    for event in events:
        event["traffic_by_destination"] = by_source[event["source_ip"]]
    return events


def volumetric_events(
    per_source: dict[str, dict[str, int]],
    *,
    interval_seconds: float,
    conn_rate_threshold: float,
    bytes_rate_threshold: float,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    if interval_seconds <= 0:
        return []
    stamp = now or datetime.now(UTC)
    out: list[dict[str, Any]] = []
    for src, agg in per_source.items():
        conn_rate = agg.get("new_conn", 0) / interval_seconds
        byte_rate = agg.get("bytes", 0) / interval_seconds
        conn_breach = conn_rate_threshold > 0 and conn_rate >= conn_rate_threshold
        byte_breach = bytes_rate_threshold > 0 and byte_rate >= bytes_rate_threshold
        if not (conn_breach or byte_breach):
            continue
        out.append(
            {
                "event_type": "volumetric_flood",
                "source_ip": src,
                "connections": agg.get("new_conn", 0),
                "connection_count": agg.get("new_conn", 0),
                "bytes_per_second": round(byte_rate, 2),
                "connections_per_second": round(conn_rate, 2),
                "metric_name": "connections",
                "value": agg.get("new_conn", 0),
                "timestamp": stamp,
                "source": "traffic_accounting",
                "reason": "conn_rate" if conn_breach else "byte_rate",
            }
        )
    return out


_BYTES_PER_MIB = 1024 * 1024
DEVICE_DESTINATION_SCOPES = ("local", "internet")
DEVICE_DESTINATION_MEASURES = (
    "connections_per_second",
    "download_rate_mibps",
    "upload_rate_mibps",
    "destinations",
)


def device_destination_features(event: dict[str, Any]) -> dict[str, float]:
    interval = float(event["interval_seconds"])
    if not math.isfinite(interval) or interval <= 0:
        raise ValueError("Device interval must be positive and finite")
    totals = event["traffic_by_destination"]
    rates = {}
    for scope in DEVICE_DESTINATION_SCOPES:
        traffic = totals.get(scope, {})
        upload = float(traffic.get("bytes_out", 0))
        download = float(traffic.get("bytes", 0)) - upload
        values = (
            float(traffic.get("new_conn", 0)) / interval,
            download / interval / _BYTES_PER_MIB,
            upload / interval / _BYTES_PER_MIB,
            float(traffic.get("destinations", 0)),
        )
        if not all(math.isfinite(value) and value >= 0 for value in values):
            raise ValueError("Invalid destination measurements")
        rates.update(
            (f"{scope}_{name}", value)
            for name, value in zip(DEVICE_DESTINATION_MEASURES, values, strict=True)
        )
    return rates


def device_traffic_events(
    per_source: dict[str, dict[str, int]],
    *,
    interval_seconds: float,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    if interval_seconds <= 0:
        return []
    stamp = now or datetime.now(UTC)
    out: list[dict[str, Any]] = []
    for src, agg in per_source.items():
        total_bytes = int(agg.get("bytes", 0))
        new_conn = int(agg.get("new_conn", 0))
        if total_bytes <= 0 and new_conn <= 0:
            continue
        byte_rate = total_bytes / interval_seconds
        upload_rate = int(agg.get("bytes_out", 0)) / interval_seconds
        out.append(
            {
                "event_type": "device_traffic",
                "source_ip": src,
                "bandwidth": round(byte_rate / _BYTES_PER_MIB, 6),
                "upload_rate": round(upload_rate / _BYTES_PER_MIB, 6),
                "connections": new_conn,
                "new_connections": new_conn,
                "connection_measurement": "new_per_interval",
                "bytes_total": total_bytes,
                "bytes_per_second": round(byte_rate, 2),
                "connections_per_second": round(new_conn / interval_seconds, 4),
                "interval_seconds": interval_seconds,
                "metric_name": "connections",
                "value": new_conn,
                "timestamp": stamp,
                "source": "traffic_accounting",
            }
        )
    return out


def publish_detection_events(events: list[dict[str, Any]]) -> None:
    if events:
        _PENDING_VOLUMETRIC_EVENTS.extend(events)


def publish_volumetric_events(events: list[dict[str, Any]]) -> None:
    if events:
        _PENDING_VOLUMETRIC_EVENTS.extend(events)


def drain_volumetric_events() -> list[dict[str, Any]]:
    drained: list[dict[str, Any]] = []
    while _PENDING_VOLUMETRIC_EVENTS:
        drained.append(_PENDING_VOLUMETRIC_EVENTS.popleft())
    return drained
