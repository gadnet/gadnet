#!/usr/bin/env python3

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from time import perf_counter

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)
from starlette.requests import Request
from starlette.responses import Response

registry: CollectorRegistry = CollectorRegistry()

audit_events_total = Counter(
    "gadnet_audit_events_total",
    "Total security/audit events emitted via audit_logger.log_security_event "
    "(includes firewall_rule_added/removed, device_*, user_*, zone_*).",
    labelnames=("event_type", "severity"),
    registry=registry,
)

auth_attempts_total = Counter(
    "gadnet_auth_attempts_total",
    "Total authentication attempts processed by audit_logger.log_auth_attempt",
    labelnames=("method", "success"),
    registry=registry,
)

audit_failover_total = Counter(
    "gadnet_audit_failover_total",
    "Audit-event write fell through to a failover stage "
    "(redis primary failed → file canonical → stderr last resort).",
    labelnames=("stage",),
    registry=registry,
)

http_request_duration_seconds = Histogram(
    "gadnet_http_request_duration_seconds",
    "HTTP request duration measured by metrics_timing middleware.",
    labelnames=("route_template", "method", "status_class"),
    registry=registry,
)

subprocess_seconds = Histogram(
    "gadnet_subprocess_seconds",
    "Wall-clock time spent in subprocess hot paths (iptables, ip, openssl).",
    labelnames=("tool",),
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=registry,
)

sse_active_connections = Gauge(
    "gadnet_sse_active_connections",
    "Active Server-Sent Events connections, grouped by subscribed channel.",
    labelnames=("channel",),
    registry=registry,
)

client_perf_seconds = Histogram(
    "gadnet_client_perf_seconds",
    "Client-side performance marks shipped via /admin/api/rum.",
    labelnames=("metric", "page"),
    buckets=(0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0, 10.0),
    registry=registry,
)

transition_seconds = Histogram(
    "gadnet_transition_seconds",
    "Setup→admin transition duration, by phase. "
    "A=cert generation, B=admin setup, C=zone creation background, D=service restart.",
    labelnames=("phase",),
    buckets=(1, 2, 5, 10, 20, 30, 45, 60, 120),
    registry=registry,
)

transitions_total = Counter(
    "gadnet_transitions_total",
    "Setup→admin transition outcomes. "
    "outcome=success on full path completion; "
    "zone_creation_failed/restart_failed for the corresponding crash; "
    "finalize_duplicate when /finalize-setup is hit a second time.",
    labelnames=("outcome",),
    registry=registry,
)

onboarding_step_seconds = Histogram(
    "gadnet_onboarding_step_seconds",
    "Onboarding step duration in seconds, labelled by step. "
    "step=pin|webauthn_begin|webauthn_complete|finalize.",
    labelnames=("step",),
    buckets=(0.5, 1, 2, 5, 10, 20, 30, 60, 120),
    registry=registry,
)

onboarding_attempts_total = Counter(
    "gadnet_onboarding_attempts_total",
    "Onboarding attempts grouped by step and outcome. "
    "outcome=success|failure|conflict|expired.",
    labelnames=("step", "outcome"),
    registry=registry,
)


nmap_scan_duration_seconds = Histogram(
    "gadnet_nmap_scan_duration_seconds",
    "Wall-clock duration of nmap scans launched via NmapScanner._execute_scan, "
    "labelled by scan profile and outcome (success/failed/timeout).",
    labelnames=("profile", "outcome"),
    buckets=(1, 5, 15, 30, 60, 180, 600),
    registry=registry,
)

network_map_devices_total = Gauge(
    "gadnet_network_map_devices_total",
    "Devices currently visible on the Network Map, grouped by zone. "
    "Cardinality bounded by the fixed ZONE_COMPATIBILITY zones.",
    labelnames=("zone",),
    registry=registry,
)

connection_rules_total = Gauge(
    "gadnet_connection_rules_total",
    "Active connection rules in the Network Map firewall layer, "
    "grouped by ConnectionType (ALLOW_COMMUNICATION, BLOCK_COMMUNICATION, ...).",
    labelnames=("rule_type",),
    registry=registry,
)


redis_slowlog_entries_total = Counter(
    "gadnet_redis_slowlog_entries_total",
    "Redis SLOWLOG entries observed by the periodic scraper, by command.",
    labelnames=("command",),
    registry=registry,
)

redis_slowlog_max_duration_seconds = Gauge(
    "gadnet_redis_slowlog_max_duration_seconds",
    "Max slowlog entry duration (seconds) observed in the most recent scrape.",
    registry=registry,
)

redis_latency_event_seconds = Gauge(
    "gadnet_redis_latency_event_seconds",
    "Most recent LATENCY LATEST sample duration (seconds) per event-name.",
    labelnames=("event",),
    registry=registry,
)


redis_pool_in_use_connections = Gauge(
    "gadnet_redis_pool_in_use_connections",
    "Redis connection-pool occupancy at scrape time "
    "(connections borrowed and not yet released).",
    registry=registry,
)


middleware_total_seconds = Histogram(
    "gadnet_middleware_total_seconds",
    "Total middleware wall-clock cost per request "
    "(mw_before + mw_after, excluding the handler).",
    labelnames=("route_template",),
    buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25),
    registry=registry,
)


scheduler_collision_total = Counter(
    "gadnet_scheduler_collision_total",
    "Request landed in the same event-loop tick as a scheduled job. "
    "colliding_with=snapshot|prewarm|slowlog|crl|other.",
    labelnames=("colliding_with",),
    registry=registry,
)


aes_gcm_duration_seconds = Histogram(
    "gadnet_aes_gcm_duration_seconds",
    "AES-256-GCM operation duration (per CryptoUtils encrypt/decrypt call).",
    labelnames=("op",),
    buckets=(0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025),
    registry=registry,
)


event_loop_lag_seconds = Histogram(
    "gadnet_event_loop_lag_seconds",
    "Event-loop scheduling lag (actual - expected wake-up) sampled every 100 ms.",
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
    registry=registry,
)

_lag_sampler_task: asyncio.Task | None = None


async def event_loop_lag_sampler(interval_seconds: float = 0.1) -> None:
    while True:
        start = perf_counter()
        await asyncio.sleep(interval_seconds)
        lag = (perf_counter() - start) - interval_seconds
        if lag > 0:
            event_loop_lag_seconds.observe(lag)


def start_event_loop_lag_sampler(interval_seconds: float = 0.1) -> None:
    global _lag_sampler_task
    if _lag_sampler_task is None or _lag_sampler_task.done():
        _lag_sampler_task = asyncio.create_task(
            event_loop_lag_sampler(interval_seconds), name="event_loop_lag_sampler"
        )


async def stop_event_loop_lag_sampler() -> None:
    global _lag_sampler_task
    if _lag_sampler_task is not None:
        _lag_sampler_task.cancel()
        try:
            await _lag_sampler_task
        except asyncio.CancelledError:
            pass
        _lag_sampler_task = None


@contextmanager
def time_subprocess(tool: str) -> Iterator[None]:
    start = perf_counter()
    try:
        yield
    finally:
        subprocess_seconds.labels(tool=tool).observe(perf_counter() - start)


@contextmanager
def time_onboarding_step(step: str) -> Iterator[dict[str, str]]:
    start = perf_counter()
    state: dict[str, str] = {"outcome": "failure"}
    try:
        yield state
    finally:
        onboarding_step_seconds.labels(step=step).observe(perf_counter() - start)
        onboarding_attempts_total.labels(step=step, outcome=state["outcome"]).inc()


async def metrics_endpoint(_request: Request) -> Response:
    payload = generate_latest(registry)
    return Response(content=payload, media_type=CONTENT_TYPE_LATEST)
