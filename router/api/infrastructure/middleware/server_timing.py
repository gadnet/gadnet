from __future__ import annotations

from time import perf_counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from fastapi import Request

from ..logging.logger_factory import get_module_logger
from ..observability.redis_op_tracer import (
    begin_request_aggregation,
    end_request_aggregation,
    install_redis_tracing,
)
from ..observability.scheduler_tick_tracer import current_collision

_logger = get_module_logger(__name__)

_INSTRUMENTED_PREFIX = "/admin"
_SKIP_EXACT = frozenset(
    {
        "/admin/api/rum",
        "/admin/api/perf/rum-batch",
        "/healthz",
        "/metrics",
    }
)


class ServerTimingMiddleware:

    def __init__(self) -> None:
        installed = install_redis_tracing()
        if installed:
            _logger.info("ServerTimingMiddleware: redis_op_tracer installed")
        else:
            _logger.debug(
                "ServerTimingMiddleware: redis_op_tracer install was a no-op "
                "(already installed or RedisBackend unavailable)"
            )

    async def __call__(self, request: Request, call_next):
        path = request.url.path
        if not path.startswith(_INSTRUMENTED_PREFIX) or path in _SKIP_EXACT:
            return await call_next(request)

        cfg = _get_config_or_none()
        if cfg is not None and not cfg.monitoring.ADMIN_SERVER_TIMING_ENABLED:
            return await call_next(request)

        redis_floor_ms = (
            float(cfg.monitoring.REDIS_OP_SLOWLOG_MS) if cfg is not None else 30.0
        )

        request_start = perf_counter()
        begin_request_aggregation(slowlog_floor_ms=redis_floor_ms)

        before_call_next = perf_counter()
        response = None
        status_code = 500
        try:
            response = await call_next(request)
            status_code = getattr(response, "status_code", 500)
        finally:
            after_call_next = perf_counter()
            redis_stats = end_request_aggregation()
            sched = current_collision()

            mw_before_ms = (before_call_next - request_start) * 1000.0
            handler_ms = (after_call_next - before_call_next) * 1000.0
            total_ms = (after_call_next - request_start) * 1000.0
            mw_after_ms = 0.0

            redis_ms = redis_stats.total_ms if redis_stats else 0.0
            redis_count = redis_stats.count if redis_stats else 0

            if response is not None:
                response.headers["Server-Timing"] = _format_server_timing(
                    mw_before_ms=mw_before_ms,
                    handler_ms=handler_ms,
                    redis_ms=redis_ms,
                    redis_count=redis_count,
                    mw_after_ms=mw_after_ms,
                    total_ms=total_ms,
                    sched=sched,
                )

            route_template = getattr(request.scope.get("route"), "path", None) or path
            _observe_timing_metrics(route_template, mw_before_ms, sched)

            if (
                cfg is not None
                and cfg.monitoring.ADMIN_SLOWLOG_AUDIT_ENABLED
                and total_ms > float(cfg.monitoring.ADMIN_SLOWLOG_MS)
                and _slowlog_gate_open(
                    route_template,
                    float(cfg.monitoring.ADMIN_SLOWLOG_MIN_GAP_SECONDS),
                )
            ):
                await _emit_slowlog(
                    request=request,
                    status_code=status_code,
                    mw_before_ms=mw_before_ms,
                    handler_ms=handler_ms,
                    redis_ms=redis_ms,
                    redis_count=redis_count,
                    redis_top=redis_stats.top() if redis_stats else [],
                    total_ms=total_ms,
                    sched=sched,
                )

        return response


def _observe_timing_metrics(
    route_template: str, middleware_ms: float, sched: dict[str, Any] | None
) -> None:
    try:
        from ...monitoring.metrics import middleware_total_seconds

        middleware_total_seconds.labels(route_template=route_template).observe(
            middleware_ms / 1000.0
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("middleware_total_seconds observe failed: %s", exc)

    if sched is not None:
        try:
            from ...monitoring.metrics import scheduler_collision_total

            colliding_with = str(sched.get("job_id", "other")).split("@", 1)[0]
            scheduler_collision_total.labels(colliding_with=colliding_with).inc()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("scheduler_collision_total inc failed: %s", exc)


def _format_server_timing(
    *,
    mw_before_ms: float,
    handler_ms: float,
    redis_ms: float,
    redis_count: int,
    mw_after_ms: float,
    total_ms: float,
    sched: dict[str, Any] | None,
) -> str:
    parts = [
        f"mw_before;dur={mw_before_ms:.2f}",
        f"handler;dur={handler_ms:.2f}",
        f'redis;dur={redis_ms:.2f};desc="{redis_count} ops"',
        f"mw_after;dur={mw_after_ms:.2f}",
        f"total;dur={total_ms:.2f}",
    ]
    if sched is not None:
        job_id = str(sched.get("job_id", "?")).replace('"', "")
        phase = str(sched.get("phase", "?"))
        elapsed_ms = sched.get("elapsed_ms", 0.0)
        parts.append(f'sched;dur={float(elapsed_ms):.1f};desc="{job_id}@{phase}"')
    return ", ".join(parts)


_slowlog_last_emit: dict[str, float] = {}


def _slowlog_gate_open(route_template: str, min_gap_seconds: float) -> bool:
    if min_gap_seconds <= 0:
        return True
    now = perf_counter()
    last = _slowlog_last_emit.get(route_template)
    if last is not None and (now - last) < min_gap_seconds:
        return False
    _slowlog_last_emit[route_template] = now
    return True


async def _emit_slowlog(
    *,
    request: Request,
    status_code: int,
    mw_before_ms: float,
    handler_ms: float,
    redis_ms: float,
    redis_count: int,
    redis_top: list,
    total_ms: float,
    sched: dict[str, Any] | None,
) -> None:
    try:
        from ..logging.audit_logger import audit_logger

        route = request.scope.get("route")
        path_template = getattr(route, "path", None) or request.url.path

        details: dict[str, Any] = {
            "path": path_template,
            "raw_path": str(request.url.path),
            "method": request.method,
            "status_code": status_code,
            "total_ms": round(total_ms, 2),
            "mw_before_ms": round(mw_before_ms, 2),
            "handler_ms": round(handler_ms, 2),
            "redis_ms": round(redis_ms, 2),
            "redis_ops": redis_count,
            "redis_top": [op.as_dict() for op in redis_top],
            "during_scheduler_tick": sched,
            "sw_cache_status": request.headers.get("X-SW-Cache-Status"),
            "correlation_id": getattr(request.state, "correlation_id", None),
            "request_id": getattr(request.state, "request_id", None),
        }
        state_user = getattr(request.state, "user", None)
        username = state_user.get("sub") if isinstance(state_user, dict) else None
        await audit_logger.enqueue_security_event(
            event_type="perf:admin_slowlog",
            username=username,
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
            details=details,
            severity="low",
        )
    except Exception as exc:
        _logger.debug("perf:admin_slowlog emit failed: %s", exc)


def _get_config_or_none():
    try:
        from ...core.config import get_config

        return get_config()
    except Exception:
        return None


__all__ = ["ServerTimingMiddleware"]
