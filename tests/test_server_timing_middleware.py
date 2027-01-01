from __future__ import annotations

import asyncio
from time import perf_counter
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.infrastructure.observability import (
    redis_op_tracer,
    scheduler_tick_tracer,
)

class TestRedisOpStats:
    def test_record_op_outside_request_is_noop(self):
        redis_op_tracer.end_request_aggregation()
        redis_op_tracer.record_op("get", "users:42", 12.0)
        assert redis_op_tracer.current_aggregation() is None

    def test_record_op_inside_request_aggregates(self):
        stats = redis_op_tracer.begin_request_aggregation(slowlog_floor_ms=30.0)
        try:
            redis_op_tracer.record_op("get", "users:42", 5.0)
            redis_op_tracer.record_op("scan", "device_bindings:*", 80.0)
            redis_op_tracer.record_op("get", "session:abc", 15.0)
            assert stats.count == 3
            assert abs(stats.total_ms - 100.0) < 0.001
        finally:
            redis_op_tracer.end_request_aggregation()

    def test_top3_excludes_below_floor(self):
        stats = redis_op_tracer.begin_request_aggregation(slowlog_floor_ms=30.0)
        try:
            redis_op_tracer.record_op("get", "fast1", 5.0)
            redis_op_tracer.record_op("get", "fast2", 10.0)
            redis_op_tracer.record_op("scan", "slow1", 50.0)
            redis_op_tracer.record_op("scan", "slow2", 80.0)
            redis_op_tracer.record_op("scan", "slow3", 70.0)
            top = stats.top()
            durations = [op.duration_ms for op in top]
            assert durations == [80.0, 70.0, 50.0]
            keys = [op.key for op in top]
            assert keys == ["slow2", "slow3", "slow1"]
        finally:
            redis_op_tracer.end_request_aggregation()

    def test_top3_replaces_smallest_when_over_capacity(self):
        stats = redis_op_tracer.begin_request_aggregation(slowlog_floor_ms=30.0)
        try:
            for ms in (50.0, 40.0, 60.0, 100.0, 35.0):
                redis_op_tracer.record_op("get", f"k{ms}", ms)
            durations = [op.duration_ms for op in stats.top()]
            assert durations == [100.0, 60.0, 50.0]
        finally:
            redis_op_tracer.end_request_aggregation()

    def test_short_key_truncates_long_keys(self):
        stats = redis_op_tracer.begin_request_aggregation(slowlog_floor_ms=10.0)
        try:
            long_key = "mac_cert_binding:" + "a" * 200
            redis_op_tracer.record_op("get", long_key, 50.0)
            top = stats.top()
            assert len(top) == 1
            assert len(top[0].key) <= 40
        finally:
            redis_op_tracer.end_request_aggregation()

    def test_bytes_key_decoded(self):
        stats = redis_op_tracer.begin_request_aggregation(slowlog_floor_ms=10.0)
        try:
            redis_op_tracer.record_op("get", b"binary_key", 50.0)
            top = stats.top()
            assert top[0].key == "binary_key"
        finally:
            redis_op_tracer.end_request_aggregation()


class TestInstallRedisTracing:

    @pytest.mark.asyncio
    async def test_install_records_op_inside_request(self):
        from api.core.database import RedisBackend

        assert redis_op_tracer.install_redis_tracing() in (True, False)

        backend = RedisBackend()
        mock_client = MagicMock()
        mock_client.type = AsyncMock(return_value=b"string")
        mock_client.get = AsyncMock(return_value=None)
        backend.client = mock_client
        backend._initialized = True

        stats = redis_op_tracer.begin_request_aggregation(slowlog_floor_ms=0.0)
        try:
            await backend.get("perf_test_key")
            assert stats.count == 1
            assert stats.total_ms >= 0.0
        finally:
            redis_op_tracer.end_request_aggregation()

    @pytest.mark.asyncio
    async def test_install_is_idempotent(self):
        from api.core.database import RedisBackend

        before = RedisBackend.get
        redis_op_tracer.install_redis_tracing()
        redis_op_tracer.install_redis_tracing()
        after = RedisBackend.get
        assert before is after


class TestSchedulerTickTracer:
    def setup_method(self):
        scheduler_tick_tracer.reset_for_tests()

    def teardown_method(self):
        scheduler_tick_tracer.reset_for_tests()

    def test_no_collision_when_no_active_tick(self):
        assert scheduler_tick_tracer.current_collision() is None

    @pytest.mark.asyncio
    async def test_collision_active_during_tick(self):
        sentinel: dict[str, object] = {}

        async def _inside():
            sentinel["collision"] = scheduler_tick_tracer.current_collision()

        async with scheduler_tick_tracer.track_tick("snapshot"):
            await _inside()

        collision = sentinel["collision"]
        assert collision is not None
        assert collision["job_id"] == "snapshot"
        assert collision["phase"] == "active"
        assert collision["elapsed_ms"] >= 0.0

    @pytest.mark.asyncio
    async def test_collision_trailing_after_tick(self):
        async with scheduler_tick_tracer.track_tick("snapshot"):
            pass
        collision = scheduler_tick_tracer.current_collision()
        assert collision is not None
        assert collision["phase"] == "trailing"

    @pytest.mark.asyncio
    async def test_collision_expires_outside_trailing_window(self):
        async with scheduler_tick_tracer.track_tick("snapshot"):
            pass
        await asyncio.sleep(0.6)
        assert scheduler_tick_tracer.current_collision() is None

    @pytest.mark.asyncio
    async def test_wrap_job_runs_inside_track_tick(self):
        observed: list[str] = []

        async def _job():
            collision = scheduler_tick_tracer.current_collision()
            assert collision is not None
            observed.append(collision["job_id"])

        wrapped = scheduler_tick_tracer.wrap_job("device_discovery")(_job)
        await wrapped()
        assert observed == ["device_discovery"]


def _make_request(path: str, method: str = "GET"):
    request = MagicMock()
    request.url.path = path
    request.method = method
    request.scope = {"route": None}
    request.headers = {}
    return request


def _make_response(status_code: int = 200):
    response = MagicMock()
    response.status_code = status_code
    response.headers = {}
    return response


@pytest.fixture
def middleware():
    from api.infrastructure.middleware.server_timing import ServerTimingMiddleware

    return ServerTimingMiddleware()


@pytest.mark.asyncio
async def test_middleware_skips_non_admin_paths(middleware):
    request = _make_request("/static/js/admin.js")
    call_next = AsyncMock(return_value=_make_response())
    response = await middleware(request, call_next)
    assert "Server-Timing" not in response.headers


@pytest.mark.asyncio
async def test_middleware_skips_rum_endpoint(middleware):
    request = _make_request("/admin/api/rum")
    call_next = AsyncMock(return_value=_make_response())
    response = await middleware(request, call_next)
    assert "Server-Timing" not in response.headers


@pytest.mark.asyncio
async def test_middleware_emits_server_timing_on_admin_path(middleware):
    request = _make_request("/admin/api/devices")
    response = _make_response()
    call_next = AsyncMock(return_value=response)
    out = await middleware(request, call_next)
    header = out.headers.get("Server-Timing", "")
    assert "mw_before;dur=" in header
    assert "handler;dur=" in header
    assert "redis;dur=" in header
    assert 'desc="0 ops"' in header
    assert "total;dur=" in header


@pytest.mark.asyncio
async def test_middleware_includes_redis_op_aggregation(middleware):

    request = _make_request("/admin/api/zones")
    response = _make_response()

    async def _handler(_request):
        redis_op_tracer.record_op("get", "zones:list", 12.0)
        redis_op_tracer.record_op("scan", "device_bindings:*", 80.0)
        return response

    call_next = AsyncMock(side_effect=_handler)
    out = await middleware(request, call_next)
    header = out.headers.get("Server-Timing", "")
    assert "redis;dur=92.00" in header
    assert 'desc="2 ops"' in header


@pytest.mark.asyncio
async def test_middleware_flags_scheduler_collision(middleware):
    scheduler_tick_tracer.reset_for_tests()
    request = _make_request("/admin/api/audit/logs")
    response = _make_response()

    async def _handler_under_tick(_request):
        return response

    async def _runner():
        async with scheduler_tick_tracer.track_tick("snapshot"):
            call_next = AsyncMock(side_effect=_handler_under_tick)
            return await middleware(request, call_next)

    out = await _runner()
    header = out.headers.get("Server-Timing", "")
    assert "sched;dur=" in header
    assert 'desc="snapshot@' in header


@pytest.mark.asyncio
async def test_middleware_emits_slowlog_on_threshold_breach(middleware):

    request = _make_request("/admin/api/devices")
    response = _make_response()

    async def _slow_handler(_request):
        await asyncio.sleep(0.5)
        return response

    call_next = AsyncMock(side_effect=_slow_handler)

    with patch("api.infrastructure.logging.audit_logger.audit_logger") as mock_audit:
        mock_audit.enqueue_security_event = AsyncMock()
        mock_audit.log_security_event = AsyncMock()
        with patch(
            "api.infrastructure.middleware.server_timing._get_config_or_none"
        ) as mock_cfg:
            cfg = MagicMock()
            cfg.monitoring.ADMIN_SERVER_TIMING_ENABLED = True
            cfg.monitoring.ADMIN_SLOWLOG_AUDIT_ENABLED = True
            cfg.monitoring.ADMIN_SLOWLOG_MS = 100
            cfg.monitoring.REDIS_OP_SLOWLOG_MS = 30
            mock_cfg.return_value = cfg
            await middleware(request, call_next)
        mock_audit.enqueue_security_event.assert_awaited_once()
        mock_audit.log_security_event.assert_not_awaited()
        call_kwargs = mock_audit.enqueue_security_event.await_args.kwargs
        assert call_kwargs["event_type"] == "perf:admin_slowlog"
        assert call_kwargs["severity"] == "low"
        assert call_kwargs["details"]["path"] == "/admin/api/devices"
        assert call_kwargs["details"]["total_ms"] >= 100.0
