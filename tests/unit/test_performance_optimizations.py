#!/usr/bin/env python3

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestBackgroundCPUMonitor:

    def test_monitor_initialization(self):
        from api.monitoring.system_status import BackgroundCPUMonitor

        monitor = BackgroundCPUMonitor()
        assert monitor._cpu_percent == 0.0
        assert monitor._running is False
        assert monitor._thread is None

    def test_monitor_start_stop(self):
        from api.monitoring.system_status import BackgroundCPUMonitor

        monitor = BackgroundCPUMonitor()

        with patch("psutil.cpu_percent", return_value=50.0):
            monitor.start()
            assert monitor._running is True
            assert monitor._thread is not None

            time.sleep(0.1)

            monitor.stop()
            assert monitor._running is False

    def test_get_cpu_percent_non_blocking(self):
        from api.monitoring.system_status import BackgroundCPUMonitor

        monitor = BackgroundCPUMonitor()
        monitor._cpu_percent = 75.5

        start = time.time()
        result = monitor.get_cpu_percent()
        elapsed = time.time() - start

        assert result == 75.5
        assert elapsed < 0.01

    @pytest.mark.asyncio
    async def test_cpu_usage_non_blocking(self):
        from api.monitoring.system_status import SystemStatusMonitor, _cpu_monitor

        monitor = SystemStatusMonitor()

        _cpu_monitor._running = False
        _cpu_monitor._cpu_percent = 0.0

        with patch("psutil.cpu_percent", return_value=42.0):
            start = time.time()
            result = await monitor._get_cpu_usage()
            first_elapsed = time.time() - start

            assert first_elapsed < 0.1

        _cpu_monitor.stop()


class TestDatabaseMget:

    @pytest.mark.asyncio
    async def test_mget_returns_correct_order(self):
        with patch("api.core.database.RedisBackend") as MockRedisBackend:
            mock_backend = AsyncMock()
            mock_backend.mget.return_value = ["value1", "value2", "value3"]
            MockRedisBackend.return_value = mock_backend

            from api.core.database import UnifiedDatabase, _EphemeralCache

            db = UnifiedDatabase.__new__(UnifiedDatabase)
            db.redis_backend = mock_backend
            db.file_backend = None
            db._ephemeral_cache = _EphemeralCache()
            db._should_attempt_redis = AsyncMock(return_value=True)
            db._record_redis_success = AsyncMock()
            db._get_operation_lock = MagicMock()

            keys = ["key1", "key2", "key3"]
            results = await db.mget(keys)

            assert len(results) == 3
            assert results[0] == "value1"
            assert results[1] == "value2"
            assert results[2] == "value3"

    @pytest.mark.asyncio
    async def test_mget_empty_keys(self):
        from api.core.database import UnifiedDatabase

        db = UnifiedDatabase.__new__(UnifiedDatabase)
        db._get_operation_lock = MagicMock()

        results = await db.mget([])
        assert results == []

    @pytest.mark.asyncio
    async def test_mget_handles_none_values(self):
        with patch("api.core.database.RedisBackend") as MockRedisBackend:
            mock_backend = AsyncMock()
            mock_backend.mget.return_value = ["value1", None, "value3"]
            MockRedisBackend.return_value = mock_backend

            from api.core.database import UnifiedDatabase, _EphemeralCache

            db = UnifiedDatabase.__new__(UnifiedDatabase)
            db.redis_backend = mock_backend
            db.file_backend = None
            db._ephemeral_cache = _EphemeralCache()
            db._should_attempt_redis = AsyncMock(return_value=True)
            db._record_redis_success = AsyncMock()
            db._get_operation_lock = MagicMock()

            keys = ["key1", "key2", "key3"]
            results = await db.mget(keys)

            assert results[0] == "value1"
            assert results[1] is None
            assert results[2] == "value3"


class TestCacheHeaders:

    def test_generate_etag(self):
        from api.cache.cache_headers import generate_etag

        data = {"test": "data", "count": 123}
        etag = generate_etag(data)

        assert etag.startswith('W/"')
        assert etag.endswith('"')
        assert len(etag) == 20

    def test_generate_etag_deterministic(self):
        from api.cache.cache_headers import generate_etag

        data1 = {"a": 1, "b": 2}
        data2 = {"a": 1, "b": 2}

        assert generate_etag(data1) == generate_etag(data2)

    def test_generate_etag_different_data(self):
        from api.cache.cache_headers import generate_etag

        data1 = {"a": 1}
        data2 = {"a": 2}

        assert generate_etag(data1) != generate_etag(data2)

    def test_create_cached_response(self):
        from api.cache.cache_headers import create_cached_response

        data = {"status": "ok"}
        response = create_cached_response(data, max_age=60, stale_while_revalidate=120)

        assert (
            response.headers["Cache-Control"]
            == "private, max-age=60, stale-while-revalidate=120"
        )
        assert "ETag" in response.headers
        assert response.headers["Vary"] == "Cookie, Authorization"

    def test_cache_presets(self):
        from api.cache.cache_headers import CachePresets

        assert CachePresets.DASHBOARD["max_age"] == 30
        assert CachePresets.CONFIG["max_age"] == 300
        assert CachePresets.REALTIME["max_age"] == 5
        assert CachePresets.NO_CACHE["max_age"] == 0


class TestAggregatedEndpointPerformance:

    @pytest.mark.asyncio
    async def test_parallel_data_fetching(self):

        async def slow_operation_1():
            await asyncio.sleep(0.1)
            return {"data": 1}

        async def slow_operation_2():
            await asyncio.sleep(0.1)
            return {"data": 2}

        async def slow_operation_3():
            await asyncio.sleep(0.1)
            return {"data": 3}

        start = time.time()
        results = await asyncio.gather(
            slow_operation_1(),
            slow_operation_2(),
            slow_operation_3(),
            return_exceptions=True,
        )
        elapsed = time.time() - start

        assert elapsed < 0.2
        assert len(results) == 3
        assert all(r.get("data") for r in results)


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
