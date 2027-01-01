#!/usr/bin/env python3

import asyncio
from dataclasses import fields
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.lifespan_context import LifespanContext


class TestLifespanContextInit:

    def test_default_initialization(self):
        ctx = LifespanContext()

        assert ctx.db is None
        assert ctx.advanced_cache is None
        assert ctx.cache_invalidation_manager is None
        assert ctx.session_manager is None
        assert ctx.network_monitor is None
        assert ctx.security_monitor is None
        assert ctx.anomaly_detector is None
        assert ctx.certificate_rotation_manager is None
        assert ctx.hostapd_log_monitor is None
        assert ctx.crl_refresh_task is None
        assert ctx.fifo_task is None

    def test_field_assignment(self):
        ctx = LifespanContext()

        mock_db = MagicMock()
        mock_cache = MagicMock()

        ctx.db = mock_db
        ctx.advanced_cache = mock_cache

        assert ctx.db == mock_db
        assert ctx.advanced_cache == mock_cache


class TestIsReady:

    def test_not_ready_when_all_none(self):
        ctx = LifespanContext()
        assert ctx.is_ready() is False

    def test_not_ready_when_db_missing(self):
        ctx = LifespanContext()
        ctx.advanced_cache = MagicMock()
        ctx.session_manager = MagicMock()

        assert ctx.is_ready() is False

    def test_not_ready_when_cache_missing(self):
        ctx = LifespanContext()
        ctx.db = MagicMock()
        ctx.session_manager = MagicMock()

        assert ctx.is_ready() is False

    def test_not_ready_when_session_manager_missing(self):
        ctx = LifespanContext()
        ctx.db = MagicMock()
        ctx.advanced_cache = MagicMock()

        assert ctx.is_ready() is False

    def test_ready_when_all_critical_present(self):
        ctx = LifespanContext()
        ctx.db = MagicMock()
        ctx.advanced_cache = MagicMock()
        ctx.session_manager = MagicMock()

        assert ctx.is_ready() is True


class TestCleanup:

    @pytest.mark.asyncio
    async def test_cleanup_with_all_none(self):
        ctx = LifespanContext()

        await ctx.cleanup()

    @pytest.mark.asyncio
    async def test_cleanup_stops_cache_invalidation_manager(self):
        ctx = LifespanContext()
        ctx.cache_invalidation_manager = AsyncMock()
        ctx.cache_invalidation_manager.stop = AsyncMock()

        await ctx.cleanup()

        ctx.cache_invalidation_manager.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_advanced_cache(self):
        ctx = LifespanContext()
        ctx.advanced_cache = AsyncMock()
        ctx.advanced_cache.stop = AsyncMock()

        await ctx.cleanup()

        ctx.advanced_cache.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_session_manager(self):
        ctx = LifespanContext()
        ctx.session_manager = AsyncMock()
        ctx.session_manager.stop = AsyncMock()

        await ctx.cleanup()

        ctx.session_manager.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_network_monitor(self):
        ctx = LifespanContext()
        ctx.network_monitor = AsyncMock()
        ctx.network_monitor.stop_monitoring = AsyncMock()

        await ctx.cleanup()

        ctx.network_monitor.stop_monitoring.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_security_monitor(self):
        ctx = LifespanContext()
        ctx.security_monitor = AsyncMock()
        ctx.security_monitor.stop_monitoring = AsyncMock()

        await ctx.cleanup()

        ctx.security_monitor.stop_monitoring.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_anomaly_detector(self):
        ctx = LifespanContext()
        ctx.anomaly_detector = AsyncMock()
        ctx.anomaly_detector.stop = AsyncMock()

        await ctx.cleanup()

        ctx.anomaly_detector.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_certificate_rotation_manager(self):
        ctx = LifespanContext()
        ctx.certificate_rotation_manager = AsyncMock()
        ctx.certificate_rotation_manager.stop = AsyncMock()

        await ctx.cleanup()

        ctx.certificate_rotation_manager.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_stops_hostapd_log_monitor(self):
        ctx = LifespanContext()
        ctx.hostapd_log_monitor = AsyncMock()
        ctx.hostapd_log_monitor.stop_monitoring = AsyncMock()

        await ctx.cleanup()

        ctx.hostapd_log_monitor.stop_monitoring.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_cancels_fifo_task(self):
        ctx = LifespanContext()

        async def infinite_task():
            while True:
                await asyncio.sleep(1)

        ctx.fifo_task = asyncio.create_task(infinite_task())

        await ctx.cleanup()

        assert ctx.fifo_task.cancelled() or ctx.fifo_task.done()

    @pytest.mark.asyncio
    async def test_cleanup_cancels_crl_refresh_task(self):
        ctx = LifespanContext()

        async def infinite_task():
            while True:
                await asyncio.sleep(1)

        ctx.crl_refresh_task = asyncio.create_task(infinite_task())

        await ctx.cleanup()

        assert ctx.crl_refresh_task.cancelled() or ctx.crl_refresh_task.done()

    @pytest.mark.asyncio
    async def test_cleanup_backs_up_database(self):
        ctx = LifespanContext()
        ctx.db = AsyncMock()
        ctx.db.backup_to_file = AsyncMock()

        await ctx.cleanup()

        ctx.db.backup_to_file.assert_called_once()

    @pytest.mark.asyncio
    async def test_cleanup_cancels_startup_backup_before_final_backup(self):
        ctx = LifespanContext()
        ctx.db = AsyncMock()
        started = asyncio.Event()

        async def _slow_startup_backup():
            started.set()
            await asyncio.sleep(3600)

        ctx.startup_backup_task = asyncio.create_task(_slow_startup_backup())
        await started.wait()

        async def _final_backup():
            assert ctx.startup_backup_task.done()

        ctx.db.backup_to_file = AsyncMock(side_effect=_final_backup)

        await ctx.cleanup()

        assert ctx.startup_backup_task.cancelled()
        ctx.db.backup_to_file.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_cleanup_handles_service_stop_error(self):
        ctx = LifespanContext()

        ctx.advanced_cache = AsyncMock()
        ctx.advanced_cache.stop = AsyncMock(side_effect=RuntimeError("Stop failed"))

        ctx.session_manager = AsyncMock()
        ctx.session_manager.stop = AsyncMock()

        await ctx.cleanup()

        ctx.advanced_cache.stop.assert_called_once()
        ctx.session_manager.stop.assert_called_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("service_stop_fails", [False, True])
    async def test_cleanup_drains_every_declared_task_before_final_backup(
        self, monkeypatch, service_stop_fails
    ):
        ctx = LifespanContext()
        monkeypatch.setattr(ctx, "_cancel_route_background_tasks", AsyncMock())
        monkeypatch.setattr(ctx, "_flush_overlay_on_shutdown", AsyncMock())

        async def wait_until_cancelled():
            await asyncio.Event().wait()

        tasks = []
        for declared in fields(ctx):
            if declared.name.endswith("_task"):
                task = asyncio.create_task(wait_until_cancelled())
                setattr(ctx, declared.name, task)
                tasks.append(task)
        ctx.web_side_job_tasks = [asyncio.create_task(wait_until_cancelled())]
        tasks.extend(ctx.web_side_job_tasks)
        pending_at_backup = []

        async def backup():
            pending_at_backup.extend(task for task in tasks if not task.done())

        ctx.db = SimpleNamespace(backup_to_file=AsyncMock(side_effect=backup))
        ctx.advanced_cache = SimpleNamespace(
            stop=AsyncMock(
                side_effect=RuntimeError("stop failed") if service_stop_fails else None
            )
        )
        ctx.session_manager = SimpleNamespace(stop=AsyncMock())
        await asyncio.sleep(0)
        try:
            await ctx.cleanup()
            assert all(task.cancelled() for task in tasks)
            assert not pending_at_backup
            ctx.db.backup_to_file.assert_awaited_once()
            ctx.session_manager.stop.assert_awaited_once()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    @pytest.mark.asyncio
    async def test_cleanup_handles_db_backup_error(self):
        ctx = LifespanContext()
        ctx.db = AsyncMock()
        ctx.db.backup_to_file = AsyncMock(side_effect=RuntimeError("Backup failed"))

        await ctx.cleanup()

        ctx.db.backup_to_file.assert_called_once()


class TestStopService:

    @pytest.mark.asyncio
    async def test_stop_service_none(self):
        ctx = LifespanContext()

        await ctx._stop_service(None, "test_service")

    @pytest.mark.asyncio
    async def test_stop_service_async_method(self):
        ctx = LifespanContext()
        service = AsyncMock()
        service.stop = AsyncMock()

        await ctx._stop_service(service, "test_service", "stop")

        service.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_stop_service_sync_method(self):
        ctx = LifespanContext()
        service = MagicMock()
        service.stop = MagicMock()

        await ctx._stop_service(service, "test_service", "stop")

        service.stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_stop_service_missing_method(self):
        ctx = LifespanContext()
        service = MagicMock(spec=[])

        await ctx._stop_service(service, "test_service", "nonexistent_method")

    @pytest.mark.asyncio
    async def test_stop_service_error_handled(self):
        ctx = LifespanContext()
        service = AsyncMock()
        service.stop = AsyncMock(side_effect=RuntimeError("Stop error"))

        await ctx._stop_service(service, "test_service", "stop")


class TestCancelTask:

    @pytest.mark.asyncio
    async def test_cancel_task_none(self):
        ctx = LifespanContext()

        await ctx._cancel_task(None, "test_task")

    @pytest.mark.asyncio
    async def test_cancel_task_running(self):
        ctx = LifespanContext()

        async def long_running():
            await asyncio.sleep(100)

        task = asyncio.create_task(long_running())

        await ctx._cancel_task(task, "test_task")

        assert task.cancelled() or task.done()

    @pytest.mark.asyncio
    async def test_cancel_task_already_done(self):
        ctx = LifespanContext()

        async def quick_task():
            return "done"

        task = asyncio.create_task(quick_task())
        await task

        await ctx._cancel_task(task, "test_task")

    @pytest.mark.asyncio
    async def test_cancel_task_error_handled(self):
        ctx = LifespanContext()

        task = AsyncMock()
        task.cancel = MagicMock(side_effect=RuntimeError("Cancel error"))

        await ctx._cancel_task(task, "test_task")


class TestCancelRouteBackgroundTasks:

    @pytest.mark.parametrize(
        "module_path",
        [
            "api.network.dns_filter.manager",
            "api.network.dns_filter.category_manager",
        ],
    )
    @pytest.mark.asyncio
    async def test_drains_dns_filter_refresh_tasks(self, module_path):
        import importlib

        module = importlib.import_module(module_path)

        async def infinite_task():
            while True:
                await asyncio.sleep(1)

        task = asyncio.create_task(infinite_task())
        module._BACKGROUND_TASKS.add(task)
        try:
            ctx = LifespanContext()
            await ctx._cancel_route_background_tasks()
            assert task.cancelled() or task.done()
        finally:
            module._BACKGROUND_TASKS.discard(task)
            if not task.done():
                task.cancel()


class TestDataclassIntegration:

    @pytest.mark.asyncio
    async def test_full_lifecycle(self):
        ctx = LifespanContext()

        ctx.db = AsyncMock()
        ctx.db.backup_to_file = AsyncMock()

        ctx.advanced_cache = AsyncMock()
        ctx.advanced_cache.stop = AsyncMock()

        ctx.session_manager = AsyncMock()
        ctx.session_manager.stop = AsyncMock()

        ctx.network_monitor = AsyncMock()
        ctx.network_monitor.stop_monitoring = AsyncMock()

        ctx.security_monitor = AsyncMock()
        ctx.security_monitor.stop_monitoring = AsyncMock()

        ctx.anomaly_detector = AsyncMock()
        ctx.anomaly_detector.stop = AsyncMock()

        assert ctx.is_ready() is True

        await ctx.cleanup()

        ctx.db.backup_to_file.assert_called_once()
        ctx.advanced_cache.stop.assert_called_once()
        ctx.session_manager.stop.assert_called_once()
        ctx.network_monitor.stop_monitoring.assert_called_once()
        ctx.security_monitor.stop_monitoring.assert_called_once()
        ctx.anomaly_detector.stop.assert_called_once()
