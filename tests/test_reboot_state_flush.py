#!/usr/bin/env python3

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.models import User
from api.infrastructure.system import lbu_debounce


@pytest.fixture(autouse=True)
def _reset_lbu_state():
    lbu_debounce._lbu_commit_task = None
    lbu_debounce._dirty = False
    lbu_debounce._first_pending_monotonic = None
    yield
    lbu_debounce._lbu_commit_task = None
    lbu_debounce._dirty = False
    lbu_debounce._first_pending_monotonic = None


class TestFlushLbuCommitNow:

    @pytest.mark.asyncio
    async def test_cancels_pending_task_and_commits_once(self):
        async def _never():
            await asyncio.sleep(60)

        pending = asyncio.create_task(_never())
        lbu_debounce._lbu_commit_task = pending

        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
        ) as mock_commit:
            result = await lbu_debounce.flush_lbu_commit_now(reason="pre-reboot")

        assert result is True
        mock_commit.assert_awaited_once()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert pending.cancelled()
        assert lbu_debounce._lbu_commit_task is None

    @pytest.mark.asyncio
    async def test_returns_false_on_skipped_commit(self):
        lbu_debounce._lbu_commit_task = None
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=False)
        ):
            result = await lbu_debounce.flush_lbu_commit_now()
        assert result is False

    @pytest.mark.asyncio
    async def test_swallows_commit_exception(self):
        lbu_debounce._lbu_commit_task = None
        with patch.object(
            lbu_debounce,
            "priv_lbu_commit_async",
            AsyncMock(side_effect=RuntimeError("boom")),
        ):
            result = await lbu_debounce.flush_lbu_commit_now()
        assert result is False


class TestDelayedActionFlush:

    @pytest.mark.asyncio
    async def test_reboot_flushes_then_reboots_in_order(self):
        from api.admin.routes import system_control

        manager = MagicMock()
        mock_db = MagicMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)
        mock_db.snapshot_to_disk = AsyncMock(return_value=True)
        manager.attach_mock(mock_db.backup_to_file, "backup")

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control,
                "flush_lbu_commit_now",
                AsyncMock(return_value=True),
            ) as mock_flush,
            patch.object(
                system_control, "priv_reboot_async", AsyncMock()
            ) as mock_reboot,
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ) as mock_audit,
        ):
            manager.attach_mock(mock_flush, "flush")
            manager.attach_mock(mock_reboot, "reboot")

            await system_control._delayed_action("reboot", "admin")

        order = [c[0] for c in manager.mock_calls]
        assert order.index("backup") < order.index("flush") < order.index("reboot")
        mock_reboot.assert_awaited_once()
        assert mock_audit.await_count == 2

    @pytest.mark.asyncio
    async def test_reboot_proceeds_even_if_flush_fails(self):
        from api.admin.routes import system_control

        mock_db = MagicMock()
        mock_db.backup_to_file = AsyncMock(side_effect=RuntimeError("redis down"))

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control,
                "flush_lbu_commit_now",
                AsyncMock(side_effect=RuntimeError("no media")),
            ),
            patch.object(
                system_control, "priv_reboot_async", AsyncMock()
            ) as mock_reboot,
            patch.object(system_control, "priv_shutdown_async", AsyncMock()),
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
        ):
            await system_control._delayed_action("reboot", "admin")

        mock_reboot.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_degraded_flush_emits_audit(self):
        from api.admin.routes import system_control

        mock_db = MagicMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)
        mock_db.snapshot_to_disk = AsyncMock(return_value=False)

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control, "flush_lbu_commit_now", AsyncMock(return_value=True)
            ),
            patch.object(
                system_control,
                "priv_verify_persist_async",
                AsyncMock(return_value=(True, "")),
            ),
            patch.object(system_control, "priv_reboot_async", AsyncMock()),
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ) as mock_audit,
        ):
            await system_control._delayed_action("reboot", "admin")

        events = [c.kwargs.get("event_type") for c in mock_audit.await_args_list]
        assert "system:power_flush_degraded" in events

    @pytest.mark.asyncio
    async def test_shutdown_calls_poweroff_not_reboot(self):
        from api.admin.routes import system_control

        mock_db = MagicMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control, "flush_lbu_commit_now", AsyncMock(return_value=True)
            ),
            patch.object(
                system_control, "priv_reboot_async", AsyncMock()
            ) as mock_reboot,
            patch.object(
                system_control, "priv_shutdown_async", AsyncMock()
            ) as mock_shutdown,
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
        ):
            await system_control._delayed_action("shutdown", "admin")

        mock_shutdown.assert_awaited_once()
        mock_reboot.assert_not_awaited()


class TestDelayedActionResilience:

    @pytest.mark.asyncio
    async def test_reboot_proceeds_when_flush_times_out(self):
        from api.admin.routes import system_control

        real_sleep = asyncio.sleep

        async def _fast_startup(delay):
            if delay >= 1:
                return
            await real_sleep(delay)

        async def _hang(_action):
            await real_sleep(0.05)

        with (
            patch.object(system_control.asyncio, "sleep", _fast_startup),
            patch.object(system_control, "_flush_state_before_power_action", _hang),
            patch.object(system_control, "_flush_timeout_seconds", lambda: 0.01),
            patch.object(
                system_control, "priv_reboot_async", AsyncMock()
            ) as mock_reboot,
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
        ):
            await system_control._delayed_action("reboot", "admin")
            await real_sleep(0.1)

        mock_reboot.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_priv_failure_is_logged_not_swallowed_silently(self):
        from api.admin.routes import system_control
        from api.infrastructure.system.privileged import PrivilegedOperationError

        mock_db = MagicMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control, "flush_lbu_commit_now", AsyncMock(return_value=True)
            ),
            patch.object(
                system_control,
                "priv_reboot_async",
                AsyncMock(side_effect=PrivilegedOperationError("reboot", 1, "denied")),
            ) as mock_reboot,
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
            patch.object(system_control._logger, "error") as mock_error,
        ):
            await system_control._delayed_action("reboot", "admin")

        mock_reboot.assert_awaited_once()
        assert mock_error.called, "priv failure must be logged at ERROR, not swallowed"


class TestFlushTimeoutKnob:

    def test_default_is_forty_five_seconds(self):
        from api.admin.routes import system_control

        assert system_control._flush_timeout_seconds() == 45.0


class TestSystemControlRoute:

    @staticmethod
    def _admin_user() -> User:
        return User(
            username="admin",
            full_name="Admin",
            email="admin@example.com",
            hashed_password="x",
            roles=["admin"],
        )

    @pytest.mark.asyncio
    async def test_reboot_returns_202_and_enqueues_task(self):
        from fastapi import BackgroundTasks

        from api.admin.routes import system_control

        bg = BackgroundTasks()
        result = await system_control.system_control(
            request=system_control.SystemControlRequest(action="reboot"),
            background_tasks=bg,
            current_user=self._admin_user(),
        )

        assert result == {"status": "accepted", "action": "reboot"}
        assert len(bg.tasks) == 1
        task = bg.tasks[0]
        assert task.func is system_control._delayed_action
        assert task.args == ("reboot", "admin")

    @pytest.mark.asyncio
    async def test_invalid_action_returns_400_not_500(self):
        from fastapi import BackgroundTasks, HTTPException

        from api.admin.routes import system_control

        with pytest.raises(HTTPException) as exc_info:
            await system_control.system_control(
                request=system_control.SystemControlRequest(action="explode"),
                background_tasks=BackgroundTasks(),
                current_user=self._admin_user(),
            )
        assert exc_info.value.status_code == 400


class TestStatusDegradedFlush:

    @staticmethod
    def _admin_user() -> User:
        return User(
            username="admin",
            full_name="Admin",
            email="admin@example.com",
            hashed_password="x",
            roles=["admin"],
        )

    @pytest.mark.asyncio
    async def test_degraded_flush_surfaces_persist_degraded(self):
        from api.admin.routes import system_control

        saved = dict(system_control._power_state)
        try:
            system_control._power_state["phase"] = "powering_off"
            system_control._power_state["action"] = "shutdown"
            system_control._power_state["flush"] = {
                "db_backup": True,
                "redis_snapshot": True,
                "lbu_commit": False,
            }
            result = await system_control.system_control_status(
                current_user=self._admin_user()
            )
        finally:
            system_control._power_state.clear()
            system_control._power_state.update(saved)

        assert result["persist_degraded"] is True
        assert result["degraded_steps"] == ["lbu_commit"]

    @pytest.mark.asyncio
    async def test_clean_flush_is_not_degraded(self):
        from api.admin.routes import system_control

        saved = dict(system_control._power_state)
        try:
            system_control._power_state["phase"] = "powering_off"
            system_control._power_state["flush"] = {
                "db_backup": True,
                "redis_snapshot": True,
                "lbu_commit": True,
            }
            result = await system_control.system_control_status(
                current_user=self._admin_user()
            )
        finally:
            system_control._power_state.clear()
            system_control._power_state.update(saved)

        assert result["persist_degraded"] is False
        assert result["degraded_steps"] == []

    @pytest.mark.asyncio
    async def test_flushing_phase_none_flush_is_not_degraded(self):
        from api.admin.routes import system_control

        saved = dict(system_control._power_state)
        try:
            system_control._power_state["phase"] = "flushing"
            system_control._power_state["flush"] = None
            result = await system_control.system_control_status(
                current_user=self._admin_user()
            )
        finally:
            system_control._power_state.clear()
            system_control._power_state.update(saved)

        assert result["persist_degraded"] is False
        assert result["degraded_steps"] == []


class TestCleanupFlush:

    @pytest.mark.asyncio
    async def test_cleanup_commits_overlay_after_backup(self):
        from api.core.lifespan_context import LifespanContext

        ctx = LifespanContext()
        ctx.db = AsyncMock()
        ctx.db.backup_to_file = AsyncMock(return_value=True)

        with patch.object(
            lbu_debounce, "flush_lbu_commit_now", AsyncMock(return_value=True)
        ) as mock_flush:
            await ctx.cleanup()

        ctx.db.backup_to_file.assert_awaited_once_with(archive_if_due=True)
        mock_flush.assert_awaited_once()


class TestDbSyncIntervalKnob:

    def test_db_sync_default_is_ten(self):
        from api.core import config as config_mod
        from api.core.config import NetworkConfig, get_config

        assert (
            int(config_mod._get_system_value("DB_SYNC_INTERVAL_MINUTES", "10"))
            == get_config().network.DB_SYNC_INTERVAL_MINUTES
        )
        assert config_mod._get_system_value("DB_SYNC_INTERVAL_MINUTES", "10") == "30"
        with patch.object(
            config_mod,
            "_get_system_value",
            side_effect=lambda key, default=None, *a, **k: default,
        ):
            assert NetworkConfig().DB_SYNC_INTERVAL_MINUTES == 10

    def test_lbu_commit_default_is_fifteen(self):
        from api.core.config import get_config

        assert get_config().network.LBU_COMMIT_INTERVAL_MINUTES == 15


class TestDirtyFlag:

    @pytest.mark.asyncio
    async def test_schedule_sets_dirty_and_first_pending(self):
        assert lbu_debounce._dirty is False
        lbu_debounce.schedule_lbu_commit_debounced("device registered")
        assert lbu_debounce._dirty is True
        assert lbu_debounce._first_pending_monotonic is not None
        if lbu_debounce._lbu_commit_task is not None:
            lbu_debounce._lbu_commit_task.cancel()

    @pytest.mark.asyncio
    async def test_successful_commit_clears_dirty(self):
        lbu_debounce._dirty = True
        lbu_debounce._first_pending_monotonic = 123.0
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
        ):
            result = await lbu_debounce._commit_and_clear("test", force=True)
        assert result is True
        assert lbu_debounce._dirty is False
        assert lbu_debounce._first_pending_monotonic is None

    @pytest.mark.asyncio
    async def test_skipped_commit_keeps_dirty(self):
        lbu_debounce._dirty = True
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=False)
        ):
            result = await lbu_debounce._commit_and_clear("test", force=True)
        assert result is False
        assert lbu_debounce._dirty is True


class TestCommitLbuIfDirty:

    @pytest.mark.asyncio
    async def test_noop_when_clean(self):
        lbu_debounce._dirty = False
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
        ) as mock_commit:
            result = await lbu_debounce.commit_lbu_if_dirty()
        assert result is None
        mock_commit.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_commits_when_dirty(self):
        lbu_debounce._dirty = True
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
        ) as mock_commit:
            result = await lbu_debounce.commit_lbu_if_dirty()
        assert result is True
        mock_commit.assert_awaited_once()
        assert lbu_debounce._dirty is False


class TestMaxWaitCeiling:

    @pytest.mark.asyncio
    async def test_quiet_task_commits_immediately_past_deadline(self, monkeypatch):
        import time as _time

        monkeypatch.setattr(lbu_debounce, "_LBU_COMMIT_MAX_WAIT_SECONDS", 0.1)
        lbu_debounce._dirty = True
        lbu_debounce._first_pending_monotonic = _time.monotonic() - 5.0
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
        ) as mock_commit:
            await asyncio.wait_for(lbu_debounce._lbu_commit_after_quiet(), timeout=2.0)
        mock_commit.assert_awaited_once()


class TestSchedulerWiring:

    @pytest.mark.asyncio
    async def test_run_lbu_commit_if_dirty_delegates(self):
        from api.scheduling import scheduler as sched

        with patch.object(
            lbu_debounce, "commit_lbu_if_dirty", AsyncMock(return_value=None)
        ) as mock_commit:
            await sched.run_lbu_commit_if_dirty()
        mock_commit.assert_awaited_once()


class TestHookSites:

    @pytest.mark.parametrize(
        "rel_path,reason",
        [
            ("router/api/devices/manager.py", "device registered"),
            ("router/api/network/firewall.py", "device zone change"),
            ("router/api/auth/services/user_factory.py", "admin user created"),
            ("router/api/certificates/network/ip_binding.py", "cert binding"),
        ],
    )
    def test_hook_present(self, rel_path, reason):
        from pathlib import Path

        root = Path(__file__).resolve().parent.parent
        text = (root / rel_path).read_text(encoding="utf-8")
        needle = f'schedule_lbu_commit_debounced("{reason}")'
        assert needle in text, f"{rel_path}: missing lbu hook `{needle}`"


class TestSystemConfWriteSchedulesCommit:

    def _write_conf(self, tmp_path):
        conf = tmp_path / "system.conf"
        conf.write_text('export GEOBLOCK_ENABLED="false"\n', encoding="utf-8")
        return conf

    def test_set_system_value_schedules_commit(self, tmp_path):
        from api.core import config as config_mod
        from api.infrastructure.system import lbu_debounce, privileged

        conf = self._write_conf(tmp_path)

        def fake_priv_write(path, data):
            with open(path, "wb") as fh:
                fh.write(data)
            return True

        with (
            patch.object(config_mod, "_find_system_conf_path", return_value=str(conf)),
            patch.object(privileged, "priv_write", fake_priv_write),
            patch.object(
                lbu_debounce, "schedule_lbu_commit_debounced"
            ) as mock_schedule,
        ):
            config_mod._set_system_value("GEOBLOCK_ENABLED", "true")

        assert 'GEOBLOCK_ENABLED="true"' in conf.read_text(encoding="utf-8")
        mock_schedule.assert_called_once()
        assert "GEOBLOCK_ENABLED" in mock_schedule.call_args.args[0]

    def test_write_still_succeeds_when_commit_helper_is_unavailable(self, tmp_path):
        from api.core import config as config_mod
        from api.infrastructure.system import lbu_debounce, privileged

        conf = self._write_conf(tmp_path)

        def fake_priv_write(path, data):
            with open(path, "wb") as fh:
                fh.write(data)
            return True

        with (
            patch.object(config_mod, "_find_system_conf_path", return_value=str(conf)),
            patch.object(privileged, "priv_write", fake_priv_write),
            patch.object(
                lbu_debounce,
                "schedule_lbu_commit_debounced",
                side_effect=RuntimeError("no overlay here"),
            ),
        ):
            config_mod._set_system_value("GEOBLOCK_ENABLED", "true")

        assert 'GEOBLOCK_ENABLED="true"' in conf.read_text(encoding="utf-8")


class TestRestartApp:

    @pytest.mark.asyncio
    async def test_restart_app_spawns_service_restart(self):
        from api.admin.routes import system_control

        user = MagicMock()
        user.username = "admin"
        with (
            patch.object(system_control, "IS_WINDOWS", False),
            patch.object(system_control, "IS_DEVELOPMENT", False),
            patch.object(
                system_control, "_spawn_app_restart", return_value=(4321, None)
            ) as mock_spawn,
            patch.object(
                system_control, "priv_reboot_async", AsyncMock()
            ) as mock_reboot,
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
            patch(
                "api.infrastructure.logging.audit_logger.flush_audit_queue",
                AsyncMock(),
            ),
        ):
            resp = await system_control.system_control_restart_app(current_user=user)

        assert resp["action"] == "restart_app"
        mock_spawn.assert_called_once()
        mock_reboot.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_restart_app_is_noop_on_dev_host(self):
        from api.admin.routes import system_control

        user = MagicMock()
        user.username = "admin"
        with (
            patch.object(system_control, "IS_WINDOWS", True),
            patch.object(system_control, "_spawn_app_restart") as mock_spawn,
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
        ):
            resp = await system_control.system_control_restart_app(current_user=user)

        assert resp.get("dev_noop") is True
        mock_spawn.assert_not_called()
