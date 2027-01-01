#!/usr/bin/env python3

import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.models import User
from api.infrastructure.system import lbu_debounce


def _admin_user() -> User:
    return User(
        username="admin",
        full_name="Admin",
        email="admin@example.com",
        hashed_password="x",
        roles=["admin"],
    )


@pytest.fixture(autouse=True)
def _reset_state():
    from api.admin.routes import system_control

    lbu_debounce._lbu_commit_task = None
    lbu_debounce._dirty = False
    lbu_debounce._first_pending_monotonic = None
    system_control._power_state.update(
        {
            "action": None,
            "phase": "idle",
            "flush": None,
            "reason": None,
            "started_monotonic": None,
        }
    )
    yield
    lbu_debounce._lbu_commit_task = None
    lbu_debounce._dirty = False
    lbu_debounce._first_pending_monotonic = None


class TestLbuLockSkip:

    @pytest.mark.asyncio
    async def test_skips_commit_when_lock_busy(self):
        await lbu_debounce._lbu_commit_lock.acquire()
        try:
            with patch.object(
                lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
            ) as mock_commit:
                result = await asyncio.wait_for(
                    lbu_debounce.flush_lbu_commit_now(
                        reason="pre-shutdown", lock_acquire_timeout=0.05
                    ),
                    timeout=2.0,
                )
            assert result is False
            mock_commit.assert_not_awaited()
        finally:
            lbu_debounce._lbu_commit_lock.release()

    @pytest.mark.asyncio
    async def test_commits_when_lock_free_under_timeout(self):
        with patch.object(
            lbu_debounce, "priv_lbu_commit_async", AsyncMock(return_value=True)
        ) as mock_commit:
            result = await lbu_debounce.flush_lbu_commit_now(
                reason="pre-shutdown", lock_acquire_timeout=1.0
            )
        assert result is True
        mock_commit.assert_awaited_once()
        assert not lbu_debounce._lbu_commit_lock.locked()


class TestPowerOrdering:

    @pytest.mark.asyncio
    async def test_shutdown_order_intent_then_power_then_audit(self):
        from api.admin.routes import system_control

        events: list[str] = []

        async def fake_audit(**kwargs):
            events.append("audit:" + kwargs["event_type"])

        async def fake_shutdown():
            events.append("power")

        mock_db = AsyncMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control, "flush_lbu_commit_now", AsyncMock(return_value=True)
            ),
            patch.object(
                system_control, "priv_shutdown_async", side_effect=fake_shutdown
            ),
            patch.object(system_control, "priv_reboot_async", AsyncMock()),
            patch.object(
                system_control.audit_logger,
                "log_security_event",
                side_effect=fake_audit,
            ),
        ):
            await system_control._delayed_action("shutdown", "admin")

        assert events[0] == "audit:system:shutdown:intent"
        assert events.index("power") < events.index("audit:system:shutdown")
        assert events.index("audit:system:shutdown:intent") < events.index("power")

    @pytest.mark.asyncio
    async def test_phase_reaches_powering_off(self):
        from api.admin.routes import system_control

        mock_db = AsyncMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control, "flush_lbu_commit_now", AsyncMock(return_value=True)
            ),
            patch.object(system_control, "priv_shutdown_async", AsyncMock()),
            patch.object(system_control, "priv_reboot_async", AsyncMock()),
            patch.object(
                system_control.audit_logger, "log_security_event", AsyncMock()
            ),
        ):
            await system_control._delayed_action("shutdown", "admin")

        assert system_control._power_state["phase"] == "powering_off"


class TestStatusEndpoint:

    @pytest.mark.asyncio
    async def test_route_sets_flushing_and_status_not_ready(self):
        from fastapi import BackgroundTasks

        from api.admin.routes import system_control

        bg = BackgroundTasks()
        await system_control.system_control(
            request=system_control.SystemControlRequest(action="shutdown"),
            background_tasks=bg,
            current_user=_admin_user(),
        )
        status = await system_control.system_control_status(current_user=_admin_user())
        assert status["action"] == "shutdown"
        assert status["phase"] == "flushing"
        assert status["ready_to_power_off"] is False

    @pytest.mark.asyncio
    async def test_status_ready_only_at_powering_off(self):
        from api.admin.routes import system_control

        system_control._set_power_phase("flushed")
        status = await system_control.system_control_status(current_user=_admin_user())
        assert status["ready_to_power_off"] is False

        system_control._set_power_phase("powering_off")
        status = await system_control.system_control_status(current_user=_admin_user())
        assert status["ready_to_power_off"] is True


class TestPrivilegedPowerHelpers:

    @pytest.mark.asyncio
    async def test_shutdown_no_subprocess_on_dev_host(self):
        from api.infrastructure.system import privileged

        with (
            patch.object(privileged, "_is_dev_host", return_value=True),
            patch.object(privileged, "_run_async", AsyncMock()) as mock_run,
        ):
            await privileged.priv_shutdown_async()
            await privileged.priv_reboot_async()
        mock_run.assert_not_awaited()

    def test_cmd_timeout_default_and_explicit(self):
        from api.infrastructure.system import privileged

        assert privileged._power_cmd_timeout(None) == 10.0
        assert privileged._power_cmd_timeout(2.5) == 2.5


class TestPowerTunables:

    def test_defaults(self):
        from api.admin.routes import system_control

        assert system_control._db_backup_timeout_seconds() == 20.0
        assert system_control._lbu_lock_timeout_seconds() == 3.0
        assert system_control._verify_timeout_seconds() == 20.0


class TestRebootPersistenceGate:

    async def _run(self, action, verify_result):
        from api.admin.routes import system_control

        mock_db = AsyncMock()
        mock_db.backup_to_file = AsyncMock(return_value=True)
        reboot = AsyncMock()
        shutdown = AsyncMock()
        verify = AsyncMock(return_value=verify_result)
        audits: list[str] = []

        async def fake_audit(**kwargs):
            audits.append(kwargs["event_type"])

        with (
            patch.object(system_control.asyncio, "sleep", AsyncMock()),
            patch("api.core.database.db", mock_db),
            patch.object(
                system_control, "flush_lbu_commit_now", AsyncMock(return_value=True)
            ),
            patch.object(system_control, "priv_verify_persist_async", verify),
            patch.object(system_control, "priv_reboot_async", reboot),
            patch.object(system_control, "priv_shutdown_async", shutdown),
            patch.object(
                system_control.audit_logger,
                "log_security_event",
                side_effect=fake_audit,
            ),
        ):
            await system_control._delayed_action(action, "admin")
        return system_control, reboot, shutdown, verify, audits

    @pytest.mark.asyncio
    async def test_reboot_aborted_when_not_persisted(self):
        sc, reboot, _shutdown, verify, audits = await self._run(
            "reboot", (False, "FAT boot media not writable")
        )
        verify.assert_awaited_once()
        reboot.assert_not_awaited()
        assert sc._power_state["phase"] == "aborted"
        assert "not writable" in (sc._power_state["reason"] or "")
        assert "system:reboot:aborted" in audits
        status = await sc.system_control_status(current_user=_admin_user())
        assert status["aborted"] is True
        assert status["ready_to_power_off"] is False

    @pytest.mark.asyncio
    async def test_reboot_proceeds_when_persisted(self):
        sc, reboot, _shutdown, verify, _audits = await self._run("reboot", (True, "OK"))
        verify.assert_awaited_once()
        reboot.assert_awaited_once()
        assert sc._power_state["phase"] == "powering_off"

    @pytest.mark.asyncio
    async def test_shutdown_skips_verify(self):
        sc, _reboot, shutdown, verify, _audits = await self._run(
            "shutdown", (False, "should be ignored for shutdown")
        )
        verify.assert_not_awaited()
        shutdown.assert_awaited_once()
        assert sc._power_state["phase"] == "powering_off"

    @pytest.mark.asyncio
    async def test_verify_persist_dev_host_is_noop_ok(self):
        from api.infrastructure.system import privileged

        with (
            patch.object(privileged, "_is_dev_host", return_value=True),
            patch.object(privileged, "_run_async", AsyncMock()) as mock_run,
        ):
            ok, reason = await privileged.priv_verify_persist_async()
        assert ok is True
        mock_run.assert_not_awaited()
        assert "dev-host" in reason

    @pytest.mark.asyncio
    async def test_verify_persist_reports_failure_reason(self):
        from api.infrastructure.system import privileged

        exc = privileged.PrivilegedOperationError("verify_persist", 1, "apkovl torn")
        with (
            patch.object(privileged, "_is_dev_host", return_value=False),
            patch.object(privileged, "_run_async", AsyncMock(side_effect=exc)),
        ):
            ok, reason = await privileged.priv_verify_persist_async()
        assert ok is False
        assert "apkovl torn" in reason
