from __future__ import annotations

import importlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter.category_manager import category_manager
from api.network.dns_filter.manager import dns_filter_manager


async def _apply(*, persist_state: bool, reloaded: bool) -> tuple[MagicMock, AsyncMock]:
    def trigger(*, require_session_sources: bool = False) -> tuple[bool, str]:
        assert require_session_sources is not persist_state
        category_manager.last_apply_reloaded = reloaded
        return (True, "Applied")

    schedule = MagicMock()
    audit = AsyncMock()
    with (
        patch.object(dns_filter_manager, "RPZ_ENABLED", True),
        patch.object(
            category_manager, "_trigger_reapply", AsyncMock(side_effect=trigger)
        ),
        patch(
            "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced",
            schedule,
        ),
        patch("api.network.dns_filter.manager.audit_logger.log_security_event", audit),
    ):
        assert await dns_filter_manager.apply_all_zones(persist_state=persist_state)
    return schedule, audit


@pytest.mark.asyncio
async def test_schedule_tick_with_unchanged_files_commits_and_audits_nothing() -> None:
    schedule, audit = await _apply(persist_state=False, reloaded=False)
    schedule.assert_not_called()
    audit.assert_not_awaited()


@pytest.mark.asyncio
async def test_admin_change_commits_even_when_no_file_changed() -> None:
    schedule, audit = await _apply(persist_state=True, reloaded=False)
    schedule.assert_called_once_with("dns filter: apply_all_zones")
    audit.assert_not_awaited()


@pytest.mark.asyncio
async def test_reload_is_audited() -> None:
    _, audit = await _apply(persist_state=False, reloaded=True)
    audit.assert_awaited_once()
    assert audit.await_args.kwargs["event_type"] == "dns_unbound_reloaded"


@pytest.mark.asyncio
async def test_schedule_evaluator_applies_without_persisting_state() -> None:
    schedule_evaluator = importlib.import_module(
        "api.network.dns_filter.schedule_evaluator"
    )

    apply = AsyncMock(return_value=True)
    with (
        patch.object(dns_filter_manager, "apply_all_zones", apply),
        patch.object(dns_filter_manager, "_initialized", True, create=True),
        patch.object(category_manager, "_initialized", True),
        patch.object(
            category_manager, "list_policy_assignments", AsyncMock(return_value=[])
        ),
        patch.object(
            schedule_evaluator.ScheduleEvaluator,
            "_runtime_signature",
            AsyncMock(return_value=set()),
        ),
    ):
        evaluator = schedule_evaluator.ScheduleEvaluator()
        evaluator._last_active_hash = "stale"
        assert await evaluator.tick()
    apply.assert_awaited_once_with(persist_state=False)
