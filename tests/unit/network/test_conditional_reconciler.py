from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

_BLOCK_PREFIX = "GADNET_COND_BLOCK_"
_PORT_PREFIX = "GADNET_RD_BLOCK_"


def _activation(activation_id: str, *, minutes: float, status: str = "active"):
    from api.network.dns_filter.models import ConditionalActivation

    now = datetime.now(UTC)
    return ConditionalActivation.model_validate(
        {
            "activation_id": activation_id,
            "rule_id": "rule-1",
            "rule_name": "Fraud Block: test",
            "zone_id": "default",
            "source_ip": "192.168.1.4",
            "trigger_domain": "mbank.pl",
            "activated_at": (now - timedelta(minutes=15)).isoformat(),
            "expires_at": (now + timedelta(minutes=minutes)).isoformat(),
            "status": status,
        }
    )


def _manager(read_only: bool = False):
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()
    mgr._initialized = True
    mgr._read_only = read_only
    return mgr


@pytest.mark.asyncio
async def test_reconciler_deactivates_activation_past_its_expiry():
    mgr = _manager()
    overdue = _activation("bf084846-0cca-4fd4-9f82-6376850c93f3", minutes=-22)

    mgr.get_activations = AsyncMock(side_effect=[[overdue], []])
    mgr.deactivate = AsyncMock(return_value=True)

    with patch(
        "api.network.dns_filter.conditional_manager.list_installed_chains",
        AsyncMock(return_value=set()),
    ):
        stats = await mgr.reconcile_enforcement_state()

    assert stats["expired"] == 1
    mgr.deactivate.assert_awaited_once()
    assert mgr.deactivate.await_args.args == (overdue.activation_id,)
    assert mgr.deactivate.await_args.kwargs["due_at"] >= overdue.expires_at


@pytest.mark.asyncio
async def test_reconciler_leaves_a_live_activation_alone():
    mgr = _manager()
    live = _activation("aaaaaaaa-0000-0000-0000-000000000000", minutes=+9)

    mgr.get_activations = AsyncMock(return_value=[live])
    mgr.deactivate = AsyncMock(return_value=True)

    installed = {f"{_BLOCK_PREFIX}aaaaaaaa", f"{_PORT_PREFIX}aaaaaaaa"}
    with patch(
        "api.network.dns_filter.conditional_manager.list_installed_chains",
        AsyncMock(return_value=installed),
    ), patch(
        "api.network.dns_filter.conditional_manager.remove_block_chain",
        AsyncMock(return_value=True),
    ) as remove_block:
        stats = await mgr.reconcile_enforcement_state()

    assert stats == {"expired": 0, "orphans_removed": 0}
    mgr.deactivate.assert_not_awaited()
    remove_block.assert_not_awaited()


@pytest.mark.asyncio
async def test_reconciler_reaps_chains_whose_activation_row_is_gone():
    mgr = _manager()
    mgr.get_activations = AsyncMock(return_value=[])
    mgr.deactivate = AsyncMock(return_value=True)

    installed = {f"{_BLOCK_PREFIX}bf084846", f"{_PORT_PREFIX}bf084846"}
    with patch(
        "api.network.dns_filter.conditional_manager.list_installed_chains",
        AsyncMock(return_value=installed),
    ), patch(
        "api.network.dns_filter.conditional_manager.remove_block_chain",
        AsyncMock(return_value=True),
    ) as remove_block, patch(
        "api.network.dns_filter.conditional_manager.remove_port_block",
        AsyncMock(return_value=True),
    ) as remove_port:
        stats = await mgr.reconcile_enforcement_state()

    assert stats["orphans_removed"] == 2
    remove_block.assert_awaited_once_with(f"{_BLOCK_PREFIX}bf084846")
    remove_port.assert_awaited_once_with(f"{_PORT_PREFIX}bf084846")


@pytest.mark.asyncio
async def test_reconciler_is_a_noop_in_read_only_processes():
    mgr = _manager(read_only=True)
    mgr.get_activations = AsyncMock(return_value=[_activation("dead", minutes=-99)])
    mgr.deactivate = AsyncMock(return_value=True)

    stats = await mgr.reconcile_enforcement_state()

    assert stats == {"expired": 0, "orphans_removed": 0}
    mgr.deactivate.assert_not_awaited()
    mgr.get_activations.assert_not_awaited()


@pytest.mark.asyncio
async def test_deactivate_reaps_orphan_chains_when_the_row_is_gone():
    mgr = _manager()
    mgr._safe_reload_unbound = AsyncMock(return_value=True)
    mgr._regenerate_conditional_config = AsyncMock()

    activation_id = "bf084846-0cca-4fd4-9f82-6376850c93f3"
    installed = {f"{_BLOCK_PREFIX}bf084846", f"{_PORT_PREFIX}bf084846"}
    with patch(
        "api.network.dns_filter.conditional_manager.db.mget_primary",
        AsyncMock(return_value=[None]),
    ), patch(
        "api.network.dns_filter.conditional_manager.list_installed_chains",
        AsyncMock(return_value=installed),
    ), patch(
        "api.network.dns_filter.conditional_manager.remove_block_chain",
        AsyncMock(return_value=True),
    ) as remove_block, patch(
        "api.network.dns_filter.conditional_manager.remove_port_block",
        AsyncMock(return_value=True),
    ) as remove_port:
        result = await mgr.deactivate(activation_id)

    assert result is True
    remove_block.assert_awaited_once_with(f"{_BLOCK_PREFIX}bf084846")
    remove_port.assert_awaited_once_with(f"{_PORT_PREFIX}bf084846")


@pytest.mark.asyncio
async def test_deactivate_still_reports_false_for_an_unknown_activation():
    mgr = _manager()
    with patch(
        "api.network.dns_filter.conditional_manager.db.mget_primary",
        AsyncMock(return_value=[None]),
    ), patch(
        "api.network.dns_filter.conditional_manager.list_installed_chains",
        AsyncMock(return_value=set()),
    ):
        assert await mgr.deactivate("no-such-activation") is False


@pytest.mark.asyncio
async def test_start_reconciler_is_skipped_in_read_only_processes():
    mgr = _manager(read_only=True)
    mgr.start_reconciler()
    assert mgr._reconcile_task is None


@pytest.mark.asyncio
async def test_start_reconciler_arms_a_task_and_cleanup_cancels_it():
    mgr = _manager()
    mgr.start_reconciler()
    assert mgr._reconcile_task is not None

    task = mgr._reconcile_task
    await mgr.cleanup_timers()

    assert mgr._reconcile_task is None
    assert task.cancelled() or task.cancelling() or task.done()
