from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.startup.lifespan import _bootstrap_push_egress, _push_egress_warm


def _zone_manager(firewall_service):
    zm = MagicMock()
    zm.firewall_service = firewall_service
    zm._dhcp_svc = None
    return zm


@pytest.mark.asyncio
async def test_bootstrap_returns_with_sets_created_before_the_slow_seed():
    order: list[str] = []
    seed_release = asyncio.Event()

    async def apply_rules(**kwargs):
        order.append("sets+chain")
        return True, "ok"

    async def slow_seed(domains):
        order.append("seed-start")
        await seed_release.wait()
        order.append("seed-done")
        return len(domains)

    regen = AsyncMock(return_value=True)
    firewall = MagicMock()
    firewall._detect_wan_interface = AsyncMock()
    network = SimpleNamespace(
        PUSH_EGRESS_ALLOWLIST_ENABLED=True,
        push_service_domains_list=["fcm.googleapis.com", "push.apple.com"],
        push_egress_fcm_ports_list=["5228"],
    )
    ctx = SimpleNamespace(push_egress_warm_task=None)
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch(
            "api.core.config.get_config",
            return_value=SimpleNamespace(network=network),
        ),
        patch(
            "api.network.dns_filter.dnsmasq_ipset_generator.sync_push_service_ipsets",
            AsyncMock(return_value=False),
        ),
        patch(
            "api.network.dns_filter.dnsmasq_ipset_generator.warm_seed_push_ipsets",
            side_effect=slow_seed,
        ),
        patch(
            "api.network.firewall_push_egress.apply_push_egress_rules",
            side_effect=apply_rules,
        ),
        patch(
            "api.network.dns_filter.manager.dns_filter_manager."
            "regenerate_all_zones_if_changed",
            regen,
        ),
        patch("api.network.zones.manager.zone_manager", _zone_manager(firewall)),
    ):
        started = time.monotonic()
        await _bootstrap_push_egress(ctx)
        elapsed = time.monotonic() - started

        assert order[0] == "sets+chain"
        assert "seed-done" not in order
        assert elapsed < 1.0
        assert isinstance(ctx.push_egress_warm_task, asyncio.Task)

        seed_release.set()
        await asyncio.wait_for(ctx.push_egress_warm_task, timeout=2)

    assert order == ["sets+chain", "seed-start", "seed-done"]
    regen.assert_not_awaited()


@pytest.mark.asyncio
async def test_background_seed_failure_is_nonfatal():
    seed = AsyncMock(side_effect=OSError("resolver down"))
    await _push_egress_warm(["fcm.googleapis.com"], warm_seed=seed)
    seed.assert_awaited_once()


@pytest.mark.asyncio
async def test_shutdown_cancels_a_seed_still_running():
    from api.core.lifespan_context import LifespanContext

    ctx = LifespanContext()
    ctx.push_egress_warm_task = asyncio.create_task(asyncio.sleep(60))
    await ctx._cancel_task(ctx.push_egress_warm_task, "push-egress warm seed")
    assert ctx.push_egress_warm_task.cancelled()
