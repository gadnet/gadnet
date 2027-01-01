import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from api.network.firewall import FirewallManager


@pytest.mark.asyncio
async def test_startup_network_writers_do_not_overlap(monkeypatch):
    from api.core.lifespan_context import LifespanContext
    from api.startup import lifespan

    events = []
    active = set()

    def writer(name):
        async def run(*args):
            assert not active
            active.add(name)
            events.append(f"{name}.start")
            await asyncio.sleep(0)
            events.append(f"{name}.end")
            active.remove(name)

        return run

    for name, function in (
        ("firewall", "_initialize_network_firewall"),
        ("zones", "_initialize_network_zones"),
        ("nat", "_initialize_network_nat"),
    ):
        monkeypatch.setattr(lifespan, function, writer(name))
    for function in (
        "_detect_startup_gateway",
        "_start_network_monitor",
        "_reconcile_startup_admin_flag",
        "_cleanup_startup_cache",
        "_reconcile_startup_device_keys",
    ):
        monkeypatch.setattr(lifespan, function, AsyncMock())
    await lifespan._initialize_network_tasks(LifespanContext(), 5.0)
    assert events == [
        "firewall.start",
        "firewall.end",
        "zones.start",
        "zones.end",
        "nat.start",
        "nat.end",
    ]
    assert not active


@pytest.mark.asyncio
async def test_cancelling_network_startup_does_not_start_later_writers(monkeypatch):
    from api.core.lifespan_context import LifespanContext
    from api.startup import lifespan

    started = asyncio.Event()
    stopped = asyncio.Event()

    async def firewall():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr(lifespan, "_initialize_network_firewall", firewall)
    zones = AsyncMock()
    nat = AsyncMock()
    monkeypatch.setattr(lifespan, "_initialize_network_zones", zones)
    monkeypatch.setattr(lifespan, "_initialize_network_nat", nat)
    for function in (
        "_detect_startup_gateway",
        "_start_network_monitor",
        "_reconcile_startup_admin_flag",
        "_cleanup_startup_cache",
        "_reconcile_startup_device_keys",
    ):
        monkeypatch.setattr(lifespan, function, AsyncMock())
    task = asyncio.create_task(
        lifespan._initialize_network_tasks(LifespanContext(), 60.0)
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=5.0)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert stopped.is_set()
    zones.assert_not_awaited()
    nat.assert_not_awaited()


@pytest.mark.asyncio
async def test_dns_front_failure_cannot_complete_base_initialization():
    manager = FirewallManager()
    manager._zones = {}
    manager._is_flat_mode = lambda: False
    manager._insert_base_rule = AsyncMock()
    manager._apply_dns_policy_front_rules = AsyncMock(
        side_effect=RuntimeError("DNS INPUT install failed")
    )
    manager._apply_dns_force_routing_rules = AsyncMock()
    with (
        patch("api.network.firewall.resolve_network_mode", new=AsyncMock()),
        patch(
            "api.core.admin_state.pre_admin_access_confirmed",
            new=AsyncMock(return_value=True),
        ),
    ):
        with pytest.raises(RuntimeError, match="DNS INPUT install failed"):
            await manager._apply_base_rules()
    manager._apply_dns_force_routing_rules.assert_not_awaited()
