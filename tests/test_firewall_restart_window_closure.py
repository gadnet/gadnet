from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.test_arp_pinning_reconcile import _service

pytestmark = pytest.mark.asyncio


async def test_boot_window_permit_removal_is_a_noop_when_absent():
    svc = _service()
    calls: list[list[str]] = []

    async def fake_exec(cmd, ignore_errors=False):
        calls.append(list(cmd))
        return (1, "", "") if cmd[1] == "-C" else (0, "", "")

    cfg = SimpleNamespace(network=SimpleNamespace(ROUTER_INTERFACE="br-lan"))
    with (
        patch("api.core.config.get_config", return_value=cfg),
        patch(
            "api.network.zones.services.firewall_service._execute_validated_command",
            new=AsyncMock(side_effect=fake_exec),
        ),
    ):
        removed = await svc.remove_boot_window_permit()

    assert removed == 0
    assert not [c for c in calls if c[1] == "-D"]


def _manager_with_fake_service(*, zones: dict):
    from api.network.zones.manager import NetworkTopology, ZoneManager

    mgr = ZoneManager.__new__(ZoneManager)
    from api.network.zones.models import ZoneStatus

    mgr._crud_lock = asyncio.Lock()
    mgr.zones = zones
    for zone in zones.values():
        zone.status = ZoneStatus.ACTIVE
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr._zone_jump_reconciler_task = None
    mgr._zone_jump_reconcile_pass = None
    mgr._firewall_reset_subscription = None
    order: list[str] = []

    def _record(name, result):
        async def _call(*_a, **_k):
            order.append(name)
            return result

        return AsyncMock(side_effect=_call)

    svc = MagicMock()
    svc.reconcile_forward_jumps = _record("jumps", 0)
    svc.reconcile_boot_window_permit = _record("permit", 1)
    svc.reconcile_mac_ip_pinning = _record("pins", (True, "1 lease pin(s)"))
    svc.reconcile_portscan_chain = _record("portscan", (True, "GADNET_PORTSCAN"))
    mgr._firewall_svc = svc
    return mgr, svc, order


async def test_pass_tears_down_permit_after_dispatching_the_matrix():
    mgr, svc, order = _manager_with_fake_service(zones={"trusted": MagicMock()})
    cfg = SimpleNamespace(
        network=SimpleNamespace(ZONE_JUMP_RECONCILE_INTERVAL_MINUTES=0)
    )
    bus = MagicMock()
    bus.subscribe = AsyncMock(return_value="sub-1")
    with (
        patch("api.network.zones.manager.get_config", return_value=cfg),
        patch(
            "api.infrastructure.system.system_events.get_event_bus", return_value=bus
        ),
    ):
        await mgr._start_zone_jump_reconciler()

    svc.reconcile_forward_jumps.assert_awaited_once()
    svc.reconcile_boot_window_permit.assert_awaited_once()
    assert order == ["jumps", "permit", "pins", "portscan"]


async def test_pass_keeps_permit_when_there_are_no_zones():
    mgr, svc, _order = _manager_with_fake_service(zones={})
    cfg = SimpleNamespace(
        network=SimpleNamespace(ZONE_JUMP_RECONCILE_INTERVAL_MINUTES=0)
    )
    bus = MagicMock()
    bus.subscribe = AsyncMock(return_value="sub-1")
    with (
        patch("api.network.zones.manager.get_config", return_value=cfg),
        patch(
            "api.infrastructure.system.system_events.get_event_bus", return_value=bus
        ),
    ):
        await mgr._start_zone_jump_reconciler()

    svc.reconcile_boot_window_permit.assert_not_awaited()


async def test_reset_event_triggers_an_immediate_pass():
    mgr, svc, _order = _manager_with_fake_service(zones={"trusted": MagicMock()})
    cfg = SimpleNamespace(
        network=SimpleNamespace(ZONE_JUMP_RECONCILE_INTERVAL_MINUTES=0)
    )
    bus = MagicMock()
    bus.subscribe = AsyncMock(return_value="sub-1")
    with (
        patch("api.network.zones.manager.get_config", return_value=cfg),
        patch(
            "api.infrastructure.system.system_events.get_event_bus", return_value=bus
        ),
    ):
        await mgr._start_zone_jump_reconciler()

        bus.subscribe.assert_awaited_once()
        event_type, handler = bus.subscribe.await_args.args[:2]
        assert event_type == "firewall.base.reset"
        assert mgr._firewall_reset_subscription == "sub-1"

        before = svc.reconcile_forward_jumps.await_count
        await handler(SimpleNamespace(event_type=event_type, data={}))

    assert svc.reconcile_forward_jumps.await_count == before + 1
    assert svc.reconcile_boot_window_permit.await_count == 2


async def test_reset_subscription_is_not_duplicated():
    mgr, _svc, _order = _manager_with_fake_service(zones={"trusted": MagicMock()})
    cfg = SimpleNamespace(
        network=SimpleNamespace(ZONE_JUMP_RECONCILE_INTERVAL_MINUTES=0)
    )
    bus = MagicMock()
    bus.subscribe = AsyncMock(return_value="sub-1")
    with (
        patch("api.network.zones.manager.get_config", return_value=cfg),
        patch(
            "api.infrastructure.system.system_events.get_event_bus", return_value=bus
        ),
    ):
        await mgr._start_zone_jump_reconciler()
        await mgr._start_zone_jump_reconciler()

    bus.subscribe.assert_awaited_once()


async def test_pass_replays_netmap_rules_and_pins_in_vlan_mode():
    from api.network.zones.manager import NetworkTopology

    mgr, svc, order = _manager_with_fake_service(zones={"trusted": MagicMock()})
    mgr._topology = NetworkTopology.VLAN_MANAGED
    cfg = SimpleNamespace(
        network=SimpleNamespace(ZONE_JUMP_RECONCILE_INTERVAL_MINUTES=0)
    )
    bus = MagicMock()
    bus.subscribe = AsyncMock(return_value="sub-1")
    fw = MagicMock(enabled=True)
    fw._replay_netmap_rules = AsyncMock(return_value=3)
    with (
        patch("api.network.zones.manager.get_config", return_value=cfg),
        patch(
            "api.infrastructure.system.system_events.get_event_bus", return_value=bus
        ),
        patch("api.network.firewall.firewall_manager", fw),
    ):
        await mgr._start_zone_jump_reconciler()

    assert "pins" in order
    fw._replay_netmap_rules.assert_awaited_once_with(quiet=True)
