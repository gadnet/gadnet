from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from api.network.captive_portal.server_manager import (
    HTTPServerManager,
    HTTPServerStatus,
)
from api.network.zones.services.firewall_nft import captive_dnat_rules
from api.network.zones.services.firewall_service import FirewallService

def _manager(bind_after: float | None, ready_wait: float = 0.6) -> HTTPServerManager:
    mgr = HTTPServerManager()
    mgr._READY_WAIT_SECONDS = ready_wait

    async def fake_run_server():
        server = SimpleNamespace(started=False, should_exit=False, force_exit=False)
        mgr._server = server
        if bind_after is None:
            return
        await asyncio.sleep(bind_after)
        server.started = True
        while not server.should_exit:
            await asyncio.sleep(0.05)

    mgr._run_server = fake_run_server
    return mgr


@pytest.mark.asyncio
async def test_slow_bind_is_left_running_and_flips_to_running():
    mgr = _manager(bind_after=1.2)

    assert await mgr.start() is False
    assert mgr.status == HTTPServerStatus.STARTING
    assert mgr._task is not None and not mgr._task.done()

    await asyncio.wait_for(mgr._watch_task, timeout=3)
    assert mgr.status == HTTPServerStatus.RUNNING
    assert mgr.is_running

    assert await mgr.stop() is True


@pytest.mark.asyncio
async def test_server_that_ends_before_binding_fails_fast():
    mgr = _manager(bind_after=None, ready_wait=30)

    started = asyncio.get_running_loop().time()
    assert await mgr.start() is False
    assert asyncio.get_running_loop().time() - started < 3
    assert mgr.status == HTTPServerStatus.ERROR


@pytest.mark.asyncio
async def test_prompt_bind_is_running_at_once():
    mgr = _manager(bind_after=0.1)

    assert await mgr.start() is True
    assert mgr.status == HTTPServerStatus.RUNNING
    assert await mgr.stop() is True


@pytest.mark.asyncio
async def test_concurrent_pin_reconciles_do_not_overlap():
    svc = FirewallService(zones_dict={"isolation": MagicMock(bridge_name="br-lan")})
    events: list[str] = []

    async def fake_unlocked(extra_pins=None, *, dhcp_lease=None):
        events.append("enter")
        await asyncio.sleep(0.05)
        events.append("exit")
        return (True, "0 lease pin(s)")

    with patch.object(svc, "_reconcile_mac_ip_pinning_unlocked", fake_unlocked):
        results = await asyncio.gather(
            svc.reconcile_mac_ip_pinning(),
            svc.reconcile_mac_ip_pinning(),
            svc.reconcile_mac_ip_pinning(),
        )

    assert all(ok for ok, _ in results)
    assert events == ["enter", "exit"] * 3


_ISOLATION_V6 = "fd2f:386d:9bb4:a::/64"


def _redirects(subnet_v6: str | None, *, flat_mode: bool) -> list[str]:
    zone = SimpleNamespace(
        zone_id="isolation",
        zone_name="isolation",
        bridge_name="br-lan" if flat_mode else "br-isolation",
        subnet="192.168.1.0/24" if flat_mode else "192.168.40.0/24",
        subnet_v6=subnet_v6,
        internet_access=False,
        dhcp_range_start="192.168.1.200",
        dhcp_range_end="192.168.1.220",
    )
    rules = captive_dnat_rules(
        [zone],
        flat_mode=flat_mode,
        router_ip="192.168.1.1",
        http_port=8081,
        https_port=8443,
        gateways_v6={"isolation": "fe80::1"},
    )
    return [r for r in rules if "[fe80::1]" in r]


def test_flat_mode_v6_redirect_is_scoped_to_the_zone_subnet():
    rules = _redirects(_ISOLATION_V6, flat_mode=True)
    assert len(rules) == 3
    assert all(f"ip6 saddr {_ISOLATION_V6} " in r for r in rules)


def test_flat_mode_without_subnet_v6_installs_nothing():
    assert _redirects(None, flat_mode=True) == []


def test_vlan_mode_keeps_the_bridge_as_the_scope():
    rules = _redirects(_ISOLATION_V6, flat_mode=False)
    assert len(rules) == 3
    assert all('iifname "br-isolation"' in r for r in rules)
