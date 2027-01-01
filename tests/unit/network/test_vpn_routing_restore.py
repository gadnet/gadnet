import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.packet_router import PacketRouter, PolicyRule, Route, RouteType
from api.network.routing import vpn_restore


@pytest.fixture
def saved_policy(monkeypatch):
    router = PacketRouter()
    saved = {
        "routes:vpn:default": Route(
            "default",
            table="vpn",
            interface="wg-test",
            description="VPN egress via wg-test",
        ).to_dict(),
        "routes:vpn:0.0.0.0/0": json.dumps(
            Route(
                "0.0.0.0/0",
                table="vpn",
                route_type=RouteType.PROHIBIT,
                metric=9999,
                description="VPN kill-switch fallback for vpn",
            ).to_dict()
        ),
        "policy_rules:vpn_ks_vpn": PolicyRule(
            "vpn_ks_vpn",
            1100,
            "vpn",
            source="192.0.2.0/24",
            fwmark="0x9/0xf",
            description="VPN kill-switch policy rule for wg-test",
        ).to_dict(),
    }
    mutations = []
    kernel = {"routes": [], "rules": [], "links": []}

    async def apply_route(route):
        mutations.append(route.route_type)
        if route.route_type == RouteType.PROHIBIT:
            kernel["routes"] = [
                {"type": "8", "dst": "default", "metric": 9999, "table": "104"}
            ]
        else:
            kernel["routes"].append(
                {"dst": "default", "dev": route.interface, "metric": route.metric}
            )

    async def apply_policy(_):
        mutations.append("rule")
        kernel["rules"] = [
            {
                "priority": 1100,
                "src": "192.0.2.0",
                "srclen": 24,
                "fwmark": "0x9",
                "fwmask": "0xf",
                "table": "104",
            }
        ]

    async def read_ip(*args):
        if "route" in args:
            return kernel["routes"]
        if "rule" in args:
            return kernel["rules"]
        return kernel["links"]

    def read_saved(keys):
        return [saved.get(key) for key in keys]

    monkeypatch.setattr(vpn_restore, "get_packet_router", lambda: router)
    monkeypatch.setattr(
        vpn_restore,
        "get_db",
        lambda: SimpleNamespace(mget_primary=AsyncMock(side_effect=read_saved)),
    )
    monkeypatch.setattr(vpn_restore, "_read_ip", read_ip)
    monkeypatch.setattr(router, "_apply_route", apply_route)
    monkeypatch.setattr(router, "_apply_policy_rule", apply_policy)
    return router, saved, mutations, kernel


async def test_prohibit_precedes_rule_and_replay_does_not_duplicate_rule(saved_policy):
    router, _, mutations, kernel = saved_policy
    outcome = await vpn_restore.restore_vpn_blocking_policy()
    assert (outcome.verified, outcome.failed) == (1, 0)
    assert await vpn_restore.restore_vpn_egress_routes(outcome.egress_routes) == 1
    assert mutations == [RouteType.PROHIBIT, "rule"]
    assert router.policy_rules["vpn_ks_vpn"].source == "192.0.2.0/24"

    outcome = await vpn_restore.restore_vpn_blocking_policy()
    kernel["links"] = [
        {"ifname": "wg-test", "flags": ["UP"], "linkinfo": {"info_kind": "wireguard"}}
    ]
    assert await vpn_restore.restore_vpn_egress_routes(outcome.egress_routes) == 0
    assert mutations == [RouteType.PROHIBIT, "rule", RouteType.STATIC]


async def test_restore_does_not_install_rule_without_verified_fallback(
    monkeypatch, saved_policy, caplog
):
    router, _, mutations, _ = saved_policy
    add = AsyncMock()
    monkeypatch.setattr(router, "_apply_route", add)
    outcome = await vpn_restore.restore_vpn_blocking_policy()
    assert outcome == vpn_restore.BlockingReplay(failed=1)
    add.assert_awaited_once()
    assert not mutations
    assert "Prohibit default missing from the kernel" in caplog.text


async def test_incomplete_redis_state_does_not_install_egress_or_rule(saved_policy):
    _, saved, mutations, _ = saved_policy
    saved.pop("routes:vpn:0.0.0.0/0")
    outcome = await vpn_restore.restore_vpn_blocking_policy()
    assert outcome == vpn_restore.BlockingReplay(failed=1)
    assert not mutations


async def test_existing_unrelated_default_does_not_confirm_egress(
    monkeypatch, saved_policy
):
    router, _, _, kernel = saved_policy
    outcome = await vpn_restore.restore_vpn_blocking_policy()
    kernel["links"] = [
        {"ifname": "wg-test", "flags": ["UP"], "linkinfo": {"info_kind": "wireguard"}}
    ]
    kernel["routes"].append({"dst": "default", "dev": "eth-test", "metric": 100})
    monkeypatch.setattr(router, "_apply_route", AsyncMock())
    assert await vpn_restore.restore_vpn_egress_routes(outcome.egress_routes) == 1
