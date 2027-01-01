#!/usr/bin/env python3

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from api.admin.routes.routing import (
    BlackholePrefixRequest,
    FrrConfigRequest,
    MultipathRouteRequest,
    NexthopModel,
    PolicyRuleRequest,
    VpnKillSwitchRequest,
    WanSqmRequest,
    configure_multipath_route,
    configure_vpn_kill_switch_route,
    create_policy_rule,
    delete_policy_rule,
    disable_wan_sqm,
    get_routing_stack_status,
    inject_frr_blackhole,
    update_frr_config,
    update_wan_sqm,
)
from api.core.exceptions import NetworkError, ValidationError
from api.network import packet_router as pr
from api.network.packet_router import (
    Nexthop,
    PacketRouter,
    PolicyRule,
    Route,
    RouteType,
)
from api.network.routing.frr_manager import (
    BgpNeighbor,
    FrrConfig,
    FrrRoutingManager,
    OspfAreaNetwork,
)
from api.network.wan_sqm import WanSqmConfig, WanSqmManager

RUN = "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
PRIV = "/opt/gadnet/scripts/security/gadnet-priv.sh"


class FakeDB:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, k: str):
        return self.store.get(k)

    async def set(self, k: str, v: str):
        self.store[k] = v

    async def delete(self, k: str):
        self.store.pop(k, None)

    async def keys(self, pattern: str):
        prefix = pattern.rstrip("*")
        return [k for k in self.store if k.startswith(prefix)]


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.fail_prefixes: list[tuple[list[str], int, bytes]] = []

    def fail_on(self, prefix: list[str], rc: int = 2, err: bytes = b"Error") -> None:
        self.fail_prefixes.append((prefix, rc, err))

    async def __call__(self, cmd: list[str], timeout: float | None = None):
        self.calls.append(cmd)
        args = cmd[2:] if cmd[1] == PRIV else cmd[1:]
        for prefix, rc, err in self.fail_prefixes:
            if args[: len(prefix)] == prefix:
                return rc, b"", err
        return 0, b"ok\n", b""


@pytest.fixture
def fake_db(monkeypatch):
    fdb = FakeDB()
    monkeypatch.setattr(pr, "db", fdb)
    import api.network.routing.frr_manager as frr_mod
    import api.network.wan_sqm as sqm_mod

    monkeypatch.setattr(sqm_mod, "db", fdb)
    monkeypatch.setattr(frr_mod, "db", fdb)
    return fdb


@pytest.fixture
def runner(monkeypatch):
    fake = FakeRunner()
    monkeypatch.setattr(RUN, fake)
    return fake


class TestSession1PacketRouter:
    async def test_multipath_ecmp_rfc2992_and_rfc3704(self, fake_db, runner) -> None:
        router = PacketRouter()
        route = await router.add_multipath_route(
            destination="default",
            nexthops=[
                Nexthop(gateway="192.168.10.1", interface="eth0", weight=4),
                Nexthop(gateway="192.168.20.1", interface="eth1", weight=1),
            ],
            table="main",
            metric=50,
            description="Dual-WAN weighted ECMP",
        )
        assert route.route_type == RouteType.MULTIPATH
        assert len(route.nexthops) == 2
        assert [
            "doas",
            PRIV,
            "sysctl",
            "-w",
            "net.ipv4.fib_multipath_hash_policy=1",
        ] in runner.calls
        assert [
            "doas",
            PRIV,
            "sysctl",
            "-w",
            "net.ipv4.conf.eth0.rp_filter=2",
        ] in runner.calls
        assert [
            "doas",
            PRIV,
            "sysctl",
            "-w",
            "net.ipv4.conf.eth1.rp_filter=2",
        ] in runner.calls
        assert runner.calls[-1] == [
            "doas",
            PRIV,
            "ip",
            "route",
            "replace",
            "default",
            "scope",
            "global",
            "metric",
            "50",
            "nexthop",
            "via",
            "192.168.10.1",
            "dev",
            "eth0",
            "weight",
            "4",
            "nexthop",
            "via",
            "192.168.20.1",
            "dev",
            "eth1",
            "weight",
            "1",
        ]
        saved = Route.from_dict(json.loads(fake_db.store["routes:main:default"]))
        assert saved.nexthops[0].weight == 4

    async def test_multipath_rejects_duplicate_or_mixed_family_nexthops(
        self, fake_db, runner
    ) -> None:
        router = PacketRouter()
        with pytest.raises(NetworkError, match="Duplicate multipath nexthop"):
            await router.add_multipath_route(
                destination="default",
                nexthops=[
                    Nexthop(gateway="192.168.10.1", interface="eth0", weight=1),
                    Nexthop(gateway="192.168.10.1", interface="eth0", weight=2),
                ],
            )
        with pytest.raises(NetworkError, match="RFC 2991"):
            await router.add_multipath_route(
                destination="default",
                nexthops=[
                    Nexthop(gateway="192.168.10.1", interface="eth0", weight=1),
                    Nexthop(gateway="2001:db8::1", interface="eth1", weight=1),
                ],
            )

    async def test_blackhole_and_prohibit_routes(self, fake_db, runner) -> None:
        router = PacketRouter()
        bh = await router.add_route(
            destination="198.51.100.0/24",
            route_type=RouteType.BLACKHOLE,
            metric=10,
        )
        assert bh.route_type == RouteType.BLACKHOLE
        assert runner.calls[-1] == [
            "doas",
            PRIV,
            "ip",
            "route",
            "add",
            "blackhole",
            "198.51.100.0/24",
            "metric",
            "10",
        ]

    async def test_policy_rule_lifecycle(self, fake_db, runner) -> None:
        router = PacketRouter()
        rule = await router.add_policy_rule(
            PolicyRule(
                rule_id="iot_to_wan2",
                priority=1200,
                table="iot",
                source="192.168.40.0/24",
                fwmark="0x102",
            )
        )
        assert rule.rule_id == "iot_to_wan2"
        assert runner.calls[-1] == [
            "doas",
            PRIV,
            "ip",
            "rule",
            "add",
            "priority",
            "1200",
            "from",
            "192.168.40.0/24",
            "fwmark",
            "0x102",
            "lookup",
            "103",
        ]
        removed = await router.remove_policy_rule("iot_to_wan2")
        assert removed is True
        assert runner.calls[-1][2:5] == ["ip", "rule", "del"]
        assert "policy_rules:iot_to_wan2" not in fake_db.store

    async def test_vpn_kill_switch_installs_prohibit_fallback(
        self, fake_db, runner
    ) -> None:
        router = PacketRouter()
        res = await router.configure_vpn_kill_switch(
            wg_interface="wg0",
            table="vpn",
            source_subnet="192.168.30.0/24",
            priority=1150,
        )
        assert res["kill_switch_route"]["route_type"] == "prohibit"
        assert res["kill_switch_route"]["metric"] == 9999
        assert [
            "doas",
            PRIV,
            "ip",
            "route",
            "add",
            "prohibit",
            "0.0.0.0/0",
            "metric",
            "9999",
            "table",
            "104",
        ] in runner.calls


class TestSession2WanSqm:
    async def test_cake_egress_and_ingress_shaping_rfc4594_wash(
        self, fake_db, runner
    ) -> None:
        mgr = WanSqmManager()
        res = await mgr.apply(
            WanSqmConfig(
                enabled=True,
                interface="eth0",
                upload_kbps=100_000,
                download_kbps=500_000,
                diffserv="diffserv8",
                overhead_preset="pppoe-ptm",
                nat=True,
                wash=True,
                ack_filter=True,
            )
        )
        assert res["applied"] is True
        assert res["backend"] == "cake"
        assert [
            "doas",
            "/opt/gadnet/scripts/security/gadnet-priv.sh",
            "tc",
            "qdisc",
            "replace",
            "dev",
            "eth0",
            "root",
            "cake",
            "bandwidth",
            "100000kbit",
            "diffserv8",
            "dual-srchost",
            "nat",
            "wash",
            "ack-filter",
            "overhead",
            "30",
            "mpu",
            "64",
        ] in runner.calls

    async def test_cake_unavailable_falls_back_to_rfc8290_fq_codel(
        self, fake_db, runner
    ) -> None:
        runner.fail_on(
            ["tc", "qdisc", "replace", "dev", "eth0", "root", "cake"],
            rc=2,
            err=b"Error: Specified qdisc kind is unknown.",
        )
        mgr = WanSqmManager()
        res = await mgr.apply(
            WanSqmConfig(
                enabled=True,
                interface="eth0",
                upload_kbps=50_000,
                download_kbps=0,
            )
        )
        assert res["backend"] == "fq_codel"
        assert any("fq_codel" in c for c in runner.calls)


class TestSession3FrrRoutingRfcCompliance:
    def test_render_config_rfc8212_rfc7999_rfc5082_rfc5881(self) -> None:
        mgr = FrrRoutingManager()
        cfg = FrrConfig(
            enabled=True,
            router_id="192.168.1.1",
            bgp_enabled=True,
            bgp_asn=65010,
            bgp_neighbors=[
                BgpNeighbor(
                    peer_ip="10.255.0.2",
                    remote_as=65020,
                    description="Site-B-WireGuard",
                    bfd_enabled=True,
                    ttl_security_hops=1,
                    maximum_prefixes=500,
                )
            ],
            bgp_announced_prefixes=["192.168.1.0/24"],
            bgp_blackhole_prefixes=["203.0.113.0/24"],
            ospf_enabled=True,
            ospf_networks=[OspfAreaNetwork(prefix="10.255.0.0/30", area="0.0.0.0")],
            ospf_active_interfaces=["wg0"],
        )
        rendered = mgr.render_config(cfg)
        assert "bgp ebgp-requires-policy" in rendered
        assert "no bgp ebgp-requires-policy" not in rendered
        assert "neighbor 10.255.0.2 route-map RM-GADNET-EBGP-IN in" in rendered
        assert "neighbor 10.255.0.2 route-map RM-GADNET-EBGP-OUT out" in rendered
        assert "set community 65535:666 no-export" in rendered
        assert "ip route 203.0.113.0/24 blackhole tag 666" in rendered
        assert "neighbor 10.255.0.2 ttl-security hops 1" in rendered
        assert "neighbor 10.255.0.2 maximum-prefix 500" in rendered
        assert (
            FrrConfig.from_dict(cfg.to_dict()).bgp_neighbors[0].maximum_prefixes == 500
        )
        assert "minimum-ttl 254" in rendered
        assert "auto-cost reference-bandwidth 10000" in rendered
        assert "passive-interface default" in rendered
        assert "no passive-interface wg0" in rendered

    def test_rfc6793_rfc7300_rfc6286_rfc5082_validations(self) -> None:
        for bad_asn in (0, 23456, 65535, 4_294_967_295):
            with pytest.raises(ValidationError, match="RFC"):
                FrrConfig(bgp_asn=bad_asn).validate()

        for bad_rid in (
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
        ):
            with pytest.raises(ValidationError, match="RFC 6286"):
                FrrConfig(router_id=bad_rid).validate()

        with pytest.raises(ValidationError, match="RFC 5082"):
            BgpNeighbor(
                peer_ip="10.255.0.2",
                remote_as=65002,
                ebgp_multihop=2,
                ttl_security_hops=1,
            ).validate()

    def test_zero_trust_rejects_ospf_on_client_bridges(self) -> None:
        cfg = FrrConfig(
            enabled=True,
            ospf_enabled=True,
            ospf_active_interfaces=["br-iot"],
        )
        with pytest.raises(ValidationError, match="Zero Trust policy forbids"):
            cfg.validate()


class TestSession4AdminRoutingApi:
    async def test_admin_routing_endpoints_end_to_end(
        self, fake_db, runner, monkeypatch
    ) -> None:
        import api.admin.routes.routing as routing_routes

        monkeypatch.setattr(routing_routes.audit_logger, "log_event", AsyncMock())
        monkeypatch.setattr(pr, "_packet_router_instance", PacketRouter())
        admin = SimpleNamespace(username="admin", role="admin")

        pbr_resp = await create_policy_rule(
            PolicyRuleRequest(
                rule_id="guest_wan2",
                priority=1500,
                table="guest",
                source="192.168.50.0/24",
            ),
            current_user=admin,
        )
        assert pbr_resp["applied"] is True

        mp_resp = await configure_multipath_route(
            MultipathRouteRequest(
                destination="default",
                nexthops=[
                    NexthopModel(gateway="192.168.10.1", interface="eth0", weight=3),
                    NexthopModel(gateway="192.168.20.1", interface="eth1", weight=1),
                ],
            ),
            current_user=admin,
        )
        assert mp_resp["applied"] is True

        ks_resp = await configure_vpn_kill_switch_route(
            VpnKillSwitchRequest(
                wg_interface="wg0",
                table="vpn",
                source_subnet="192.168.30.0/24",
            ),
            current_user=admin,
        )
        assert ks_resp["applied"] is True

        sqm_resp = await update_wan_sqm(
            WanSqmRequest(
                enabled=True,
                interface="eth0",
                upload_kbps=80_000,
                download_kbps=0,
                diffserv="diffserv4",
                overhead_preset="ethernet",
            ),
            current_user=admin,
        )
        assert sqm_resp["backend"] == "cake"

        frr_resp = await update_frr_config(
            FrrConfigRequest(
                enabled=True,
                router_id="192.168.1.1",
                bgp_enabled=True,
                bgp_asn=65001,
            ),
            current_user=admin,
        )
        assert frr_resp["applied"] is True

        bh_resp = await inject_frr_blackhole(
            BlackholePrefixRequest(prefix="198.51.100.0/24"),
            current_user=admin,
        )
        assert "198.51.100.0/24" in bh_resp["config"]["bgp_blackhole_prefixes"]

        status_resp = await get_routing_stack_status(current_user=admin)
        assert len(status_resp["policy_rules"]) >= 2
        assert status_resp["wan_sqm"]["active_backend"] == "cake"
        assert status_resp["frr"]["config"]["bgp_asn"] == 65001

        del_resp = await delete_policy_rule("guest_wan2", current_user=admin)
        assert del_resp["removed"] is True
        with pytest.raises(HTTPException) as exc_info:
            await delete_policy_rule("nonexistent_rule", current_user=admin)
        assert exc_info.value.status_code == 404

        off_resp = await disable_wan_sqm(current_user=admin)
        assert off_resp["disabled"] is True
