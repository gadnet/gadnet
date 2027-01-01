from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth.dependencies import require_admin, verify_csrf_token_state_changing
from api.network.reachability import (
    DeviceReachabilityResponse,
    MacRule,
    PeerInfo,
    ReachabilityContext,
    ZonePolicy,
    compute_device_reachability,
    evaluate_path,
    mac_rules_from_firewall_rules,
    pinhole_grants_from_argv,
    zone_forward_verdict,
)
from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkMapService,
    TrafficDirection,
    network_map_router,
)
from api.network.zones.manager import DEFAULT_ZONE_INTER_ACCESS

INTERNET = {
    "admin": True,
    "trusted": True,
    "guest": True,
    "iot": True,
    "isolation": False,
}


def _zones() -> dict[str, ZonePolicy]:
    return {
        zid: ZonePolicy(
            zone_id=zid, internet_access=INTERNET[zid], inter_zone_access=dict(m)
        )
        for zid, m in DEFAULT_ZONE_INTER_ACCESS.items()
    }


LAPTOP = PeerInfo("AA:00:00:00:00:01", "Laptop", "192.168.1.20", "trusted", "trusted")
PHONE = PeerInfo("AA:00:00:00:00:02", "Phone", "192.168.1.21", "trusted", "trusted")
BULB = PeerInfo("AA:00:00:00:00:03", "Bulb", "192.168.1.60", "iot", "iot")
TV = PeerInfo("AA:00:00:00:00:04", "TV", "192.168.1.61", "iot", "iot")
VISITOR = PeerInfo("AA:00:00:00:00:05", "Visitor", "192.168.1.100", "guest", "guest")
ADMIN = PeerInfo("AA:00:00:00:00:06", "Admin phone", "192.168.1.10", "admin", "admin")
STRANGER = PeerInfo(
    "AA:00:00:00:00:07", "Unknown", "192.168.1.160", "isolation", "isolation"
)
STRANGER2 = PeerInfo(
    "AA:00:00:00:00:08", "Unknown 2", "192.168.1.161", "isolation", "isolation"
)
PRINTER = PeerInfo("AA:00:00:00:00:09", "Printer", "192.168.1.62", "iot", "iot")
ROUTER = PeerInfo(
    "AA:00:00:00:00:FF", "GADNET", "192.168.1.1", "infrastructure", None, True
)

ALL = [LAPTOP, PHONE, BULB, TV, VISITOR, ADMIN, STRANGER, STRANGER2, PRINTER, ROUTER]


def _ctx(**kwargs) -> ReachabilityContext:
    base = {
        "enforced": True,
        "zones": _zones(),
        "peers": {p.mac: p for p in ALL},
        "isolated": frozenset({STRANGER.mac, STRANGER2.mac}),
    }
    base.update(kwargs)
    return ReachabilityContext(**base)


def _names(paths) -> set[str]:
    return {p.name for p in paths}


def _rule(**overrides) -> ConnectionRule:
    data = {
        "rule_id": "r1",
        "from_device": LAPTOP.mac,
        "to_device": BULB.mac,
        "rule_type": ConnectionType.ALLOW_COMMUNICATION,
        "ports": [8080],
        "direction": TrafficDirection.FROM_TO,
        "created_by": "admin",
        "created_at": datetime.now(UTC),
    }
    data.update(overrides)
    return ConnectionRule(**data)


ADDRESSES = {p.mac: [p.ip] for p in ALL if p.ip}


def _planned(rule: ConnectionRule, addresses=None):
    service = NetworkMapService.__new__(NetworkMapService)
    fw = service.plan_connection_firewall_rules(
        rule, ADDRESSES if addresses is None else addresses, warn=False
    )
    return _as_mac_rules(rule, fw)


def _legacy_lines(rule: ConnectionRule):
    from api.network.firewall import FirewallAction, FirewallChain, FirewallRule

    action = (
        FirewallAction.DROP
        if rule.rule_type == ConnectionType.BLOCK_COMMUNICATION
        else FirewallAction.ACCEPT
    )
    fw = [
        FirewallRule(
            rule_id=f"netmap_{rule.rule_id}_tcp_{port}_from_to",
            chain=FirewallChain.FORWARD,
            action=action,
            source_mac=rule.from_device,
            protocol="tcp",
            dest_port=str(port),
            created_at=datetime.now(UTC),
            created_by="admin",
        )
        for port in rule.ports
    ]
    return _as_mac_rules(rule, fw)


def _as_mac_rules(rule: ConnectionRule, fw):
    return mac_rules_from_firewall_rules(
        fw,
        rule_id=rule.rule_id,
        intended={
            rule.from_device.upper(): rule.to_device,
            rule.to_device.upper(): rule.from_device,
        },
    )


class TestZoneMatrix:
    def test_isolation_zone_reaches_nothing(self):
        report = compute_device_reachability(STRANGER.mac, _ctx())
        assert report.outbound == []
        assert report.inbound == []
        assert report.internet.allowed is False

    def test_isolation_zone_peers_cannot_talk_even_when_not_mac_isolated(self):
        report = compute_device_reachability(STRANGER.mac, _ctx(isolated=frozenset()))
        assert STRANGER2.name not in _names(report.outbound)
        ok, reason = zone_forward_verdict("isolation", "isolation", _zones())
        assert not ok and reason.code == "isolation_zone_peers"

    def test_iot_reaches_internet_and_its_own_zone_only(self):
        report = compute_device_reachability(BULB.mac, _ctx())
        assert report.internet.allowed is True
        assert _names(report.outbound) == {"TV", "Printer"}
        assert all(r.code == "same_zone" for p in report.outbound for r in p.reasons)

    def test_iot_alone_in_zone_reaches_only_the_internet(self):
        ctx = _ctx(peers={p.mac: p for p in (BULB, LAPTOP, VISITOR, ADMIN, ROUTER)})
        report = compute_device_reachability(BULB.mac, ctx)
        assert report.outbound == []
        assert report.internet.allowed is True

    def test_trusted_reaches_iot_and_guest_but_not_admin(self):
        report = compute_device_reachability(LAPTOP.mac, _ctx())
        names = _names(report.outbound)
        assert {"Phone", "Bulb", "TV", "Printer", "Visitor"} <= names
        assert "Admin phone" not in names
        assert "Unknown" not in names
        bulb = next(p for p in report.outbound if p.name == "Bulb")
        assert bulb.access == "full"
        assert bulb.reasons[0].code == "zone_matrix_allows"

    def test_iot_cannot_open_connections_back_into_trusted(self):
        report = compute_device_reachability(LAPTOP.mac, _ctx())
        assert "Bulb" not in _names(report.inbound)
        assert "Phone" in _names(report.inbound)

    def test_admin_reaches_every_zone_except_isolated_macs(self):
        report = compute_device_reachability(ADMIN.mac, _ctx())
        assert _names(report.outbound) == {
            "Laptop",
            "Phone",
            "Bulb",
            "TV",
            "Visitor",
            "Printer",
        }
        no_iso = compute_device_reachability(ADMIN.mac, _ctx(isolated=frozenset()))
        assert "Unknown" in _names(no_iso.outbound)

    def test_infrastructure_nodes_are_not_peers(self):
        report = compute_device_reachability(LAPTOP.mac, _ctx())
        assert "GADNET" not in _names(report.outbound)
        assert report.peers_considered == len(ALL) - 2

    def test_firewall_zone_follows_address_not_record(self):
        moved = PeerInfo(BULB.mac, "Bulb", "192.168.1.25", "iot", "trusted")
        ctx = _ctx(peers={p.mac: p for p in (moved, LAPTOP, ADMIN)})
        report = compute_device_reachability(BULB.mac, ctx)
        assert report.enforced_zone == "trusted"
        assert "zone_pending" in report.notes
        assert "Laptop" in _names(report.outbound)

    def test_setup_mode_reaches_everything(self):
        report = compute_device_reachability(STRANGER.mac, _ctx(enforced=False))
        assert report.stage == "setup"
        assert len(report.outbound) == len(ALL) - 2
        assert all(p.reasons[0].code == "setup_mode" for p in report.outbound)


class TestConnectionRules:
    def test_allow_rule_opens_one_port_to_its_peer(self):
        ctx = _ctx(rules=_planned(_rule(from_device=BULB.mac, to_device=LAPTOP.mac)))
        report = compute_device_reachability(BULB.mac, ctx)
        laptop = next(p for p in report.outbound if p.name == "Laptop")
        assert laptop.access == "limited"
        assert laptop.allowed_ports == ["tcp/8080"]
        assert laptop.reasons[0].code == "connection_rule_allows"
        assert laptop.reasons[0].rule_id == "r1"

    def test_allow_rule_opens_the_port_to_its_peer_only(self):
        ctx = _ctx(rules=_planned(_rule(from_device=BULB.mac, to_device=LAPTOP.mac)))
        report = compute_device_reachability(BULB.mac, ctx)
        assert _names(report.outbound) == {"Laptop", "TV", "Printer"}
        codes = {r.code for p in report.outbound for r in p.reasons}
        assert "connection_rule_allows_unscoped" not in codes
        assert "unscoped_rules_present" not in report.notes

    def test_legacy_unscoped_line_is_still_reported_until_rescoped(self):
        rule = _rule(from_device=BULB.mac, to_device=LAPTOP.mac)
        report = compute_device_reachability(BULB.mac, _ctx(rules=_legacy_lines(rule)))
        visitor = next(p for p in report.outbound if p.name == "Visitor")
        assert visitor.access == "limited"
        assert visitor.reasons[0].code == "connection_rule_allows_unscoped"
        assert visitor.reasons[0].intended_peer == LAPTOP.mac
        assert "unscoped_rules_present" in report.notes

    def test_unknown_peer_address_installs_nothing_and_says_so(self):
        rule = _rule(from_device=BULB.mac, to_device=LAPTOP.mac)
        rules = _planned(rule, addresses={BULB.mac: [BULB.ip]})
        assert rules == []
        ctx = _ctx(rules=rules, unresolved_rule_devices={BULB.mac, LAPTOP.mac})
        report = compute_device_reachability(BULB.mac, ctx)
        assert "Laptop" not in _names(report.outbound)
        assert "connection_rule_peer_unresolved" in report.notes

    def test_scoped_block_leaves_other_peers_and_the_internet_alone(self):
        rule = _rule(rule_type=ConnectionType.BLOCK_COMMUNICATION, ports=[22])
        report = compute_device_reachability(LAPTOP.mac, _ctx(rules=_planned(rule)))
        tv = next(p for p in report.outbound if p.name == "TV")
        assert tv.access == "full"
        assert not any(
            r.code == "connection_rule_blocks" for r in report.internet.reasons
        )

    def test_legacy_block_still_closes_the_port_everywhere(self):
        rule = _rule(rule_type=ConnectionType.BLOCK_COMMUNICATION, ports=[22])
        report = compute_device_reachability(
            LAPTOP.mac, _ctx(rules=_legacy_lines(rule))
        )
        tv = next(p for p in report.outbound if p.name == "TV")
        assert tv.blocked_ports == ["tcp/22"]
        assert any(r.code == "connection_rule_blocks" for r in report.internet.reasons)

    def test_bidirectional_allow_only_opens_the_from_side(self):
        rule = _rule(
            from_device=BULB.mac,
            to_device=LAPTOP.mac,
            direction=TrafficDirection.BIDIRECTIONAL,
        )
        report = compute_device_reachability(LAPTOP.mac, _ctx(rules=_planned(rule)))
        assert "Bulb" in _names(report.inbound)
        assert "Bulb" in _names(report.outbound)

    def test_block_rule_limits_an_open_path(self):
        rule = _rule(rule_type=ConnectionType.BLOCK_COMMUNICATION, ports=[22])
        report = compute_device_reachability(LAPTOP.mac, _ctx(rules=_planned(rule)))
        bulb = next(p for p in report.outbound if p.name == "Bulb")
        assert bulb.access == "limited"
        assert bulb.blocked_ports == ["tcp/22"]
        assert any(r.code == "connection_rule_blocks" for r in bulb.reasons)

    def test_log_only_changes_nothing(self):
        rule = _rule(
            from_device=BULB.mac,
            to_device=LAPTOP.mac,
            rule_type=ConnectionType.LOG_ONLY,
        )
        report = compute_device_reachability(BULB.mac, _ctx(rules=_planned(rule)))
        assert "Laptop" not in _names(report.outbound)

    def test_isolation_wins_over_an_allow_rule(self):
        rule = _rule(from_device=STRANGER.mac, to_device=LAPTOP.mac)
        report = compute_device_reachability(STRANGER.mac, _ctx(rules=_planned(rule)))
        assert report.outbound == []


class TestPinholes:
    def test_printer_pinhole_opens_consumer_to_printer_only(self):
        from types import SimpleNamespace

        from api.network.printing.firewall_extension import _emit_pinhole_rules_v4

        argv = _emit_pinhole_rules_v4(
            mode="privacy",
            targets=[SimpleNamespace(device_mac=PRINTER.mac, current_ip=PRINTER.ip)],
            consumers=[SimpleNamespace(device_mac=VISITOR.mac)],
            pinhole_ports=["631"],
        )
        ctx = _ctx(pinholes=pinhole_grants_from_argv(argv, "printer"))
        report = compute_device_reachability(VISITOR.mac, ctx)
        printer = next(p for p in report.outbound if p.name == "Printer")
        assert printer.access == "limited"
        assert printer.allowed_ports == ["tcp/631"]
        assert printer.reasons[0].code == "printer_pinhole"
        assert _names(report.outbound) == {"Printer"}

    def test_return_rule_is_not_a_grant(self):
        argv = [
            ["-s", PRINTER.ip, "-m", "mac", "--mac-source", PRINTER.mac, "-m",
             "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
            ["-j", "RETURN"],
        ]  # fmt: skip
        assert pinhole_grants_from_argv(argv, "printer") == []


def test_evaluate_path_without_address_is_none():
    offline = PeerInfo("AA:00:00:00:00:10", "Offline", None, "trusted", None)
    assert evaluate_path(LAPTOP, offline, _ctx()).access == "none"


class TestEndpoint:
    @pytest.fixture
    def client(self):
        app = FastAPI()
        app.include_router(network_map_router)
        app.dependency_overrides[require_admin] = lambda: object()
        app.dependency_overrides[verify_csrf_token_state_changing] = lambda: None
        return TestClient(app)

    def test_route_declares_response_model(self):
        route = next(
            r
            for r in network_map_router.routes
            if getattr(r, "path", "").endswith("/reachability/{mac_address}")
        )
        assert route.response_model is DeviceReachabilityResponse

    def test_returns_both_directions(self, client):
        with patch(
            "api.network.reachability.build_reachability_context",
            AsyncMock(return_value=_ctx()),
        ):
            resp = client.get(
                f"/admin/api/network-map/reachability/{LAPTOP.mac.lower()}"
            )
        assert resp.status_code == 200
        body = resp.json()
        assert body["enforced_zone"] == "trusted"
        assert {p["name"] for p in body["outbound"]} >= {"Bulb", "Visitor"}
        assert "Phone" in {p["name"] for p in body["inbound"]}
        assert body["internet"]["allowed"] is True

    @pytest.mark.parametrize(
        "status", ["matches", "mismatch", "unknown", "unsupported"]
    )
    def test_live_evidence_is_separate_from_policy_verdict(self, client, status):
        from api.network.firewall_verification import FirewallStructureCheck

        with (
            patch(
                "api.network.reachability.build_reachability_context",
                AsyncMock(return_value=_ctx()),
            ),
            patch(
                "api.network.firewall_verification.check_forward_structure",
                AsyncMock(return_value=FirewallStructureCheck(status=status)),
            ),
        ):
            response = client.get(f"/admin/api/network-map/reachability/{LAPTOP.mac}")
        assert response.status_code == 200
        report = response.json()
        assert report["firewall_structure"]["status"] == status
        assert report["firewall_structure"]["scope"] == "forward_dispatch_only"
        assert f"firewall_structure_{status}" in report["notes"]
        assert report["internet"]["allowed"] is True

    def test_unknown_device_is_404(self, client):
        with patch(
            "api.network.reachability.build_reachability_context",
            AsyncMock(return_value=_ctx()),
        ):
            resp = client.get("/admin/api/network-map/reachability/aa:bb:cc:dd:ee:ff")
        assert resp.status_code == 404

    @pytest.mark.parametrize("status", ["present", "mismatch", "unknown"])
    def test_connection_record_evidence_reaches_panel(self, client, status):
        from api.network.firewall_verification import (
            ConnectionRuleRecordCheck,
            FirewallStructureCheck,
        )

        with (
            patch(
                "api.network.reachability.build_reachability_context",
                AsyncMock(return_value=_ctx()),
            ),
            patch(
                "api.network.firewall_verification.check_forward_structure",
                AsyncMock(
                    return_value=FirewallStructureCheck(
                        status="matches",
                        connection_rules=ConnectionRuleRecordCheck(
                            status=status, condition_status="mismatch"
                        ),
                    )
                ),
            ) as check,
        ):
            response = client.get(f"/admin/api/network-map/reachability/{LAPTOP.mac}")
        assert response.status_code == 200
        report = response.json()
        assert report["firewall_structure"]["connection_rules"]["status"] == status
        assert f"firewall_records_{status}" in report["notes"]
        assert "firewall_conditions_mismatch" in report["notes"]
        check.assert_awaited_once_with(enforced=True, device_mac=LAPTOP.mac.lower())

    def test_malformed_mac_is_rejected(self, client):
        resp = client.get("/admin/api/network-map/reachability/not-a-mac")
        assert resp.status_code in (400, 422)

    def test_dhcp_dns_evidence_is_independent_from_policy(self, client):
        from api.network.dhcp_verification import DHCPDNSCheck

        with (
            patch(
                "api.network.reachability.build_reachability_context",
                AsyncMock(return_value=_ctx()),
            ),
            patch(
                "api.network.dhcp_verification.check_device_dhcp_dns",
                AsyncMock(
                    return_value=DHCPDNSCheck(
                        host_entry="present",
                        lease="outside_zone",
                        local_dns="unavailable",
                    )
                ),
            ) as check,
        ):
            response = client.get(f"/admin/api/network-map/reachability/{LAPTOP.mac}")
        assert response.status_code == 200
        report = response.json()
        assert report["internet"]["allowed"] is True
        assert report["dhcp_dns"]["lease"] == "outside_zone"
        assert {
            "dhcp_host_entry_present",
            "dhcp_lease_outside_zone",
            "local_dns_unavailable",
        } <= set(report["notes"])
        check.assert_awaited_once_with(LAPTOP.mac.lower(), "trusted", enforced=True)

    @pytest.mark.parametrize("status", ["matches", "mismatch", "unknown"])
    def test_owner_order_evidence_reaches_panel(self, client, status):
        from api.network.firewall_verification import FirewallStructureCheck

        with (
            patch(
                "api.network.reachability.build_reachability_context",
                AsyncMock(return_value=_ctx()),
            ),
            patch(
                "api.network.firewall_verification.check_forward_structure",
                AsyncMock(
                    return_value=FirewallStructureCheck(
                        status="matches", owner_dispatch_status=status
                    )
                ),
            ),
        ):
            response = client.get(f"/admin/api/network-map/reachability/{LAPTOP.mac}")
        assert response.status_code == 200
        assert response.json()["firewall_structure"]["owner_dispatch_status"] == status
        assert f"firewall_owner_order_{status}" in response.json()["notes"]


class TestGatherRules:

    @pytest.mark.asyncio
    async def test_scoped_rows_replay_recorded_addresses_legacy_rows_their_records(
        self,
    ):
        from types import SimpleNamespace

        from api.network.reachability import _gather_rules

        scoped = _rule(rule_id="scoped", from_device=BULB.mac, to_device=LAPTOP.mac)
        scoped.scoped = True
        scoped.scoped_addresses = {BULB.mac: [BULB.ip], LAPTOP.mac: [LAPTOP.ip]}

        unresolved = _rule(rule_id="pending", from_device=TV.mac, to_device=PHONE.mac)
        unresolved.scoped = True
        unresolved.scoped_addresses = {TV.mac: [TV.ip], PHONE.mac: []}
        unresolved.unresolved_peers = [PHONE.mac]

        legacy = _rule(rule_id="legacy", from_device=VISITOR.mac, to_device=BULB.mac)
        legacy_line = _legacy_lines(legacy)[0]
        legacy.firewall_rule_ids = ["netmap_legacy_tcp_8080_from_to"]
        record = {
            "rule_id": "netmap_legacy_tcp_8080_from_to",
            "chain": "FORWARD",
            "action": "ACCEPT",
            "source_mac": VISITOR.mac,
            "protocol": "tcp",
            "dest_port": "8080",
            "created_at": datetime.now(UTC).isoformat(),
            "created_by": "admin",
        }
        service = SimpleNamespace(
            get_active_connection_rules=AsyncMock(
                return_value=[scoped, unresolved, legacy]
            ),
            plan_connection_firewall_rules=NetworkMapService.__new__(
                NetworkMapService
            ).plan_connection_firewall_rules,
        )
        with (
            patch("api.network.ui.network_map.network_map_service", service),
            patch("api.core.database.db.get", AsyncMock(return_value=record)),
        ):
            rules, unresolved_macs = await _gather_rules(set())

        by_id = {r.rule_id: r for r in rules}
        assert by_id["scoped"].dest_ip == LAPTOP.ip
        assert "pending" not in by_id
        assert by_id["legacy"].dest_ip is None
        assert by_id["legacy"].source_mac == legacy_line.source_mac
        assert unresolved_macs == {TV.mac, PHONE.mac}


class TestPinholeReplayInputs:

    @pytest.mark.asyncio
    async def test_replay_uses_emitted_addresses_and_discovery_flag(self):
        from types import SimpleNamespace

        from api.network.cameras.firewall_extension import WS_DISCOVERY_GROUP_V4
        from api.network.pinhole_targets import PinholeTargetTracker
        from api.network.reachability import _gather_pinholes

        printer = SimpleNamespace(device_mac=PRINTER.mac, current_ip=PRINTER.ip)
        tracker = PinholeTargetTracker()
        tracker.record([printer])
        seen: dict = {}

        async def collect_printers(*, extra_pins=None):
            seen["printer"] = extra_pins
            return [printer], [SimpleNamespace(device_mac=VISITOR.mac)]

        async def collect_cameras(*, extra_pins=None):
            seen["camera"] = extra_pins
            return [], [SimpleNamespace(device_mac=LAPTOP.mac)]

        printer_mgr = SimpleNamespace(
            current_mode=lambda: "privacy",
            _collect_printer_devices=collect_printers,
            emitted_target_pins=tracker.emitted_pins,
        )
        camera_mgr = SimpleNamespace(
            current_mode=lambda: "discover",
            collect_devices=collect_cameras,
            emitted_target_pins=list,
        )
        zm = SimpleNamespace(
            _print_mode_manager=printer_mgr, _camera_mode_manager=camera_mgr
        )

        with (
            patch(
                "api.network.cameras.firewall_extension.recorder_discovery_from_config",
                return_value=True,
            ),
            patch(
                "api.network.printing.firewall_extension.pinhole_ports_from_config",
                return_value=["631"],
            ),
            patch(
                "api.network.cameras.firewall_extension.pinhole_ports_from_config",
                return_value=["554"],
            ),
        ):
            notes: set[str] = set()
            grants = await _gather_pinholes(zm, notes)

        assert notes == set()
        assert seen["printer"] == [(PRINTER.mac.lower(), PRINTER.ip, None)]
        assert seen["camera"] == []
        kinds = {(g.kind, g.dest_ip) for g in grants}
        assert ("printer", PRINTER.ip) in kinds
        assert ("camera", WS_DISCOVERY_GROUP_V4) in kinds


def test_browser_only_source_reaches_no_lan_peer():
    from api.network.reachability import evaluate_internet

    ctx = _ctx(browser_only=frozenset({PHONE.mac.lower()}))
    path = evaluate_path(PHONE, LAPTOP, ctx)
    assert path.access == "none"
    assert [r.code for r in path.reasons] == ["browser_only_source"]
    internet = evaluate_internet(PHONE, ctx)
    assert internet.allowed is False
    assert [r.code for r in internet.reasons] == ["browser_only_source"]


def test_browser_only_target_cannot_answer():
    ctx = _ctx(browser_only=frozenset({PHONE.mac}))
    path = evaluate_path(LAPTOP, PHONE, ctx)
    assert path.access == "none"
    assert [r.code for r in path.reasons] == ["browser_only_target"]


def test_browser_only_outranks_a_connection_rule():
    rules = _planned(_rule())
    assert evaluate_path(LAPTOP, BULB, _ctx(rules=rules)).access != "none"
    ctx = _ctx(rules=rules, browser_only=frozenset({LAPTOP.mac}))
    assert evaluate_path(LAPTOP, BULB, ctx).access == "none"


def test_browser_only_honors_installed_scoped_allow_without_opening_reverse():
    rules = [
        MacRule(
            LAPTOP.mac,
            "accept",
            "tcp",
            "445",
            "explicit",
            PHONE.mac,
            PHONE.ip,
            LAPTOP.ip,
            True,
        )
    ]
    ctx = _ctx(rules=rules, browser_only=frozenset({PHONE.mac}))
    forward = evaluate_path(LAPTOP, PHONE, ctx)
    assert forward.access == "limited"
    assert forward.allowed_ports == ["tcp/445"]
    assert evaluate_path(PHONE, LAPTOP, ctx).access == "none"
    assert (
        evaluate_path(
            LAPTOP, BULB, _ctx(rules=rules, browser_only=frozenset({BULB.mac}))
        ).access
        == "none"
    )


def test_unflagged_devices_are_unaffected():
    ctx = _ctx(browser_only=frozenset({PHONE.mac}))
    expected = evaluate_path(LAPTOP, TV, _ctx()).access
    assert evaluate_path(LAPTOP, TV, ctx).access == expected
