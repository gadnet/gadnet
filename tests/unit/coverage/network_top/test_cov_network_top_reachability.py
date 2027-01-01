from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network import reachability as r
from api.network.reachability import (
    MacRule,
    PeerInfo,
    PinholeGrant,
    ReachabilityContext,
    ZonePolicy,
)

A = "AA:AA:AA:AA:AA:01"
B = "BB:BB:BB:BB:BB:02"
C = "CC:CC:CC:CC:CC:03"


def _zones():
    return {
        "trusted": ZonePolicy("trusted", True, {"iot": True, "guest": False}),
        "guest": ZonePolicy("guest", False, {}),
        "iot": ZonePolicy("iot", True, {}),
        "isolation": ZonePolicy("isolation", False, {}),
    }


def _peer(mac, zone, ip="192.168.1.10", name=None, **kw):
    return PeerInfo(
        mac=mac,
        name=name or mac[-2:],
        ip=ip,
        recorded_zone=kw.pop("recorded", zone),
        enforced_zone=zone,
        **kw,
    )


def _ctx(**kw):
    base = {"enforced": True, "zones": _zones(), "peers": {}}
    base.update(kw)
    return ReachabilityContext(**base)


class TestZoneVerdict:
    def test_matrix(self):
        z = _zones()
        assert r.zone_forward_verdict(None, "iot", z)[1].code == "unzoned_source"
        assert r.zone_forward_verdict("trusted", "x", z)[1].code == "unzoned_target"
        assert r.zone_forward_verdict("trusted", "trusted", z)[0] is True
        ok, reason = r.zone_forward_verdict("isolation", "isolation", z)
        assert (ok, reason.code) == (False, "isolation_zone_peers")
        assert r.zone_forward_verdict("trusted", "iot", z)[1].code == (
            "zone_matrix_allows"
        )
        assert r.zone_forward_verdict("trusted", "guest", z)[1].code == (
            "zone_matrix_denies"
        )
        assert r.zone_forward_verdict("iot", "trusted", z)[1].code == (
            "zone_matrix_undeclared"
        )

    def test_helpers(self):
        assert r.port_label("TCP", None) == "tcp/*"
        assert r._covered("tcp/80", {"tcp/*"}) is True
        assert r._covered("udp/53", {"tcp/*"}) is False


class TestEvaluatePath:
    def test_setup_and_gates(self):
        a, b = _peer(A, "trusted"), _peer(B, "iot", "192.168.1.11")
        assert r.evaluate_path(a, b, _ctx(enforced=False)).access == "full"
        codes = [
            r.evaluate_path(a, b, _ctx(isolated={A})).reasons[0].code,
            r.evaluate_path(a, b, _ctx(isolated={B})).reasons[0].code,
            r.evaluate_path(a, b, _ctx(browser_only={A})).reasons[0].code,
            r.evaluate_path(a, b, _ctx(browser_only={B})).reasons[0].code,
            r.evaluate_path(a, _peer(B, "iot", None), _ctx()).reasons[0].code,
        ]
        assert codes == [
            "isolated_source",
            "isolated_target",
            "browser_only_source",
            "browser_only_target",
            "no_address",
        ]

    def test_allowed_zone_with_blocks(self):
        a, b = _peer(A, "trusted"), _peer(B, "iot", "192.168.1.11")
        rules = [
            MacRule(A, "drop", "tcp", "22", "r1", B, dest_ip="192.168.1.11"),
            MacRule(A, "drop", "udp", None, "r1", B, dest_ip="192.168.1.99"),
        ]
        path = r.evaluate_path(a, b, _ctx(rules=rules))
        assert path.access == "limited"
        assert path.blocked_ports == ["tcp/22"]
        assert [x.code for x in path.reasons] == [
            "zone_matrix_allows",
            "connection_rule_blocks",
        ]
        assert r.evaluate_path(a, b, _ctx()).access == "full"

    def test_denied_zone_opened_by_grants(self):
        a, g = _peer(A, "trusted"), _peer(B, "guest", "192.168.1.20")
        rules = [
            MacRule(A, "accept", "tcp", "80", "r1", B, dest_ip="192.168.1.20"),
            MacRule(A, "accept", "tcp", "443", "r2", C),
            MacRule(A, "accept", "tcp", "22", "r3", B),
            MacRule(A, "drop", "udp", None, "r4", B),
            MacRule(A, "accept", "udp", "53", "r5", B, dest_ip="192.168.1.20"),
        ]
        holes = [
            PinholeGrant(A, "192.168.1.20", "tcp", "631", "printer"),
            PinholeGrant(A, "192.168.1.20", "tcp", "554", "camera"),
            PinholeGrant(A, "192.168.1.99", "tcp", "9100", "printer"),
        ]
        path = r.evaluate_path(a, g, _ctx(rules=rules, pinholes=holes))
        assert path.access == "limited"
        assert path.allowed_ports == [
            "tcp/22",
            "tcp/443",
            "tcp/554",
            "tcp/631",
            "tcp/80",
        ]
        codes = {x.code for x in path.reasons}
        assert {
            "connection_rule_allows",
            "connection_rule_allows_unscoped",
            "printer_pinhole",
            "camera_pinhole",
            "zone_matrix_denies",
        } <= codes
        unscoped = next(
            x for x in path.reasons if x.code == "connection_rule_allows_unscoped"
        )
        assert unscoped.intended_peer == C

    def test_denied_zone_without_grants(self):
        a, g = _peer(A, "trusted"), _peer(B, "guest", "192.168.1.20")
        rules = [MacRule(A, "drop", "tcp", "80", "r9", B, dest_ip="192.168.1.20")]
        path = r.evaluate_path(a, g, _ctx(rules=rules))
        assert path.access == "none"
        assert [x.code for x in path.reasons] == [
            "zone_matrix_denies",
            "connection_rule_blocks",
        ]


class TestInternet:
    def test_variants(self):
        a = _peer(A, "trusted")
        e = r.evaluate_internet
        assert e(a, _ctx(enforced=False)).allowed is True
        assert e(a, _ctx(isolated={A})).reasons[0].code == "isolated_source"
        assert e(a, _ctx(browser_only={A})).reasons[0].code == "browser_only_source"
        assert e(_peer(A, None), _ctx()).reasons[0].code == "unzoned_source"
        rules = [
            MacRule(A, "drop", "tcp", "25", "r1", B),
            MacRule(A, "drop", "tcp", "26", "r2", B, dest_ip="192.168.1.2"),
        ]
        res = e(a, _ctx(rules=rules))
        assert res.allowed is True
        assert [x.rule_id for x in res.reasons if x.rule_id] == ["r1"]
        denied = e(_peer(A, "guest"), _ctx(rules=rules))
        assert denied.allowed is False
        assert [x.code for x in denied.reasons] == ["zone_internet_denied"]


class TestComputeDevice:
    def test_unknown_and_infrastructure(self):
        router = _peer(A, None, infrastructure=True, recorded="infrastructure")
        ctx = _ctx(peers={A: router})
        assert r.compute_device_reachability(B, ctx) is None
        resp = r.compute_device_reachability(A, ctx)
        assert resp.internet.allowed is True
        assert resp.outbound == [] and resp.notes == []

    def test_both_directions_and_notes(self):
        a = _peer(A, "trusted", "192.168.1.10", "Laptop", recorded="guest")
        b = _peer(B, "iot", "192.168.1.11", "bulb")
        c = _peer(C, "guest", "192.168.1.12", "Zed")
        infra = _peer("DD:DD:DD:DD:DD:04", None, infrastructure=True)
        rules = [MacRule(C, "accept", "tcp", "80", "rx", "EE:EE:EE:EE:EE:05")]
        ctx = _ctx(
            peers={A: a, B: b, C: c, infra.mac: infra},
            rules=rules,
            unresolved_rule_devices={A.lower()},
            notes={"derived_from_policy_model"},
        )
        resp = r.compute_device_reachability(A.lower(), ctx)
        assert resp.peers_considered == 2
        assert [p.name for p in resp.outbound] == ["bulb"]
        assert [p.name for p in resp.inbound] == ["Zed"]
        assert resp.inbound[0].access == "limited"
        assert resp.notes == [
            "connection_rule_peer_unresolved",
            "derived_from_policy_model",
            "unscoped_rules_present",
            "zone_pending",
        ]
        assert resp.stage == "enforced"


class TestReplayHelpers:
    def test_mac_rules_from_firewall_rules(self):
        fw = [
            SimpleNamespace(
                action=SimpleNamespace(value="ACCEPT"),
                source_mac="aa-aa-aa-aa-aa-01",
                protocol="tcp",
                dest_port="80",
                dest_ip="192.168.1.11",
            ),
            SimpleNamespace(action=SimpleNamespace(value="LOG"), source_mac=A),
            SimpleNamespace(action=SimpleNamespace(value="DROP"), source_mac=None),
            SimpleNamespace(
                action=SimpleNamespace(value="DROP"), source_mac=B, family="ipv6"
            ),
            SimpleNamespace(action=SimpleNamespace(value="DROP"), source_mac=B),
        ]
        rules = r.mac_rules_from_firewall_rules(fw, rule_id="rid", intended={A: B})
        assert rules == [
            MacRule(A, "accept", "tcp", "80", "rid", B, dest_ip="192.168.1.11"),
            MacRule(B, "drop", "all", None, "rid", "", dest_ip=None),
        ]

    def test_pinhole_grants_from_argv(self):
        argv = [
            [
                "-d",
                "192.168.1.20",
                "-m",
                "mac",
                "--mac-source",
                A.lower(),
                "-p",
                "tcp",
                "--dport",
                "631",
                "-j",
                "ACCEPT",
            ],
            ["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
            ["-j", "RETURN"],
            ["--mac-source", A, "-j", "ACCEPT"],
        ]
        grants = r.pinhole_grants_from_argv(argv, "printer")
        assert grants == [PinholeGrant(A, "192.168.1.20", "tcp", "631", "printer")]


class TestGathering:
    async def test_stored_records(self, fake_db):
        from api.network.firewall_models import FirewallRule

        fake_db.store["firewall_rule:good"] = {
            "rule_id": "good",
            "chain": "FORWARD",
            "action": "ACCEPT",
            "source_mac": A,
            "created_at": "2026-01-01T00:00:00+00:00",
            "created_by": "t",
        }
        fake_db.store["firewall_rule:bad"] = {"rule_id": "bad"}
        records = await r._stored_firewall_records(["good", "bad", "missing"])
        assert [type(x) for x in records] == [FirewallRule]

    async def test_gather_rules(self, fake_db, monkeypatch):
        from api.network.ui.network_map import network_map_service as svc

        scoped = SimpleNamespace(
            enforced=True,
            scoped=True,
            scoped_addresses={"x": 1},
            firewall_rule_ids=["scoped-1"],
            unresolved_peers=["p"],
            from_device=A,
            to_device=B,
            rule_id="s1",
        )
        legacy = SimpleNamespace(
            enforced=True,
            scoped=False,
            firewall_rule_ids=["f1"],
            from_device=A,
            to_device=B,
            rule_id="l1",
        )
        off = SimpleNamespace(enforced=False)
        monkeypatch.setattr(
            svc,
            "get_active_connection_rules",
            AsyncMock(return_value=[scoped, legacy, off]),
        )
        plan = MagicMock(
            return_value=[
                SimpleNamespace(
                    action=SimpleNamespace(value="DROP"),
                    rule_id="scoped-1",
                    source_mac=A,
                    protocol="tcp",
                    dest_port="22",
                    dest_ip="192.168.1.11",
                )
            ]
        )
        monkeypatch.setattr(svc, "plan_connection_firewall_rules", plan)
        monkeypatch.setattr(r, "_stored_firewall_records", AsyncMock(return_value=[]))
        notes: set[str] = set()
        rules, unresolved = await r._gather_rules(notes)
        assert [x.rule_id for x in rules] == ["s1"]
        assert unresolved == {A, B}
        plan.assert_called_once_with(
            scoped, {"x": 1}, warn=False, browser_exceptions=True
        )
        monkeypatch.setattr(
            svc, "get_active_connection_rules", AsyncMock(side_effect=RuntimeError())
        )
        assert await r._gather_rules(notes) == ([], set())
        assert "connection_rules_unknown" in notes

    @pytest.mark.parametrize("record_id", ["saved", "different", None])
    async def test_gather_wan_rules_requires_verified_legacy_records(
        self, fake_db, monkeypatch, record_id
    ):
        from api.core.database import db
        from api.network.ui.network_map import network_map_service as svc

        legacy = SimpleNamespace(
            enforced=True,
            scoped=False,
            firewall_rule_ids=["saved"],
            from_device=A,
            to_device=B,
            rule_id="legacy",
        )
        raw = (
            {
                "rule_id": record_id,
                "chain": "FORWARD",
                "action": "DROP",
                "source_mac": A,
                "protocol": "tcp",
                "dest_port": "443",
                "created_at": "2026-01-01T00:00:00+00:00",
                "created_by": "test",
            }
            if record_id
            else None
        )
        primary = AsyncMock(return_value=[legacy])
        cleanup_read = AsyncMock()
        read_records = AsyncMock(return_value=[raw])
        monkeypatch.setattr(svc, "read_saved_active_rules", primary)
        monkeypatch.setattr(svc, "get_active_connection_rules", cleanup_read)
        monkeypatch.setattr(db, "mget_primary", read_records)
        notes: set[str] = set()

        rules, _ = await r._gather_rules(notes, primary_only=True)

        primary.assert_awaited_once()
        cleanup_read.assert_not_awaited()
        read_records.assert_awaited_once_with(["firewall_rule:saved"])
        if record_id == "saved":
            assert notes == set()
            assert [rule.rule_id for rule in rules] == ["legacy"]
        else:
            assert rules == []
            assert notes == {"connection_rules_unknown"}

    async def test_gather_pinholes(self, monkeypatch):
        import api.network.cameras.firewall_extension as cam
        import api.network.printing.firewall_extension as prn

        monkeypatch.setattr(
            prn,
            "_emit_pinhole_rules_v4",
            lambda **kw: [
                [
                    "-d",
                    "192.168.1.20",
                    "--mac-source",
                    A,
                    "-p",
                    "tcp",
                    "--dport",
                    "631",
                    "-j",
                    "ACCEPT",
                ]
            ],
        )
        monkeypatch.setattr(prn, "pinhole_ports_from_config", lambda: [631])
        monkeypatch.setattr(
            cam,
            "_emit_pinhole_rules",
            lambda **kw: [["-d", "192.168.1.30", "--mac-source", B, "-j", "ACCEPT"]],
        )
        monkeypatch.setattr(cam, "pinhole_ports_from_config", lambda: [554])
        monkeypatch.setattr(cam, "recorder_discovery_from_config", lambda: False)
        printer = SimpleNamespace(
            current_mode=lambda: "privacy",
            _collect_printer_devices=AsyncMock(return_value=([], [])),
            emitted_target_pins=list,
        )
        camera = SimpleNamespace(
            current_mode=lambda: "lan",
            collect_devices=AsyncMock(return_value=([], [])),
            emitted_target_pins=list,
        )
        zm = SimpleNamespace(_print_mode_manager=printer, _camera_mode_manager=camera)
        notes: set[str] = set()
        grants = await r._gather_pinholes(zm, notes)
        assert [(g.kind, g.dest_ip) for g in grants] == [
            ("printer", "192.168.1.20"),
            ("camera", "192.168.1.30"),
        ]
        broken = SimpleNamespace(current_mode=MagicMock(side_effect=RuntimeError()))
        zm = SimpleNamespace(_print_mode_manager=broken, _camera_mode_manager=broken)
        assert await r._gather_pinholes(zm, notes) == []
        assert {"printer_pinholes_unknown", "camera_pinholes_unknown"} <= notes

    async def test_build_context(self, monkeypatch):
        from api.network.ui.network_map import network_map_service as svc
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
        )
        monkeypatch.setattr(
            zone_manager,
            "zones",
            {
                "trusted": SimpleNamespace(
                    internet_access=True, inter_zone_access={"iot": True}
                )
            },
        )
        monkeypatch.setattr(
            zone_manager,
            "get_zone_for_ip",
            AsyncMock(side_effect=lambda ip: "trusted" if ip.endswith(".10") else None),
        )
        devices = [
            SimpleNamespace(
                mac_address=A.lower(),
                name="a",
                ip_address="192.168.1.10",
                zone="trusted",
            ),
            SimpleNamespace(mac_address=A, name="dup", ip_address=None, zone=None),
            SimpleNamespace(
                mac_address=B,
                name="router",
                ip_address="192.168.1.1",
                zone="infrastructure",
            ),
            SimpleNamespace(mac_address="", name="x", ip_address=None, zone=None),
        ]
        monkeypatch.setattr(
            svc, "get_filtered_devices", AsyncMock(return_value=devices)
        )
        fw_svc = SimpleNamespace(collect_isolation_macs=AsyncMock(return_value=[B]))
        monkeypatch.setattr(zone_manager, "_firewall_svc", fw_svc)
        monkeypatch.setattr(
            zone_manager,
            "_browser_only_manager",
            SimpleNamespace(enforced_macs=lambda: [A]),
            raising=False,
        )
        monkeypatch.setattr(r, "_gather_rules", AsyncMock(return_value=([], {C})))
        monkeypatch.setattr(r, "_gather_pinholes", AsyncMock(return_value=[]))
        ctx = await r.build_reachability_context()
        assert set(ctx.peers) == {A, B}
        assert ctx.peers[A].enforced_zone == "trusted"
        assert ctx.peers[B].infrastructure is True
        assert ctx.isolated == frozenset({B})
        assert ctx.browser_only == frozenset({A})
        assert ctx.unresolved_rule_devices == frozenset({C})
        zone_manager.get_zone_for_ip.reset_mock()
        filtered = await r.build_reachability_context(peer_macs=frozenset({B}))
        assert set(filtered.peers) == {B}
        zone_manager.get_zone_for_ip.assert_not_awaited()
        r._gather_pinholes.reset_mock()
        isolation_started = asyncio.Event()
        rules_started = asyncio.Event()

        async def read_isolation():
            isolation_started.set()
            await asyncio.wait_for(rules_started.wait(), timeout=1)
            return [B]

        async def read_rules(notes, *, primary_only):
            assert primary_only
            rules_started.set()
            await asyncio.wait_for(isolation_started.wait(), timeout=1)
            return [], {C}

        fw_svc.collect_isolation_macs.side_effect = read_isolation
        r._gather_rules.side_effect = read_rules
        wan = await r.build_reachability_context(
            peer_macs=frozenset({A}), wan_only=True
        )
        assert set(wan.peers) == {A}
        assert wan.isolated == frozenset({B})
        assert wan.unresolved_rule_devices == frozenset({C})
        assert wan.pinholes == []
        r._gather_rules.assert_awaited_with(wan.notes, primary_only=True)
        r._gather_pinholes.assert_not_awaited()

    @pytest.mark.parametrize("wan_only", [False, True])
    async def test_build_context_degraded(self, monkeypatch, wan_only):
        from api.network.ui.network_map import network_map_service as svc
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
        )
        monkeypatch.setattr(zone_manager, "zones", {})
        monkeypatch.setattr(svc, "get_filtered_devices", AsyncMock(return_value=[]))
        monkeypatch.setattr(zone_manager, "_firewall_svc", None)
        monkeypatch.setattr(zone_manager, "_browser_only_manager", None, raising=False)
        monkeypatch.setattr(r, "_gather_rules", AsyncMock(return_value=([], set())))
        monkeypatch.setattr(r, "_gather_pinholes", AsyncMock(return_value=[]))
        ctx = await r.build_reachability_context(wan_only=wan_only)
        assert {
            "zones_unavailable",
            "isolation_unknown",
            "browser_only_unknown",
        } <= ctx.notes
        monkeypatch.setattr(
            zone_manager,
            "_firewall_svc",
            SimpleNamespace(collect_isolation_macs=AsyncMock(side_effect=RuntimeError)),
        )
        ctx = await r.build_reachability_context(wan_only=wan_only)
        assert "isolation_unknown" in ctx.notes
