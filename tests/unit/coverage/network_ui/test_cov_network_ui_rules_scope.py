from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_ui_helpers import (  # noqa: F401
    audit,
    event_types,
    fake_db,
    firewall,
    rule,
    service,
    store_rule,
)

from api.core.database_keys import DatabaseKeys
from api.infrastructure.validation.core.base import ValidationResult
from api.network import connection_rule_scope as crs
from api.network.ui import network_map as nm

MAC_A = "aa:00:00:00:00:01"
MAC_B = "aa:00:00:00:00:02"
MAC_N = "aa:00:00:00:00:0a"
IP_A = "192.168.1.10"
IP_B = "192.168.1.20"
ADDRS = {MAC_A.upper(): [IP_A], MAC_B.upper(): [IP_B]}


@pytest.fixture
def scope(monkeypatch):
    state = {"addresses": dict(ADDRS), "calls": []}

    async def _resolve(macs, *, extra_pins=None, exclude=()):
        state["calls"].append(
            {"macs": set(macs), "extra_pins": extra_pins, "exclude": list(exclude)}
        )
        return dict(state["addresses"])

    monkeypatch.setattr(crs, "resolve_peer_addresses", _resolve)
    monkeypatch.setattr(crs, "ipv6_scoping_enabled", lambda: False)
    return state


def _stored(db, rule_id):
    return db.store[f"connection_rule:{rule_id}"]


class TestPlan:
    def test_allow_bidirectional_installs_both_halves(self):
        r = rule(direction=nm.TrafficDirection.BIDIRECTIONAL, ports=[80, 443])
        planned = service().plan_connection_firewall_rules(
            r, ADDRS, ipv6_failsafe=False
        )
        ids = [p.rule_id for p in planned]
        assert ids == [
            "netmap_conn_1_admin_tcp_80_aa0000000001_from_to_v4-192-168-1-20",
            "netmap_conn_1_admin_tcp_80_aa0000000002_to_from_v4-192-168-1-10",
            "netmap_conn_1_admin_tcp_443_aa0000000001_from_to_v4-192-168-1-20",
            "netmap_conn_1_admin_tcp_443_aa0000000002_to_from_v4-192-168-1-10",
        ]
        assert all(p.action.value == "ACCEPT" and p.family == "ipv4" for p in planned)
        assert planned[0].dest_ip == IP_B and planned[0].dest_port == "80"

    def test_drop_both_halves_with_ipv6_failsafe(self, firewall):  # noqa: F811
        r = rule(
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            direction=nm.TrafficDirection.BIDIRECTIONAL,
            to_aliases=["aa:00:00:00:00:03"],
        )
        r.ports = [0]
        planned = service().plan_connection_firewall_rules(
            r,
            ADDRS,
            ipv6_failsafe=True,
            peer_bridges={MAC_B.upper(): ["br-guest"]},
        )
        ids = {p.rule_id for p in planned}
        assert any(i.endswith("_from_to_v6-lan-br-guest") for i in ids)
        assert any(i.endswith("_to_from_v6-lan-br-lan") for i in ids)
        assert any(i.endswith("_to_from_v6-lan-br-iot") for i in ids)
        assert any("_all_aa0000000003_" in i for i in ids)
        lan = next(p for p in planned if p.rule_id.endswith("v6-lan-br-guest"))
        assert lan.interface_out == "br-guest" and lan.dest_port is None
        assert lan.family == "ipv6"

    def test_failsafe_without_bridges_is_address_less(self, monkeypatch):
        from api.network import firewall as fw_module

        monkeypatch.setattr(
            fw_module, "firewall_manager", SimpleNamespace(zones=None), raising=False
        )
        r = rule(
            rule_type=nm.ConnectionType.QUARANTINE,
            direction=nm.TrafficDirection.TO_FROM,
        )
        planned = service().plan_connection_firewall_rules(r, {}, ipv6_failsafe=True)
        assert [p.rule_id.rsplit("_", 1)[-1] for p in planned] == ["v6-any"]
        assert planned[0].dest_ip is None and planned[0].interface_out is None

    def test_failsafe_default_reads_config(self, monkeypatch):
        monkeypatch.setattr(crs, "ipv6_scoping_enabled", lambda: False)
        r = rule(rule_type=nm.ConnectionType.LOG_ONLY)
        planned = service().plan_connection_firewall_rules(r, ADDRS)
        assert [p.action.value for p in planned] == ["LOG"]

    def test_unresolved_peers(self):
        r = rule(
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            direction=nm.TrafficDirection.BIDIRECTIONAL,
        )
        missing = service().unresolved_connection_peers(r, {MAC_A.upper(): [IP_A]})
        assert missing == [MAC_B.upper()]


class TestApply:
    async def test_disabled_firewall_stores_unenforced(
        self, firewall, scope
    ):  # noqa: F811
        firewall.enabled = False
        r = rule()
        assert await service()._apply_connection_firewall_rules(r) == []
        assert r.enforced is False

    async def test_success_records_scope(self, fake_db, firewall, scope):  # noqa: F811
        fake_db.store[f"device_info:{MAC_B}"] = {"zone": "iot"}
        r = rule()
        ids = await service()._apply_connection_firewall_rules(r)
        assert len(ids) == 3
        assert sum("_browser_o_" in rule_id for rule_id in ids) == 1
        assert sum("_browser_r_" in rule_id for rule_id in ids) == 1
        assert all(f"firewall_rule:{rule_id}" in fake_db.store for rule_id in ids)
        assert r.scoped is True
        assert r.scoped_addresses == {MAC_A.upper(): [IP_A], MAC_B.upper(): [IP_B]}
        assert r.unresolved_peers == []

    async def test_unresolved_peer_logged_not_installed(
        self,
        fake_db,
        firewall,
        scope,  # noqa: F811
    ):
        scope["addresses"] = {MAC_A.upper(): [IP_A]}
        r = rule()
        assert await service()._apply_connection_firewall_rules(r) == []
        assert r.unresolved_peers == [MAC_B.upper()]

    async def test_partial_failure_rolls_back(
        self, fake_db, firewall, scope
    ):  # noqa: F811
        calls = {"n": 0}

        async def _apply(fw_rule):
            calls["n"] += 1
            return calls["n"] == 1

        firewall._apply_rule = _apply
        r = rule(ports=[80, 81])
        with pytest.raises(nm.HTTPServiceUnavailableError):
            await service()._apply_connection_firewall_rules(r)
        assert len(firewall.removed) == 1
        assert "_80_" in firewall.removed[0]

    async def test_peer_bridges_tolerate_lookup_errors(
        self, fake_db, firewall
    ):  # noqa: F811
        fake_db.fail.add("get")
        assert await service()._resolve_peer_bridges(rule()) == {}

    async def test_rollback_noop(self, firewall):  # noqa: F811
        await nm.NetworkMapService._rollback_firewall_rules([])
        assert firewall.removed == []


class TestCreate:
    def _svc(self, *, valid=True, warnings=()):
        svc = service()
        result = ValidationResult()
        if not valid:
            result.add_error("zones incompatible")
        for w in warnings:
            result.add_warning(w)
        svc.security_validator = SimpleNamespace(
            validate_connection_rule=AsyncMock(return_value=result)
        )
        return svc

    async def test_create_by_uuid_temporary(
        self,
        fake_db,
        firewall,
        scope,
        audit,  # noqa: F811
    ):
        fake_db.store[DatabaseKeys.device_uuid_key("u-a")] = {"mac_address": MAC_A}
        fake_db.store[DatabaseKeys.device_uuid_key("u-b")] = {"mac_address": MAC_B}
        req = nm.ConnectionRuleRequest(
            from_device_uuid="U-A",
            to_device_uuid="U-B",
            rule_type=nm.ConnectionType.ALLOW_COMMUNICATION,
            ports=[22],
            temporary=True,
            duration_hours=2,
        )
        created = await self._svc(warnings=["heads up"]).create_connection_rule(
            req, "admin1"
        )
        stored = _stored(fake_db, created.rule_id)
        assert stored["from_device"] == MAC_A and stored["to_device"] == MAC_B
        assert stored["temporary"] is True and stored["expires_at"] is not None
        ids = stored["firewall_rule_ids"]
        assert len(ids) == 6
        assert sum("_browser_o_" in rule_id for rule_id in ids) == 2
        assert sum("_browser_r_" in rule_id for rule_id in ids) == 2
        assert (
            created.rule_id
            in fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)]
        )
        assert (
            created.rule_id
            in fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)]
        )
        assert "device_connection_rule_created" in event_types(audit)
        created_call = next(
            c
            for c in audit.log_security_event.call_args_list
            if c.kwargs["event_type"] == "device_connection_rule_created"
        )
        assert created_call.kwargs["severity"] == "high"
        audits = fake_db.zsets[DatabaseKeys.rule_audits_list_key(created.rule_id)]
        assert len(audits) == 1

    async def test_create_by_mac_looks_up_uuid(
        self,
        fake_db,
        firewall,
        scope,
        audit,  # noqa: F811
    ):
        fake_db.store[f"device_info:{MAC_A}"] = {"device_uuid": "uuid-a"}
        fake_db.store[f"device_info:{MAC_B}"] = {"device_uuid": "uuid-b"}
        req = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            ports=[443],
        )
        created = await self._svc().create_connection_rule(req, "admin1")
        assert created.from_device_uuid == "uuid-a"
        assert created.to_device_uuid == "uuid-b"
        assert created.protocols == [nm.Protocol.TCP, nm.Protocol.UDP]
        assert len(created.firewall_rule_ids) == 4

    async def test_create_all_ports_rule(
        self,
        fake_db,
        firewall,
        scope,
        audit,  # noqa: F811
    ):
        req = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
        )
        created = await self._svc().create_connection_rule(req, "admin1")
        assert created.firewall_rule_ids

    @pytest.mark.parametrize("side", ["from", "to"])
    async def test_unresolved_uuid_rejected(self, fake_db, side):  # noqa: F811
        kwargs = {"from_device": MAC_A, "to_device": MAC_B}
        kwargs.pop(f"{side}_device")
        kwargs[f"{side}_device_uuid"] = "missing"
        req = nm.ConnectionRuleRequest(
            rule_type=nm.ConnectionType.ALLOW_COMMUNICATION, ports=[80], **kwargs
        )
        with pytest.raises(nm.HTTPValidationError) as exc:
            await self._svc().create_connection_rule(req, "admin1")
        assert f"{side}_device_uuid" in str(exc.value.detail)

    async def test_validation_failure_rejected(self, fake_db):  # noqa: F811
        req = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.ALLOW_COMMUNICATION,
            ports=[80],
        )
        with pytest.raises(nm.HTTPValidationError) as exc:
            await self._svc(valid=False).create_connection_rule(req, "admin1")
        assert "zones incompatible" in str(exc.value.detail)
        assert not [k for k in fake_db.store if k.startswith("connection_rule:")]

    async def test_unexpected_error_wrapped(self, fake_db):  # noqa: F811
        svc = self._svc()
        svc.security_validator = SimpleNamespace(
            validate_connection_rule=AsyncMock(side_effect=RuntimeError("boom"))
        )
        req = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.ALLOW_COMMUNICATION,
            ports=[80],
        )
        with pytest.raises(nm.HTTPInternalError):
            await svc.create_connection_rule(req, "admin1")


class TestResync:
    async def test_missing_malformed_inactive_disabled(
        self,
        fake_db,
        firewall,
        scope,  # noqa: F811
    ):
        svc = service()
        assert await svc.resync_connection_rule_scope("nope") is True
        fake_db.store["connection_rule:bad"] = {"rule_id": "bad"}
        assert await svc.resync_connection_rule_scope("bad") is False
        store_rule(fake_db, rule(rule_id="off", active=False))
        assert await svc.resync_connection_rule_scope("off") is True
        store_rule(fake_db, rule(rule_id="r1"))
        firewall.enabled = False
        assert await svc.resync_connection_rule_scope("r1") is True
        assert firewall.applied == []

    async def test_legacy_row_rescoped(self, fake_db, firewall, scope):  # noqa: F811
        r = rule(rule_id="r1", firewall_rule_ids=["netmap_r1_legacy"], priority=7)
        store_rule(fake_db, r)
        svc = service()
        assert await svc.resync_connection_rule_scope("r1") is True
        stored = _stored(fake_db, "r1")
        assert stored["scoped"] is True
        assert stored["priority"] == 7
        assert firewall.removed == ["netmap_r1_legacy"]
        assert stored["firewall_rule_ids"][0].endswith("v4-192-168-1-20")
        assert "r1" in fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_A)]
        firewall.applied.clear()
        assert await svc.resync_connection_rule_scope("r1") is True
        assert firewall.applied == []

    async def test_install_failure_keeps_old_lines(
        self,
        fake_db,
        firewall,
        scope,  # noqa: F811
    ):
        store_rule(fake_db, rule(rule_id="r1", ports=[80, 81]))
        calls = {"n": 0}

        async def _apply(fw_rule):
            calls["n"] += 1
            return calls["n"] == 1

        firewall._apply_rule = _apply
        assert await service().resync_connection_rule_scope("r1") is False
        assert len(firewall.removed) == 1
        assert _stored(fake_db, "r1")["firewall_rule_ids"] == []

    async def test_stale_line_kept_when_removal_fails(
        self,
        fake_db,
        firewall,
        scope,  # noqa: F811
    ):
        store_rule(fake_db, rule(rule_id="r1", firewall_rule_ids=["old_line"]))
        firewall.remove_ok = False
        scope["addresses"] = {MAC_A.upper(): [IP_A]}
        assert await service().resync_connection_rule_scope("r1") is False
        stored = _stored(fake_db, "r1")
        assert stored["firewall_rule_ids"] == ["old_line"]
        assert stored["unresolved_peers"] == [MAC_B.upper()]

    async def test_rescope_candidates_and_reuse(
        self, fake_db, firewall, scope
    ):  # noqa: F811
        settled = rule(
            rule_id="settled",
            scoped=True,
            scoped_addresses={MAC_A.upper(): [IP_A], MAC_B.upper(): [IP_B]},
        )
        store_rule(fake_db, settled)
        moved = rule(
            rule_id="moved",
            scoped=True,
            scoped_addresses={MAC_A.upper(): [IP_A], MAC_B.upper(): ["192.168.1.99"]},
        )
        store_rule(fake_db, moved)
        store_rule(fake_db, rule(rule_id="inactive", active=False))
        fake_db.store["connection_rule:bad"] = {"x": 1}
        svc = service()
        n = await svc._rescope_candidates(
            ["settled", "moved", "inactive", "bad", "ghost"], reason="t"
        )
        assert n == 1
        assert _stored(fake_db, "moved")["scoped_addresses"][MAC_B.upper()] == [IP_B]
        assert await svc._rescope_candidates(["inactive"], reason="t") == 0

        fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] = {
            b"settled",
            "moved",
        }
        scope["addresses"] = {MAC_A.upper(): [IP_A], MAC_N.upper(): [IP_B]}
        assert await svc.rescope_address_reuse(MAC_N, IP_B) == 2
        assert scope["calls"][-1]["extra_pins"] == [(MAC_N, IP_B, None)]
        assert await svc.rescope_address_reuse(MAC_A, IP_A) == 0
        fake_db.fail.add("smembers")
        assert await svc.rescope_address_reuse(MAC_N, IP_B) == 0

    async def test_on_lease_and_release(self, fake_db, firewall, scope):  # noqa: F811
        settled = rule(
            rule_id="settled",
            scoped=True,
            scoped_addresses={MAC_A.upper(): [IP_A], MAC_B.upper(): [IP_B]},
        )
        store_rule(fake_db, settled)
        stale = rule(rule_id="stale", to_device="aa:00:00:00:00:05")
        store_rule(fake_db, stale)
        fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)].add("ghost")
        svc = service()
        await svc.on_lease(MAC_A, IP_A)
        rescoped = [c for c in scope["calls"] if c["extra_pins"]]
        assert rescoped and rescoped[-1]["extra_pins"] == [(MAC_A, IP_A, None)]
        assert _stored(fake_db, "stale")["scoped"] is True

        scope["calls"].clear()
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(crs, "ipv6_scoping_enabled", lambda: True)
            await svc.on_lease(MAC_A, IP_A)
        assert scope["calls"]

        fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] = {"settled"}
        scope["calls"].clear()
        scope["addresses"] = {MAC_A.upper(): [IP_A]}
        await svc.on_release(MAC_B, IP_B)
        assert scope["calls"][-1]["exclude"] == [(MAC_B, IP_B)]
        assert _stored(fake_db, "settled")["unresolved_peers"] == [MAC_B.upper()]

        fake_db.fail.add("smembers")
        scope["calls"].clear()
        await svc.on_lease(MAC_A, IP_A)
        await svc.on_release(MAC_A, IP_A)
        assert scope["calls"] == []

    async def test_reconcile(self, fake_db, firewall, scope, monkeypatch):  # noqa: F811
        svc = service()
        assert await svc.reconcile_connection_rule_scopes() == 0
        store_rule(fake_db, rule(rule_id="r1"))
        store_rule(fake_db, rule(rule_id="r2"))
        seen = []

        async def _resync(rule_id, **kw):
            seen.append((rule_id, kw["reason"]))
            if rule_id == "r1":
                raise RuntimeError("x")
            return True

        monkeypatch.setattr(svc, "resync_connection_rule_scope", _resync)
        assert await svc.reconcile_connection_rule_scopes("boot") == 2
        assert sorted(seen) == [("r1", "boot"), ("r2", "boot")]


class TestMacMoves:
    async def test_move_rules_to_mac(self, fake_db, firewall, scope):  # noqa: F811
        r = rule(
            rule_id="r1",
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            from_aliases=[MAC_N, "aa:00:00:00:00:0b"],
        )
        store_rule(fake_db, r)
        r2 = rule(rule_id="r2", from_device_uuid="dev-1")
        r2_raw = r2.model_dump()
        r2_raw["from_device"] = "aa:00:00:00:00:0c"
        store_rule(fake_db, r2, raw=r2_raw)
        scope["addresses"] = {MAC_N.upper(): ["192.168.1.30"], MAC_B.upper(): [IP_B]}
        moved = await service().move_rules_to_mac(
            ["r1", "r2", "ghost"],
            {MAC_A.upper()},
            MAC_N.upper(),
            "192.168.1.30",
            device_uuid="dev-1",
            reason="test",
        )
        assert moved == 2
        s1 = _stored(fake_db, "r1")
        assert s1["from_device"] == MAC_N
        assert s1["from_aliases"] == ["aa:00:00:00:00:0b"]
        assert (
            "r1" not in fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)]
        )
        assert "r1" in fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_N)]
        assert _stored(fake_db, "r2")["from_device"] == MAC_N
        assert _stored(fake_db, "r1")["scoped"] is True

    async def test_on_device_mac_rotated(
        self, fake_db, firewall, scope, monkeypatch
    ):  # noqa: F811
        from api.certificates.network import ip_binding
        from api.core.db_utils import cert_macs

        store_rule(fake_db, rule(rule_id="r1"))
        monkeypatch.setattr(
            cert_macs,
            "macs_per_cert",
            AsyncMock(return_value={"SER1": [(MAC_A, "t1"), (MAC_N, "t2")]}),
        )
        monkeypatch.setattr(
            ip_binding,
            "cert_ip_binding_manager",
            SimpleNamespace(get_device_uuid_for_cert=AsyncMock(return_value="u-1")),
        )
        moved = await service().on_device_mac_rotated("SER1", MAC_N, "192.168.1.30")
        assert moved == 1
        assert _stored(fake_db, "r1")["from_device"] == MAC_N

    async def test_on_device_mac_rotated_failures(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        from api.certificates.network import ip_binding
        from api.core.db_utils import cert_macs

        monkeypatch.setattr(
            ip_binding,
            "cert_ip_binding_manager",
            SimpleNamespace(
                get_device_uuid_for_cert=AsyncMock(side_effect=RuntimeError("x"))
            ),
        )
        monkeypatch.setattr(
            cert_macs, "macs_per_cert", AsyncMock(return_value={"SER1": []})
        )
        assert await service().on_device_mac_rotated("SER1", MAC_N, "10.0.0.1") == 0
        monkeypatch.setattr(
            cert_macs, "macs_per_cert", AsyncMock(side_effect=RuntimeError("down"))
        )
        assert await service().on_device_mac_rotated("SER1", MAC_N, "10.0.0.1") == 0

    async def test_add_deny_aliases(self, fake_db, firewall, scope):  # noqa: F811
        store_rule(
            fake_db,
            rule(rule_id="deny", rule_type=nm.ConnectionType.BLOCK_COMMUNICATION),
        )
        store_rule(fake_db, rule(rule_id="allow"))
        weird = rule(rule_id="weird")
        raw = weird.model_dump()
        raw["rule_type"] = "teleport"
        store_rule(fake_db, weird, raw=raw)
        full = rule(
            rule_id="full",
            rule_type=nm.ConnectionType.QUARANTINE,
            from_aliases=[f"aa:00:00:00:01:{i:02x}" for i in range(8)],
        )
        store_rule(fake_db, full)
        fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)].add("ghost")
        grown = await service().add_deny_aliases({MAC_A.upper()}, MAC_N, "10.0.0.9")
        assert grown == 1
        assert _stored(fake_db, "deny")["from_aliases"] == [MAC_N]
        assert "from_aliases" not in _stored(fake_db, "allow") or (
            _stored(fake_db, "allow")["from_aliases"] == []
        )
        assert len(_stored(fake_db, "full")["from_aliases"]) == 8
        assert await service().add_deny_aliases({MAC_A.upper()}, MAC_N, "x") == 0


class TestReorderDelete:
    async def test_reorder(self, fake_db, audit):  # noqa: F811
        for rid, prio in (("a", 10), ("b", 20), ("c", 20)):
            store_rule(fake_db, rule(rule_id=rid, priority=prio))
        fake_db.store["connection_rule:junk"] = {"x": 1}
        svc = service()
        with pytest.raises(nm.HTTPNotFoundError):
            await svc.reorder_connection_rule("nope", "up", "admin1")
        edge = await svc.reorder_connection_rule("a", "up", "admin1")
        assert edge["swapped_with"] is None and edge["new_priority"] == 10

        swapped = await svc.reorder_connection_rule("b", "up", "admin1")
        assert swapped == {
            "rule_id": "b",
            "swapped_with": "a",
            "new_priority": 10,
            "message": "Reordered.",
        }
        assert _stored(fake_db, "a")["priority"] == 20
        assert "device_connection_rule_reordered" in event_types(audit)

        same = await svc.reorder_connection_rule("a", "down", "admin1")
        assert same["swapped_with"] == "c"
        assert (
            _stored(fake_db, "a")["priority"],
            _stored(fake_db, "c")["priority"],
        ) == (
            21,
            19,
        )
        store_rule(fake_db, rule(rule_id="d", priority=19))
        up = await svc.reorder_connection_rule("d", "up", "admin1")
        assert up["new_priority"] == 18
        assert _stored(fake_db, "c")["priority"] == 20

    async def test_reorder_target_unparseable_in_listing(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        store_rule(fake_db, rule(rule_id="a"))

        async def _none(self):
            return []

        monkeypatch.setattr(nm.NetworkMapService, "_fetch_all_connection_rules", _none)
        with pytest.raises(nm.HTTPNotFoundError):
            await service().reorder_connection_rule("a", "down", "admin1")

    async def test_delete_with_ids_and_legacy(
        self, fake_db, firewall, audit
    ):  # noqa: F811
        r = rule(
            rule_id="r1",
            firewall_rule_ids=["fw1", "fw2"],
            scoped_addresses={MAC_B.upper(): [IP_B]},
        )
        store_rule(fake_db, r)
        fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] = {"r1"}
        svc = service()
        assert await svc.delete_connection_rule("r1", "admin1") is True
        assert "connection_rule:r1" not in fake_db.store
        assert firewall.removed == ["fw1", "fw2"]
        assert fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] == set()
        assert (
            "r1" not in fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)]
        )
        assert "device_connection_rule_deleted" in event_types(audit)

        store_rule(fake_db, rule(rule_id="r2"))
        await svc.delete_connection_rule("r2", "admin1")
        assert firewall.removed_devices == []
        with pytest.raises(nm.HTTPNotFoundError):
            await svc.delete_connection_rule("r2", "admin1")

    async def test_cleanup_failure_keeps_owner_and_indexes(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        from api.network import firewall as fw_module

        broken = SimpleNamespace(
            remove_rule_by_id=AsyncMock(side_effect=RuntimeError("x")),
            remove_device_rule=AsyncMock(side_effect=RuntimeError("x")),
        )
        monkeypatch.setattr(fw_module, "firewall_manager", broken)
        r = rule(
            rule_id="r1",
            firewall_rule_ids=["fw1"],
            scoped_addresses={MAC_B.upper(): [IP_B]},
        )
        fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)] = {"r1"}
        fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] = {"r1"}
        with pytest.raises(nm.HTTPServiceUnavailableError):
            await service()._retire_expired_rule(r)
        assert fake_db.sets[DatabaseKeys.connection_rule_by_device_key(MAC_A)] == {"r1"}
        assert fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] == {
            "r1"
        }
        broken.remove_device_rule.assert_not_awaited()

        fake_db.fail.add("srem")
        with pytest.raises(nm.HTTPServiceUnavailableError):
            await service()._retire_expired_rule(r)
        await nm.NetworkMapService._sync_scope_ip_index("r1", {IP_A}, {IP_B})
        assert fake_db.sets[DatabaseKeys.connection_rule_by_scope_ip_key(IP_B)] == {
            "r1"
        }


class TestWithdrawalRetry:
    async def test_failed_old_line_removal_preserves_both_address_scopes(
        self, fake_db, firewall, scope
    ):  # noqa: F811
        r = rule(
            rule_id="old_scope",
            firewall_rule_ids=["old"],
            scoped=True,
            scoped_addresses=ADDRS,
        )
        store_rule(fake_db, r)
        scope["addresses"] = {MAC_A.upper(): [IP_A], MAC_B.upper(): ["192.168.1.90"]}
        firewall.remove_ok = False
        svc = service()
        assert await svc.resync_connection_rule_scope("old_scope") is False
        stored = _stored(fake_db, "old_scope")
        assert set(stored["scoped_addresses"][MAC_B.upper()]) == {IP_B, "192.168.1.90"}
        assert stored["enforced"] is False
        firewall.remove_ok = True
        assert await svc.resync_connection_rule_scope("old_scope") is True
        assert _stored(fake_db, "old_scope")["scoped_addresses"][MAC_B.upper()] == [
            "192.168.1.90"
        ]

    async def test_delete_failure_keeps_the_connection_for_retry(
        self, fake_db, firewall, audit
    ):  # noqa: F811
        r = rule(rule_id="retry", firewall_rule_ids=["fw1"])
        store_rule(fake_db, r)
        firewall.remove_ok = False
        with pytest.raises(nm.HTTPServiceUnavailableError):
            await service().delete_connection_rule("retry", "admin1")
        assert "connection_rule:retry" in fake_db.store
        firewall.remove_ok = True
        assert await service().delete_connection_rule("retry", "admin1")
        assert "connection_rule:retry" not in fake_db.store

    async def test_expiration_failure_keeps_owner_until_confirmed(
        self, fake_db, firewall
    ):  # noqa: F811
        r = rule(
            rule_id="expired",
            firewall_rule_ids=["fw1"],
            temporary=True,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        raw = r.model_dump()
        raw["expires_at"] = datetime.now(UTC) - timedelta(seconds=1)
        store_rule(fake_db, r, raw=raw)
        firewall.remove_ok = False
        svc = service()
        assert await svc._get_active_connection_rules() == []
        assert "connection_rule:expired" in fake_db.store
        firewall.remove_ok = True
        await svc._get_active_connection_rules()
        assert "connection_rule:expired" not in fake_db.store

    async def test_rescope_keeps_new_ids_and_retries_a_failed_flow_cut(
        self, fake_db, firewall, scope, monkeypatch
    ):  # noqa: F811
        from api.network import connection_rule_flows

        r = rule(
            rule_id="flow_retry",
            firewall_rule_ids=["old"],
            scoped=True,
            scoped_addresses=ADDRS,
        )
        store_rule(fake_db, r)
        scope["addresses"] = {MAC_A.upper(): [IP_A], MAC_B.upper(): ["192.168.1.90"]}
        cut = AsyncMock(side_effect=[RuntimeError("conntrack busy"), None])
        monkeypatch.setattr(connection_rule_flows, "cut_connection_flows", cut)
        svc = service()
        assert await svc.resync_connection_rule_scope("flow_retry") is False
        pending = _stored(fake_db, "flow_retry")
        assert pending["pending_flow_cut"] is True
        assert (
            pending["firewall_rule_ids"] and "old" not in pending["firewall_rule_ids"]
        )
        assert await svc.resync_connection_rule_scope("flow_retry") is True
        assert _stored(fake_db, "flow_retry")["pending_flow_cut"] is False
        assert cut.await_count == 2


class TestRuleAudit:
    async def test_history(self, fake_db, monkeypatch):  # noqa: F811
        svc = service()
        with pytest.raises(nm.HTTPNotFoundError):
            await svc.get_rule_audit_history("r1")
        store_rule(fake_db, rule(rule_id="r1"))
        assert await svc.get_rule_audit_history("r1") == []
        r = rule(rule_id="r1")
        first = await svc._log_rule_audit(r, nm.RuleAuditAction.CREATE, "admin1")
        second = await svc._log_rule_audit(
            r, nm.RuleAuditAction.UPDATE, "admin1", changes={"p": 1}, reason="why"
        )
        fake_db.zsets[DatabaseKeys.rule_audits_list_key("r1")]["missing"] = 0.0
        fake_db.zsets[DatabaseKeys.rule_audits_list_key("r1")]["broken"] = 1.0
        fake_db.store[DatabaseKeys.rule_audit_key("broken")] = {"x": 1}
        mget = AsyncMock(wraps=fake_db.mget)
        monkeypatch.setattr(fake_db, "mget", mget)
        history = await svc.get_rule_audit_history("r1")
        assert [e.audit_id for e in history] == [second, first]
        mget.assert_awaited_once()
        assert len(mget.await_args.args[0]) == 4
        assert history[0].changes == {"p": 1}
        assert fake_db.expires[DatabaseKeys.rule_audit_key(first)] == svc.RULE_AUDIT_TTL

    async def test_audit_store_failure(self, fake_db):  # noqa: F811
        fake_db.fail.add("set")
        assert (
            await service()._log_rule_audit(rule(), nm.RuleAuditAction.DELETE, "admin1")
            == ""
        )
        fake_db.fail = {"get"}
        assert await service().get_rule_audit_history("r1") == []

    async def test_log_helpers_survive_audit_failure(
        self, fake_db, audit
    ):  # noqa: F811
        audit.log_security_event.side_effect = RuntimeError("down")
        svc = service()
        r = rule(rule_type=nm.ConnectionType.BLOCK_COMMUNICATION)
        await svc._log_rule_creation(r, "admin1")
        await svc._log_rule_deletion(r, "admin1")
        await svc._log_rule_reorder(r, rule(rule_id="n"), "up", "admin1")
        await svc._log_topology_discovery("admin1")
        await svc._log_device_update(MAC_A, {"zone": "iot"}, "admin1")
        assert audit.log_security_event.await_count == 5
        assert len(fake_db.zsets[DatabaseKeys.rule_audits_list_key(r.rule_id)]) == 3


class TestRiskHelpers:
    def test_critical_changes(self):
        svc = service()
        assert svc._identify_critical_changes(None, {}) == ["new_device_creation"]
        changes = svc._identify_critical_changes(
            {"zone": "guest", "device_type": "iot", "parameters": {}},
            {
                "zone": "trusted",
                "device_type": "laptop",
                "parameters": {"subnet": "x", "vlan_id": 5, "firewall_rules": ["a"]},
            },
        )
        assert changes == [
            "zone_change:guest->trusted",
            "type_change:iot->laptop",
            "subnet_modification",
            "vlan_modification",
            "firewall_rules_modified",
        ]

    def test_risk_levels(self):
        svc = service()
        assert svc._assess_update_risk(None, {}) == "medium"
        assert svc._assess_update_risk({"zone": "guest"}, {"zone": "trusted"}) == "high"
        assert svc._assess_update_risk({"zone": "isolation"}, {"zone": "iot"}) == "high"
        assert (
            svc._assess_update_risk(
                {"zone": "iot"}, {"parameters": {"firewall_rules": ["x"]}}
            )
            == "high"
        )
        assert svc._assess_update_risk({"zone": "iot"}, {"zone": "guest"}) == "medium"
        assert svc._assess_update_risk({"zone": "iot"}, {"description": "x"}) == "low"

    def test_compliance_flags(self):
        flags = service()._check_compliance_requirements(
            {
                "description": "x",
                "zone": "iot",
                "parameters": {"firewall_rules": ["a"], "bandwidth_limit": 5},
            }
        )
        assert flags == [
            "personal_data_modification",
            "security_zone_modification",
            "firewall_policy_change",
            "qos_policy_change",
        ]
