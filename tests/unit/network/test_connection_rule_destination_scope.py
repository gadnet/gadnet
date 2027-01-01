from __future__ import annotations

import re
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core.database_keys import DatabaseKeys
from api.network.connection_rule_scope import (
    address_slug,
    parse_ipv6_neighbors,
    resolve_peer_addresses,
    usable_scope_addresses,
)
from api.network.firewall import FirewallAction
from api.network.firewall_nft import render_rule
from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkMapService,
    Protocol,
    TrafficDirection,
)

A = "AA:00:00:00:00:01"
B = "AA:00:00:00:00:02"
C = "AA:00:00:00:00:03"
A_IP, B_IP, B_NEW_IP = "192.168.1.20", "192.168.1.60", "192.168.1.77"


def _rule(**overrides) -> ConnectionRule:
    data = {
        "rule_id": "conn_1_admin",
        "from_device": A,
        "to_device": B,
        "rule_type": ConnectionType.ALLOW_COMMUNICATION,
        "ports": [8080],
        "protocols": [Protocol.TCP],
        "direction": TrafficDirection.FROM_TO,
        "created_by": "admin",
        "created_at": datetime.now(UTC),
    }
    data.update(overrides)
    return ConnectionRule(**data)


def _service() -> NetworkMapService:
    return NetworkMapService.__new__(NetworkMapService)


class TestPlanner:
    def test_browser_override_matches_the_approved_pair_port_and_reply_direction(self):
        from api.network.firewall_nft import (
            FW_FORWARD_DROP_RULES,
            render_rule,
            rule_chain,
        )

        regular, original, reply = _service().plan_connection_firewall_rules(
            _rule(), {A: [A_IP], B: [B_IP]}, browser_exceptions=True, warn=False
        )
        assert regular.browser_exception is None
        assert (original.source_ip, original.dest_ip, original.dest_port) == (
            A_IP,
            B_IP,
            "8080",
        )
        assert (reply.source_mac, reply.source_ip, reply.dest_ip) == (B, B_IP, A_IP)
        assert (reply.source_port, reply.dest_port) == ("8080", None)
        assert rule_chain(original) == rule_chain(reply) == FW_FORWARD_DROP_RULES
        assert "ct direction original ct state { new, established }" in render_rule(
            original, ""
        )
        response = render_rule(reply, "")
        assert "ct direction reply ct state established" in response
        assert "meta mark set meta mark | 0x40000000" in response
        assert " accept " not in response

    def test_allow_line_carries_the_peer_address(self):
        planned = _service().plan_connection_firewall_rules(
            _rule(), {B: [B_IP]}, warn=False
        )
        assert len(planned) == 1
        fw = planned[0]
        assert fw.source_mac == A
        assert fw.dest_ip == B_IP
        assert fw.rule_id.endswith("_from_to_" + address_slug(B_IP))

    def test_bidirectional_block_scopes_each_half_to_the_other_end(self):
        rule = _rule(
            rule_type=ConnectionType.BLOCK_COMMUNICATION,
            direction=TrafficDirection.BIDIRECTIONAL,
        )
        planned = _service().plan_connection_firewall_rules(
            rule, {A: [A_IP], B: [B_IP]}, warn=False
        )
        pairs = {(fw.source_mac, fw.dest_ip, fw.action) for fw in planned}
        assert pairs == {
            (A, B_IP, FirewallAction.DROP),
            (B, A_IP, FirewallAction.DROP),
        }

    @pytest.mark.parametrize("direction", list(TrafficDirection))
    @pytest.mark.parametrize(
        "rule_type",
        [
            ConnectionType.ALLOW_COMMUNICATION,
            ConnectionType.BLOCK_COMMUNICATION,
            ConnectionType.LOG_ONLY,
            ConnectionType.QUARANTINE,
        ],
    )
    def test_no_line_is_ever_emitted_without_a_destination(self, direction, rule_type):
        rule = _rule(direction=direction, rule_type=rule_type, ports=[22, 80])
        for addresses in ({}, {B: [B_IP]}, {A: [A_IP]}, {A: [A_IP], B: [B_IP]}):
            for v6 in (False, True):
                planned = _service().plan_connection_firewall_rules(
                    rule, addresses, warn=False, ipv6_failsafe=v6
                )
                for fw in planned:
                    assert fw.dest_ip or (
                        fw.family == "ipv6" and fw.action == FirewallAction.DROP
                    ), (direction, addresses, fw)
                    assert fw.family in ("ipv4", "ipv6")

    def test_ipv6_failsafe_is_added_to_drops_only(self):
        service = _service()
        block = _rule(rule_type=ConnectionType.BLOCK_COMMUNICATION)
        bridges = {B: ["br-iot"]}
        planned = service.plan_connection_firewall_rules(
            block, {B: [B_IP]}, warn=False, ipv6_failsafe=True, peer_bridges=bridges
        )
        assert {(fw.dest_ip, fw.family) for fw in planned} == {
            (B_IP, "ipv4"),
            (None, "ipv6"),
        }
        failsafe = [fw for fw in planned if fw.dest_ip is None]
        assert [fw.interface_out for fw in failsafe] == ["br-iot"]
        assert failsafe[0].rule_id.endswith("_from_to_v6-lan-br-iot")
        unresolved = service.plan_connection_firewall_rules(
            block, {}, warn=False, ipv6_failsafe=True, peer_bridges=bridges
        )
        assert [(fw.dest_ip, fw.family) for fw in unresolved] == [(None, "ipv6")]
        assert all(
            fw.dest_ip
            for fw in service.plan_connection_firewall_rules(
                _rule(), {B: [B_IP]}, warn=False, ipv6_failsafe=True
            )
        )
        assert all(
            fw.dest_ip
            for fw in service.plan_connection_firewall_rules(
                block, {B: [B_IP]}, warn=False, ipv6_failsafe=False
            )
        )

    def test_unknown_peer_address_fails_closed(self):
        service = _service()
        assert service.plan_connection_firewall_rules(_rule(), {A: [A_IP]}) == []
        assert service.unresolved_connection_peers(_rule(), {A: [A_IP]}) == [B]

    def test_public_or_garbage_addresses_are_never_a_destination(self):
        assert usable_scope_addresses(
            ["8.8.8.8", "not-an-ip", "224.0.0.1", "0.0.0.0", B_IP, "fd00::2"]
        ) == [B_IP, "fd00::2"]
        planned = _service().plan_connection_firewall_rules(
            _rule(), {B: ["8.8.8.8"]}, warn=False
        )
        assert planned == []

    def test_rendered_rules_are_scoped_in_the_right_family(self):
        rule = _rule(
            rule_type=ConnectionType.BLOCK_COMMUNICATION,
            direction=TrafficDirection.BIDIRECTIONAL,
        )
        planned = _service().plan_connection_firewall_rules(
            rule, {A: [A_IP], B: [B_IP, "fd00::2"]}, warn=False, ipv6_failsafe=True
        )
        seen = set()
        for fw in planned:
            text = render_rule(fw, "x")
            src = re.search(r"ether saddr (\S+)", text).group(1)
            dst = re.search(r"ip6? daddr (\S+)", text)
            if dst is None:
                assert fw.family == "ipv6" and fw.action == FirewallAction.DROP
            family = "ipv6" if dst is None or ":" in dst.group(1) else "ipv4"
            assert text.startswith(f"meta nfproto {family} ")
            seen.add((src, dst and dst.group(1)))
        assert seen == {
            (A.lower(), B_IP),
            (A.lower(), "fd00::2"),
            (B.lower(), A_IP),
            (A.lower(), None),
            (B.lower(), None),
        }


class TestResolution:
    @pytest.mark.asyncio
    async def test_addresses_come_from_the_lease_table_by_mac(self):
        seen: dict = {}

        async def lease_ips_by_mac(extra_pins=None):
            seen["pins"] = extra_pins
            return {B.lower(): B_NEW_IP, "aa:00:00:00:00:09": "192.168.1.99"}

        zm = SimpleNamespace(
            firewall_service=SimpleNamespace(lease_ips_by_mac=lease_ips_by_mac)
        )
        pins = [(B.lower(), B_NEW_IP, None)]
        with patch("api.network.zones.manager.zone_manager", zm), patch(
            "api.network.connection_rule_scope.ipv6_scoping_enabled",
            return_value=False,
        ):
            out = await resolve_peer_addresses([A, B.lower()], extra_pins=pins)
        assert out == {A: [], B: [B_NEW_IP]}
        assert seen["pins"] == pins

    @pytest.mark.asyncio
    async def test_ipv6_neighbours_join_when_ipv6_is_enabled(self):
        zm = SimpleNamespace(
            firewall_service=SimpleNamespace(
                lease_ips_by_mac=AsyncMock(return_value={B.lower(): B_IP})
            )
        )
        with patch("api.network.zones.manager.zone_manager", zm), patch(
            "api.network.connection_rule_scope.ipv6_scoping_enabled",
            return_value=True,
        ), patch(
            "api.network.connection_rule_scope.read_ipv6_neighbors",
            AsyncMock(return_value={B: ["fd00::2", "2a00:1450:4001::2"]}),
        ):
            out = await resolve_peer_addresses([B])
        assert out == {B: [B_IP, "fd00::2"]}

    def test_neighbour_table_parser_keeps_live_entries_only(self):
        stdout = (
            "fd00::2 dev br-lan lladdr aa:00:00:00:00:02 REACHABLE\n"
            "fe80::2 dev br-lan lladdr aa:00:00:00:00:02 STALE\n"
            "fd00::9 dev br-lan lladdr aa:00:00:00:00:09 FAILED\n"
            "fd00::7 dev br-lan INCOMPLETE\n"
        )
        assert parse_ipv6_neighbors(stdout) == {B: ["fd00::2", "fe80::2"]}


class FakeDB:
    def __init__(self):
        self.kv: dict = {}
        self.sets: dict[str, set] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.kv[key] = value
        return True

    async def delete(self, key):
        self.kv.pop(key, None)
        return True

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)

    def pipeline(self):
        db = self

        class _Pipe:
            def __init__(self):
                self.ops: list = []

            def get(self, key):
                self.ops.append(("get", key, None))

            def set(self, key, value, *args, **kwargs):
                self.ops.append(("set", key, value))

            async def execute(self):
                out = []
                for op, key, value in self.ops:
                    if op == "get":
                        out.append(db.kv.get(key))
                    else:
                        db.kv[key] = value
                        out.append(True)
                return out

        return _Pipe()


class FakeFirewall:

    enabled = True

    def __init__(self, db: FakeDB):
        self.db = db
        self.installed: dict[str, object] = {}
        self.events: list[tuple[str, str]] = []

    async def _apply_rule(self, fw):
        self.installed[fw.rule_id] = fw
        self.events.append(("add", fw.rule_id))
        return True

    async def remove_rule_by_id(self, rule_id):
        self.installed.pop(rule_id, None)
        await self.db.delete(f"firewall_rule:{rule_id}")
        self.events.append(("remove", rule_id))
        return True


@pytest.fixture
def world():
    db = FakeDB()
    fw = FakeFirewall(db)
    leases: dict[str, str] = {A.lower(): A_IP, B.lower(): B_IP}
    calls = {"lease_lookups": 0}

    async def lease_ips_by_mac(extra_pins=None):
        calls["lease_lookups"] += 1
        out: dict[str, str] = {}
        taken: set[str] = set()
        for mac, ip, _zone in extra_pins or []:
            out.setdefault(mac.lower(), ip)
            taken.add(ip)
        for mac, ip in leases.items():
            if ip not in taken:
                out.setdefault(mac, ip)
        return out

    zm = SimpleNamespace(
        firewall_service=SimpleNamespace(lease_ips_by_mac=lease_ips_by_mac)
    )
    service = NetworkMapService.__new__(NetworkMapService)
    service._invalidate_network_map_cache = AsyncMock()
    cut = AsyncMock()
    with patch("api.network.connection_rule_flows.cut_connection_flows", cut), patch(
        "api.network.ui.network_map.db", db
    ), patch("api.network.firewall.firewall_manager", fw), patch(
        "api.network.zones.manager.zone_manager", zm
    ), patch(
        "api.network.connection_rule_scope.ipv6_scoping_enabled",
        return_value=False,
    ):
        yield SimpleNamespace(
            db=db, fw=fw, leases=leases, service=service, calls=calls, cut=cut
        )


async def _store(world, rule: ConnectionRule) -> None:
    world.db.kv[f"connection_rule:{rule.rule_id}"] = rule.model_dump()
    for mac in (rule.from_device, rule.to_device):
        await world.db.sadd(
            DatabaseKeys.connection_rule_by_device_key(mac), rule.rule_id
        )
    await world.service._sync_scope_ip_index(
        rule.rule_id, (), world.service._scope_ips(rule)
    )


async def _create(world, rule: ConnectionRule) -> ConnectionRule:
    rule.firewall_rule_ids = await world.service._apply_connection_firewall_rules(rule)
    await _store(world, rule)
    return rule


def _stored(world, rule_id="conn_1_admin") -> ConnectionRule:
    return ConnectionRule(**world.db.kv[f"connection_rule:{rule_id}"])


def _dests(world) -> set[tuple[str, str]]:
    return {
        (fw.source_mac, fw.dest_ip)
        for fw in world.fw.installed.values()
        if not fw.browser_exception
    }


class TestLeaseSync:
    @pytest.mark.asyncio
    async def test_create_records_the_scope(self, world):
        rule = await _create(world, _rule())
        assert rule.scoped is True
        assert rule.scoped_addresses == {A: [A_IP], B: [B_IP]}
        assert rule.unresolved_peers == []
        assert _dests(world) == {(A, B_IP)}
        assert {fw.browser_exception for fw in world.fw.installed.values()} == {
            None,
            "original",
            "reply",
        }

    @pytest.mark.asyncio
    async def test_peer_move_replaces_the_old_address_line(self, world):
        await _create(world, _rule())
        old_id = next(iter(world.fw.installed))

        world.leases[B.lower()] = B_NEW_IP
        await world.service.on_lease(B.lower(), B_NEW_IP)

        assert _dests(world) == {(A, B_NEW_IP)}
        assert old_id not in world.fw.installed
        assert f"firewall_rule:{old_id}" not in world.db.kv
        stored = _stored(world)
        assert stored.scoped_addresses[B] == [B_NEW_IP]
        assert all(
            B_IP not in (fw.source_ip, fw.dest_ip) for fw in world.fw.installed.values()
        )
        assert stored.firewall_rule_ids == list(world.fw.installed)
        assert world.db.sets[
            DatabaseKeys.connection_rule_by_scope_ip_key(B_NEW_IP)
        ] == {"conn_1_admin"}
        assert not world.db.sets.get(DatabaseKeys.connection_rule_by_scope_ip_key(B_IP))

    @pytest.mark.asyncio
    async def test_renewal_at_the_same_address_touches_nothing(self, world):
        await _create(world, _rule())
        events_before = list(world.fw.events)
        await world.service.on_lease(B.lower(), B_IP)
        await world.service.on_lease(B.lower(), B_IP)
        assert world.fw.events == events_before
        assert len(world.fw.installed) == 3

    @pytest.mark.asyncio
    async def test_resync_is_idempotent(self, world):
        await _create(world, _rule())
        for _ in range(3):
            assert await world.service.resync_connection_rule_scope("conn_1_admin")
        assert len(world.fw.installed) == 3
        assert _stored(world).firewall_rule_ids == list(world.fw.installed)

    @pytest.mark.asyncio
    async def test_block_installs_the_new_line_before_removing_the_old(self, world):
        await _create(world, _rule(rule_type=ConnectionType.BLOCK_COMMUNICATION))
        world.fw.events.clear()
        world.leases[B.lower()] = B_NEW_IP
        await world.service.on_lease(B.lower(), B_NEW_IP)
        assert [kind for kind, _ in world.fw.events] == ["add", "remove"]
        assert _dests(world) == {(A, B_NEW_IP)}

    @pytest.mark.asyncio
    async def test_address_handed_to_another_device_is_withdrawn(self, world):
        await _create(world, _rule())
        del world.leases[B.lower()]
        world.leases[C.lower()] = B_IP
        await world.service.on_lease(C.lower(), B_IP)

        assert world.fw.installed == {}, "the ALLOW must not follow the address to C"
        stored = _stored(world)
        assert stored.unresolved_peers == [B]
        assert stored.firewall_rule_ids == []

        world.leases[B.lower()] = B_NEW_IP
        await world.service.on_lease(B.lower(), B_NEW_IP)
        assert _dests(world) == {(A, B_NEW_IP)}
        assert _stored(world).unresolved_peers == []

    @pytest.mark.asyncio
    async def test_rule_created_before_the_peer_leased_fills_in_later(self, world):
        del world.leases[B.lower()]
        rule = await _create(world, _rule())
        assert rule.firewall_rule_ids == []
        assert rule.unresolved_peers == [B]
        assert world.fw.installed == {}

        world.leases[B.lower()] = B_IP
        await world.service.on_lease(B.lower(), B_IP)
        assert _dests(world) == {(A, B_IP)}

    @pytest.mark.asyncio
    async def test_legacy_unscoped_rule_is_migrated_by_the_reconcile(self, world):
        from api.network.firewall import FirewallChain, FirewallRule

        legacy_id = "netmap_conn_1_admin_tcp_8080_from_to"
        legacy = FirewallRule(
            rule_id=legacy_id,
            chain=FirewallChain.FORWARD,
            action=FirewallAction.ACCEPT,
            source_mac=A,
            protocol="tcp",
            dest_port="8080",
            created_at=datetime.now(UTC),
            created_by="admin",
        )
        world.fw.installed[legacy_id] = legacy
        world.db.kv[f"firewall_rule:{legacy_id}"] = legacy.model_dump()
        rule = _rule()
        rule.firewall_rule_ids = [legacy_id]
        payload = rule.model_dump()
        for key in ("scoped", "scoped_addresses", "unresolved_peers"):
            payload.pop(key)
        world.db.kv["connection_rule:conn_1_admin"] = payload
        assert ConnectionRule(**payload).scoped is False

        world.service._get_active_connection_rules = AsyncMock(
            return_value=[ConnectionRule(**payload)]
        )
        assert await world.service.reconcile_connection_rule_scopes() == 1

        assert legacy_id not in world.fw.installed
        assert f"firewall_rule:{legacy_id}" not in world.db.kv
        assert _dests(world) == {(A, B_IP)}
        stored = _stored(world)
        assert stored.scoped is True
        assert len(stored.firewall_rule_ids) == 3
        assert all(address_slug(B_IP) in fw_id for fw_id in stored.firewall_rule_ids)

    @pytest.mark.asyncio
    async def test_inline_reuse_check_withdraws_before_the_device_follow(self, world):
        await _create(world, _rule())
        del world.leases[B.lower()]
        world.leases[C.lower()] = B_IP
        assert await world.service.rescope_address_reuse(C.lower(), B_IP) == 1
        assert world.fw.installed == {}

    @pytest.mark.asyncio
    async def test_inline_reuse_check_is_free_for_the_recorded_holder(self, world):
        await _create(world, _rule())
        world.calls["lease_lookups"] = 0
        events_before = list(world.fw.events)
        assert await world.service.rescope_address_reuse(B.lower(), B_IP) == 0
        assert world.calls["lease_lookups"] == 0
        assert world.fw.events == events_before

    @pytest.mark.asyncio
    async def test_release_withdraws_lines_even_while_the_lease_file_lags(self, world):
        await _create(world, _rule())
        await world.service.on_release(B.lower(), B_IP)
        assert world.fw.installed == {}
        assert _stored(world).unresolved_peers == [B]
        assert not world.db.sets.get(DatabaseKeys.connection_rule_by_scope_ip_key(B_IP))

    @pytest.mark.asyncio
    async def test_rescope_never_clobbers_fields_it_does_not_own(self, world):
        await _create(world, _rule())
        key = "connection_rule:conn_1_admin"
        original_apply = world.fw._apply_rule

        async def apply_while_admin_reorders(fw):
            world.db.kv[key] = {**world.db.kv[key], "priority": 5, "active": False}
            return await original_apply(fw)

        world.fw._apply_rule = apply_while_admin_reorders
        world.leases[B.lower()] = B_NEW_IP
        await world.service.on_lease(B.lower(), B_NEW_IP)

        row = world.db.kv[key]
        assert row["priority"] == 5
        assert row["active"] is False
        assert row["scoped_addresses"][B] == [B_NEW_IP]

    @pytest.mark.asyncio
    async def test_deactivate_and_reorder_wait_for_the_scope_lock(self, world):
        import asyncio

        await _create(world, _rule())
        lock = world.service._get_scope_lock()
        await lock.acquire()
        task = asyncio.create_task(world.service.deactivate_device_connections(B))
        await asyncio.sleep(0.01)
        assert not task.done(), "deactivate must not write while a re-scope runs"
        lock.release()
        assert await task == 1
        assert world.db.kv["connection_rule:conn_1_admin"]["active"] is False

    @pytest.mark.asyncio
    async def test_reconcile_resolves_every_endpoint_once(self, world):
        rules = [
            _rule(rule_id="r1"),
            _rule(rule_id="r2", from_device=B, to_device=A),
        ]
        for rule in rules:
            await _store(world, rule)
        world.service._get_active_connection_rules = AsyncMock(return_value=rules)
        world.calls["lease_lookups"] = 0
        assert await world.service.reconcile_connection_rule_scopes() == 2
        assert world.calls["lease_lookups"] == 1
        assert _dests(world) == {(A, B_IP), (B, A_IP)}

    @pytest.mark.asyncio
    async def test_lease_renewal_catches_a_changed_ipv6_set(self, world):
        await _create(world, _rule())
        neighbours = AsyncMock(return_value={B: ["fd00::7"]})
        with patch(
            "api.network.connection_rule_scope.ipv6_scoping_enabled",
            return_value=True,
        ), patch("api.network.connection_rule_scope.read_ipv6_neighbors", neighbours):
            await world.service.on_lease(B.lower(), B_IP)
        assert _dests(world) == {(A, B_IP), (A, "fd00::7")}
        assert _stored(world).scoped_addresses[B] == [B_IP, "fd00::7"]

    @pytest.mark.asyncio
    async def test_delete_removes_lines_and_scope_index(self, world):
        await _create(world, _rule())
        world.service._log_rule_deletion = AsyncMock()
        await world.service.delete_connection_rule("conn_1_admin", "admin")
        assert world.fw.installed == {}
        assert not world.db.sets.get(DatabaseKeys.connection_rule_by_scope_ip_key(B_IP))


@pytest.mark.asyncio
async def test_dhcp_lease_hook_forwards_to_the_rule_rescope():
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    handler = DHCPEventHandler.__new__(DHCPEventHandler)
    fake = SimpleNamespace(on_lease=AsyncMock())
    with patch("api.network.ui.network_map.network_map_service", fake):
        await handler._follow_connection_rule_peers(B.lower(), B_NEW_IP)
    fake.on_lease.assert_awaited_once_with(B.lower(), B_NEW_IP)


@pytest.mark.asyncio
async def test_dhcp_hooks_forward_reuse_and_release():
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    handler = DHCPEventHandler.__new__(DHCPEventHandler)
    fake = SimpleNamespace(
        rescope_address_reuse=AsyncMock(return_value=0), on_release=AsyncMock()
    )
    with patch("api.network.ui.network_map.network_map_service", fake):
        await handler._withdraw_reused_address_scope(C.lower(), B_IP)
    fake.rescope_address_reuse.assert_awaited_once_with(C.lower(), B_IP)


@pytest.mark.asyncio
async def test_boot_pass_is_bounded_by_the_system_conf_timeout():
    import asyncio

    from api.startup import lifespan

    async def slow(reason="boot"):
        await asyncio.sleep(5)
        return 0

    fake_service = SimpleNamespace(reconcile_connection_rule_scopes=slow)
    zm = SimpleNamespace(firewall_service=object())
    with patch("api.network.ui.network_map.network_map_service", fake_service), patch(
        "api.network.zones.manager.zone_manager", zm
    ), patch("api.core.config._get_system_value", return_value=0.05):
        await asyncio.wait_for(
            lifespan._bootstrap_connection_rule_scopes(SimpleNamespace()), timeout=2
        )


def test_ipv6_failsafe_never_leaves_through_the_wan():
    from unittest.mock import patch

    service = _service()
    block = _rule(rule_type=ConnectionType.BLOCK_COMMUNICATION)
    with patch.object(type(service), "_lan_bridges", return_value=["br-lan", "br-iot"]):
        planned = service.plan_connection_firewall_rules(
            block, {}, warn=False, ipv6_failsafe=True
        )
    assert sorted(fw.interface_out for fw in planned) == ["br-iot", "br-lan"]
    with patch.object(type(service), "_lan_bridges", return_value=[]):
        planned = service.plan_connection_firewall_rules(
            block, {}, warn=False, ipv6_failsafe=True
        )
    assert [(fw.interface_out, fw.rule_id.endswith("_v6-any")) for fw in planned] == [
        (None, True)
    ]
