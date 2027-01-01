from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.firewall import (
    FirewallChain,
    FirewallManager,
    FirewallRule,
)
from api.network.firewall_models import ZoneConfig
from api.network.zones.services import firewall_service as fw_svc_mod
from api.network.zones.services.firewall_service import FirewallService

def test_ns05_zoneconfig_carries_flat_ranges():
    zc = ZoneConfig(
        zone_name="iot",
        interface="br-lan",
        subnet="192.168.1.0/24",
        inter_zone_access={"trusted": False},
        flat_mode_ip_start="192.168.1.101",
        flat_mode_ip_end="192.168.1.150",
    )
    assert (zc.flat_mode_ip_start, zc.flat_mode_ip_end) == (
        "192.168.1.101",
        "192.168.1.150",
    )
    assert (
        ZoneConfig(zone_name="x", interface="i", subnet="s").flat_mode_ip_start is None
    )


def test_ns05_to_firewall_zone_config_passes_flat_ranges():
    from api.network.zones.models import NetworkZone

    zone = MagicMock(spec=NetworkZone)
    zone.zone_type = MagicMock()
    zone.zone_id = "iot"
    zone.bridge_name = "br-iot"
    zone.interface_name = "eth1.30"
    zone.subnet = "192.168.30.0/24"
    zone.vlan_id = 30
    zone.inter_zone_access = {"trusted": False}
    zone.internet_access = True
    zone.ipv6_enabled = True
    zone.flat_mode_ip_start = "192.168.1.101"
    zone.flat_mode_ip_end = "192.168.1.150"
    out = NetworkZone.to_firewall_zone_config(
        zone, flat_mode=True, router_subnet="192.168.1.0/24"
    )
    assert out["flat_mode_ip_start"] == "192.168.1.101"
    assert out["flat_mode_ip_end"] == "192.168.1.150"
    assert ZoneConfig(**out).flat_mode_ip_end == "192.168.1.150"
    assert (
        NetworkZone.to_firewall_zone_config(zone, flat_mode=False)["flat_mode_ip_start"]
        is None
    )


def test_ns11_stage1_pool_helpers():
    pool = fw_svc_mod._stage1_pool(
        SimpleNamespace(
            SETUP_LAN_DHCP_START="192.168.1.11", SETUP_LAN_DHCP_END="192.168.1.199"
        )
    )
    assert fw_svc_mod._in_stage1_pool("192.168.1.60", pool)
    assert not fw_svc_mod._in_stage1_pool("192.168.1.4", pool)
    assert not fw_svc_mod._in_stage1_pool("192.168.1.210", pool)
    assert fw_svc_mod._stage1_pool(SimpleNamespace()) is None
    assert not fw_svc_mod._in_stage1_pool("192.168.1.60", None)


@pytest.mark.asyncio
async def test_ns11_redis_only_stage1_lease_is_not_pinned_but_vouched_one_is():
    svc = FirewallService(zones_dict={"isolation": MagicMock(bridge_name="br-lan")})

    class _Db:
        async def mget(self, keys):
            return [await self.get(key) for key in keys]

        async def mget_primary(self, keys):
            return await self.mget(keys)

        async def mget_durable_copies(self, keys):
            return await self.mget_primary(keys), [None] * len(keys)

        async def get(self, key):
            if key.startswith("dhcp_lease:"):
                return {
                    "ip_address": {
                        "aa:aa:aa:aa:aa:01": "192.168.1.60",
                        "aa:aa:aa:aa:aa:02": "192.168.1.4",
                    }[key.split(":", 1)[1]]
                }
            if key.startswith("device_info:"):
                return {"zone": "guest"}
            return None

        async def scan(self, cursor, match="", count=100):
            return (0, ["dhcp_lease:aa:aa:aa:aa:aa:01", "dhcp_lease:aa:aa:aa:aa:aa:02"])

    cfg = SimpleNamespace(
        network=SimpleNamespace(
            DHCP_LEASE_FILES=[],
            SETUP_LAN_DHCP_START="192.168.1.11",
            SETUP_LAN_DHCP_END="192.168.1.199",
        )
    )
    with (
        patch("api.core.database.db", _Db()),
        patch("api.core.config.get_config", return_value=cfg),
    ):
        pins = await svc._collect_lease_pins()
    assert set(pins) == {"192.168.1.4"}

    with (
        patch("api.core.database.db", _Db()),
        patch("api.core.config.get_config", return_value=cfg),
    ):
        pins = await svc._collect_lease_pins(
            extra_pins=[("aa:aa:aa:aa:aa:01", "192.168.1.60", "guest")]
        )
    assert set(pins) == {"192.168.1.4", "192.168.1.60"}


@pytest.mark.asyncio
async def test_ns08_supersede_by_reference_retires_predecessors():
    fm = FirewallManager()
    removed: list[str] = []
    fm.remove_rule_by_id = AsyncMock(
        side_effect=lambda rid: removed.append(rid) or True
    )
    store: dict[str, object] = {"firewall_ref:cert_admin_input_ABC": ["old1", "old2"]}

    async def fake_get(key):
        return store.get(key)

    async def fake_set(key, value, **kw):
        store[key] = value

    with patch("api.network.firewall.db", SimpleNamespace(get=fake_get, set=fake_set)):
        await fm._supersede_by_reference("cert_admin_input_ABC", "new")
    assert removed == ["old1", "old2"]
    assert store["firewall_ref:cert_admin_input_ABC"] == ["new"]


def _cross_bridge_env(fake_fw, store):

    async def fake_get(key, **kw):
        return store.get(key)

    async def fake_set(key, value, **kw):
        store[key] = value

    async def fake_delete(key, **kw):
        store.pop(key, None)

    fake_db = SimpleNamespace(get=fake_get, set=fake_set, delete=fake_delete)
    cfg = SimpleNamespace(
        network=SimpleNamespace(WAN_INTERFACE="eth0", GADNET_PORT=8443)
    )
    fake_nat = MagicMock()
    fake_nat.add_masquerade_rule = AsyncMock(return_value=True)
    fake_nat.remove_rule = AsyncMock(return_value=True)
    return (
        patch("api.network.firewall.firewall_manager", fake_fw),
        patch("api.auth.services.zone_assigner.db", fake_db),
        patch("api.core.database.db", fake_db),
        patch("api.core.config.get_config", return_value=cfg),
        patch("api.network.nat_manager.get_nat_manager", return_value=fake_nat),
    )


@pytest.mark.asyncio
async def test_ns23_cross_bridge_admin_installs_admin_port_input_grant():
    from api.auth.services.zone_assigner import ZoneAssigner

    assigner = ZoneAssigner()
    assigner._logger = MagicMock()
    assigner._find_global_ipv6_for_mac = AsyncMock(return_value=None)

    fake_fw = MagicMock()
    fake_fw.add_ip_based_rule = AsyncMock(return_value=True)
    fake_fw.add_port_rule = AsyncMock(return_value="port_tcp_8443_x")
    fake_fw.exempt_unzoned_source = AsyncMock(return_value=True)
    store: dict[str, object] = {}

    p1, p2, p3, p4, p5 = _cross_bridge_env(fake_fw, store)
    with p1, p2, p3, p4, p5:
        ok = await assigner._create_cross_bridge_admin_rules(
            "192.168.1.76", "08:be:ac:00:53:87"
        )

    assert ok is True
    fake_fw.add_port_rule.assert_awaited_once()
    fake_fw.exempt_unzoned_source.assert_awaited_once_with(
        "192.168.1.76", "08:be:ac:00:53:87"
    )
    kw = fake_fw.add_port_rule.await_args.kwargs
    assert kw["port"] == 8443
    assert kw["protocol"] == "tcp"
    assert kw["source_ip"] == "192.168.1.76"
    assert kw["source_mac"] == "08:be:ac:00:53:87"
    assert kw["duration_hours"] == ZoneAssigner.IPV6_CROSS_BRIDGE_RULE_TTL_HOURS
    assert kw["reference_id"] == "cross_bridge_admin_input_192_168_1_76"
    assert kw["reference_id"] != "cross_bridge_admin_192_168_1_76"
    assert "cross_bridge_admin:192.168.1.76" in store


@pytest.mark.asyncio
async def test_ns23_cross_bridge_without_mac_skips_unzoned_exemption():
    from api.auth.services.zone_assigner import ZoneAssigner

    assigner = ZoneAssigner()
    assigner._logger = MagicMock()
    assigner._find_global_ipv6_for_mac = AsyncMock(return_value=None)

    fake_fw = MagicMock()
    fake_fw.add_ip_based_rule = AsyncMock(return_value=True)
    fake_fw.add_port_rule = AsyncMock(return_value="port_tcp_8443_x")
    fake_fw.exempt_unzoned_source = AsyncMock(return_value=True)
    store: dict[str, object] = {}

    p1, p2, p3, p4, p5 = _cross_bridge_env(fake_fw, store)
    with p1, p2, p3, p4, p5:
        ok = await assigner._create_cross_bridge_admin_rules("192.168.1.76", None)

    assert ok is True
    fake_fw.exempt_unzoned_source.assert_not_awaited()


@pytest.mark.asyncio
async def test_ns23_input_grant_failure_does_not_undo_forward_grant():
    from api.auth.services.zone_assigner import ZoneAssigner

    assigner = ZoneAssigner()
    assigner._logger = MagicMock()
    assigner._find_global_ipv6_for_mac = AsyncMock(return_value=None)

    fake_fw = MagicMock()
    fake_fw.add_ip_based_rule = AsyncMock(return_value=True)
    fake_fw.add_port_rule = AsyncMock(side_effect=RuntimeError("iptables refused"))
    store: dict[str, object] = {}

    p1, p2, p3, p4, p5 = _cross_bridge_env(fake_fw, store)
    with p1, p2, p3, p4, p5:
        ok = await assigner._create_cross_bridge_admin_rules(
            "192.168.1.76", "08:be:ac:00:53:87"
        )

    assert ok is True
    assert "cross_bridge_admin:192.168.1.76" in store
    assert assigner._logger.warning.called


@pytest.mark.asyncio
async def test_ns23_remove_cross_bridge_retires_both_references():
    from api.auth.services.zone_assigner import ZoneAssigner

    assigner = ZoneAssigner()
    assigner._logger = MagicMock()

    removed: list[str] = []
    fake_fw = MagicMock()
    fake_fw.remove_rule_by_id = AsyncMock(
        side_effect=lambda rid: removed.append(rid) or True
    )
    fake_fw.unexempt_unzoned_source = AsyncMock(return_value=1)
    store: dict[str, object] = {
        "firewall_ref:cross_bridge_admin_192_168_1_76": ["fwd1"],
        "firewall_ref:cross_bridge_admin_input_192_168_1_76": ["in1", "in2"],
        "cross_bridge_admin:192.168.1.76": {"ip_address": "192.168.1.76"},
    }

    p1, p2, p3, p4, p5 = _cross_bridge_env(fake_fw, store)
    with p1, p2, p3, p4, p5:
        ok = await assigner.remove_cross_bridge_admin_rules("192.168.1.76")

    assert ok is True
    assert sorted(removed) == ["fwd1", "in1", "in2"]
    fake_fw.unexempt_unzoned_source.assert_awaited_once_with("192.168.1.76")
    assert "firewall_ref:cross_bridge_admin_192_168_1_76" not in store
    assert "firewall_ref:cross_bridge_admin_input_192_168_1_76" not in store


@pytest.mark.asyncio
async def test_ns23_add_port_rule_with_reference_supersedes_and_expires():
    fm = FirewallManager()
    applied: list[FirewallRule] = []

    async def fake_apply(rule):
        applied.append(rule)
        return True

    fm._apply_rule = fake_apply
    removed: list[str] = []
    fm.remove_rule_by_id = AsyncMock(
        side_effect=lambda rid: removed.append(rid) or True
    )
    store: dict[str, object] = {}

    async def fake_get(key, **kw):
        return store.get(key)

    async def fake_set(key, value, **kw):
        store[key] = value

    with (
        patch.object(FirewallManager, "enabled", new=property(lambda self: True)),
        patch("api.network.firewall.db", SimpleNamespace(get=fake_get, set=fake_set)),
        patch(
            "api.network.firewall.audit_logger",
            SimpleNamespace(log_security_event=AsyncMock()),
        ),
    ):
        first = await fm.add_port_rule(
            port=8443,
            source_ip="192.168.1.76",
            source_mac="08:be:ac:00:53:87",
            duration_hours=2,
            reference_id="cross_bridge_admin_input_192_168_1_76",
        )
        second = await fm.add_port_rule(
            port=8443,
            source_ip="192.168.1.76",
            source_mac="08:be:ac:00:53:87",
            duration_hours=2,
            reference_id="cross_bridge_admin_input_192_168_1_76",
        )

    assert first != second
    assert removed == [first]
    assert store["firewall_ref:cross_bridge_admin_input_192_168_1_76"] == [second]
    rule = applied[-1]
    assert rule.chain == FirewallChain.INPUT
    assert rule.dest_port == "8443"
    assert rule.source_ip == "192.168.1.76"
    assert rule.source_mac == "08:be:ac:00:53:87"
    assert rule.temporary is True
    assert rule.expires_at is not None and rule.expires_at > datetime.now(UTC)


@pytest.mark.asyncio
async def test_ns23_cross_bridge_record_vouches_for_transitional_ip():
    svc = FirewallService(zones_dict={"isolation": MagicMock(bridge_name="br-lan")})

    class _Db:
        async def mget(self, keys):
            return [await self.get(key) for key in keys]

        async def mget_primary(self, keys):
            return await self.mget(keys)

        async def mget_durable_copies(self, keys):
            return await self.mget_primary(keys), [None] * len(keys)

        async def get(self, key):
            if key == "dhcp_lease:08:be:ac:00:53:87":
                return {"ip_address": "192.168.1.76"}
            if key == "cross_bridge_admin:192.168.1.76":
                return {
                    "ip_address": "192.168.1.76",
                    "mac_address": "08:be:ac:00:53:87",
                    "zone": "admin",
                }
            return None

        async def scan(self, cursor, match="", count=100):
            if match.startswith("cross_bridge_admin:"):
                return (0, ["cross_bridge_admin:192.168.1.76"])
            return (0, ["dhcp_lease:08:be:ac:00:53:87"])

    cfg = SimpleNamespace(
        network=SimpleNamespace(
            DHCP_LEASE_FILES=[],
            SETUP_LAN_DHCP_START="192.168.1.11",
            SETUP_LAN_DHCP_END="192.168.1.199",
        )
    )
    with (
        patch("api.core.database.db", _Db()),
        patch("api.core.config.get_config", return_value=cfg),
    ):
        pins = await svc._collect_lease_pins()
    assert pins == {"192.168.1.76": ("08:be:ac:00:53:87", "admin")}


_ADMIN_MAC = "08:be:ac:00:53:87"


def _flat_topology_db(store):
    async def fake_get(key, **kw):
        return store.get(key)

    async def fake_set(key, value, **kw):
        store[key] = value

    async def fake_delete(key, **kw):
        store.pop(key, None)

    async def fake_keys(pattern, **kw):
        prefix = pattern.rstrip("*")
        return [k for k in store if k.startswith(prefix)]

    async def fake_mget(keys, **kw):
        return [store.get(k) for k in keys]

    return SimpleNamespace(
        get=fake_get, set=fake_set, delete=fake_delete, keys=fake_keys, mget=fake_mget
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "client_ip,expected",
    [
        ("192.168.1.76", True),
        ("192.168.1.5", False),
        ("192.168.1.2", False),
        ("192.168.1.10", False),
    ],
)
async def test_ns24_flat_mode_gate_uses_admin_range_not_admin_subnet(
    client_ip, expected
):
    from api.auth.services.zone_assigner import ZoneAssigner

    assigner = ZoneAssigner()
    assigner._logger = MagicMock()
    store = {
        "system:network_topology": {"mode": "flat"},
        "network_zone:admin": {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.10",
        },
    }
    cfg = SimpleNamespace(
        network=SimpleNamespace(
            ADMIN_STATIC_IP_START="192.168.5.10", ADMIN_STATIC_IP_END="192.168.5.50"
        )
    )

    def fake_system_value(key, default=None):
        return "192.168.1.0/24" if key == "ADMIN_SUBNET" else default

    with (
        patch("api.auth.services.zone_assigner.db", _flat_topology_db(store)),
        patch("api.core.config._get_system_value", side_effect=fake_system_value),
        patch("api.core.config.get_config", return_value=cfg),
    ):
        assert await assigner._client_ip_needs_cross_bridge(client_ip) is expected


@pytest.mark.asyncio
async def test_ns24_vlan_mode_gate_keeps_subnet_test():
    from api.auth.services.zone_assigner import ZoneAssigner

    assigner = ZoneAssigner()
    assigner._logger = MagicMock()
    store = {"system:network_topology": {"mode": "vlan"}}

    def fake_system_value(key, default=None):
        return "192.168.5.0/24" if key == "ADMIN_SUBNET" else default

    with (
        patch("api.auth.services.zone_assigner.db", _flat_topology_db(store)),
        patch("api.core.config._get_system_value", side_effect=fake_system_value),
    ):
        assert await assigner._client_ip_needs_cross_bridge("192.168.1.76") is True
        assert await assigner._client_ip_needs_cross_bridge("192.168.5.20") is False


@pytest.mark.asyncio
async def test_ns24_vlan_transition_side_effects_keep_cross_bridge_and_nudge():
    from api.registration.certificate._helpers import vlan_transition as vt

    store = {f"dhcp_lease:{_ADMIN_MAC}": {"ip_address": "192.168.1.76"}}
    executed: list[list[str]] = []

    async def fake_exec(cmd, **kw):
        executed.append(list(cmd))
        return SimpleNamespace(return_code=0, stdout="", stderr="")

    remove = AsyncMock(return_value=True)
    nudge = AsyncMock(return_value="arp")
    with (
        patch("api.core.database.db", _flat_topology_db(store)),
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            side_effect=fake_exec,
        ),
        patch(
            "api.auth.services.zone_assigner.zone_assigner."
            "remove_cross_bridge_admin_rules",
            remove,
        ),
        patch(
            "api.network.zones.services.dhcp_service.DHCPService.nudge_client_redhcp",
            nudge,
        ),
    ):
        await vt.execute_vlan_transition_side_effects(
            "192.168.1.76", "192.168.1.2", "CERT-VERIFY"
        )

    assert ["dhcp_release", "br-lan", "192.168.1.76", _ADMIN_MAC] in executed
    remove.assert_not_awaited()
    nudge.assert_awaited_once_with(_ADMIN_MAC, "192.168.1.76")


@pytest.mark.asyncio
async def test_ns24_dhcp_event_on_admin_range_ip_retires_previous_cross_bridge():
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    store = {
        "cross_bridge_admin:192.168.1.76": {
            "ip_address": "192.168.1.76",
            "mac_address": _ADMIN_MAC,
            "zone": "admin",
        },
        "cross_bridge_admin:192.168.1.90": {
            "ip_address": "192.168.1.90",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "zone": "admin",
        },
    }
    remove = AsyncMock(return_value=True)
    with (
        patch("api.network.infrastructure.dhcp_events.db", _flat_topology_db(store)),
        patch(
            "api.auth.services.zone_assigner.zone_assigner."
            "remove_cross_bridge_admin_rules",
            remove,
        ),
    ):
        retired = await DHCPEventHandler()._retire_cross_bridge_for_previous_ips(
            _ADMIN_MAC.upper(), "192.168.1.2"
        )

    assert retired == 1
    remove.assert_awaited_once_with("192.168.1.76")


@pytest.mark.asyncio
async def test_ns24_dhcp_event_does_not_retire_grant_for_current_ip():
    from api.network.infrastructure.dhcp_events import DHCPEventHandler

    store = {
        "cross_bridge_admin:192.168.1.76": {
            "ip_address": "192.168.1.76",
            "mac_address": _ADMIN_MAC,
        }
    }
    remove = AsyncMock(return_value=True)
    with (
        patch("api.network.infrastructure.dhcp_events.db", _flat_topology_db(store)),
        patch(
            "api.auth.services.zone_assigner.zone_assigner."
            "remove_cross_bridge_admin_rules",
            remove,
        ),
    ):
        retired = await DHCPEventHandler()._retire_cross_bridge_for_previous_ips(
            _ADMIN_MAC, "192.168.1.76"
        )
    assert retired == 0
    remove.assert_not_awaited()


@pytest.mark.asyncio
async def test_ns24_reconciler_self_heals_missing_cross_bridge_record():
    from api.auth.services.ip_reconciler import IPReconciler

    rec = IPReconciler()
    rec._logger = MagicMock()
    store: dict[str, object] = {}
    create = AsyncMock(return_value=True)
    with (
        patch("api.auth.services.ip_reconciler.db", _flat_topology_db(store)),
        patch(
            "api.auth.services.zone_assigner.zone_assigner."
            "_create_cross_bridge_admin_rules",
            create,
        ),
    ):
        assert await rec._ensure_cross_bridge_grant(_ADMIN_MAC, "192.168.1.76")
        create.assert_awaited_once_with("192.168.1.76", _ADMIN_MAC)

        store["cross_bridge_admin:192.168.1.76"] = {"ip_address": "192.168.1.76"}
        assert not await rec._ensure_cross_bridge_grant(_ADMIN_MAC, "192.168.1.76")
        create.assert_awaited_once()


@pytest.mark.asyncio
async def test_ns24_reconciler_nudges_stale_setup_pool_lease_without_release():
    from api.auth.services.ip_reconciler import IPReconciler

    rec = IPReconciler()
    rec._logger = MagicMock()
    rec._phase_a_macs = set()
    store = {
        "cert_ip_binding:device:dev-1": {
            "zone": "admin",
            "mac_address": _ADMIN_MAC,
            "ip_address": "192.168.1.2",
        },
        "network_zone:admin": {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.10",
        },
    }
    cfg = SimpleNamespace(
        network=SimpleNamespace(
            SETUP_LAN_DHCP_START="192.168.1.11",
            SETUP_LAN_DHCP_END="192.168.1.199",
            IP_RECONCILER_MIN_GAP_SECONDS=120,
        )
    )
    dhcp_svc = MagicMock()
    dhcp_svc.generate_flat_mode_hosts = AsyncMock(return_value=False)
    dhcp_svc.reload_dnsmasq = AsyncMock()
    dhcp_svc.verify_admin_pin_present = AsyncMock(return_value=True)
    dhcp_svc.ensure_admin_pin = AsyncMock(return_value=True)
    dhcp_svc.release_and_remove_lease = AsyncMock(return_value=False)
    dhcp_svc.nudge_client_redhcp = AsyncMock(return_value="arp")
    ensure_grant = AsyncMock(return_value=True)

    with (
        patch("api.auth.services.ip_reconciler.db", _flat_topology_db(store)),
        patch(
            "api.core.admin_state.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch("api.core.config.get_config", return_value=cfg),
        patch.object(rec, "_get_lease_ip", AsyncMock(return_value="192.168.1.76")),
        patch.object(rec, "_is_device_in_transition", AsyncMock(return_value=False)),
        patch.object(rec, "_ensure_cross_bridge_grant", ensure_grant),
    ):
        await rec._reconcile_admin_devices(is_flat=True, dhcp_svc=dhcp_svc)
        await rec._reconcile_admin_devices(is_flat=True, dhcp_svc=dhcp_svc)

    assert ensure_grant.await_count == 2
    assert ensure_grant.await_args.args == (_ADMIN_MAC, "192.168.1.76")
    dhcp_svc.release_and_remove_lease.assert_awaited()
    dhcp_svc.nudge_client_redhcp.assert_awaited_once_with(_ADMIN_MAC, "192.168.1.76")
    assert f"ip_reconciler:nudged:{_ADMIN_MAC}" in store
