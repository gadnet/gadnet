from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_auth_helpers import FakeDb, install_db

from api.auth.services.firewall_result import FirewallRuleCreationResult
from api.auth.services.zone_assigner import ZoneAssigner, xbridge_v6_script

za_mod = importlib.import_module("api.auth.services.zone_assigner")

MAC = "AA:BB:CC:DD:EE:01"
UUID = "12345678-1234-1234-1234-123456789abc"


@pytest.fixture
def db(monkeypatch):
    return install_db(monkeypatch)


@pytest.fixture
def za():
    return ZoneAssigner()


def _binding_mgr(reserved="192.168.1.5", prior=None):
    mgr = MagicMock()
    mgr.get_binding_by_uuid = AsyncMock(return_value=prior)
    mgr.reserve_static_ip_for_certificate = AsyncMock(return_value=reserved)
    mgr.bind = AsyncMock(return_value=True)
    return mgr


def _zone_mgr():
    zm = MagicMock()
    zm.assign_device_to_zone = AsyncMock(return_value=True)
    zm.assign_device_by_certificate = AsyncMock(return_value=True)
    return zm


class _Patched:

    def __init__(self, za, *, mac=MAC, binding=None, zm=None, fw=None, passkey=False):
        self.binding = binding or _binding_mgr()
        self.zm = zm or _zone_mgr()
        self.fw = fw or FirewallRuleCreationResult(
            success=True, setup_ap_rule_ok=True, static_ip_rule_ok=True
        )
        self.dhcp = MagicMock()
        self.dhcp.generate_flat_mode_hosts = AsyncMock(return_value=True)
        self.dhcp.verify_admin_pin_present = AsyncMock(return_value=True)
        self._patches = [
            patch("api.certificates.network.cert_ip_binding_manager", self.binding),
            patch("api.network.zones.zone_manager", self.zm),
            patch(
                "api.certificates.network.ip_binding.is_passkey_cert",
                AsyncMock(return_value=passkey),
            ),
            patch.object(za, "_get_mac_from_ip", AsyncMock(return_value=mac)),
            patch.object(za, "_reload_dnsmasq", AsyncMock(return_value=True)),
            patch.object(
                za, "_pre_create_firewall_rules", AsyncMock(return_value=self.fw)
            ),
            patch.object(
                za, "_client_ip_needs_cross_bridge", AsyncMock(return_value=True)
            ),
            patch.object(
                za, "_create_cross_bridge_admin_rules", AsyncMock(return_value=True)
            ),
            patch(
                "api.network.zones.services.dhcp_service.DHCPService",
                MagicMock(return_value=self.dhcp),
            ),
        ]

    def __enter__(self):
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in reversed(self._patches):
            p.stop()


def test_xbridge_v6_script_rejects_ipv4_and_builds_for_ipv6():
    with pytest.raises(ValueError):
        xbridge_v6_script("192.168.1.5", 60)
    script = xbridge_v6_script("fd00::5", 0)
    text = script.render()
    assert "fd00::5" in text
    assert "XBRIDGE" in text.upper()


async def test_assign_admin_device_full_success(za, db):
    with _Patched(za, passkey=True) as p:
        xbridge = za._create_cross_bridge_admin_rules
        result = await za.assign_admin_device(
            UUID, "SERIAL1234567890ABCD", "boss", "192.168.1.76"
        )
    assert result.success is True
    assert result.mac_assigned and result.cert_assigned
    assert result.reserved_ip == "192.168.1.5"
    assert result.dhcp_renewal_required is True
    assert db.store[f"mac_cert_binding:{MAC.lower()}"]["device_uuid"] == UUID
    token = db.store[f"zone_transition:device:{UUID}"]
    assert token["status"] == "completed"
    assert (
        db.store["zone_transition:SERIAL1234567890ABCD"]["target_ip"] == "192.168.1.5"
    )
    assert (
        db.store["ip_cert_binding:192.168.1.76"]["source"] == "zone_assigner_current_ip"
    )
    assert db.expires["ip_cert_binding:192.168.1.76"] == 28800
    assert p.binding.bind.await_args.kwargs["two_fa_verified"] is True
    assert p.binding.bind.await_args.kwargs["two_fa_method"] == "webauthn"
    assert (
        p.zm.assign_device_by_certificate.await_args.kwargs["create_firewall_rule"]
        is False
    )
    xbridge.assert_awaited_once_with("192.168.1.76", MAC)
    assert "index:device_info" in db.sets


async def test_assign_admin_device_prior_2fa_kept_and_existing_device_info(za, db):
    from api.core.database_keys import DatabaseKeys

    key = DatabaseKeys.device_info_key(MAC)
    db.store[key] = {"mac_address": MAC, "is_online": False}
    prior = SimpleNamespace(two_fa_verified=True, two_fa_method="pin", mac_address=MAC)
    with _Patched(za, binding=_binding_mgr(prior=prior)) as p:
        result = await za.assign_admin_device(
            UUID, "SER", "boss", "192.168.1.76", zone="trusted"
        )
    assert result.success is True
    assert p.binding.bind.await_args.kwargs["two_fa_method"] == "pin"
    assert db.store[key]["is_online"] is True
    assert db.store[key]["zone"] == "trusted"
    assert db.store[key]["target_ip"] == "192.168.1.5"


async def test_assign_admin_device_recovers_mac_from_binding(za, db):
    prior = SimpleNamespace(two_fa_verified=False, two_fa_method=None, mac_address=MAC)
    with _Patched(za, mac=None, binding=_binding_mgr(prior=prior)) as p:
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.mac_assigned is True
    p.zm.assign_device_to_zone.assert_awaited_once()
    assert p.zm.assign_device_to_zone.await_args.kwargs["device_mac"] == MAC


async def test_assign_admin_device_without_mac_fails_admin_postcondition(za, db):
    db.store["device_info:other"] = {"ip_address": "192.168.1.76"}
    with _Patched(za, mac=None, binding=_binding_mgr(reserved=None)):
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is False
    assert result.mac_lookup_failed is True
    assert "MAC resolution failed" in result.error_message
    assert db.store["device_info:other"]["zone"] == "admin"


async def test_assign_admin_device_without_mac_creates_ip_keyed_info(za, db):
    with _Patched(za, mac=None):
        result = await za.assign_admin_device(
            UUID, "SER", "boss", "192.168.1.76", zone="trusted"
        )
    assert result.success is True
    info = db.store["device_info:ip:192.168.1.76"]
    assert info["target_ip"] == "192.168.1.5"


async def test_assign_admin_device_pin_verification_failure(za, db):
    with _Patched(za) as p:
        p.dhcp.verify_admin_pin_present = AsyncMock(return_value=False)
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is False
    assert result.pin_verification_failed is True
    assert "pin verification failed" in result.error_message


async def test_assign_admin_device_pin_verification_raises(za, db):
    with _Patched(za) as p:
        p.dhcp.generate_flat_mode_hosts = AsyncMock(side_effect=OSError("boom"))
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.pin_verification_failed is True


async def test_assign_admin_device_aborts_when_static_rule_fails(za, db):
    fw = FirewallRuleCreationResult(
        success=False, setup_ap_rule_ok=True, static_ip_rule_ok=False, errors=["x"]
    )
    with _Patched(za, fw=fw):
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is False
    assert "static IP rule failed" in result.error_message
    assert result.transition_token_created is False


async def test_assign_admin_device_both_assignments_fail(za, db):
    zm = _zone_mgr()
    zm.assign_device_to_zone = AsyncMock(side_effect=RuntimeError("mac"))
    zm.assign_device_by_certificate = AsyncMock(side_effect=RuntimeError("cert"))
    binding = _binding_mgr()
    binding.bind = AsyncMock(side_effect=RuntimeError("bind"))
    binding.get_binding_by_uuid = AsyncMock(side_effect=RuntimeError("lookup"))
    with _Patched(za, zm=zm, binding=binding):
        result = await za.assign_admin_device(
            UUID, "SER", "boss", "192.168.1.76", zone="trusted"
        )
    assert result.success is False
    assert result.transition_token_created is True
    assert db.store[f"zone_transition:device:{UUID}"]["status"] == "pending"


async def test_get_mac_from_ip_prefers_dhcp_lease(za, db):
    db.store["dhcp_lease_by_ip:192.168.1.9"] = {"mac_address": "aa:bb:cc:dd:ee:09"}
    assert await za._get_mac_from_ip("192.168.1.9") == "aa:bb:cc:dd:ee:09"


async def test_get_mac_from_ip_leasefile_then_seeds_cache(za, db):
    content = b"1700000000 aa:bb:cc:dd:ee:0a 192.168.1.10 host *\nshort\n"
    with patch(
        "api.infrastructure.system.privileged.priv_read_async",
        AsyncMock(return_value=content),
    ):
        mac = await za._get_mac_from_ip("192.168.1.10")
    assert mac == "aa:bb:cc:dd:ee:0a"
    assert db.store["dhcp_lease_by_ip:192.168.1.10"] == {"mac_address": mac}
    assert db.store[f"dhcp_lease:{mac}"]["source"] == "zone_assigner_leasefile_seed"


async def test_get_mac_from_ip_falls_back_to_arp_and_neigh(za, db):
    with (
        patch(
            "api.infrastructure.system.privileged.priv_read_async",
            AsyncMock(side_effect=FileNotFoundError()),
        ),
        patch.object(za, "_ping_to_populate_arp", AsyncMock()),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=None)),
        patch.object(za, "_get_mac_from_ip_neigh", AsyncMock(side_effect=[None, MAC])),
        patch("asyncio.sleep", AsyncMock()),
    ):
        mac = await za._get_mac_from_ip("192.168.1.11", retries=3, delay=0)
    assert mac == MAC


async def test_get_mac_from_ip_gives_up(za, db):
    with (
        patch(
            "api.infrastructure.system.privileged.priv_read_async",
            AsyncMock(side_effect=FileNotFoundError()),
        ),
        patch.object(za, "_ping_to_populate_arp", AsyncMock()) as ping,
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=None)),
        patch.object(za, "_get_mac_from_ip_neigh", AsyncMock(return_value=None)),
        patch("asyncio.sleep", AsyncMock()),
    ):
        mac = await za._get_mac_from_ip("192.168.1.11", retries=3, delay=0)
    assert mac is None
    assert ping.await_count == 2


async def test_get_mac_from_ip_arp_hit(za, db):
    with (
        patch(
            "api.infrastructure.system.privileged.priv_read_async",
            AsyncMock(side_effect=FileNotFoundError()),
        ),
        patch.object(za, "_ping_to_populate_arp", AsyncMock()),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=MAC)),
    ):
        assert await za._get_mac_from_ip("192.168.1.11", retries=1) == MAC


async def test_get_mac_from_ip_retry_finds_lease_or_leasefile(za, db):
    lease_calls = AsyncMock(side_effect=[None, MAC])
    with (
        patch.object(za, "_get_mac_from_dhcp_lease", lease_calls),
        patch.object(
            za, "_get_mac_from_dnsmasq_leasefiles", AsyncMock(return_value=None)
        ),
        patch.object(za, "_ping_to_populate_arp", AsyncMock()),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=None)),
        patch.object(za, "_get_mac_from_ip_neigh", AsyncMock(return_value=None)),
    ):
        assert await za._get_mac_from_ip("192.168.1.11", retries=1) == MAC
    files = AsyncMock(side_effect=[None, MAC])
    with (
        patch.object(za, "_get_mac_from_dhcp_lease", AsyncMock(return_value=None)),
        patch.object(za, "_get_mac_from_dnsmasq_leasefiles", files),
        patch.object(za, "_ping_to_populate_arp", AsyncMock()),
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=None)),
        patch.object(za, "_get_mac_from_ip_neigh", AsyncMock(return_value=None)),
        patch.object(za, "_seed_lease_cache", AsyncMock()) as seed,
    ):
        assert await za._get_mac_from_ip("192.168.1.11", retries=1) == MAC
    seed.assert_awaited_once_with(MAC, "192.168.1.11")


async def test_leasefiles_skip_privileged_errors_and_bad_lines(za):
    from api.infrastructure.system.privileged import PrivilegedOperationError

    with patch(
        "api.infrastructure.system.privileged.priv_read_async",
        AsyncMock(
            side_effect=[PrivilegedOperationError("read", 1, "deny"), RuntimeError("x")]
        ),
    ):
        assert await za._get_mac_from_dnsmasq_leasefiles("192.168.1.2") is None
    content = b"1 not-a-mac 192.168.1.2 h *\n1 aa:bb:cc:dd:ee:ff 192.168.1.3 h *\n"
    with patch(
        "api.infrastructure.system.privileged.priv_read_async",
        AsyncMock(return_value=content),
    ):
        assert await za._get_mac_from_dnsmasq_leasefiles("192.168.1.2") is None


async def test_dhcp_lease_scan_fallback(za, db):
    db.store["dhcp_lease_by_ip:192.168.1.20"] = {"mac_address": "bogus"}
    db.store["dhcp_lease:aa:bb:cc:dd:ee:20"] = {"ip_address": "192.168.1.20"}
    db.store["dhcp_lease:aa:bb:cc:dd:ee:21"] = {"ip_address": "192.168.1.21"}
    assert await za._get_mac_from_dhcp_lease("192.168.1.20") == "aa:bb:cc:dd:ee:20"
    assert await za._get_mac_from_dhcp_lease("192.168.1.99") is None


async def test_dhcp_lease_lookup_swallow_errors(za, monkeypatch):
    broken = FakeDb()
    broken.get = AsyncMock(side_effect=RuntimeError("redis down"))
    install_db(monkeypatch, broken)
    assert await za._get_mac_from_dhcp_lease("192.168.1.20") is None


async def test_seed_lease_cache_swallows(za, monkeypatch):
    broken = FakeDb()
    broken.set = AsyncMock(side_effect=RuntimeError("down"))
    install_db(monkeypatch, broken)
    await za._seed_lease_cache(MAC, "192.168.1.2")
    broken.set.assert_awaited_once()


async def test_ping_refuses_non_ip(za):
    ce = MagicMock()
    ce.execute_validated_command = AsyncMock()
    with patch("api.infrastructure.system.command_executor.CommandExecutor", ce):
        await za._ping_to_populate_arp("-c evil")
    ce.execute_validated_command.assert_not_awaited()


async def test_ping_arping_success_with_interface(za):
    ce = MagicMock()
    ce.execute_validated_command = AsyncMock(
        return_value=SimpleNamespace(return_code=0)
    )
    run = AsyncMock()
    with (
        patch("api.infrastructure.system.command_executor.CommandExecutor", ce),
        patch.object(za, "_get_lan_interface", AsyncMock(return_value="br-lan")),
        patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout", run
        ),
    ):
        await za._ping_to_populate_arp("192.168.1.5")
    cmd = ce.execute_validated_command.await_args.kwargs["cmd"]
    assert cmd == ["arping", "-c", "1", "-w", "2", "-I", "br-lan", "192.168.1.5"]
    run.assert_not_awaited()


async def test_ping_falls_back_to_ping(za):
    ce = MagicMock()
    ce.execute_validated_command = AsyncMock(
        return_value=SimpleNamespace(return_code=1)
    )
    run = AsyncMock(return_value=(0, b"", b""))
    with (
        patch("api.infrastructure.system.command_executor.CommandExecutor", ce),
        patch.object(za, "_get_lan_interface", AsyncMock(return_value="BAD IFACE")),
        patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout", run
        ),
    ):
        await za._ping_to_populate_arp("192.168.1.5")
    assert ce.execute_validated_command.await_args.kwargs["cmd"] == [
        "arping",
        "-c",
        "1",
        "-w",
        "2",
        "192.168.1.5",
    ]
    assert run.await_args.args[0] == ["ping", "-c", "1", "-W", "1", "192.168.1.5"]
    ce.execute_validated_command = AsyncMock(side_effect=RuntimeError("x"))
    with (
        patch("api.infrastructure.system.command_executor.CommandExecutor", ce),
        patch.object(za, "_get_lan_interface", AsyncMock(return_value=None)),
        patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
            AsyncMock(side_effect=RuntimeError("y")),
        ) as run2,
    ):
        await za._ping_to_populate_arp("192.168.1.5")
    run2.assert_awaited_once()


async def test_get_lan_interface(za):
    target = "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
    with patch(target, AsyncMock(return_value=(0, b"192.168.1.5 dev br-x src 1", b""))):
        assert await za._get_lan_interface("192.168.1.5") == "br-x"
    with patch(target, AsyncMock(side_effect=RuntimeError("x"))):
        assert await za._get_lan_interface("192.168.1.5") == "br-lan"


async def test_get_mac_from_ip_neigh(za):
    target = "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
    out = b"192.168.1.5 dev br-lan lladdr aa:bb:cc:dd:ee:05 REACHABLE\n"
    with patch(target, AsyncMock(return_value=(0, out, b""))):
        assert await za._get_mac_from_ip_neigh("192.168.1.5") == "aa:bb:cc:dd:ee:05"
    with patch(target, AsyncMock(return_value=(1, b"", b""))):
        assert await za._get_mac_from_ip_neigh("192.168.1.5") is None
    with patch(target, AsyncMock(side_effect=RuntimeError("x"))):
        assert await za._get_mac_from_ip_neigh("192.168.1.5") is None


async def test_reload_dnsmasq(za):
    svc = MagicMock()
    svc.reload_dnsmasq_debounced = AsyncMock(return_value=True)
    target = "api.network.zones.services.dhcp_service.DHCPService"
    with patch(target, MagicMock(return_value=svc)):
        assert await za._reload_dnsmasq() is True
    with patch(target, MagicMock(side_effect=RuntimeError("x"))):
        assert await za._reload_dnsmasq() is False


async def test_pre_create_firewall_rules_variants(za):
    fw = MagicMock()
    fw.add_certificate_rule = AsyncMock(return_value=True)
    with patch("api.network.firewall.firewall_manager", fw):
        ok = await za._pre_create_firewall_rules(
            "S", "192.168.100.5", "192.168.1.5", "admin"
        )
        assert ok.success and ok.static_ip_rule_ok and ok.setup_ap_rule_ok
        assert (
            fw.add_certificate_rule.await_args.kwargs["certificate_serial"]
            == "S_static"
        )

        same = await za._pre_create_firewall_rules(
            "S", "192.168.1.5", "192.168.1.5", "admin"
        )
        assert same.static_ip_rule_ok is True

        fw.add_certificate_rule = AsyncMock(
            side_effect=[RuntimeError("a"), RuntimeError("b")]
        )
        bad = await za._pre_create_firewall_rules(
            "S", "192.168.100.5", "192.168.1.5", "admin"
        )
    assert bad.success is False
    assert bad.setup_ap_rule_ok is False and bad.static_ip_rule_ok is False
    assert len(bad.errors) == 2


def _firewall_mock(success=True):
    fw = MagicMock()
    fw.add_ip_based_rule = AsyncMock(return_value=success)
    fw.add_port_rule = AsyncMock(return_value=True)
    fw.exempt_unzoned_source = AsyncMock(return_value=True)
    fw.unexempt_unzoned_source = AsyncMock(return_value=True)
    fw.remove_rule_by_id = AsyncMock(return_value=True)
    return fw


async def test_create_cross_bridge_admin_rules_success(za, db):
    fw = _firewall_mock()
    nat = MagicMock()
    nat.add_masquerade_rule = AsyncMock(return_value=True)
    with (
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.network.nat_manager.get_nat_manager", MagicMock(return_value=nat)),
        patch.object(
            za, "_find_global_ipv6_for_mac", AsyncMock(return_value="fd00::9")
        ),
        patch.object(za, "_install_ipv6_cross_bridge_rule", AsyncMock()) as v6,
    ):
        assert await za._create_cross_bridge_admin_rules("192.168.1.76", MAC) is True
    v6.assert_awaited_once_with("fd00::9")
    rec = db.store["cross_bridge_admin:192.168.1.76"]
    assert rec["ip_address_v6"] == "fd00::9"
    assert db.expires["cross_bridge_admin:192.168.1.76"] == 2 * 3600 + 3600
    assert fw.add_port_rule.await_args.kwargs["reference_id"] == (
        "cross_bridge_admin_input_192_168_1_76"
    )
    assert (
        nat.add_masquerade_rule.await_args.kwargs["source_address"] == "192.168.1.76/32"
    )


async def test_create_cross_bridge_admin_rules_degraded(za, db):
    fw = _firewall_mock()
    fw.add_port_rule = AsyncMock(side_effect=RuntimeError("port"))
    fw.exempt_unzoned_source = AsyncMock(side_effect=RuntimeError("ex"))
    with (
        patch("api.network.firewall.firewall_manager", fw),
        patch(
            "api.network.nat_manager.get_nat_manager",
            MagicMock(side_effect=RuntimeError("nat")),
        ),
        patch.object(
            za, "_find_global_ipv6_for_mac", AsyncMock(side_effect=RuntimeError("v6"))
        ),
    ):
        assert await za._create_cross_bridge_admin_rules("192.168.1.76", MAC) is True
    assert db.store["cross_bridge_admin:192.168.1.76"]["ip_address_v6"] is None

    with (
        patch("api.network.firewall.firewall_manager", fw),
        patch(
            "api.network.nat_manager.get_nat_manager",
            MagicMock(return_value=MagicMock(add_masquerade_rule=AsyncMock())),
        ),
        patch.object(
            za, "_find_global_ipv6_for_mac", AsyncMock(return_value="fd00::1")
        ),
        patch.object(
            za, "_install_ipv6_cross_bridge_rule", AsyncMock(side_effect=RuntimeError())
        ),
    ):
        assert await za._create_cross_bridge_admin_rules("192.168.1.77", MAC) is True


async def test_create_cross_bridge_admin_rules_refused(za, db):
    fw = _firewall_mock(success=False)
    with patch("api.network.firewall.firewall_manager", fw):
        assert await za._create_cross_bridge_admin_rules("192.168.1.76", None) is False
    assert "cross_bridge_admin:192.168.1.76" not in db.store
    fw.add_ip_based_rule = AsyncMock(side_effect=RuntimeError("x"))
    with patch("api.network.firewall.firewall_manager", fw):
        assert await za._create_cross_bridge_admin_rules("192.168.1.76", None) is False


async def test_remove_cross_bridge_admin_rules(za, db):
    db.store["firewall_ref:cross_bridge_admin_192_168_1_76"] = ["r1", "r2"]
    db.store["firewall_ref:cross_bridge_admin_input_192_168_1_76"] = ["r3"]
    db.store["cross_bridge_admin:192.168.1.76"] = {"x": 1}
    fw = _firewall_mock()
    nat = MagicMock()
    nat.remove_rule = AsyncMock(return_value=True)
    with (
        patch("api.network.firewall.firewall_manager", fw),
        patch("api.network.nat_manager.get_nat_manager", MagicMock(return_value=nat)),
    ):
        assert await za.remove_cross_bridge_admin_rules("192.168.1.76") is True
    assert [c.args[0] for c in fw.remove_rule_by_id.await_args_list] == [
        "r1",
        "r2",
        "r3",
    ]
    assert "cross_bridge_admin:192.168.1.76" not in db.store
    nat.remove_rule.assert_awaited_once_with("cross_bridge_admin_192_168_1_76")


async def test_remove_cross_bridge_admin_rules_tolerates_failures(za, db):
    db.store["firewall_ref:cross_bridge_admin_192_168_1_76"] = ["r1"]
    fw = _firewall_mock()
    fw.remove_rule_by_id = AsyncMock(side_effect=RuntimeError("x"))
    fw.unexempt_unzoned_source = AsyncMock(side_effect=RuntimeError("y"))
    with (
        patch("api.network.firewall.firewall_manager", fw),
        patch(
            "api.network.nat_manager.get_nat_manager",
            MagicMock(side_effect=RuntimeError("nat")),
        ),
    ):
        assert await za.remove_cross_bridge_admin_rules("192.168.1.76") is True


async def test_find_global_ipv6_for_mac(za):
    out = (
        "fe80::1 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
        "short line\n"
        "fd00::2 dev br-lan FAILED\n"
        "fd00::3 dev br-lan lladdr 11:22:33:44:55:66 REACHABLE\n"
        "fd00::4 dev br-lan lladdr aa:bb:cc:dd:ee:01 FAILED\n"
        "nonsense dev br-lan lladdr aa:bb:cc:dd:ee:01 STALE\n"
        "10.0.0.1 dev br-lan lladdr aa:bb:cc:dd:ee:01 STALE\n"
        "fd00::5 dev br-lan lladdr aa:bb:cc:dd:ee:01 DELAY\n"
    )
    target = "api.network.zones.utils._execute_validated_command"
    with patch(target, AsyncMock(return_value=(0, out, ""))):
        assert await za._find_global_ipv6_for_mac(MAC) == "fd00::5"
        assert await za._find_global_ipv6_for_mac("  ") is None
    with patch(target, AsyncMock(return_value=(1, "", ""))):
        assert await za._find_global_ipv6_for_mac(MAC) is None
    with patch(
        target,
        AsyncMock(
            return_value=(0, "fe80::1 dev x lladdr aa:bb:cc:dd:ee:01 REACHABLE", "")
        ),
    ):
        assert await za._find_global_ipv6_for_mac(MAC) is None


async def test_client_ip_needs_cross_bridge_vlan_and_flat(za, db):
    assert await za._client_ip_needs_cross_bridge("not-ip") is False
    with patch("api.core.config._get_system_value", return_value="192.168.5.0/24"):
        assert await za._client_ip_needs_cross_bridge("192.168.5.7") is False
        assert await za._client_ip_needs_cross_bridge("192.168.1.7") is True

    from api.network.services.topology_detector import NetworkTopology

    db.store["system:network_topology"] = {"mode": NetworkTopology.FLAT_NETWORK.value}
    db.store["network_zone:admin"] = {
        "flat_mode_ip_start": "192.168.1.2",
        "flat_mode_ip_end": "192.168.1.10",
    }
    assert await za._client_ip_needs_cross_bridge("192.168.1.5") is False
    assert await za._client_ip_needs_cross_bridge("192.168.1.76") is True
    db.store["network_zone:admin"] = {
        "flat_mode_ip_start": "bad",
        "flat_mode_ip_end": "bad",
    }
    assert await za._client_ip_needs_cross_bridge("192.168.1.76") is False


async def test_install_ipv6_rule_nft_paths(za):
    with (patch("api.network.netfilter.nft.apply", AsyncMock()) as apply,):
        await za._install_ipv6_cross_bridge_rule("fd00::1")
    apply.assert_awaited_once()
    with (pytest.raises(RuntimeError, match="invalid"),):
        await za._install_ipv6_cross_bridge_rule("1.2.3.4")
    with (
        patch("api.network.netfilter.nft.apply", AsyncMock(side_effect=OSError("x"))),
        pytest.raises(RuntimeError, match="nft cross-bridge"),
    ):
        await za._install_ipv6_cross_bridge_rule("fd00::1")


async def test_get_transition_token_lookup_modes(za, db):
    db.store[f"zone_transition:device:{UUID}"] = {"k": "uuid"}
    db.store["zone_transition:SER"] = {"k": "cert"}
    assert (await za.get_transition_token(UUID, "uuid"))["k"] == "uuid"
    assert (await za.get_transition_token("SER", "cert"))["k"] == "cert"
    assert (await za.get_transition_token(UUID))["k"] == "uuid"
    assert (await za.get_transition_token("SER"))["k"] == "cert"
    assert await za.get_transition_token("missing") is None


async def test_extend_transition_token(za, db):
    assert await za.extend_transition_token("missing") is False
    db.store["zone_transition:DONE"] = {"status": "completed"}
    assert await za.extend_transition_token("DONE", "cert") is False

    now = datetime.now(UTC)
    db.store["zone_transition:OLD"] = {
        "status": "pending",
        "created_at": (now - timedelta(hours=3)).isoformat(),
    }
    assert await za.extend_transition_token("OLD", "cert") is False

    db.store["zone_transition:OK"] = {
        "status": "pending",
        "created_at": now.isoformat(),
        "device_uuid": UUID,
        "certificate_serial": "OK",
    }
    assert await za.extend_transition_token("OK", "cert") is True
    assert db.store["zone_transition:OK"]["extend_count"] == 1
    assert db.store[f"zone_transition:device:{UUID}"]["extend_count"] == 1
    assert 0 < db.expires["zone_transition:OK"] <= 3600

    db.store["zone_transition:BAD"] = {"status": "pending", "created_at": "nope"}
    assert await za.extend_transition_token("BAD", "cert") is False

    db.store["zone_transition:EDGE"] = {
        "status": "pending",
        "created_at": (
            now - timedelta(hours=2) + timedelta(milliseconds=1)
        ).isoformat(),
    }
    with patch.object(za_mod, "datetime", wraps=datetime) as dt:
        dt.now = MagicMock(return_value=now + timedelta(milliseconds=1))
        dt.fromisoformat = datetime.fromisoformat
        assert await za.extend_transition_token("EDGE", "cert") is False


@pytest.mark.parametrize("failure", ["mac", "pin", "verify_error"])
async def test_failed_admin_postcondition_keeps_transition_pending(za, db, failure):
    with _Patched(za, mac=None if failure == "mac" else MAC) as collaborators:
        if failure == "pin":
            collaborators.dhcp.verify_admin_pin_present.return_value = False
        elif failure == "verify_error":
            collaborators.dhcp.verify_admin_pin_present.side_effect = OSError(
                "cannot read admin pin"
            )
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is False
    assert result.transition_token_created is True
    for key in (f"zone_transition:device:{UUID}", "zone_transition:SER"):
        assert db.store[key]["status"] == "pending"
        assert "completed_at" not in db.store[key]


async def test_transition_completes_only_after_admin_pin_verification(za, db):
    async def verify(*args):
        assert db.store[f"zone_transition:device:{UUID}"]["status"] == "pending"
        assert db.store["zone_transition:SER"]["status"] == "pending"
        return True

    with _Patched(za) as collaborators:
        collaborators.dhcp.verify_admin_pin_present.side_effect = verify
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is True
    assert db.store[f"zone_transition:device:{UUID}"]["status"] == "completed"
    assert db.store["zone_transition:SER"]["status"] == "completed"


async def test_cancelled_admin_pin_verification_keeps_transition_pending(za, db):
    import asyncio

    with _Patched(za) as collaborators:
        collaborators.dhcp.verify_admin_pin_present.side_effect = (
            asyncio.CancelledError()
        )
        with pytest.raises(asyncio.CancelledError):
            await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    for key in (f"zone_transition:device:{UUID}", "zone_transition:SER"):
        assert db.store[key]["status"] == "pending"
        assert "completed_at" not in db.store[key]


@pytest.mark.parametrize(
    "alias",
    [
        "early",
        "metadata",
        "pending_uuid",
        "pending_cert",
        "completed_uuid",
        "completed_cert",
    ],
)
async def test_assignment_reports_explicit_store_write_failure(
    za, db, monkeypatch, alias
):
    original_set = db.set

    async def deny(key, value, **kwargs):
        blocked = (
            (alias == "early" and key.startswith("mac_cert_binding:"))
            or (alias == "metadata" and key.startswith("device_info:"))
            or (
                alias.endswith("uuid")
                and key == f"zone_transition:device:{UUID}"
                and value.get("status") == alias.split("_")[0]
            )
            or (
                alias.endswith("cert")
                and key == "zone_transition:SER"
                and value.get("status") == alias.split("_")[0]
            )
        )
        if blocked:
            return False
        return await original_set(key, value, **kwargs)

    monkeypatch.setattr(db, "set", deny)
    with _Patched(za) as collaborators:
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is False
    assert "persist" in result.error_message.lower()
    if alias == "early":
        collaborators.binding.reserve_static_ip_for_certificate.assert_not_awaited()
        assert result.reserved_ip is None
        assert result.dhcp_renewal_required is False
    else:
        assert result.reserved_ip == "192.168.1.5"
        assert result.dhcp_renewal_required is True
    if not alias.startswith("completed"):
        collaborators.zm.assign_device_to_zone.assert_not_awaited()
        collaborators.zm.assign_device_by_certificate.assert_not_awaited()
        assert result.transition_token_created is False
    else:
        assert result.transition_token_created is True
        assert result.mac_assigned is True
        assert result.cert_assigned is True
        assert result.reserved_ip == "192.168.1.5"


@pytest.mark.parametrize("failed_alias", ["uuid", "cert"])
async def test_extension_reports_explicit_store_failure_without_mutating_unwritten_token(
    za, db, monkeypatch, failed_alias
):
    token = {
        "status": "pending",
        "created_at": datetime.now(UTC).isoformat(),
        "device_uuid": UUID,
        "certificate_serial": "SER",
    }
    db.store[f"zone_transition:device:{UUID}"] = token
    db.store["zone_transition:SER"] = token
    original_set = db.set
    key_to_deny = (
        f"zone_transition:device:{UUID}"
        if failed_alias == "uuid"
        else "zone_transition:SER"
    )

    async def deny(key, value, **kwargs):
        if key == key_to_deny:
            return False
        return await original_set(key, value, **kwargs)

    monkeypatch.setattr(db, "set", deny)
    assert await za.extend_transition_token("SER", "cert") is False
    assert "extend_count" not in token
    assert "last_activity" not in token


async def test_extension_without_alias_identity_does_not_report_success(za, db):
    db.store["zone_transition:SER"] = {
        "status": "pending",
        "created_at": datetime.now(UTC).isoformat(),
    }
    assert await za.extend_transition_token("SER", "cert") is False


async def test_current_ip_lookup_store_refusal_is_warned_as_best_effort(
    za, db, monkeypatch, caplog
):
    original_set = db.set

    async def deny(key, value, **kwargs):
        if key == "ip_cert_binding:192.168.1.76":
            return False
        return await original_set(key, value, **kwargs)

    monkeypatch.setattr(db, "set", deny)
    with caplog.at_level("INFO"), _Patched(za):
        result = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert result.success is True
    assert "Failed to add current IP reverse-lookup" in caplog.text
    assert "Added reverse-lookup for current IP" not in caplog.text


async def test_retry_recovers_after_refused_completed_alias_write(za, db, monkeypatch):
    original_set = db.set
    failures = []

    async def deny_once(key, value, **kwargs):
        if (
            key == "zone_transition:SER"
            and value.get("status") == "completed"
            and not failures
        ):
            failures.append(key)
            return False
        return await original_set(key, value, **kwargs)

    monkeypatch.setattr(db, "set", deny_once)
    with _Patched(za):
        first = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
        assert first.success is False
        assert first.mac_assigned and first.cert_assigned
        assert db.store[f"zone_transition:device:{UUID}"]["status"] == "completed"
        assert db.store["zone_transition:SER"]["status"] == "pending"
        retry = await za.assign_admin_device(UUID, "SER", "boss", "192.168.1.76")
    assert retry.success is True
    for key in (f"zone_transition:device:{UUID}", "zone_transition:SER"):
        assert db.store[key]["status"] == "completed"
        assert db.store[key]["device_uuid"] == UUID
        assert db.expires[key] == za.TRANSITION_TOKEN_LIFETIME_MINUTES * 60
