from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network.infrastructure.dhcp_events import DHCPEventHandler

MAC = "aa:bb:cc:dd:ee:01"
SERIAL = "SERIAL0123456789ABCDEF"
LAN_IP = "192.168.1.120"
ADMIN_IP = "192.168.1.5"


@pytest.fixture
def handler():
    return DHCPEventHandler()


@pytest.fixture
def binding_mgr(monkeypatch):
    from api.certificates.network.ip_binding import cert_ip_binding_manager as mgr

    ns = SimpleNamespace(
        get_reserved_static_ip=AsyncMock(return_value=None),
        get_binding=AsyncMock(return_value=None),
        update_ip=AsyncMock(return_value=True),
        bind=AsyncMock(return_value=True),
        bind_with_static_ip=AsyncMock(return_value=None),
        reserve_static_ip_for_certificate=AsyncMock(return_value=None),
        _create_dhcp_static_reservation=AsyncMock(return_value=True),
    )
    for name, value in vars(ns).items():
        monkeypatch.setattr(mgr, name, value)
    return ns


@pytest.fixture
def dhcp_svc(monkeypatch):
    import api.network.zones.services.dhcp_service as mod

    svc = SimpleNamespace(
        ensure_admin_pin=AsyncMock(return_value=True),
        verify_admin_pin_present=AsyncMock(return_value=True),
        release_and_remove_lease=AsyncMock(return_value=True),
        reload_dnsmasq=AsyncMock(),
        reload_dnsmasq_debounced=AsyncMock(return_value=True),
        nudge_client_redhcp=AsyncMock(return_value="arp"),
        generate_flat_mode_hosts=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(mod, "DHCPService", lambda: svc)
    return svc


@pytest.fixture
def fw(monkeypatch):
    import api.network.firewall as fwmod

    mgr = SimpleNamespace(
        add_ip_based_rule=AsyncMock(return_value=True),
        remove_device_rule=AsyncMock(),
        add_device_to_zone=AsyncMock(),
    )
    monkeypatch.setattr(fwmod, "firewall_manager", mgr)
    return mgr


@pytest.fixture
def zone_assigner(monkeypatch):
    import importlib

    za = importlib.import_module("api.auth.services.zone_assigner")

    obj = SimpleNamespace(
        remove_cross_bridge_admin_rules=AsyncMock(return_value=True),
        _create_cross_bridge_admin_rules=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(za, "zone_assigner", obj)
    return obj


class TestRetireCrossBridge:
    async def test_retires_only_this_macs_old_addresses(
        self, handler, fake_db, zone_assigner
    ):
        fake_db.store.update(
            {
                "cross_bridge_admin:192.168.1.50": {
                    "ip_address": "192.168.1.50",
                    "mac_address": MAC.upper(),
                },
                "cross_bridge_admin:192.168.1.5": {
                    "ip_address": ADMIN_IP,
                    "mac_address": MAC,
                },
                "cross_bridge_admin:192.168.1.60": {"mac_address": "11:22:33:44:55:66"},
                "cross_bridge_admin:junk": "not a dict",
            }
        )
        assert await handler._retire_cross_bridge_for_previous_ips(MAC, ADMIN_IP) == 1
        zone_assigner.remove_cross_bridge_admin_rules.assert_awaited_once_with(
            "192.168.1.50"
        )

    async def test_failure_returns_zero(self, handler, fake_db, zone_assigner):
        fake_db.fail.add("get")
        fake_db.store["cross_bridge_admin:1"] = {}
        assert await handler._retire_cross_bridge_for_previous_ips(MAC, ADMIN_IP) == 0


class TestAdminRange:
    async def test_zone_range_overrides_config(self, handler, monkeypatch):
        from api.network.zones import zone_manager

        monkeypatch.setattr(
            zone_manager,
            "get_zone_info",
            AsyncMock(
                return_value=SimpleNamespace(
                    flat_mode_ip_start="192.168.1.2", flat_mode_ip_end="192.168.1.21"
                )
            ),
        )
        assert await handler._is_admin_range_ip(ADMIN_IP) is True
        assert await handler._is_admin_range_ip(LAN_IP) is False

    async def test_falls_back_to_config_range(self, handler, monkeypatch):
        from api.network.zones import zone_manager

        monkeypatch.setattr(
            zone_manager, "get_zone_info", AsyncMock(side_effect=RuntimeError())
        )
        assert await handler._is_admin_range_ip("192.168.5.20") is True
        assert await handler._is_admin_range_ip("not-an-ip") is False


class TestAutoBindAdminIp:
    async def test_no_binding_is_noop(self, handler, fake_db, binding_mgr):
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        binding_mgr.get_binding.assert_not_awaited()

    async def test_non_admin_zone_without_assignment_is_noop(
        self, handler, fake_db, binding_mgr
    ):
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "trusted"}
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        binding_mgr.get_binding.assert_not_awaited()

    async def test_existing_binding_moved_and_fw_rule_added(
        self, handler, admin_bound, binding_mgr, fw
    ):
        fake_db = admin_bound
        fake_db.store[f"mac_cert_binding:{MAC}"]["zone"] = "trusted"
        fake_db.store[f"zone_assignment:cert:{SERIAL}"] = {
            "zone_id": "admin",
            "is_active": True,
        }
        fake_db.store[f"admin_wrong_ip_handler:{MAC}"] = {"ts": 1}
        fake_db.store["cert_ip_binding:device:u1"]["ip_address"] = "192.168.1.9"

        async def update(serial, address, *, identifier_type):
            assert identifier_type == "cert"
            fake_db.store["cert_ip_binding:device:u1"]["ip_address"] = address
            return True

        binding_mgr.update_ip.side_effect = update
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        binding_mgr.update_ip.assert_awaited_once_with(
            SERIAL, ADMIN_IP, identifier_type="cert"
        )
        assert f"admin_wrong_ip_handler:{MAC}" not in fake_db.store
        kwargs = fw.add_ip_based_rule.await_args.kwargs
        assert kwargs["ip_address"] == ADMIN_IP
        assert kwargs["source_mac"] == MAC
        assert kwargs["reference_id"] == "dhcp_admin_bind_192_168_1_5"

    async def test_missing_primary_cannot_be_created_by_dhcp(
        self, handler, admin_bound, binding_mgr, fw
    ):
        del admin_bound.store["cert_ip_binding:device:u1"]
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        fw.add_ip_based_rule.assert_not_awaited()


@pytest.fixture
def admin_bound(fake_db, binding_mgr):
    fake_db.store[f"mac_cert_binding:{MAC}"] = {
        "zone": "admin",
        "username": "root",
        "device_uuid": "u1",
    }
    binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
    fake_db.store[f"mac_cert_binding:{MAC}"]["certificate_serial"] = SERIAL
    fake_db.store["cert_ip_binding:device:u1"] = {
        "certificate_serial": SERIAL,
        "device_uuid": "u1",
        "username": "root",
        "zone": "admin",
        "ip_address": ADMIN_IP,
    }
    fake_db.store[f"cert_ip_binding:{SERIAL}"] = {"device_uuid": "u1"}
    return fake_db


class TestAdminWrongIp:
    async def test_not_admin_or_no_reservation(self, handler, fake_db, binding_mgr):
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        binding_mgr.get_reserved_static_ip.return_value = LAN_IP
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        assert f"admin_wrong_ip_handler:{MAC}" not in fake_db.store

    async def test_deduplicated(self, handler, admin_bound, dhcp_svc):
        admin_bound.store[f"admin_wrong_ip_handler:{MAC}"] = {"ts": "x"}
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()

    async def test_first_sight_full_correction(
        self,
        handler,
        admin_bound,
        binding_mgr,
        dhcp_svc,
        fw,
        zone_assigner,
        monkeypatch,
    ):
        import api.network.nat_manager as nm

        nat = SimpleNamespace(rules={}, add_masquerade_rule=AsyncMock())
        monkeypatch.setattr(nm, "get_nat_manager", lambda: nat)
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        db = admin_bound.store
        assert db[f"admin_wrong_ip_first_seen:{MAC}"]["reserved_ip"] == ADMIN_IP
        assert db[f"ip_cert_binding:{LAN_IP}"]["source"] == (
            "dhcp_admin_wrong_ip_fallback"
        )
        assert admin_bound.ttls[f"ip_cert_binding:{LAN_IP}"] == 3600
        zone_assigner._create_cross_bridge_admin_rules.assert_awaited_once_with(
            LAN_IP, MAC
        )
        binding_mgr._create_dhcp_static_reservation.assert_awaited_once_with(
            MAC, ADMIN_IP, "admin-device"
        )
        assert [
            c.args[0] for c in dhcp_svc.generate_flat_mode_hosts.await_args_list
        ] == [
            "admin",
            "isolation",
        ]
        dhcp_svc.release_and_remove_lease.assert_awaited_once_with(
            MAC, lease_ip_hint=LAN_IP
        )
        assert f"admin_recently_released:{MAC}:{LAN_IP}" in db
        dhcp_svc.nudge_client_redhcp.assert_awaited_once_with(MAC, LAN_IP)
        fw.add_ip_based_rule.assert_awaited_once()
        assert nat.add_masquerade_rule.await_args.kwargs["source_address"] == (
            f"{LAN_IP}/32"
        )

    async def test_first_sight_existing_reverse_binding_kept_pin_missing(
        self, handler, admin_bound, binding_mgr, dhcp_svc, fw, zone_assigner
    ):
        db = admin_bound.store
        db[f"ip_cert_binding:{LAN_IP}"] = {
            "certificate_serial": SERIAL,
            "source": "permanent",
        }
        db[f"dhcp_reservation:{MAC}"] = {"mac_address": MAC, "ip_address": ADMIN_IP}
        db[f"cross_bridge_rule:{MAC}:{LAN_IP}"] = {"ts": 1}
        dhcp_svc.verify_admin_pin_present.return_value = False
        fw.add_ip_based_rule.side_effect = RuntimeError("fw")
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        assert db[f"ip_cert_binding:{LAN_IP}"]["source"] == "permanent"
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()
        binding_mgr._create_dhcp_static_reservation.assert_not_awaited()
        dhcp_svc.release_and_remove_lease.assert_not_awaited()
        dhcp_svc.nudge_client_redhcp.assert_not_awaited()

    async def test_stuck_with_out_of_range_reservation_rereserves(
        self, handler, admin_bound, binding_mgr, dhcp_svc
    ):
        db = admin_bound.store
        binding_mgr.get_reserved_static_ip.return_value = "192.168.5.20"
        old = (datetime.now(UTC) - timedelta(seconds=1000)).isoformat()
        db[f"admin_wrong_ip_first_seen:{MAC}"] = {"first_seen": old}
        db["network_zone:admin"] = {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.21",
        }
        db[f"admin_static_ip:{SERIAL}"] = {"ip_address": "192.168.5.20"}
        binding_mgr.reserve_static_ip_for_certificate.return_value = ADMIN_IP
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        binding_mgr.update_ip.assert_awaited_once_with(SERIAL, ADMIN_IP)
        assert db[f"admin_static_ip:{SERIAL}"]["ip_address"] == ADMIN_IP
        assert SERIAL in admin_bound.sets["admin_static_ips:index"]
        dhcp_svc.release_and_remove_lease.assert_awaited_once()
        dhcp_svc.reload_dnsmasq.assert_awaited_once()
        assert f"admin_wrong_ip_first_seen:{MAC}" not in db
        assert f"admin_wrong_ip_handler:{MAC}" not in db

    async def test_rereserve_without_pin_and_failed_rereserve(
        self, handler, admin_bound, binding_mgr, dhcp_svc
    ):
        db = admin_bound.store
        binding_mgr.get_reserved_static_ip.return_value = "192.168.5.20"
        db[f"admin_recently_released:{MAC}:{LAN_IP}"] = {"ts": 1}
        db["network_zone:admin"] = {
            "dhcp_range_start": "192.168.1.2",
            "dhcp_range_end": "192.168.1.21",
        }
        binding_mgr.reserve_static_ip_for_certificate.return_value = ADMIN_IP
        dhcp_svc.ensure_admin_pin.return_value = False
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        dhcp_svc.release_and_remove_lease.assert_not_awaited()
        binding_mgr.reserve_static_ip_for_certificate.return_value = None
        binding_mgr.update_ip.reset_mock()
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        binding_mgr.update_ip.assert_not_awaited()

    async def test_stuck_with_good_reservation_forces_release(
        self, handler, admin_bound, dhcp_svc
    ):
        db = admin_bound.store
        db[f"admin_recently_released:{MAC}:{LAN_IP}"] = {"ts": 1}
        db["network_zone:admin"] = {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.21",
        }
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        dhcp_svc.release_and_remove_lease.assert_awaited_once_with(
            MAC, lease_ip_hint=LAN_IP
        )
        dhcp_svc.nudge_client_redhcp.assert_awaited_once_with(MAC, LAN_IP)
        dhcp_svc.ensure_admin_pin.return_value = False
        dhcp_svc.release_and_remove_lease.reset_mock()
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        dhcp_svc.release_and_remove_lease.assert_not_awaited()

    async def test_stuck_without_zone_info_retries_later(
        self, handler, admin_bound, dhcp_svc
    ):
        db = admin_bound.store
        db[f"admin_recently_released:{MAC}:{LAN_IP}"] = {"ts": 1}
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)
        assert f"admin_wrong_ip_handler:{MAC}" not in db
        dhcp_svc.release_and_remove_lease.assert_not_awaited()

    @pytest.mark.parametrize("reserved_ip", [ADMIN_IP, "192.168.5.20"])
    async def test_escalation_does_not_nudge_when_release_refused(
        self, handler, admin_bound, binding_mgr, dhcp_svc, reserved_ip
    ):
        binding_mgr.get_reserved_static_ip.return_value = reserved_ip
        binding_mgr.reserve_static_ip_for_certificate.return_value = ADMIN_IP
        admin_bound.store[f"admin_recently_released:{MAC}:{LAN_IP}"] = {"ts": 1}
        admin_bound.store["network_zone:admin"] = {
            "flat_mode_ip_start": "192.168.1.2",
            "flat_mode_ip_end": "192.168.1.21",
        }
        dhcp_svc.release_and_remove_lease.return_value = False

        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)

        dhcp_svc.ensure_admin_pin.assert_awaited_once_with(MAC)
        dhcp_svc.release_and_remove_lease.assert_awaited_once_with(
            MAC, lease_ip_hint=LAN_IP
        )
        dhcp_svc.reload_dnsmasq.assert_not_awaited()
        dhcp_svc.nudge_client_redhcp.assert_not_awaited()
        assert f"admin_wrong_ip_first_seen:{MAC}" in admin_bound.store
        assert f"admin_wrong_ip_handler:{MAC}" in admin_bound.store
        assert admin_bound.ttls[f"admin_wrong_ip_handler:{MAC}"] == 60


class TestEnsureReservation:
    async def test_no_reservation_or_existing(self, handler, fake_db, binding_mgr):
        await handler._ensure_admin_dhcp_reservation(SERIAL, MAC, ADMIN_IP)
        binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
        fake_db.store[f"dhcp_reservation:{MAC}"] = {
            "mac_address": MAC,
            "ip_address": ADMIN_IP,
        }
        await handler._ensure_admin_dhcp_reservation(SERIAL, MAC, ADMIN_IP)
        binding_mgr._create_dhcp_static_reservation.assert_not_awaited()

    async def test_creates_reservation_and_backfills_binding(
        self, handler, fake_db, binding_mgr, dhcp_svc
    ):
        binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
        binding_mgr.get_binding.return_value = SimpleNamespace(
            username="root", device_uuid="u9"
        )
        await handler._ensure_admin_dhcp_reservation(SERIAL, MAC, ADMIN_IP)
        binding_mgr._create_dhcp_static_reservation.assert_awaited_once_with(
            MAC, ADMIN_IP, "admin-device"
        )
        row = fake_db.store[f"mac_cert_binding:{MAC}"]
        assert row["username"] == "root"
        assert row["source"] == "dhcp_event_backfill"
        dhcp_svc.generate_flat_mode_hosts.assert_awaited_once_with(
            "admin", raise_on_error=True
        )

    async def test_regen_failure_tolerated(
        self, handler, fake_db, binding_mgr, dhcp_svc
    ):
        binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}
        dhcp_svc.generate_flat_mode_hosts.side_effect = RuntimeError("io")
        await handler._ensure_admin_dhcp_reservation(SERIAL, MAC, ADMIN_IP)
        assert fake_db.store[f"mac_cert_binding:{MAC}"] == {"zone": "admin"}


class TestWebauthnAdmin:
    async def test_lookup_variants(self, handler, fake_db):
        assert await handler._find_webauthn_admin_for_mac(MAC) is None
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"certificate_serial": "abc"}
        assert await handler._find_webauthn_admin_for_mac(MAC) is None
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"certificate_serial": "webauthn:k"}
        assert await handler._find_webauthn_admin_for_mac(MAC) is None
        fake_db.store["zone_assignment:cert:webauthn:k"] = {
            "is_active": True,
            "zone_id": "admin",
            "username": "root",
        }
        assert await handler._find_webauthn_admin_for_mac(MAC) == {
            "certificate_serial": "webauthn:k",
            "zone_id": "admin",
            "username": "root",
        }
        fake_db.fail.add("get")
        assert await handler._find_webauthn_admin_for_mac(MAC) is None

    async def test_restore_zone(self, handler, fake_db, fw):
        info = {"certificate_serial": "webauthn:k123456789012345", "username": "r"}
        await handler._restore_webauthn_admin_zone(info, LAN_IP, MAC)
        fw.remove_device_rule.assert_awaited_once_with(MAC)
        fw.add_device_to_zone.assert_awaited_once_with(MAC, "admin", temporary=False)
        assert fake_db.store[f"ip_cert_binding:{LAN_IP}"]["source"] == (
            "dhcp_admin_reauth"
        )
        fw.remove_device_rule.reset_mock()
        await handler._restore_webauthn_admin_zone(info, LAN_IP, MAC)
        fw.remove_device_rule.assert_not_awaited()

    async def test_restore_failure_logged(self, handler, fake_db, fw):
        fw.remove_device_rule.side_effect = RuntimeError("fw")
        await handler._restore_webauthn_admin_zone(
            {"certificate_serial": "webauthn:k"}, LAN_IP, MAC
        )
        assert f"ip_cert_binding:{LAN_IP}" not in fake_db.store


class TestUpdateCertificateIp:
    async def test_static_mismatch_skips(self, handler, fake_db, binding_mgr):
        binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
        assert await handler._update_certificate_ip(SERIAL, LAN_IP, MAC) is False

    async def test_no_binding_skips(self, handler, fake_db, binding_mgr):
        assert await handler._update_certificate_ip(SERIAL, LAN_IP, MAC) is False
        binding_mgr.update_ip.assert_not_awaited()

    async def test_updates_and_stores_mac_binding(self, handler, fake_db, binding_mgr):
        binding_mgr.get_binding.return_value = object()
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}
        assert await handler._update_certificate_ip(SERIAL, LAN_IP, MAC) is True
        assert fake_db.store[f"mac_cert_binding:{MAC}"] == {
            "zone": "admin",
            "certificate_serial": SERIAL,
        }

    async def test_error_returns_false(self, handler, fake_db, binding_mgr):
        binding_mgr.get_reserved_static_ip.side_effect = RuntimeError("redis")
        assert await handler._update_certificate_ip(SERIAL, LAN_IP, MAC) is False


@pytest.fixture
def transition(admin_bound):
    token = {
        "certificate_serial": SERIAL,
        "device_uuid": "u1",
        "username": "root",
        "target_zone": "admin",
        "target_ip": ADMIN_IP,
        "from_ip": LAN_IP,
        "created_at": datetime.now(UTC).isoformat(),
        "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
        "status": "pending",
    }
    admin_bound.store[f"zone_transition:{SERIAL}"] = dict(token)
    admin_bound.store["zone_transition:device:u1"] = dict(token)
    return admin_bound, token


class TestCompleteZoneTransition:
    async def test_old_lease_marker_is_preserved(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        store.store[f"zone_transition_lock:{SERIAL}"] = {"foreign": True}
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is True
        )
        assert store.store[f"zone_transition_lock:{SERIAL}"] == {"foreign": True}
        binding_mgr.bind.assert_not_awaited()

    async def test_already_consumed(self, handler, transition, binding_mgr):
        store, token = transition
        token = {**token, "status": "consumed"}
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        store.store["zone_transition:device:u1"] = dict(token)
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is False
        )
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        assert store.store[f"zone_transition:{SERIAL}"] == token

    async def test_existing_binding_updated_and_token_consumed(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        store.store["cert_ip_binding:device:u1"]["ip_address"] = "192.168.1.9"
        identity = dict(store.store[f"mac_cert_binding:{MAC}"])

        async def update(serial, address, *, identifier_type):
            assert identifier_type == "cert"
            store.store["cert_ip_binding:device:u1"]["ip_address"] = address
            return True

        binding_mgr.update_ip.side_effect = update
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is True
        )
        binding_mgr.update_ip.assert_awaited_once_with(
            SERIAL, ADMIN_IP, identifier_type="cert"
        )
        consumed = store.store[f"zone_transition:{SERIAL}"]
        assert consumed["status"] == "consumed"
        assert consumed["consumed_mac"] == MAC
        assert store.store["zone_transition:device:u1"] == consumed
        assert store.store[f"mac_cert_binding:{MAC}"] == identity
        assert token["status"] == "pending"

    async def test_missing_primary_does_not_bind_from_transition(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        del store.store["cert_ip_binding:device:u1"]
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is False
        )
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.bind_with_static_ip.assert_not_awaited()
        assert store.store[f"zone_transition:{SERIAL}"] == token

    async def test_read_error_releases_native_lock(
        self, handler, transition, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        store, token = transition
        store.fail.add("get")
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is False
        )
        store.fail.clear()

        async def acquire():
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY, timeout=0.1):
                return True

        assert await asyncio.wait_for(asyncio.create_task(acquire()), 1) is True


class TestProcessZoneTransitions:
    async def test_setup_ap_ip_skipped(self, handler, monkeypatch):
        find = AsyncMock()
        monkeypatch.setattr(handler, "_find_certificate_for_mac", find)
        await handler._process_zone_transitions(MAC, "192.168.100.7")
        find.assert_not_awaited()

    async def test_vlan_manager_completes(self, handler, fake_db, monkeypatch):
        from api.network.infrastructure import vlan_transition as vt

        monkeypatch.setattr(
            handler, "_find_certificate_for_mac", AsyncMock(return_value=SERIAL)
        )
        mgr = vt.vlan_transition_manager
        monkeypatch.setattr(
            mgr, "get_transition_status", AsyncMock(return_value={"status": "pending"})
        )
        complete = AsyncMock(return_value=(True, "ok"))
        monkeypatch.setattr(mgr, "complete_transition", complete)
        await handler._process_zone_transitions(MAC, LAN_IP)
        complete.assert_awaited_once_with(
            certificate_serial=SERIAL, new_ip=LAN_IP, mac_address=MAC
        )

    async def test_legacy_tokens_and_retries(self, handler, fake_db, monkeypatch):
        from api.network.infrastructure import vlan_transition as vt

        monkeypatch.setattr(
            handler, "_find_certificate_for_mac", AsyncMock(return_value=SERIAL)
        )
        mgr = vt.vlan_transition_manager
        monkeypatch.setattr(
            mgr, "get_transition_status", AsyncMock(return_value={"status": "pending"})
        )
        monkeypatch.setattr(
            mgr, "complete_transition", AsyncMock(return_value=(False, "nope"))
        )
        complete = AsyncMock(return_value=True)
        monkeypatch.setattr(handler, "_complete_zone_transition", complete)
        sleep = AsyncMock()
        monkeypatch.setattr("asyncio.sleep", sleep)
        fake_db.store.update(
            {
                "zone_transition:a": None,
                "zone_transition:b": {"status": "consumed"},
                "zone_transition:c": {
                    "status": "pending",
                    "from_ip": "192.168.100.4",
                    "target_ip": "192.168.1.200",
                },
            }
        )
        await handler._process_zone_transitions(MAC, LAN_IP, retry_delay=0)
        complete.assert_not_awaited()
        assert sleep.await_count == 2
        fake_db.store["zone_transition:d"] = {
            "status": "pending",
            "from_ip": "192.168.1.2",
            "target_ip": LAN_IP,
            "certificate_serial": "CERTD",
        }
        await handler._process_zone_transitions(MAC, LAN_IP, retry_delay=0)
        assert complete.await_args.kwargs["cert_serial"] == "CERTD"

    async def test_scan_error_retries(self, handler, fake_db, monkeypatch):
        monkeypatch.setattr(
            handler,
            "_find_certificate_for_mac",
            AsyncMock(side_effect=RuntimeError("vlan")),
        )
        sleep = AsyncMock()
        monkeypatch.setattr("asyncio.sleep", sleep)
        monkeypatch.setattr(
            fake_db, "scan", AsyncMock(side_effect=RuntimeError("redis"))
        )
        await handler._process_zone_transitions(MAC, LAN_IP, max_retries=2)
        assert sleep.await_count == 1


class TestFindCertificateForMac:
    async def test_fast_path(self, handler, fake_db):
        fake_db.store[f"mac_cert_binding:{MAC}"] = {"certificate_serial": "S1"}
        assert await handler._find_certificate_for_mac(MAC) == "S1"

    async def test_client_id_alias_materialised(self, handler, fake_db):
        fake_db.store["mac_cert_binding:cid:01:aa"] = {
            "certificate_serial": "S2",
            "zone": "admin",
        }
        assert await handler._find_certificate_for_mac(MAC, client_id="01:aa") == "S2"
        row = fake_db.store[f"mac_cert_binding:{MAC}"]
        assert row["zone"] == "admin"
        assert row["created_at"]

    async def test_zone_assignment_scan(self, handler, fake_db):
        fake_db.store["zone_assignment:cert:S3"] = {
            "mac_address": MAC,
            "certificate_serial": "S3",
        }
        assert await handler._find_certificate_for_mac(MAC) == "S3"

    async def test_certificate_scan_hint_is_scoped_from_transition_scan(
        self, handler, fake_db, monkeypatch
    ):
        from api.network.infrastructure import dhcp_events as de

        calls = AsyncMock(wraps=fake_db.scan)
        monkeypatch.setattr(fake_db, "scan", calls)
        fake_db.store["zone_assignment:cert:other"] = {
            "mac_address": "02:00:00:00:00:02",
            "certificate_serial": "OTHER",
        }
        fake_db.store["zone_transition:device:u1"] = {
            "status": "pending",
            "from_ip": "192.168.100.9",
            "target_ip": LAN_IP,
            "certificate_serial": "S4",
        }

        assert await handler._find_certificate_for_mac(MAC, LAN_IP) == "S4"
        assert [call.kwargs["count"] for call in calls.await_args_list] == [
            de._CERT_ASSIGNMENT_SCAN_COUNT,
            100,
        ]

    async def test_zone_assignment_returns_at_first_matching_get(
        self, handler, fake_db, monkeypatch
    ):
        from api.core.db_utils.constants import mac_cert_binding_key

        calls = AsyncMock(wraps=fake_db.get)
        monkeypatch.setattr(fake_db, "get", calls)
        fake_db.store["zone_assignment:cert:first"] = {
            "mac_address": "02:00:00:00:00:02",
            "certificate_serial": "FIRST",
        }
        fake_db.store["zone_assignment:cert:match"] = {
            "mac_address": MAC,
            "certificate_serial": "MATCH",
        }
        fake_db.store["zone_assignment:cert:unread"] = {
            "mac_address": MAC,
            "certificate_serial": "UNREAD",
        }

        assert await handler._find_certificate_for_mac(MAC) == "MATCH"
        assert [call.args[0] for call in calls.await_args_list] == [
            mac_cert_binding_key(MAC),
            "zone_assignment:cert:first",
            "zone_assignment:cert:match",
        ]

    async def test_transition_token_by_target_subnet(self, handler, fake_db):
        fake_db.store["zone_transition:device:u1"] = {
            "status": "pending",
            "from_ip": "192.168.100.9",
            "target_ip": "192.168.1.5",
            "certificate_serial": "S4",
        }
        fake_db.store["zone_transition:x"] = {"status": "consumed"}
        assert await handler._find_certificate_for_mac(MAC, LAN_IP) == "S4"
        assert fake_db.store[f"mac_cert_binding:{MAC}"]["certificate_serial"] == "S4"

    async def test_reverse_ip_lookup(self, handler, fake_db):
        fake_db.store[f"ip_cert_binding:{LAN_IP}"] = {"certificate_serial": "S5"}
        assert await handler._find_certificate_for_mac(MAC, LAN_IP) == "S5"
        assert fake_db.store[f"mac_cert_binding:{MAC}"]["certificate_serial"] == "S5"

    async def test_nothing_found(self, handler, fake_db):
        assert await handler._find_certificate_for_mac(MAC, LAN_IP, "01:zz") is None


class TestMiscStatic:
    def test_same_subnet(self, handler):
        assert handler._same_subnet("192.168.1.3", "192.168.1.200") is True
        assert handler._same_subnet("192.168.1.3", "192.168.2.1") is False
        assert handler._same_subnet("", "192.168.2.1") is False

    def test_is_setup_ap_ip(self, handler):
        assert handler._is_setup_ap_ip("192.168.100.3") is True
        assert handler._is_setup_ap_ip(None) is False


class TestSpawn:
    async def test_spawn_bg_registers_task(self):
        from api.network.infrastructure import dhcp_events as de

        done = MagicMock()

        async def work():
            done()

        task = de._spawn_bg(work(), "cov-test")
        await task
        done.assert_called_once()


async def test_concurrent_admin_restore_has_one_lock_winner(
    handler, fake_db, fw, monkeypatch
):
    import asyncio

    lock_key = f"admin_reauth_lock:{MAC}"
    original_get = fake_db.get
    both_read = asyncio.Event()
    readers = []

    async def synchronized_get(key, *args, **kwargs):
        value = await original_get(key, *args, **kwargs)
        if key == lock_key:
            readers.append(key)
            if len(readers) == 2:
                both_read.set()
            await both_read.wait()
        return value

    monkeypatch.setattr(fake_db, "get", synchronized_get)
    info = {"certificate_serial": "webauthn:k", "username": "owner"}
    await asyncio.wait_for(
        asyncio.gather(
            handler._restore_webauthn_admin_zone(info, LAN_IP, MAC),
            handler._restore_webauthn_admin_zone(info, LAN_IP, MAC),
        ),
        5,
    )
    fw.remove_device_rule.assert_awaited_once_with(MAC)
    fw.add_device_to_zone.assert_awaited_once_with(MAC, "admin", temporary=False)
    assert fake_db.ttls[lock_key] == 30


async def test_refused_admin_restore_lock_does_not_change_firewall(
    handler, fake_db, fw, monkeypatch
):
    monkeypatch.setattr(fake_db, "set_nx", AsyncMock(return_value=False))
    await handler._restore_webauthn_admin_zone(
        {"certificate_serial": "webauthn:k"}, LAN_IP, MAC
    )
    fw.remove_device_rule.assert_not_awaited()
    fw.add_device_to_zone.assert_not_awaited()
    assert f"ip_cert_binding:{LAN_IP}" not in fake_db.store


async def test_refused_restore_rule_does_not_publish_ip_binding(
    handler, fake_db, fw, caplog
):
    fw.add_device_to_zone.return_value = False
    with caplog.at_level("INFO"):
        await handler._restore_webauthn_admin_zone(
            {"certificate_serial": "webauthn:k"}, LAN_IP, MAC
        )
    assert f"ip_cert_binding:{LAN_IP}" not in fake_db.store
    assert "DHCP-ADMIN-REAUTH failed" in caplog.text
    assert "Successfully restored admin zone" not in caplog.text


async def test_refused_restore_binding_is_not_logged_as_success(
    handler, fake_db, fw, monkeypatch, caplog
):
    original_set = fake_db.set

    async def deny_binding(key, value, **kwargs):
        if key == f"ip_cert_binding:{LAN_IP}":
            return False
        return await original_set(key, value, **kwargs)

    monkeypatch.setattr(fake_db, "set", deny_binding)
    with caplog.at_level("INFO"):
        await handler._restore_webauthn_admin_zone(
            {"certificate_serial": "webauthn:k"}, LAN_IP, MAC
        )
    assert "DHCP-ADMIN-REAUTH failed" in caplog.text
    assert "Successfully restored admin zone" not in caplog.text


async def test_unconfirmed_certificate_cannot_enable_admin_auto_binding(
    handler, fake_db, binding_mgr
):
    fake_db.store[f"mac_cert_binding:{MAC}"] = {"zone": "trusted"}
    fake_db.store[f"zone_assignment:cert:{SERIAL}"] = {
        "zone_id": "admin",
        "is_active": True,
    }
    fake_db.confirm_durable_value = AsyncMock(return_value=False)
    await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
    binding_mgr.get_binding.assert_not_awaited()
    binding_mgr.bind.assert_not_awaited()


async def test_unconfirmed_certificate_cannot_restore_webauthn_admin(handler, fake_db):
    fake_db.store[f"mac_cert_binding:{MAC}"] = {"certificate_serial": "webauthn:S"}
    fake_db.store["zone_assignment:cert:webauthn:S"] = {
        "zone_id": "admin",
        "is_active": True,
    }
    fake_db.confirm_durable_value = AsyncMock(return_value=False)
    assert await handler._find_webauthn_admin_for_mac(MAC) is None


class TestConfirmedAdminDhcpRepair:
    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_creation_failure_keeps_current_lease(
        self, handler, admin_bound, binding_mgr, dhcp_svc, monkeypatch, ack
    ):
        binding_mgr._create_dhcp_static_reservation.return_value = ack
        publish = AsyncMock()
        install = AsyncMock()
        monkeypatch.setattr(handler, "_publish_wrong_ip_admin_binding", publish)
        monkeypatch.setattr(handler, "_install_wrong_ip_admin_network_access", install)

        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)

        dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()
        dhcp_svc.release_and_remove_lease.assert_not_awaited()
        dhcp_svc.nudge_client_redhcp.assert_not_awaited()
        assert f"admin_recently_released:{MAC}:{LAN_IP}" not in admin_bound.store
        install.assert_awaited_once_with(MAC, LAN_IP)

    @pytest.mark.parametrize("zone", ["admin", "isolation"])
    @pytest.mark.parametrize("result", [None, 1, "changed", RuntimeError("io")])
    async def test_unconfirmed_generation_keeps_current_lease(
        self, handler, admin_bound, binding_mgr, dhcp_svc, monkeypatch, zone, result
    ):
        binding_mgr._create_dhcp_static_reservation.return_value = True
        monkeypatch.setattr(handler, "_publish_wrong_ip_admin_binding", AsyncMock())
        monkeypatch.setattr(
            handler, "_install_wrong_ip_admin_network_access", AsyncMock()
        )

        async def generate(target, **kwargs):
            assert kwargs == {"raise_on_error": True}
            if target == zone:
                if isinstance(result, Exception):
                    raise result
                return result
            return True

        dhcp_svc.generate_flat_mode_hosts.side_effect = generate
        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)

        dhcp_svc.reload_dnsmasq_debounced.assert_not_awaited()
        dhcp_svc.release_and_remove_lease.assert_not_awaited()
        dhcp_svc.nudge_client_redhcp.assert_not_awaited()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unconfirmed_reload_keeps_current_lease(
        self, handler, admin_bound, binding_mgr, dhcp_svc, monkeypatch, ack
    ):
        binding_mgr._create_dhcp_static_reservation.return_value = True
        dhcp_svc.generate_flat_mode_hosts.return_value = False
        dhcp_svc.reload_dnsmasq_debounced.return_value = ack
        monkeypatch.setattr(handler, "_publish_wrong_ip_admin_binding", AsyncMock())
        monkeypatch.setattr(
            handler, "_install_wrong_ip_admin_network_access", AsyncMock()
        )

        await handler._handle_admin_device_wrong_ip(SERIAL, LAN_IP, MAC)

        dhcp_svc.release_and_remove_lease.assert_not_awaited()
        dhcp_svc.nudge_client_redhcp.assert_not_awaited()

    async def test_unchanged_files_still_confirm_reload(
        self, handler, fake_db, binding_mgr, dhcp_svc
    ):
        binding_mgr._create_dhcp_static_reservation.return_value = True
        dhcp_svc.generate_flat_mode_hosts.return_value = False
        dhcp_svc.reload_dnsmasq_debounced.return_value = True

        assert await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP) is True
        assert [
            c.kwargs for c in dhcp_svc.generate_flat_mode_hosts.await_args_list
        ] == [{"raise_on_error": True}, {"raise_on_error": True}]
        dhcp_svc.reload_dnsmasq_debounced.assert_awaited_once()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_ensure_does_not_backfill_after_failed_creation(
        self, handler, fake_db, binding_mgr, dhcp_svc, ack
    ):
        binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
        binding_mgr._create_dhcp_static_reservation.return_value = ack

        await handler._ensure_admin_dhcp_reservation(SERIAL, MAC, ADMIN_IP)

        assert f"mac_cert_binding:{MAC}" not in fake_db.store
        binding_mgr.get_binding.assert_not_awaited()
        dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()

    @pytest.mark.parametrize("stage", ["creation", "read", "reload"])
    async def test_stage_exception_is_retryable(
        self, handler, fake_db, binding_mgr, dhcp_svc, monkeypatch, stage
    ):
        binding_mgr._create_dhcp_static_reservation.return_value = True
        dhcp_svc.generate_flat_mode_hosts.return_value = False
        dhcp_svc.reload_dnsmasq_debounced.return_value = True
        if stage == "creation":
            binding_mgr._create_dhcp_static_reservation.side_effect = RuntimeError("io")
        elif stage == "read":
            fake_db.fail.add("get")
        else:
            dhcp_svc.reload_dnsmasq_debounced.side_effect = RuntimeError("io")

        assert await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP) is False

        fake_db.fail.clear()
        binding_mgr._create_dhcp_static_reservation.side_effect = None
        dhcp_svc.reload_dnsmasq_debounced.side_effect = None
        assert await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP) is True

    async def test_cancelled_refresh_is_not_reported_as_success(
        self, handler, fake_db, binding_mgr, dhcp_svc
    ):
        import asyncio

        binding_mgr._create_dhcp_static_reservation.return_value = True
        dhcp_svc.generate_flat_mode_hosts.side_effect = asyncio.CancelledError()
        with pytest.raises(asyncio.CancelledError):
            await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP)
        dhcp_svc.reload_dnsmasq_debounced.assert_not_awaited()


class TestConfirmedExistingAdminReservation:
    @pytest.mark.parametrize(
        "row",
        [
            {},
            False,
            "corrupt",
            {"ip": ADMIN_IP},
            {"mac_address": "11:22:33:44:55:66", "ip_address": ADMIN_IP},
            {"mac_address": MAC, "ip_address": LAN_IP},
            {"mac_address": MAC, "ip_address": None},
        ],
    )
    async def test_invalid_or_conflicting_record_blocks_repair(
        self, handler, fake_db, binding_mgr, dhcp_svc, row
    ):
        fake_db.store[f"dhcp_reservation:{MAC}"] = row
        assert await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP) is False
        binding_mgr._create_dhcp_static_reservation.assert_not_awaited()
        dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()
        assert fake_db.store[f"dhcp_reservation:{MAC}"] == row

    @pytest.mark.parametrize("present", [False, True])
    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unconfirmed_observation_blocks_repair(
        self, handler, fake_db, binding_mgr, dhcp_svc, present, ack
    ):
        if present:
            fake_db.store[f"dhcp_reservation:{MAC}"] = {
                "mac_address": MAC,
                "ip_address": ADMIN_IP,
            }
        fake_db.confirm_durable_value = AsyncMock(return_value=ack)
        assert await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP) is False
        binding_mgr._create_dhcp_static_reservation.assert_not_awaited()
        dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_ensure_does_not_create_from_unconfirmed_absence(
        self, handler, fake_db, binding_mgr, dhcp_svc, ack
    ):
        binding_mgr.get_reserved_static_ip.return_value = ADMIN_IP
        fake_db.confirm_durable_value = AsyncMock(return_value=ack)
        await handler._ensure_admin_dhcp_reservation(SERIAL, MAC, ADMIN_IP)
        binding_mgr._create_dhcp_static_reservation.assert_not_awaited()
        assert f"mac_cert_binding:{MAC}" not in fake_db.store
        dhcp_svc.generate_flat_mode_hosts.assert_not_awaited()

    async def test_confirmed_existing_record_skips_creation(
        self, handler, fake_db, binding_mgr, dhcp_svc
    ):
        row = {"mac_address": MAC.upper(), "ip_address": ADMIN_IP}
        fake_db.store[f"dhcp_reservation:{MAC}"] = row
        fake_db.confirm_durable_value = AsyncMock(return_value=True)
        assert await handler._repair_wrong_ip_admin_reservation(MAC, ADMIN_IP) is True
        fake_db.confirm_durable_value.assert_awaited_once_with(
            f"dhcp_reservation:{MAC}", row
        )
        binding_mgr._create_dhcp_static_reservation.assert_not_awaited()
        dhcp_svc.reload_dnsmasq_debounced.assert_awaited_once()


class TestWrongIpReverseOwnership:
    @pytest.mark.parametrize(
        "row",
        [
            {"certificate_serial": "other", "device_uuid": "foreign"},
            {"certificate_serial": SERIAL, "device_uuid": "foreign"},
            {},
            False,
            "corrupt",
        ],
    )
    async def test_conflicting_reverse_is_preserved(
        self, handler, admin_bound, zone_assigner, row
    ):
        from api.core.exceptions import NetworkError

        admin_bound.store[f"ip_cert_binding:{LAN_IP}"] = row
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                admin_bound.store[f"mac_cert_binding:{MAC}"],
            )
        assert admin_bound.store[f"ip_cert_binding:{LAN_IP}"] == row
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unknown_write_ack_does_not_publish_firewall_grant(
        self, handler, admin_bound, zone_assigner, ack
    ):
        from api.core.exceptions import NetworkError

        admin_bound.set_durable = AsyncMock(return_value=ack)
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                admin_bound.store[f"mac_cert_binding:{MAC}"],
            )
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()
        assert f"cross_bridge_rule:{MAC}:{LAN_IP}" not in admin_bound.store

    @pytest.mark.parametrize("present", [False, True])
    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unknown_reverse_confirmation_blocks_grant(
        self, handler, admin_bound, zone_assigner, present, ack
    ):
        from api.core.exceptions import NetworkError

        if present:
            admin_bound.store[f"ip_cert_binding:{LAN_IP}"] = {
                "certificate_serial": SERIAL,
                "device_uuid": "u1",
            }
        original = admin_bound.confirm_durable_value

        async def confirm(key, value):
            return (
                ack
                if key == f"ip_cert_binding:{LAN_IP}"
                else await original(key, value)
            )

        admin_bound.confirm_durable_value = confirm
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                admin_bound.store[f"mac_cert_binding:{MAC}"],
            )
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    async def test_waiter_rechecks_owner_after_native_lock_release(
        self, handler, admin_bound, zone_assigner, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks
        from api.core.exceptions import NetworkError

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        started = asyncio.Event()

        async def publish():
            started.set()
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                admin_bound.store[f"mac_cert_binding:{MAC}"],
            )

        task = None
        foreign = {"certificate_serial": "foreign", "device_uuid": "other"}
        try:
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                task = asyncio.create_task(publish())
                await asyncio.wait_for(started.wait(), 1)
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(task), 0.05)
                assert f"ip_cert_binding:{LAN_IP}" not in admin_bound.store
                admin_bound.store[f"ip_cert_binding:{LAN_IP}"] = foreign
            with pytest.raises(NetworkError):
                await asyncio.wait_for(task, 1)
            assert admin_bound.store[f"ip_cert_binding:{LAN_IP}"] == foreign
            zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_cancelled_lock_wait_does_not_publish(
        self, handler, admin_bound, zone_assigner, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        started = asyncio.Event()

        async def publish():
            started.set()
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                admin_bound.store[f"mac_cert_binding:{MAC}"],
            )

        task = None
        try:
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                task = asyncio.create_task(publish())
                await asyncio.wait_for(started.wait(), 1)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            assert f"ip_cert_binding:{LAN_IP}" not in admin_bound.store
            zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unconfirmed_cross_bridge_is_not_deduplicated(
        self, handler, admin_bound, zone_assigner, ack, caplog
    ):
        zone_assigner._create_cross_bridge_admin_rules.return_value = ack
        with caplog.at_level("INFO"):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                admin_bound.store[f"mac_cert_binding:{MAC}"],
            )
        assert f"cross_bridge_rule:{MAC}:{LAN_IP}" not in admin_bound.store
        assert "Installed cross-bridge admin rule" not in caplog.text


class TestFreshWrongIpAuthority:
    @pytest.fixture
    def authority(self, admin_bound):
        row = admin_bound.store[f"mac_cert_binding:{MAC}"]
        row["certificate_serial"] = SERIAL
        admin_bound.store["cert_ip_binding:device:u1"] = {
            "certificate_serial": SERIAL,
            "device_uuid": "u1",
            "username": "root",
            "zone": "admin",
            "ip_address": ADMIN_IP,
        }
        admin_bound.store[f"cert_ip_binding:{SERIAL}"] = {"device_uuid": "u1"}
        return admin_bound

    @pytest.mark.parametrize(
        "key",
        [
            f"mac_cert_binding:{MAC}",
            "cert_ip_binding:device:u1",
            f"cert_ip_binding:{SERIAL}",
        ],
    )
    async def test_deleted_authority_cannot_recreate_access(
        self, handler, authority, zone_assigner, key
    ):
        from api.core.exceptions import NetworkError

        snapshot = dict(authority.store[f"mac_cert_binding:{MAC}"])
        del authority.store[key]
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL, LAN_IP, MAC, ADMIN_IP, snapshot
            )
        assert f"ip_cert_binding:{LAN_IP}" not in authority.store
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("certificate_serial", "other"),
            ("device_uuid", "other"),
            ("zone", "trusted"),
            ("username", "other"),
            ("expires_at", "2000-01-01T00:00:00+00:00"),
            ("expires_at", "2999-01-01T00:00:00"),
            ("expires_at", "corrupt"),
        ],
    )
    async def test_primary_identity_or_expiry_blocks_access(
        self, handler, authority, zone_assigner, field, value
    ):
        from api.core.exceptions import NetworkError

        authority.store["cert_ip_binding:device:u1"][field] = value
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                authority.store[f"mac_cert_binding:{MAC}"],
            )
        assert f"ip_cert_binding:{LAN_IP}" not in authority.store
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    @pytest.mark.parametrize(
        "key",
        [
            f"mac_cert_binding:{MAC}",
            "cert_ip_binding:device:u1",
            f"cert_ip_binding:{SERIAL}",
        ],
    )
    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unconfirmed_authority_blocks_access(
        self, handler, authority, zone_assigner, key, ack
    ):
        from api.core.exceptions import NetworkError

        original = authority.confirm_durable_value

        async def confirm(target, value):
            return ack if target == key else await original(target, value)

        authority.confirm_durable_value = confirm
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                authority.store[f"mac_cert_binding:{MAC}"],
            )
        assert f"ip_cert_binding:{LAN_IP}" not in authority.store
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    async def test_stale_mac_snapshot_cannot_recreate_access(
        self, handler, authority, zone_assigner
    ):
        from api.core.exceptions import NetworkError

        snapshot = dict(authority.store[f"mac_cert_binding:{MAC}"])
        authority.store[f"mac_cert_binding:{MAC}"]["zone"] = "isolation"
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL, LAN_IP, MAC, ADMIN_IP, snapshot
            )
        assert f"ip_cert_binding:{LAN_IP}" not in authority.store
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    async def test_different_activity_snapshots_preserve_authority(
        self, handler, authority, zone_assigner
    ):
        original = authority.read_durable_records

        async def records(key):
            if key != "cert_ip_binding:device:u1":
                return await original(key)
            row = authority.store[key]
            return (
                {**row, "last_activity": datetime.now(UTC).isoformat()},
                {
                    **row,
                    "last_activity": (
                        datetime.now(UTC) - timedelta(minutes=1)
                    ).isoformat(),
                },
            )

        authority.read_durable_records = records
        await handler._publish_wrong_ip_admin_binding(
            SERIAL, LAN_IP, MAC, ADMIN_IP, authority.store[f"mac_cert_binding:{MAC}"]
        )
        assert (
            authority.store[f"ip_cert_binding:{LAN_IP}"]["certificate_serial"] == SERIAL
        )
        zone_assigner._create_cross_bridge_admin_rules.assert_awaited_once()

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("certificate_serial", "other"),
            ("device_uuid", "other"),
            ("zone", "trusted"),
            ("username", "other"),
            ("expires_at", "2000-01-01T00:00:00+00:00"),
        ],
    )
    async def test_secondary_copy_must_have_active_same_owner(
        self, handler, authority, zone_assigner, field, value
    ):
        from api.core.exceptions import NetworkError

        original = authority.read_durable_records

        async def records(key):
            if key != "cert_ip_binding:device:u1":
                return await original(key)
            row = authority.store[key]
            return dict(row), {**row, field: value}

        authority.read_durable_records = records
        with pytest.raises(NetworkError):
            await handler._publish_wrong_ip_admin_binding(
                SERIAL,
                LAN_IP,
                MAC,
                ADMIN_IP,
                authority.store[f"mac_cert_binding:{MAC}"],
            )
        assert f"ip_cert_binding:{LAN_IP}" not in authority.store
        zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()

    async def test_primary_deleted_while_event_waits_cannot_recreate_access(
        self, handler, authority, zone_assigner, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks
        from api.core.exceptions import NetworkError

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        snapshot = dict(authority.store[f"mac_cert_binding:{MAC}"])
        started = asyncio.Event()

        async def publish():
            started.set()
            await handler._publish_wrong_ip_admin_binding(
                SERIAL, LAN_IP, MAC, ADMIN_IP, snapshot
            )

        task = None
        try:
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                task = asyncio.create_task(publish())
                await asyncio.wait_for(started.wait(), 1)
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(task), 0.05)
                del authority.store["cert_ip_binding:device:u1"]
            with pytest.raises(NetworkError):
                await asyncio.wait_for(task, 1)
            assert f"ip_cert_binding:{LAN_IP}" not in authority.store
            zone_assigner._create_cross_bridge_admin_rules.assert_not_awaited()
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_legacy_certificate_primary_remains_supported(
        self, handler, authority, zone_assigner
    ):
        authority.store[f"mac_cert_binding:{MAC}"]["device_uuid"] = None
        primary = authority.store.pop("cert_ip_binding:device:u1")
        primary["device_uuid"] = None
        authority.store[f"cert_ip_binding:{SERIAL}"] = primary
        await handler._publish_wrong_ip_admin_binding(
            SERIAL, LAN_IP, MAC, ADMIN_IP, authority.store[f"mac_cert_binding:{MAC}"]
        )
        assert authority.store[f"ip_cert_binding:{LAN_IP}"]["device_uuid"] is None
        zone_assigner._create_cross_bridge_admin_rules.assert_awaited_once()

    async def test_authorization_lock_covers_later_network_grant(
        self, handler, authority, zone_assigner, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        repairing = asyncio.Event()
        finish_repair = asyncio.Event()
        installed = asyncio.Event()

        async def repair(*args):
            repairing.set()
            await finish_repair.wait()
            return True

        async def install(*args):
            installed.set()

        async def writer():
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                assert installed.is_set()

        monkeypatch.setattr(handler, "_repair_wrong_ip_admin_reservation", repair)
        monkeypatch.setattr(handler, "_renew_wrong_ip_admin_lease", AsyncMock())
        monkeypatch.setattr(handler, "_install_wrong_ip_admin_network_access", install)
        tasks = []
        try:
            tasks.append(
                asyncio.create_task(
                    handler._restore_wrong_ip_admin_connectivity(
                        SERIAL,
                        LAN_IP,
                        MAC,
                        ADMIN_IP,
                        authority.store[f"mac_cert_binding:{MAC}"],
                    )
                )
            )
            await asyncio.wait_for(repairing.wait(), 1)
            tasks.append(asyncio.create_task(writer()))
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(tasks[1]), 0.05)
            finish_repair.set()
            await asyncio.wait_for(asyncio.gather(*tasks), 1)
            assert installed.is_set()
        finally:
            finish_repair.set()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


class TestAutoBindFreshAuthority:
    @pytest.mark.parametrize(
        "key", ["cert_ip_binding:device:u1", f"cert_ip_binding:{SERIAL}"]
    )
    async def test_missing_primary_or_redirect_does_not_recreate_access(
        self, handler, admin_bound, binding_mgr, fw, key
    ):
        del admin_bound.store[key]
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        fw.add_ip_based_rule.assert_not_awaited()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unconfirmed_move_keeps_tracking_and_skips_firewall(
        self, handler, admin_bound, binding_mgr, fw, ack
    ):
        admin_bound.store["cert_ip_binding:device:u1"]["ip_address"] = "192.168.1.9"
        admin_bound.store[f"admin_wrong_ip_handler:{MAC}"] = {"pending": True}
        binding_mgr.get_binding.return_value = SimpleNamespace(ip_address="192.168.1.9")
        binding_mgr.update_ip.return_value = ack
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        fw.add_ip_based_rule.assert_not_awaited()
        assert f"admin_wrong_ip_handler:{MAC}" in admin_bound.store
        binding_mgr.bind.assert_not_awaited()

    async def test_success_ack_without_primary_readback_does_not_grant(
        self, handler, admin_bound, binding_mgr, fw
    ):
        admin_bound.store["cert_ip_binding:device:u1"]["ip_address"] = "192.168.1.9"
        binding_mgr.get_binding.return_value = SimpleNamespace(ip_address="192.168.1.9")
        binding_mgr.update_ip.return_value = True
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        fw.add_ip_based_rule.assert_not_awaited()

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("certificate_serial", "other"),
            ("username", "other"),
            ("device_uuid", "other"),
        ],
    )
    async def test_mac_identity_mismatch_does_not_enable_admin_binding(
        self, handler, admin_bound, binding_mgr, fw, field, value
    ):
        admin_bound.store[f"mac_cert_binding:{MAC}"][field] = value
        binding_mgr.get_binding.return_value = SimpleNamespace(ip_address=ADMIN_IP)
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        fw.add_ip_based_rule.assert_not_awaited()

    @pytest.mark.parametrize("result", [None, False, 1, "ok"])
    async def test_unavailable_primary_copies_cannot_grant(
        self, handler, admin_bound, binding_mgr, fw, result
    ):
        admin_bound.read_durable_records = AsyncMock(return_value=result)
        binding_mgr.get_binding.return_value = SimpleNamespace(ip_address=ADMIN_IP)
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        fw.add_ip_based_rule.assert_not_awaited()
        binding_mgr.bind.assert_not_awaited()

    async def test_expired_primary_cannot_grant(
        self, handler, admin_bound, binding_mgr, fw
    ):
        admin_bound.store["cert_ip_binding:device:u1"][
            "expires_at"
        ] = "2000-01-01T00:00:00+00:00"
        binding_mgr.get_binding.return_value = SimpleNamespace(ip_address=ADMIN_IP)
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        fw.add_ip_based_rule.assert_not_awaited()

    async def test_deleted_primary_after_native_lock_wait_does_not_recreate(
        self, handler, admin_bound, binding_mgr, fw, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        started = asyncio.Event()

        async def reconcile():
            started.set()
            await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)

        task = None
        try:
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                task = asyncio.create_task(reconcile())
                await asyncio.wait_for(started.wait(), 1)
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(task), 0.05)
                del admin_bound.store["cert_ip_binding:device:u1"]
            await asyncio.wait_for(task, 1)
            binding_mgr.bind.assert_not_awaited()
            binding_mgr.update_ip.assert_not_awaited()
            fw.add_ip_based_rule.assert_not_awaited()
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_mutation_lock_covers_move_readback_and_network_grant(
        self, handler, admin_bound, binding_mgr, fw, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        moving = asyncio.Event()
        finish = asyncio.Event()
        admin_bound.store["cert_ip_binding:device:u1"]["ip_address"] = "192.168.1.9"

        async def update(serial, address, *, identifier_type):
            assert identifier_type == "cert"
            moving.set()
            await finish.wait()
            admin_bound.store["cert_ip_binding:device:u1"]["ip_address"] = address
            return True

        async def writer():
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                fw.add_ip_based_rule.assert_awaited_once()

        binding_mgr.update_ip.side_effect = update
        tasks = []
        try:
            tasks.append(
                asyncio.create_task(handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC))
            )
            await asyncio.wait_for(moving.wait(), 1)
            tasks.append(asyncio.create_task(writer()))
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(tasks[1]), 0.05)
            finish.set()
            await asyncio.wait_for(asyncio.gather(*tasks), 1)
            binding_mgr.bind.assert_not_awaited()
        finally:
            finish.set()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def test_second_primary_copy_with_previous_ip_blocks_network_grant(
        self, handler, admin_bound, binding_mgr, fw
    ):
        original = admin_bound.read_durable_records

        async def records(key):
            if key != "cert_ip_binding:device:u1":
                return await original(key)
            row = admin_bound.store[key]
            return dict(row), {**row, "ip_address": "192.168.1.9"}

        admin_bound.read_durable_records = records
        await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        fw.add_ip_based_rule.assert_not_awaited()
        binding_mgr.bind.assert_not_awaited()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok", RuntimeError("offline")])
    async def test_firewall_failure_is_logged_without_new_authority(
        self, handler, admin_bound, binding_mgr, fw, caplog, ack
    ):
        if isinstance(ack, Exception):
            fw.add_ip_based_rule.side_effect = ack
        else:
            fw.add_ip_based_rule.return_value = ack
        with caplog.at_level("WARNING"):
            await handler._auto_bind_admin_ip(SERIAL, ADMIN_IP, MAC)
        assert "Firewall publication failed" in caplog.text
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()


class TestConfirmedZoneTransition:
    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("status", "consumed"),
            ("status", "unexpected"),
            ("expires_at", "2000-01-01T00:00:00+00:00"),
            ("expires_at", "2999-01-01T00:00:00"),
            ("expires_at", "corrupt"),
            ("created_at", "2999-01-01T00:00:00+00:00"),
            ("certificate_serial", "other"),
            ("device_uuid", "other"),
            ("username", "other"),
            ("target_ip", LAN_IP),
            ("target_zone", "trusted"),
        ],
    )
    async def test_invalid_token_cannot_mutate_binding(
        self, handler, transition, binding_mgr, field, value
    ):
        store, token = transition
        token[field] = value
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        store.store["zone_transition:device:u1"] = dict(token)
        await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.bind_with_static_ip.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        assert token[field] == value

    async def test_deleted_token_cannot_be_recreated_from_snapshot(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        del store.store[f"zone_transition:{SERIAL}"]
        await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        assert f"zone_transition:{SERIAL}" not in store.store

    async def test_newer_token_is_not_overwritten_by_old_snapshot(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        newer = {
            **token,
            "expires_at": (datetime.now(UTC) + timedelta(minutes=20)).isoformat(),
        }
        store.store[f"zone_transition:{SERIAL}"] = dict(newer)
        store.store["zone_transition:device:u1"] = dict(newer)
        await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
        assert store.store[f"zone_transition:{SERIAL}"] == newer
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()

    @pytest.mark.parametrize(
        "key", [f"zone_transition:{SERIAL}", "zone_transition:device:u1"]
    )
    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unconfirmed_alias_cannot_authorize_transition(
        self, handler, transition, binding_mgr, key, ack
    ):
        store, token = transition
        original = store.confirm_durable_value

        async def confirm(target, value):
            return ack if target == key else await original(target, value)

        store.confirm_durable_value = confirm
        await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
        assert token["status"] == "pending"

    async def test_removed_primary_does_not_create_authority(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        del store.store["cert_ip_binding:device:u1"]
        await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.bind_with_static_ip.assert_not_awaited()
        assert token["status"] == "pending"

    @pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
    async def test_move_must_be_confirmed_before_consumption(
        self, handler, transition, binding_mgr, ack
    ):
        store, token = transition
        store.store["cert_ip_binding:device:u1"]["ip_address"] = "192.168.1.9"
        binding_mgr.get_binding.return_value = SimpleNamespace(ip_address="192.168.1.9")
        binding_mgr.update_ip.return_value = ack
        await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
        assert store.store[f"zone_transition:{SERIAL}"]["status"] == "pending"
        assert token["status"] == "pending"

    @pytest.mark.parametrize(
        "key", [f"zone_transition:{SERIAL}", "zone_transition:device:u1"]
    )
    @pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
    async def test_consumption_requires_ack_and_readback_for_each_alias(
        self, handler, transition, binding_mgr, caplog, key, ack
    ):
        store, token = transition
        original = store.set_durable

        async def save(target, value, **kwargs):
            return ack if target == key else await original(target, value, **kwargs)

        store.set_durable = save
        with caplog.at_level("INFO"):
            assert (
                await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
                is False
            )
        assert token["status"] == "pending"
        assert "Zone transition completed" not in caplog.text
        binding_mgr.bind.assert_not_awaited()

    async def test_unknown_mac_does_not_gain_identity_from_token(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        del store.store[f"mac_cert_binding:{MAC}"]
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is False
        )
        assert f"mac_cert_binding:{MAC}" not in store.store
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()

    async def test_existing_trusted_owner_can_finish_address_migration(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        token["target_zone"] = "trusted"
        token["target_ip"] = LAN_IP
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        store.store["zone_transition:device:u1"] = dict(token)
        store.store[f"mac_cert_binding:{MAC}"]["zone"] = "trusted"
        store.store["cert_ip_binding:device:u1"].update(
            zone="trusted", ip_address="192.168.1.119"
        )

        async def update(serial, address, *, identifier_type):
            assert identifier_type == "cert"
            store.store["cert_ip_binding:device:u1"]["ip_address"] = address
            return True

        binding_mgr.update_ip.side_effect = update
        assert (
            await handler._complete_zone_transition(SERIAL, token, LAN_IP, MAC) is True
        )
        assert store.store[f"zone_transition:{SERIAL}"]["status"] == "consumed"
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.bind_with_static_ip.assert_not_awaited()

    async def test_legacy_without_expiry_or_uuid_has_bounded_lifetime(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        token.pop("expires_at")
        token.pop("device_uuid")
        store.store.pop("zone_transition:device:u1")
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is True
        )
        assert store.store[f"zone_transition:{SERIAL}"]["status"] == "consumed"
        binding_mgr.bind.assert_not_awaited()

    async def test_admin_without_target_ip_cannot_move_to_wrong_reserved_address(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        token.pop("target_ip")
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        store.store["zone_transition:device:u1"] = dict(token)
        assert (
            await handler._complete_zone_transition(SERIAL, token, LAN_IP, MAC) is False
        )
        binding_mgr.update_ip.assert_not_awaited()
        assert token["status"] == "pending"

    @pytest.mark.parametrize(
        ("created", "expiry"),
        [
            (None, None),
            ("corrupt", None),
            ("2000-01-01T00:00:00+00:00", None),
            ("2000-01-01T00:00:00", "2999-01-01T00:00:00+00:00"),
        ],
    )
    async def test_legacy_timestamp_errors_cannot_authorize_transition(
        self, handler, transition, binding_mgr, created, expiry
    ):
        store, token = transition
        token.update(created_at=created, expires_at=expiry)
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        store.store["zone_transition:device:u1"] = dict(token)
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is False
        )
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_dispatcher_retries_unconfirmed_legacy_completion(
        self, handler, fake_db, monkeypatch, ack
    ):
        monkeypatch.setattr(
            handler, "_complete_pending_vlan_transition", AsyncMock(return_value=False)
        )
        complete = AsyncMock(return_value=ack)
        monkeypatch.setattr(handler, "_complete_zone_transition", complete)
        sleep = AsyncMock()
        monkeypatch.setattr("asyncio.sleep", sleep)
        fake_db.store[f"zone_transition:{SERIAL}"] = {
            "status": "pending",
            "target_ip": ADMIN_IP,
            "certificate_serial": SERIAL,
        }
        await handler._process_zone_transitions(
            MAC, ADMIN_IP, max_retries=2, retry_delay=0
        )
        assert complete.await_count == 2
        sleep.assert_awaited_once_with(0)

    async def test_waiting_transition_rechecks_deleted_primary(
        self, handler, transition, binding_mgr, monkeypatch, tmp_path
    ):
        import asyncio

        import api.auth.security_lock as locks

        monkeypatch.setattr(
            locks,
            "get_config",
            lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
        )
        store, token = transition
        started = asyncio.Event()

        async def complete():
            started.set()
            return await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)

        task = None
        try:
            async with locks.security_lock(locks.IPS_MUTATION_LOCK_KEY):
                task = asyncio.create_task(complete())
                await asyncio.wait_for(started.wait(), 1)
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(asyncio.shield(task), 0.05)
                del store.store["cert_ip_binding:device:u1"]
            assert await asyncio.wait_for(task, 1) is False
            binding_mgr.bind.assert_not_awaited()
            binding_mgr.update_ip.assert_not_awaited()
            assert store.store[f"zone_transition:{SERIAL}"] == token
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_nonadvancing_scan_stops_without_busy_loop(
        self, handler, fake_db, monkeypatch
    ):
        monkeypatch.setattr(
            handler, "_complete_pending_vlan_transition", AsyncMock(return_value=False)
        )
        fake_db.scan = AsyncMock(side_effect=[(7, []), (7, [])])
        await handler._process_zone_transitions(MAC, ADMIN_IP, max_retries=1)
        assert fake_db.scan.await_count == 2

    @pytest.mark.parametrize("ack", [False, None, 1, "ok"])
    async def test_unknown_vlan_ack_does_not_suppress_legacy_path(
        self, handler, monkeypatch, ack
    ):
        from api.network.infrastructure.vlan_transition import vlan_transition_manager

        monkeypatch.setattr(
            handler, "_find_certificate_for_mac", AsyncMock(return_value=SERIAL)
        )
        monkeypatch.setattr(
            vlan_transition_manager,
            "get_transition_status",
            AsyncMock(return_value={"status": "pending"}),
        )
        monkeypatch.setattr(
            vlan_transition_manager,
            "complete_transition",
            AsyncMock(return_value=(ack, "unknown")),
        )
        legacy = AsyncMock(return_value=False)
        monkeypatch.setattr(handler, "_complete_pending_legacy_transition", legacy)
        await handler._process_zone_transitions(MAC, ADMIN_IP, max_retries=1)
        legacy.assert_awaited_once_with(MAC, ADMIN_IP)

    async def test_token_cannot_exceed_native_maximum_lifetime(
        self, handler, transition, binding_mgr
    ):
        store, token = transition
        token["expires_at"] = (datetime.now(UTC) + timedelta(hours=3)).isoformat()
        store.store[f"zone_transition:{SERIAL}"] = dict(token)
        store.store["zone_transition:device:u1"] = dict(token)
        assert (
            await handler._complete_zone_transition(SERIAL, token, ADMIN_IP, MAC)
            is False
        )
        binding_mgr.bind.assert_not_awaited()
        binding_mgr.update_ip.assert_not_awaited()
