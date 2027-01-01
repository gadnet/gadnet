from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network.infrastructure import dhcp_events as de
from api.network.infrastructure.dhcp_events import DHCPEvent, DHCPEventHandler

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.168.1.120"
ADMIN_IP = "192.168.1.5"


def _swallow_spawn(spawned):
    def _spawn(coro, name):
        spawned.append(name)
        coro.close()
        return MagicMock()

    return _spawn


@pytest.fixture
def handler():
    return DHCPEventHandler()


@pytest.fixture
def audit(monkeypatch):
    from api.infrastructure.logging import audit_logger as al

    mock = AsyncMock()
    monkeypatch.setattr(al.audit_logger, "log_security_event", mock)
    return mock


class TestHandleEvent:
    async def test_invalid_mac_is_rejected(self, handler, audit):
        event = DHCPEvent(action="add", mac_address="zz", ip_address=IP)
        assert await handler.handle_event(event) is False
        audit.assert_not_awaited()

    async def test_missing_server_id_on_old_is_rejected(self, handler, monkeypatch):
        lease = AsyncMock()
        monkeypatch.setattr(handler, "_handle_lease", lease)
        event = DHCPEvent(action="old", mac_address=MAC, ip_address=IP)
        assert await handler.handle_event(event) is False
        lease.assert_not_awaited()

    async def test_add_runs_lease_and_audits(self, handler, monkeypatch, audit):
        lease = AsyncMock()
        monkeypatch.setattr(handler, "_handle_lease", lease)
        event = DHCPEvent(
            action="add",
            mac_address=MAC,
            ip_address=IP,
            hostname="laptop",
            client_id="01:aa",
            vendor_class="MSFT 5.0",
            requested_options="1,3,6",
            event_stamp="00000000-0000-0000-0000-000000000001:100.00",
            interface="br-lan",
        )
        assert await handler.handle_event(event) is True
        lease.assert_awaited_once_with(
            MAC,
            IP,
            "laptop",
            client_id="01:aa",
            vendor_class="MSFT 5.0",
            requested_options="1,3,6",
            event_stamp="00000000-0000-0000-0000-000000000001:100.00",
            interface="br-lan",
            defer_followup=False,
        )
        assert audit.await_args.kwargs["event_type"] == "dhcp_lease_issued"
        assert MAC in handler._recent_events

    async def test_old_event_with_valid_server_id_renews_then_debounces(
        self, handler, monkeypatch, audit
    ):
        lease = AsyncMock()
        monkeypatch.setattr(handler, "_handle_lease", lease)
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        event = DHCPEvent(
            action="old", mac_address=MAC, ip_address=IP, server_id="192.168.1.1"
        )
        assert await handler.handle_event(event) is True
        assert audit.await_args.kwargs["event_type"] == "dhcp_lease_renewed"
        assert (
            await handler.handle_event(
                event.model_copy(update={"mac_address": MAC.upper()})
            )
            is True
        )
        assert lease.await_count == 1

    @pytest.mark.parametrize(
        "changed",
        [{"ip_address": "192.168.1.121"}, {"interface": "br-iot"}],
    )
    async def test_renewal_applies_address_or_interface_change(
        self, handler, monkeypatch, audit, changed
    ):
        lease = AsyncMock(return_value=True)
        monkeypatch.setattr(handler, "_handle_lease", lease)
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        event = DHCPEvent(
            action="old",
            mac_address=MAC,
            ip_address=IP,
            interface="br-lan",
            server_id="192.168.1.1",
        )
        assert await handler.handle_event(event) is True
        assert await handler.handle_event(event.model_copy(update=changed)) is True
        assert lease.await_count == 2
        recent = handler._recent_events[MAC]
        assert recent.ip_address == changed.get("ip_address", IP)
        assert recent.interface == changed.get("interface", "br-lan")
        assert audit.await_count == 2

    @pytest.mark.parametrize(
        "invalid", [{"server_id": "192.168.2.1"}, {"ip_address": "not-an-address"}]
    )
    async def test_invalid_renewal_cannot_pass_as_recent_duplicate(
        self, handler, monkeypatch, audit, invalid
    ):
        lease = AsyncMock(return_value=True)
        monkeypatch.setattr(handler, "_handle_lease", lease)
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        event = DHCPEvent(
            action="old", mac_address=MAC, ip_address=IP, server_id="192.168.1.1"
        )
        assert await handler.handle_event(event) is True
        assert await handler.handle_event(event.model_copy(update=invalid)) is False
        lease.assert_awaited_once()
        audit.assert_awaited_once()

    async def test_recent_event_registry_is_pruned(self, handler, monkeypatch, audit):
        monkeypatch.setattr(handler, "_handle_lease", AsyncMock())
        handler._recent_events = {
            f"stale{i}": de._RecentLease(IP, None, -10_000.0) for i in range(501)
        }
        event = DHCPEvent(action="add", mac_address=MAC, ip_address=IP)
        assert await handler.handle_event(event) is True
        assert list(handler._recent_events) == [MAC]

    async def test_slow_lease_event_preserves_more_recent_debounce_entry(
        self, handler, monkeypatch, audit
    ):
        started = asyncio.Event()
        resume = asyncio.Event()
        newer_ip = "192.168.1.121"

        async def lease(_mac, ip, *_args, **_kwargs):
            if ip == IP:
                started.set()
                await resume.wait()
            return True

        monkeypatch.setattr(handler, "_handle_lease", lease)
        event = DHCPEvent(action="add", mac_address=MAC, ip_address=IP)
        pending = asyncio.create_task(handler.handle_event(event))
        try:
            await asyncio.wait_for(started.wait(), timeout=5)
            assert (
                await handler.handle_event(
                    event.model_copy(update={"ip_address": newer_ip})
                )
                is True
            )
        finally:
            resume.set()
            await pending

        assert handler._recent_events[MAC].ip_address == newer_ip

    async def test_del_reports_teardown_reason(self, handler, monkeypatch, audit):
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        monkeypatch.setattr(
            handler, "_handle_release", AsyncMock(return_value="expired")
        )
        handler._recent_events[MAC] = de._RecentLease(IP, None, 1.0)
        event = DHCPEvent(
            action="del", mac_address=MAC, ip_address=IP, server_id="192.168.1.1"
        )
        assert await handler.handle_event(event) is True
        assert audit.await_args.kwargs["event_type"] == "dhcp_lease_expired"
        assert MAC not in handler._recent_events

    async def test_del_ignored_preserves_debounce_and_does_not_audit_removal(
        self, handler, monkeypatch, audit
    ):
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        monkeypatch.setattr(handler, "_handle_release", AsyncMock(return_value=None))
        recent = de._RecentLease(IP, None, 1.0)
        handler._recent_events[MAC] = recent
        event = DHCPEvent(
            action="del", mac_address=MAC, ip_address=IP, server_id="192.168.1.1"
        )
        assert await handler.handle_event(event) is True
        assert handler._recent_events[MAC] is recent
        audit.assert_not_awaited()

    async def test_del_with_unknown_reason_and_unverifiable_server(
        self, handler, monkeypatch, audit
    ):
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: set())
        )
        monkeypatch.setattr(
            handler, "_handle_release", AsyncMock(return_value="unknown")
        )
        event = DHCPEvent(
            action="del", mac_address=MAC, ip_address=IP, server_id="10.9.9.9"
        )
        assert await handler.handle_event(event) is True
        types = [c.kwargs["event_type"] for c in audit.await_args_list]
        assert types == ["dhcp_server_id_unverifiable", "dhcp_lease_removed"]

    async def test_decline_invalidates_reservation(self, handler, monkeypatch, audit):
        from api.network.infrastructure import dhcp_decline_reconciler as dr

        invalidate = AsyncMock()
        monkeypatch.setattr(
            dr.DHCPDeclineReconciler, "invalidate_on_decline", invalidate
        )
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        event = DHCPEvent(
            action="decline", mac_address=MAC, ip_address=IP, server_id="192.168.1.1"
        )
        assert await handler.handle_event(event) is True
        assert invalidate.await_args.kwargs == {"mac": MAC, "declined_ip": IP}
        assert audit.await_args.kwargs["event_type"] == "dhcp_lease_declined"
        assert audit.await_args.kwargs["severity"] == "medium"

    async def test_exception_returns_false(self, handler, monkeypatch, audit):
        monkeypatch.setattr(
            handler, "_handle_lease", AsyncMock(side_effect=RuntimeError("x"))
        )
        event = DHCPEvent(action="add", mac_address=MAC, ip_address=IP)
        assert await handler.handle_event(event) is False

    async def test_audit_failure_is_swallowed(self, handler, monkeypatch):
        from api.infrastructure.logging import audit_logger as al

        monkeypatch.setattr(
            al.audit_logger,
            "log_security_event",
            AsyncMock(side_effect=RuntimeError("audit down")),
        )
        monkeypatch.setattr(handler, "_handle_lease", AsyncMock())
        event = DHCPEvent(action="add", mac_address=MAC, ip_address=IP)
        assert await handler.handle_event(event) is True


class TestKnownGateways:
    def test_router_ip_and_zone_gateways(self, monkeypatch):
        from api.network.zones.manager import zone_manager

        zones = {
            "trusted": SimpleNamespace(
                default_gateway="192.168.2.1", gateway_v6="fd00::1"
            ),
            "iot": SimpleNamespace(default_gateway=None, gateway_v6=None),
        }
        monkeypatch.setattr(zone_manager, "zones", zones)
        gws = DHCPEventHandler._known_gateways()
        assert {"192.168.1.1", "192.168.2.1", "fd00::1"} <= gws

    def test_failure_returns_partial_set(self, monkeypatch):
        import api.core.config as cfg

        def boom(*_a, **_k):
            raise RuntimeError("no conf")

        monkeypatch.setattr(cfg, "_get_system_value", boom)
        assert DHCPEventHandler._known_gateways() == set()

    def test_verdicts(self, monkeypatch):
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: {"192.168.1.1"})
        )
        v = DHCPEventHandler._server_id_verdict
        assert v(None, "add") == "valid"
        assert v(None, "old") == "invalid"
        assert v("192.168.1.1", "old") == "valid"
        assert v("10.0.0.1", "del") == "invalid"
        assert DHCPEventHandler._server_id_valid("192.168.1.1", "old") is True
        monkeypatch.setattr(
            DHCPEventHandler, "_known_gateways", staticmethod(lambda: set())
        )
        assert v("10.0.0.1", "decline") == "unverifiable"
        assert v("10.0.0.1", "add") == "invalid"


@pytest.fixture
def lease_env(handler, monkeypatch, fake_db):
    spawned: list[str] = []
    ns = SimpleNamespace(spawned=spawned, db=fake_db)
    monkeypatch.setattr(de, "_spawn_bg", _swallow_spawn(spawned))
    ns.invalidate = MagicMock()
    monkeypatch.setattr(de, "_invalidate_device_caches", ns.invalidate)
    for name in (
        "_apply_mac_ip_pinning",
        "_match_isolation_fingerprint",
        "_auto_isolate_device",
        "_process_zone_transitions",
        "_withdraw_reused_address_scope",
        "_update_certificate_ip",
        "_auto_bind_admin_ip",
        "_retire_cross_bridge_for_previous_ips",
        "_handle_admin_device_wrong_ip",
        "_ensure_admin_dhcp_reservation",
        "_restore_webauthn_admin_zone",
        "_trigger_wrong_ip_release",
    ):
        mock = AsyncMock(return_value=None)
        monkeypatch.setattr(handler, name, mock)
        setattr(ns, name.strip("_"), mock)
    ns.find_cert = AsyncMock(return_value=None)
    monkeypatch.setattr(handler, "_find_certificate_for_mac", ns.find_cert)
    ns.find_webauthn = AsyncMock(return_value=None)
    monkeypatch.setattr(handler, "_find_webauthn_admin_for_mac", ns.find_webauthn)
    monkeypatch.setattr(
        handler,
        "_classify_new_device",
        AsyncMock(return_value=("unknown", "Acme", "Acme")),
    )
    ns.in_zone = AsyncMock(return_value=True)
    monkeypatch.setattr(handler, "_is_ip_in_zone_range", ns.in_zone)
    ns.admin_range = AsyncMock(return_value=False)
    monkeypatch.setattr(handler, "_is_admin_range_ip", ns.admin_range)
    from api.core import admin_state

    ns.confirm_first_boot = admin_state.pre_admin_access_confirmed
    ns.first_boot = AsyncMock(return_value=False)
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", ns.first_boot
    )
    ns.notify_change = AsyncMock()
    monkeypatch.setattr(
        "api.admin.routes.websocket.notify_device_change", ns.notify_change
    )
    ns.notify_threat = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.notifications.dispatch.notify_threat", ns.notify_threat
    )
    ns.sleep = AsyncMock()
    monkeypatch.setattr("asyncio.sleep", ns.sleep)
    return ns


class TestHandleLease:
    async def test_reissued_pair_survives_delayed_release(
        self, handler, lease_env, monkeypatch
    ):
        from api.network.ui.network_map import network_map_service

        on_release = AsyncMock()
        monkeypatch.setattr(network_map_service, "on_release", on_release)
        newer = "00000000-0000-0000-0000-000000000001:100.00"
        older = "00000000-0000-0000-0000-000000000001:99.99"
        assert await handler._handle_lease(MAC, IP, "new", event_stamp=newer)
        assert await handler._handle_release(MAC, IP, event_stamp=older) is None
        assert lease_env.db.store[f"dhcp_lease:{MAC}"]["event_stamp"] == newer
        assert lease_env.db.store[f"dhcp_lease_by_ip:{IP}"]["event_stamp"] == newer
        on_release.assert_not_awaited()

    async def test_replayed_add_cannot_replace_newer_lease(
        self, handler, lease_env, monkeypatch
    ):
        write_interface = AsyncMock()
        monkeypatch.setattr(
            "api.network.zones.bridge_zone.record_lease_interface", write_interface
        )
        newer = "00000000-0000-0000-0000-000000000001:100.00"
        older = "00000000-0000-0000-0000-000000000001:99.99"
        assert await handler._handle_lease(
            MAC, IP, "new", event_stamp=newer, interface="br-lan"
        )
        assert not await handler._handle_lease(
            MAC, IP, "old", event_stamp=older, interface="br-iot"
        )
        assert lease_env.db.store[f"dhcp_lease:{MAC}"]["hostname"] == "new"
        lease_env.apply_mac_ip_pinning.assert_awaited_once_with(MAC, IP)
        write_interface.assert_awaited_once_with(MAC, "br-lan")

    @pytest.mark.parametrize(
        "saved_index", [0, 1, 2], ids=["forward", "reverse", "release"]
    )
    async def test_replayed_event_cannot_overwrite_newer_saved_copy(
        self, handler, lease_env, monkeypatch, saved_index
    ):
        db = lease_env.db
        old = "00000000-0000-0000-0000-000000000001:99.98"
        replayed = "00000000-0000-0000-0000-000000000001:99.99"
        newer = "00000000-0000-0000-0000-000000000001:100.00"
        keys = [
            f"dhcp_lease:{MAC}",
            f"dhcp_lease_by_ip:{IP}",
            f"dhcp_lease_released:{MAC}:{IP}",
        ]
        live = [
            {"ip_address": IP, "event_stamp": old},
            {"mac_address": MAC, "event_stamp": old},
            {"event_stamp": old},
        ]
        db.store.update(zip(keys, live, strict=True))
        saved = [dict(row) for row in live]
        saved[saved_index]["event_stamp"] = newer
        read = AsyncMock(return_value=(live, saved))
        monkeypatch.setattr(db, "mget_durable_copies", read)
        write_interface = AsyncMock()
        monkeypatch.setattr(
            "api.network.zones.bridge_zone.record_lease_interface", write_interface
        )

        assert not await handler._handle_lease(
            MAC, IP, "stale", event_stamp=replayed, interface="br-iot"
        )
        assert await handler._handle_release(MAC, IP, event_stamp=replayed) is None
        assert [db.store[key] for key in keys] == live
        assert [call.args for call in read.await_args_list] == [(keys,), (keys,)]
        lease_env.apply_mac_ip_pinning.assert_not_awaited()
        write_interface.assert_not_awaited()

    async def test_unreadable_saved_copy_blocks_stamped_lease(
        self, handler, lease_env, monkeypatch
    ):
        monkeypatch.setattr(
            lease_env.db,
            "mget_durable_copies",
            AsyncMock(side_effect=OSError("Lease copy unavailable")),
        )
        event = DHCPEvent(
            action="add",
            mac_address=MAC,
            ip_address=IP,
            event_stamp="00000000-0000-0000-0000-000000000001:100.00",
        )

        assert await handler.handle_event(event) is False
        assert f"dhcp_lease:{MAC}" not in lease_env.db.store
        assert f"dhcp_lease_by_ip:{IP}" not in lease_env.db.store
        lease_env.apply_mac_ip_pinning.assert_not_awaited()

    @pytest.mark.parametrize("lease_was_recorded", [False, True])
    async def test_release_blocks_older_add_after_both_indexes_are_gone(
        self, handler, lease_env, monkeypatch, lease_was_recorded
    ):
        from api.core import config
        from api.network.ui.network_map import network_map_service
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(zone_manager, "_firewall_svc", None)
        monkeypatch.setattr(network_map_service, "on_release", AsyncMock())
        monkeypatch.setitem(
            config.SYSTEM_CONFIG,
            "DHCP_EVENT_SPOOL_MAX_AGE_SECONDS",
            "123",
        )
        released = "00000000-0000-0000-0000-000000000001:100.00"
        older = "00000000-0000-0000-0000-000000000001:99.99"
        newer = "00000000-0000-0000-0000-000000000001:100.01"
        if lease_was_recorded:
            assert await handler._handle_lease(MAC, IP, "old", event_stamp=older)

        assert await handler._handle_release(MAC, IP, event_stamp=released)
        lease_env.apply_mac_ip_pinning.reset_mock()
        key = f"dhcp_lease_released:{MAC}:{IP}"
        assert lease_env.db.store[key] == {"event_stamp": released}
        assert lease_env.db.ttls[key] == 123
        assert not await handler._handle_lease(MAC, IP, "replayed", event_stamp=older)
        assert f"dhcp_lease:{MAC}" not in lease_env.db.store
        assert f"dhcp_lease_by_ip:{IP}" not in lease_env.db.store
        lease_env.apply_mac_ip_pinning.assert_not_awaited()

        assert await handler._handle_lease(MAC, IP, "new", event_stamp=newer)
        assert lease_env.db.store[f"dhcp_lease_by_ip:{IP}"]["event_stamp"] == newer
        lease_env.apply_mac_ip_pinning.assert_awaited_once_with(MAC, IP)

    async def test_new_device_stage2_lands_in_isolation(self, handler, lease_env):
        db = lease_env.db
        db.store["system:admin_configured"] = {"v": True}
        await handler._handle_lease(MAC, IP, "printer-hp", vendor_class="HP")
        info = db.store[f"device_info:{MAC}"]
        assert info["zone"] == "isolation"
        assert info["device_type"] == "printer"
        assert info["vendor"] == "Acme"
        assert f"device_info:{MAC}" in db.sets["index:device_info"]
        assert db.store[f"device_discovered:{MAC}"]["isolated"] is True
        assert db.store[f"dhcp_lease:{MAC}"]["ip_address"] == IP
        assert db.store[f"dhcp_lease_by_ip:{IP}"] == {"mac_address": MAC}
        lease_env.notify_change.assert_awaited_once()
        assert lease_env.notify_threat.await_args.kwargs["event_key"] == f"newdev:{MAC}"
        assert lease_env.sleep.await_count == 5
        lease_env.auto_isolate_device.assert_awaited_once_with(MAC, IP, "printer-hp")
        lease_env.process_zone_transitions.assert_awaited_once_with(MAC, IP)
        assert f"same_device:{MAC}" in lease_env.spawned

    async def test_new_device_stage1_trusted_and_first_boot_isolate_path(
        self, handler, lease_env
    ):
        lease_env.first_boot.return_value = True
        await handler._handle_lease(MAC, IP, None)
        info = lease_env.db.store[f"device_info:{MAC}"]
        assert info["zone"] == "trusted"
        assert info["hostname"] == "unknown"
        lease_env.notify_threat.assert_not_awaited()
        lease_env.process_zone_transitions.assert_not_awaited()
        lease_env.auto_isolate_device.assert_awaited_once_with(MAC, IP, None)
        lease_env.sleep.assert_not_awaited()

    async def test_new_device_recovers_known_zone_from_client_id_binding(
        self, handler, lease_env
    ):
        db = lease_env.db
        db.store["mac_cert_binding:cid:01:ff"] = {"zone": "trusted"}
        await handler._handle_lease(MAC, IP, "tv", client_id="01:ff")
        assert db.store[f"device_info:{MAC}"]["zone"] == "trusted"

    async def test_existing_device_ip_change_syncs_session(self, handler, lease_env):
        db = lease_env.db
        db.store["system:admin_configured"] = True
        db.store[f"device_info:{MAC}"] = {
            "ip_address": "192.168.1.99",
            "hostname": "unknown",
            "zone": "trusted",
        }
        db.store[f"device_session:{MAC}"] = {"ip_address": "192.168.1.99"}
        db.store[f"mac_cert_binding:{MAC}"] = {"zone": "admin"}
        lease_env.in_zone.return_value = False
        await handler._handle_lease(MAC, IP, "my-laptop", requested_options="1,3")
        info = db.store[f"device_info:{MAC}"]
        assert info["ip_address"] == IP
        assert info["hostname"] == "my-laptop"
        assert info["fingerprint"]["dhcp_param_list"] == "1,3"
        assert db.store[f"device_session:{MAC}"]["ip_address"] == IP
        lease_env.invalidate.assert_called()
        assert f"neigh_refresh:{MAC}" in lease_env.spawned
        lease_env.trigger_wrong_ip_release.assert_awaited_once_with(MAC, IP, "admin")
        lease_env.auto_isolate_device.assert_not_awaited()

    async def test_existing_device_same_ip_updates_hostname(self, handler, lease_env):
        db = lease_env.db
        db.store["system:admin_configured"] = True
        db.store[f"device_info:{MAC}"] = {
            "ip_address": IP,
            "hostname": "unknown",
            "zone": "trusted",
        }
        lease_env.find_webauthn.return_value = {"certificate_serial": "webauthn:x"}
        await handler._handle_lease(MAC, IP, "kitchen-pad")
        assert db.store[f"device_info:{MAC}"]["hostname"] == "kitchen-pad"
        lease_env.restore_webauthn_admin_zone.assert_awaited_once_with(
            {"certificate_serial": "webauthn:x"}, IP, MAC
        )
        lease_env.sleep.assert_not_awaited()

    async def test_recheck_finds_binding_and_skips_isolation(self, handler, lease_env):
        db = lease_env.db
        db.store["system:admin_configured"] = True
        db.store[f"device_info:{MAC}"] = {"ip_address": IP, "hostname": "h"}
        calls = {"n": 0}

        async def _sleep(_s):
            calls["n"] += 1
            if calls["n"] == 2:
                db.store[f"mac_cert_binding:{MAC}"] = {"zone": "trusted"}

        lease_env.sleep.side_effect = _sleep
        await handler._handle_lease(MAC, IP, "h")
        assert calls["n"] == 2
        lease_env.auto_isolate_device.assert_not_awaited()

    async def test_admin_reservation_mismatch_skips_lease_persist(
        self, handler, lease_env, monkeypatch
    ):
        from api.certificates.network.ip_binding import cert_ip_binding_manager

        db = lease_env.db
        db.store["system:admin_configured"] = True
        db.store[f"mac_cert_binding:{MAC}"] = {
            "zone": "admin",
            "certificate_serial": "SERIAL123456789012345",
        }
        monkeypatch.setattr(
            cert_ip_binding_manager,
            "get_reserved_static_ip",
            AsyncMock(return_value=ADMIN_IP),
        )
        lease_env.find_cert.return_value = "SERIAL123456789012345"
        await handler._handle_lease(MAC, IP, "phone", client_id="01:aa")
        assert f"dhcp_lease:{MAC}" not in db.store
        lease_env.apply_mac_ip_pinning.assert_not_awaited()
        assert db.store["mac_cert_binding:cid:01:aa"]["zone"] == "admin"
        lease_env.update_certificate_ip.assert_awaited_once()
        lease_env.handle_admin_device_wrong_ip.assert_awaited_once_with(
            "SERIAL123456789012345", IP, MAC
        )
        lease_env.ensure_admin_dhcp_reservation.assert_awaited_once()
        assert f"connrule_identity:{MAC}" in lease_env.spawned

    async def test_cert_device_in_admin_range_auto_binds(self, handler, lease_env):
        lease_env.db.store["system:admin_configured"] = True
        lease_env.find_cert.return_value = "SERIALABCDEF0123456789"
        lease_env.admin_range.return_value = True
        await handler._handle_lease(MAC, ADMIN_IP, "phone")
        lease_env.auto_bind_admin_ip.assert_awaited_once_with(
            "SERIALABCDEF0123456789", ADMIN_IP, MAC
        )
        lease_env.retire_cross_bridge_for_previous_ips.assert_awaited_once_with(
            MAC, ADMIN_IP
        )
        lease_env.handle_admin_device_wrong_ip.assert_not_awaited()

    async def test_setup_ap_lease_creates_no_device(self, handler, lease_env):
        await handler._handle_lease(MAC, "192.168.100.20", "x")
        assert f"device_info:{MAC}" not in lease_env.db.store
        lease_env.auto_isolate_device.assert_not_awaited()

    async def test_topology_monitor_redetect_triggered(
        self, handler, lease_env, monkeypatch
    ):
        from api.network.zones import zone_manager

        monitor = SimpleNamespace(state="detecting", trigger_redetect=AsyncMock())
        monkeypatch.setattr(zone_manager, "_topology_monitor", monitor, raising=False)
        created = []

        def _create_task(coro):
            created.append(coro)
            coro.close()
            return MagicMock()

        monkeypatch.setattr("asyncio.create_task", _create_task)
        lease_env.first_boot.return_value = True
        await handler._handle_lease(MAC, IP, "x")
        assert len(created) == 1


class TestCollectAndClassify:
    def test_collect_fingerprint_failure_returns_false(self, monkeypatch):
        monkeypatch.setattr(
            de, "_merge_fingerprint", MagicMock(side_effect=RuntimeError("bad"))
        )
        assert (
            DHCPEventHandler._collect_fingerprint(
                {}, mac=MAC, client_id=None, vendor_class=None, requested_options=None
            )
            is False
        )

    async def test_classify_failure_falls_back(self, monkeypatch):
        from api import devices

        monkeypatch.setattr(
            devices.device_manager,
            "_classify_device",
            AsyncMock(side_effect=RuntimeError("x")),
        )
        assert await DHCPEventHandler._classify_new_device("h", MAC) == (
            "unknown",
            None,
            None,
        )

    async def test_classify_passes_dhcp_signals(self, monkeypatch):
        from api import devices

        classify = AsyncMock(return_value=("phone", "Apple", "Apple"))
        monkeypatch.setattr(devices.device_manager, "_classify_device", classify)
        result = await DHCPEventHandler._classify_new_device(
            None, MAC, vendor_class="android", requested_options="1,3"
        )
        assert result == ("phone", "Apple", "Apple")
        classify.assert_awaited_once_with(
            "unknown", MAC, dhcp_vendor_class="android", dhcp_param_list="1,3"
        )

    def test_fingerprint_collection_flag_fails_open(self, monkeypatch):
        import api.core.config as cfg

        monkeypatch.setattr(cfg, "get_config", MagicMock(side_effect=RuntimeError()))
        assert de._fingerprint_collection_enabled() is True

    def test_printer_hostname_classifier_miss(self, monkeypatch):
        assert de._hostname_is_printer(None) is False
        import api.devices.manager as dm

        monkeypatch.setattr(
            dm, "hostname_matches_keywords", MagicMock(side_effect=RuntimeError())
        )
        assert de._hostname_is_printer("zzz-unknown-host") is False

    def test_same_mac(self):
        assert de._same_mac("AA-BB-CC-DD-EE-01", MAC) is True
        assert de._same_mac(MAC, None) is False
        assert de._same_mac("--", "--") is False

    def test_invalidate_device_caches_survives_failures(self, monkeypatch):
        from api import devices

        monkeypatch.setattr(
            devices.device_manager,
            "invalidate_devices_cache",
            MagicMock(side_effect=RuntimeError("x")),
        )
        from api.admin import pwa

        inv = MagicMock(side_effect=RuntimeError("y"))
        monkeypatch.setattr(pwa, "invalidate_dashboard_cache", inv)
        de._invalidate_device_caches()
        inv.assert_called_once_with(panels=["device_stats"])


@pytest.mark.parametrize(
    "raw_flag,configured", [({"configured": False}, False), (None, True), (True, False)]
)
async def test_existing_lease_tail_uses_canonical_admin_state(
    handler, lease_env, raw_flag, configured
):
    lease_env.db.store["system:admin_configured"] = raw_flag
    lease_env.db.store[f"device_info:{MAC}"] = {
        "ip_address": IP,
        "hostname": "phone",
        "zone": "trusted",
    }
    lease_env.first_boot.return_value = not configured
    await handler._handle_lease(MAC, IP, "phone")
    lease_env.first_boot.assert_awaited()
    if configured:
        lease_env.process_zone_transitions.assert_awaited_once_with(MAC, IP)
        lease_env.find_webauthn.assert_awaited_once_with(MAC)
    else:
        lease_env.process_zone_transitions.assert_not_awaited()
        lease_env.find_webauthn.assert_not_awaited()
        lease_env.sleep.assert_not_awaited()


async def test_unknown_admin_state_does_not_enable_first_boot_shortcut(
    handler, lease_env
):
    lease_env.db.store[f"device_info:{MAC}"] = {
        "ip_address": IP,
        "hostname": "phone",
        "zone": "trusted",
    }
    lease_env.first_boot.side_effect = RuntimeError("admin state unavailable")
    await handler._handle_lease(MAC, IP, "phone")
    lease_env.process_zone_transitions.assert_awaited_once_with(MAC, IP)
    lease_env.find_webauthn.assert_awaited_once_with(MAC)


@pytest.mark.parametrize(
    ("marker_present", "durable_confirmation", "expected_zone"),
    [(True, True, "isolation"), (False, False, "isolation"), (False, True, "trusted")],
)
async def test_new_lease_requires_confirmed_first_boot_for_trusted_zone(
    handler,
    lease_env,
    marker_present,
    durable_confirmation,
    expected_zone,
    tmp_path,
    monkeypatch,
):
    marker = tmp_path / ".setup-complete"
    if marker_present:
        marker.touch()
    monkeypatch.setenv("SETUP_COMPLETE_MARKER", str(marker))
    from api.core.config import SYSTEM_CONFIG

    monkeypatch.setitem(SYSTEM_CONFIG, "SETUP_COMPLETE_MARKER", str(marker))
    lease_env.first_boot.side_effect = lease_env.confirm_first_boot
    lease_env.db.confirm_durable_value = AsyncMock(return_value=durable_confirmation)

    await handler._handle_lease(MAC, IP, "phone")

    assert lease_env.db.store[f"device_info:{MAC}"]["zone"] == expected_zone
    if expected_zone == "isolation":
        lease_env.process_zone_transitions.assert_awaited_once_with(MAC, IP)
    else:
        lease_env.process_zone_transitions.assert_not_awaited()
    if marker_present:
        lease_env.db.confirm_durable_value.assert_not_awaited()
    lease_env.auto_isolate_device.assert_awaited_once_with(MAC, IP, "phone")
