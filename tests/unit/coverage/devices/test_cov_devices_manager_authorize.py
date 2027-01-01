from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_devices_helpers import FakeDb, cfg

from api.devices import manager
from api.devices.manager import DeviceInfo, DeviceManager

MAC1 = "aa:bb:cc:dd:ee:01"


@pytest.fixture
def fdb(monkeypatch, tmp_path):
    from api.auth import security_lock

    class AuthorizationDb(FakeDb):
        async def set_durable(self, key, value):
            return await self.set(key, value)

        async def confirm_durable_candidates(self, key, values):
            return await self.get(key) in values

        async def delete_matching_durable(self, key, expected):
            if not await self.confirm_durable_candidates(key, [None, expected]):
                return False
            return await self.delete_durable(key)

    db = AuthorizationDb()
    monkeypatch.setattr(manager, "db", db)
    monkeypatch.setattr(security_lock, "_lock_directory", lambda: tmp_path)
    return db


@pytest.fixture
def notify(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr("api.admin.routes.websocket.notify_device_change", mock)
    return mock


@pytest.fixture
def fw(monkeypatch):
    fake = SimpleNamespace(
        add_device_rule=AsyncMock(return_value="rule-1"),
        remove_device_rule=AsyncMock(return_value=True),
        add_ip_based_rule=AsyncMock(return_value=True),
    )
    monkeypatch.setattr("api.network.firewall.firewall_manager", fake)
    return fake


def _future(hours=2):
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat()


def _wired_dm(monkeypatch, firewall_ok=True):
    dm = DeviceManager()
    monkeypatch.setattr(
        dm, "_detect_connection_type", AsyncMock(return_value=("ethernet", "eth1"))
    )
    monkeypatch.setattr(
        dm, "_apply_firewall_rules", AsyncMock(return_value=firewall_ok)
    )
    monkeypatch.setattr(
        dm, "_apply_firewall_rules_by_ip", AsyncMock(return_value=firewall_ok)
    )
    monkeypatch.setattr(dm, "_update_dhcp_config", AsyncMock())
    return dm


class TestAuthorizeDevice:
    async def test_requires_some_identifier(self, fdb):
        ok, msg = await DeviceManager().authorize_device("", "trusted", "admin")
        assert ok is False
        assert "At least one identifier" in msg

    async def test_rejects_invalid_zone(self, fdb):
        ok, msg = await DeviceManager().authorize_device(MAC1, "no zone!", "admin")
        assert ok is False
        assert msg.startswith("Invalid zone: no zone!")

    async def test_active_session_zone_is_updated(self, fdb):
        fdb.kv[f"device_session:{MAC1}"] = {
            "zone": "guest",
            "expires_at": _future(),
        }
        ok, msg = await DeviceManager().authorize_device(MAC1, "trusted", "root")
        assert (ok, msg) == (True, "Device session updated to trusted zone")
        assert fdb.kv[f"device_session:{MAC1}"]["zone"] == "trusted"
        assert fdb.kv[f"device_session:{MAC1}"]["username"] == "root"

    async def test_active_session_same_zone_is_a_noop(self, fdb):
        fdb.kv[f"device_session:{MAC1}"] = {
            "zone": "trusted",
            "expires_at": _future(),
        }
        ok, msg = await DeviceManager().authorize_device(MAC1, "trusted", "root")
        assert (ok, msg) == (True, "Device already authorized in trusted zone")

    @pytest.mark.parametrize("legacy", [False, True])
    async def test_active_session_zone_updates_matching_aliases(self, fdb, legacy):
        row = {
            "session_id": "shared",
            "mac_address": MAC1,
            "device_uuid": "D1",
            "username": "owner",
            "zone": "guest",
            "expires_at": _future(),
        }
        if not legacy:
            row["certificate_serial"] = "S1"
        keys = (
            "device_session:device:D1",
            "device_session:cert:S1",
            f"device_session:{MAC1}",
        )
        for key in keys:
            fdb.kv[key] = dict(row)

        ok, message = await DeviceManager().authorize_device(
            MAC1, "trusted", "root", device_uuid="D1"
        )

        assert (ok, message) == (True, "Device session updated to trusted zone")
        for key in keys:
            assert fdb.kv[key] == {**row, "zone": "trusted", "username": "root"}

    async def test_active_session_rollback_preserves_earlier_alias_values(
        self, monkeypatch, fdb
    ):
        row = {
            "session_id": "shared",
            "mac_address": MAC1,
            "device_uuid": "D1",
            "certificate_serial": "S1",
            "username": "owner",
            "zone": "guest",
            "expires_at": _future(),
        }
        primary = "device_session:device:D1"
        alias = "device_session:cert:S1"
        newer = {**row, "session_id": "other"}
        fdb.kv.update({primary: row, alias: row, f"device_session:{MAC1}": newer})
        persist = fdb.set_durable

        async def write(key, value):
            await persist(key, value)
            return key != alias or value["zone"] != "trusted"

        monkeypatch.setattr(fdb, "set_durable", write)
        ok, message = await DeviceManager().authorize_device(
            MAC1, "trusted", "root", device_uuid="D1"
        )

        assert ok is False and message.startswith("Device session update unconfirmed")
        assert fdb.kv[primary] == row and fdb.kv[alias] == row
        assert fdb.kv[f"device_session:{MAC1}"] == newer

    async def test_active_legacy_session_without_mac_matches_certificate_by_session_id(
        self, fdb
    ):
        row = {
            "session_id": "shared",
            "device_uuid": "D1",
            "username": "owner",
            "zone": "guest",
            "expires_at": _future(),
        }
        primary = "device_session:device:D1"
        alias = "device_session:cert:S1"
        fdb.kv.update({primary: dict(row), alias: dict(row)})

        ok, _ = await DeviceManager().authorize_device(
            "", "trusted", "root", device_uuid="D1"
        )

        assert ok is True
        assert fdb.kv[primary]["zone"] == fdb.kv[alias]["zone"] == "trusted"

    async def test_new_mac_without_uuid_is_refused(self, fdb):
        ok, msg = await DeviceManager().authorize_device(MAC1, "trusted", "root")
        assert ok is False
        assert "Device UUID required" in msg

    async def test_new_device_with_uuid_and_cert_creates_all_session_keys(
        self, monkeypatch, fdb, notify
    ):
        dm = _wired_dm(monkeypatch)
        monkeypatch.setattr(
            dm, "_resolve_ip_for_mac", AsyncMock(return_value="192.168.1.30")
        )
        ok, msg = await dm.authorize_device(
            MAC1,
            "trusted",
            "root",
            certificate_serial="SERIAL123",
            device_uuid="uuid-0001-abcd",
        )
        assert (ok, msg) == (True, "Device authorized to trusted zone")
        info = fdb.kv[f"device_info:{MAC1}"]
        assert info["connection_type"] == "ethernet"
        assert info["ip_address"] == "192.168.1.30"
        for key in (
            "device_session:device:uuid-0001-abcd",
            "device_session:cert:SERIAL123",
            f"device_session:{MAC1}",
        ):
            assert fdb.kv[key]["zone"] == "trusted"
            assert fdb.kv[key]["certificate_serial"] == "SERIAL123"
            assert key in fdb.sets["index:device_session"]
        assert fdb.kv["device_uuid:uuid-0001-abcd"]["mac_address"] == MAC1
        dm._apply_firewall_rules.assert_awaited_once_with(MAC1, "trusted", "ACCEPT")
        dm._update_dhcp_config.assert_awaited_once_with(MAC1, "trusted")
        assert notify.await_args.args[:2] == ("device_authorized", MAC1)

    async def test_cert_only_authorisation_uses_ip_rule(self, monkeypatch, fdb):
        dm = _wired_dm(monkeypatch)
        ok, _ = await dm.authorize_device(
            "", "guest", "root", certificate_serial="CERTONLY0123456789"
        )
        assert ok is True
        dm._apply_firewall_rules_by_ip.assert_awaited_once_with(
            "", "guest", "ACCEPT", "CERTONLY0123456789"
        )
        dm._update_dhcp_config.assert_not_awaited()
        assert "device_session:cert:CERTONLY0123456789" in fdb.kv

    async def test_firewall_failure_rolls_back_sessions(self, monkeypatch, fdb):
        fdb.kv[f"device_info:{MAC1}"] = {
            "mac_address": MAC1,
            "ip_address": "192.168.1.31",
        }
        dm = _wired_dm(monkeypatch, firewall_ok=False)
        ok, msg = await dm.authorize_device(
            MAC1, "trusted", "root", certificate_serial="S-77", device_uuid="D-77"
        )
        assert ok is False
        assert msg.startswith("Failed to apply firewall rules")
        assert "device_session:cert:S-77" not in fdb.kv
        assert "device_session:device:D-77" not in fdb.kv
        assert f"device_session:{MAC1}" not in fdb.kv
        assert not fdb.sets.get("index:device_session")

    async def test_failed_alias_write_restores_previous_sessions(
        self, monkeypatch, fdb
    ):
        old_cert = {"zone": "guest", "session_id": "previous"}
        fdb.kv["device_session:cert:S-77"] = old_cert
        fdb.kv[f"device_info:{MAC1}"] = {"ip_address": "192.168.1.31"}
        dm = _wired_dm(monkeypatch)
        persist = fdb.set_durable

        async def write(key, value):
            await persist(key, value)
            return key != f"device_session:{MAC1}"

        monkeypatch.setattr(fdb, "set_durable", write)
        ok, msg = await dm.authorize_device(
            MAC1, "trusted", "root", certificate_serial="S-77", device_uuid="D-77"
        )

        assert ok is False
        assert msg.startswith("Device session write unconfirmed")
        assert fdb.kv["device_session:cert:S-77"] == old_cert
        assert "device_session:device:D-77" not in fdb.kv
        assert f"device_session:{MAC1}" not in fdb.kv
        assert not fdb.sets.get("index:device_session")
        dm._apply_firewall_rules.assert_not_awaited()

    async def test_cancelled_firewall_application_rolls_back_sessions(
        self, monkeypatch, fdb
    ):
        fdb.kv[f"device_info:{MAC1}"] = {"ip_address": "192.168.1.31"}
        dm = _wired_dm(monkeypatch)
        started = asyncio.Event()

        async def firewall(*args):
            started.set()
            await asyncio.Future()

        monkeypatch.setattr(dm, "_apply_firewall_rules", firewall)
        pending = asyncio.create_task(dm.authorize_device(MAC1, "trusted", "root"))
        try:
            await asyncio.wait_for(started.wait(), timeout=2)
        finally:
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending

        assert f"device_session:{MAC1}" not in fdb.kv
        assert not fdb.sets.get("index:device_session")

    async def test_legacy_mac_only_device_is_authorised(self, monkeypatch, fdb):
        fdb.kv[f"device_info:{MAC1}"] = {
            "mac_address": MAC1,
            "ip_address": "192.168.1.32",
        }
        fdb.kv[f"device_session:{MAC1}"] = {"zone": "guest", "expires_at": "garbage"}
        dm = _wired_dm(monkeypatch)
        ok, msg = await dm.authorize_device(MAC1, "guest", "root", duration_hours=1)
        assert ok is True
        session = fdb.kv[f"device_session:{MAC1}"]
        assert session["ip_address"] == "192.168.1.32"
        assert session["username"] == "root"

    async def test_offline_known_device_can_be_authorised(self, monkeypatch, fdb):
        fdb.kv[f"device_info:{MAC1}"] = {"mac_address": MAC1, "ip_address": None}
        dm = _wired_dm(monkeypatch)
        ok, msg = await dm.authorize_device(MAC1, "trusted", "root")
        assert (ok, msg) == (True, "Device authorized to trusted zone")


class TestRevokeAndSessions:
    async def test_revoke_invalid_mac(self, fdb):
        ok, msg = await DeviceManager().revoke_device_access("zz")
        assert ok is False
        assert "Invalid MAC" in msg

    async def test_revoke_without_session(self, fdb):
        assert await DeviceManager().revoke_device_access(MAC1) == (
            True,
            "Device not currently authorized",
        )

    async def test_revoke_with_session(self, monkeypatch, fdb):
        fdb.kv[f"device_session:{MAC1}"] = {
            "username": "root",
            "zone": "trusted",
            "ip_address": "192.168.1.5",
            "expires_at": _future(),
        }
        dm = _wired_dm(monkeypatch)
        assert await dm.revoke_device_access(MAC1) == (True, "Device access revoked")
        assert f"device_session:{MAC1}" not in fdb.kv
        dm._apply_firewall_rules.assert_awaited_once_with(MAC1, "trusted", "DROP")
        dm._update_dhcp_config.assert_awaited_once_with(MAC1, "isolation")

    @pytest.mark.parametrize("legacy", [False, True])
    async def test_revoke_removes_matching_aliases_and_index(
        self, monkeypatch, fdb, legacy
    ):
        mac_key = f"device_session:{MAC1}"
        cert_key = "device_session:cert:S1"
        uuid_key = "device_session:device:D1"
        row = {
            "session_id": "first",
            "device_uuid": "D1",
            "mac_address": MAC1,
            "username": "root",
            "zone": "trusted",
            "ip_address": "192.168.1.5",
            "expires_at": _future(),
        }
        if not legacy:
            row["certificate_serial"] = "S1"
        for key in (mac_key, cert_key, uuid_key):
            fdb.kv[key] = dict(row)
            await fdb.sadd("index:device_session", key)
        keys = AsyncMock(wraps=fdb.keys)
        monkeypatch.setattr(fdb, "keys", keys)
        dm = _wired_dm(monkeypatch)

        assert await dm.revoke_device_access(MAC1) == (True, "Device access revoked")
        assert not fdb.sets["index:device_session"]
        assert all(key not in fdb.kv for key in (mac_key, cert_key, uuid_key))
        assert keys.await_count == int(legacy)

    async def test_revoke_preserves_a_reused_alias_and_handles_missing_mac(
        self, monkeypatch, fdb
    ):
        mac_key = f"device_session:{MAC1}"
        cert_key = "device_session:cert:S1"
        row = {
            "session_id": "first",
            "mac_address": MAC1,
            "certificate_serial": "S1",
            "username": "root",
            "zone": "trusted",
            "ip_address": "192.168.1.5",
            "expires_at": _future(),
        }
        newer = {**row, "session_id": "another", "mac_address": "aa:bb:cc:dd:ee:02"}
        fdb.kv.update({mac_key: row, cert_key: newer})
        dm = _wired_dm(monkeypatch)

        assert await dm.revoke_device_access(MAC1) == (True, "Device access revoked")
        assert fdb.kv[cert_key] == newer
        fdb.kv[cert_key] = row
        assert await dm.revoke_device_access(MAC1) == (True, "Device access revoked")
        assert cert_key not in fdb.kv

    async def test_revoke_keeps_mac_until_alias_deletion_is_confirmed(
        self, monkeypatch, fdb
    ):
        mac_key = f"device_session:{MAC1}"
        cert_key = "device_session:cert:S1"
        row = {
            "session_id": "first",
            "mac_address": MAC1,
            "certificate_serial": "S1",
            "username": "root",
            "zone": "trusted",
            "ip_address": "192.168.1.5",
            "expires_at": _future(),
        }
        fdb.kv.update({mac_key: row, cert_key: row})
        delete = AsyncMock(return_value=False)
        actual_delete = fdb.delete_matching_durable
        monkeypatch.setattr(fdb, "delete_matching_durable", delete)
        dm = _wired_dm(monkeypatch)

        assert (await dm.revoke_device_access(MAC1))[0] is False
        delete.assert_awaited_once_with(cert_key, row)
        assert mac_key in fdb.kv

        monkeypatch.setattr(fdb, "delete_matching_durable", actual_delete)
        assert (await dm.revoke_device_access(MAC1))[0] is True

    def test_session_key_priority(self):
        dm = DeviceManager()
        assert dm._get_session_key("u", "c", MAC1) == "device_session:device:u"
        assert dm._get_session_key(None, "c", MAC1) == "device_session:cert:c"
        assert dm._get_session_key(None, None, MAC1) == f"device_session:{MAC1}"
        with pytest.raises(ValueError):
            dm._get_session_key()

    async def test_session_fallback_order(self, fdb):
        dm = DeviceManager()
        fdb.kv["device_session:cert:c1"] = {"via": "cert"}
        fdb.kv[f"device_session:{MAC1}"] = {"via": "mac"}
        assert await dm.get_device_session_with_fallback("missing", "c1", MAC1) == {
            "via": "cert"
        }
        assert await dm.get_device_session_with_fallback("missing", "c2", MAC1) == {
            "via": "mac"
        }
        fdb.kv["device_session:device:u1"] = {"via": "uuid"}
        assert await dm.get_device_session_with_fallback("u1") == {"via": "uuid"}
        assert await dm.get_device_session_with_fallback(None, None, None) is None
        fdb.fail_on.add("get")
        assert await dm.get_device_session_with_fallback("u1") is None


class TestFirewallRules:
    async def test_ip_rule_disabled_firewall_short_circuits(self, monkeypatch, fw):
        monkeypatch.setattr(
            manager, "get_config", lambda: cfg(ENABLE_DYNAMIC_FIREWALL=False)
        )
        dm = DeviceManager()
        assert await dm._apply_firewall_rules_by_ip("192.168.1.5", "z", "ACCEPT", "s")
        assert await dm._apply_firewall_rules(MAC1, "z", "ACCEPT")
        fw.add_ip_based_rule.assert_not_awaited()
        fw.add_device_rule.assert_not_awaited()

    async def test_ip_rule_passes_reference(self, monkeypatch, fw):
        monkeypatch.setattr(manager, "get_config", cfg)
        dm = DeviceManager()
        assert await dm._apply_firewall_rules_by_ip(
            "192.168.1.5", "guest", "DROP", "SER"
        )
        kwargs = fw.add_ip_based_rule.await_args.kwargs
        assert kwargs["reference_id"] == "cert:SER"
        assert kwargs["action"].name == "DROP"

    async def test_ip_rule_error_returns_false(self, monkeypatch, fw):
        monkeypatch.setattr(manager, "get_config", cfg)
        fw.add_ip_based_rule.side_effect = RuntimeError("nft")
        assert (
            await DeviceManager()._apply_firewall_rules_by_ip("1.2.3.4", "g", "A", "s")
            is False
        )

    @pytest.mark.parametrize(
        ("result", "expected"),
        [("rule-9", True), ("error:nope", False), ("disabled", False)],
    )
    async def test_accept_uses_rule_result(self, monkeypatch, fw, result, expected):
        monkeypatch.setattr(manager, "get_config", cfg)
        fw.add_device_rule.return_value = result
        assert await DeviceManager()._apply_firewall_rules(MAC1, "g", "ACCEPT") is (
            expected
        )
        assert fw.add_device_rule.await_args.kwargs["created_by"] == "device_manager"

    async def test_drop_removes_rule(self, monkeypatch, fw):
        monkeypatch.setattr(manager, "get_config", cfg)
        fw.remove_device_rule.return_value = 0
        assert await DeviceManager()._apply_firewall_rules(MAC1, "g", "DROP") is False
        fw.remove_device_rule.assert_awaited_once_with(mac_address=MAC1, zone="g")

    async def test_firewall_exception_returns_false(self, monkeypatch, fw):
        monkeypatch.setattr(manager, "get_config", cfg)
        fw.remove_device_rule.side_effect = RuntimeError("x")
        assert await DeviceManager()._apply_firewall_rules(MAC1, "g", "DROP") is False

    async def test_rollback_reverses_each_rule(self, monkeypatch):
        dm = DeviceManager()
        calls = []

        async def _apply(mac, zone, action):
            calls.append((mac, zone, action))
            if mac == "m3":
                raise RuntimeError("boom")
            return mac != "m2"

        monkeypatch.setattr(dm, "_apply_firewall_rules", _apply)
        assert await dm._rollback_firewall_rules([{"mac": "m1", "zone": "a"}]) is True
        rules = [
            {"mac": "m1", "zone": "a", "action": "ACCEPT"},
            {"mac": "m2", "zone": "b", "action": "DROP"},
            {"mac": "m3", "zone": "c"},
        ]
        assert await dm._rollback_firewall_rules(rules) is False
        assert calls[1:] == [
            ("m3", "c", "DROP"),
            ("m2", "b", "ACCEPT"),
            ("m1", "a", "DROP"),
        ]


class _FakeDhcp:
    instances: list = []

    def __init__(self):
        self.generated = []
        self.reloaded = 0
        self.released = []
        self.release_error = None
        _FakeDhcp.instances.append(self)

    async def generate_flat_mode_hosts(self, zone):
        self.generated.append(zone)

    async def reload_dnsmasq_debounced(self):
        self.reloaded += 1

    async def release_and_remove_lease(self, mac):
        if self.release_error:
            raise self.release_error
        self.released.append(mac)
        return True


class TestUpdateDhcpConfig:
    @pytest.fixture(autouse=True)
    def _dhcp(self, monkeypatch):
        _FakeDhcp.instances = []
        monkeypatch.setattr(
            "api.network.zones.services.dhcp_service.DHCPService", _FakeDhcp
        )

    async def test_trusted_zone_regenerates_and_releases(self, fdb):
        await DeviceManager()._update_dhcp_config(MAC1, "trusted")
        svc = _FakeDhcp.instances[0]
        assert svc.generated == ["trusted", "isolation"]
        assert svc.reloaded == 1
        assert svc.released == [MAC1]
        assert fdb.kv[f"dhcp_config:{MAC1}"]["zone"] == "trusted"

    async def test_admin_zone_keeps_lease(self, fdb):
        await DeviceManager()._update_dhcp_config(MAC1, "admin")
        assert _FakeDhcp.instances[0].released == []

    async def test_isolation_zone_generates_once(self, fdb, monkeypatch):
        original_init = _FakeDhcp.__init__

        def _init(self):
            original_init(self)
            self.release_error = RuntimeError("no lease")

        monkeypatch.setattr(_FakeDhcp, "__init__", _init)
        await DeviceManager()._update_dhcp_config(MAC1, "isolation")
        svc = _FakeDhcp.instances[0]
        assert svc.generated == ["isolation"]
        assert svc.released == []

    async def test_store_failure_propagates(self, fdb):
        fdb.fail_on.add("set")
        with pytest.raises(RuntimeError):
            await DeviceManager()._update_dhcp_config(MAC1, "trusted")


class TestAutoIsolate:
    @pytest.fixture
    def audit(self, monkeypatch):
        fake = SimpleNamespace(enqueue_security_event=AsyncMock())
        monkeypatch.setattr(
            "api.infrastructure.logging.audit_logger.audit_logger", fake
        )
        return fake

    @pytest.fixture
    def threat(self, monkeypatch):
        mock = AsyncMock()
        monkeypatch.setattr(
            "api.infrastructure.notifications.dispatch.notify_threat", mock
        )
        return mock

    def _device(self):
        return DeviceInfo(mac_address=MAC1, ip_address="192.168.1.40")

    async def test_success_marks_isolated_and_pushes(self, fdb, fw, audit, threat):
        assert await DeviceManager()._auto_isolate_new_device(self._device())
        marker = fdb.kv[f"device_discovered:{MAC1}"]
        assert marker["isolated"] is True
        assert fdb.expiry[f"device_discovered:{MAC1}"] == 2592000
        assert (
            audit.enqueue_security_event.await_args.kwargs["event_type"]
            == "device_auto_isolated"
        )
        assert threat.await_args.kwargs["event_key"] == f"newdev:{MAC1}"

    async def test_success_survives_audit_and_push_failures(
        self, fdb, fw, audit, threat
    ):
        audit.enqueue_security_event.side_effect = RuntimeError("queue full")
        threat.side_effect = RuntimeError("push down")
        assert await DeviceManager()._auto_isolate_new_device(self._device())
        assert fdb.kv[f"device_discovered:{MAC1}"]["isolated"] is True

    async def test_refused_drop_records_short_retry(
        self, monkeypatch, fdb, fw, audit, threat
    ):
        monkeypatch.setattr(
            "api.core.config._get_system_value", lambda k, d=None, t=str: 5
        )
        fw.add_device_rule.return_value = "error:nft failed"
        audit.enqueue_security_event.side_effect = RuntimeError("queue")
        assert await DeviceManager()._auto_isolate_new_device(self._device()) is False
        marker = fdb.kv[f"device_discovered:{MAC1}"]
        assert marker["isolated"] is False
        assert marker["isolation_error"] == "error:nft failed"
        assert fdb.expiry[f"device_discovered:{MAC1}"] == 30
        threat.assert_not_awaited()

    async def test_disabled_firewall_keeps_long_marker(self, fdb, fw, audit, threat):
        fw.add_device_rule.return_value = "disabled"
        assert await DeviceManager()._auto_isolate_new_device(self._device()) is False
        assert fdb.expiry[f"device_discovered:{MAC1}"] == 2592000
        kwargs = audit.enqueue_security_event.await_args.kwargs
        assert kwargs["severity"] == "medium"
        assert kwargs["details"]["firewall_disabled"] is True

    async def test_firewall_exception_returns_false(self, fdb, fw, audit):
        fw.add_device_rule.side_effect = RuntimeError("crash")
        assert await DeviceManager()._auto_isolate_new_device(self._device()) is False
        assert f"device_discovered:{MAC1}" not in fdb.kv


class TestRegisterAndRemove:
    async def test_register_rejects_bad_input(self, fdb):
        dm = DeviceManager()
        assert (await dm.register_device({}))["success"] is False
        bad_zone = await dm.register_device({"mac_address": MAC1, "zone": "x y"})
        assert bad_zone["error"].startswith("Invalid zone: x y")
        bad_ip = await dm.register_device({"mac_address": MAC1, "ip_address": "nope"})
        assert bad_ip["error"].startswith("Invalid IP address: nope")

    async def test_register_new_device_authorises_and_commits(
        self, monkeypatch, fdb, notify
    ):
        lbu = MagicMock()
        monkeypatch.setattr(
            "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced",
            lbu,
        )
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_classify_device", AsyncMock(return_value=("tv", "LG", "LG"))
        )
        monkeypatch.setattr(
            dm, "authorize_device", AsyncMock(return_value=(False, "nope"))
        )
        result = await dm.register_device(
            {
                "mac_address": MAC1,
                "hostname": "living-room",
                "zone": "trusted",
                "ip_address": "192.168.1.60",
                "authorized_by": "root",
            }
        )
        assert result["success"] is True
        assert result["device"]["device_type"] == "tv"
        assert fdb.kv[f"device_info:{MAC1}"]["hostname"] == "living-room"
        dm.authorize_device.assert_awaited_once_with(MAC1, "trusted", "root", 8)
        lbu.assert_called_once_with("device registered")
        assert notify.await_args.args[:2] == ("device_added", MAC1)

    async def test_register_existing_keeps_first_seen(self, monkeypatch, fdb):
        first = "2026-01-01T00:00:00+00:00"
        fdb.kv[f"device_info:{MAC1}"] = {
            "mac_address": MAC1,
            "ip_address": "192.168.1.61",
            "first_seen": first,
        }
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_classify_device", AsyncMock(return_value=("unknown", None, None))
        )
        result = await dm.register_device({"mac_address": MAC1})
        assert result["device"]["ip_address"] == "192.168.1.61"
        assert fdb.kv[f"device_info:{MAC1}"]["first_seen"] == first

    async def test_register_unexpected_error(self, monkeypatch, fdb):
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_classify_device", AsyncMock(side_effect=RuntimeError("x"))
        )
        result = await dm.register_device({"mac_address": MAC1})
        assert result["error"] == "internal_error"

    async def test_remove_paths(self, monkeypatch, fdb, notify):
        dm = DeviceManager()
        assert (await dm.remove_device("bad"))["error"] == "validation_error"
        assert (await dm.remove_device(MAC1))["error"] == "not_found"
        fdb.kv[f"device_info:{MAC1}"] = {"mac_address": MAC1, "ip_address": "1.2.3.4"}
        fdb.kv["arp_history:1.2.3.4"] = []
        fdb.kv[f"dhcp_config:{MAC1}"] = {}
        monkeypatch.setattr(
            dm, "revoke_device_access", AsyncMock(return_value=(True, "ok"))
        )
        result = await dm.remove_device(MAC1)
        assert result["success"] is True
        assert f"device_info:{MAC1}" not in fdb.kv
        assert "arp_history:1.2.3.4" not in fdb.kv
        assert notify.await_args.args == ("device_removed", MAC1)

    async def test_remove_falls_back_when_pipeline_fails(self, monkeypatch, fdb):
        dm = DeviceManager()
        fdb.kv[f"device_info:{MAC1}"] = {"mac_address": MAC1}
        fdb.fail_on.add("pipeline")
        monkeypatch.setattr(
            dm, "revoke_device_access", AsyncMock(return_value=(True, "ok"))
        )
        assert (await dm.remove_device(MAC1))["success"] is True
        assert f"device_info:{MAC1}" not in fdb.kv

    async def test_remove_unexpected_error(self, monkeypatch, fdb):
        dm = DeviceManager()
        fdb.kv[f"device_info:{MAC1}"] = {"mac_address": MAC1}
        monkeypatch.setattr(
            dm, "revoke_device_access", AsyncMock(side_effect=RuntimeError("x"))
        )
        assert (await dm.remove_device(MAC1))["error"] == "internal_error"


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_revoke_keeps_session_when_firewall_is_unconfirmed(monkeypatch, fdb, ack):
    key = f"device_session:{MAC1}"
    row = {
        "username": "root",
        "zone": "trusted",
        "ip_address": "192.168.1.5",
        "expires_at": _future(),
    }
    fdb.kv[key] = dict(row)
    dm = _wired_dm(monkeypatch, firewall_ok=ack)
    ok, _message = await dm.revoke_device_access(MAC1)
    assert ok is False
    assert fdb.kv[key] == row
    dm._update_dhcp_config.assert_not_awaited()


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_revoke_requires_confirmed_session_deletion(monkeypatch, fdb, ack):
    key = f"device_session:{MAC1}"
    row = {
        "username": "root",
        "zone": "trusted",
        "ip_address": "192.168.1.5",
        "expires_at": _future(),
    }
    fdb.kv[key] = dict(row)
    monkeypatch.setattr(
        fdb, "delete_durable", AsyncMock(return_value=ack), raising=False
    )
    dm = _wired_dm(monkeypatch)
    ok, _message = await dm.revoke_device_access(MAC1)
    assert ok is False
    assert fdb.kv[key] == row
    dm._update_dhcp_config.assert_not_awaited()


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_revoke_missing_session_needs_absence_proof(monkeypatch, fdb, ack):
    monkeypatch.setattr(fdb, "confirm_durable_value", AsyncMock(return_value=ack))
    dm = _wired_dm(monkeypatch)
    ok, _message = await dm.revoke_device_access(MAC1)
    assert ok is False
    dm._apply_firewall_rules.assert_not_awaited()


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_remove_stops_before_cleanup_when_revocation_is_unconfirmed(
    monkeypatch, fdb, notify, ack
):
    row = {"mac_address": MAC1, "ip_address": "192.168.1.5"}
    fdb.kv.update(
        {
            f"device_info:{MAC1}": row,
            f"device_session:{MAC1}": {"zone": "trusted"},
            f"dhcp_config:{MAC1}": {"zone": "trusted"},
        }
    )
    before = dict(fdb.kv)
    dm = DeviceManager()
    monkeypatch.setattr(
        dm, "revoke_device_access", AsyncMock(return_value=(ack, "unconfirmed"))
    )
    result = await dm.remove_device(MAC1)
    assert result["success"] is False
    assert fdb.kv == before
    notify.assert_not_awaited()
