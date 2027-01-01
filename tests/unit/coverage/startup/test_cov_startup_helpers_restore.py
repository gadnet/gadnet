from __future__ import annotations

import asyncio
import importlib
import types
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_startup_helpers_fakes import FakeDB

from api.core.db_utils.constants import mac_cert_binding_key
from api.startup import startup_helpers as sh


@pytest.fixture
def prod(monkeypatch):
    monkeypatch.setattr(sh, "IS_WINDOWS", False)
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", False)


@pytest.fixture
def fake_db(monkeypatch):
    from api.core import database

    db = FakeDB()
    monkeypatch.setattr(database, "db", db)
    return db


class FakeBindingMgr:
    DEFAULT_TTL_HOURS = 8

    def __init__(self):
        self.existing: dict[str, object] = {}
        self.by_uuid: dict[str, object] = {}
        self.uuid_for_cert: dict[str, str] = {}
        self.bind_result: object = True
        self.bind_calls: list[dict] = []
        self.resolve_calls: list[tuple] = []
        self.cleanups = 0

    async def cleanup_stale_admin_static_conf(self):
        self.cleanups += 1

    async def get_binding(self, serial, identifier_type="cert"):
        return self.existing.get(serial)

    async def resolve_device_uuid_for_cert(self, serial, exclude=None):
        self.resolve_calls.append((serial, exclude))
        return self.uuid_for_cert.get(serial)

    async def get_binding_by_uuid(self, uuid):
        return self.by_uuid.get(uuid)

    async def bind(self, **kw):
        self.bind_calls.append(kw)
        if isinstance(self.bind_result, Exception):
            raise self.bind_result
        if self.bind_result is True:
            return types.SimpleNamespace(device_uuid=kw["device_uuid"])
        return self.bind_result


@pytest.fixture
def admin_env(monkeypatch, fake_db, prod, tmp_path):
    from api.auth import security_lock

    ipb = importlib.import_module("api.certificates.network.ip_binding")
    zones_pkg = importlib.import_module("api.network.zones")
    dhcp_mod = importlib.import_module("api.network.zones.services.dhcp_service")

    mgr = FakeBindingMgr()
    zm = types.SimpleNamespace(_initialized=True, zones={"admin": object()})
    dhcp = {"hosts": [], "reloads": 0, "error": None}

    class FakeDHCP:
        async def generate_flat_mode_hosts(self, zone):
            if dhcp["error"]:
                raise dhcp["error"]
            dhcp["hosts"].append(zone)

        async def reload_dnsmasq(self):
            dhcp["reloads"] += 1

    monkeypatch.setattr(ipb, "cert_ip_binding_manager", mgr)
    monkeypatch.setattr(zones_pkg, "zone_manager", zm)
    monkeypatch.setattr(dhcp_mod, "DHCPService", FakeDHCP)
    monkeypatch.setattr(security_lock, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(
        fake_db,
        "confirm_durable_value",
        AsyncMock(side_effect=lambda key, value: fake_db.data.get(key) == value),
        raising=False,
    )
    monkeypatch.setattr(fake_db, "set_durable", fake_db.set, raising=False)
    return types.SimpleNamespace(db=fake_db, mgr=mgr, zm=zm, dhcp=dhcp)


def _seed_admin(db, *, serial="ABCDEF0123456789XYZ", mac="AA:BB:CC:00:11:22"):
    db.data["users:alice"] = {
        "username": "alice",
        "uuid": "user-uuid-1",
        "roles": ["admin"],
    }
    db.data["admin_static_ip:1"] = {
        "username": "alice",
        "certificate_serial": serial,
        "ip_address": "192.168.10.2",
        "mac_address": mac,
    }
    return serial, mac


async def test_admin_restore_skipped_in_development(monkeypatch, admin_env):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", True)
    _seed_admin(admin_env.db)
    assert await sh.restore_admin_bindings() == 0
    assert admin_env.mgr.bind_calls == []


async def test_admin_restore_waits_for_admin_zone(admin_env):
    admin_env.zm.zones = {}
    _seed_admin(admin_env.db)
    assert await sh.restore_admin_bindings() == 0
    admin_env.zm._initialized = False
    admin_env.zm.zones = {"admin": 1}
    assert await sh.restore_admin_bindings() == 0
    assert admin_env.mgr.bind_calls == []


async def test_admin_restore_no_users(admin_env):
    assert await sh.restore_admin_bindings() == 0
    assert admin_env.mgr.cleanups == 1


async def test_admin_restore_full_path(admin_env):
    db, mgr = admin_env.db, admin_env.mgr
    serial, mac = _seed_admin(db)
    db.data["users:bob"] = {"username": "bob", "roles": ["user"]}
    db.data["users:empty"] = None
    db.data["admin_static_ip:2"] = {"username": "carol", "certificate_serial": "S2"}
    db.data["admin_static_ip:3"] = {"username": "alice", "certificate_serial": "S3"}
    db.data["admin_static_ip:4"] = None
    mgr.uuid_for_cert[serial] = "device-uuid-123456"

    assert await sh.restore_admin_bindings() == 1

    [call] = mgr.bind_calls
    assert call["certificate_serial"] == serial
    assert call["ip_address"] == "192.168.10.2"
    assert call["device_uuid"] == "device-uuid-123456"
    assert call["zone"] == "admin" and call["username"] == "alice"
    assert call["create_firewall_rule"] is True
    assert call["two_fa_verified"] is False
    assert call["duration_hours"] == 8
    assert mgr.resolve_calls == [(serial, {"user-uuid-1"})]

    mcb = db.data[mac_cert_binding_key(mac)]
    assert mcb["device_uuid"] == "device-uuid-123456"
    assert mcb["zone"] == "admin" and mcb["source"] == "restore_admin_bindings"

    za = db.data["zone_assignment:aabbcc001122_admin"]
    assert za["zone_id"] == "admin" and za["assigned_by"] == "system_restore"
    ca = db.data[f"zone_assignment:cert:{serial}"]
    assert ca["assignment_type"] == "certificate" and ca["current_ip"] == "192.168.10.2"
    assert db.sets["index:zone_assignment"] == {
        "zone_assignment:aabbcc001122_admin",
        f"zone_assignment:cert:{serial}",
    }
    assert admin_env.dhcp == {"hosts": ["admin"], "reloads": 1, "error": None}


async def test_admin_restore_scans_reservations_once_for_multiple_admins(
    admin_env, monkeypatch
):
    db = admin_env.db
    first, _ = _seed_admin(db)
    db.data["users:bob"] = {"username": "bob", "roles": ["admin"]}
    db.data["users:corrupt"] = {"username": "corrupt", "roles": "admin"}
    db.data["admin_static_ip:2"] = {
        "username": "bob",
        "certificate_serial": "S2",
        "ip_address": "192.168.10.3",
    }
    db.data["admin_static_ip:3"] = {
        "username": "corrupt",
        "certificate_serial": "S3",
        "ip_address": "192.168.10.4",
    }
    db.data["admin_static_ip:4"] = ["bad record"]
    keys = AsyncMock(wraps=db.keys)
    get = AsyncMock(wraps=db.get)
    monkeypatch.setattr(db, "keys", keys)
    monkeypatch.setattr(db, "get", get)

    assert await sh.restore_admin_bindings() == 2

    assert [call.args for call in keys.await_args_list] == [
        ("users:*",),
        ("admin_static_ip:*",),
    ]
    reads = [call.args[0] for call in get.await_args_list]
    assert [key for key in reads if key.startswith("admin_static_ip:")] == [
        f"admin_static_ip:{index}" for index in range(1, 5)
    ]
    assert [call["certificate_serial"] for call in admin_env.mgr.bind_calls] == [
        first,
        "S2",
    ]
    assert admin_env.dhcp["reloads"] == 1


async def test_admin_restore_does_not_index_rejected_assignment(admin_env, monkeypatch):
    db = admin_env.db
    serial, _ = _seed_admin(db)
    rejected = f"zone_assignment:cert:{serial}"
    actual_set = db.set

    async def set_assignment(key, value):
        if key == rejected:
            return False
        return await actual_set(key, value)

    monkeypatch.setattr(db, "set", set_assignment)
    assert await sh.restore_admin_bindings() == 1
    assert rejected not in db.data
    assert db.sets["index:zone_assignment"] == {"zone_assignment:aabbcc001122_admin"}


async def test_admin_restore_ignores_invalid_address_before_mac_lookup_publication(
    admin_env,
):
    db = admin_env.db
    _, mac = _seed_admin(db)
    db.data["admin_static_ip:1"]["ip_address"] = "invalid-address"

    assert await sh.restore_admin_bindings() == 0
    assert mac_cert_binding_key(mac) not in db.data
    assert admin_env.mgr.bind_calls == []


async def test_admin_restore_keeps_existing_records(admin_env):
    db, mgr = admin_env.db, admin_env.mgr
    serial, mac = _seed_admin(db)
    db.data[mac_cert_binding_key(mac)] = {"certificate_serial": "OLD"}
    db.data["zone_assignment:aabbcc001122_admin"] = {"zone_id": "admin", "keep": 1}
    db.data[f"zone_assignment:cert:{serial}"] = {"zone_id": "admin", "keep": 2}
    assert await sh.restore_admin_bindings() == 1
    assert db.data[mac_cert_binding_key(mac)] == {"certificate_serial": "OLD"}
    assert db.data["zone_assignment:aabbcc001122_admin"]["keep"] == 1
    assert db.data[f"zone_assignment:cert:{serial}"]["keep"] == 2
    assert mgr.bind_calls[0]["device_uuid"] is None


async def test_admin_restore_without_mac(admin_env):
    db, mgr = admin_env.db, admin_env.mgr
    serial, _ = _seed_admin(db, mac=None)
    assert await sh.restore_admin_bindings() == 1
    assert not any(k.startswith("mac_cert_binding") for k in db.data)
    assert f"zone_assignment:cert:{serial}" in db.data


async def test_admin_restore_skips_live_binding(admin_env):
    serial, _ = _seed_admin(admin_env.db)
    admin_env.mgr.existing[serial] = {"ip": "x"}
    assert await sh.restore_admin_bindings() == 0
    assert admin_env.mgr.bind_calls == []
    assert admin_env.dhcp["hosts"] == []


async def test_admin_restore_keeps_a_live_passkey_binding(admin_env):
    serial, _ = _seed_admin(admin_env.db)
    admin_env.mgr.by_uuid[serial] = {"ip": "x", "two_fa_verified": True}
    assert await sh.restore_admin_bindings() == 0
    assert admin_env.mgr.bind_calls == []


async def test_admin_restore_skips_live_binding_by_device_uuid(admin_env):
    serial, _ = _seed_admin(admin_env.db)
    admin_env.mgr.uuid_for_cert[serial] = "dev-uuid-xyz"
    admin_env.mgr.by_uuid["dev-uuid-xyz"] = {"ip": "x"}
    assert await sh.restore_admin_bindings() == 0
    assert admin_env.mgr.bind_calls == []


async def test_admin_restore_bind_failure_or_none(admin_env):
    _, mac = _seed_admin(admin_env.db)
    admin_env.mgr.bind_result = RuntimeError("iptables busy")
    assert await sh.restore_admin_bindings() == 0
    admin_env.mgr.bind_result = None
    assert await sh.restore_admin_bindings() == 0
    assert mac_cert_binding_key(mac) not in admin_env.db.data
    assert admin_env.dhcp["hosts"] == []


async def test_admin_restore_preserves_unconfirmed_mac_identity(admin_env):
    _, mac = _seed_admin(admin_env.db)
    admin_env.db.confirm_durable_value.return_value = False
    admin_env.db.confirm_durable_value.side_effect = None

    assert await sh.restore_admin_bindings() == 1
    assert mac_cert_binding_key(mac) not in admin_env.db.data


async def test_admin_restore_dhcp_failure_still_counts(admin_env):
    _seed_admin(admin_env.db)
    admin_env.dhcp["error"] = RuntimeError("dnsmasq down")
    assert await sh.restore_admin_bindings() == 1


async def test_admin_restore_admin_without_reservations(admin_env):
    admin_env.db.data["users:alice"] = {"username": "alice", "roles": ["admin"]}
    assert await sh.restore_admin_bindings() == 0


async def test_admin_restore_storage_error_returns_zero(admin_env):
    admin_env.db.fail_keys = True
    assert await sh.restore_admin_bindings() == 0


@pytest.fixture
def fw(monkeypatch, fake_db, prod):
    fw_mod = importlib.import_module("api.network.firewall")
    calls: list[dict] = []
    fail_ips: set[str] = set()

    async def add_certificate_rule(**kw):
        if kw["current_ip"] in fail_ips:
            raise RuntimeError("iptables")
        calls.append(kw)

    monkeypatch.setattr(
        fw_mod,
        "firewall_manager",
        types.SimpleNamespace(add_certificate_rule=add_certificate_rule),
    )
    return fake_db, calls, fail_ips


def _iso(hours):
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat()


async def test_cert_rules_skipped_on_windows(monkeypatch, fw):
    monkeypatch.setattr(sh, "IS_WINDOWS", True)
    db, calls, _ = fw
    db.data["cert_ip_binding:device:a"] = {
        "certificate_serial": "S",
        "ip_address": "1.1.1.1",
    }
    assert await sh.restore_cert_firewall_rules() == 0
    assert calls == []


async def test_cert_rules_restored_from_device_and_legacy_keys(fw):
    db, calls, fail_ips = fw
    db.data.update(
        {
            "cert_ip_binding:device:a": {
                "certificate_serial": "SA",
                "ip_address": "10.0.0.1",
                "zone": "admin",
                "device_uuid": "a",
                "expires_at": _iso(5.5),
            },
            "cert_ip_binding:device:b": {
                "certificate_serial": "SB",
                "ip_address": "10.0.0.2",
                "expires_at": _iso(-1),
            },
            "cert_ip_binding:device:c": {
                "certificate_serial": "SC",
                "ip_address": "10.0.0.3",
            },
            "cert_ip_binding:device:d": {"certificate_serial": "SD"},
            "cert_ip_binding:device:e": None,
            "cert_ip_binding:device:f": {
                "certificate_serial": "SF",
                "ip_address": "10.0.0.6",
                "expires_at": _iso(0.2),
            },
            "cert_ip_binding:device:g": {
                "certificate_serial": "SG",
                "ip_address": "10.0.0.7",
            },
            "cert_ip_binding:L1": {"device_uuid": "a"},
            "cert_ip_binding:L2": {
                "certificate_serial": "L2",
                "ip_address": "10.0.1.2",
                "device_uuid": "zz",
            },
            "cert_ip_binding:L3": {
                "certificate_serial": "L3",
                "ip_address": "10.0.1.3",
                "expires_at": _iso(-2),
            },
            "cert_ip_binding:L4": {
                "certificate_serial": "L4",
                "ip_address": "10.0.1.4",
                "zone": "guest",
            },
            "cert_ip_binding:L5": {"certificate_serial": "L5"},
            "cert_ip_binding:L6": None,
            "cert_ip_binding:L7": {
                "certificate_serial": "L7",
                "ip_address": "10.0.1.7",
                "expires_at": _iso(3.5),
            },
            "cert_ip_binding:L8": {
                "certificate_serial": "L8",
                "ip_address": "10.0.1.8",
            },
        }
    )
    fail_ips.update({"10.0.0.7", "10.0.1.8"})
    assert await sh.restore_cert_firewall_rules() == 5
    by_ip = {c["current_ip"]: c for c in calls}
    assert set(by_ip) == {"10.0.0.1", "10.0.0.3", "10.0.0.6", "10.0.1.4", "10.0.1.7"}
    assert by_ip["10.0.0.1"]["duration_hours"] == 5
    assert by_ip["10.0.0.1"]["zone"] == "admin"
    assert by_ip["10.0.0.3"]["duration_hours"] == 8
    assert by_ip["10.0.0.6"]["duration_hours"] == 1
    assert by_ip["10.0.1.4"]["duration_hours"] == 8
    assert by_ip["10.0.1.7"]["duration_hours"] == 3
    assert all(c["action"].value.upper() == "ACCEPT" for c in calls)


async def test_cert_rules_storage_failure_returns_zero(fw):
    db, calls, _ = fw
    db.fail_keys = True
    assert await sh.restore_cert_firewall_rules() == 0


@pytest.fixture
def dns(monkeypatch, tmp_path):
    import api.core.admin_state as admin
    import api.core.config as cfg

    hc = importlib.import_module("api.monitoring.health_check")
    uu = importlib.import_module("api.network.dns_filter.unbound_utils")
    path = tmp_path / "forward-upstream.conf"
    original = b'forward-zone:\r\n    name: "."\r\n    forward-tls-upstream: yes\r\n'
    path.write_bytes(original)
    state = {
        "answers": [],
        "setup": [],
        "reloads": [],
        "enabled": True,
        "backup_error": False,
    }
    rec = {
        "probes": [],
        "writes": [],
        "reloads": [],
        "path": path,
        "original": original,
    }

    async def check(domain, server, port=None):
        rec["probes"].append((domain, server, port))
        return state["answers"].pop(0) if state["answers"] else False

    async def setup():
        return state["setup"].pop(0) if state["setup"] else True

    async def write(target, data, **kwargs):
        assert kwargs["commit"] is False
        if state["backup_error"] and target != path:
            raise OSError("read-only")
        rec["writes"].append(target.name)
        target.write_bytes(data.encode())

    async def reload():
        rec["reloads"].append(path.read_bytes())
        return state["reloads"].pop(0) if state["reloads"] else True

    dns_cfg = types.SimpleNamespace(UNBOUND_RESOLVER_PORT="5354")
    monkeypatch.setattr(cfg, "get_config", lambda: types.SimpleNamespace(dns=dns_cfg))
    monkeypatch.setattr(
        cfg,
        "_get_system_value",
        lambda key, default, *_: (
            state["enabled"] if key == "DNS_FALLBACK_ENABLED" else default
        ),
    )
    monkeypatch.setattr(admin, "pre_admin_access_confirmed", setup)
    monkeypatch.setattr(hc, "_check_dns_resolution", check)
    monkeypatch.setattr(uu, "resolver_forward_conf_path", lambda: path)
    monkeypatch.setattr(uu, "atomic_write", write)
    monkeypatch.setattr(uu, "reload_unbound_resolver", reload)
    monkeypatch.setattr(sh, "IS_WINDOWS", False)
    return state, rec


async def test_dns_check_windows_short_circuits(monkeypatch, dns):
    monkeypatch.setattr(sh, "IS_WINDOWS", True)
    _, rec = dns
    assert await sh.check_dns_and_add_fallback() is True
    assert rec["probes"] == []


async def test_dns_ok_needs_no_fallback(dns):
    state, rec = dns
    state["answers"] = [False, True]
    assert await sh.check_dns_and_add_fallback() is True
    assert rec["probes"] == [
        ("cloudflare.com", "127.0.0.1", 5354),
        ("google.com", "127.0.0.1", 5354),
    ]
    assert rec["writes"] == [] and rec["reloads"] == []


async def test_dns_fallback_installs_plain_forwarders_once(dns):
    state, rec = dns
    state["answers"] = [False, False, True]
    assert await sh.check_dns_and_add_fallback() is True
    path = rec["path"]
    backup = path.with_name("forward-upstream.conf.dot-backup")
    assert backup.read_bytes() == rec["original"]
    assert b"forward-addr: 1.1.1.1" in path.read_bytes()
    assert await sh.check_dns_and_add_fallback() is False
    assert backup.read_bytes() == rec["original"]
    assert rec["writes"] == [
        "forward-upstream.conf.dot-backup",
        "forward-upstream.conf",
    ]
    assert len(rec["reloads"]) == 1


@pytest.mark.parametrize("reason", ["reload", "no_answer", "setup_completed"])
async def test_dns_fallback_restores_original_after_unconfirmed_switch(dns, reason):
    state, rec = dns
    if reason == "reload":
        state["reloads"] = [False, True]
    if reason == "setup_completed":
        state["answers"] = [False, False, True]
        state["setup"] = [True, False]
    assert await sh.check_dns_and_add_fallback() is False
    assert rec["path"].read_bytes() == rec["original"]
    assert rec["reloads"][-1] == rec["original"]
    assert len(rec["reloads"]) == 2


@pytest.mark.parametrize("reason", ["setup_unconfirmed", "disabled", "backup_error"])
async def test_dns_fallback_keeps_original_when_it_cannot_start(dns, reason):
    state, rec = dns
    if reason == "setup_unconfirmed":
        state["setup"] = [False]
    elif reason == "disabled":
        state["enabled"] = False
    else:
        state["backup_error"] = True
    assert await sh.check_dns_and_add_fallback() is False
    assert rec["path"].read_bytes() == rec["original"]
    assert rec["writes"] == [] and rec["reloads"] == []
