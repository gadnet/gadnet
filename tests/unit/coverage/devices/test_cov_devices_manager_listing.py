from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.devices import manager
from api.devices.manager import DeviceManager

MAC1 = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
MAC3 = "aa:bb:cc:dd:ee:03"
MAC4 = "aa:bb:cc:dd:ee:04"
MAC5 = "aa:bb:cc:dd:ee:05"
MAC6 = "aa:bb:cc:dd:ee:06"
MAC7 = "aa:bb:cc:dd:ee:07"


def _iso(**delta):
    return (datetime.now(UTC) + timedelta(**delta)).isoformat()


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(manager, "db", db)
    return db


def _binding(**kw):
    base = {
        "mac_address": None,
        "ip_address": None,
        "expires_at": None,
        "hostname": None,
        "device_name": None,
        "username": "admin",
        "common_name": None,
        "device_type": None,
        "created_at": None,
        "last_used": None,
        "certificate_serial": "SERIAL-000000000001",
        "last_activity": None,
        "device_uuid": None,
    }
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.fixture
def bindings(monkeypatch):
    holder = {"rows": []}

    async def _all(limit=100, cursor=0):
        return holder["rows"], 0

    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager.get_all_bindings",
        _all,
    )
    return holder


class TestGetAllDevices:
    @pytest.mark.parametrize("indexed", [True, False])
    async def test_active_assignment_wins_over_stale_session(
        self, monkeypatch, fdb, bindings, indexed
    ):
        info_key = f"device_info:{MAC1}"
        session_key = f"device_session:{MAC1}"
        fdb.kv[info_key] = {"mac_address": MAC1, "zone": "guest"}
        fdb.kv[session_key] = {
            "mac_address": MAC1,
            "zone": "trusted",
            "username": "kid",
            "expires_at": _iso(hours=1),
        }
        fdb.sets["index:device_info"] = {info_key}
        fdb.sets["index:device_session"] = {session_key}
        compact = MAC1.replace(":", "")
        current_key = f"zone_assignment:{compact.upper()}_guest"
        old_key = f"zone_assignment:{compact}_trusted"
        expired_key = f"zone_assignment:{compact}_iot"
        unrelated_key = f"zone_assignment:{MAC2.replace(':', '')}_guest"
        fdb.kv.update(
            {
                current_key: {
                    "device_mac": MAC1,
                    "zone_id": "guest",
                    "assigned_at": _iso(hours=-2),
                },
                old_key: {
                    "device_mac": MAC1,
                    "zone_id": "trusted",
                    "assigned_at": _iso(hours=-3),
                },
                expired_key: {
                    "device_mac": MAC1,
                    "zone_id": "iot",
                    "assigned_at": _iso(hours=-1),
                    "expires_at": _iso(minutes=-1),
                },
                unrelated_key: {"device_mac": MAC2, "zone_id": "guest"},
            }
        )
        if indexed:
            fdb.sets["index:zone_assignment"] = {
                key.encode()
                for key in (current_key, old_key, expired_key, unrelated_key)
            }
        mget = AsyncMock(wraps=fdb.mget)
        monkeypatch.setattr(fdb, "mget", mget)

        device = next(
            d
            for d in await DeviceManager().get_all_devices()
            if d["mac_address"] == MAC1
        )

        assert device["zone"] == "guest"
        assert device["username"] == "kid"
        assert device["status"] == "connected"
        assignment_batches = [
            call.args[0]
            for call in mget.await_args_list
            if any(key.startswith("zone_assignment:") for key in call.args[0])
        ]
        assert len(assignment_batches) == 1
        assert set(assignment_batches[0]) == {current_key, old_key, expired_key}

    def _seed(self, fdb):
        recs = {
            f"device_info:{MAC1}": {
                "mac_address": MAC1,
                "ip_address": "192.168.1.10",
                "hostname": "unknown",
                "target_ip": "192.168.1.99",
                "connection_type": "ethernet",
                "connection_interface": "br-lan",
                "fingerprint": {"dhcp_fp": "abc", "client_id": True},
                "nic_vendor": "Realtek",
                "vendor": "Dell",
                "is_online": True,
                "last_seen": _iso(),
            },
            "device_info:ip:192.168.1.10": {
                "mac_address": None,
                "ip_address": "192.168.1.10",
                "hostname": "desk",
                "device_type": "desktop",
                "zone": "trusted",
            },
            "device_info:ip:192.168.1.99": {
                "mac_address": None,
                "ip_address": "192.168.1.99",
            },
            f"device_info:{MAC2}": {
                "mac_address": MAC2,
                "ip_address": "192.168.1.20",
                "hostname": "printer-2",
                "is_online": True,
                "last_seen": _iso(days=-2),
            },
            "device_info:ip:10.9.9.9": {
                "mac_address": None,
                "ip_address": "10.9.9.9",
                "hostname": "printer-2",
                "vendor": "HP",
            },
            f"device_info:{MAC5}": {
                "mac_address": MAC5,
                "ip_address": "192.168.1.55",
                "hostname": "unknown",
                "first_seen": "2026-01-01T00:00:00+00:00",
                "tags": ["kid"],
            },
            f"device_info:{MAC6}": {
                "mac_address": MAC6,
                "ip_address": "192.168.1.56",
                "hostname": "pixel-phone",
                "first_seen": "2026-05-01T00:00:00+00:00",
            },
            "device_info:broken": "not-a-dict",
        }
        fdb.kv.update(recs)
        fdb.sets["index:device_info"] = {k.encode() for k in recs}
        fdb.kv[f"device_session:{MAC1}"] = {
            "mac_address": MAC1,
            "zone": "trusted",
            "username": "kid",
            "expires_at": _iso(hours=1),
            "ip_address": "192.168.1.11",
            "device_uuid": "uuid-1",
        }
        fdb.kv[f"device_session:{MAC3}"] = {
            "mac_address": MAC3,
            "zone": "guest",
            "expires_at": "not-a-date",
        }
        fdb.kv["device_session:cert:ABC"] = {"mac_address": MAC1}
        fdb.kv[f"mac_cert_binding:{MAC5}"] = {
            "certificate_serial": "SHARED",
            "created_at": "2026-01-01",
        }
        fdb.kv[f"mac_cert_binding:{MAC6}"] = {
            "certificate_serial": "SHARED",
            "created_at": "2026-05-01",
        }
        fdb.kv[f"device:{MAC1}"] = {"name": "Office PC", "tags": ["work"]}

    async def test_merges_every_source(self, monkeypatch, fdb, bindings):
        self._seed(fdb)
        now = datetime.now(UTC)
        bindings["rows"] = [
            _binding(mac_address=MAC7, expires_at=now - timedelta(hours=1)),
            _binding(),
            _binding(mac_address=MAC2, hostname="admin-laptop", device_type="laptop"),
            _binding(ip_address="192.168.1.99", username=None, common_name="cn"),
            _binding(mac_address=MAC4, ip_address="192.168.1.40", hostname="new-pc"),
            _binding(ip_address="192.168.1.70", device_name="tablet"),
            _binding(ip_address="192.168.1.80", username="bob"),
        ]

        async def _mac_from_ip(ip, allow_subprocess=True):
            assert allow_subprocess is False
            return MAC7 if ip == "192.168.1.70" else None

        monkeypatch.setattr("api.network.utilities.get_mac_from_ip", _mac_from_ip)

        dm = DeviceManager()
        devices = await dm.get_all_devices()
        by_key = {d.get("mac_address") or d["ip_address"]: d for d in devices}

        mac1 = by_key[MAC1]
        assert mac1["status"] == "connected"
        assert mac1["zone"] == "admin"
        assert mac1["auth_method"] == "certificate"
        assert mac1["device_type"] == "desktop"
        assert mac1["ip_address"] == "192.168.1.99"
        assert mac1["name"] == "Office PC"
        assert mac1["connection_type"] == "unknown"
        assert mac1["fingerprint"] == {"dhcp_fp": "abc"}
        assert mac1["device_uuid"] == "uuid-1"
        assert mac1["tags"] == ["work"]
        assert mac1["is_online"] is True

        mac2 = by_key[MAC2]
        assert mac2["zone"] == "admin"
        assert mac2["device_type"] == "laptop"
        assert mac2["vendor"] == "HP"
        assert mac2["is_online"] is False

        assert by_key[MAC3]["status"] == "authorized"
        assert by_key[MAC4]["hostname"] == "new-pc"
        assert by_key[MAC7]["hostname"] == "tablet"
        assert by_key["192.168.1.80"]["hostname"] == "bob-device"
        assert by_key["192.168.1.80"]["mac_address"] is None

        assert MAC5 not in by_key
        folded = by_key[MAC6]
        assert folded["previous_macs"] == [MAC5]
        assert folded["previous_ips"] == ["192.168.1.55"]
        assert folded["first_seen"] == "2026-01-01T00:00:00+00:00"

        assert "10.9.9.9" not in by_key
        assert "device_session:" + MAC1 in fdb.sets["index:device_session"]

        fdb.kv.clear()
        assert await dm.get_all_devices() == devices
        assert await dm.get_all_devices(limit=2, offset=1) == devices[1:3]
        assert await dm.get_all_devices(limit=1) == devices[:1]

    async def test_pagination_on_fresh_build_and_force_refresh(
        self, monkeypatch, fdb, bindings
    ):
        fdb.kv[f"device_info:{MAC1}"] = {"mac_address": MAC1, "ip_address": "1.1.1.1"}
        fdb.kv[f"device_info:{MAC2}"] = {"mac_address": MAC2, "ip_address": "1.1.1.2"}
        dm = DeviceManager()
        assert len(await dm.get_all_devices(limit=1)) == 1
        assert len(await dm.get_all_devices(offset=1, force_refresh=True)) == 1
        dm.invalidate_devices_cache()
        assert dm._all_devices_cache is None

    async def test_failure_returns_empty_list(self, fdb):
        fdb.fail_on.add("smembers")
        assert await DeviceManager().get_all_devices() == []

    async def test_binding_source_error_is_tolerated(self, monkeypatch, fdb):
        async def _boom(limit=100, cursor=0):
            raise RuntimeError("binding store down")

        monkeypatch.setattr(
            "api.certificates.network.ip_binding.cert_ip_binding_manager.get_all_bindings",
            _boom,
        )
        fdb.kv[f"device_info:{MAC1}"] = {"mac_address": MAC1, "ip_address": "1.1.1.1"}
        devices = await DeviceManager().get_all_devices()
        assert [d["mac_address"] for d in devices] == [MAC1]


class TestRecentlySeen:
    def test_variants(self):
        cutoff = datetime.now(UTC) - timedelta(minutes=10)
        seen = DeviceManager.is_recently_seen
        assert seen({"is_online": False, "last_seen": _iso()}, cutoff) is False
        assert seen({"is_online": True}, cutoff) is False
        assert seen({"is_online": True, "last_seen": "garbage"}, cutoff) is False
        naive = datetime.now(UTC).replace(tzinfo=None).isoformat()
        assert seen({"is_online": True, "last_seen": naive}, cutoff) is True
        assert seen({"is_online": True, "last_seen": _iso(hours=-1)}, cutoff) is False


class TestDeviceStats:
    async def test_counts_from_device_list(self, monkeypatch, fdb):
        from api.infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

        dm = DeviceManager()
        devices = [
            {"zone": "trusted", "status": "connected", "is_online": True},
            {
                "zone": "guest",
                "connection_type": "wifi",
                "is_online": True,
                "last_seen": _iso(),
            },
            {"connection_interface": "eth1", "is_online": False},
        ]
        monkeypatch.setattr(dm, "get_all_devices", AsyncMock(return_value=devices))
        import time

        now_ns = time.time_ns()
        fdb.zsets[AUDIT_INDEX_AUTH] = {"auth:1": now_ns, "auth:2": now_ns, "a3": 0}
        fdb.kv["auth:1"] = {"timestamp": _iso(), "success": True}
        fdb.kv["auth:2"] = {"timestamp": "bad", "success": True}

        zm = SimpleNamespace(
            is_initialized=True,
            list_zones=AsyncMock(
                return_value=[SimpleNamespace(zone_id=z) for z in ("trusted", "iot")]
            ),
        )
        monkeypatch.setattr("api.network.zones.zone_manager", zm)

        stats = await dm.get_device_stats()
        assert stats.total_devices == 3
        assert stats.online_devices == 2
        assert stats.offline_devices == 1
        assert stats.active_sessions == 1
        assert stats.devices_by_zone == {"trusted": 1, "guest": 1, "isolation": 1}
        assert stats.all_devices_by_zone == {
            "trusted": 1,
            "iot": 0,
            "guest": 1,
            "isolation": 1,
        }
        assert stats.devices_by_connection_type == {
            "unknown": 1,
            "wifi": 1,
            "ethernet": 1,
        }
        assert stats.recent_authorizations == 1

    async def test_uninitialised_zone_manager_falls_back_to_config(
        self, monkeypatch, fdb
    ):
        dm = DeviceManager()
        monkeypatch.setattr(dm, "get_all_devices", AsyncMock(return_value=[]))
        monkeypatch.setattr(
            "api.network.zones.zone_manager", SimpleNamespace(is_initialized=False)
        )
        stats = await dm.get_device_stats()
        assert stats.total_devices == 0
        assert "isolation" in stats.all_devices_by_zone

    async def test_error_yields_empty_stats(self, monkeypatch, fdb):
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "get_all_devices", AsyncMock(side_effect=RuntimeError("x"))
        )
        assert (await dm.get_device_stats()).total_devices == 0


class TestCleanupStale:
    async def test_removes_only_eligible_records(self, fdb):
        old = _iso(days=-40)
        ancient = _iso(days=-120)
        recs = {
            "device_info:none": None,
            "device_info:nomac": {"last_seen": old},
            f"device_info:{MAC1}": {"mac_address": MAC1, "zone": "admin"},
            f"device_info:{MAC2}": {"mac_address": MAC2},
            f"device_info:{MAC3}": {"mac_address": MAC3, "last_seen": "bad"},
            f"device_info:{MAC4}": {"mac_address": MAC4, "last_seen": _iso()},
            f"device_info:{MAC5}": {"mac_address": MAC5, "last_seen": old},
            f"device_info:{MAC6}": {"mac_address": MAC6, "last_seen": old},
            f"device_info:{MAC7}": {"mac_address": MAC7, "last_seen": old},
            "device_info:aa:bb:cc:dd:ee:08": {
                "mac_address": "aa:bb:cc:dd:ee:08",
                "last_seen": ancient,
            },
        }
        fdb.kv.update({k: v for k, v in recs.items() if v is not None})
        fdb.sets["index:device_info"] = set(recs)
        fdb.zsets["index:device_info:by_last_seen"] = dict.fromkeys(recs, 1.0)
        fdb.kv[f"device_session:{MAC5}"] = {"expires_at": _iso(hours=1)}
        fdb.kv[f"device_session:{MAC6}"] = {"expires_at": "bad"}
        fdb.kv[f"device:{MAC7}"] = {"name": "Grandma tablet"}
        fdb.kv["device:aa:bb:cc:dd:ee:08"] = {"tags": ["x"]}
        fdb.kv[f"device_discovered:{MAC6}"] = {}

        cleaned = await DeviceManager().cleanup_stale_devices(max_age_days=30)

        assert cleaned == 2
        assert f"device_info:{MAC6}" not in fdb.kv
        assert "device_info:aa:bb:cc:dd:ee:08" not in fdb.kv
        assert f"device_discovered:{MAC6}" not in fdb.kv
        assert f"device_info:{MAC6}" not in fdb.sets["index:device_info"]
        for kept in (MAC1, MAC4, MAC5, MAC7):
            assert f"device_info:{kept}" in fdb.kv

    async def test_empty_and_failing_store(self, fdb):
        dm = DeviceManager()
        assert await dm.cleanup_stale_devices() == 0
        fdb.kv["device_info:x"] = {"mac_address": MAC1, "last_seen": _iso(days=-99)}
        fdb.fail_on.add("pipeline")
        assert await dm.cleanup_stale_devices() == 0


class TestFoldRotatedMacs:
    async def test_no_bindings_folds_nothing(self, fdb):
        assert await DeviceManager()._fold_rotated_macs({}, {}, {}) == 0

    async def test_old_row_merges_into_newest(self, fdb):
        fdb.kv[f"mac_cert_binding:{MAC1}"] = {
            "certificate_serial": "S",
            "created_at": "2026-02",
        }
        fdb.kv[f"mac_cert_binding:{MAC2}"] = {
            "certificate_serial": "S",
            "created_at": "2026-01",
        }
        fdb.kv[f"mac_cert_binding:{MAC3}"] = {"certificate_serial": "LONE"}
        devices = {
            MAC1: {"ip_address": "1.1.1.1", "hostname": "unknown", "tags": ["a"]},
            MAC2: {
                "ip_address": "1.1.1.2",
                "hostname": "real-name",
                "tags": ["a", "b"],
                "first_seen": "2025",
            },
        }
        ip_to_key = {"1.1.1.2": MAC2}
        target = {"9.9.9.9": MAC2}
        removed = await DeviceManager()._fold_rotated_macs(devices, ip_to_key, target)
        assert removed == 1
        row = devices[MAC1]
        assert row["previous_macs"] == [MAC2]
        assert row["previous_ips"] == ["1.1.1.2"]
        assert row["tags"] == ["a", "b"]
        assert row["hostname"] == "real-name"
        assert row["first_seen"] == "2025"
        assert ip_to_key == {"1.1.1.2": MAC1}
        assert target == {"9.9.9.9": MAC1}


class TestAdminDevice:
    @pytest.fixture
    def fp(self, monkeypatch):
        fake = SimpleNamespace(
            ua_family_hash="hash",
            display_class="phone",
            timezone_offset=60,
            lang_primary="pl",
            first_seen=datetime(2026, 1, 1, tzinfo=UTC),
        )
        mock = AsyncMock(return_value=fake)
        monkeypatch.setattr(
            "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
            mock,
        )
        return mock

    async def test_cert_binding_resolved_through_device_info(
        self, monkeypatch, fdb, bindings, fp
    ):
        fdb.users["admin"] = {"uuid": "user-uuid", "username": "admin"}
        fdb.kv[f"device_info:{MAC1}"] = {"ip_address": "192.168.1.20", "hostname": ""}
        fdb.kv[f"device_info:{MAC2}"] = {"ip_address": "192.168.1.21"}
        fdb.kv["firewall_rule:device_aabbccddee01_1"] = {"action": "DROP"}
        bindings["rows"] = [
            _binding(username="someone-else", ip_address="192.168.1.21"),
            _binding(
                username="user-uuid",
                ip_address="192.168.1.20",
                created_at=datetime(2026, 1, 2, tzinfo=UTC),
                last_activity=datetime(2026, 1, 3, tzinfo=UTC),
                device_uuid="dev-uuid",
            ),
        ]
        ident = SimpleNamespace(
            hostname="pixel",
            vendor="Google",
            name="Pixel 8",
            icon="phone",
            name_source="custom",
        )
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity", AsyncMock(return_value=ident)
        )
        result = await DeviceManager().get_admin_device(
            "admin", {"User-Agent": "Mozilla/5.0"}
        )
        assert result["mac"] == MAC1
        assert result["name"] == "Pixel 8"
        assert result["hostname"] == "pixel"
        assert result["cert_serial"] == "SERIAL-000000000..."
        assert result["bound_at"].startswith("2026-01-02")
        assert result["is_isolated"] is True
        assert result["fingerprint"]["display_class"] == "phone"
        assert fp.await_args.args[0] == "dev-uuid"

    async def test_cert_binding_resolved_through_arp(
        self, monkeypatch, fdb, bindings, fp
    ):
        fdb.kv["unrelated"] = 1
        bindings["rows"] = [
            _binding(ip_address="192.168.1.30", certificate_serial=None),
        ]
        monkeypatch.setattr(
            manager,
            "execute_validated_device_command",
            AsyncMock(
                return_value=(
                    0,
                    "192.168.1.30 dev br-lan lladdr AA:BB:CC:DD:EE:03 REACHABLE\n",
                    "",
                )
            ),
        )
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity",
            AsyncMock(side_effect=RuntimeError("identity down")),
        )
        result = await DeviceManager().get_admin_device("admin")
        assert result["mac"] == MAC3
        assert result["cert_serial"] is None
        assert result["name"].endswith("03")
        assert result["is_isolated"] is False
        assert set(result["fingerprint"]) == {"ua_display"}

    async def test_webauthn_binding_fallback(self, monkeypatch, fdb, bindings, fp):
        fp.side_effect = RuntimeError("fp store down")
        fdb.kv[f"mac_cert_binding:{MAC1}"] = {
            "certificate_serial": "webauthn:abcdef0123456789",
            "created_at": "2026-03",
        }
        fdb.kv[f"mac_cert_binding:{MAC2}"] = {"certificate_serial": "x509serial"}
        fdb.kv["zone_assignment:cert:webauthn:abcdef0123456789"] = {
            "username": "admin",
            "created_at": "c",
            "updated_at": "u",
        }
        fdb.kv[f"device_info:{MAC1}"] = {
            "ip_address": "192.168.1.5",
            "hostname": "phone",
            "vendor": "Samsung",
        }
        fdb.kv[f"device:{MAC1}"] = {"name": "  Admin phone "}
        result = await DeviceManager().get_admin_device("admin")
        assert result["trust_status"] == "webauthn"
        assert result["mac"] == MAC1
        assert result["ip"] == "192.168.1.5"
        assert result["name"] == "Admin phone"
        assert result["vendor"] == "Samsung"
        assert result["bound_at"] == "c"
        assert "ua_display" in result["fingerprint"]

    async def test_x509_mac_binding_fallback(self, fdb, bindings, fp):
        fdb.kv[f"mac_cert_binding:{MAC2}"] = {
            "certificate_serial": "X509SERIAL",
            "username": "admin",
            "zone": "admin",
            "created_at": "2026-04",
        }
        fdb.kv[f"mac_cert_binding:{MAC3}"] = {
            "certificate_serial": "OTHER",
            "username": "admin",
            "zone": "trusted",
        }
        fdb.kv[f"dhcp_lease:{MAC2}"] = {"ip_address": "192.168.1.6", "hostname": "lt"}
        result = await DeviceManager().get_admin_device("admin")
        assert result["trust_status"] == "confirmed"
        assert result["mac"] == MAC2
        assert result["ip"] == "192.168.1.6"
        assert result["name"] == "lt"
        assert result["bound_at"] == "2026-04"

    @pytest.fixture
    def caller(self, monkeypatch):
        leases: dict[str, str] = {}

        async def _resolve(ip):
            if ip == "boom":
                raise OSError("lease file")
            return leases.get(ip)

        monkeypatch.setattr(
            "api.network.infrastructure.lease_lookup.resolve_mac_from_ip", _resolve
        )
        return leases

    @pytest.fixture
    def passkeys(self, monkeypatch):
        creds: list = []
        monkeypatch.setattr(
            "api.auth.webauthn.manager.webauthn_manager.get_user_credentials",
            AsyncMock(side_effect=lambda _u: creds),
        )
        return creds

    def _phone_and_laptop(self, fdb):
        fdb.kv[f"mac_cert_binding:{MAC1}"] = {
            "certificate_serial": "X509PHONE",
            "username": "admin",
            "zone": "admin",
            "created_at": "2026-05",
        }
        fdb.kv[f"mac_cert_binding:{MAC2}"] = {
            "certificate_serial": "X509LAPTOP",
            "username": "admin",
            "zone": "admin",
            "created_at": "2026-04",
        }
        fdb.kv[f"dhcp_lease:{MAC1}"] = {"ip_address": "192.168.1.5"}
        fdb.kv[f"dhcp_lease:{MAC2}"] = {"ip_address": "192.168.1.6", "hostname": "lt"}

    async def test_caller_binding_wins_over_newest(self, fdb, bindings, fp, caller):
        self._phone_and_laptop(fdb)
        caller["192.168.1.6"] = MAC2
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.6"
        )
        assert result["mac"] == MAC2
        assert result["name"] == "lt"
        result = await DeviceManager().get_admin_device("admin")
        assert result["mac"] == MAC1

    async def test_caller_cert_binding_first(
        self, monkeypatch, fdb, bindings, fp, caller
    ):
        fdb.kv[f"device_info:{MAC1}"] = {"ip_address": "192.168.1.20"}
        fdb.kv[f"device_info:{MAC2}"] = {"ip_address": "192.168.1.21"}
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity", AsyncMock(return_value=None)
        )
        bindings["rows"] = [
            _binding(ip_address="192.168.1.20"),
            _binding(ip_address="192.168.1.21", certificate_serial="SERIAL-LAPTOP"),
        ]
        caller["192.168.1.21"] = MAC2
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.21"
        )
        assert result["ip"] == "192.168.1.21"
        assert result["cert_serial"].startswith("SERIAL-LAPTOP")

    async def test_unbound_caller_described_from_lease(
        self, monkeypatch, fdb, bindings, fp, caller, passkeys
    ):
        self._phone_and_laptop(fdb)
        caller["192.168.1.7"] = MAC3
        ident = SimpleNamespace(
            hostname="desk",
            vendor="Dell",
            name="Desk",
            icon="laptop",
            name_source="dhcp",
        )
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity", AsyncMock(return_value=ident)
        )
        result = await DeviceManager().get_admin_device(
            "admin", {"User-Agent": "x"}, client_ip="192.168.1.7"
        )
        assert result["mac"] == MAC3
        assert result["ip"] == "192.168.1.7"
        assert result["name"] == "Desk"
        assert result["cert_serial"] is None
        assert result["trust_status"] == "unknown"
        assert result["is_isolated"] is False

        passkeys.append(SimpleNamespace(device_mac=MAC3.upper()))
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.7"
        )
        assert result["trust_status"] == "webauthn"

    async def test_caller_passkey_binding_after_cert_binding(
        self, monkeypatch, fdb, bindings, fp, caller, passkeys
    ):
        bindings["rows"] = [_binding(ip_address="192.168.1.20")]
        fdb.kv[f"device_info:{MAC1}"] = {"ip_address": "192.168.1.20"}
        fdb.kv[f"mac_cert_binding:{MAC2}"] = {
            "certificate_serial": "webauthn:laptop0123456789",
            "created_at": "2026-06",
            "device_uuid": "lt-uuid",
        }
        fdb.kv["zone_assignment:cert:webauthn:laptop0123456789"] = {"username": "admin"}
        caller["192.168.1.6"] = MAC2
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity",
            AsyncMock(side_effect=RuntimeError("identity down")),
        )
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.6"
        )
        assert result["mac"] == MAC2
        assert result["trust_status"] == "webauthn"
        assert result["cert_serial"] == "webauthn:laptop0..."
        assert result["bound_at"] == "2026-06"
        assert result["name"].endswith("02")
        assert fp.await_args.args[0] == "lt-uuid"

    async def test_caller_lookup_failures_keep_old_answer(
        self, monkeypatch, fdb, bindings, fp, caller
    ):
        self._phone_and_laptop(fdb)
        result = await DeviceManager().get_admin_device("admin", client_ip="10.0.0.9")
        assert result["mac"] == MAC1
        result = await DeviceManager().get_admin_device("admin", client_ip="boom")
        assert result["mac"] == MAC1

    async def test_unbound_caller_lookups_fail_soft(
        self, monkeypatch, fdb, bindings, fp, caller
    ):
        caller["192.168.1.7"] = MAC3
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity",
            AsyncMock(side_effect=RuntimeError("identity down")),
        )
        monkeypatch.setattr(
            "api.auth.webauthn.manager.webauthn_manager.get_user_credentials",
            AsyncMock(side_effect=RuntimeError("store down")),
        )
        orig_get = fdb.get

        async def _get(key):
            if key == f"mac_cert_binding:{MAC3}":
                raise OSError("redis")
            return await orig_get(key)

        monkeypatch.setattr(fdb, "get", _get)
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.7"
        )
        assert result["mac"] == MAC3
        assert result["trust_status"] == "unknown"
        assert result["name"].endswith("03")

    async def test_unknown_admin_and_failure(self, monkeypatch, fdb, bindings):
        assert await DeviceManager().get_admin_device("ghost") is None

        async def _boom(name):
            raise RuntimeError("user store down")

        monkeypatch.setattr(fdb, "get_user_safe", _boom)
        assert await DeviceManager().get_admin_device("admin") is None

    async def test_fingerprint_block_without_identifiers(self):
        block = await DeviceManager()._admin_fingerprint_block(None, None, None)
        assert list(block) == ["ua_display"]

    async def test_fingerprint_block_with_no_stored_record(self, monkeypatch):
        monkeypatch.setattr(
            "api.devices.fingerprinting.device_fingerprint_manager.get_fingerprint",
            AsyncMock(return_value=None),
        )
        block = await DeviceManager()._admin_fingerprint_block("u", None, None)
        assert list(block) == ["ua_display"]


class TestPendingDevices:
    async def test_count_confirmed_requests_deduplicates_scan_and_excludes_expired(
        self, monkeypatch
    ):
        rows = {
            "device_auth_pending:1": {
                "status": "pending",
                "expires_at": _iso(minutes=5),
            },
            "device_auth_pending:2": {
                "status": "pending",
                "expires_at": _iso(minutes=-5),
            },
            "device_auth_pending:3": {"status": "confirmed"},
        }
        scan = AsyncMock(
            side_effect=[
                (19, list(rows)),
                (0, ["device_auth_pending:1", "device_auth_pending:4"]),
            ]
        )
        read = AsyncMock(side_effect=lambda keys: [rows.get(key) for key in keys])
        monkeypatch.setattr(
            manager, "db", SimpleNamespace(scan_primary=scan, mget_primary=read)
        )

        assert await DeviceManager().count_pending_certificate_authorizations() == 1
        assert scan.await_count == 2
        read.assert_awaited_with(["device_auth_pending:4"])

    @pytest.mark.parametrize("failure", ["scan", "partial", "missing_expiry", "cycle"])
    async def test_count_pending_requests_does_not_treat_incomplete_reads_as_empty(
        self, monkeypatch, failure
    ):
        response = (9, []) if failure == "cycle" else (0, ["device_auth_pending:1"])
        records = [] if failure == "partial" else [{"status": "pending"}]
        scan = (
            AsyncMock(side_effect=OSError("Redis unavailable"))
            if failure == "scan"
            else AsyncMock(return_value=response)
        )
        monkeypatch.setattr(
            manager,
            "db",
            SimpleNamespace(
                scan_primary=scan, mget_primary=AsyncMock(return_value=records)
            ),
        )
        with pytest.raises((OSError, ValueError)):
            await DeviceManager().count_pending_certificate_authorizations()

    async def test_lists_pending_only(self, fdb):
        fdb.kv["device_auth_pending:1"] = {
            "status": "pending",
            "certificate_serial": "0123456789ABCDEFXYZ",
            "device_uuid": "uuid-12345678",
            "device_fingerprint_hash": "f" * 20,
            "client_ip": "192.168.1.7",
            "username": "kid",
        }
        fdb.kv["device_auth_pending:2"] = {"status": "approved"}
        fdb.kv["device_auth_pending:3"] = {"status": "pending"}
        pending = await DeviceManager().get_pending_devices("admin")
        assert len(pending) == 2
        first = next(p for p in pending if p["ip"] == "192.168.1.7")
        assert first["cert_serial"] == "0123456789ABCDEF..."
        assert first["device_uuid"] == "uuid-123..."
        assert first["fingerprint"] == "ffffffffffff..."
        other = next(p for p in pending if p["ip"] is None)
        assert other["device_uuid"] is None and other["fingerprint"] is None

    async def test_scan_failure_returns_empty(self, fdb):
        fdb.fail_on.add("scan")
        assert await DeviceManager().get_pending_devices("admin") == []


async def test_device_list_reads_all_binding_pages(monkeypatch, fdb):
    pages = AsyncMock(
        side_effect=[
            ([_binding(mac_address=MAC1, ip_address="192.168.1.10")], 17),
            ([], 31),
            ([_binding(mac_address=MAC2, ip_address="192.168.1.20")], 0),
        ]
    )
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager.get_all_bindings",
        pages,
    )
    devices = await DeviceManager().get_all_devices()
    assert {row["mac_address"] for row in devices} == {MAC1, MAC2}
    assert [call.kwargs.get("cursor", 0) for call in pages.await_args_list] == [
        0,
        17,
        31,
    ]


async def test_device_list_keeps_first_page_after_later_failure(monkeypatch, fdb):
    pages = AsyncMock(
        side_effect=[
            ([_binding(mac_address=MAC1, ip_address="192.168.1.10")], 17),
            RuntimeError("later page unavailable"),
        ]
    )
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager.get_all_bindings",
        pages,
    )
    assert [row["mac_address"] for row in await DeviceManager().get_all_devices()] == [
        MAC1
    ]
    assert pages.await_count == 2


async def test_repeated_binding_rows_do_not_duplicate_or_imply_presence(
    monkeypatch, fdb
):
    binding = _binding(mac_address=MAC1, ip_address="192.168.1.10")
    pages = AsyncMock(side_effect=[([binding], 17), ([binding], 0)])
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager.get_all_bindings",
        pages,
    )
    devices = await DeviceManager().get_all_devices()
    assert len(devices) == 1
    assert devices[0]["mac_address"] == MAC1
    assert devices[0]["auth_method"] == "certificate"
    assert devices[0]["is_online"] is False
    assert pages.await_count == 2


@pytest.mark.parametrize("freshness,age,expected_online", [(5, 20, 0), (60, 40, 1)])
async def test_stats_honour_configured_online_freshness(
    monkeypatch, fdb, freshness, age, expected_online
):
    dm = DeviceManager()
    monkeypatch.setattr(
        manager,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                DEVICE_ONLINE_FRESHNESS_MINUTES=freshness,
            )
        ),
    )
    monkeypatch.setattr(
        dm,
        "get_all_devices",
        AsyncMock(
            return_value=[
                {
                    "zone": "trusted",
                    "status": "discovered",
                    "is_online": True,
                    "last_seen": _iso(minutes=-age),
                    "connection_type": "wifi",
                }
            ]
        ),
    )
    stats = await dm.get_device_stats()
    assert stats.total_devices == 1
    assert stats.online_devices == expected_online
    assert stats.offline_devices == 1 - expected_online
    assert stats.active_sessions == 0


@pytest.mark.parametrize("age,expected_online", [(20, 1), (40, 0)])
async def test_stats_keep_default_freshness_when_config_is_unavailable(
    monkeypatch, fdb, age, expected_online
):
    dm = DeviceManager()

    def unavailable():
        raise RuntimeError("config unavailable")

    monkeypatch.setattr(manager, "get_config", unavailable)
    monkeypatch.setattr(
        dm,
        "get_all_devices",
        AsyncMock(
            return_value=[
                {
                    "zone": "trusted",
                    "status": "discovered",
                    "is_online": True,
                    "last_seen": _iso(minutes=-age),
                }
            ]
        ),
    )
    stats = await dm.get_device_stats()
    assert stats.total_devices == 1
    assert stats.online_devices == expected_online
    assert stats.offline_devices == 1 - expected_online


class TestAdminCertificatePagination:
    @pytest.fixture
    def pages(self, monkeypatch, fdb):
        pages = AsyncMock()
        monkeypatch.setattr(
            "api.certificates.network.ip_binding.cert_ip_binding_manager.get_all_bindings",
            pages,
        )
        monkeypatch.setattr(manager, "_caller_mac_for", AsyncMock(return_value=None))
        monkeypatch.setattr(
            "api.devices.identity.resolve_identity", AsyncMock(return_value=None)
        )
        monkeypatch.setattr(
            DeviceManager, "_admin_fingerprint_block", AsyncMock(return_value={})
        )
        return pages

    @pytest.mark.parametrize("client_ip", [None, "192.168.1.20"])
    async def test_finds_account_on_later_page(self, fdb, pages, client_ip):
        fdb.users["admin"] = {"uuid": "admin-uuid", "username": "admin"}
        pages.side_effect = [
            ([_binding(username="other", mac_address=MAC1)], 17),
            ([], 31),
            (
                [
                    _binding(
                        username="admin-uuid",
                        mac_address=MAC2,
                        ip_address="192.168.1.20",
                    )
                ],
                0,
            ),
        ]
        result = await DeviceManager().get_admin_device("admin", client_ip=client_ip)
        assert result["mac"] == MAC2
        assert [c.kwargs.get("cursor", 0) for c in pages.await_args_list] == [0, 17, 31]

    async def test_later_caller_binding_precedes_first_account_binding(self, pages):
        pages.side_effect = [
            (
                [
                    _binding(username="other", ip_address="192.168.1.20"),
                    _binding(mac_address=MAC1, ip_address="192.168.1.10"),
                ],
                17,
            ),
            ([_binding(mac_address=MAC2, ip_address="192.168.1.20")], 31),
        ]
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.20"
        )
        assert result["mac"] == MAC2
        assert pages.await_count == 2

    @pytest.mark.parametrize("client_ip", [None, "192.168.1.10"])
    async def test_stops_after_best_possible_match(self, pages, client_ip):
        pages.return_value = (
            [_binding(mac_address=MAC1, ip_address="192.168.1.10")],
            17,
        )
        result = await DeviceManager().get_admin_device("admin", client_ip=client_ip)
        assert result["mac"] == MAC1
        assert pages.await_count == 1

    async def test_retains_account_binding_if_later_page_fails(self, pages):
        pages.side_effect = [
            ([_binding(mac_address=MAC1, ip_address="192.168.1.10")], 17),
            OSError("later page unavailable"),
        ]
        result = await DeviceManager().get_admin_device(
            "admin", client_ip="192.168.1.20"
        )
        assert result["mac"] == MAC1
        assert pages.await_count == 2

    async def test_missing_account_with_page_failure_returns_no_device(self, pages):
        pages.side_effect = [
            ([_binding(username="other", mac_address=MAC1)], 17),
            OSError("later page unavailable"),
        ]
        assert await DeviceManager().get_admin_device("admin") is None
        assert pages.await_count == 2

    async def test_later_page_cancellation_propagates(self, pages):
        import asyncio

        pages.side_effect = [
            ([_binding(mac_address=MAC1, ip_address="192.168.1.10")], 17),
            asyncio.CancelledError(),
        ]
        with pytest.raises(asyncio.CancelledError):
            await DeviceManager().get_admin_device("admin", client_ip="192.168.1.20")


class TestAdminIdentityAliases:
    USER_UUID = "11111111-1111-4111-8111-111111111111"

    @pytest.fixture
    def account(self, monkeypatch, fdb, bindings):
        record = {"username": "admin", "uuid": self.USER_UUID}
        fdb.users["admin"] = record
        fdb.users[self.USER_UUID] = record
        monkeypatch.setattr(manager, "_caller_mac_for", AsyncMock(return_value=None))
        monkeypatch.setattr(
            DeviceManager, "_admin_fingerprint_block", AsyncMock(return_value={})
        )
        return record

    def _store_binding(self, fdb, kind, owner, *, zone="admin"):
        serial = "webauthn:admin-passkey" if kind == "webauthn" else "ADMIN-X509"
        row = {"certificate_serial": serial, "created_at": "2026-01-01"}
        if kind == "webauthn":
            fdb.kv[f"zone_assignment:cert:{serial}"] = {"username": owner}
        else:
            row.update(username=owner, zone=zone)
        fdb.kv[f"mac_cert_binding:{MAC1}"] = row

    @pytest.mark.parametrize("kind", ["webauthn", "x509"])
    @pytest.mark.parametrize("requested", ["admin", USER_UUID])
    @pytest.mark.parametrize("owner", ["admin", USER_UUID])
    async def test_resolves_both_account_identity_forms(
        self, fdb, account, kind, requested, owner
    ):
        self._store_binding(fdb, kind, owner)
        result = await DeviceManager().get_admin_device(requested)
        assert result["mac"] == MAC1
        assert result["trust_status"] == (
            "webauthn" if kind == "webauthn" else "confirmed"
        )

    @pytest.mark.parametrize("kind", ["webauthn", "x509"])
    @pytest.mark.parametrize("owner", [None, "admin-other", "ADMIN", "device-uuid"])
    async def test_does_not_match_other_or_missing_owner(
        self, fdb, account, kind, owner
    ):
        self._store_binding(fdb, kind, owner)
        assert await DeviceManager().get_admin_device("admin") is None

    @pytest.mark.parametrize("kind", ["webauthn", "x509"])
    async def test_unresolved_account_does_not_guess_alias(self, fdb, account, kind):
        fdb.users.clear()
        self._store_binding(fdb, kind, self.USER_UUID)
        assert await DeviceManager().get_admin_device("admin") is None

    async def test_x509_alias_still_requires_admin_zone(self, fdb, account):
        self._store_binding(fdb, "x509", self.USER_UUID, zone="trusted")
        assert await DeviceManager().get_admin_device("admin") is None

    @pytest.mark.parametrize("kind", ["webauthn", "x509"])
    async def test_newer_foreign_binding_does_not_hide_account_alias(
        self, fdb, account, kind
    ):
        self._store_binding(fdb, kind, self.USER_UUID)
        serial = "webauthn:foreign-passkey" if kind == "webauthn" else "FOREIGN-X509"
        fdb.kv[f"mac_cert_binding:{MAC2}"] = {
            "certificate_serial": serial,
            "created_at": "2099-01-01",
            "username": "other-admin",
            "zone": "admin",
        }
        if kind == "webauthn":
            fdb.kv[f"zone_assignment:cert:{serial}"] = {"username": "other-admin"}
        result = await DeviceManager().get_admin_device("admin")
        assert result["mac"] == MAC1
