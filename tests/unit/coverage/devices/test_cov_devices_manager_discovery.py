from __future__ import annotations

import socket
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb, cfg

from api.core.exceptions import DeviceError
from api.devices import manager
from api.devices.manager import DeviceInfo, DeviceManager
from api.infrastructure.system.privileged import PrivilegedOperationError

MAC1 = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(manager, "db", db)
    return db


@pytest.fixture
def notify(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr("api.admin.routes.websocket.notify_device_change", mock)
    return mock


@pytest.fixture
def sysvals(monkeypatch):
    values: dict = {}

    def _fake(key, default=None, value_type=str):
        return values.get(key, default)

    monkeypatch.setattr("api.core.config._get_system_value", _fake)
    return values


def _dm(monkeypatch, dhcp=(), arp=(), conn=("wifi", "wlan0")):
    dm = DeviceManager()
    monkeypatch.setattr(dm, "_read_dhcp_leases", AsyncMock(return_value=list(dhcp)))
    monkeypatch.setattr(dm, "_read_arp_table", AsyncMock(return_value=list(arp)))
    monkeypatch.setattr(dm, "_resolve_presence", AsyncMock())
    monkeypatch.setattr(dm, "_get_hostapd_clients", AsyncMock(return_value=set()))
    monkeypatch.setattr(dm, "_detect_connection_type", AsyncMock(return_value=conn))
    monkeypatch.setattr(dm, "_auto_isolate_new_device", AsyncMock(return_value=True))
    return dm


class TestDiscoverMerge:
    async def test_ipv4_entry_wins_over_ipv6_and_keeps_hostname(
        self, monkeypatch, fdb, notify
    ):
        old = datetime.now(UTC) - timedelta(minutes=5)
        v6 = DeviceInfo(mac_address=MAC1, ip_address="fe80::1", hostname="laptop-a")
        v4 = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10", hostname="unknown")
        v4.last_seen = old
        dm = _dm(monkeypatch, dhcp=[v6], arp=[v4])
        result = await dm.discover_devices()
        assert len(result) == 1
        assert result[0].ip_address == "192.168.1.10"
        assert result[0].hostname == "laptop-a"
        assert result[0].connection_type == "wifi"
        assert fdb.kv[f"device_info:{MAC1}"]["ip_address"] == "192.168.1.10"

    async def test_ipv6_after_ipv4_keeps_ipv4_and_takes_hostname(
        self, monkeypatch, fdb, notify
    ):
        v4 = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10")
        v6 = DeviceInfo(mac_address=MAC1, ip_address="fe80::2", hostname="phone-b")
        dm = _dm(monkeypatch, dhcp=[v4], arp=[v6])
        result = await dm.discover_devices()
        assert result[0].ip_address == "192.168.1.10"
        assert result[0].hostname == "phone-b"

    async def test_same_family_prefers_named_entry(self, monkeypatch, fdb, notify):
        named = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10", hostname="nas")
        bare = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.11")
        dm = _dm(monkeypatch, dhcp=[bare], arp=[named])
        result = await dm.discover_devices()
        assert result[0].hostname == "nas"
        assert result[0].ip_address == "192.168.1.10"

    async def test_same_family_unnamed_newcomer_updates_ip_only(
        self, monkeypatch, fdb, notify
    ):
        named = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10", hostname="nas")
        bare = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.12")
        dm = _dm(monkeypatch, dhcp=[named], arp=[bare])
        result = await dm.discover_devices()
        assert result[0].hostname == "nas"
        assert result[0].ip_address == "192.168.1.12"

    async def test_newer_entry_wins_when_both_named(self, monkeypatch, fdb, notify):
        older = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10", hostname="a1")
        older.last_seen = datetime.now(UTC) - timedelta(hours=1)
        newer = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.20", hostname="a2")
        dm = _dm(monkeypatch, dhcp=[older], arp=[newer])
        result = await dm.discover_devices()
        assert result[0].hostname == "a2"


class TestDiscoverExemptions:
    async def _run(self, monkeypatch, fdb, notify, **seed):
        fdb.kv.update(seed)
        dev = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.50", hostname="tv")
        dm = _dm(monkeypatch, arp=[dev])
        await dm.discover_devices()
        return dm

    async def test_first_boot_exempts_without_isolation(
        self, monkeypatch, fdb, notify, sysvals, tmp_path
    ):
        sysvals["SETUP_COMPLETE_MARKER"] = str(tmp_path / ".setup-complete")
        dm = await self._run(monkeypatch, fdb, notify)
        marker = fdb.kv[f"device_discovered:{MAC1}"]
        assert marker["isolated"] is False
        assert "first-boot" in marker["exemption_reason"]
        dm._auto_isolate_new_device.assert_not_awaited()
        assert notify.await_args.args[0] == "device_added"
        assert notify.await_args.args[2]["zone"] == "trusted"

    async def test_pending_transition_binding_exempts(self, monkeypatch, fdb, notify):
        await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                "ip_cert_binding:192.168.1.50": {
                    "certificate_serial": "ABCDEF0123456789XYZ",
                    "pending_transition": True,
                },
            },
        )
        reason = fdb.kv[f"device_discovered:{MAC1}"]["exemption_reason"]
        assert reason.startswith("has pending zone transition (cert:ABCDEF0123456789")

    async def test_plain_cert_binding_exempts(self, monkeypatch, fdb, notify):
        await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                "ip_cert_binding:192.168.1.50": {"certificate_serial": "S1"},
            },
        )
        reason = fdb.kv[f"device_discovered:{MAC1}"]["exemption_reason"]
        assert reason.startswith("has cert binding")

    async def test_static_ip_cert_exempts(self, monkeypatch, fdb, notify):
        await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                "static_ip_cert:192.168.1.50": {"serial": "S"},
            },
        )
        reason = fdb.kv[f"device_discovered:{MAC1}"]["exemption_reason"]
        assert reason == "has admin static IP reservation"

    async def test_admin_static_ip_by_mac_exempts(self, monkeypatch, fdb, notify):
        await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                "admin_static_ip:S9": {
                    "mac_address": MAC1,
                    "ip_address": "192.168.1.9",
                },
            },
        )
        reason = fdb.kv[f"device_discovered:{MAC1}"]["exemption_reason"]
        assert "by MAC, reserved: 192.168.1.9" in reason

    async def test_cross_bridge_admin_exempts(self, monkeypatch, fdb, notify):
        await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                "cross_bridge_admin:192.168.1.50": {"zone": "admin"},
            },
        )
        reason = fdb.kv[f"device_discovered:{MAC1}"]["exemption_reason"]
        assert reason == "cross-bridge admin assignment"

    async def test_webauthn_admin_binding_exempts(self, monkeypatch, fdb, notify):
        await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                f"mac_cert_binding:{MAC1}": {"certificate_serial": "webauthn:abc"},
                "zone_assignment:cert:webauthn:abc": {"zone_id": "admin"},
            },
        )
        reason = fdb.kv[f"device_discovered:{MAC1}"]["exemption_reason"]
        assert reason == "WebAuthn admin binding"

    async def test_unknown_device_is_auto_isolated(self, monkeypatch, fdb, notify):
        dm = await self._run(
            monkeypatch, fdb, notify, **{"system:admin_configured": True}
        )
        dm._auto_isolate_new_device.assert_awaited_once()
        isolated = dm._auto_isolate_new_device.await_args.args[0]
        assert isolated.mac_address == MAC1

    async def test_approved_phone_without_marker_is_not_new(
        self, monkeypatch, fdb, notify
    ):
        dm = await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                f"zone_assignment:{MAC1.replace(':', '')}_trusted": {
                    "device_mac": MAC1,
                    "zone_id": "trusted",
                    "is_active": True,
                    "assigned_by": "admin",
                },
            },
        )
        dm._auto_isolate_new_device.assert_not_awaited()
        assert fdb.kv[f"device_discovered:{MAC1}"]["isolated"] is False

    async def test_existing_session_skips_isolation_check(
        self, monkeypatch, fdb, notify
    ):
        dm = await self._run(
            monkeypatch,
            fdb,
            notify,
            **{
                "system:admin_configured": True,
                f"device_session:{MAC1}": {"zone": "trusted"},
            },
        )
        dm._auto_isolate_new_device.assert_not_awaited()
        assert f"device_discovered:{MAC1}" not in fdb.kv
        notify.assert_not_awaited()


class TestDiscoverErrors:
    @pytest.mark.parametrize(
        ("exc", "expected"),
        [
            (OSError("disk"), "I/O error"),
            (KeyError("boom"), "Device discovery failed"),
        ],
    )
    async def test_errors_are_wrapped(self, monkeypatch, fdb, exc, expected):
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_read_dhcp_leases", AsyncMock(side_effect=exc))
        with pytest.raises(DeviceError, match=expected):
            await dm.discover_devices()

    async def test_device_error_is_reraised_unchanged(self, monkeypatch, fdb):
        dm = DeviceManager()
        original = DeviceError("original")
        monkeypatch.setattr(dm, "_read_dhcp_leases", AsyncMock(side_effect=original))
        with pytest.raises(DeviceError) as info:
            await dm.discover_devices()
        assert info.value is original


class TestResolvePresence:
    def _devices(self):
        return [
            DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10", is_online=False),
            DeviceInfo(mac_address=MAC2, ip_address="192.168.1.11", is_online=True),
        ]

    async def test_disabled_probe_changes_nothing(self, monkeypatch, sysvals):
        sysvals["DEVICE_PRESENCE_PROBE_ENABLED"] = "false"
        dm = DeviceManager()
        dm._neigh_states = {"192.168.1.10": "REACHABLE"}
        devices = self._devices()
        await dm._resolve_presence(devices)
        assert devices[0].is_online is False

    async def test_reachable_marks_online_without_probe(self, monkeypatch, sysvals):
        probe = AsyncMock()
        monkeypatch.setattr(manager, "execute_validated_device_command", probe)
        dm = DeviceManager()
        dm._neigh_states = {"192.168.1.10": "REACHABLE", "192.168.1.11": "PERMANENT"}
        devices = self._devices()
        await dm._resolve_presence(devices)
        assert [d.is_online for d in devices] == [True, True]
        probe.assert_not_awaited()

    async def test_too_many_ambiguous_skips_probe(self, monkeypatch, sysvals):
        sysvals["DEVICE_PRESENCE_PROBE_MAX_DEVICES"] = 1
        probe = AsyncMock()
        monkeypatch.setattr(manager, "execute_validated_device_command", probe)
        dm = DeviceManager()
        devices = self._devices()
        await dm._resolve_presence(devices)
        probe.assert_not_awaited()
        assert [d.is_online for d in devices] == [False, True]

    async def test_probe_outcomes(self, monkeypatch, sysvals):
        answers = {
            "192.168.1.10": (0, "", ""),
            "192.168.1.11": (1, "", "doas: Operation not permitted"),
            "192.168.1.12": (1, "", ""),
        }
        calls = []

        async def _exec(cmd, ignore_errors=False):
            calls.append(cmd)
            if cmd[-1] == "192.168.1.13":
                raise RuntimeError("spawn failed")
            return answers[cmd[-1]]

        monkeypatch.setattr(manager, "execute_validated_device_command", _exec)
        dm = DeviceManager()
        dm._neigh_states = {"192.168.1.12": "STALE"}
        dm._neigh_ifaces = {"192.168.1.12": "br-guest"}
        devices = [
            DeviceInfo(mac_address=MAC1, ip_address="192.168.1.10", is_online=False),
            DeviceInfo(mac_address=MAC2, ip_address="192.168.1.11", is_online=True),
            DeviceInfo(
                mac_address="aa:bb:cc:dd:ee:03",
                ip_address="192.168.1.12",
                is_online=True,
            ),
            DeviceInfo(
                mac_address="aa:bb:cc:dd:ee:04",
                ip_address="192.168.1.13",
                is_online=True,
            ),
            DeviceInfo(mac_address="aa:bb:cc:dd:ee:05", ip_address=None),
        ]
        await dm._resolve_presence(devices)
        assert [d.is_online for d in devices[:4]] == [True, True, False, True]
        probe_for_12 = next(c for c in calls if c[-1] == "192.168.1.12")
        assert probe_for_12[:2] == ["arping", "-c"]
        assert probe_for_12[probe_for_12.index("-I") + 1] == "br-guest"
        assert len(calls) == 4

    async def test_empty_list_is_noop(self, sysvals):
        dm = DeviceManager()
        assert await dm._resolve_presence([]) is None


class TestReadDhcpLeases:
    async def test_parses_lease_lines(self, monkeypatch):
        content = (
            f"1700000000 {MAC1} 192.168.1.10 laptop 01:aa\n"
            f"1700000000 {MAC2} 192.168.1.11 * *\n"
            "1700000000 not-a-mac 192.168.1.12 host *\n"
            "short line\n"
        ).encode()
        monkeypatch.setattr(manager, "priv_read_async", AsyncMock(return_value=content))
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_classify_device", AsyncMock(return_value=("laptop", "Dell", "Intel"))
        )
        devices = await dm._read_dhcp_leases()
        assert [(d.mac_address, d.hostname) for d in devices] == [
            (MAC1, "laptop"),
            (MAC2, "unknown"),
        ]
        assert devices[0].vendor == "Dell"
        assert devices[0].nic_vendor == "Intel"

    @pytest.mark.parametrize(
        "exc",
        [
            FileNotFoundError("gone"),
            PrivilegedOperationError("read", 1, "denied"),
            OSError("io"),
            ValueError("bad"),
            RuntimeError("other"),
        ],
    )
    async def test_read_errors_return_empty(self, monkeypatch, exc):
        monkeypatch.setattr(manager, "priv_read_async", AsyncMock(side_effect=exc))
        assert await DeviceManager()._read_dhcp_leases() == []


class TestReadArpTable:
    NEIGH = (
        "192.168.1.10 dev br-lan lladdr aa:bb:cc:dd:ee:10 REACHABLE\n"
        "192.168.1.11 dev br-lan lladdr aa:bb:cc:dd:ee:11 STALE\n"
        "192.168.1.12 dev br-lan lladdr aa:bb:cc:dd:ee:12 DELAY\n"
        "192.168.1.13 dev br-lan lladdr aa:bb:cc:dd:ee:13\n"
        "192.168.1.14 dev br-lan lladdr aa:bb:cc:dd:ee:14 REACHABLE\n"
        "192.168.1.15 dev br-lan lladdr aa:bb:cc:dd:ee:15 REACHABLE\n"
        "10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:99 REACHABLE\n"
        "192.168.1.1 dev br-lan lladdr aa:bb:cc:dd:ee:98 REACHABLE\n"
        "fe80::1 dev br-lan FAILED"
    )

    def _install(self, monkeypatch, fdb, neigh_rc=0):
        async def _exec(cmd, ignore_errors=False):
            if cmd[:3] == ["ip", "neigh", "show"]:
                return neigh_rc, self.NEIGH, ""
            if cmd[0] == "nbtscan":
                if cmd[-1] == "192.168.1.12":
                    return 0, "192.168.1.12\tWINBOX\n", ""
                return 1, "", ""
            raise AssertionError(cmd)

        def _rdns(ip):
            if ip == "192.168.1.10":
                return ("desk.lan", [], [ip])
            if ip == "192.168.1.15":
                return (ip, [], [ip])
            raise socket.herror("no rdns")

        async def _run(cmd, *, timeout, quiet_timeout):
            assert cmd[0] == "avahi-resolve-address"
            assert timeout == 3 and quiet_timeout is True
            if cmd[1] == "192.168.1.11":
                return 0, b"192.168.1.11\tspeaker.local.\n", b""
            if cmd[1] == "192.168.1.12":
                raise TimeoutError
            raise FileNotFoundError("no avahi")

        monkeypatch.setattr(manager, "execute_validated_device_command", _exec)
        monkeypatch.setattr(socket, "gethostbyaddr", _rdns)
        monkeypatch.setattr(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
            _run,
        )
        monkeypatch.setattr(manager, "get_config", cfg)
        fdb.kv["gateway_info"] = {
            "gateway_mac": "aa:bb:cc:dd:ee:98",
            "gadnet_lan_mac": "",
        }
        fdb.kv["dhcp_lease_by_ip:192.168.1.14"] = {"mac_address": "aa:bb:cc:dd:ee:14"}
        fdb.kv["dhcp_lease:aa:bb:cc:dd:ee:14"] = {"hostname": "printer-14"}

    async def test_resolves_hostnames_and_records_states(self, monkeypatch, fdb):
        self._install(monkeypatch, fdb)
        dm = DeviceManager()
        dm._dhcp_cache = [
            DeviceInfo(
                mac_address="aa:bb:cc:dd:ee:13",
                ip_address="192.168.1.13",
                hostname="lease-13",
            )
        ]

        async def _validate(ip, mac, hostname):
            if ip == "192.168.1.15":
                return {"valid": False, "reason": "rapid_mac_change"}
            return {"valid": True}

        monkeypatch.setattr(dm, "_validate_arp_entry", _validate)
        monkeypatch.setattr(
            dm, "_classify_device", AsyncMock(return_value=("unknown", None, None))
        )
        suspicious = AsyncMock()
        monkeypatch.setattr(dm, "_log_suspicious_arp_entry", suspicious)

        devices = await dm._read_arp_table()

        by_ip = {d.ip_address: d for d in devices}
        assert by_ip["192.168.1.10"].hostname == "desk.lan"
        assert by_ip["192.168.1.10"].hostname_source == "rdns"
        assert by_ip["192.168.1.11"].hostname == "speaker.local"
        assert by_ip["192.168.1.11"].mdns_name == "speaker.local"
        assert by_ip["192.168.1.12"].hostname_source == "nbns"
        assert by_ip["192.168.1.13"].hostname == "lease-13"
        assert by_ip["192.168.1.13"].hostname_source == "dhcp_file"
        assert by_ip["192.168.1.14"].hostname_source == "dhcp_redis"
        assert "192.168.1.15" not in by_ip
        assert "10.0.0.1" not in by_ip and "192.168.1.1" not in by_ip
        suspicious.assert_awaited_once()
        assert suspicious.await_args.args[3] == "rapid_mac_change"
        assert dm._neigh_states["192.168.1.11"] == "STALE"
        assert dm._neigh_states["192.168.1.13"] == ""
        assert dm._neigh_ifaces["192.168.1.10"] == "br-lan"

    async def test_failed_command_returns_nothing(self, monkeypatch, fdb):
        self._install(monkeypatch, fdb, neigh_rc=1)
        dm = DeviceManager()
        dm._neigh_states = {"x": "REACHABLE"}
        assert await dm._read_arp_table() == []
        assert dm._neigh_states == {}

    async def test_duplicate_neighbor_ips_share_a_hostname_lookup(
        self, monkeypatch, fdb
    ):
        self._install(monkeypatch, fdb)
        dm = DeviceManager()
        dm._dhcp_cache = [DeviceInfo(mac_address="aa:bb:cc:dd:ee:01")]
        resolve = AsyncMock(return_value=("shared.lan", "rdns"))
        monkeypatch.setattr(dm, "_resolve_arp_hostname", resolve)
        ip = "192.168.1.10"

        names = await dm._resolve_arp_hostnames(
            [(ip, mac, mac) for mac in ("aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:11")]
        )

        assert names == {ip: ("shared.lan", "rdns")}
        resolve.assert_awaited_once_with(ip, {})


class TestResolveIpForMac:
    async def test_finds_ip_case_insensitively(self, monkeypatch):
        out = (
            "192.168.1.5 dev br-lan lladdr 11:22:33:44:55:66 STALE\n"
            "192.168.1.6 dev br-lan lladdr AA:BB:CC:DD:EE:01 REACHABLE\n"
        )
        monkeypatch.setattr(
            manager,
            "execute_validated_device_command",
            AsyncMock(return_value=(0, out, "")),
        )
        dm = DeviceManager()
        assert await dm._resolve_ip_for_mac(MAC1) == "192.168.1.6"
        assert await dm._resolve_ip_for_mac("00:00:00:00:00:09") is None

    async def test_command_error_returns_none(self, monkeypatch):
        monkeypatch.setattr(
            manager,
            "execute_validated_device_command",
            AsyncMock(side_effect=RuntimeError("x")),
        )
        assert await DeviceManager()._resolve_ip_for_mac(MAC1) is None


class _PickyDb(FakeDb):

    def __init__(self, failing_prefixes):
        super().__init__()
        self.failing_prefixes = tuple(failing_prefixes)

    async def get(self, key, default=None):
        if key.startswith(self.failing_prefixes):
            raise RuntimeError(f"read of {key} failed")
        return await super().get(key, default)


class TestDiscoverResilience:
    async def test_unparsable_addresses_still_merge(self, monkeypatch, fdb, notify):
        a = DeviceInfo(mac_address=MAC1, ip_address="bogus", hostname="tv")
        b = DeviceInfo(mac_address=MAC1, ip_address="also-bogus")
        dm = _dm(monkeypatch, dhcp=[a], arp=[b])
        result = await dm.discover_devices()
        assert [(d.hostname, d.ip_address) for d in result] == [("tv", "also-bogus")]

    async def test_unreadable_admin_flag_and_failed_event(self, monkeypatch, notify):
        db = _PickyDb(["system:admin_configured"])
        monkeypatch.setattr(manager, "db", db)
        notify.side_effect = RuntimeError("sse bus down")
        dev = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.50")
        dm = _dm(monkeypatch, arp=[dev])
        assert len(await dm.discover_devices()) == 1
        dm._auto_isolate_new_device.assert_awaited_once()
        assert f"device_discovered:{MAC1}" not in db.kv

    async def test_failing_exemption_lookups_fall_back_to_isolation(
        self, monkeypatch, notify
    ):
        db = _PickyDb(["cross_bridge_admin:", "mac_cert_binding:"])
        db.kv["system:admin_configured"] = True
        db.fail_on.add("keys")
        monkeypatch.setattr(manager, "db", db)
        dev = DeviceInfo(mac_address=MAC1, ip_address="192.168.1.50")
        dm = _dm(monkeypatch, arp=[dev])
        await dm.discover_devices()
        dm._auto_isolate_new_device.assert_awaited_once()


@pytest.mark.parametrize("failure", ["completed_marker", "unconfirmed_state"])
async def test_discovery_does_not_infer_first_boot_from_an_empty_read(
    monkeypatch, fdb, notify, sysvals, tmp_path, failure
):
    if failure == "completed_marker":
        marker = tmp_path / ".setup-complete"
        marker.write_text("1")
        sysvals["SETUP_COMPLETE_MARKER"] = str(marker)
    else:
        monkeypatch.setattr(
            fdb, "confirm_durable_value", AsyncMock(return_value=False), raising=False
        )
    dm = _dm(monkeypatch, arp=[DeviceInfo(mac_address=MAC1, ip_address="192.168.1.50")])
    await dm.discover_devices()
    dm._auto_isolate_new_device.assert_awaited_once()
    assert f"device_discovered:{MAC1}" not in fdb.kv


async def test_discovery_rechecks_first_boot_before_exempting_a_device(
    monkeypatch, fdb, notify
):
    dm = _dm(monkeypatch, arp=[DeviceInfo(mac_address=MAC1, ip_address="192.168.1.50")])
    store = dm._store_device_info

    async def transition(device):
        await store(device)
        fdb.kv["system:admin_configured"] = True

    monkeypatch.setattr(dm, "_store_device_info", transition)
    await dm.discover_devices()
    dm._auto_isolate_new_device.assert_awaited_once()
    assert f"device_discovered:{MAC1}" not in fdb.kv


async def test_discovery_inventory_redacts_full_mac(monkeypatch, fdb, notify, caplog):
    dm = _dm(monkeypatch, arp=[DeviceInfo(mac_address=MAC1, ip_address="192.168.1.50")])
    with caplog.at_level("INFO", logger=manager._logger.name):
        await dm.discover_devices()
    assert any("Discovered device inventory" in r.getMessage() for r in caplog.records)
    assert all(MAC1 not in r.getMessage() for r in caplog.records)
