from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.devices import manager
from api.devices.manager import DeviceInfo, DeviceManager
from api.infrastructure.system.command_executor import CommandExecutor

MAC1 = "aa:bb:cc:dd:ee:01"
MAC2 = "aa:bb:cc:dd:ee:02"
IP = "192.168.1.10"


def _ago(**delta):
    return (datetime.now(UTC) - timedelta(**delta)).isoformat()


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(manager, "db", db)
    return db


@pytest.fixture
def security(monkeypatch):
    fake = SimpleNamespace(log_security_event=AsyncMock())
    monkeypatch.setattr("api.security.manager.security_manager", fake)
    return fake


@pytest.fixture
def alert(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.notifications.dispatch.notify_admin_alert", mock
    )
    return mock


def _dm(monkeypatch, leases=()):
    dm = DeviceManager()
    dm._dhcp_cache = list(leases)
    dm._dhcp_cache_time = time.time()
    return dm


class TestValidateArpEntry:
    async def test_first_sighting_passes_and_records_history(
        self, monkeypatch, fdb, security
    ):
        dm = _dm(monkeypatch)
        result = await dm._validate_arp_entry(IP, MAC1, "laptop")
        assert result == {
            "valid": True,
            "reason": "validation_passed",
            "details": "ARP entry validation successful",
        }
        history = fdb.kv[f"arp_history:{IP}"]
        assert history[0]["mac"] == MAC1
        assert len(history[0]["fingerprint"]["hash"]) == 16
        assert fdb.expiry[f"arp_history:{IP}"] == 86400

    async def test_rapid_mac_change_is_rejected(self, monkeypatch, fdb, security):
        fdb.kv[f"arp_history:{IP}"] = [{"mac": MAC2, "timestamp": _ago(seconds=30)}]
        dm = _dm(monkeypatch)
        result = await dm._validate_arp_entry(IP, MAC1, "laptop")
        assert result["valid"] is False
        assert result["reason"] == "rapid_mac_change"
        anomaly = next(v for k, v in fdb.kv.items() if k.startswith("arp_anomaly:"))
        assert anomaly["anomaly_type"] == "mac_change"
        assert anomaly["previous_mac"] == MAC2
        assert (
            security.log_security_event.await_args.kwargs["event_type"]
            == "arp_anomaly_detected"
        )

    async def test_slow_mac_change_is_logged_but_allowed(
        self, monkeypatch, fdb, security
    ):
        fdb.kv[f"arp_history:{IP}"] = [{"mac": MAC2, "timestamp": _ago(minutes=20)}]
        result = await _dm(monkeypatch)._validate_arp_entry(IP, MAC1, "laptop")
        assert result["valid"] is True
        security.log_security_event.assert_awaited_once()

    async def test_known_rebind_raises_no_anomaly(self, monkeypatch, fdb, security):
        fdb.kv[f"arp_history:{IP}"] = [{"mac": MAC2, "timestamp": _ago(seconds=10)}]
        fdb.kv[f"dhcp_reservation:{MAC1}"] = {"ip_address": IP}
        result = await _dm(monkeypatch)._validate_arp_entry(IP, MAC1, "laptop")
        assert result["valid"] is True
        security.log_security_event.assert_not_awaited()

    async def test_invalid_vendor_rejected(self, monkeypatch, fdb, security):
        dm = _dm(monkeypatch)
        monkeypatch.setattr(dm, "_validate_mac_vendor", lambda mac, ip=None: False)
        result = await dm._validate_arp_entry(IP, MAC1, "laptop")
        assert result["reason"] == "invalid_vendor_oui"

    async def test_dhcp_mismatch_rejected(self, monkeypatch, fdb, security):
        lease = DeviceInfo(mac_address=MAC2, ip_address=IP)
        result = await _dm(monkeypatch, [lease])._validate_arp_entry(IP, MAC1, "x")
        assert result["valid"] is False
        assert result["reason"] == "dhcp_lease_mismatch"

    async def test_arp_flood_rejected(self, monkeypatch, fdb, security):
        fdb.kv[f"arp_history:{IP}"] = [
            {"mac": MAC1, "timestamp": _ago(seconds=i)} for i in range(25)
        ]
        result = await _dm(monkeypatch)._validate_arp_entry(IP, MAC1, "x")
        assert result["reason"] == "arp_flooding"

    async def test_history_is_capped_at_fifty(self, monkeypatch, fdb, security):
        fdb.kv[f"arp_history:{IP}"] = [
            {"mac": MAC1, "timestamp": _ago(hours=2)} for _ in range(50)
        ]
        result = await _dm(monkeypatch)._validate_arp_entry(IP, MAC1, "x")
        assert result["valid"] is True
        assert len(fdb.kv[f"arp_history:{IP}"]) == 50

    async def test_corrupt_history_fails_secure(self, monkeypatch, fdb, security):
        fdb.kv[f"arp_history:{IP}"] = [{"mac": MAC1, "timestamp": "garbage"}]
        result = await _dm(monkeypatch)._validate_arp_entry(IP, MAC1, "x")
        assert result["valid"] is False
        assert result["reason"] == "validation_error"


class TestMacVendorAndDhcpCrossRef:
    @pytest.mark.parametrize(
        ("oui", "expected"),
        [
            ({"valid": False}, False),
            ({"valid": True, "is_multicast": True}, False),
            ({"valid": True, "is_locally_administered": True}, True),
            ({"valid": True}, True),
        ],
    )
    def test_vendor_rules(self, monkeypatch, oui, expected):
        monkeypatch.setattr(
            "api.infrastructure.validation.validation_utils.ValidationUtils."
            "validate_mac_address_with_oui",
            lambda mac, warn_unknown_vendor=True: oui,
        )
        assert DeviceManager()._validate_mac_vendor(MAC1) is expected

    def test_vendor_error_fails_secure(self, monkeypatch):
        def _boom(mac, warn_unknown_vendor=True):
            raise RuntimeError("oui db")

        monkeypatch.setattr(
            "api.infrastructure.validation.validation_utils.ValidationUtils."
            "validate_mac_address_with_oui",
            _boom,
        )
        assert DeviceManager()._validate_mac_vendor(MAC1) is False

    async def test_static_ip_logged_once_and_cache_refresh(self, monkeypatch, fdb):
        dm = DeviceManager()
        reader = AsyncMock(return_value=[])
        monkeypatch.setattr(dm, "_read_dhcp_leases", reader)
        first = await dm._cross_reference_dhcp(IP, MAC1)
        second = await dm._cross_reference_dhcp(IP, MAC1)
        assert first == second == {"valid": True, "reason": "dhcp_check_passed"}
        assert dm._static_ip_logged == {MAC1}
        reader.assert_awaited_once()

    async def test_lookup_error_does_not_fail_validation(self, monkeypatch, fdb):
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_read_dhcp_leases", AsyncMock(side_effect=RuntimeError("x"))
        )
        assert await dm._cross_reference_dhcp(IP, MAC1) == {
            "valid": True,
            "reason": "dhcp_check_unavailable",
        }


class TestKnownRebind:
    async def test_certificate_reservation_and_binding(self, fdb):
        dm = DeviceManager()
        assert await dm._is_known_rebind(IP, MAC1) is False
        fdb.kv[f"mac_cert_binding:{MAC1}"] = {"certificate_serial": "S1"}
        assert await dm._is_known_rebind(IP, MAC1) is False
        fdb.kv[f"ip_cert_binding:{IP}"] = {"certificate_serial": "S1"}
        assert await dm._is_known_rebind(IP, MAC1.upper()) is True
        del fdb.kv[f"ip_cert_binding:{IP}"]
        fdb.kv["admin_static_ip:S1"] = {"ip_address": IP}
        assert await dm._is_known_rebind(IP, MAC1) is True
        fdb.fail_on.add("get")
        assert await dm._is_known_rebind(IP, MAC1) is False


class TestSuspiciousLogging:
    async def test_spoof_reason_alerts_admin(self, fdb, security, alert):
        await DeviceManager()._log_suspicious_arp_entry(
            IP, MAC1, "", "dhcp_lease_mismatch"
        )
        assert alert.await_args.args == ("arp_spoofing",)
        assert alert.await_args.kwargs["event_key"] == f"{IP}:{MAC1}"
        assert "unknown" in alert.await_args.kwargs["body"]

    async def test_other_reason_only_logs(self, fdb, security, alert):
        await DeviceManager()._log_suspicious_arp_entry(IP, MAC1, "h", "arp_flooding")
        alert.assert_not_awaited()
        details = security.log_security_event.await_args.kwargs["details"]
        assert details["failure_reason"] == "arp_flooding"

    async def test_logging_failures_are_swallowed(self, fdb, security, alert):
        security.log_security_event.side_effect = RuntimeError("down")
        await DeviceManager()._log_suspicious_arp_entry(IP, MAC1, "h", "x")
        await DeviceManager()._record_arp_anomaly(IP, MAC1, None, "t")
        assert any(k.startswith("arp_anomaly:") for k in fdb.kv)


class TestBehaviourAnalysis:
    @pytest.mark.parametrize(
        ("hostname", "expected"),
        [
            ("Galaxy-S22-android", "mobile_device"),
            ("raspberrypi", "embedded_linux"),
            ("office-desktop", "workstation"),
            ("my-router", "network_device"),
            ("esp-kitchen", "iot_device"),
            ("abc", "suspicious_short"),
            ("weird!name", "suspicious_chars"),
            ("thermos", "generic_pattern"),
            (None, "analysis_error"),
        ],
    )
    def test_hostname_patterns(self, hostname, expected):
        assert DeviceManager()._analyze_hostname_pattern(hostname) == expected

    @pytest.mark.parametrize(
        ("ip", "expected"),
        [
            ("10.0.0.5", "private_network"),
            ("169.254.1.1", "link_local"),
            ("127.0.0.1", "loopback_invalid"),
            ("8.8.8.8", "public_ip"),
            (None, "analysis_error"),
        ],
    )
    def test_ip_geolocation(self, ip, expected):
        assert DeviceManager()._analyze_ip_geolocation(ip) == expected

    @pytest.mark.parametrize(
        ("gap_seconds", "pattern"),
        [(10, "very_frequent"), (120, "frequent"), (600, "normal"), (7200, "none")],
    )
    async def test_timing_patterns(self, fdb, gap_seconds, pattern):
        base = datetime.now(UTC) - timedelta(seconds=gap_seconds * 60)
        fdb.kv[f"device_timing:{MAC1}"] = [
            (base + timedelta(seconds=gap_seconds * i)).isoformat() for i in range(55)
        ]
        result = await DeviceManager()._analyze_timing_behavior(MAC1)
        assert len(fdb.kv[f"device_timing:{MAC1}"]) == 50
        expected = "infrequent" if pattern == "none" else pattern
        assert result["pattern"] == expected

    async def test_timing_edge_cases(self, fdb):
        dm = DeviceManager()
        assert (await dm._analyze_timing_behavior(MAC1))["pattern"] == (
            "insufficient_data"
        )
        fdb.kv[f"device_timing:{MAC2}"] = ["bad"]
        assert (await dm._analyze_timing_behavior(MAC2))["pattern"] == "timing_error"
        fdb.kv["device_timing:x"] = "not-a-list"
        assert (await dm._analyze_timing_behavior("x"))["pattern"] == "analysis_error"

    async def test_network_behaviour_classes(self, fdb):
        dm = DeviceManager()
        assert (await dm._analyze_network_behavior(MAC1, IP))["behavior_type"] == (
            "stable"
        )
        result = await dm._analyze_network_behavior(MAC1, "192.168.1.11")
        assert result["behavior_type"] == "occasional_changes"
        for i in range(2, 5):
            await dm._analyze_network_behavior(MAC1, f"192.168.1.1{i}")
        assert (await dm._analyze_network_behavior(MAC1, "192.168.1.9"))[
            "unique_ips"
        ] == 6
        assert (await dm._analyze_network_behavior(MAC1, "192.168.1.8"))[
            "behavior_type"
        ] == "highly_mobile"

        old = _ago(days=3)
        fdb.kv[f"network_behavior:{MAC2}"] = {
            "ip_history": [
                {"ip": "1.1.1.1", "timestamp": _ago(minutes=1)},
                {"ip": "1.1.1.1", "timestamp": _ago(minutes=2)},
                {"ip": "1.1.1.1", "timestamp": _ago(minutes=3)},
                {"ip": "1.1.1.2", "timestamp": old},
            ]
        }
        result = await dm._analyze_network_behavior(MAC2, "1.1.1.1")
        assert result["behavior_type"] == "frequent_changes"
        fdb.kv["network_behavior:bad"] = {"ip_history": [{"nope": 1}]}
        assert (await dm._analyze_network_behavior("bad", IP))["behavior_type"] == (
            "analysis_error"
        )

    async def test_fingerprint_error_payload(self, monkeypatch, fdb):
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_analyze_timing_behavior", AsyncMock(side_effect=RuntimeError("t"))
        )
        result = await dm._generate_device_fingerprint(MAC1, IP, "host")
        assert result["error"] == "t"


def _result(rc, out=""):
    return SimpleNamespace(return_code=rc, stdout=out)


class TestLinkDetection:
    async def test_hostapd_client_is_wifi(self):
        assert await DeviceManager()._detect_connection_type(
            MAC1, IP, wifi_clients={MAC1.upper()}
        ) == ("wifi", "wlan0")

    @pytest.mark.parametrize(
        ("iface", "port", "expected"),
        [
            ("wlan1", None, ("wifi", "wlan1")),
            ("eth0", None, ("ethernet", "eth0")),
            ("br-lan", "eth2", ("ethernet", "eth2")),
            ("br-lan", None, ("unknown", None)),
            (None, None, ("unknown", None)),
        ],
    )
    async def test_arp_interface_decides(self, monkeypatch, iface, port, expected):
        dm = DeviceManager()
        monkeypatch.setattr(dm, "_get_hostapd_clients", AsyncMock(return_value=set()))
        monkeypatch.setattr(dm, "_get_arp_interface", AsyncMock(return_value=iface))
        monkeypatch.setattr(manager, "_bridge_port_for_mac", lambda b, m: port)
        assert await dm._detect_connection_type(MAC1, IP) == expected

    async def test_detection_error_is_unknown(self, monkeypatch):
        dm = DeviceManager()
        monkeypatch.setattr(
            dm, "_get_arp_interface", AsyncMock(side_effect=RuntimeError("x"))
        )
        assert await dm._detect_connection_type(MAC1, IP, set()) == ("unknown", None)

    async def test_hostapd_and_iw_union(self, monkeypatch):
        calls = []

        async def _exec(cmd, command_type=None, ignore_errors=False, **kw):
            calls.append(cmd)
            if cmd[:2] == ["ip", "link"]:
                return _result(0, "3: wlan0: <UP>\n4: wlan1: <UP>\n5: eth0: <UP>\n")
            if cmd[0] == "hostapd_cli":
                if cmd[2] == "wlan0":
                    return _result(0, "aa:bb:cc:dd:ee:01\nflags=[AUTH]\n")
                return _result(1)
            if cmd[0] == "iw":
                return _result(0, "Station aa:bb:cc:dd:ee:02 (on wlan1)\n")
            raise AssertionError(cmd)

        monkeypatch.setattr(CommandExecutor, "execute_validated_command", _exec)
        clients = await DeviceManager()._get_hostapd_clients()
        assert clients == {MAC1.upper(), MAC2.upper()}
        assert ["hostapd_cli", "-i", "wlan1", "all_sta"] in calls

    async def test_iw_discovers_interfaces_itself(self, monkeypatch):
        seen = []

        async def _exec(cmd, command_type=None, ignore_errors=False, **kw):
            seen.append(cmd)
            if cmd[:2] == ["ip", "link"]:
                return _result(1)
            return _result(0, f"Station aa:bb:cc:dd:ee:0{len(seen)} (on x)\n")

        monkeypatch.setattr(CommandExecutor, "execute_validated_command", _exec)
        stations = await DeviceManager()._get_iw_stations()
        assert [c[2] for c in seen[1:]] == ["wlan0", "wlan1"]
        assert len(stations) == 2

    async def test_wifi_listing_failures_return_empty(self, monkeypatch):
        async def _boom(*a, **kw):
            raise RuntimeError("exec")

        monkeypatch.setattr(CommandExecutor, "execute_validated_command", _boom)
        dm = DeviceManager()
        assert await dm._get_hostapd_clients() == set()
        assert await dm._get_iw_stations(["wlan0"]) == set()

    async def test_arp_interface_matches_whole_tokens(self, monkeypatch):
        out = (
            "192.168.1.100 dev eth9 lladdr 11:22:33:44:55:66 STALE\n"
            "192.168.1.1 dev br-lan lladdr 11:22:33:44:55:77 STALE\n"
            "192.168.1.10 dev wlan0 lladdr aa:bb:cc:dd:ee:09 REACHABLE\n"
        )
        monkeypatch.setattr(
            manager,
            "execute_validated_device_command",
            AsyncMock(return_value=(0, out, "")),
        )
        dm = DeviceManager()
        assert await dm._get_arp_interface("aa:bb:cc:dd:ee:55", IP) == "wlan0"
        assert await dm._get_arp_interface("11:22:33:44:55:77", "9.9.9.9") == "br-lan"
        assert await dm._get_arp_interface("00:00:00:00:00:01", "9.9.9.9") is None

    async def test_arp_interface_error(self, monkeypatch):
        monkeypatch.setattr(
            manager,
            "execute_validated_device_command",
            AsyncMock(side_effect=RuntimeError("x")),
        )
        assert await DeviceManager()._get_arp_interface(MAC1, IP) is None
