from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import device_observations
from api.core.database_keys import DatabaseKeys
from api.infrastructure.system.command_executor import CommandExecutor

_MAC = "02:00:00:00:00:09"


@pytest.mark.parametrize(
    "question",
    [
        "Czy jestem połączony z Wi-Fi routera?",
        "Czy łączę się przez Wi-Fi?",
        "Am I connected to the router's Wi-Fi?",
        "Is this device connected to Wi-Fi?",
    ],
)
def test_requester_wifi_questions_request_only_the_current_session(question):
    from api.admin.voice.command_intent import quick_plan_request

    command = quick_plan_request(question, "admin")
    assert command.operation == "get_requester_wifi_link"
    assert command.target is None


@pytest.mark.parametrize(
    ("associated", "failed", "state"),
    [
        (True, 1, "associated"),
        (False, 0, "not_observed"),
        (None, 0, None),
        (False, 1, None),
    ],
)
async def test_requester_wifi_distinguishes_unavailable_tables(
    monkeypatch, associated, failed, state
):
    from starlette.requests import Request

    from api.admin.voice.status_reads import read_status
    from api.network.wireless import station_status

    peer = "192.0.2.9"
    route = [{"dev": "br-lan"}]
    neighbors = [{"dst": peer, "lladdr": _MAC, "state": ["REACHABLE"]}]
    read_kernel = AsyncMock(side_effect=[route, neighbors, route, neighbors])
    monkeypatch.setattr(device_observations, "read_command_json_rows", read_kernel)
    station = station_status.StationObservation(
        "wlan0", associated, -47, None, None, None
    )
    observe = AsyncMock(return_value=([station], 2, failed))
    monkeypatch.setattr(station_status, "observe_ap_station", observe)
    request = Request(
        {"type": "http", "client": ("::ffff:" + peer, 1234), "headers": []}
    )

    result = await read_status("get_requester_wifi_link", "en", request=request)

    assert result.success == (state is not None)
    assert result.details.get("state") == state
    assert "Ethernet" not in result.message
    assert peer not in result.model_dump_json()
    assert _MAC not in result.model_dump_json()
    assert read_kernel.call_args_list[0].args[0] == [
        "ip",
        "-j",
        "-4",
        "route",
        "get",
        peer,
    ]
    assert read_kernel.call_args_list[1].args[0] == [
        "ip",
        "-j",
        "-4",
        "neigh",
        "show",
        "to",
        peer,
        "dev",
        "br-lan",
    ]
    observe.assert_awaited_once_with(_MAC)


async def test_requester_wifi_discards_changed_neighbor_and_nonlocal_route(monkeypatch):
    from starlette.requests import Request

    from api.network.wireless import station_status

    peer = "2001:db8::9"
    route = [{"dev": "br-lan"}]
    original = {"dst": peer, "lladdr": _MAC, "state": ["REACHABLE"]}
    new = {**original, "lladdr": "02:00:00:00:00:0a"}
    read_kernel = AsyncMock(
        side_effect=[
            route,
            [original],
            route,
            [new],
            [{"dev": "eth0", "gateway": "2001:db8::1"}],
        ]
    )
    monkeypatch.setattr(device_observations, "read_command_json_rows", read_kernel)
    station = station_status.StationObservation("wlan0", True, -47, None, None, None)
    observe = AsyncMock(return_value=([station], 1, 0))
    monkeypatch.setattr(station_status, "observe_ap_station", observe)
    request = Request({"type": "http", "client": (peer, 1234), "headers": []})

    for _ in range(2):
        result = await device_observations.requester_wifi_snapshot(request, "pl")
        assert not result.success and result.details == {}
    observe.assert_awaited_once_with(_MAC)


async def test_isolation_policy_counts_distinct_macs_and_reads_changes(monkeypatch):
    from api.core.database import db
    from api.network.zones.manager import zone_manager
    from api.network.zones.services.firewall_service import FirewallService

    monkeypatch.setattr(zone_manager, "_firewall_svc", FirewallService({}))
    monkeypatch.setattr(
        device_observations, "observe_forward_isolation", AsyncMock(return_value=None)
    )
    scan = AsyncMock(
        side_effect=lambda cursor, *, match, count: (
            0,
            {
                "zone_assignment:*": [
                    "zone_assignment:device:alias",
                    "zone_assignment:mac",
                ],
                "device_isolation_fp_mac:*": ["device_isolation_fp_mac:example"],
            }[match],
        )
    )
    read = AsyncMock(
        side_effect=[
            [{"zone_id": "isolation", "device_mac": _MAC}],
            [{"mac": "02-00-00-00-00-09"}],
            [{"zone_id": "trusted", "device_mac": _MAC}],
            [{"mac": "02:00:00:00:00:10"}],
        ]
    )
    monkeypatch.setattr(db, "scan_primary", scan)
    monkeypatch.setattr(db, "mget_primary", read)

    count = await device_observations.isolation_snapshot("pl")
    named = await device_observations.describe_device_isolation("Laptop", _MAC, "en")

    assert count.success
    assert count.details == {"basis": "redis_isolation_policy", "mac_count": 1}
    assert named["data"] == {
        "basis": "redis_isolation_policy",
        "isolated_by_policy": False,
    }
    assert "no entry" in named["message"]
    assert scan.await_count == 4
    assert [call.args[0] for call in read.await_args_list] == [
        ["zone_assignment:mac"],
        ["device_isolation_fp_mac:example"],
    ] * 2
    assert _MAC not in str(count.details) and "02:00:00" not in str(named)


@pytest.mark.parametrize(
    ("reading", "expected"),
    [
        (set(), False),
        ({"02-00-00-00-00-09"}, True),
        (OSError("private Redis error"), None),
    ],
)
async def test_named_isolation_distinguishes_empty_from_unavailable(
    monkeypatch, reading, expected
):
    from api.network.zones.manager import zone_manager

    source = AsyncMock(return_value=reading)
    if isinstance(reading, Exception):
        source.side_effect = reading
    monkeypatch.setattr(
        zone_manager, "_firewall_svc", SimpleNamespace(collect_isolation_macs=source)
    )
    monkeypatch.setattr(
        device_observations, "observe_forward_isolation", AsyncMock(return_value=None)
    )
    named = await device_observations.describe_device_isolation("Laptop", _MAC, "pl")
    count = await device_observations.isolation_snapshot("en")

    assert named["success"] is (expected is not None)
    assert named.get("data", {}).get("isolated_by_policy") is expected
    assert count.success is (expected is not None)
    assert count.details.get("mac_count") == (
        None if expected is None else int(expected)
    )
    assert "private Redis" not in str(named) + str(count.details) + count.message


async def test_device_isolation_compares_policy_and_loaded_rule(monkeypatch):
    observed = {"backend": "nftables", "ipv4": "loaded", "ipv6": "loaded"}
    policy = AsyncMock(return_value=set())
    observe = AsyncMock(return_value=observed)
    monkeypatch.setattr(device_observations, "_isolation_macs", policy)
    monkeypatch.setattr(device_observations, "observe_forward_isolation", observe)
    result = await device_observations.describe_device_isolation("Laptop", _MAC, "en")
    assert result["success"]
    assert result["data"] == {
        "basis": "redis_isolation_policy",
        "isolated_by_policy": False,
        "firewall_isolation": observed,
    }
    assert "IPv4/IPv6" in result["message"] and "rule loaded" in result["message"]
    observe.assert_awaited_once_with(_MAC)


@pytest.mark.parametrize("second_ap_ok", [True, False])
async def test_named_wifi_reads_only_the_requested_station(monkeypatch, second_ap_ok):
    from api.network.wireless import station_status
    from api.network.wireless.radio_status import AccessPointRadio

    discovery = AsyncMock(
        return_value=[
            AccessPointRadio("wlan0", 44, 5220, "80"),
            AccessPointRadio("wlan1", 6, 2437, "20"),
        ]
    )
    monkeypatch.setattr(station_status, "read_ap_radios", discovery)
    sample = b"""Station 02:00:00:00:00:10 (on wlan0)
	signal: -84 dBm
Station 02:00:00:00:00:09 (on wlan0)
	signal: -52 [-52, -55] dBm
	tx bitrate: 413.3 MBit/s VHT-MCS 9
	rx bitrate: 287.0 MBit/s
	connected time: 37 seconds
	associated: yes
"""

    async def run(command, **_kwargs):
        assert command[:3] == ["doas", "/usr/sbin/iw", "dev"]
        assert command[-2:] == ["station", "dump"]
        if command[3] == "wlan0":
            return 0, sample, b""
        assert command[3] == "wlan1"
        return (0, b"", b"") if second_ap_ok else (1, b"", b"private-error")

    read = AsyncMock(side_effect=run)
    monkeypatch.setattr(station_status, "run_command_with_timeout", read)

    result = await device_observations.describe_device_wifi("Laptop", _MAC, "en")

    assert result["success"]
    assert result["data"] == {
        "basis": "kernel_station_table",
        "stations": [
            {
                "interface": "wlan0",
                "associated": True,
                "signal_dbm": -52,
                "rx_rate_mbps": 287.0,
                "tx_rate_mbps": 413.3,
                "connected_seconds": 37,
            }
        ],
        "access_points_read": 2 if second_ap_ok else 1,
        "access_points_unavailable": 0 if second_ap_ok else 1,
    }
    assert "private-error" not in result["message"]
    assert _MAC not in str(result) and "-84" not in str(result)
    assert read.await_count == 2
    discovery.assert_awaited_once_with()


@pytest.mark.parametrize(
    ("reading", "expected"),
    [
        (None, "data is unavailable"),
        (([], 1, 1), "data is unavailable"),
        (([], 1, 0), "No entry in the access point tables that were read"),
    ],
)
async def test_named_wifi_distinguishes_absence_from_unavailable(
    monkeypatch, reading, expected
):
    from api.network.wireless import station_status

    monkeypatch.setattr(
        station_status, "observe_ap_station", AsyncMock(return_value=reading)
    )
    result = await device_observations.describe_device_wifi("Laptop", _MAC, "en")
    assert expected in result["message"]
    assert result["success"] is (reading == ([], 1, 0))


@pytest.mark.parametrize(
    ("flags", "protocol", "suite", "expected_auth", "expected_pmf"),
    [
        ("[ASSOC][AUTHORIZED][MFP]", 2, "00-0f-ac-8", "wpa3_sae", True),
        ("[ASSOC][AUTHORIZED][PENDING_POLL[WMM]", 2, "00-0f-ac-2", "wpa2_psk", False),
        ("[ASSOC][AUTHORIZED][MFP]", 2, "00-0f-ac-1", "rsn_8021x", True),
        ("[ASSOC][AUTHORIZED][MFP]", 2, "00-0f-ac-12", "rsn_8021x_suite_b_192", True),
        ("[ASSOC][AUTHORIZED]", 2, "00-0f-ac-11", "rsn_8021x_suite_b", False),
        ("[ASSOC][AUTHORIZED]", 2, "00-0f-ac-18", "owe", False),
        ("[ASSOC][AUTHORIZED]", 2, "50-6f-9a-2", "dpp", False),
        ("[ASSOC][AUTHORIZED]", 2, "00-0f-ac-16", "fils", False),
        ("[ASSOC][AUTHORIZED]", 2, "00-50-f2-2", None, False),
        ("[ASSOC][AUTHORIZED]", 2, "00-0f-ac-255", None, False),
        ("[ASSOC][AUTHORIZED]", 2, "", None, False),
        ("[ASSOC][AUTHORIZED]", 1, "00-0f-ac-2", "wpa_psk", False),
        ("[ASSOC][AUTHORIZED]", 1, "00-50-f2-1", "wpa_8021x", False),
        ("[ASSOC][AUTHORIZED]", 1, "00-0f-ac-18", None, False),
        ("[ASSOC][MFP]", 2, "00-0f-ac-8", None, None),
    ],
)
async def test_named_wifi_security_uses_the_client_akm(
    monkeypatch, flags, protocol, suite, expected_auth, expected_pmf
):
    from api.network.wireless import security_status
    from api.network.wireless.radio_status import AccessPointRadio

    discovery = AsyncMock(
        return_value=[
            AccessPointRadio("wlan0", 44, 5220, "80"),
            AccessPointRadio("wlan1", 6, 2437, "20"),
        ]
    )
    monkeypatch.setattr(security_status, "read_ap_radios", discovery)
    sample = (
        "02:00:00:00:00:10\nflags=[ASSOC][AUTHORIZED][MFP]\nwpa=2\n"
        "AKMSuiteSelector=00-0f-ac-2\ndot11RSNAStatsSelectedPairwiseCipher=00-0f-ac-9\n"
        f"{_MAC}\nflags={flags}\nwpa={protocol}\nAKMSuiteSelector={suite}\n"
        "dot11RSNAStatsSelectedPairwiseCipher=00-0f-ac-4\n"
    )

    async def execute(*, cmd, command_type, ignore_errors, timeout_seconds):
        assert command_type == "device" and ignore_errors and timeout_seconds == 1.5
        assert cmd[:2] == ["hostapd_cli", "-i"] and cmd[-1] == "all_sta"
        if cmd[2] == "wlan1":
            return SimpleNamespace(
                return_code=0, stdout="'STA-FIRST' command timed out.\n", stderr=""
            )
        assert cmd[2] == "wlan0"
        return SimpleNamespace(return_code=0, stdout=sample, stderr="")

    run = AsyncMock(side_effect=execute)
    monkeypatch.setattr(CommandExecutor, "execute_validated_command", run)
    result = await device_observations.describe_device_wifi_security(
        "Laptop", _MAC, "en"
    )

    assert result["success"]
    assert result["data"] == {
        "basis": "hostapd_station",
        "stations": [
            {
                "interface": "wlan0",
                "authorized": expected_pmf is not None,
                "pmf": expected_pmf,
                "authentication": expected_auth,
                "pairwise_cipher": "CCMP-128" if expected_pmf is not None else None,
            }
        ],
        "access_points_read": 1,
        "access_points_unavailable": 1,
    }
    assert "Missing access point readings 1/2" in result["message"]
    if expected_pmf is not None:
        assert "pairwise cipher CCMP-128" in result["message"]
    if expected_auth == "owe":
        assert "OWE (Enhanced Open)" in result["message"]
    elif expected_auth == "rsn_8021x":
        assert "802.1X/EAP" in result["message"]
    assert "GCMP-256" not in str(result) and "02:00:00" not in str(result)
    assert run.await_count == 2
    discovery.assert_awaited_once_with()


@pytest.mark.parametrize(
    ("stdout", "success"),
    [
        ("", True),
        ("FAIL\n", False),
        ("'STA-FIRST' command failed.\n", False),
        (f"{_MAC}\nflags=[AUTH]\nflags=[ASSOC][AUTHORIZED]\n", False),
    ],
)
async def test_named_wifi_security_distinguishes_empty_from_failure(
    monkeypatch, stdout, success
):
    from api.network.wireless import security_status
    from api.network.wireless.radio_status import AccessPointRadio

    monkeypatch.setattr(
        security_status,
        "read_ap_radios",
        AsyncMock(return_value=[AccessPointRadio("wlan0", 44, 5220, "80")]),
    )
    monkeypatch.setattr(
        CommandExecutor,
        "execute_validated_command",
        AsyncMock(
            return_value=SimpleNamespace(return_code=0, stdout=stdout, stderr="")
        ),
    )
    result = await device_observations.describe_device_wifi_security(
        "Laptop", _MAC, "pl"
    )
    assert result["success"] is success
    assert ("Brak wpisu" in result["message"]) is success


@pytest.mark.parametrize("count", [0, 2, None])
async def test_pending_certificate_count_distinguishes_empty_and_unavailable(
    monkeypatch, count
):
    from api.devices.manager import device_manager

    read = AsyncMock(return_value=count)
    if count is None:
        read.side_effect = OSError("private Redis connection details")
    monkeypatch.setattr(
        device_manager, "count_pending_certificate_authorizations", read
    )

    result = await device_observations.pending_device_snapshot("pl")

    read.assert_awaited_once_with()
    assert result.success is (count is not None)
    assert result.details == (
        {} if count is None else {"pending_certificate_requests": count}
    )
    assert "private Redis" not in result.message
    if count is None:
        assert "Nie udało się odczytać" in result.message


@pytest.mark.parametrize(
    ("raw", "online", "expected"),
    [
        (timedelta(seconds=30), True, True),
        (timedelta(minutes=11), True, False),
        (timedelta(seconds=30), False, False),
        (timedelta(days=-1), True, None),
        ("bad timestamp", True, None),
        (None, True, None),
    ],
)
async def test_presence_requires_fresh_discovery_evidence(
    monkeypatch, raw, online, expected
):
    stamp = (datetime.now(UTC) - raw).isoformat() if isinstance(raw, timedelta) else raw
    read = AsyncMock(return_value={"last_seen": stamp, "is_online": online})
    monkeypatch.setattr(
        device_observations, "get_db", lambda: SimpleNamespace(get=read)
    )
    monkeypatch.setattr(
        device_observations,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(DEVICE_ONLINE_FRESHNESS_MINUTES=10)
        ),
    )
    reply = await device_observations.describe_presence("Laptop", _MAC, "en")
    read.assert_awaited_once_with(DatabaseKeys.device_info_key(_MAC))
    assert reply["data"].get("recently_observed") is expected
    assert reply["success"] is (expected is not None)
    assert reply["data"].get("last_seen") == (None if expected is None else stamp)


@pytest.mark.parametrize(
    ("recorded_type", "iface", "expected_type"),
    [
        ("wifi", "wlan0", "wifi"),
        ("ethernet", "br-lan", None),
        ("certificate", "eth0", "ethernet"),
    ],
)
async def test_device_link_distinguishes_bridge_and_legacy_auth_type(
    monkeypatch, recorded_type, iface, expected_type
):
    seen = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    read = AsyncMock(
        return_value={
            "last_seen": seen,
            "connection_type": recorded_type,
            "connection_interface": iface,
        }
    )
    monkeypatch.setattr(
        device_observations, "get_db", lambda: SimpleNamespace(get=read)
    )
    result = await device_observations.describe_device_link("Laptop", _MAC, "en")
    assert result["data"].get("connection_type") == expected_type
    assert result["data"]["interface"] == iface
    assert result["data"]["device_last_seen"] == seen
    assert "Recorded" in result["message"]
    assert "recently_observed" not in result["data"]
