import json
from ipaddress import IPv4Address, IPv6Address
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from api.admin.routes import cameras, printing, smart_home
from api.admin.voice import mdns_status, panel_guide, peripheral_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.mdns_status import mdns_device_path_snapshot
from api.admin.voice.peripheral_status import (
    camera_recorder_path_snapshot,
    cameras_snapshot,
    describe_camera,
    describe_print_proxy,
    describe_print_quota,
    describe_printer,
    direct_print_path_snapshot,
    mdns_operator_settings_snapshot,
    printing_snapshot,
    smart_home_snapshot,
    smart_home_zone_snapshot,
)
from api.admin.voice.status_reads import read_status
from api.core import admin_state, config
from api.monitoring.nft_state import TableView
from api.network import pinhole_observation, utilities
from api.network.cameras import credential_vault, preview
from api.network.dhcp_verification import CurrentDHCPLease
from api.network.netfilter import names
from api.network.netfilter.nft import rules_from
from api.network.printing import ipp_proxy, job_status, listener_observation, quota
from api.network.smart_home import firewall_observation, knobs, mdns_reflector
from api.network.zones.manager import zone_manager

_RECORDER_MAC = "02:00:00:00:00:ab"
_CAMERA_IP = IPv4Address("192.0.2.15")


def test_camera_grid_and_onvif_intents_and_navigation():
    from api.admin.voice.assistant_session import is_critical_request

    for prompt in READ_EXAMPLES["get_camera_grid_status"]:
        assert quick_plan_request(prompt, "admin").operation == "get_camera_grid_status"
    for prompt in (
        "Sprawdź dane logowania ONVIF dla «Dom i garaż»",
        "Check ONVIF sign-in status for «Dom i garaż»",
    ):
        assert not is_critical_request(prompt)
        intent = quick_plan_request(prompt, "admin")
        assert (intent.operation, intent.device_view, intent.target) == (
            "get_device",
            "camera_credentials",
            "Dom i garaż",
        )
    assert is_critical_request("Show ONVIF password for «Dom i garaż»")
    for language, prompt in (
        ("pl", "Otwórz podgląd kamer na żywo"),
        ("en", "Open live camera preview"),
    ):
        result = panel_guide.answer(prompt, language)
        assert result is not None
        assert "cameras#cameras-grid-section" in repr(result)


async def test_camera_grid_projection_preserves_the_panel_limit_and_viewer_state(
    monkeypatch,
):
    macs = ["02:00:00:00:00:01", "02:00:00:00:00:02"]
    entries = [SimpleNamespace(device_mac=mac, camera_target=True) for mac in macs]
    collector = AsyncMock(return_value=entries)
    monkeypatch.setattr(cameras, "_collect_camera_devices", collector)
    monkeypatch.setattr(config, "_resolve_camera_mode", lambda: "preview")
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(CAMERA_GRID_MAX=1)),
    )
    service = SimpleNamespace(
        frame_ages=MagicMock(return_value={macs[0]: 4.0, macs[1]: 7.0}),
        live_session=MagicMock(return_value=object()),
        note_viewer=MagicMock(),
        ensure_pollers=AsyncMock(),
    )
    monkeypatch.setattr(preview, "camera_preview_service", service)
    targets, truncated = await cameras.camera_grid_targets()
    answer = await read_status("get_camera_grid_status", "en")
    assert answer.success and answer.details == {
        "mode": "preview",
        "tile_count": len(targets),
        "cached_frame_count": 1,
        "truncated": truncated,
        "live_session_open": True,
    }
    collector.assert_awaited_with(strict=True, resolve_addresses=False)
    service.note_viewer.assert_not_called()
    service.ensure_pollers.assert_not_awaited()


async def test_camera_credential_answer_distinguishes_absence_and_failed_unseal(
    monkeypatch,
):
    mac = "02:00:00:00:00:09"
    primary = AsyncMock(return_value=["sealed"])
    absent = AsyncMock(return_value=True)
    monkeypatch.setattr(
        credential_vault,
        "db",
        SimpleNamespace(mget_primary=primary, absence_confirmed_primary=absent),
    )
    decrypt = MagicMock(
        return_value='{"username":"private-name","password":"private-secret"}'
    )
    monkeypatch.setattr(credential_vault.CryptoUtils, "decrypt_data", decrypt)
    describe = peripheral_status.describe_camera_credentials
    result = await describe("Side door", mac, "en")
    assert result["success"] and result["data"] == {
        "onvif_credentials_configured": True
    }
    primary.assert_awaited_once_with([f"camera_credential:{mac}"])
    assert "private" not in repr(result)
    primary.return_value = [None]
    assert (await describe("Side door", mac, "pl"))["data"] == {
        "onvif_credentials_configured": False
    }
    absent.return_value = False
    assert not (await describe("Side door", mac, "pl"))["success"]
    primary.return_value = ["sealed"]
    decrypt.side_effect = ValueError("private error")
    result = await describe("Side door", mac, "en")
    assert not result["success"] and "private" not in repr(result)


@pytest.mark.parametrize(
    "operation", ["get_printing_devices", "get_printing_config", "get_printing_jobs"]
)
def test_print_inventory_examples_select_the_expected_read(operation):
    for example in READ_EXAMPLES[operation]:
        intent = quick_plan_request(example, "admin")
        assert intent is not None and intent.operation == operation


def test_print_job_history_in_a_combined_question_is_not_device_history():
    command = quick_plan_request(
        "Pokaż historię zadań drukowania i jaki jest adres WAN?", "admin"
    )
    assert [step.operation for step in command.steps] == [
        "get_printing_jobs",
        "get_wan_address",
    ]


async def test_print_inventory_devices_and_config_match_panel(monkeypatch):
    mac = "02:00:00:00:00:09"
    assignment = SimpleNamespace(
        device_mac=mac,
        device_name="Office",
        zone_id="iot",
        is_active=True,
        printer_target=True,
        printer_consumer=True,
    )
    read = AsyncMock(return_value=[assignment])
    monkeypatch.setattr(zone_manager, "zones", {"iot": object()})
    monkeypatch.setattr(
        zone_manager, "_device_svc", SimpleNamespace(get_zone_devices=read)
    )
    monkeypatch.setattr(printing, "_overlay_live_names", AsyncMock())

    panel = await printing.list_devices()
    answer = await read_status("get_printing_devices", "pl")
    assert answer.success and answer.details == {
        "target_count": len(panel.devices),
        "consumer_count": len(panel.devices),
        "active_target_count": 1,
        "active_consumer_count": 1,
        "active_printer_names_preview": ["Office"],
    }
    read.assert_awaited_with("iot", raise_on_error=True)
    assert mac not in repr(answer)
    read.side_effect = OSError("Redis unavailable")
    assert not (await read_status("get_printing_devices", "en")).success

    monkeypatch.setattr(quota, "daily_limits", AsyncMock(return_value=(0, 2048)))
    panel_config = await printing.get_printing_config()
    answer = await read_status("get_printing_config", "en")
    assert answer.success and answer.details == panel_config.model_dump(
        exclude={"success"}
    )
    assert "unlimited pages" in answer.message


async def test_print_inventory_jobs_respects_audit_and_reports_bounded_partial_read(
    monkeypatch,
):
    mode = "privacy"
    monkeypatch.setattr(config, "_resolve_print_mode", lambda: mode)
    mac = "02:00:00:00:00:09"
    stamp = "2024-01-03T10:00:00+00:00"
    scan = AsyncMock(
        return_value=(123, [b"private-live", b"private-expired", b"beyond-limit"])
    )
    batch = SimpleNamespace(
        hmget=MagicMock(),
        execute=AsyncMock(
            return_value=[
                [mac, stamp, "completed", None],
                [mac, stamp, "received", "2024-02-01T10:00:00+00:00"],
            ]
        ),
    )
    pipeline = MagicMock()
    pipeline.return_value.__aenter__.return_value = batch
    client = SimpleNamespace(sscan=scan, pipeline=pipeline)
    monkeypatch.setattr(
        "api.core.database.get_db",
        lambda: SimpleNamespace(
            use_redis=True, redis_backend=SimpleNamespace(client=client)
        ),
    )
    monkeypatch.setattr(job_status, "JOB_STATUS_LOOKUP_LIMIT", 2)

    privacy = await read_status("get_printing_jobs", "pl")
    assert privacy.success and privacy.details == {
        "mode": "privacy",
        "history_available": False,
    }
    scan.assert_not_awaited()

    mode = "audit"
    answer = await read_status("get_printing_jobs", "en")
    assert answer.success and answer.details == {
        "mode": "audit",
        "history_available": True,
        "observed_jobs": 1,
        "states": {"completed": 1},
        "job_observation_complete": False,
        "latest_observed_job": {"created_at": stamp, "state": "completed"},
    }
    assert "proxy received HTTP 2xx" in answer.message
    assert all(value not in repr(answer) for value in (mac, "private-live"))

    scan.side_effect = OSError("Redis unavailable")
    assert not (await read_status("get_printing_jobs", "en")).success


def _nft_match(protocol, field, value):
    return {
        "match": {
            "op": "==",
            "left": {"payload": {"protocol": protocol, "field": field}},
            "right": value,
        }
    }


@pytest.mark.parametrize(
    ("defect", "expected_status", "ports"),
    [
        (None, "installed", (80, 554)),
        ("wrong_mac", "no_standard_rule", ()),
        ("wrong_ip", "no_standard_rule", ()),
        ("extra_condition", "no_standard_rule", ()),
        ("detached", "detached", ()),
        ("conditional_jump", "detached", ()),
        ("discovery", "no_standard_rule", ()),
        ("reply", "no_standard_rule", ()),
        ("unknown_port_set", "no_standard_rule", ()),
    ],
)
def test_camera_pair_parser_only_accepts_scoped_tcp_evidence(
    defect, expected_status, ports
):
    target_ip = "192.0.2.16" if defect == "wrong_ip" else str(_CAMERA_IP)
    mac_set = {
        "set": [] if defect == "wrong_mac" else [_RECORDER_MAC, "02:00:00:00:00:bb"]
    }
    port_set = "@other_ports" if defect == "unknown_port_set" else {"set": [554, 80]}
    expr = [
        _nft_match("ip", "saddr" if defect == "reply" else "daddr", target_ip),
        _nft_match("ether", "saddr", mac_set),
        _nft_match("udp" if defect == "discovery" else "tcp", "dport", port_set),
        {"counter": {"packets": 0, "bytes": 0}},
        {"accept": None},
    ]
    if defect == "extra_condition":
        expr.insert(0, _nft_match("ip", "saddr", "192.0.2.10"))
    raw_rules = [
        {
            "rule": {
                "chain": names.CAMERA_PINHOLE,
                "comment": "gadnet:camera_pinhole",
                "expr": expr,
            }
        }
    ]
    if defect != "detached":
        jump = [{"jump": {"target": names.CAMERA_PINHOLE}}]
        if defect == "conditional_jump":
            jump.insert(0, _nft_match("ip", "daddr", target_ip))
        raw_rules.append({"rule": {"chain": names.BASE_FORWARD, "expr": jump}})
    view = TableView(
        [names.BASE_FORWARD, names.CAMERA_PINHOLE], rules_from({"nftables": raw_rules})
    )
    result = pinhole_observation.nft_pinhole_observation(
        view, pinhole_observation.CAMERA_RULES, _RECORDER_MAC, _CAMERA_IP
    )
    assert result.status == expected_status
    assert result.tcp_ports == ports


@pytest.mark.parametrize("mode", ["privacy", "audit", "disabled"])
async def test_named_direct_print_path_reports_installed_rule_and_saved_mode(
    monkeypatch, mode
):
    from api.admin.voice import peripheral_status

    monkeypatch.setattr(config, "_resolve_print_mode", lambda: mode)
    lease = CurrentDHCPLease(str(_CAMERA_IP), 100)
    monkeypatch.setattr(
        peripheral_status, "_peripheral_current_lease", AsyncMock(return_value=lease)
    )
    observe = AsyncMock(
        return_value=pinhole_observation.PinholeObservation("installed", (631, 9100))
    )
    monkeypatch.setattr(pinhole_observation, "observe_pinhole", observe)

    answer = await direct_print_path_snapshot(
        {"mac": _RECORDER_MAC, "name": "Laptop"},
        {"mac": "02:00:00:00:00:cd", "name": "Printer"},
        "en",
    )

    observe.assert_awaited_once_with(
        pinhole_observation.PRINTER_RULES, _RECORDER_MAC, _CAMERA_IP
    )
    assert answer["data"]["configured_mode"] == mode
    assert answer["data"]["basis"] == "installed_printer_ipv4_rules"
    assert answer["data"]["tcp_ports"] == [631, 9100]
    assert ("router's IPP proxy" in answer["message"]) is (mode == "audit")


def test_nft_camera_observation_reports_tcp_ranges_without_expanding_them():
    expr = [
        _nft_match("ip", "daddr", str(_CAMERA_IP)),
        _nft_match("ether", "saddr", _RECORDER_MAC),
        _nft_match("tcp", "dport", {"set": [554, {"range": [8000, 8002]}]}),
        {"accept": None},
    ]
    rules = rules_from(
        {
            "nftables": [
                {
                    "rule": {
                        "chain": names.CAMERA_PINHOLE,
                        "comment": "gadnet:camera_pinhole",
                        "expr": expr,
                    }
                },
                {
                    "rule": {
                        "chain": names.BASE_FORWARD,
                        "expr": [{"jump": {"target": names.CAMERA_PINHOLE}}],
                    }
                },
            ]
        }
    )
    result = pinhole_observation.nft_pinhole_observation(
        TableView([names.BASE_FORWARD, names.CAMERA_PINHOLE], rules),
        pinhole_observation.CAMERA_RULES,
        _RECORDER_MAC,
        _CAMERA_IP,
    )
    assert result.tcp_ports == (554,)
    assert result.tcp_port_ranges == ((8000, 8002),)


async def test_live_camera_observer_selects_ipv6_rules_and_only_current_hosts(
    monkeypatch,
):
    a = IPv6Address("fd00:10::8")
    b = IPv6Address("fd00:10::9")
    other = "fd00:10::99"
    monkeypatch.setattr(
        pinhole_observation.backend, "recorded_backend", lambda: "nftables"
    )
    camera_rows = [
        {
            "rule": {
                "chain": names.CAMERA_PINHOLE,
                "comment": "gadnet:camera_pinhole",
                "expr": [
                    _nft_match("ip6", "daddr", address),
                    _nft_match("ether", "saddr", _RECORDER_MAC),
                    _nft_match("tcp", "dport", port),
                    {"accept": None},
                ],
            }
        }
        for address, port in [(str(b), 554), (other, 443)]
    ]
    forwarding = {
        "rule": {
            "chain": names.BASE_FORWARD,
            "expr": [{"jump": {"target": names.CAMERA_PINHOLE}}],
        }
    }
    snapshot = AsyncMock(
        return_value=TableView(
            [names.BASE_FORWARD, names.CAMERA_PINHOLE],
            rules_from({"nftables": [forwarding, *camera_rows]}),
        )
    )
    monkeypatch.setattr(pinhole_observation, "read_table", snapshot)
    answer = await pinhole_observation.observe_pinhole(
        pinhole_observation.CAMERA_RULES, _RECORDER_MAC, a, b
    )

    assert answer is not None and answer.status == "installed"
    assert answer.tcp_ports == (554,)
    snapshot.assert_awaited_once_with(max_age=0)


@pytest.mark.parametrize("changed", [False, True])
async def test_camera_ipv6_uses_device_zone_neighbours_and_rechecks_bridge(
    monkeypatch, changed
):
    camera_mac = "02:00:00:00:00:cd"
    address = IPv6Address("fd00:10::3")
    neighbours = AsyncMock(
        side_effect=[
            {address: "br-iot"},
            {address: "br-guest" if changed else "br-iot"},
        ]
    )
    monkeypatch.setattr(
        "api.admin.voice.device_routing._device_ipv6_ingresses", neighbours
    )
    observe = AsyncMock(
        return_value=pinhole_observation.PinholeObservation("installed", (554,))
    )
    monkeypatch.setattr(pinhole_observation, "observe_pinhole", observe)

    answer = await camera_recorder_path_snapshot(
        {"mac": _RECORDER_MAC, "name": "Recorder"},
        {"mac": camera_mac, "name": "Door"},
        "pl",
        ipv6=True,
    )

    assert answer["success"] is not changed
    observe.assert_awaited_once_with(
        pinhole_observation.CAMERA_RULES, _RECORDER_MAC, address
    )
    assert neighbours.await_args_list == [call(camera_mac), call(camera_mac)]
    if not changed:
        assert answer["data"]["address_family"] == "IPv6"
        assert answer["data"]["tcp_ports"] == [554]


@pytest.mark.parametrize("stable", [True, False])
async def test_camera_pair_uses_current_lease_and_recorder_mac(monkeypatch, stable):
    from api.admin.voice import peripheral_status

    lease = CurrentDHCPLease(str(_CAMERA_IP), 100)
    live = AsyncMock(
        side_effect=[lease, lease if stable else CurrentDHCPLease("192.0.2.99", 100)]
    )
    monkeypatch.setattr(peripheral_status, "_peripheral_current_lease", live)
    observe = AsyncMock(
        return_value=pinhole_observation.PinholeObservation(
            "installed", (554,), ((8000, 8002),), "iptables"
        )
    )
    monkeypatch.setattr(pinhole_observation, "observe_pinhole", observe)
    camera_mac = "02:00:00:00:00:cd"

    answer = await camera_recorder_path_snapshot(
        {"mac": _RECORDER_MAC.upper(), "name": "Recorder"},
        {"mac": camera_mac, "name": "Door"},
        "en",
    )

    assert answer["success"] is stable
    assert live.await_args_list == [call(camera_mac), call(camera_mac)]
    observe.assert_awaited_once_with(
        pinhole_observation.CAMERA_RULES, _RECORDER_MAC, _CAMERA_IP
    )
    if stable:
        assert answer["data"]["tcp_ports"] == [554]
        assert answer["data"]["tcp_port_ranges"] == [[8000, 8002]]
        assert answer["data"]["backend"] == "iptables"
        assert "8000–8002" in answer["message"]
    else:
        assert "554" not in answer["message"]


@pytest.mark.parametrize(
    ("mode", "setup", "accepting", "role", "lease", "arp", "expected", "success"),
    [
        ("disabled", True, True, True, True, "match", {}, True),
        ("privacy", True, True, True, True, "match", {}, True),
        ("audit", False, True, True, True, "match", {"setup_complete": False}, True),
        ("audit", True, None, True, True, "match", {"accepting_jobs": None}, False),
        ("audit", True, False, True, True, "match", {"accepting_jobs": False}, True),
        ("audit", True, True, None, True, "match", {}, False),
        ("audit", True, True, False, True, "match", {"printer_consumer": False}, True),
        (
            "audit",
            True,
            True,
            True,
            False,
            "match",
            {"client_identity_verified": False},
            True,
        ),
        (
            "audit",
            True,
            True,
            True,
            True,
            "missing",
            {"client_identity_verified": False},
            True,
        ),
        (
            "audit",
            True,
            True,
            True,
            True,
            "other",
            {"client_identity_verified": False},
            True,
        ),
        (
            "audit",
            True,
            True,
            True,
            True,
            "match",
            {"client_identity_verified": True},
            True,
        ),
    ],
)
async def test_named_print_proxy_checks_assignment_and_source_identity(
    monkeypatch, mode, setup, accepting, role, lease, arp, expected, success
):
    mac = "02:00:00:00:00:09"
    ip = "192.0.2.9"
    manager = None if accepting is None else SimpleNamespace(accepting_jobs=accepting)
    assignment = (
        None
        if role is None
        else SimpleNamespace(printer_consumer=role, zone_id="trusted")
    )
    find_assignment = AsyncMock(return_value=("trusted", assignment))
    read_lease = AsyncMock(return_value=CurrentDHCPLease(ip, None) if lease else None)
    read_arp = AsyncMock(
        return_value={"match": mac, "missing": None, "other": _RECORDER_MAC}[arp]
    )
    monkeypatch.setattr(config, "_resolve_print_mode", lambda: mode)
    monkeypatch.setattr(admin_state, "household_surface_active", lambda: setup)
    monkeypatch.setattr(zone_manager, "_print_mode_manager", manager, raising=False)
    monkeypatch.setattr(
        zone_manager,
        "_device_svc",
        SimpleNamespace(find_active_device_by_mac=find_assignment),
    )
    monkeypatch.setattr(peripheral_status, "_peripheral_current_lease", read_lease)
    monkeypatch.setattr(utilities, "get_mac_from_ip", read_arp)
    monkeypatch.setattr(
        zone_manager, "zones", {"trusted": SimpleNamespace(bridge_name="br-trusted")}
    )
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(IPP_LISTEN_PORT=8631)),
    )
    read_firewall = AsyncMock(
        return_value=listener_observation.ListenerObservation(
            "iptables", "linked_rule", "detached"
        )
    )
    monkeypatch.setattr(listener_observation, "observe_listener", read_firewall)
    read_socket = AsyncMock(return_value=(6,))
    monkeypatch.setattr(listener_observation, "observe_proxy_socket", read_socket)

    answer = await describe_print_proxy("Laptop", mac, "en")

    assert answer["success"] is success
    data = answer["data"]
    assert data["mode"] == mode
    if mode == "audit":
        assert data["audit_intake_ready"] is False
        if setup and not accepting:
            assert "private job receiver" in answer["message"]
    assert expected.items() <= data.items()
    assert mac not in repr(answer) and ip not in repr(answer)
    if mode == "audit" and setup and accepting:
        find_assignment.assert_awaited_once_with(mac)
    else:
        find_assignment.assert_not_awaited()
    if "client_identity_verified" in expected:
        read_lease.assert_awaited_once_with(mac)
        read_firewall.assert_awaited_once_with("br-trusted", 8631)
        read_socket.assert_awaited_once_with(8631)
        assert data["tcp_listener"] == {
            "port": 8631,
            "state": "listening",
            "families": [6],
        }
        assert data["input_firewall"] == {
            "bridge": "br-trusted",
            "port": 8631,
            "engine": "iptables",
            "ipv4": "linked_rule",
            "ipv6": "detached",
        }
    else:
        read_lease.assert_not_awaited()
        read_firewall.assert_not_awaited()
        read_socket.assert_not_awaited()
    if "client_identity_verified" in expected and lease:
        read_arp.assert_awaited_once_with(ip, allow_subprocess=False)
    else:
        read_arp.assert_not_awaited()
    if expected.get("client_identity_verified"):
        assert "Client reachability" in answer["message"]


@pytest.mark.parametrize(
    ("read_result", "state"),
    [
        ("missing", "daemon_missing"),
        ((), "no_socket"),
        ((4, 6), "listening"),
        (OSError("private"), "unavailable"),
    ],
)
async def test_print_socket_distinguishes_package_socket_and_read_errors(
    monkeypatch, read_result, state
):
    reader = AsyncMock()
    if isinstance(read_result, Exception):
        reader.side_effect = read_result
    else:
        reader.return_value = read_result
    monkeypatch.setattr(listener_observation, "observe_proxy_socket", reader)
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(IPP_LISTEN_PORT=8631)),
    )
    message, details = await peripheral_status._print_proxy_socket(False)
    assert "private" not in message and "8631" in message
    assert details["tcp_listener"]["state"] == state


@pytest.mark.parametrize(
    ("mode", "assigned", "used", "expected", "limits"),
    [
        ("audit", True, (6, 20), (4, None), (10, 0)),
        ("audit", True, (12, 150), (0, 0), (10, 100)),
        ("audit", True, (0, 0), (10, 100), (10, 100)),
        ("audit", True, OSError("private config"), None, (10, 100)),
        ("audit", False, (0, 0), None, (10, 100)),
        ("audit", None, (0, 0), None, (10, 100)),
        ("privacy", True, (6, 20), None, (10, 100)),
        ("disabled", True, (6, 20), None, (10, 100)),
    ],
)
async def test_named_print_quota_gates_and_projects_current_counters(
    monkeypatch, mode, assigned, used, expected, limits
):
    mac = "02:00:00:00:00:09"
    client = object()
    assignment = (
        SimpleNamespace(printer_consumer=assigned) if assigned is not None else None
    )
    service = SimpleNamespace(
        find_active_device_by_mac=AsyncMock(return_value=("trusted", assignment))
    )
    monkeypatch.setattr(zone_manager, "_device_svc", service)
    monkeypatch.setattr(config, "_resolve_print_mode", lambda: mode)
    monkeypatch.setattr(
        "api.core.database.get_db",
        lambda: SimpleNamespace(
            use_redis=True, redis_backend=SimpleNamespace(client=client)
        ),
    )
    reader = AsyncMock()
    if isinstance(used, Exception):
        reader.side_effect = used
    else:
        reader.return_value = used
    monkeypatch.setattr(quota, "current_usage", reader)
    monkeypatch.setattr(quota, "daily_limits", AsyncMock(return_value=limits))

    answer = await describe_print_quota("Laptop", mac, "en")

    assert answer["success"] is (
        mode != "audit" or (assigned is not None and not isinstance(used, Exception))
    )
    assert "private" not in repr(answer) and mac not in repr(answer)
    if mode == "audit" and assigned:
        reader.assert_awaited_once_with(redis_client=client, mac=mac)
        assert answer["data"]["page_cap"] == limits[0]
        assert answer["data"]["byte_cap"] == limits[1]
    else:
        reader.assert_not_awaited()
    if expected is not None:
        assert (answer["data"]["pages_left"], answer["data"]["bytes_left"]) == expected
        assert ("unlimited" in answer["message"]) is (limits[1] == 0)
    else:
        assert "pages_left" not in answer["data"]


@pytest.fixture
def inventory(monkeypatch):
    reader = AsyncMock()
    monkeypatch.setattr(
        zone_manager, "_device_svc", SimpleNamespace(get_zone_devices=reader)
    )
    monkeypatch.setattr(
        zone_manager, "zones", {"media": SimpleNamespace(bridge_name="br-lan")}
    )
    return reader


@pytest.mark.asyncio
async def test_smart_home_reports_setting_and_observed_service_separately(
    inventory, monkeypatch
):
    monkeypatch.setattr(config, "_resolve_mdns_reflector_enabled", lambda: True)
    monkeypatch.setattr(
        smart_home, "avahi_service_running", AsyncMock(return_value=False)
    )
    inventory.return_value = []

    snapshot = await smart_home_snapshot("en")

    assert snapshot.details["enabled"] is True
    assert snapshot.details["avahi_running"] is False
    assert snapshot.details["assigned_devices"]["cast_receiver"] == 0
    inventory.assert_awaited_once_with("media", raise_on_error=True)


@pytest.mark.parametrize(
    "question, operation",
    [
        (
            "Ile jest odbiorników Smart Home w poszczególnych strefach?",
            "get_smart_home_zone_assignments",
        ),
        (
            "How many mDNS receivers are there in each zone?",
            "get_smart_home_zone_assignments",
        ),
        ("Jaki jest limit logowania odrzuceń mDNS?", "get_mdns_operator_settings"),
        ("What is the Avahi log level?", "get_mdns_operator_settings"),
        ("Czy mDNS działa?", "get_smart_home_status"),
        ("Pokaż urządzenia Smart Home", "get_smart_home_devices"),
        ("Which devices have Smart Home assignments?", "get_smart_home_devices"),
    ],
)
def test_smart_home_questions_distinguish_assignments_logging_and_runtime(
    question, operation
):
    assert quick_plan_request(question, "admin").operation == operation


@pytest.mark.parametrize(
    ("language", "question", "receiver_label"),
    [
        ("pl", "Pokaż urządzenia Smart Home", "odbiornik"),
        ("en", "Show Smart Home devices", "receiver"),
    ],
)
async def test_smart_home_devices_reads_current_active_panel_assignments(
    language, question, receiver_label, inventory, monkeypatch
):
    from uuid import uuid4

    from api.admin.voice.assistant_session import informational_reply
    from api.devices import identity

    assert informational_reply(question, "admin", uuid4(), language) is None
    names = AsyncMock(return_value={})
    monkeypatch.setattr(identity, "resolve_identities", names)
    entries = [
        SimpleNamespace(
            device_mac=f"02:00:00:00:03:{index:02x}",
            device_name=f"Device {index}",
            zone_id="media",
            is_active=index != 8,
            cast_receiver=index != 7,
            cast_discoverer=index in (1, 7),
        )
        for index in range(1, 9)
    ]
    entries[1].device_name = entries[1].device_mac
    unassigned = SimpleNamespace(
        device_mac="02:00:00:00:03:09", cast_receiver=False, cast_discoverer=False
    )
    inventory.side_effect = [[*entries, unassigned], [], RuntimeError("unavailable")]

    reply = await read_status("get_smart_home_devices", language)
    assert reply.success and receiver_label in reply.message
    assert reply.details["assignment_count"] == 7
    assert reply.details["receiver_count"] == 6
    assert reply.details["discoverer_count"] == 2
    assert reply.details["truncated"]
    assert len(reply.details["devices_preview"]) == 6
    assert {
        "name": "Device 1",
        "zone_id": "media",
        "cast_receiver": True,
        "cast_discoverer": True,
    } in reply.details["devices_preview"]
    assert entries[1].device_mac not in reply.model_dump_json()
    assert "Device 8" not in reply.message

    empty = await read_status("get_smart_home_devices", language)
    assert empty.success and empty.details["assignment_count"] == 0
    unavailable = await read_status("get_smart_home_devices", language)
    assert not unavailable.success and unavailable.details == {}
    assert inventory.await_args_list == [call("media", raise_on_error=True)] * 3


async def test_smart_home_counts_active_assignments_by_zone(inventory, monkeypatch):
    monkeypatch.setattr(zone_manager, "zones", {"media": object(), "guest": object()})
    receiver = SimpleNamespace(
        device_mac="02:00:00:00:00:AB",
        is_active=True,
        cast_receiver=True,
        cast_discoverer=False,
        device_name="private",
    )
    discoverer = SimpleNamespace(
        device_mac=receiver.device_mac.lower(),
        is_active=True,
        cast_receiver=True,
        cast_discoverer=True,
    )
    inactive = SimpleNamespace(
        device_mac="02:00:00:00:00:cd",
        is_active=False,
        cast_receiver=True,
        cast_discoverer=True,
    )
    inventory.side_effect = [[receiver, discoverer, inactive], []]

    answer = await smart_home_zone_snapshot("pl")

    assert answer.success
    assert answer.details["counts_by_zone"] == [
        {"zone_id": "guest", "receiver_count": 0, "discoverer_count": 0},
        {"zone_id": "media", "receiver_count": 1, "discoverer_count": 1},
    ]
    assert "private" not in answer.model_dump_json()
    assert receiver.device_mac not in answer.model_dump_json()
    assert inventory.await_args_list == [
        call("media", raise_on_error=True),
        call("guest", raise_on_error=True),
    ]


async def test_smart_home_zone_read_distinguishes_failure_from_zero(inventory):
    inventory.side_effect = OSError("Redis unavailable")

    answer = await smart_home_zone_snapshot("en")

    assert not answer.success
    assert not answer.details and "unavailable" in answer.message


async def test_mdns_settings_read_latest_panel_override(tmp_path, monkeypatch):
    path = tmp_path / "mdns-knobs.json"
    monkeypatch.setenv("MDNS_KNOBS_OVERRIDE_PATH", str(path))
    monkeypatch.setattr(knobs, "_get_system_value", lambda key, default: default)
    for level, limit in [("notice", "7/min"), ("err", "10/hour")]:
        path.write_text(
            json.dumps(
                {
                    "avahi_log_level": level,
                    "mdns_filter_drop_log_limit": limit,
                    "cast_receiver_tcp_ports": "12345",
                }
            )
        )

        answer = await mdns_operator_settings_snapshot("en")

        assert answer.success
        assert answer.details == {
            "avahi_log_level": level,
            "mdns_filter_drop_log_limit": limit,
        }
        assert "Configured" in answer.message and "12345" not in answer.message

    path.write_text('{"avahi_log_level": "bad", "mdns_filter_drop_log_limit": "??"}')
    answer = await mdns_operator_settings_snapshot("pl")
    assert not answer.success and not answer.details
    assert "brak odczytu" in answer.message


@pytest.mark.parametrize("topology", ["allowed", "denied", "same_bridge", "missing"])
async def test_named_mdns_path_reads_bridges_roles_and_saved_avahi_file(
    monkeypatch, tmp_path, topology
):
    source = {"name": "LAPTOP", "mac": "02:00:00:00:00:01"}
    destination = {"name": "LASER", "mac": "02:00:00:00:00:02"}
    zones = {
        "trusted": SimpleNamespace(bridge_name="br-trusted"),
        "media": SimpleNamespace(
            bridge_name="br-trusted" if topology == "same_bridge" else "br-media"
        ),
    }
    devices = [
        (
            "trusted",
            SimpleNamespace(
                device_mac=source["mac"], printer_consumer=True, zone_id="trusted"
            ),
        ),
        (
            "media",
            SimpleNamespace(
                device_mac=destination["mac"], printer_target=True, zone_id="media"
            ),
        ),
    ]
    if topology == "missing":
        devices[1] = (None, None)
    assignment = AsyncMock(side_effect=devices)
    monkeypatch.setattr(
        zone_manager,
        "_device_svc",
        SimpleNamespace(find_active_device_by_mac=assignment),
    )
    monkeypatch.setattr(zone_manager, "zones", zones)
    monkeypatch.setattr(config, "_resolve_mdns_reflector_enabled", lambda: True)
    monkeypatch.setattr(
        smart_home, "avahi_service_running", AsyncMock(return_value=True)
    )
    saved = tmp_path / "avahi-daemon.conf"
    excluded = "deny-interfaces=br-media\n" if topology == "denied" else ""
    saved.write_text(
        "[server]\n"
        "allow-interfaces=br-trusted,br-media\n"
        f"{excluded}"
        "[reflector]\n"
        "enable-reflector=yes\n"
        "reflect-filters=_ipp._tcp,_ipps._tcp,private-hostname\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(mdns_reflector, "_AVAHI_CONF_PATH", saved)
    chain = firewall_observation.ChainObservation("attached", 1)
    installed = AsyncMock(
        return_value=(
            "nftables",
            [
                firewall_observation.FirewallObservation(
                    "IPv4 + IPv6",
                    chain,
                    chain,
                    {"IPv4": (True, False), "IPv6": (True, None)},
                )
            ],
        )
    )
    monkeypatch.setattr(mdns_status, "observe_mdns_firewall", installed)

    snapshot = await mdns_device_path_snapshot(source, destination, "en")

    assert snapshot["success"]
    details = snapshot["data"]
    assert details["source"]["participant"] is True
    assert (
        details["avahi_running"] is True and details["saved_reflector_enabled"] is True
    )
    assert details["saved_service_filters"] == ["_ipp._tcp", "_ipps._tcp"]
    assert details["additional_filters_configured"] is True
    assert "private-hostname" not in str(snapshot)
    if topology == "missing":
        assert details["destination"] is None and "same_bridge" not in details
    else:
        assert details["destination"]["participant"] is True
        assert details["same_bridge"] is (topology == "same_bridge")
    if topology in {"allowed", "denied"}:
        assert details["both_bridges_listed"] is (topology == "allowed")
        installed.assert_awaited_once_with(
            (("br-trusted", source["mac"]), ("br-media", destination["mac"]))
        )
        assert details["firewall_input"] == {
            "IPv4": {"source": True, "destination": False},
            "IPv6": {"source": True, "destination": None},
        }
        assert "LASER — rule absent" in snapshot["message"]
        assert "LASER — rule unverified" in snapshot["message"]
    else:
        installed.assert_not_awaited()
        assert "firewall_input" not in details
    assert source["mac"] not in str(snapshot)
    assert destination["mac"] not in str(snapshot)
    assert "Discovery from the device remains unverified" in snapshot["message"]
    assert source["mac"] not in str(snapshot) and destination["mac"] not in str(
        snapshot
    )
    assert set(args.args for args in assignment.await_args_list) == {
        (source["mac"],),
        (destination["mac"],),
    }


@pytest.mark.asyncio
async def test_camera_assignments_are_deduplicated_and_keep_no_identifiers(
    inventory, monkeypatch
):
    monkeypatch.setattr(config, "_resolve_camera_mode", lambda: "preview")
    camera = SimpleNamespace(
        device_mac="00:11:22:33:44:55", is_active=True, camera_target=True
    )
    inventory.return_value = [
        camera,
        camera,
        SimpleNamespace(
            device_mac="00:11:22:33:44:66", is_active=False, camera_target=True
        ),
    ]

    snapshot = await cameras_snapshot("en")

    assert snapshot.details["assigned_devices"] == {
        "camera_target": 1,
        "camera_recorder": 0,
    }
    assert "00:11:22" not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    ("probe_ip", "timestamp", "verified", "expected"),
    [
        ("192.0.2.9", "2024-01-01T10:00:00+00:00", True, "matched_current_lease"),
        ("192.0.2.10", "2024-01-01T10:00:00+00:00", True, "unverified"),
        ("192.0.2.9", None, True, "unverified"),
        ("192.0.2.9", "2200-01-01T10:00:00+00:00", True, "unverified"),
        ("192.0.2.9", "2024-01-01T10:00:00+00:00", "false", "unverified"),
    ],
)
async def test_named_camera_uses_dated_probe_for_current_lease_without_opening_preview(
    monkeypatch, probe_ip, timestamp, verified, expected
):
    from api.infrastructure.system import privileged
    from api.network.cameras import preview, store

    mac = "02:00:00:00:00:09"
    monkeypatch.setattr(config, "_resolve_camera_mode", lambda: "preview")
    assignment = AsyncMock(
        return_value=(
            "media",
            SimpleNamespace(camera_target=True, camera_recorder=False),
        )
    )
    monkeypatch.setattr(
        zone_manager,
        "_device_svc",
        SimpleNamespace(find_active_device_by_mac=assignment),
    )
    data = {
        "camera": {"mac": mac, "ip": probe_ip},
        "capabilities": {
            "probed_at": timestamp,
            "snapshot_verified": verified,
            "snapshot_uri": "http://private-user:private-password@192.0.2.9/status",
            "serial": "private-serial",
        },
    }
    read = AsyncMock(return_value=[data])
    monkeypatch.setattr(store, "db", SimpleNamespace(mget_primary=read))
    monkeypatch.setattr(
        privileged,
        "priv_read_async",
        AsyncMock(return_value=f"0 {mac} 192.0.2.9 camera *".encode()),
    )
    active_ops = {
        "note_viewer": AsyncMock(),
        "ensure_pollers": AsyncMock(),
        "open_live": AsyncMock(),
    }
    monkeypatch.setattr(
        preview,
        "camera_preview_service",
        SimpleNamespace(
            frame=lambda _: SimpleNamespace(age_sec=lambda: 14.5), **active_ops
        ),
    )

    result = await describe_camera("Entrance", mac, "en")

    assert result["success"]
    assert result["data"]["probe_status"] == expected
    assert result["data"].get("grid_source") == (
        "snapshot" if expected == "matched_current_lease" else None
    )
    assert result["data"]["cached_frame_age_seconds"] == 14
    assert "private" not in repr(result) and "192.0.2." not in repr(result)
    assignment.assert_awaited_once_with(mac)
    read.assert_awaited_once_with([f"{store.CAMERA_RECORD_PREFIX}{mac}"])
    for action in active_ops.values():
        action.assert_not_called()


async def test_named_camera_distinguishes_recorder_from_missing_assignment(monkeypatch):
    from api.network.cameras import store

    mac = "02:00:00:00:00:09"
    assignment = AsyncMock(
        side_effect=[
            ("media", SimpleNamespace(camera_target=False, camera_recorder=True)),
            ("", None),
        ]
    )
    monkeypatch.setattr(
        zone_manager,
        "_device_svc",
        SimpleNamespace(find_active_device_by_mac=assignment),
    )
    read = AsyncMock()
    monkeypatch.setattr(store, "read_saved_probe", read)
    recorder = await describe_camera("Recorder", mac, "en")
    missing = await describe_camera("Camera", mac, "en")

    assert recorder["success"] and "assigned as a recorder" in recorder["message"]
    assert not missing["success"] and "could not confirm" in missing["message"]
    read.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["privacy", "audit"])
async def test_print_counter_is_limited_to_audit_proxy(inventory, monkeypatch, mode):
    monkeypatch.setattr(config, "_resolve_print_mode", lambda: mode)
    counter = AsyncMock(return_value=2)
    monkeypatch.setattr(ipp_proxy, "in_flight_count", counter)
    socket = AsyncMock(
        return_value=("Listening", {"tcp_listener": {"state": "listening"}})
    )
    monkeypatch.setattr(peripheral_status, "_print_proxy_socket", socket)
    inventory.side_effect = RuntimeError("private error")

    snapshot = await printing_snapshot("en")

    assert snapshot.details["mode"] == mode
    assert snapshot.details["audit_intake_ready"] is False
    assert "assigned_devices" not in snapshot.details
    assert "private error" not in snapshot.model_dump_json()
    if mode == "audit":
        assert "verified device identity" in snapshot.message
        assert snapshot.details["in_flight_proxy_jobs"] == 2
        assert snapshot.details["tcp_listener"] == {"state": "listening"}
        counter.assert_awaited_once()
        socket.assert_awaited_once_with(True)
    else:
        assert "in_flight_proxy_jobs" not in snapshot.details
        counter.assert_not_awaited()
        socket.assert_not_awaited()


@pytest.mark.parametrize("partial", [False, True])
async def test_named_printer_uses_bounded_projected_job_records(monkeypatch, partial):
    from api.infrastructure.system import privileged

    mac = "02:00:00:00:00:09"
    monkeypatch.setattr(config, "_resolve_print_mode", lambda: "audit")
    assignment = AsyncMock(
        return_value=(
            "media",
            SimpleNamespace(printer_target=True, printer_consumer=False),
        )
    )
    monkeypatch.setattr(
        zone_manager,
        "_device_svc",
        SimpleNamespace(find_active_device_by_mac=assignment),
    )
    monkeypatch.setattr(
        privileged,
        "priv_read_async",
        AsyncMock(return_value=f"0 {mac} 192.0.2.9 printer *".encode()),
    )
    ids = [b"private-old", b"private-other", b"private-expired", b"private-newest"]
    stamp = "2024-01-03T10:00:00+00:00"
    rows = [
        [mac, "2024-01-01T10:00:00+00:00", "failed", None],
        ["02:00:00:00:00:10", "2024-01-04T10:00:00+00:00", "received", None],
        [mac, "2024-01-04T10:00:00+00:00", "failed", "2024-01-05T10:00:00+00:00"],
        [mac.encode(), stamp.encode(), b"completed", None],
    ]
    if partial:
        monkeypatch.setattr(job_status, "JOB_STATUS_LOOKUP_LIMIT", len(ids))
    batch = SimpleNamespace(hmget=MagicMock(), execute=AsyncMock(return_value=rows))
    pipeline = MagicMock()
    pipeline.return_value.__aenter__.return_value = batch
    scan = AsyncMock(
        return_value=(123, ids + [b"beyond-limit"]) if partial else (0, ids)
    )
    client = SimpleNamespace(sscan=scan, pipeline=pipeline)
    monkeypatch.setattr(
        "api.core.database.get_db",
        lambda: SimpleNamespace(
            use_redis=True, redis_backend=SimpleNamespace(client=client)
        ),
    )

    result = await describe_printer("Office", mac, "en")

    assert result["success"]
    assert result["data"]["current_ipv4_lease_confirmed"] is True
    assert result["data"]["job_observation_complete"] is not partial
    assert result["data"]["latest_observed_job"] == {
        "created_at": stamp,
        "state": "completed",
    }
    assert ("reading was partial" in result["message"]) is partial
    assert "proxy received HTTP 2xx" in result["message"]
    assert "physical printing remain unverified" in result["message"]
    assert all(value not in repr(result) for value in (mac, "private-", "192.0.2."))
    assignment.assert_awaited_once_with(mac)
    scan.assert_awaited_once()
    assert batch.hmget.call_args_list == [
        call(
            f"printing:job:{job_id.decode()}",
            ("printer_mac", "created_at", "state", "ttl_expires_at"),
        )
        for job_id in ids
    ]


async def test_named_printer_skips_job_history_in_privacy_mode(monkeypatch):
    from api.infrastructure.system import privileged

    monkeypatch.setattr(config, "_resolve_print_mode", lambda: "privacy")
    assignment = ("media", SimpleNamespace(printer_target=True, printer_consumer=False))
    monkeypatch.setattr(
        zone_manager,
        "_device_svc",
        SimpleNamespace(find_active_device_by_mac=AsyncMock(return_value=assignment)),
    )
    monkeypatch.setattr(privileged, "priv_read_async", AsyncMock(return_value=b""))
    reader = AsyncMock()
    monkeypatch.setattr(job_status, "read_latest_printer_job", reader)

    result = await describe_printer("Office", "02:00:00:00:00:09", "pl")

    assert result["success"]
    assert result["data"]["mode"] == "privacy"
    assert result["data"]["current_ipv4_lease_confirmed"] is False
    assert "job_observation_complete" not in result["data"]
    reader.assert_not_awaited()
