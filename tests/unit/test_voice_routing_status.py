import json
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import device_routing, routing_status
from api.admin.voice.assistant_models import RouteLookupSelectors
from api.admin.voice.device_network_state import DnsLeaseEvidence
from api.admin.voice.intent import quick_read_request, simple_read_request
from api.admin.voice.status_reads import read_status
from api.infrastructure.system import subprocess_manager
from api.network import wan_sqm
from api.network.connection_rule_scope import IPv6Neighbor
from api.network.routing import frr_manager


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        (
            "Trasa z Laptop do 203.0.113.27 z oznaczeniem 0x20 TCP 443",
            (32, "tcp", None, 443),
        ),
        (
            "Route from Laptop to 2001:db8:2::27 with mark 32 UDP 53 source port 50000",
            (32, "udp", 50000, 53),
        ),
        ("Route from Laptop to 203.0.113.27 with mark 0", (0, None, None, None)),
        ("Route from Laptop to 203.0.113.27 TCP dport 443", (None, "tcp", None, 443)),
        ("Route from Laptop to 203.0.113.27 with mark 4294967296", None),
        ("Route from Laptop to 203.0.113.27 TCP 65536", None),
        ("Route from Laptop to 203.0.113.27 with mark 0x20/0xff", None),
    ],
)
def test_device_route_selectors_intent(prompt, expected):
    command = quick_read_request(prompt, "admin")
    if expected is None:
        assert command is None
    else:
        assert command is not None and command.device_view == "route_preview"
        assert command.target == "Laptop"
        selectors = command.route_selectors
        assert selectors is not None
        assert (
            selectors.mark,
            selectors.protocol,
            selectors.source_port,
            selectors.destination_port,
        ) == expected


@pytest.mark.parametrize(
    ("family", "reported_mark", "valid"),
    [(4, 32, True), (4, 16, False), (6, None, True)],
)
async def test_kernel_route_applies_requested_selectors_and_checks_echo(
    monkeypatch, family, reported_mark, valid
):
    source = ip_address("192.0.2.9" if family == 4 else "2001:db8:1::9")
    destination = ip_address("203.0.113.27" if family == 4 else "2001:db8:2::27")
    row = {
        "type": "unicast",
        "dst": str(destination),
        "from": str(source),
        "iif": "br-test",
        "dev": "wan",
        "table": "101",
    }
    if reported_mark is not None:
        row["mark"] = reported_mark
    command = AsyncMock(return_value=(0, json.dumps([row]).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    route = await routing_status.read_kernel_route(
        destination,
        ingress=(source, "br-test"),
        selectors=RouteLookupSelectors(
            mark=32, protocol="tcp", source_port=50000, destination_port=443
        ),
    )

    assert (route is not None) is valid
    if route is not None:
        assert (
            route["routing_table"] == "101" and route["ingress_interface"] == "br-test"
        )
    command.assert_awaited_once_with(
        [
            "ip",
            "-j",
            "-details",
            f"-{family}",
            "route",
            "get",
            str(destination),
            "from",
            str(source),
            "iif",
            "br-test",
            "mark",
            "32",
            "ipproto",
            "tcp",
            "sport",
            "50000",
            "dport",
            "443",
        ],
        timeout=0.8,
        quiet_timeout=True,
    )


@pytest.mark.parametrize(
    ("lease", "bridge", "source_zone", "reply_from", "expected"),
    [
        ("192.0.2.9", "br-test", "trusted", "192.0.2.9", True),
        ("192.0.2.9", "br-test", "trusted", "192.0.2.10", False),
        ("192.0.2.9", "br-other", "trusted", None, False),
        ("192.0.2.9", "br-test", "other", None, False),
        (None, "br-test", "trusted", None, False),
    ],
)
async def test_named_device_route_requires_a_matching_lease_zone_and_ingress(
    monkeypatch, lease, bridge, source_zone, reply_from, expected
):
    from api.network.zones import bridge_zone, manager

    mac = "02:00:00:00:00:09"
    monkeypatch.setattr(
        device_routing,
        "dns_lease_evidence",
        AsyncMock(
            return_value=DnsLeaseEvidence(lease, 1, "confirmed") if lease else None
        ),
    )
    monkeypatch.setattr(bridge_zone, "lease_interface", AsyncMock(return_value=bridge))
    monkeypatch.setattr(
        manager,
        "zone_manager",
        SimpleNamespace(
            device_service=SimpleNamespace(
                find_active_device_by_mac=AsyncMock(return_value=("trusted", object()))
            ),
            zones={"trusted": SimpleNamespace(bridge_name="br-test")},
            get_zone_for_ip=AsyncMock(return_value=source_zone),
        ),
    )
    route = {
        "type": "unicast",
        "dst": "203.0.113.1",
        "from": reply_from,
        "iif": "br-test",
        "dev": "wan",
        "gateway": "198.51.100.1",
        "table": "120",
    }
    command = AsyncMock(return_value=(0, json.dumps([route]).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await device_routing.device_route_preview(
        "Laptop", mac, "203.0.113.1", "en"
    )

    assert answer["success"] is expected
    if reply_from is not None:
        command.assert_awaited_once_with(
            [
                "ip",
                "-j",
                "-details",
                "-4",
                "route",
                "get",
                "203.0.113.1",
                "from",
                "192.0.2.9",
                "iif",
                "br-test",
            ],
            timeout=0.8,
            quiet_timeout=True,
        )
    else:
        command.assert_not_awaited()
    if expected:
        assert answer["data"] == {
            "destination": "203.0.113.1",
            "route_type": "unicast",
            "source_address": "192.0.2.9",
            "ingress_interface": "br-test",
            "egress_interface": "wan",
            "routing_table": "120",
            "gateway": "198.51.100.1",
        }
        assert (
            "Firewall rules and connectivity require a separate check"
            in answer["message"]
        )
    else:
        assert not answer["data"]


@pytest.mark.parametrize("target", ["fe80::3", "203.0.113.1;show", None])
async def test_named_device_route_requires_a_forwardable_destination_literal(
    monkeypatch, target
):
    evidence = AsyncMock()
    monkeypatch.setattr(device_routing, "dns_lease_evidence", evidence)

    answer = await device_routing.device_route_preview(
        "Laptop", "02:00:00:00:00:09", target, "pl"
    )

    assert not answer["success"]
    assert "docelowy adres IPv4" in answer["message"]
    evidence.assert_not_awaited()


@pytest.mark.parametrize(
    ("addresses", "requested", "selected"),
    [
        (["2001:db8:20::9"], None, "2001:db8:20::9"),
        (["2001:db8:20::9", "2001:db8:20::a"], None, None),
        (["2001:db8:20::9", "2001:db8:20::a"], "2001:0db8:20::a", "2001:db8:20::a"),
        (["2001:db8:20::9"], "2001:db8:20::f", None),
        ([], None, None),
    ],
)
async def test_named_ipv6_route_resolves_a_unique_source_on_the_active_bridge(
    monkeypatch, addresses, requested, selected
):
    from api.network.zones import manager

    mac = "02:00:00:00:00:09"
    other = "02:00:00:00:00:0f"
    bridge = "br-test"
    entries = [
        *(IPv6Neighbor(mac, address, bridge, "REACHABLE") for address in addresses),
        IPv6Neighbor(mac, "fe80::a", bridge, "STALE"),
        IPv6Neighbor(mac, "2001:db8:40::1", bridge, "STALE"),
        IPv6Neighbor(mac, "2001:db8:20::b", "br-other", "STALE"),
        IPv6Neighbor(mac, "2001:db8:20::c", bridge, "STALE"),
        IPv6Neighbor(other, "2001:db8:20::c", bridge, "REACHABLE"),
    ]
    monkeypatch.setattr(
        device_routing, "read_ipv6_neighbor_entries", AsyncMock(return_value=entries)
    )
    monkeypatch.setattr(
        manager,
        "zone_manager",
        SimpleNamespace(
            device_service=SimpleNamespace(
                find_active_device_by_mac=AsyncMock(return_value=("trusted", object()))
            ),
            zones={
                "trusted": SimpleNamespace(
                    bridge_name=bridge,
                    ipv6_prefixes=["2001:db8:20::/64"],
                    ipv6_shared=True,
                )
            },
        ),
    )
    route = {
        "type": "unicast",
        "dst": "2001:db8:30::1",
        "from": selected,
        "iif": bridge,
        "dev": "wan",
        "gateway": "fe80::1",
        "table": "120",
    }
    command = AsyncMock(return_value=(0, json.dumps([route]).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await device_routing.device_route_preview(
        "Laptop", mac, "2001:db8:30::1", "en", source_ip=requested
    )

    assert answer["success"] == (selected is not None)
    if selected is not None:
        assert answer["data"]["source_address"] == selected
        assert answer["data"]["egress_interface"] == "wan"
        command.assert_awaited_once_with(
            [
                "ip",
                "-j",
                "-details",
                "-6",
                "route",
                "get",
                "2001:db8:30::1",
                "from",
                selected,
                "iif",
                bridge,
            ],
            timeout=0.8,
            quiet_timeout=True,
        )
    else:
        command.assert_not_awaited()
    if len(addresses) > 1 and requested is None:
        assert all(address in answer["message"] for address in addresses)
    assert all(
        f"2001:db8:20::{suffix}" not in answer["message"] for suffix in ("b", "c")
    )


@pytest.mark.parametrize(
    ("target", "destination", "family", "row", "expected"),
    [
        (
            "192.0.2.3",
            "192.0.2.3",
            "-4",
            {
                "type": "unicast",
                "dst": "192.0.2.3",
                "dev": "wan.4",
                "table": "main",
                "prefsrc": "192.0.2.9",
                "via": {"family": "inet6", "host": "fe80::1"},
                "uid": 1000,
            },
            {
                "route_type": "unicast",
                "egress_interface": "wan.4",
                "routing_table": "main",
                "source_address": "192.0.2.9",
                "gateway": "fe80::1",
            },
        ),
        (
            "2001:0DB8:0::2",
            "2001:db8::2",
            "-6",
            {
                "type": "unicast",
                "dst": "2001:db8::2",
                "dev": "ppp0",
                "gateway": "fe80::1",
                "table": "120",
                "prefsrc": "2001:db8::1",
            },
            {
                "route_type": "unicast",
                "egress_interface": "ppp0",
                "routing_table": "120",
                "source_address": "2001:db8::1",
                "gateway": "fe80::1",
            },
        ),
        (
            "127.0.0.1",
            "127.0.0.1",
            "-4",
            {"type": "local", "dst": "127.0.0.1", "dev": "lo", "table": "local"},
            {"route_type": "local", "egress_interface": "lo", "routing_table": "local"},
        ),
        (
            "192.0.2.3",
            "192.0.2.3",
            "-4",
            {"type": "prohibit", "dst": "192.0.2.3", "table": "100"},
            {"route_type": "prohibit", "routing_table": "100"},
        ),
    ],
)
async def test_destination_route_reads_single_exact_kernel_decision(
    monkeypatch, target, destination, family, row, expected
):
    command = AsyncMock(return_value=(0, json.dumps([row]).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await read_status("get_destination_route", "en", target=target)

    assert answer.success
    assert answer.details == {"destination": destination, **expected}
    assert "traffic from the router" in answer.message
    command.assert_awaited_once_with(
        ["ip", "-j", "-details", family, "route", "get", destination],
        timeout=0.8,
        quiet_timeout=True,
    )


@pytest.mark.parametrize(
    ("code", "stdout"),
    [
        (2, b""),
        (0, b"[]"),
        (0, b'[{"dst":"192.0.2.33","dev":"lan","type":"unicast"}]'),
        (0, b'[{"dst":"192.0.2.3","dev":"unsafe name","type":"unicast"}]'),
    ],
)
async def test_destination_route_does_not_infer_a_route_from_failed_evidence(
    monkeypatch, code, stdout
):
    command = AsyncMock(return_value=(code, stdout, b"private netlink error"))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await read_status("get_destination_route", "pl", target="192.0.2.3")

    assert not answer.success
    assert "nie zwróciło czytelnej trasy" in answer.message
    assert "private" not in answer.model_dump_json()


@pytest.mark.parametrize(
    "target", [None, "example.net", "192.0.2.0/24", "192.0.2.3;show", "fe80::1%eth0"]
)
async def test_destination_route_rejects_nonliteral_input_before_running_ip(
    monkeypatch, target
):
    command = AsyncMock()
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await read_status("get_destination_route", "pl", target=target)

    assert not answer.success
    assert "Podaj jeden docelowy adres" in answer.message
    command.assert_not_awaited()


@pytest.mark.parametrize(
    ("interface", "rows", "expected"),
    [
        (
            "wanv10",
            [
                {
                    "dst": "default",
                    "dev": "wanv10",
                    "gateway": "192.0.2.1",
                    "metric": 200,
                },
                {"dst": "default", "type": "prohibit", "metric": 1},
                {
                    "dst": "default",
                    "metric": 100,
                    "nhid": 15,
                    "nexthops": [
                        {"dev": "wanv10", "gateway": "192.0.2.2"},
                        {"dev": "wanv10", "gateway": "192.0.2.3"},
                        {"dev": "other", "gateway": "192.0.2.4"},
                    ],
                },
            ],
            (True, ["192.0.2.2", "192.0.2.3"], False, False),
        ),
        ("ppp0", [{"dst": "default", "dev": "ppp0"}], (True, [], True, False)),
        ("wanv10", [], (False, [], False, False)),
        (None, [], None),
    ],
)
async def test_wan_gateway_uses_preferred_routes_on_the_current_interface(
    monkeypatch, interface, rows, expected
):
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: interface
    )
    command = AsyncMock(return_value=(0, json.dumps(rows).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    result = await read_status("get_wan_ipv4_gateway", "en")

    assert result.success and result.details["wan_interface"] == interface
    if expected is None:
        command.assert_not_awaited()
    else:
        assert (
            tuple(
                result.details[key]
                for key in (
                    "route_present",
                    "ipv4_gateways",
                    "direct_route",
                    "unresolved_next_hop",
                )
            )
            == expected
        )
        command.assert_awaited_once_with(
            ["ip", "-j", "-4", "route", "show", "table", "main", "default"],
            timeout=0.8,
            quiet_timeout=True,
        )
    assert "192.0.2.4" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("routes", "objects", "expected"),
    [
        (
            [{"dst": "default", "metric": 10, "nhid": 30}],
            [
                {
                    "id": 30,
                    "group": [{"id": 10}, {"id": 11}, {"id": 12}],
                    "type": "resilient",
                },
                {"id": 10, "dev": "wanv10", "gateway": "192.0.2.3"},
                {"id": 11, "dev": "wanv10", "gateway": "192.0.2.1"},
                {"id": 12, "dev": "other", "gateway": "192.0.2.4"},
            ],
            (True, 10, ["192.0.2.1", "192.0.2.3"], [], False),
        ),
        (
            [
                {"dst": "default", "nhid": 10},
                {"dst": "default", "nhid": 11, "metric": 20},
            ],
            [
                {"id": 10, "dev": "other", "gateway": "192.0.2.4"},
                {"id": 11, "dev": "wanv10", "gateway": "fe80::1"},
            ],
            (True, 20, [], ["fe80::1"], False),
        ),
        (
            [
                {"dst": "default", "nhid": 10},
                {"dst": "default", "nhid": 11, "metric": 20},
            ],
            [{"id": 10, "blackhole": None}, {"id": 11, "dev": "other"}],
            (False, None, [], [], False),
        ),
        (
            [{"dst": "default", "nhid": 10}],
            None,
            (None, None, [], [], True),
        ),
        (
            [{"dst": "default", "nhid": 30, "metric": 10}],
            [
                {"id": 30, "group": [{"id": 10}, {"id": 30}]},
                {"id": 10, "dev": "wanv10", "gateway": "192.0.2.1"},
            ],
            (True, 10, ["192.0.2.1"], [], True),
        ),
        (
            [
                {"dst": "default", "nhid": 10, "metric": 10},
                {
                    "dst": "default",
                    "dev": "wanv10",
                    "gateway": "192.0.2.1",
                    "metric": 20,
                },
            ],
            [],
            (True, 20, ["192.0.2.1"], [], True),
        ),
        (
            [
                {"dst": "default", "nhid": 10, "metric": 20},
                {
                    "dst": "default",
                    "dev": "wanv10",
                    "gateway": "192.0.2.1",
                    "metric": 10,
                },
            ],
            [],
            (True, 10, ["192.0.2.1"], [], False),
        ),
    ],
)
async def test_wan_gateway_resolves_nexthop_objects_with_partial_evidence(
    monkeypatch, routes, objects, expected
):
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "wanv10"
    )
    commands = []

    async def command(argv, **kwargs):
        assert kwargs == {"timeout": 0.8, "quiet_timeout": True}
        commands.append(argv)
        if argv == ["ip", "-j", "nexthop", "show"]:
            if objects is None:
                return 1, b"", b"private netlink error"
            return 0, json.dumps(objects).encode(), b""
        return 0, json.dumps(routes).encode(), b""

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    result = await read_status("get_wan_ipv4_gateway", "en")

    assert commands == [
        ["ip", "-j", "-4", "route", "show", "table", "main", "default"],
        ["ip", "-j", "nexthop", "show"],
    ]
    assert result.success
    assert (
        result.details["route_present"],
        result.details["route_metric"],
        result.details["ipv4_gateways"],
        result.details["ipv6_gateways"],
        result.details["unresolved_next_hop"],
    ) == expected
    assert not result.details["direct_route"]
    assert "private" not in result.model_dump_json()
    assert "192.0.2.4" not in result.model_dump_json()
    if result.details["route_present"] is None:
        assert "could not be confirmed" in result.message
    if result.details["ipv6_gateways"]:
        assert "IPv6 next hop" in result.message


@pytest.mark.parametrize("general_default", [True, False])
async def test_ipv6_wan_gateway_uses_only_general_main_table_routes(
    monkeypatch, general_default
):
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "ppp0"
    )
    routes = [
        {
            "dst": "default",
            "from": "2001:db8:20::/64",
            "gateway": "fe80::3",
            "dev": "ppp0",
            "metric": 10,
        },
        {"dst": "default", "gateway": "fe80::4", "dev": "other", "metric": 30},
    ]
    if general_default:
        routes.extend(
            [
                {
                    "dst": "::/0",
                    "gateway": "fe80::1",
                    "dev": "ppp0",
                    "metric": 40,
                    "protocol": "ra",
                },
                {
                    "dst": "default",
                    "from": "::/0",
                    "gateway": "fe80::2",
                    "dev": "ppp0",
                    "metric": 40,
                },
            ]
        )
    command = AsyncMock(return_value=(0, json.dumps(routes).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await read_status("get_wan_ipv6_gateway", "pl")

    assert answer.success and answer.action == "get_wan_ipv6_gateway"
    assert answer.details["wan_interface"] == "ppp0"
    assert answer.details["route_present"] is general_default
    assert answer.details["ipv6_gateways"] == (
        ["fe80::1", "fe80::2"] if general_default else []
    )
    assert answer.details["route_metric"] == (40 if general_default else None)
    assert "fe80::3" not in answer.model_dump_json()
    assert "fe80::4" not in answer.model_dump_json()
    if general_default:
        assert "Brama IPv6" in answer.message and "ppp0" in answer.message
    else:
        assert "brak ogólnej trasy domyślnej IPv6" in answer.message
    command.assert_awaited_once_with(
        ["ip", "-j", "-6", "route", "show", "table", "main", "default"],
        timeout=0.8,
        quiet_timeout=True,
    )


async def test_failed_ipv6_gateway_read_stays_unavailable(monkeypatch):
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "ppp0"
    )
    command = AsyncMock(return_value=(2, b"", b"private netlink error"))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await read_status("get_wan_ipv6_gateway", "en")

    assert not answer.success
    assert "IPv6 WAN gateway reading is unavailable" in answer.message
    assert not answer.details
    assert command.await_count == 1


async def test_policy_routing_counts_kernel_records_without_exposing_selectors(
    monkeypatch,
):
    async def command(argv, **kwargs):
        assert kwargs == {"timeout": 0.8, "quiet_timeout": True}
        match argv:
            case ["ip", "-j", "-4", "rule", "show"]:
                result = [{"src": "private subnet"}, {"table": "main"}]
            case ["ip", "-j", "-6", "rule", "show"]:
                return 1, b"", b"private error"
            case ["ip", "-j", "-4", "route", "show", "table", "all"]:
                result = [
                    {"nexthops": [{"gateway": "192.0.2.1"}, {"gateway": "192.0.2.2"}]},
                    {"type": "prohibit", "dst": "default"},
                    {"type": "prohibit", "dst": "203.0.113.0/24"},
                ]
            case _:
                pytest.fail(f"Unexpected command {argv}")
        return 0, json.dumps(result).encode(), b""

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)
    result = await read_status("get_policy_routing_status", "en")
    assert result.success and result.details == {
        "ipv4_policy_rules": 2,
        "ipv6_policy_rules": None,
        "ipv4_inline_multipath_routes": 1,
        "ipv4_prohibit_defaults": 1,
    }
    assert "private" not in result.model_dump_json()
    assert "192.0.2." not in result.model_dump_json()


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Pokaż regułę routingu IPv4 o priorytecie 201", "4:201"),
        ("Show IPv6 routing rules at priority 201", "6:201"),
        ("Sprawdź reguły routingu o priorytecie 0", "0"),
        ("List policy rules with priority 32766", "32766"),
    ],
)
def test_policy_rule_priority_intent(prompt, target):
    command = quick_read_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == ("get_policy_rule", target)


async def test_policy_rule_keeps_duplicate_priorities_and_full_selectors(monkeypatch):
    rows = [
        {
            "priority": 201,
            "src": "192.0.2.0",
            "srclen": 24,
            "dst": "203.0.113.0",
            "dstlen": 24,
            "fwmark": "0x20",
            "fwmask": "0xff",
            "iif": "lan0",
            "ipproto": "tcp",
            "sport_start": 50000,
            "sport_end": 50010,
            "dport": 443,
            "dport_mask": "0xffff",
            "table": "101",
            "protocol": "unspec",
            "not": None,
            "new_selector": "private value",
        },
        {
            "priority": 201,
            "src": "all",
            "dst": "198.51.100.0",
            "dstlen": 24,
            "table": "202",
        },
        {"priority": 201, "src": "all", "goto": 20200, "unresolved": None},
    ]
    command = AsyncMock(return_value=(0, json.dumps(rows).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    answer = await read_status("get_policy_rule", "en", target="4:201")

    assert answer.success
    assert answer.details["priority"] == 201
    rule, alternate, jump = answer.details["families"]["ipv4"]
    assert rule["src"] == "192.0.2.0/24" and rule["dst"] == "203.0.113.0/24"
    assert rule["not"] is True and rule["ipproto"] == "tcp"
    assert rule["sport_start"] == 50000 and rule["sport_end"] == 50010
    assert rule["additional_fields"] == ["new_selector"]
    assert alternate["table"] == "202" and jump["goto"] == 20200 and jump["unresolved"]
    assert "0x20/0xff" in answer.message and "50000–50010" in answer.message
    assert (
        "inverted match" in answer.message
        and "private value" not in answer.model_dump_json()
    )
    command.assert_awaited_once_with(
        ["ip", "-j", "-details", "-4", "rule", "show", "pref", "201"],
        timeout=0.8,
        quiet_timeout=True,
    )


@pytest.mark.parametrize(
    "broken", ["command", "different_priority", "different_family"]
)
async def test_policy_rule_distinguishes_empty_family_from_unavailable_read(
    monkeypatch, broken
):
    async def command(argv, **kwargs):
        assert argv[-1] == "0"
        if "-4" in argv:
            return 0, b"[]", b""
        if broken == "command":
            return 1, b"", b"private netlink"
        if broken == "different_priority":
            return 0, b'[{"priority":1,"src":"all","table":"local"}]', b""
        return 0, b'[{"priority":0,"src":"192.0.2.0","srclen":24,"table":"local"}]', b""

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)
    answer = await read_status("get_policy_rule", "pl", target="0")
    assert answer.success
    assert answer.details == {"priority": 0, "families": {"ipv4": [], "ipv6": None}}
    assert "brak reguł" in answer.message and "niedostępny" in answer.message
    assert "private" not in answer.model_dump_json()


@pytest.mark.parametrize(
    "target", [None, "ipv4", "-1", "5:201", "4294967296", "4:201;whoami"]
)
async def test_policy_rule_rejects_malformed_priorities_before_kernel_read(
    monkeypatch, target
):
    command = AsyncMock()
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)
    answer = await read_status("get_policy_rule", "pl", target=target)
    assert not answer.success and "priorytet" in answer.message
    command.assert_not_awaited()


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ([{"kind": "cake", "root": True}], "cake"),
        ([{"kind": "fq_codel", "root": True}], "other"),
        (
            [
                {"kind": "htb", "handle": "1:", "root": True},
                {"kind": "fq_codel", "parent": "1:10"},
            ],
            "htb_fq_codel",
        ),
        (
            [
                {"kind": "htb", "handle": "1:", "root": True},
                {"kind": "fq_codel", "parent": "2:10"},
            ],
            "other",
        ),
    ],
)
async def test_wan_sqm_keeps_saved_settings_separate_from_kernel_queue(
    monkeypatch, rows, expected
):
    config = wan_sqm.WanSqmConfig(enabled=True, interface="old-wan", upload_kbps=1400)
    storage = AsyncMock(return_value=[json.dumps(config.to_dict())])
    monkeypatch.setattr(wan_sqm, "db", SimpleNamespace(mget_confirmed_records=storage))
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "wanv10"
    )
    command = AsyncMock(return_value=(0, json.dumps(rows).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    result = await read_status("get_wan_sqm_status", "en")

    assert result.success and result.details["observed_wan_queue"] == expected
    assert result.details["configured_interface"] == "old-wan"
    assert result.details["observed_download_queue"] == "no_redirect"
    assert result.details["configured_upload_kbps"] == 1400
    assert "1400 kbit/s" in result.message
    command.assert_awaited_once_with(
        ["tc", "-j", "qdisc", "show", "dev", "wanv10"], timeout=0.8, quiet_timeout=True
    )
    storage.assert_awaited_once_with(["routing:wan_sqm_config"])


@pytest.mark.parametrize(
    ("scenario", "state", "rate", "mode", "calls"),
    [
        ("cake", "cake", 10_000_000, "fixed", 4),
        ("autorate", "cake", 10_000_000, "autorate", 4),
        ("unlimited", "cake", None, "unlimited", 4),
        ("mirror", "no_redirect", None, None, 2),
        ("other_ifb", "no_redirect", None, None, 2),
        ("ifb_down", "ifb_unavailable", None, None, 3),
        ("ifb_absent", "ifb_unavailable", None, None, 3),
        ("egress_cake", "no_cake", None, None, 4),
        ("missing_options", None, None, None, 4),
        ("filter_failed", None, None, None, 2),
    ],
)
async def test_wan_sqm_download_requires_redirect_and_ingress_queue(
    monkeypatch, scenario, state, rate, mode, calls
):
    config = wan_sqm.WanSqmConfig(
        enabled=True, interface="old-wan", upload_kbps=1400, download_kbps=2000
    )
    storage = AsyncMock(return_value=[json.dumps(config.to_dict())])
    monkeypatch.setattr(wan_sqm, "db", SimpleNamespace(mget_confirmed_records=storage))
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "wanv10"
    )
    action = {
        "kind": "mirred",
        "direction": "egress",
        "mirred_action": "mirror" if scenario == "mirror" else "redirect",
        "to_dev": "other-ifb" if scenario == "other_ifb" else "ifb-wan",
    }
    base = {"kind": "matchall", "protocol": "all", "chain": 0}
    options = {
        "ingress": scenario != "egress_cake",
        "bandwidth": "unlimited" if scenario == "unlimited" else 1_250_000,
    }
    if scenario == "autorate":
        options["autorate"] = "autorate-ingress"
    rows = {
        ("tc", "-j", "qdisc", "show", "dev", "wanv10"): [
            {"kind": "fq_codel", "root": True},
            {"kind": "ingress", "handle": "ffff:"},
        ],
        ("tc", "-j", "filter", "show", "dev", "wanv10", "ingress"): [
            base,
            {**base, "options": {"actions": [action]}},
        ],
        ("ip", "-j", "link", "show", "type", "ifb"): (
            []
            if scenario == "ifb_absent"
            else [
                {"ifname": "ifb-wan", "flags": [] if scenario == "ifb_down" else ["UP"]}
            ]
        ),
        ("tc", "-j", "qdisc", "show", "dev", "ifb-wan"): [
            {
                "kind": "cake",
                "root": True,
                "options": {} if scenario == "missing_options" else options,
            }
        ],
    }

    async def read(command, **kwargs):
        argv = tuple(command)
        if argv[2] == "filter" and scenario == "filter_failed":
            return 1, b"", b"private details"
        return 0, json.dumps(rows[argv]).encode(), b""

    command = AsyncMock(side_effect=read)
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    result = await read_status("get_wan_sqm_status", "en")

    assert result.success
    assert result.details["observed_wan_queue"] == "other"
    assert result.details["observed_download_queue"] == state
    assert result.details["observed_download_base_rate_bps"] == rate
    assert result.details["observed_download_rate_mode"] == mode
    assert result.details["configured_download_kbps"] == 2000
    assert command.await_count == calls
    assert "private details" not in result.model_dump_json()
    if mode == "fixed":
        assert "10000 kbit/s" in result.message
    elif mode == "autorate":
        assert (
            "automatically" in result.message and "10000 kbit/s" not in result.message
        )


async def test_wan_sqm_marks_storage_and_kernel_failures_as_unavailable(monkeypatch):
    monkeypatch.setattr(
        wan_sqm,
        "db",
        SimpleNamespace(
            mget_confirmed_records=AsyncMock(
                side_effect=OSError("private storage failure")
            ),
        ),
    )
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "eth0"
    )
    monkeypatch.setattr(
        subprocess_manager,
        "run_command_with_timeout",
        AsyncMock(return_value=(1, b"", b"private queue failure")),
    )
    result = await read_status("get_wan_sqm_status", "pl")
    assert not result.success and result.details["observed_wan_queue"] is None
    assert result.details["configured_enabled"] is None
    assert result.details["observed_download_queue"] is None
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy FRR ma trasę blackhole dla 203.0.113.0/24?",
        "Czy trasa blackhole FRR jest zainstalowana dla 203.0.113.0/24?",
        "Does FRR have a blackhole route for 203.0.113.0/24?",
    ],
)
def test_frr_blackhole_questions(prompt):
    command = quick_read_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == (
        "get_frr_blackhole",
        "203.0.113.0/24",
    )


@pytest.mark.parametrize(
    ("target", "rows", "tables", "frr_tables", "main"),
    [
        (
            "203.0.113.27/24",
            [
                {
                    "type": "6",
                    "dst": "203.0.113.0/24",
                    "table": "254",
                    "protocol": "196",
                },
                {"type": "6", "dst": "203.0.113.0/24", "table": "101", "protocol": "4"},
            ],
            [101, 254],
            [254],
            True,
        ),
        (
            "203.0.113.0/24",
            [{"type": "6", "dst": "203.0.113.0/24", "table": "101", "protocol": "196"}],
            [101],
            [101],
            False,
        ),
        (
            "203.0.113.0/24",
            [{"type": "6", "dst": "203.0.113.0/24", "table": "254", "protocol": "4"}],
            [254],
            [],
            False,
        ),
        ("203.0.113.0/24", [], [], [], False),
        (
            "203.0.113.0/24",
            [
                {
                    "type": "6",
                    "dst": "203.0.113.128/25",
                    "table": "254",
                    "protocol": "196",
                }
            ],
            None,
            None,
            None,
        ),
        (
            "203.0.113.27/32",
            [{"type": "6", "dst": "203.0.113.27", "table": "254", "protocol": "196"}],
            [254],
            [254],
            True,
        ),
    ],
)
async def test_frr_blackhole_keeps_exact_routes_and_saved_config_separate(
    monkeypatch, target, rows, tables, frr_tables, main
):
    config = frr_manager.FrrConfig(
        enabled=True, bgp_blackhole_prefixes=["203.0.113.11/24"]
    )
    storage = AsyncMock(return_value=config)
    monkeypatch.setattr(frr_manager, "read_saved_config", storage)
    command = AsyncMock(return_value=(0, json.dumps(rows).encode(), b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    result = await read_status("get_frr_blackhole", "en", target=target)

    assert result.success
    prefix = "203.0.113.27/32" if target.endswith("/32") else "203.0.113.0/24"
    assert result.details == {
        "prefix": prefix,
        "configured": not target.endswith("/32"),
        "frr_enabled": True,
        "kernel_tables": tables,
        "frr_static_tables": frr_tables,
        "frr_static_in_main": main,
    }
    command.assert_awaited_once_with(
        [
            "ip",
            "-j",
            "-details",
            "-N",
            "-4",
            "route",
            "show",
            "table",
            "all",
            "exact",
            prefix,
            "type",
            "blackhole",
        ],
        timeout=0.8,
        quiet_timeout=True,
    )
    storage.assert_awaited_once_with()


@pytest.mark.parametrize(
    "invalid",
    [None, "203.0.113.4", "203.0.113.0/23", "2001:db8::/32", "203.0.113.4/33"],
)
async def test_frr_blackhole_invalid_prefix_skips_reads(monkeypatch, invalid):
    storage = AsyncMock()
    command = AsyncMock()
    monkeypatch.setattr(frr_manager, "read_saved_config", storage)
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)
    result = await read_status("get_frr_blackhole", "pl", target=invalid)
    assert not result.success and "od /24 do /32" in result.message
    command.assert_not_awaited()
    storage.assert_not_awaited()


@pytest.mark.parametrize("installed", [True, False])
async def test_frr_reports_configured_protocols_and_openrc_state_without_peer_metadata(
    monkeypatch, installed
):
    config = frr_manager.FrrConfig(
        enabled=True,
        bgp_enabled=True,
        bgp_neighbors=[
            frr_manager.BgpNeighbor("192.0.2.3", 65002, description="private peer"),
        ],
    )
    storage = AsyncMock(return_value=[config.to_dict()])
    monkeypatch.setattr(
        frr_manager, "db", SimpleNamespace(mget_confirmed_records=storage)
    )
    monkeypatch.setattr(
        frr_manager.frr_routing_manager, "is_installed", lambda: installed
    )
    command = AsyncMock(return_value=(3, b"private service output", b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)

    result = await read_status("get_frr_status", "pl")

    assert result.success and result.details == {
        "configured_enabled": True,
        "configured_protocols": ["BGP"],
        "installed": installed,
        "openrc_state": "stopped" if installed else None,
    }
    assert "private" not in result.model_dump_json()
    assert "192.0.2.3" not in result.model_dump_json()
    if installed:
        command.assert_awaited_once_with(
            ["/sbin/rc-service", "frr", "status"], timeout=1.5
        )
    else:
        command.assert_not_awaited()
    storage.assert_awaited_once_with(["routing:frr_config"])


@pytest.mark.parametrize(
    ("prompt", "protocol", "payload", "expected"),
    [
        (
            "Ile mam sesji BGP?",
            "bgp",
            {
                "ipv4Unicast": {
                    "peers": {
                        "192.0.2.3": {"state": "Established", "peerState": "Policy"},
                        "192.0.2.4": {"state": "Idle", "desc": "private peer"},
                    }
                },
                "ipv6Unicast": {"peers": {"2001:db8::1": {"state": "Established"}}},
            },
            {"observed": 2, "established": 1},
        ),
        (
            "Pokaż sąsiadów OSPF",
            "ospf",
            {
                "neighbors": {
                    "192.0.2.3": [
                        {"nbrState": "Full/DR"},
                        {"nbrState": "2-Way/DROther"},
                    ]
                }
            },
            {"observed": 2, "full": 1},
        ),
        (
            "Is BFD running?",
            "bfd",
            [{"status": "up"}, {"status": "down"}, {"status": "init"}],
            {"observed": 3, "up": 1},
        ),
        (
            "Show OSPF neighbors",
            "ospf",
            {"neighbors": {}},
            {"observed": 0, "full": 0},
        ),
        ("Czy działa BGP?", "bgp", {}, None),
        ("Show OSPF neighbors", "ospf", {"neighbors": {"peer": [{}]}}, None),
        ("Show BFD sessions", "bfd", {"error": "private CLI error"}, None),
    ],
)
async def test_frr_peer_question_reads_only_the_requested_protocol(
    monkeypatch, prompt, protocol, payload, expected
):
    manager = frr_manager.frr_routing_manager
    monkeypatch.setattr(manager, "is_installed", lambda: True)
    command = AsyncMock(return_value=json.dumps(payload).encode())
    monkeypatch.setattr(frr_manager.privileged, "_run_async", command)

    intent = simple_read_request(prompt)
    assert intent is not None and intent.operation == "get_frr_peers"
    assert intent.target == protocol
    result = await read_status(intent.operation, "en", target=intent.target)

    command.assert_awaited_once_with("frr_status", [protocol], None, 1.5)
    assert result.success is (expected is not None)
    assert result.details == {"installed": True, "protocols": {protocol: expected}}
    assert "private" not in result.model_dump_json()
    assert "192.0.2." not in result.model_dump_json()


async def test_frr_peer_question_reports_missing_cli_without_running_commands(
    monkeypatch,
):
    monkeypatch.setattr(frr_manager.frr_routing_manager, "is_installed", lambda: False)
    command = AsyncMock()
    monkeypatch.setattr(frr_manager.privileged, "_run_async", command)

    result = await read_status("get_frr_peers", "pl")

    assert not result.success and result.details == {
        "installed": False,
        "protocols": {},
    }
    assert "Brak narzędzia vtysh" in result.message
    command.assert_not_awaited()


async def test_frr_overview_keeps_working_protocol_when_another_is_unreadable(
    monkeypatch,
):
    monkeypatch.setattr(frr_manager.frr_routing_manager, "is_installed", lambda: True)

    async def command(_op, args, _stdin, _timeout):
        if args == ["ospf"]:
            raise frr_manager.privileged.PrivilegedOperationError(
                "frr_status", 1, "private daemon error"
            )
        return b'{"ipv4Unicast":{"peers":{}}}' if args == ["bgp"] else b"invalid JSON"

    monkeypatch.setattr(frr_manager.privileged, "_run_async", command)

    result = await read_status("get_frr_peers", "en")

    assert result.success
    assert result.details["protocols"] == {
        "bgp": {"observed": 0, "established": 0},
        "ospf": None,
        "bfd": None,
    }
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("installed", "payload", "observed", "state"),
    [
        (
            True,
            {
                "peers": {
                    "192.0.2.3": {
                        "state": "Established",
                        "peerState": "Policy",
                        "pfxSnt": "(Policy)",
                        "pfxRcd": 7,
                        "desc": "private peer",
                    },
                    "192.0.2.33": {"state": "Idle", "pfxSnt": 9},
                }
            },
            "observed",
            "Established",
        ),
        (
            True,
            {"ipv4Unicast": {"peers": {"192.0.2.33": {"state": "Established"}}}},
            "not_observed",
            None,
        ),
        (True, {"ipv6Unicast": {"peers": {}}}, "unavailable", None),
        (
            True,
            {"peers": {"192.0.2.3": {"state": "private text", "pfxSnt": -1}}},
            "observed",
            None,
        ),
        (False, None, "cli_unavailable", None),
    ],
)
async def test_named_bgp_read_keeps_configuration_and_observation_separate(
    monkeypatch, installed, payload, observed, state
):
    manager = frr_manager.frr_routing_manager
    settings = frr_manager.FrrConfig(
        enabled=True,
        bgp_enabled=True,
        bgp_neighbors=[frr_manager.BgpNeighbor("192.0.2.3", 65002)],
    )
    monkeypatch.setattr(manager, "is_installed", lambda: installed)
    monkeypatch.setattr(
        frr_manager, "read_saved_config", AsyncMock(return_value=settings)
    )
    command = AsyncMock(return_value=payload)
    monkeypatch.setattr(manager, "read_protocol_status", command)

    answer = await read_status("get_bgp_peer_status", "en", target="192.0.2.3")

    assert answer.success and answer.details["configured_peer"] is True
    assert answer.details["configured_enabled"] is True
    assert answer.details["observation"] == observed
    assert answer.details.get("session_state") == state
    assert "private" not in answer.model_dump_json()
    assert "192.0.2.33" not in answer.model_dump_json()
    if installed:
        command.assert_awaited_once_with("bgp")
    else:
        command.assert_not_awaited()
    if state == "Established":
        assert answer.details["missing_required_policy"] is True
        assert answer.details["received_prefixes"] == 7
        assert "missing required route policy" in answer.message
    assert "sent_prefixes" not in answer.details


@pytest.mark.parametrize(
    ("protocol", "payload", "observed", "states"),
    [
        (
            "ospf",
            {
                "neighbors": {
                    "192.0.2.3": [
                        {"nbrState": "Full/DR"},
                        {"nbrState": "2-Way/DROther"},
                    ],
                    "192.0.2.33": [
                        {"ifaceAddress": "192.0.2.3", "nbrState": "Init/DROther"}
                    ],
                }
            },
            "observed",
            ["Full", "2-Way"],
        ),
        ("ospf", {"neighbors": {}}, "not_observed", []),
        ("ospf", {}, "unavailable", None),
        (
            "bfd",
            [
                {"peer": "192.0.2.3", "status": "up", "local": "192.0.2.33"},
                {"peer": "192.0.2.3", "status": "down"},
                {"peer": "192.0.2.3", "status": "private text"},
                {"peer": "192.0.2.33", "status": "up"},
            ],
            "observed",
            ["Up", "Down", None],
        ),
        ("bfd", [{"peer": "2001:db8::1", "status": "up"}], "not_observed", []),
        ("bfd", [{"status": "up"}], "unavailable", None),
    ],
)
async def test_named_ospf_and_bfd_read_exact_rows(
    monkeypatch, protocol, payload, observed, states
):
    manager = frr_manager.frr_routing_manager
    monkeypatch.setattr(manager, "is_installed", lambda: True)
    command = AsyncMock(return_value=payload)
    monkeypatch.setattr(manager, "read_protocol_status", command)

    answer = await read_status(f"get_{protocol}_peer_status", "en", target="192.0.2.3")

    assert answer.success == (states is not None)
    assert answer.details == {
        "peer": "192.0.2.3",
        "observation": observed,
        "states": states,
    }
    assert "private" not in answer.model_dump_json()
    assert "192.0.2.33" not in answer.model_dump_json()
    command.assert_awaited_once_with(protocol)


async def test_named_ospf_and_bfd_report_missing_cli_and_reject_invalid_target(
    monkeypatch,
):
    manager = frr_manager.frr_routing_manager
    monkeypatch.setattr(manager, "is_installed", lambda: False)
    command = AsyncMock()
    monkeypatch.setattr(manager, "read_protocol_status", command)

    for protocol in ("ospf", "bfd"):
        operation = f"get_{protocol}_peer_status"
        answer = await read_status(operation, "pl", target="192.0.2.3")
        assert not answer.success
        assert answer.details["observation"] == "cli_unavailable"
        assert "vtysh" in answer.message
        answer = await read_status(operation, "pl", target="192.0.2.3;show")
        assert not answer.success
        assert "Podaj" in answer.message
        assert "show" not in answer.message
    command.assert_not_awaited()


async def test_named_bfd_read_normalizes_ipv6_before_matching(monkeypatch):
    manager = frr_manager.frr_routing_manager
    monkeypatch.setattr(manager, "is_installed", lambda: True)
    monkeypatch.setattr(
        manager,
        "read_protocol_status",
        AsyncMock(return_value=[{"peer": "2001:db8::3", "status": "up"}]),
    )

    answer = await read_status("get_bfd_peer_status", "pl", target="2001:0DB8:0:0::3")

    assert answer.success
    assert answer.details["peer"] == "2001:db8::3"
    assert answer.details["states"] == ["Up"]


async def test_bgp_peer_read_rejects_an_invalid_address_before_reading_sources(
    monkeypatch,
):
    command = AsyncMock()
    monkeypatch.setattr(
        frr_manager.frr_routing_manager, "read_protocol_status", command
    )
    monkeypatch.setattr(frr_manager, "read_saved_config", command)
    answer = await read_status("get_bgp_peer_status", "pl", target="999.0.2.3")
    assert not answer.success
    assert "adres IPv4" in answer.message
    command.assert_not_awaited()


async def test_bgp_peer_read_can_use_frr_when_saved_settings_are_unavailable(
    monkeypatch,
):
    manager = frr_manager.frr_routing_manager
    monkeypatch.setattr(manager, "is_installed", lambda: True)
    monkeypatch.setattr(
        frr_manager,
        "read_saved_config",
        AsyncMock(side_effect=OSError("private Redis error")),
    )
    monkeypatch.setattr(
        manager,
        "read_protocol_status",
        AsyncMock(
            return_value={"peers": {"192.0.2.3": {"state": "Active", "pfxSnt": 0}}}
        ),
    )

    answer = await read_status("get_bgp_peer_status", "pl", target="192.0.2.3")

    assert answer.success and answer.details["configured_peer"] is None
    assert answer.details["configured_enabled"] is None
    assert answer.details["session_state"] == "Active"
    assert answer.details["sent_prefixes"] == 0
    assert "Zapisana konfiguracja BGP jest niedostępna." in answer.message
    assert "private" not in answer.model_dump_json()
