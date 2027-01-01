from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from api.admin.voice import assistant_session, device_ipv6
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_models import LAST_DEVICE, RoutinePlan
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.intent import REQUEST_DEVICE
from api.network.connection_rule_scope import IPv6Neighbor, parse_ipv6_neighbor_entries

_MAC = "02:00:00:00:00:01"
_OTHER = "02:00:00:00:00:02"


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Jaki IPv6 ma Laptop?", "Laptop"),
        ("Jaki jest adres IPv6 urządzenia Laptop?", "Laptop"),
        ("What is the IPv6 address of Laptop?", "Laptop"),
        ("What IPv6 addresses does Laptop have?", "Laptop"),
        ("Jaki mam adres IPv6?", REQUEST_DEVICE),
        ("What is my IPv6 address?", REQUEST_DEVICE),
        ("Czy mam publiczny IPv6?", REQUEST_DEVICE),
        ("Do I have a public IPv6 address?", REQUEST_DEVICE),
        ("Is my IPv6 address global?", REQUEST_DEVICE),
        ("A jaki jest jego IPv6?", LAST_DEVICE),
        ("And what about its IPv6 address?", LAST_DEVICE),
    ],
)
def test_device_ipv6_intents(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target, command.device_view) == (
        "get_device",
        target,
        "ipv6_addresses",
    )


@pytest.mark.parametrize(
    "prompt", ["Jaki IPv6 ma WAN?", "What is my WAN IPv6 address?"]
)
def test_wan_ipv6_remains_distinct(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_wan_ipv6_address" and command.target is None


def test_named_device_and_wan_ipv6_can_be_read_in_one_request():
    plan = quick_plan_request(
        "Check IPv6 addresses for Laptop; show WAN IPv6 address", "admin"
    )
    assert isinstance(plan, RoutinePlan)
    assert [(command.operation, command.target) for command in plan.steps] == [
        ("get_device", "Laptop"),
        ("get_wan_ipv6_address", None),
    ]


def test_neighbor_parser_keeps_interface_and_state_and_ignores_failed_or_invalid_entries():
    rows = parse_ipv6_neighbor_entries(
        "\n".join(
            [
                f"fd00:0::1 dev br-lan lladdr {_MAC} router REACHABLE",
                f"fe80::7 dev br-guest lladdr {_MAC} STALE extern_learn",
                f"fd00::9 dev br-lan lladdr {_MAC} FAILED",
                f"fe80::9 dev br-lan lladdr {_MAC} INCOMPLETE",
                f"ff02::1 dev br-lan lladdr {_MAC} PERMANENT",
                f"192.0.2.1 dev br-lan lladdr {_MAC} REACHABLE",
                f"::ffff:192.0.2.1 dev br-lan lladdr {_MAC} STALE",
            ]
        )
    )
    assert rows == [
        IPv6Neighbor(_MAC, "fd00::1", "br-lan", "REACHABLE"),
        IPv6Neighbor(_MAC, "fe80::7", "br-guest", "STALE"),
    ]


async def test_device_ipv6_reports_only_lan_entries_and_filters_conflicts(monkeypatch):
    monkeypatch.setattr(device_ipv6, "_lan_bridges", lambda: {"br-lan", "br-guest"})
    read = AsyncMock(
        return_value=[
            IPv6Neighbor(_MAC, "fe80::7", "br-lan", "STALE"),
            IPv6Neighbor(_MAC, "fe80::7", "br-guest", "REACHABLE"),
            IPv6Neighbor(_MAC, "fd00::1", "br-lan", "REACHABLE"),
            IPv6Neighbor(_MAC, "2600::42", "br-lan", "REACHABLE"),
            IPv6Neighbor(_MAC, "2600::9", "wan0", "REACHABLE"),
            IPv6Neighbor(_MAC, "fd00::2", "br-lan", "STALE"),
            IPv6Neighbor(_OTHER, "fd00::2", "br-lan", "REACHABLE"),
        ]
    )
    monkeypatch.setattr(device_ipv6, "read_ipv6_neighbor_entries", read)

    answer = await device_ipv6.describe_device_ipv6("Laptop", _MAC, "pl")
    assert answer["success"]
    assert answer["data"]["address_count"] == 4 and answer["data"]["ambiguous"]
    assert {row["scope"] for row in answer["data"]["addresses"]} == {
        "link_local",
        "unique_local",
        "global",
    }
    assert (
        "fe80::7%br-lan (STALE)" in answer["message"]
        and "fe80::7%br-guest" in answer["message"]
    )
    assert "2600::9" not in str(answer) and "fd00::2" not in str(answer)
    assert _MAC not in str(answer)
    assert answer["data"]["global_address_observed"] is True


@pytest.mark.parametrize(("entries", "success"), [(None, False), ([], True)])
async def test_device_ipv6_distinguishes_unavailable_cache_from_no_entries(
    monkeypatch, entries, success
):
    monkeypatch.setattr(device_ipv6, "_lan_bridges", lambda: {"br-lan"})
    monkeypatch.setattr(
        device_ipv6, "read_ipv6_neighbor_entries", AsyncMock(return_value=entries)
    )
    answer = await device_ipv6.describe_device_ipv6("Laptop", _MAC, "en")
    assert answer["success"] is success
    assert answer["data"].get("address_count") == (0 if success else None)
    assert answer["data"].get("global_address_observed") is (False if success else None)


@pytest.mark.parametrize(
    ("source", "expected"), [("2001:db8::9", "2001:db8::9"), ("192.0.2.9", None)]
)
async def test_own_ipv6_without_inventory_uses_only_an_ipv6_request_source(
    monkeypatch, source, expected
):
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "client": (source, 45000)})
    result = await assistant_session.plan(
        None,
        "Jaki mam adres IPv6?",
        "own-ipv6",
        request,
        SimpleNamespace(username="admin"),
        "pl",
    )
    details = result["details"]["results"][0]["data"]
    assert details.get("ipv6") == expected and ("192.0.2.9" not in result["message"])


@pytest.mark.parametrize("with_inventory", [False, True])
async def test_public_ipv6_question_retains_peer_evidence_when_cache_is_unavailable(
    monkeypatch, with_inventory
):
    source = "2600::42"
    catalogue = (
        AsyncMock(
            return_value=Inventory(
                devices=[{"id": "laptop", "name": "Laptop", "ip": source, "mac": _MAC}]
            )
        )
        if with_inventory
        else AsyncMock(side_effect=OSError("private inventory failure"))
    )
    monkeypatch.setattr(assistant_session, "load_inventory", catalogue)
    monkeypatch.setattr(device_ipv6, "_read_lan_cache", AsyncMock(return_value=None))
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    answer = await assistant_session.plan(
        None,
        "Czy mam publiczny IPv6?",
        "own-global-ipv6",
        Request({"type": "http", "client": (source, 45000)}),
        SimpleNamespace(username="admin"),
        "pl",
    )
    details = answer["details"]["results"][0]["data"]
    assert answer["success"]
    assert "private" not in answer["message"] and "zależy" in answer["message"]
    assert details["basis"] == "request_source"
    assert details["ipv6"] == source and details["scope"] == "global"
    assert details["global_address_observed"] is True
