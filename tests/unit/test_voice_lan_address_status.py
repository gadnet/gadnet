from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.routes import voice
from api.admin.voice import assistant_session, lan_address_status
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.status_reads import read_status
from api.admin.voice.zone_inventory_status import list_configured_zones
from api.network.zones.manager import zone_manager


@pytest.mark.parametrize(
    "prompt",
    [
        *READ_EXAMPLES["get_router_lan_ipv4"],
        "LAN IP",
        "IP rutera w LAN-ie",
        "What IP does the router have on the LAN?",
    ],
)
def test_direct_lan_address_prompts(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_router_lan_ipv4"


@pytest.mark.parametrize(
    "prompt",
    [
        *READ_EXAMPLES["get_router_lan_ipv6"],
        "IPv6 w LAN-ie",
        "LAN IPv6",
        "What IPv6 address does the router have on the LAN?",
    ],
)
def test_direct_lan_ipv6_address_prompts(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_router_lan_ipv6"


def test_router_lan_grammar_keeps_the_requesters_local_ip_separate():
    command = quick_plan_request("What is my local IP address?", "admin")
    assert command is None or command.operation != "get_router_lan_ipv4"
    command = quick_plan_request("What is my IPv6 address on the LAN?", "admin")
    assert command is None or command.operation != "get_router_lan_ipv6"


@pytest.mark.parametrize(
    ("language", "prompt"),
    [("pl", "Jaki jest adres IP routera?"), ("en", "What is the router's IP address?")],
)
def test_bare_router_address_question_needs_lan_or_wan(language, prompt):
    reply = assistant_session.informational_reply(prompt, "admin", uuid4(), language)
    assert reply["needs_clarification"]
    assert "LAN" in reply["message"] and "WAN" in reply["message"]


def _link(interface, address, *, scope="global", lifetime="forever"):
    return {
        "ifname": interface,
        "addr_info": [
            {
                "family": "inet",
                "scope": scope,
                "local": address,
                "prefixlen": 24,
                "valid_life_time": lifetime,
            }
        ],
    }


async def test_live_zone_addresses_group_shared_bridges_and_check_saved_gateways(
    monkeypatch,
):
    def zone(zone_id, bridge, ipv4=None, ipv6=None):
        return SimpleNamespace(
            zone_id=zone_id,
            zone_name=zone_id.title(),
            bridge_name=bridge,
            default_gateway=ipv4,
            gateway_v6=ipv6,
        )

    record = _link("br-lan", "192.0.2.1")
    record["linkinfo"] = {"info_kind": "bridge"}
    record["addr_info"].extend(
        [
            {
                "family": "inet6",
                "scope": "global",
                "local": "2001:db8::1",
                "prefixlen": 64,
            },
            {
                "family": "inet6",
                "scope": "global",
                "local": "2001:db8::2",
                "prefixlen": 64,
                "tentative": True,
            },
        ]
    )
    wan = _link("wan", "203.0.113.1")
    wan["linkinfo"] = {"info_kind": "bridge"}
    source = AsyncMock(return_value=[record, wan, _link("eth3", "198.51.100.1")])
    monkeypatch.setattr(
        lan_address_status, "_configured_bridges", lambda: ("br-lan", "wan")
    )
    monkeypatch.setattr(lan_address_status, "read_command_json_rows", source)
    monkeypatch.setattr(
        zone_manager,
        "list_primary_zone_definitions",
        AsyncMock(
            return_value=[
                zone("admin", "br-lan", "192.0.2.1", "2001:0db8::1"),
                zone("guest", "br-lan", "192.0.2.4", "2001:db8::2"),
                zone("iot", "eth3", "198.51.100.1"),
                zone("pending", "br-pending", "198.51.100.5"),
                zone("wrong", "wan", "203.0.113.8"),
            ]
        ),
    )

    reply = await list_configured_zones("en", addressing="assigned")
    source.assert_awaited_once_with(["ip", "-j", "-d", "address", "show"])
    assert reply["success"]
    groups = {row["bridge"]: row for row in reply["data"]}
    shared = groups["br-lan"]
    assert [item["id"] for item in shared["zones"]] == ["admin", "guest"]
    assert [item["address"] for item in shared["addresses"]] == [
        "192.0.2.1",
        "2001:db8::1",
    ]
    admin, guest = shared["zones"]
    assert [gateway["assigned"] for gateway in admin["gateways"]] == [True, True]
    assert [gateway["assigned"] for gateway in guest["gateways"]] == [False, False]
    for bridge in ("eth3", "br-pending", "wan"):
        assert groups[bridge]["addresses"] is None
        assert groups[bridge]["zones"][0]["gateways"][0]["assigned"] is None
    assert "203.0.113.1" not in repr(reply)

    record["addr_info"][0]["local"] = "192.0.2.3"
    refreshed = await list_configured_zones("en", addressing="assigned")
    assert refreshed["data"][0]["addresses"][0]["address"] == "192.0.2.3"
    assert refreshed["data"][0]["zones"][0]["gateways"][0]["assigned"] is False

    source.side_effect = OSError("address dump failed")
    unavailable = await list_configured_zones("pl", addressing="assigned")
    assert not unavailable["success"] and "niedostępny" in unavailable["message"]


async def test_lan_ipv4_reads_main_and_zone_bridges_without_reporting_wan(monkeypatch):
    scope = Mock(return_value=("br-lan", "eth0"))
    read = AsyncMock(
        return_value=[
            _link("br-lan", "192.0.2.1"),
            _link("br-guest", "198.51.100.1"),
            _link("br-guest", "198.51.100.2", lifetime=0),
            _link("br-provision", "169.254.8.8", scope="link"),
            _link("eth0", "203.0.113.1"),
            _link("wg0", "192.0.2.9"),
        ]
    )
    zones = AsyncMock(
        return_value=[
            SimpleNamespace(bridge_name=name)
            for name in ("br-guest", "br-provision", "eth0")
        ]
    )
    monkeypatch.setattr(lan_address_status, "_configured_bridges", scope)
    monkeypatch.setattr(lan_address_status, "read_command_json_rows", read)
    monkeypatch.setattr(zone_manager, "list_primary_zone_definitions", zones)
    result = await read_status("get_router_lan_ipv4", "en")
    read.assert_awaited_once_with(["ip", "-j", "-4", "address", "show"])
    assert result.success and result.details == {
        "lan_ipv4_addresses": [
            {"interface": "br-guest", "address": "198.51.100.1", "prefix_length": 24},
            {"interface": "br-lan", "address": "192.0.2.1", "prefix_length": 24},
        ],
        "zone_definitions_available": True,
    }
    assert "203.0.113.1" not in result.model_dump_json()

    zones.side_effect = OSError("Redis unavailable")
    result = await read_status("get_router_lan_ipv4", "pl")
    assert result.success and result.details["zone_definitions_available"] is False
    assert len(result.details["lan_ipv4_addresses"]) == 1
    assert "definicji stref jest niedostępny" in result.message

    scope.side_effect = [("br-lan", "eth0"), ("br-lan", "eth1")]
    result = await read_status("get_router_lan_ipv4", "en")
    assert not result.success and result.details == {}


async def test_lan_ipv6_excludes_external_wrong_family_and_unusable_addresses(
    monkeypatch,
):
    def link(interface, address, *, scope="global", **fields):
        return {
            "ifname": interface,
            "addr_info": [
                {
                    "local": address,
                    "family": "inet6",
                    "prefixlen": 64,
                    "scope": scope,
                    **fields,
                }
            ],
        }

    read = AsyncMock(
        return_value=[
            link("br-lan", "fe80::a", scope="link"),
            link("br-guest", "fd00:1::1"),
            link("br-guest", "fd00:2::1", tentative=True),
            link("br-guest", "fd00:3::1", dadfailed=True),
            link("br-guest", "fd00:4::1", valid_life_time=0),
            link("br-guest", "ff02::1", scope="link"),
            link("br-guest", "invalid"),
            link("eth0", "2001:db8::1"),
            link("wg0", "fd00:5::1"),
            _link("br-lan", "192.0.2.1"),
        ]
    )
    monkeypatch.setattr(
        lan_address_status, "_configured_bridges", lambda: ("br-lan", "eth0")
    )
    monkeypatch.setattr(lan_address_status, "read_command_json_rows", read)
    monkeypatch.setattr(
        zone_manager,
        "list_primary_zone_definitions",
        AsyncMock(
            return_value=[SimpleNamespace(bridge_name=b) for b in ("br-guest", "eth0")]
        ),
    )
    result = await read_status("get_router_lan_ipv6", "en")
    read.assert_awaited_once_with(["ip", "-j", "-6", "address", "show"])
    assert result.success and result.details == {
        "lan_ipv6_addresses": [
            {
                "interface": "br-guest",
                "address": "fd00:1::1",
                "prefix_length": 64,
                "scope": "non_link_local",
            },
            {
                "interface": "br-lan",
                "address": "fe80::a",
                "prefix_length": 64,
                "scope": "link_local",
            },
        ],
        "zone_definitions_available": True,
    }
    assert (
        "Link-local" in result.message and "2001:db8::1" not in result.model_dump_json()
    )


@pytest.mark.parametrize(
    ("language", "own", "wan", "lan", "other", "mine"),
    [
        ("pl", "Jaki mam adres IPv6?", "A WAN?", "A w LAN?", "A IPv4?", "A mój?"),
        (
            "en",
            "What is my IPv6 address?",
            "And WAN?",
            "What about LAN?",
            "And IPv4?",
            "And mine?",
        ),
    ],
)
async def test_lan_and_personal_followups_preserve_the_current_address_family(
    monkeypatch, language, own, wan, lan, other, mine
):
    async def status(operation, *_args, **_kwargs):
        return ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )

    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    monkeypatch.setattr(assistant_session, "read_status", status)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    user = SimpleNamespace(username="lan-family-admin")
    identifier = uuid4()

    async def ask(prompt, *, proof="first", peer="fd00::9"):
        request = Request(
            {
                "type": "http",
                "headers": [],
                "client": (peer, 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "lan-family",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            user,
        )

    async with voice._voice_job:
        assert (await ask(own))["success"]
        assert (await ask(wan))["message"] == "get_wan_ipv6_address"
        assert (await ask(lan, proof="second"))["needs_clarification"]
        assert (await ask(lan))["message"] == "get_router_lan_ipv6"
        reply = await ask(mine, peer="fd00::10")
        assert reply["success"] and "fd00::10" in reply["message"]
        assert "IPv6" in reply["message"]
        assert (await ask(lan))["message"] == "get_router_lan_ipv6"
        assert (await ask(other))["message"] == "get_router_lan_ipv4"
        assert (await ask(wan))["message"] == "get_wan_address"
