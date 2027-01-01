import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_session, vpn_kill_switch
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status

_EGRESS = {
    "route_type": "static",
    "interface": "wg-test",
    "metric": 100,
    "description": "VPN egress via wg-test",
}
_FALLBACK = {
    "route_type": "prohibit",
    "metric": 9999,
    "description": "VPN kill-switch fallback for vpn",
}
_SELECTOR = {
    "rule_id": "vpn_ks_vpn",
    "enabled": True,
    "priority": 1100,
    "source": "192.0.2.0/24",
    "fwmark": "0x19/0xf",
    "description": "VPN kill-switch policy rule for wg-test",
}
_RULE = {
    "priority": 1100,
    "src": "192.0.2.0",
    "srclen": 24,
    "fwmark": "0x9",
    "fwmask": "0xf",
    "table": "104",
}
_DEFAULT = {"dst": "default", "dev": "wg-test", "metric": 100, "table": "104"}
_PROHIBIT = {"dst": "default", "type": "8", "metric": 9999, "table": "104"}
_DEVICE_MAC = "02:00:00:00:00:01"
_OTHER_MAC = "02:00:00:00:00:02"


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy działa blokada awaryjna VPN?",
        "Czy VPN odcina ruch po zerwaniu tunelu?",
        "Is the VPN kill switch installed?",
        "Check VPN kill-switch status",
        "Czy blokada awaryjna VPN zadziała po restarcie routera?",
        "Czy przy starcie odtworzono blokadę awaryjną VPN?",
        "Was the VPN kill switch restored after a restart?",
        "Does the VPN kill switch persist after reboot?",
    ],
)
def test_vpn_kill_switch_intent_is_read_only(prompt):
    assert quick_plan_request(prompt, "admin").operation == "get_vpn_kill_switch"


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy działa blokada awaryjna VPN dla Laptop?",
        "Sprawdź blokadę IPv6 przez WireGuard dla Laptop",
        "VPN dla Laptop?",
        "Czy Laptop jest chroniony przez VPN?",
        "Check the VPN kill switch for «Laptop»",
        "Is Laptop protected by the WireGuard kill switch?",
    ],
)
def test_named_device_vpn_matches_read_only_intent(prompt):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.device_view, command.target) == (
        "get_device",
        "vpn_protection",
        "Laptop",
    )


@pytest.mark.parametrize(
    ("scope", "macs", "state", "expected"),
    [
        ("all", None, (True, True, "blocked"), ("included", True, True)),
        (
            "selected",
            [_DEVICE_MAC],
            (True, False, "blocked"),
            ("included", False, True),
        ),
        (
            "selected",
            [_DEVICE_MAC],
            (False, True, "blocked"),
            ("included", False, False),
        ),
        (
            "selected",
            [_DEVICE_MAC],
            (True, True, "unverified"),
            ("included", True, False),
        ),
        ("selected", [_OTHER_MAC], (True, True, "blocked"), ("excluded", None, None)),
        ("selected", None, (True, True, "blocked"), ("unavailable", None, None)),
    ],
)
async def test_named_device_vpn_reports_scope_and_independent_guards(
    monkeypatch, scope, macs, state, expected
):
    from api.network.wireguard import service

    snapshot = {
        "config": {"enabled": True, "scope": scope, "endpoint_ip": "private-config"},
        "protected_devices": macs,
        "status": dict(zip(("firewall_verified", "routing_verified", "ipv6"), state)),
    }
    helper = AsyncMock(return_value=snapshot)
    monkeypatch.setattr(service, "call", helper)
    result = await vpn_kill_switch.device_vpn_protection_snapshot(
        "Laptop", _DEVICE_MAC, "en"
    )
    data = result["data"]
    assert result["success"] == (expected[0] != "unavailable")
    assert (
        data["scope"],
        data.get("ipv4_guard_verified"),
        data.get("ipv6_egress_block_verified"),
    ) == expected
    assert _DEVICE_MAC not in str(result) and "private-config" not in str(result)
    helper.assert_awaited_once_with("reconcile_state", timeout=2.0)


async def test_named_device_vpn_uses_current_helper_in_same_conversation(monkeypatch):
    from api.network.wireguard import service

    inventory = Inventory(
        devices=[{"id": "laptop", "name": "Laptop", "mac": _DEVICE_MAC}]
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    helper = AsyncMock(side_effect=[{"inactive": True}, OSError("private-error")])
    monkeypatch.setattr(service, "call", helper)
    conversation = uuid4()
    user = SimpleNamespace(username="admin")
    first = await assistant_session.plan(
        None, "Sprawdź ochronę VPN dla Laptop", conversation, None, user, "pl"
    )
    assert first["success"]
    assert first["details"]["results"][0]["data"]["scope"] == "disabled"
    second = await assistant_session.plan(
        None, "Check the VPN kill switch for Laptop", conversation, None, user, "en"
    )
    assert not second["success"]
    assert "could not confirm" in second["message"]
    assert "private-error" not in str(second)
    assert helper.await_count == 2


def _saved(monkeypatch, rows):
    monkeypatch.setattr(
        vpn_kill_switch,
        "get_packet_router",
        lambda: SimpleNamespace(routing_tables={"vpn": 104}),
    )
    primary = AsyncMock(return_value=rows)
    monkeypatch.setattr(
        vpn_kill_switch, "get_db", lambda: SimpleNamespace(mget_primary=primary)
    )
    monkeypatch.setattr(
        vpn_kill_switch, "_outbound_protection", AsyncMock(return_value=None)
    )
    return primary


async def test_live_vpn_evidence_corroborates_scope_and_reports_order(monkeypatch):
    primary = _saved(
        monkeypatch, [json.dumps(_EGRESS), _FALLBACK, json.dumps(_SELECTOR)]
    )

    async def read(args):
        if "rule" in args:
            assert "-N" in args
            return [
                {"priority": 0, "table": "255"},
                {"priority": 900, "table": "254"},
                _RULE,
            ]
        if "route" in args:
            assert "-N" in args
            return [
                _DEFAULT,
                _PROHIBIT,
                {**_PROHIBIT, "table": "254"},
                {"dst": "198.51.100.0/24", "dev": "eth-test", "table": "104"},
            ]
        return [
            {
                "ifname": "wg-test",
                "flags": ["UP"],
                "linkinfo": {"info_kind": "wireguard"},
            }
        ]

    monkeypatch.setattr(vpn_kill_switch, "read_command_json_rows", read)
    result = await read_status("get_vpn_kill_switch", "en")
    assert result.success
    assert result.details["ipv4_tables"] == [
        {
            "table": "vpn",
            "interface": "wg-test",
            "selector_saved": True,
            "selector_matches": 1,
            "earlier_or_equal_rules": 1,
            "prohibit_default": True,
            "vpn_default": True,
            "other_nonblocking_routes": 1,
            "vpn_preferred_over_fallback": True,
            "link": "wireguard_up",
        }
    ]
    assert "Earlier or equal-priority" in result.message
    assert "other non-blocking routes" in result.message
    assert "192.0.2." not in result.model_dump_json()
    primary.assert_awaited_once_with(
        ["routes:vpn:default", "routes:vpn:0.0.0.0/0", "policy_rules:vpn_ks_vpn"]
    )


def test_unrelated_or_modified_kernel_state_does_not_match():
    evidence = vpn_kill_switch._switch_evidence(
        "vpn",
        104,
        _EGRESS,
        _FALLBACK,
        _SELECTOR,
        [{**_RULE, "suppress_prefixlength": 0}],
        [{**_PROHIBIT, "table": "254"}, {**_DEFAULT, "flags": ["linkdown"]}],
        [{"ifname": "wg-test", "flags": ["UP"], "linkinfo": {"info_kind": "veth"}}],
    )
    assert evidence["selector_matches"] == 0
    assert evidence["prohibit_default"] is False
    assert evidence["vpn_default"] is False
    assert evidence["link"] == "other_kind"


@pytest.mark.parametrize("redis_available", [True, False])
async def test_missing_records_and_unavailable_redis_have_distinct_status(
    monkeypatch, redis_available
):
    primary = _saved(monkeypatch, [None, None, None])
    if not redis_available:
        primary.side_effect = OSError("private-error")
    kernel = AsyncMock()
    monkeypatch.setattr(vpn_kill_switch, "read_command_json_rows", kernel)
    status = await read_status("get_vpn_kill_switch", "pl")
    assert status.success == redis_available
    assert (
        "nie ma zapisanych wpisów" if redis_available else "niedostępny"
    ) in status.message
    assert not status.details
    kernel.assert_not_awaited()


async def test_outbound_wireguard_reports_independent_firewall_and_routing(monkeypatch):
    from api.network.wireguard import service

    original = vpn_kill_switch._outbound_protection
    primary = _saved(monkeypatch, [None, None, None])
    primary.side_effect = OSError("Redis unavailable")
    monkeypatch.setattr(vpn_kill_switch, "_outbound_protection", original)
    helper = AsyncMock(
        return_value={
            "config": {"enabled": True, "peer_public_key": "do-not-export"},
            "status": {
                "firewall_verified": True,
                "routing_verified": False,
                "tunnel_verified": True,
                "ipv6": "blocked",
            },
            "protected_devices": ["do-not-export"],
        }
    )
    monkeypatch.setattr(service, "call", helper)
    result = await read_status("get_vpn_kill_switch", "en")
    assert result.success
    assert result.details == {
        "wireguard_client": {
            "enabled": True,
            "firewall_verified": True,
            "routing_verified": False,
            "tunnel_verified": True,
            "ipv6_blocked": True,
        }
    }
    assert "Routing policy — unconfirmed" in result.message
    assert "Saved VPN protection is unavailable" in result.message
    assert "do-not-export" not in result.model_dump_json()
    helper.assert_awaited_once_with("reconcile_state", timeout=2.0)


@pytest.mark.parametrize(
    "language, scope",
    [
        ("pl", "przed uruchomieniem Redisa"),
        ("en", "before Redis is unverified"),
    ],
)
async def test_vpn_replay_is_reported_separately_from_live_status(
    monkeypatch, language, scope
):
    primary = _saved(monkeypatch, [None, None, None])
    primary.side_effect = OSError("Redis unavailable")
    monkeypatch.setattr(
        vpn_kill_switch,
        "read_startup_snapshot",
        lambda: {
            "phases": {
                "1.vpn": {"status": "ok"},
                "3.vpn": {"status": "failed", "error": "private error"},
            }
        },
    )
    status = await read_status("get_vpn_kill_switch", language)
    assert status.success
    assert status.details["startup_replay"] == {"1.vpn": "ok", "3.vpn": "failed"}
    assert scope in status.message
    assert "private error" not in status.model_dump_json()


async def test_live_routing_evidence_starts_before_wireguard_helper_returns(
    monkeypatch,
):
    _saved(monkeypatch, [_EGRESS, _FALLBACK, _SELECTOR])
    kernel_started = asyncio.Event()

    async def read(_):
        kernel_started.set()
        return []

    async def wait_on_kernel():
        await asyncio.wait_for(kernel_started.wait(), timeout=0.5)
        return {"enabled": False}

    monkeypatch.setattr(vpn_kill_switch, "read_command_json_rows", read)
    monkeypatch.setattr(vpn_kill_switch, "_outbound_protection", wait_on_kernel)
    result = await read_status("get_vpn_kill_switch", "en")
    assert result.details["wireguard_client"] == {"enabled": False}
    assert result.details["ipv4_tables"][0]["prohibit_default"] is False


async def test_wireguard_fast_path_returns_disabled_without_full_status(monkeypatch):
    from api.network.wireguard import service

    call = AsyncMock(return_value={"inactive": True})
    monkeypatch.setattr(service, "call", call)
    assert await vpn_kill_switch._outbound_protection() == {"enabled": False}
    call.assert_awaited_once_with("reconcile_state", timeout=2.0)


@pytest.mark.parametrize(
    ("language", "phase", "expected"),
    [
        ("pl", "ok", "GADNET potwierdził jej zdjęcie"),
        ("en", "failed", "Release of the IPv4 startup forwarding gate is unconfirmed"),
    ],
)
async def test_read_exposes_recorded_ipv4_boot_gate(
    monkeypatch, language, phase, expected
):
    _saved(monkeypatch, [None, None, None])
    monkeypatch.setattr(
        vpn_kill_switch,
        "read_startup_snapshot",
        lambda: {"phases": {"4.vpn": {"status": phase}}},
    )
    result = await read_status("get_vpn_kill_switch", language)
    assert result.details["startup_replay"] == {"4.vpn": phase}
    assert expected in result.message
