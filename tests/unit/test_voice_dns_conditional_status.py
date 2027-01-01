from collections import Counter
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import dns_conditional_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.panel_guide import answer
from api.admin.voice.status_reads import read_status
from api.network.dns_filter.conditional_manager import conditional_block_manager
from api.network.dns_filter.models import ConditionalActivation, ConditionalRule


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy są aktywne reguły warunkowe DNS?", None),
        ("Show conditional DNS activations", None),
        ("Czy reguły warunkowe DNS obejmują sub.example.com?", "sub.example.com"),
        ("Show conditional DNS rules for sub.example.com", "sub.example.com"),
        ("Czy zapora egzekwuje blokady warunkowe DNS?", None),
        ("Show conditional DNS firewall counters", None),
    ],
)
def test_conditional_dns_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == ("get_dns_conditional_status", target)


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Jakie są szablony reguł warunkowych DNS?", "get_dns_conditional_presets"),
        ("What conditional DNS presets are available?", "get_dns_conditional_presets"),
        (
            "Pokaż aktywne timery reguł warunkowych DNS",
            "get_dns_conditional_activations",
        ),
        ("Show active conditional DNS activations", "get_dns_conditional_activations"),
        (
            "Kiedy wygaśnie najbliższa aktywacja warunkowa DNS?",
            "get_dns_conditional_activations",
        ),
        (
            "When will the next conditional DNS activation expire?",
            "get_dns_conditional_activations",
        ),
    ],
)
def test_conditional_dns_presets_and_timer_intents(prompt, operation):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == operation


@pytest.mark.parametrize(
    ("prompt", "language", "fragment"),
    [
        ("Gdzie znajdę szablon reguły warunkowej DNS?", "pl", "conditional-presets"),
        ("Where can I find a conditional DNS preset?", "en", "conditional-presets"),
        ("Gdzie znajdę aktywne blokady warunkowe DNS?", "pl", "conditional-active"),
        ("Where can I find active conditional DNS blocks?", "en", "conditional-active"),
    ],
)
def test_conditional_dns_panel_targets(prompt, language, fragment):
    assert (
        answer(prompt, language)["details"]["navigation"]["path"]
        == f"/admin/dns-filter#{fragment}"
    )


async def test_conditional_presets_report_installed_templates_without_source_domains():
    result = await read_status("get_dns_conditional_presets", "pl")
    presets = conditional_block_manager.get_presets()
    assert result.success and result.details["total"] == len(presets)
    source = next(row for row in presets if row["preset_id"] == "banking_protection")
    displayed = next(
        row
        for row in result.details["preview"]
        if row["preset_id"] == source["preset_id"]
    )
    assert displayed == {
        "preset_id": source["preset_id"],
        "name": "Ochrona bankowości",
        "trigger_count": source["trigger_count"],
        "blocked_count": source["blocked_count"],
        "timeout_minutes": source["timeout_minutes"],
    }


async def test_activation_read_keeps_only_unexpired_timers_and_bounds_details(
    monkeypatch,
):
    now = datetime.now(UTC)
    rows = [
        ConditionalActivation(
            rule_id=str(minutes),
            rule_name=f"Bank {minutes}",
            zone_id="guest",
            source_ip="192.0.2.1",
            trigger_domain="private.example",
            expires_at=now + timedelta(minutes=minutes),
        )
        for minutes in (10, 5, 6, -1, 7, 8, 9)
    ]
    read = AsyncMock(side_effect=[rows, [], OSError("private DB error")])
    monkeypatch.setattr(conditional_block_manager, "get_active_activations", read)
    result = await read_status("get_dns_conditional_activations", "en")
    read.assert_awaited_once_with(require_complete=True, primary_only=True)
    assert (
        result.success
        and result.details["total"] == 6
        and result.details["preview_limited"]
    )
    assert [row["rule_name"] for row in result.details["preview"]] == [
        "Bank 5",
        "Bank 6",
        "Bank 7",
        "Bank 8",
        "Bank 9",
    ]
    assert "private" not in result.model_dump_json()
    assert "192.0.2.1" not in result.model_dump_json()
    assert "Bank 5" in result.message and "Bank 10" not in result.message
    empty = await read_status("get_dns_conditional_activations", "en")
    failed = await read_status("get_dns_conditional_activations", "pl")
    assert empty.success and empty.details["total"] == 0
    assert not failed.success and not failed.details and "niedostępny" in failed.message


async def test_conditional_dns_counts_only_enabled_matching_rules_and_their_timers(
    monkeypatch,
):
    rules = AsyncMock(
        return_value=[
            ConditionalRule(
                rule_id="a",
                name="private-rule",
                mode="always",
                blocked_domains=["example.com"],
            ),
            ConditionalRule(
                rule_id="b", name="private-rule", blocked_domains=["example.com"]
            ),
            ConditionalRule(
                rule_id="c",
                name="private-rule",
                blocked_domains=["example.com"],
                enabled=False,
            ),
            ConditionalRule(
                rule_id="d", name="private-rule", blocked_domains=["other.example"]
            ),
        ]
    )
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    active = AsyncMock(
        return_value=[
            ConditionalActivation(
                rule_id=identifier,
                rule_name="private-rule",
                zone_id="private-zone",
                source_ip="192.0.2.1",
                trigger_domain="private.example",
                expires_at=expiry,
            )
            for identifier in ("a", "b", "c", "d", "orphan")
        ]
    )
    monkeypatch.setattr(conditional_block_manager, "get_rules", rules)
    monkeypatch.setattr(conditional_block_manager, "get_active_activations", active)
    kernel = AsyncMock(return_value=None)
    monkeypatch.setattr(
        dns_conditional_status, "observe_conditional_forwarding", kernel
    )
    op = "get_dns_conditional_status"
    answer = await read_status(op, "en", target="sub.example.com")
    assert answer.success and answer.details == {
        "enabled_always": 1,
        "enabled_triggered": 1,
        "domain": "sub.example.com",
        "active_triggered_records": 1,
    }
    assert "private" not in answer.model_dump_json()
    assert "192.0.2.1" not in answer.model_dump_json()
    assert "could not be checked" in answer.message
    rules.assert_awaited_once_with(require_complete=True, primary_only=True)
    active.assert_awaited_once_with(require_complete=True, primary_only=True)

    active.side_effect = OSError("private-error")
    partial = await read_status(op, "pl")
    assert partial.success and "active_triggered_records" not in partial.details
    assert "niedostępny" in partial.message
    rules.side_effect = OSError("private-error")
    unavailable = await read_status(op, "pl")
    assert not unavailable.success and not unavailable.details


async def test_conditional_dns_checks_only_chains_for_matching_activations(monkeypatch):
    rules = [
        ConditionalRule(
            rule_id="bank",
            name="Bank",
            blocked_domains=["example.com"],
            blocked_ports_tcp=["1234"],
        ),
        ConditionalRule(rule_id="other", name="Other", blocked_domains=["example.net"]),
    ]
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    records = [
        ConditionalActivation(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            zone_id="private-zone",
            source_ip="192.0.2.1",
            trigger_domain="private.example",
            expires_at=expiry,
            iptables_chain=f"address_{rule.rule_id}",
            iptables_port_chain=(
                f"port_{rule.rule_id}" if rule.blocked_ports_tcp else None
            ),
        )
        for rule in rules
    ]
    monkeypatch.setattr(
        conditional_block_manager, "get_rules", AsyncMock(return_value=rules)
    )
    monkeypatch.setattr(
        conditional_block_manager,
        "get_active_activations",
        AsyncMock(return_value=records),
    )
    monkeypatch.setattr(
        dns_conditional_status,
        "observe_conditional_forwarding",
        AsyncMock(return_value=Counter(address_bank=9, address_other=100)),
    )
    result = await read_status(
        "get_dns_conditional_status", "pl", target="sub.example.com"
    )
    assert result.success
    assert result.details["forwarding"] == {
        "address_chains_expected": 1,
        "address_chains_attached": 1,
        "port_chains_expected": 1,
        "port_chains_attached": 0,
        "drop_counter_packets": 9,
    }
    assert "w całym zakresie" in result.message
    assert "private" not in result.model_dump_json()
    assert "address_bank" not in result.model_dump_json()
