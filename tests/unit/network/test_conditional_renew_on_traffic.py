from __future__ import annotations

import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter import dnsmasq_ipset_generator as gen
from api.network.dns_filter.conditional_l3_enforcer import recent_flow_in
from api.network.dns_filter.conditional_manager import ConditionalBlockManager
from api.network.dns_filter.models import (
    ConditionalActivation,
    ConditionalRule,
    ConditionalRuleMode,
)

BANK = "193.0.2.10"
OTHER = "198.51.100.7"
T = 7440


def _tcp(remaining: int, dst: str = BANK, state: str = "ESTABLISHED") -> str:
    return (
        f"tcp      6 {remaining} {state} src=192.168.1.50 dst={dst} sport=51000 "
        f"dport=443 src={dst} dst=203.0.113.1 sport=443 dport=51000 [ASSURED] "
        "mark=0 use=1"
    )


def _udp(dst: str = BANK) -> str:
    return (
        f"udp      17 118 src=192.168.1.50 dst={dst} sport=50000 dport=443 "
        f"src={dst} dst=203.0.113.1 sport=443 dport=50000 [ASSURED] mark=0 use=1"
    )


def test_a_tcp_session_that_moved_data_inside_the_window_counts():
    assert recent_flow_in(_tcp(T - 60), {BANK}, 300, T)


def test_an_open_but_idle_socket_does_not_count():
    assert not recent_flow_in(_tcp(T - 3600), {BANK}, 300, T)


def test_quic_traffic_counts():
    assert recent_flow_in(_udp(), {BANK}, 300, T)


def test_traffic_to_another_host_does_not_count():
    assert not recent_flow_in(_tcp(T - 5, dst=OTHER), {BANK}, 300, T)


def test_a_closing_connection_does_not_count():
    assert not recent_flow_in(_tcp(100, state="TIME_WAIT"), {BANK}, 300, T)


def test_garbage_lines_are_ignored():
    text = "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been shown.\n"
    assert not recent_flow_in(text, {BANK}, 300, T)


def _rule(**kw) -> ConditionalRule:
    base: dict = {
        "rule_id": "11111111-2222-3333-4444-555555555555",
        "name": "fraud",
        "trigger_domains": ["mbank.pl", "pkobp.pl"],
        "blocked_domains": ["anydesk.com"],
        "timeout_minutes": 5,
    }
    base.update(kw)
    return ConditionalRule(**base)


def test_long_domain_lists_are_split_under_the_dnsmasq_line_limit():
    domains = [f"verylongremotedesktophostname{i}.example.com" for i in range(150)]
    lines = gen._ipset_lines(domains, "A,B")
    assert len(lines) > 1
    assert all(len(line) <= gen._IPSET_LINE_MAX_CHARS for line in lines)
    assert all(line.startswith("nftset=/") and line.endswith("/A,B") for line in lines)
    assert [d for line in lines for d in line[8:-4].split("/")] == domains


def test_a_short_list_stays_on_one_line():
    assert gen._ipset_lines(["a.pl", "b.pl"], "A,B") == ["nftset=/a.pl/b.pl/A,B"]


async def _render(rules: list[ConditionalRule], tmp_path: Path) -> str:
    target = tmp_path / "ipset-conditional.conf"
    with (
        patch.object(gen, "DNSMASQ_IPSET_CONF", str(target)),
        patch.object(gen, "ensure_ipset_exists", AsyncMock()),
    ):
        await gen.sync_dnsmasq_ipsets(rules)
    return target.read_text()


@pytest.mark.asyncio
async def test_trigger_domains_feed_the_shared_trigger_ipset(tmp_path):
    text = await _render([_rule()], tmp_path)
    assert (
        f"nftset=/mbank.pl/pkobp.pl/4#inet#gadnet#{gen.TRIGGER_IPSET_V4},"
        f"6#inet#gadnet#{gen.TRIGGER_IPSET_V6}" in text
    )


@pytest.mark.asyncio
async def test_two_rules_naming_the_same_bank_share_one_line(tmp_path):
    second = _rule(rule_id="99999999-2222-3333-4444-555555555555")
    text = await _render([_rule(), second], tmp_path)
    assert text.count("mbank.pl") == 1


@pytest.mark.asyncio
async def test_always_on_rules_contribute_no_triggers(tmp_path):
    text = await _render([_rule(mode=ConditionalRuleMode.ALWAYS)], tmp_path)
    assert gen.TRIGGER_IPSET_V4 not in text


@pytest.mark.asyncio
@pytest.mark.skipif(shutil.which("dnsmasq") is None, reason="needs dnsmasq")
async def test_generated_ipset_config_passes_dnsmasq_test(tmp_path):
    many = [f"host{i}.example.com" for i in range(120)]
    text = await _render([_rule(blocked_domains=many)], tmp_path)
    conf = tmp_path / "check.conf"
    conf.write_text(text)
    result = subprocess.run(
        ["dnsmasq", "--test", f"--conf-file={conf}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def _activation(rule: ConditionalRule, age_minutes: int) -> ConditionalActivation:
    now = datetime.now(UTC)
    return ConditionalActivation(
        activation_id="act-1",
        rule_id=rule.rule_id,
        rule_name=rule.name,
        zone_id="default",
        source_ip="192.168.1.50",
        trigger_domain="mbank.pl",
        activated_at=now - timedelta(minutes=age_minutes),
        expires_at=now,
    )


async def _decide(
    *,
    flow: bool,
    age_minutes: int = 5,
    enabled: bool = True,
    cap: int = 120,
):
    rule = _rule()
    activation = _activation(rule, age_minutes)
    mgr = ConditionalBlockManager()
    mgr._initialized = True
    cfg = MagicMock(DNS_COND_RENEW_ON_TRAFFIC=enabled, DNS_COND_RENEW_MAX_MINUTES=cap)
    probe = AsyncMock(return_value=flow)
    extend = AsyncMock(return_value=activation)
    mod = "api.network.dns_filter.conditional_manager"
    with (
        patch(f"{mod}.DNSConfig", return_value=cfg),
        patch(f"{mod}.get_ipset_members", AsyncMock(return_value=[BANK])),
        patch(f"{mod}.has_recent_flow", probe),
        patch.object(mgr, "_get_activation", AsyncMock(return_value=activation)),
        patch.object(mgr, "get_rule", AsyncMock(return_value=rule)),
        patch.object(mgr, "extend_timeout", extend),
    ):
        renewed = await mgr._renew_on_traffic("act-1")
    return renewed, probe, extend


@pytest.mark.asyncio
async def test_a_live_session_renews_the_block():
    renewed, probe, extend = await _decide(flow=True)
    assert renewed
    extend.assert_awaited_once_with("act-1")
    assert probe.await_args.args[2] == 5 * 60


@pytest.mark.asyncio
async def test_no_traffic_lets_the_block_expire():
    renewed, _, extend = await _decide(flow=False)
    assert not renewed
    extend.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_cap_ends_renewal_by_traffic():
    renewed, probe, extend = await _decide(flow=True, age_minutes=121)
    assert not renewed
    probe.assert_not_awaited()
    extend.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_zero_cap_means_no_cap():
    renewed, _, _ = await _decide(flow=True, age_minutes=600, cap=0)
    assert renewed


@pytest.mark.asyncio
async def test_the_operator_can_turn_renewal_off():
    renewed, probe, _ = await _decide(flow=True, enabled=False)
    assert not renewed
    probe.assert_not_awaited()
