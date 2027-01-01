#!/usr/bin/env python3

from unittest.mock import AsyncMock

import pytest

from api.detection.fraud_analyzer import FraudAnalyzer
from api.detection.models import CorrelationType, PushProtectionRule


def _rule(**kw) -> PushProtectionRule:
    defaults = {
        "name": "Banking Protection",
        "trigger_domain": "mbank.pl",
        "correlation_type": CorrelationType.NONE,
        "blocked_domains": ["teamviewer.com"],
        "enabled": True,
    }
    defaults.update(kw)
    return PushProtectionRule(**defaults)


class _FakeDB:

    async def scan(self, cursor=0, match="", count=100):
        return (0, ["push_subscription:1"])

    async def get(self, key):
        return {"user_uuid": "admin", "client_ip": "192.168.1.4"}

    async def mget(self, keys):
        return [await self.get(k) for k in keys]

    async def rpush(self, *a, **k):
        return 1


@pytest.mark.asyncio
async def test_sni_source_propagates_to_dispatch(monkeypatch):
    fa = FraudAnalyzer()
    monkeypatch.setattr(fa, "_get_rules", AsyncMock(return_value=[_rule()]))
    send = AsyncMock()
    block = AsyncMock()
    monkeypatch.setattr(fa, "_send_webpush", send)
    monkeypatch.setattr(fa, "_trigger_conditional_block", block)

    await fa.check_fraud_trigger("online.mbank.pl", "192.168.1.4", source="sni")

    send.assert_awaited_once()
    assert send.await_args.kwargs.get("source") == "sni"
    block.assert_awaited_once()


@pytest.mark.asyncio
async def test_default_source_is_dns(monkeypatch):
    fa = FraudAnalyzer()
    monkeypatch.setattr(fa, "_get_rules", AsyncMock(return_value=[_rule()]))
    send = AsyncMock()
    monkeypatch.setattr(fa, "_send_webpush", send)
    monkeypatch.setattr(fa, "_trigger_conditional_block", AsyncMock())

    await fa.check_fraud_trigger("mbank.pl", "192.168.1.4")

    assert send.await_args.kwargs.get("source") == "dns"


@pytest.mark.asyncio
async def test_block_is_unconditional_without_voip(monkeypatch):
    fa = FraudAnalyzer()
    rule = _rule(correlation_type=CorrelationType.UDP_VOICE)
    monkeypatch.setattr(fa, "_get_rules", AsyncMock(return_value=[rule]))
    monkeypatch.setattr(fa, "_check_voip_conntrack", AsyncMock(return_value=False))
    send = AsyncMock()
    block = AsyncMock()
    monkeypatch.setattr(fa, "_send_webpush", send)
    monkeypatch.setattr(fa, "_trigger_conditional_block", block)

    await fa.check_fraud_trigger("mbank.pl", "192.168.1.4")

    block.assert_awaited_once()
    send.assert_awaited_once()


@pytest.mark.asyncio
async def test_voice_only_rule_stays_gated_without_voip(monkeypatch):
    fa = FraudAnalyzer()
    rule = _rule(correlation_type=CorrelationType.UDP_VOICE, blocked_domains=[])
    monkeypatch.setattr(fa, "_get_rules", AsyncMock(return_value=[rule]))
    monkeypatch.setattr(fa, "_check_voip_conntrack", AsyncMock(return_value=False))
    send = AsyncMock()
    block = AsyncMock()
    monkeypatch.setattr(fa, "_send_webpush", send)
    monkeypatch.setattr(fa, "_trigger_conditional_block", block)

    await fa.check_fraud_trigger("mbank.pl", "192.168.1.4")

    block.assert_not_awaited()
    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_voice_only_rule_alerts_with_active_voip(monkeypatch):
    fa = FraudAnalyzer()
    rule = _rule(correlation_type=CorrelationType.UDP_VOICE, blocked_domains=[])
    monkeypatch.setattr(fa, "_get_rules", AsyncMock(return_value=[rule]))
    monkeypatch.setattr(fa, "_check_voip_conntrack", AsyncMock(return_value=True))
    send = AsyncMock()
    monkeypatch.setattr(fa, "_send_webpush", send)
    monkeypatch.setattr(fa, "_trigger_conditional_block", AsyncMock())

    await fa.check_fraud_trigger("mbank.pl", "192.168.1.4")

    send.assert_awaited_once()


@pytest.mark.asyncio
async def test_remote_desktop_ports_thread_into_conditional_rule(monkeypatch):
    import api.detection.fraud_analyzer as fa_mod

    fa = FraudAnalyzer()
    rule = _rule(
        correlation_type=CorrelationType.NONE,
        blocked_domains=[],
        block_remote_desktop_ports=True,
    )

    created = {}

    class _Mgr:
        async def get_rule(self, rule_id):
            return None

        async def create_rule(self, cr_data):
            from api.network.dns_filter.models import ConditionalRule

            created["tcp"] = list(cr_data.blocked_ports_tcp)
            created["udp"] = list(cr_data.blocked_ports_udp)
            return ConditionalRule(
                name=cr_data.name,
                blocked_domains=cr_data.blocked_domains,
                blocked_ports_tcp=cr_data.blocked_ports_tcp,
                blocked_ports_udp=cr_data.blocked_ports_udp,
                timeout_minutes=cr_data.timeout_minutes,
            )

        async def activate_rule(self, **kw):
            return None

    class _SetDB(_FakeDB):
        async def set(self, *a, **k):
            return True

    monkeypatch.setattr(fa_mod, "db", _SetDB())
    import api.network.dns_filter.conditional_manager as cm_mod

    monkeypatch.setattr(cm_mod, "conditional_block_manager", _Mgr())

    await fa._trigger_conditional_block("192.168.1.4", rule)

    assert "3389" in created["tcp"]
    assert "5900:5906" in created["tcp"]
    assert created["udp"] == ["3389"]


@pytest.mark.asyncio
async def test_non_bank_sni_does_not_dispatch(monkeypatch):
    fa = FraudAnalyzer()
    monkeypatch.setattr(fa, "_get_rules", AsyncMock(return_value=[_rule()]))
    send = AsyncMock()
    monkeypatch.setattr(fa, "_send_webpush", send)
    monkeypatch.setattr(fa, "_trigger_conditional_block", AsyncMock())

    await fa.check_fraud_trigger("example.com", "192.168.1.4", source="sni")

    send.assert_not_awaited()


@pytest.mark.asyncio
async def test_audit_event_carries_source_tag(monkeypatch):
    fa = FraudAnalyzer()
    audit = AsyncMock()
    monkeypatch.setattr("api.detection.fraud_analyzer.db", _FakeDB())
    monkeypatch.setattr("api.detection.fraud_analyzer.audit_logger", audit)

    await fa._send_webpush("192.168.1.4", _rule(), source="sni")

    audit.log_security_event.assert_awaited_once()
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["source"] == "sni"


@pytest.mark.asyncio
async def test_dispatch_sni_triggers_fraud_when_enabled(monkeypatch):
    import api.detection.fraud_analyzer as fa_mod
    from api.network.tls_fingerprint.capture import TLSCaptureBackend

    check = AsyncMock()
    enforce = AsyncMock()
    monkeypatch.setattr(fa_mod.fraud_analyzer, "check_fraud_trigger", check)
    monkeypatch.setattr(fa_mod.fraud_analyzer, "enforce_blocked_tool_sni", enforce)

    backend = TLSCaptureBackend()
    await backend._dispatch_sni("192.168.1.4", "5.6.7.8", "mbank.pl", "off", True)

    check.assert_awaited_once_with("mbank.pl", "192.168.1.4", source="sni")
    enforce.assert_awaited_once_with("mbank.pl", "192.168.1.4", "5.6.7.8")


@pytest.mark.asyncio
async def test_dispatch_sni_skips_fraud_when_disabled(monkeypatch):
    import api.detection.fraud_analyzer as fa_mod
    from api.network.tls_fingerprint.capture import TLSCaptureBackend

    check = AsyncMock()
    monkeypatch.setattr(fa_mod.fraud_analyzer, "check_fraud_trigger", check)

    backend = TLSCaptureBackend()
    await backend._dispatch_sni("192.168.1.4", "5.6.7.8", "mbank.pl", "off", False)

    check.assert_not_awaited()


@pytest.mark.asyncio
async def test_dispatch_sni_noop_on_empty_sni(monkeypatch):
    import api.detection.fraud_analyzer as fa_mod
    from api.network.tls_fingerprint.capture import TLSCaptureBackend

    check = AsyncMock()
    monkeypatch.setattr(fa_mod.fraud_analyzer, "check_fraud_trigger", check)

    backend = TLSCaptureBackend()
    await backend._dispatch_sni("192.168.1.4", "5.6.7.8", None, "monitor", True)

    check.assert_not_awaited()


def test_fraud_sni_config_knob_wired():
    from api.core.config import get_config

    val = get_config().security.FRAUD_SNI_DETECTION_ENABLED
    assert isinstance(val, bool)


def _arm(fa: FraudAnalyzer, src_ip: str, *, expires_in: float = 600.0) -> None:
    import asyncio

    fa._active_blocks[src_ip] = {
        "rule_id": "r1",
        "blocked": {"teamviewer.com"},
        "ipset_v4": "G_COND_V4_r1",
        "ipset_v6": "G_COND_V6_r1",
        "expires": asyncio.get_event_loop().time() + expires_in,
    }


@pytest.mark.asyncio
async def test_enforce_tool_sni_blocks_direct_ip(monkeypatch):
    fa = FraudAnalyzer()
    _arm(fa, "192.168.1.4")

    add = AsyncMock(return_value=True)
    flush = AsyncMock()
    audit = AsyncMock()
    monkeypatch.setattr(
        "api.network.dns_filter.dnsmasq_ipset_generator.add_ipset_member", add
    )
    monkeypatch.setattr(
        "api.network.dns_filter.conditional_l3_enforcer.flush_conntrack", flush
    )
    monkeypatch.setattr("api.detection.fraud_analyzer.audit_logger", audit)

    result = await fa.enforce_blocked_tool_sni(
        "login.teamviewer.com", "192.168.1.4", "203.0.113.5"
    )

    assert result is True
    add.assert_awaited_once_with("G_COND_V4_r1", "203.0.113.5")
    flush.assert_awaited_once_with(["192.168.1.4"], [], ["203.0.113.5"], [])
    assert audit.log_security_event.await_args.kwargs["details"]["source"] == "sni"


@pytest.mark.asyncio
async def test_enforce_tool_sni_no_active_block(monkeypatch):
    fa = FraudAnalyzer()
    add = AsyncMock()
    monkeypatch.setattr(
        "api.network.dns_filter.dnsmasq_ipset_generator.add_ipset_member", add
    )

    result = await fa.enforce_blocked_tool_sni(
        "teamviewer.com", "192.168.1.4", "203.0.113.5"
    )

    assert result is False
    add.assert_not_awaited()


@pytest.mark.asyncio
async def test_enforce_tool_sni_non_tool_sni_ignored(monkeypatch):
    fa = FraudAnalyzer()
    _arm(fa, "192.168.1.4")
    add = AsyncMock()
    monkeypatch.setattr(
        "api.network.dns_filter.dnsmasq_ipset_generator.add_ipset_member", add
    )

    result = await fa.enforce_blocked_tool_sni(
        "example.com", "192.168.1.4", "203.0.113.5"
    )

    assert result is False
    add.assert_not_awaited()


@pytest.mark.asyncio
async def test_enforce_tool_sni_expired_block_pruned(monkeypatch):
    fa = FraudAnalyzer()
    _arm(fa, "192.168.1.4", expires_in=-1.0)
    add = AsyncMock()
    monkeypatch.setattr(
        "api.network.dns_filter.dnsmasq_ipset_generator.add_ipset_member", add
    )

    result = await fa.enforce_blocked_tool_sni(
        "teamviewer.com", "192.168.1.4", "203.0.113.5"
    )

    assert result is False
    add.assert_not_awaited()
    assert "192.168.1.4" not in fa._active_blocks
