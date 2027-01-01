from __future__ import annotations

import asyncio

import pytest
from _cov_detection_helpers import FakeAudit, FakeDB, FakeProc

from api.detection import fraud_analyzer as fa_mod
from api.detection.models import CorrelationType, PushProtectionRule
from api.network.dns_filter import conditional_l3_enforcer as l3_mod
from api.network.dns_filter import conditional_manager as cm_mod
from api.network.dns_filter import dnsmasq_ipset_generator as ipset_mod


def _rule(**kw) -> PushProtectionRule:
    base = {
        "rule_id": "r1",
        "name": "Bank",
        "trigger_domain": "bank.example",
        "correlation_type": CorrelationType.NONE,
    }
    base.update(kw)
    return PushProtectionRule(**base)


@pytest.fixture
def env(monkeypatch):
    db = FakeDB()
    audit = FakeAudit()
    monkeypatch.setattr(fa_mod, "db", db)
    monkeypatch.setattr(fa_mod, "audit_logger", audit)
    pushes: list[dict] = []

    async def _notify(_db, **kw):
        pushes.append(kw)
        return 3

    async def _admins(_db):
        return frozenset({"admin-uuid"})

    monkeypatch.setattr(fa_mod, "notify_targets", _notify)
    monkeypatch.setattr(fa_mod, "active_admin_uuids", _admins)
    return db, audit, pushes


async def test_get_rules_loads_enabled_rules_and_caches(env):
    db, _a, _p = env
    db.data["push_protection_rule:a"] = _rule(rule_id="a").model_dump(mode="json")
    db.data["push_protection_rule:b"] = _rule(rule_id="b", enabled=False).model_dump(
        mode="json"
    )
    db.data["push_protection_rule:c"] = None
    an = fa_mod.FraudAnalyzer()
    rules = await an._get_rules()
    assert [r.rule_id for r in rules] == ["a"]
    db.data.clear()
    assert [r.rule_id for r in await an._get_rules()] == ["a"]


async def test_get_rules_redis_failure_returns_empty(env):
    db, _a, _p = env
    db.fail_on.add("scan")
    assert await fa_mod.FraudAnalyzer()._get_rules() == []


@pytest.mark.parametrize(
    ("rc", "out", "expected"),
    [
        (1, b"", False),
        (2, b"", False),
        (0, b"udp 17 175 src=1 dst=2 sport=5 dport=3478 bytes=10\n", True),
        (0, b"udp 17 175 src=1 dst=2 sport=5 dport=3478 [UNREPLIED]\n", False),
        (0, b"udp 17 175 src=1 dst=2 sport=5 dport=40000 [ASSURED]\n", True),
        (0, b"udp 17 175 src=1 dst=2 sport=5 dport=53 [ASSURED]\n", False),
        (0, b"\nudp 17 no-port-here\n", False),
    ],
)
async def test_voip_conntrack_heuristics(monkeypatch, rc, out, expected):
    async def _exec(*_a, **_k):
        return FakeProc(rc, out, b"err")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    assert await fa_mod.FraudAnalyzer()._check_voip_conntrack("10.0.0.5") is expected


async def test_voip_conntrack_exec_failure_is_false(monkeypatch):
    async def _exec(*_a, **_k):
        raise FileNotFoundError("doas")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    assert await fa_mod.FraudAnalyzer()._check_voip_conntrack("10.0.0.5") is False


async def test_send_webpush_targets_admins_and_audits(env, monkeypatch):
    _db, audit, pushes = env
    from api.infrastructure.notifications import alert_catalog

    monkeypatch.setattr(alert_catalog, "alert_enabled", lambda _id: True)
    await fa_mod.FraudAnalyzer()._send_webpush(
        "10.0.0.5", _rule(description="Call your bank"), source="sni"
    )
    assert len(pushes) == 1
    p = pushes[0]
    assert p["notification_type"] == "fraud_alert"
    assert p["body"] == "Call your bank"
    assert p["url"].endswith("/fraud-alert?rule=r1")
    assert p["tag"] == "gadnet-fraud-r1"
    ev = audit.calls[-1][1]
    assert ev["event_type"] == "fraud_alert_push_dispatched"
    assert ev["details"]["targets_count"] == 3
    assert ev["details"]["source"] == "sni"


async def test_send_webpush_alert_off_skips_admin_lookup(env, monkeypatch):
    _db, _audit, pushes = env
    from api.infrastructure.notifications import alert_catalog

    monkeypatch.setattr(alert_catalog, "alert_enabled", lambda _id: False)

    async def _boom(_db):
        raise AssertionError("admins must not be looked up when alert is off")

    monkeypatch.setattr(fa_mod, "active_admin_uuids", _boom)
    await fa_mod.FraudAnalyzer()._send_webpush(
        "10.0.0.5", _rule(help_topic="custom-topic")
    )
    assert pushes and "bank.example" in pushes[0]["body"]
    assert "/custom-topic?rule=r1" in pushes[0]["url"]


async def test_send_webpush_swallows_dispatch_error(env, monkeypatch):
    async def _fail(_db, **_kw):
        raise RuntimeError("queue down")

    monkeypatch.setattr(fa_mod, "notify_targets", _fail)
    await fa_mod.FraudAnalyzer()._send_webpush("10.0.0.5", _rule())


def test_remote_desktop_ports(monkeypatch):
    assert fa_mod.FraudAnalyzer._remote_desktop_ports(False) == ([], [])
    tcp, udp = fa_mod.FraudAnalyzer._remote_desktop_ports(True)
    assert tcp and all(p.replace(":", "").isdigit() for p in tcp)
    assert isinstance(udp, list)


class _FakeCM:
    def __init__(self, existing=None):
        self.existing = existing
        self.created = []
        self.activations = []

    async def get_rule(self, rule_id):
        return self.existing

    async def create_rule(self, data):
        self.created.append(data)
        return cm_mod.ConditionalRule(
            rule_id="generated-uuid",
            name=data.name,
            trigger_domains=[],
            blocked_domains=data.blocked_domains,
            blocked_ports_tcp=data.blocked_ports_tcp,
            blocked_ports_udp=data.blocked_ports_udp,
            timeout_minutes=data.timeout_minutes,
            mode=data.mode,
        )

    async def activate_rule(self, **kw):
        self.activations.append(kw)


async def test_conditional_block_creates_shadow_rule_and_arms_sni(env, monkeypatch):
    db, _a, _p = env
    cm = _FakeCM()
    monkeypatch.setattr(cm_mod, "conditional_block_manager", cm)
    an = fa_mod.FraudAnalyzer()
    an._active_blocks["10.9.9.9"] = {"expires": -1}
    rule = _rule(blocked_domains=["AnyDesk.com."], block_remote_desktop_ports=True)
    await an._trigger_conditional_block("10.0.0.5", rule)
    assert len(cm.created) == 1
    assert cm.created[0].blocked_ports_tcp
    assert "dns:conditional:rule:r1" in db.data
    assert "dns:conditional:rule:generated-uuid" in db.deleted
    assert cm.activations[0]["zone_id"] == "default"
    assert cm.activations[0]["source_ip"] == "10.0.0.5"
    entry = an._active_blocks["10.0.0.5"]
    assert entry["blocked"] == {"anydesk.com"}
    assert "10.9.9.9" not in an._active_blocks


async def test_conditional_block_syncs_changed_existing_rule(env, monkeypatch):
    db, _a, _p = env
    existing = cm_mod.ConditionalRule(
        rule_id="r1",
        name="old",
        trigger_domains=[],
        blocked_domains=["old.example"],
        timeout_minutes=5,
        mode=cm_mod.ConditionalRuleMode.TRIGGERED,
    )
    cm = _FakeCM(existing)
    monkeypatch.setattr(cm_mod, "conditional_block_manager", cm)
    await fa_mod.FraudAnalyzer()._trigger_conditional_block(
        "10.0.0.5", _rule(blocked_domains=["new.example"], block_duration_minutes=30)
    )
    saved = db.data["dns:conditional:rule:r1"]
    assert saved["blocked_domains"] == ["new.example"]
    assert saved["timeout_minutes"] == 30
    assert not cm.created


async def test_conditional_block_noop_without_targets(env, monkeypatch):
    cm = _FakeCM()
    monkeypatch.setattr(cm_mod, "conditional_block_manager", cm)
    await fa_mod.FraudAnalyzer()._trigger_conditional_block("10.0.0.5", _rule())
    assert not cm.activations


async def test_conditional_block_errors_are_contained(env, monkeypatch):
    class _Broken(_FakeCM):
        async def get_rule(self, rule_id):
            raise RuntimeError("redis down")

    monkeypatch.setattr(cm_mod, "conditional_block_manager", _Broken())
    an = fa_mod.FraudAnalyzer()
    await an._trigger_conditional_block("10.0.0.5", _rule(blocked_domains=["x.com"]))
    assert an._active_blocks == {}


async def test_check_fraud_trigger_blocks_and_alerts_unconditionally(env, monkeypatch):
    an = fa_mod.FraudAnalyzer()
    calls = []

    async def _rules():
        return [
            _rule(correlation_type=CorrelationType.UDP_VOICE, blocked_domains=["a.com"])
        ]

    async def _block(ip, rule):
        calls.append(("block", ip))

    async def _voip(ip):
        calls.append(("voip", ip))
        return False

    async def _push(ip, rule, source="dns", callers=None):
        calls.append(("push", source))

    monkeypatch.setattr(an, "_get_rules", _rules)
    monkeypatch.setattr(an, "_trigger_conditional_block", _block)
    monkeypatch.setattr(an, "_check_voip_conntrack", _voip)
    monkeypatch.setattr(an, "_send_webpush", _push)
    await an.check_fraud_trigger("Login.Bank.Example.", "10.0.0.5", source="sni")
    assert calls == [("block", "10.0.0.5"), ("voip", "10.0.0.5"), ("push", "sni")]

    calls.clear()
    await an.check_fraud_trigger("notbank.example", "10.0.0.5")
    assert calls == []


async def test_check_fraud_trigger_voip_gate_suppresses_push(env, monkeypatch):
    an = fa_mod.FraudAnalyzer()
    pushed = []

    async def _rules():
        return [_rule(correlation_type=CorrelationType.UDP_VOICE)]

    async def _voip(_ip):
        return False

    async def _push(*a, **k):
        pushed.append(a)

    monkeypatch.setattr(an, "_get_rules", _rules)
    monkeypatch.setattr(an, "_check_voip_conntrack", _voip)
    monkeypatch.setattr(an, "_send_webpush", _push)
    await an.check_fraud_trigger("bank.example", "10.0.0.5")
    assert pushed == []


@pytest.fixture
async def armed(env, monkeypatch):
    an = fa_mod.FraudAnalyzer()
    now = asyncio.get_running_loop().time()
    an._active_blocks["10.0.0.5"] = {
        "rule_id": "r1",
        "blocked": {"anydesk.com"},
        "ipset_v4": "set4",
        "ipset_v6": "set6",
        "expires": now + 600,
    }
    added, flushed = [], []

    async def _add(name, ip):
        added.append((name, ip))
        return True

    async def _flush(*args):
        flushed.append(args)

    monkeypatch.setattr(ipset_mod, "add_ipset_member", _add)
    monkeypatch.setattr(l3_mod, "flush_conntrack", _flush)
    return an, added, flushed, env[1]


async def test_sni_tool_block_v4_and_v6(armed):
    an, added, flushed, audit = armed
    assert await an.enforce_blocked_tool_sni("relay.AnyDesk.com", "10.0.0.5", "1.2.3.4")
    assert added[-1] == ("set4", "1.2.3.4")
    assert flushed[-1] == (["10.0.0.5"], [], ["1.2.3.4"], [])
    assert await an.enforce_blocked_tool_sni("anydesk.com", "10.0.0.5", "2001:db8::1")
    assert added[-1] == ("set6", "2001:db8::1")
    assert flushed[-1] == ([], ["10.0.0.5"], [], ["2001:db8::1"])
    assert "fraud_sni_tool_blocked" in audit.events()


async def test_sni_tool_block_negative_paths(armed, monkeypatch):
    an, added, _f, _a = armed
    assert not await an.enforce_blocked_tool_sni("anydesk.com", "10.0.0.99", "1.2.3.4")
    assert not await an.enforce_blocked_tool_sni("example.org", "10.0.0.5", "1.2.3.4")
    assert not await an.enforce_blocked_tool_sni("anydesk.com", "10.0.0.5", "nope")
    assert added == []

    async def _fail(*_a):
        raise RuntimeError("ipset")

    monkeypatch.setattr(ipset_mod, "add_ipset_member", _fail)
    assert not await an.enforce_blocked_tool_sni("anydesk.com", "10.0.0.5", "1.2.3.4")

    an._active_blocks["10.0.0.5"]["expires"] = -1
    assert not await an.enforce_blocked_tool_sni("anydesk.com", "10.0.0.5", "1.2.3.4")
    assert "10.0.0.5" not in an._active_blocks
