#!/usr/bin/env python3

from __future__ import annotations

import inspect

import pytest


def test_activate_rule_acquires_lock() -> None:
    import api.network.dns_filter.conditional_manager as cm

    outer_src = inspect.getsource(cm.ConditionalBlockManager.activate_rule)
    assert "_activate_rule_guarded(" in outer_src
    src = inspect.getsource(cm.ConditionalBlockManager._activate_rule_guarded)
    assert "self._lock.acquire()" in src and "self._lock.release()" in src, (
        "D-COND-01 regression: activate_rule no longer wraps body in "
        "self._lock. Two concurrent triggers will race."
    )
    assert "_activate_rule_locked(" in src
    locked_src = inspect.getsource(cm.ConditionalBlockManager._activate_rule_locked)
    assert "_find_active_activation" in locked_src, (
        "D-COND-01 regression: activate_rule no longer re-checks "
        "_find_active_activation() inside the lock."
    )


def _trigger_manager(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    import api.network.dns_filter.conditional_manager as cm
    from api.network.dns_filter.models import ConditionalRule

    rule = ConditionalRule(
        rule_id="bank", name="Bank protection", trigger_domains=["bank.example"]
    )
    manager = cm.ConditionalBlockManager()
    manager._initialized = True
    monkeypatch.setattr(manager, "get_rules", AsyncMock(return_value=[rule]))
    monkeypatch.setattr(manager, "get_active_activations", AsyncMock(return_value=[]))
    monkeypatch.setattr(manager, "_resolve_zone", AsyncMock(return_value="trusted"))
    monkeypatch.setattr(manager, "activate_rule", AsyncMock())
    redis_set = AsyncMock(side_effect=[True, False, True])
    monkeypatch.setattr(
        cm,
        "db",
        SimpleNamespace(
            redis_backend=SimpleNamespace(client=SimpleNamespace(set=redis_set))
        ),
    )
    return cm, manager, rule, redis_set


@pytest.mark.asyncio
@pytest.mark.parametrize("at_capacity", [False, True])
async def test_check_trigger_throttles_per_rule_ip(monkeypatch, at_capacity) -> None:
    from unittest.mock import AsyncMock, call

    cm, manager, rule, redis_set = _trigger_manager(monkeypatch)
    monkeypatch.setattr(cm, "MAX_ACTIVE_TIMERS", 2)
    audit = AsyncMock()
    monkeypatch.setattr(cm.audit_logger, "log_security_event", audit)
    if at_capacity:
        manager._active_timers = {"first": object(), "second": object()}

    for address in ("192.0.2.1", "192.0.2.1", "192.0.2.2"):
        await manager.check_trigger("bank.example", address)

    assert redis_set.await_args_list == [
        call(
            f"{cm.CONDITIONAL_TRIGGER_THROTTLE_PREFIX}{rule.rule_id}:{address}",
            "1",
            ex=cm.CONDITIONAL_TRIGGER_THROTTLE_SECONDS,
            nx=True,
        )
        for address in ("192.0.2.1", "192.0.2.1", "192.0.2.2")
    ]
    if at_capacity:
        manager.activate_rule.assert_not_awaited()
        assert audit.await_count == 2
        assert all(
            c.kwargs["event_type"] == "dns_conditional_timer_capacity_exhausted"
            for c in audit.await_args_list
        )
    else:
        assert manager.activate_rule.await_args_list == [
            call(rule.rule_id, "trusted", address, "bank.example")
            for address in ("192.0.2.1", "192.0.2.2")
        ]


def test_throttle_constants_are_sane() -> None:
    import api.network.dns_filter.conditional_manager as cm

    assert 1 <= cm.CONDITIONAL_TRIGGER_THROTTLE_SECONDS <= 60
    assert 100 <= cm.MAX_ACTIVE_TIMERS <= 100_000


def test_safe_rpz_value_rejects_injection() -> None:
    from api.network.dns_filter.parsers import safe_rpz_value

    assert safe_rpz_value("example.com") == "example.com"
    assert safe_rpz_value("Example.COM.") == "example.com"
    assert safe_rpz_value("example.com\n$INCLUDE /etc/passwd") is None
    assert safe_rpz_value('foo".bar') is None
    assert safe_rpz_value("foo$bar") is None
    assert safe_rpz_value("foo;bar") is None
    assert safe_rpz_value("foo\x00bar") is None
    assert safe_rpz_value("") is None
    assert safe_rpz_value("   ") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("schedule_state", ["active", "inactive", "error"])
async def test_check_trigger_respects_schedule(monkeypatch, schedule_state) -> None:
    from api.auth.models import WeeklySchedule

    _cm, manager, rule, _redis = _trigger_manager(monkeypatch)
    rule.schedule = WeeklySchedule()

    def is_active(_self, _now):
        if schedule_state == "error":
            raise ValueError("schedule unavailable")
        return schedule_state == "active"

    monkeypatch.setattr(WeeklySchedule, "is_active", is_active)
    await manager.check_trigger("bank.example", "192.0.2.1")
    if schedule_state == "inactive":
        manager.activate_rule.assert_not_awaited()
        manager._resolve_zone.assert_not_awaited()
    else:
        manager.activate_rule.assert_awaited_once_with(
            rule.rule_id, "trusted", "192.0.2.1", "bank.example"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["active", "inactive", "error"])
async def test_unbound_config_generator_skips_inactive_schedule(
    tmp_path, monkeypatch, state
) -> None:
    from unittest.mock import AsyncMock

    from api.auth.models import WeeklySchedule
    from api.network.dns_filter.models import (
        CategoryAction,
        CategoryRule,
        DomainCategory,
        DomainFilterPolicy,
    )
    from api.network.dns_filter.unbound_config_generator import UnboundConfigGenerator

    def is_active(_self, _now):
        if state == "error":
            raise ValueError("schedule unavailable")
        return state == "active"

    monkeypatch.setattr(WeeklySchedule, "is_active", is_active)
    generator = UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"), conf_directory=str(tmp_path / "conf")
    )
    for name in (
        "generate_all_category_rpz",
        "generate_tags_config",
        "generate_rpz_zones_config",
        "_retire_legacy_rpz_conf",
        "generate_safe_search_config",
    ):
        monkeypatch.setattr(generator, name, AsyncMock(return_value=True))
    policy = DomainFilterPolicy(
        policy_id="timed",
        name="timed",
        category_rules=[
            CategoryRule(
                category=DomainCategory.ADULT,
                action=CategoryAction.BLOCK,
                schedule=WeeklySchedule(),
            )
        ],
    )

    assert await generator.generate_full_config([policy], [], {}, {}, {}) is True
    category_tags = generator.generate_rpz_zones_config.await_args.args[0]
    expected = {} if state == "inactive" else {DomainCategory.ADULT: ["timed"]}
    assert category_tags == expected


def test_idn_homograph_rejected() -> None:
    from api.network.dns_filter.parsers import (
        _find_mixed_script_label,
        normalize_domain,
    )

    assert _find_mixed_script_label("apple.com") is None
    assert _find_mixed_script_label("xn--apple-3ya.com") is None
    bad = "apрle.com"
    assert _find_mixed_script_label(bad) is not None

    assert normalize_domain(bad) is None


def test_aiohttp_timeout_includes_sock_read() -> None:
    import api.network.dns_filter.manager as mgr_mod

    src = inspect.getsource(mgr_mod.DNSFilterManager.initialize)
    assert "sock_read" in src, (
        "D-PARSER-02 regression: ClientTimeout no longer includes "
        "sock_read; slow-loris upstreams will tie up the fetcher."
    )
    assert (
        mgr_mod.DNSFilterManager.HTTP_SOCK_READ <= mgr_mod.DNSFilterManager.HTTP_TIMEOUT
    )


def test_domain_str_normalises_at_api_boundary() -> None:
    from typing import get_args, get_type_hints

    from pydantic import BaseModel, ValidationError

    from api.network.dns_filter.parsers import DomainStr

    class _T(BaseModel):
        d: DomainStr

    assert _T(d="Example.COM.").d == "example.com"
    with pytest.raises(ValidationError):
        _T(d="10.0.0.1")
    with pytest.raises(ValidationError):
        _T(d="")
    with pytest.raises(ValidationError):
        _T(d="localhost")

    args = get_args(DomainStr)
    assert args[0] is str


def test_validate_unbound_config_helper_present() -> None:
    from api.network.dns_filter import unbound_utils

    assert hasattr(unbound_utils, "validate_unbound_config")
    src = inspect.getsource(unbound_utils._reload_unbound_now)
    assert "validate_unbound_config" in src, (
        "F-DNS.2.4 regression: reload_unbound no longer pre-validates "
        "the config; broken RPZ writes will reach the daemon."
    )


def test_dsar_subject_carries_device_keys() -> None:
    from api.infrastructure.gdpr.dsar import Subject

    s = Subject()
    assert hasattr(s, "assignment_id")
    assert hasattr(s, "current_ip")
    assert s.assignment_id is None
    assert s.current_ip is None


def test_schedule_evaluator_module_loads() -> None:
    import importlib
    import sys

    se_mod = importlib.import_module("api.network.dns_filter.schedule_evaluator")
    assert se_mod is sys.modules["api.network.dns_filter.schedule_evaluator"]
    assert hasattr(se_mod, "ScheduleEvaluator")
    assert hasattr(se_mod, "schedule_active_set")
    assert hasattr(se_mod, "hash_active_set")
    assert isinstance(se_mod.schedule_evaluator, se_mod.ScheduleEvaluator)
    a = se_mod.hash_active_set({("x", "ADULT"), ("y", "SOCIAL")})
    b = se_mod.hash_active_set({("y", "SOCIAL"), ("x", "ADULT")})
    assert a == b


def test_device_scoped_games_schedule_flips_at_boundary() -> None:
    import importlib
    from datetime import UTC, datetime
    from types import SimpleNamespace

    se_mod = importlib.import_module("api.network.dns_filter.schedule_evaluator")
    from api.auth.models import WeeklySchedule
    from api.network.dns_filter.models import (
        CategoryAction,
        PolicyAssignment,
        PolicyAssignmentScope,
    )

    every_day = ["21:00-23:59"]
    sched = WeeklySchedule(
        monday=every_day,
        tuesday=every_day,
        wednesday=every_day,
        thursday=every_day,
        friday=every_day,
        saturday=every_day,
        sunday=every_day,
        timezone="UTC",
    )

    assignment = PolicyAssignment(
        assignment_id="a-games-devA",
        policy_id="kids-policy",
        scope=PolicyAssignmentScope.DEVICE,
        device_uuid="dev-A",
    )
    games_rule = SimpleNamespace(action=CategoryAction.BLOCK, schedule=sched)
    resolved = {"a-games-devA": SimpleNamespace(category_rules={"games": games_rule})}

    before = datetime(2026, 7, 6, 20, 30, tzinfo=UTC)
    after = datetime(2026, 7, 6, 21, 30, tzinfo=UTC)

    active_before = se_mod.schedule_active_set([assignment], resolved, before)
    active_after = se_mod.schedule_active_set([assignment], resolved, after)

    assert (
        "a-games-devA",
        "games",
    ) not in active_before, (
        "Games rule should NOT be blocking at 20:30 (before the 21:00 window)."
    )
    assert ("a-games-devA", "games") in active_after, (
        "Games rule MUST be blocking at 21:30 (inside the 21:00-23:59 window) "
        "for the device-scoped assignment."
    )
    assert se_mod.hash_active_set(active_before) != se_mod.hash_active_set(
        active_after
    ), "active-set hash did not change across the 21:00 boundary — the "


def test_trust_anchor_refresh_task_registered() -> None:
    import api.network.dns_filter.scheduler_tasks as st

    src = inspect.getsource(st.setup_dns_filter_scheduler)
    assert "trust_anchor_refresh_task" in src, (
        "D-PROTO-04 regression: trust-anchor refresh job no longer "
        "registered at scheduler setup."
    )
    assert "IntervalTrigger(weeks=1)" in src, (
        "D-PROTO-04 regression: trust-anchor refresh interval changed "
        "away from weekly without an explicit policy decision."
    )


def test_schedule_evaluator_task_registered() -> None:
    import api.network.dns_filter.scheduler_tasks as st

    src = inspect.getsource(st.setup_dns_filter_scheduler)
    assert "schedule_evaluator_task" in src, (
        "F-DNS.2.1 regression: schedule evaluator task no longer "
        "registered at scheduler setup."
    )
    assert "IntervalTrigger(seconds=dns_cfg.DNS_SCHEDULE_TICK_SEC)" in src, (
        "F-DNS.2.1 regression: schedule evaluator interval no longer "
        "follows DNS_SCHEDULE_TICK_SEC."
    )
    from api.core.config import DNSConfig

    default = DNSConfig.model_fields["DNS_SCHEDULE_TICK_SEC"].default_factory
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "api.core.config._get_system_value",
            lambda key, default=None, value_type=str: value_type(default),
        )
        assert default() == 60, (
            "F-DNS.2.1 regression: schedule evaluator interval changed "
            "away from 60s without an explicit policy decision."
        )


def test_sync_tags_config_split_into_locked_variant() -> None:
    import api.network.dns_filter.conditional_manager as cm

    assert hasattr(cm.ConditionalBlockManager, "_sync_tags_config")
    assert hasattr(cm.ConditionalBlockManager, "_sync_tags_config_locked")
    public_src = inspect.getsource(cm.ConditionalBlockManager._sync_tags_config)
    assert 'async with self._held("_sync_tags_config"):' in public_src
    assert "_sync_tags_config_locked" in public_src
    held_src = inspect.getsource(cm.ConditionalBlockManager._held)
    assert "async with self._lock:" in held_src


def test_conditional_rule_has_schedule_field() -> None:
    from api.network.dns_filter.models import (
        ConditionalRule,
        ConditionalRuleCreate,
        ConditionalRuleUpdate,
    )

    assert "schedule" in ConditionalRule.model_fields
    assert "schedule" in ConditionalRuleCreate.model_fields
    assert "schedule" in ConditionalRuleUpdate.model_fields


def test_query_pattern_matches_dnsmasq_ipv4() -> None:
    from api.network.dns_filter.dns_query_monitor import _QUERY_PATTERN

    line = (
        "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
        "query[HTTPS] mbank.pl from 192.168.1.4"
    )
    match = _QUERY_PATTERN.search(line)
    assert match is not None, "dnsmasq IPv4 query line did not match"
    assert match.group("rtype") == "HTTPS"
    assert match.group("domain") == "mbank.pl"
    assert match.group("src") == "192.168.1.4"


def test_query_pattern_matches_dnsmasq_ipv6_with_zone_id() -> None:
    from api.network.dns_filter.dns_query_monitor import _QUERY_PATTERN

    line = (
        "May 17 13:19:57 dnsmasq[1]: 5 fe80::1234%br-lan/53472 "
        "query[AAAA] example.com from fe80::1234%br-lan"
    )
    match = _QUERY_PATTERN.search(line)
    assert match is not None, "dnsmasq IPv6 query line did not match"
    assert match.group("rtype") == "AAAA"
    assert match.group("domain") == "example.com"
    assert match.group("src") == "fe80::1234%br-lan"


def test_query_pattern_ignores_non_query_lines() -> None:
    from api.network.dns_filter.dns_query_monitor import _QUERY_PATTERN

    non_query_lines = [
        "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 forwarded mbank.pl to 127.0.0.1#5353",
        "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 reply mbank.pl is 193.41.230.87",
        "May 17 13:19:57 dnsmasq[9803]: 633 192.168.1.4/55543 cached wp.pl is NXDOMAIN",
        "May 17 13:19:57 dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.1.4 aa:bb:cc:dd:ee:ff",
        "May 17 13:19:57 dnsmasq[1]: started, version 2.90 cachesize 150",
    ]
    for line in non_query_lines:
        assert _QUERY_PATTERN.search(line) is None, (
            f"Non-query line incorrectly matched: {line!r}. "
            "Re-introducing this match risks the dnsmasq→unbound "
            "sandwich bug (2026-05-17)."
        )


@pytest.mark.asyncio
async def test_process_line_passes_real_client_ip_to_check_trigger(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib

    mod = importlib.import_module("api.network.dns_filter.dns_query_monitor")

    captured: list[tuple[str, str]] = []

    class _StubManager:
        async def check_trigger(self, domain: str, source_ip: str) -> None:
            captured.append((domain, source_ip))

    cm_mod = importlib.import_module("api.network.dns_filter.conditional_manager")

    monkeypatch.setattr(cm_mod, "conditional_block_manager", _StubManager())

    monkeypatch.setattr(
        mod.DNSQueryMonitor,
        "_check_idn_homograph_at_query_time",
        lambda self, domain, source_ip: _noop(),
    )

    class _NoopC2:
        async def observe(self, source_ip: str, domain: str) -> None:
            pass

    c2_mod = importlib.import_module("api.network.dns_filter.c2_beacon_detector")

    monkeypatch.setattr(c2_mod, "c2_beacon_detector", _NoopC2())

    monitor = mod.DNSQueryMonitor(log_path="/tmp/unused.log")

    ipv4_line = (
        "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
        "query[A] mbank.pl from 192.168.1.4"
    )
    await monitor._process_line(ipv4_line)
    assert ("mbank.pl", "192.168.1.4") in captured, (
        "Regression: _process_line must pass the real client IPv4 to "
        "check_trigger, not 127.0.0.1 (the historical unbound.log bug)."
    )

    ipv6_line = (
        "May 17 13:19:57 dnsmasq[1]: 5 fe80::1234%br-lan/53472 "
        "query[AAAA] example.com from fe80::1234%br-lan"
    )
    await monitor._process_line(ipv6_line)
    assert ("example.com", "fe80::1234") in captured, (
        "Regression: _process_line must strip the IPv6 zone-id "
        "(`%br-lan`) before forwarding to check_trigger."
    )

    captured.clear()

    loopback_line = (
        "May 17 13:19:57 dnsmasq[9803]: 1 127.0.0.1/53 "
        "query[A] mbank.pl from 127.0.0.1"
    )
    await monitor._process_line(loopback_line)
    assert captured == [], (
        "Regression: a `from 127.0.0.1` query line must NOT trigger "
        "check_trigger — that is the dnsmasq → unbound sandwich pattern "
        "the 2026-05-17 fix moved away from."
    )

    forwarded_line = (
        "May 17 13:19:57 dnsmasq[9803]: 632 192.168.1.4/63218 "
        "forwarded mbank.pl to 127.0.0.1#5353"
    )
    await monitor._process_line(forwarded_line)
    assert captured == [], (
        "Regression: a `forwarded ... to 127.0.0.1#5353` line must "
        "NOT trigger check_trigger."
    )


async def _noop() -> None:
    pass


@pytest.mark.asyncio
async def test_get_health_distinguishes_eacces_from_format_mismatch(
    tmp_path, monkeypatch
) -> None:
    import builtins
    import importlib

    import api.network.dns_filter.conditional_manager as cm

    log = tmp_path / "dnsmasq.log"
    log.write_text(
        "May 17 13:19:57 dnsmasq[1]: 1 192.168.1.4/53 "
        "query[A] example.com from 192.168.1.4\n"
    )

    dqm_module = importlib.import_module("api.network.dns_filter.dns_query_monitor")
    monkeypatch.setattr(dqm_module, "_default_log_path", lambda: str(log))

    real_open = builtins.open

    def fake_open(path, *args, **kwargs):
        if str(path) == str(log):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)

    manager = cm.ConditionalBlockManager()
    health = await manager.get_health()

    assert health["checks"].get("log_file_exists") is True
    assert (
        health["checks"].get("log_readable") is False
    ), "log_readable must be False when /var/log/dnsmasq.log raises EACCES"

    eacces_issues = [
        i for i in health.get("issues", []) if "not readable by the gadnet" in i
    ]
    assert len(eacces_issues) == 1, (
        "Health endpoint must surface a single permission-denied issue, "
        f"not a format-mismatch — got issues: {health.get('issues')!r}"
    )

    format_mismatch_issues = [
        i for i in health.get("issues", []) if "format does not match" in i
    ]
    assert format_mismatch_issues == [], (
        "Permission denied must NOT be reported as a format mismatch — "
        "that's the misleading wording the 2026-05-17 fix removed."
    )
