import importlib
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter.models import (
    CategoryAction,
    ConditionalRuleMode,
    DomainCategory,
)

se = importlib.import_module("api.network.dns_filter.schedule_evaluator")


class _Sched:
    def __init__(self, active):
        self.active = active

    def is_active(self, now):
        return self.active


def _rule(action=CategoryAction.BLOCK, schedule=None):
    return SimpleNamespace(action=action, schedule=schedule)


def test_active_set_and_hash():
    now = datetime.now(UTC)
    assignments = [
        SimpleNamespace(assignment_id="a1", enabled=True),
        SimpleNamespace(assignment_id="a2", enabled=False),
        SimpleNamespace(assignment_id="a3", enabled=True),
    ]
    resolved = {
        "a1": SimpleNamespace(
            category_rules={
                DomainCategory.ADULT: _rule(),
                "games": _rule(schedule=_Sched(False)),
                "news": _rule(action=CategoryAction.ALLOW),
                "social_networks": _rule(schedule=_Sched(True)),
            }
        ),
        "a2": SimpleNamespace(category_rules={"adult": _rule()}),
    }
    active = se.schedule_active_set(assignments, resolved, now)
    assert active == {("a1", "adult"), ("a1", "social_networks")}
    assert se.hash_active_set(active) == se.hash_active_set(
        set(sorted(active, reverse=True))
    )
    assert se.hash_active_set(active) != se.hash_active_set(set())


@pytest.fixture
def env(monkeypatch):
    cat = SimpleNamespace(
        _initialized=True,
        list_policy_assignments=AsyncMock(
            return_value=[
                SimpleNamespace(assignment_id="a1", enabled=True, policy_id="parental"),
                SimpleNamespace(assignment_id="a2", enabled=True, policy_id="parental"),
            ]
        ),
        list_policies=AsyncMock(
            return_value=[
                SimpleNamespace(
                    policy_id="parental",
                    category_rules=[
                        SimpleNamespace(
                            category=DomainCategory.ADULT,
                            action=CategoryAction.BLOCK,
                            schedule=None,
                        )
                    ],
                )
            ]
        ),
        _build_zone_inputs=AsyncMock(return_value=({}, {}, {})),
    )
    dfm = SimpleNamespace(
        _initialized=True, apply_all_zones=AsyncMock(return_value=True)
    )
    cond = SimpleNamespace(
        _initialized=True,
        get_rules=AsyncMock(
            return_value=[
                SimpleNamespace(
                    enabled=True,
                    mode=ConditionalRuleMode.ALWAYS,
                    rule_id="r1",
                    schedule=None,
                ),
                SimpleNamespace(
                    enabled=False,
                    mode=ConditionalRuleMode.ALWAYS,
                    rule_id="r2",
                    schedule=None,
                ),
                SimpleNamespace(
                    enabled=True,
                    mode=ConditionalRuleMode.TRIGGERED,
                    rule_id="r3",
                    schedule=None,
                ),
                SimpleNamespace(
                    enabled=True,
                    mode=ConditionalRuleMode.ALWAYS,
                    rule_id="r4",
                    schedule=_Sched(False),
                ),
            ]
        ),
        _apply_always_rules=AsyncMock(),
        _regenerate_conditional_config=AsyncMock(),
        _safe_reload_unbound=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(
        importlib.import_module("api.network.dns_filter.category_manager"),
        "category_manager",
        cat,
    )
    monkeypatch.setattr(
        importlib.import_module("api.network.dns_filter.manager"),
        "dns_filter_manager",
        dfm,
    )
    monkeypatch.setattr(
        importlib.import_module("api.network.dns_filter.conditional_manager"),
        "conditional_block_manager",
        cond,
    )
    ua = importlib.import_module("api.auth.user_context.auth")
    monkeypatch.setattr(
        ua.user_context_authenticator,
        "get_active_session_records",
        AsyncMock(return_value=[{"username": "kid", "ip_address": "10.0.0.5"}, "junk"]),
    )
    store = importlib.import_module("api.browser.store")
    monkeypatch.setattr(
        store, "live_browser_addresses", AsyncMock(return_value=[("kid", "10.0.0.6")])
    )
    category_manager = importlib.import_module(
        "api.network.dns_filter.category_manager"
    )

    async def zone_inputs(*, require_zones):
        owners = {}
        await category_manager.CategoryManager._add_session_ips(
            owners, require_complete=require_zones
        )
        await category_manager.CategoryManager._add_browser_session_ips(
            owners, require_complete=require_zones
        )
        return {}, {}, owners

    cat._build_zone_inputs.side_effect = zone_inputs
    guardian = importlib.import_module("api.auth.guardian")
    grants = {"kid": {"a.example"}}
    monkeypatch.setattr(
        guardian, "active_grants", AsyncMock(side_effect=lambda **_: dict(grants))
    )
    holders = [{"kid": {"chan"}}]
    monkeypatch.setattr(
        guardian, "entry_grant_holders", AsyncMock(side_effect=lambda: holders[0])
    )
    events = importlib.import_module("api.browser.events")
    notified: list = []
    monkeypatch.setattr(
        events,
        "notify_browser_policy_dirty",
        lambda users, reason: notified.append((set(users), reason)),
    )
    ai = importlib.import_module("api.network.ai_access.service")
    monkeypatch.setattr(ai, "reconcile", AsyncMock(return_value="digest1"))
    role_members = AsyncMock(return_value={"child": {"kid"}})
    monkeypatch.setattr(
        "api.auth.roles.store.role_store.dns_members_by_role", role_members
    )
    return SimpleNamespace(
        cat=cat,
        dfm=dfm,
        cond=cond,
        grants=grants,
        holders=holders,
        notified=notified,
        ai=ai,
        role_members=role_members,
    )


async def test_tick_applies_on_change_only(env):
    ev = se.ScheduleEvaluator()
    assert await ev.tick() is True
    env.cat.list_policy_assignments.assert_awaited_once()
    env.cat.list_policies.assert_awaited_once()
    env.dfm.apply_all_zones.assert_awaited_once_with(persist_state=False)
    env.cond._safe_reload_unbound.assert_awaited_once()
    assert await ev.tick() is False
    assert env.dfm.apply_all_zones.await_count == 1
    env.grants.clear()
    env.holders[0] = {}
    assert await ev.tick() is True
    assert env.notified == [({"kid"}, "entry_grant")]


async def test_tick_reads_each_session_source_once_and_uses_effective_addresses(env):
    ua = importlib.import_module("api.auth.user_context.auth")
    portal = ua.user_context_authenticator.get_active_session_records
    store = importlib.import_module("api.browser.store")
    browser = store.live_browser_addresses
    portal.return_value = [{"username": "kid", "ip_address": "10.0.0.6"}]
    ev = se.ScheduleEvaluator()
    assert await ev.tick() is True
    portal.assert_awaited_once_with(require_complete=True)
    browser.assert_awaited_once_with(require_complete=True)
    portal.return_value = []
    assert await ev.tick() is False
    browser.return_value = []
    assert await ev.tick() is True
    assert env.dfm.apply_all_zones.await_count == 2


async def test_tick_retries_changed_role_addresses_after_membership_read_failure(env):
    ev = se.ScheduleEvaluator()
    assert await ev.tick() is True
    published = ev._last_active_hash
    env.role_members.side_effect = OSError("role source unavailable")
    assert await ev.tick() is False
    assert ev._last_active_hash == published
    env.dfm.apply_all_zones.assert_awaited_once()

    env.role_members.side_effect = None
    env.role_members.return_value = {"assisted": {"kid"}}
    assert await ev.tick() is True
    assert ev._last_active_hash != published


async def test_tick_failures_retry(env):
    ev = se.ScheduleEvaluator()
    env.dfm.apply_all_zones.return_value = False
    assert await ev.tick() is False
    env.dfm.apply_all_zones.side_effect = RuntimeError("x")
    assert await ev.tick() is False
    env.dfm.apply_all_zones.side_effect = None
    env.dfm.apply_all_zones.return_value = True
    assert await ev.tick() is True
    env.cond._safe_reload_unbound.assert_awaited_once()


async def test_conditional_reload_retries_without_republishing_categories(env):
    ev = se.ScheduleEvaluator()
    env.cond._safe_reload_unbound.return_value = False
    assert await ev.tick() is False
    assert ev._last_active_hash is None
    env.cond._safe_reload_unbound.side_effect = RuntimeError("reload")
    assert await ev.tick() is False
    env.cond._safe_reload_unbound.side_effect = None
    env.cond._safe_reload_unbound.return_value = True
    assert await ev.tick() is True
    env.dfm.apply_all_zones.assert_awaited_once_with(persist_state=False)
    assert env.cond._safe_reload_unbound.await_count == 3
    env.cond._apply_always_rules.assert_awaited_with(require_applied=True)
    env.cond._regenerate_conditional_config.assert_awaited_with(require_valid=True)


async def test_reverted_inputs_restore_the_already_published_stage(env):
    ev = se.ScheduleEvaluator()
    assert await ev.tick() is True
    env.grants.clear()
    env.cond._safe_reload_unbound.return_value = False
    assert await ev.tick() is False
    env.grants["kid"] = {"a.example"}
    env.cond._safe_reload_unbound.return_value = True
    assert await ev.tick() is True
    assert env.dfm.apply_all_zones.await_count == 3
    assert env.cond._safe_reload_unbound.await_count == 3


@pytest.mark.parametrize(
    "failed_read",
    [
        "assignments",
        "policies",
        "conditional",
        "portal",
        "browser",
        "grants",
        "ai",
        "devices",
    ],
)
async def test_tick_retries_source_failure_without_publishing(env, failed_read):
    ev = se.ScheduleEvaluator()
    assert await ev.tick() is True
    published = ev._last_active_hash
    ua = importlib.import_module("api.auth.user_context.auth")
    store = importlib.import_module("api.browser.store")
    guardian = importlib.import_module("api.auth.guardian")
    sources = {
        "assignments": env.cat.list_policy_assignments,
        "policies": env.cat.list_policies,
        "conditional": env.cond.get_rules,
        "portal": ua.user_context_authenticator.get_active_session_records,
        "browser": store.live_browser_addresses,
        "grants": guardian.active_grants,
        "ai": env.ai.reconcile,
        "devices": env.cat._build_zone_inputs,
    }
    source = sources[failed_read]
    previous_side_effect = source.side_effect
    source.side_effect = RuntimeError("read unavailable")
    env.grants.clear()
    assert await ev.tick() is False
    assert ev._last_active_hash == published
    env.dfm.apply_all_zones.assert_awaited_once()
    env.cond._safe_reload_unbound.assert_awaited_once()
    source.side_effect = previous_side_effect
    assert await ev.tick() is True
    assert ev._last_active_hash != published


async def test_tick_defers_when_enabled_assignment_has_no_confirmed_policy(env):
    ev = se.ScheduleEvaluator()
    env.cat.list_policies.return_value = []
    assert await ev.tick() is False
    assert ev._last_active_hash is None
    env.dfm.apply_all_zones.assert_not_called()


async def test_shared_policy_schedule_is_evaluated_for_both_assignments(env):
    schedule = _Sched(False)
    env.cat.list_policies.return_value[0].category_rules[0].schedule = schedule
    now = datetime.now(UTC)
    assert await se._category_schedule_signature(env.cat, now) == set()
    schedule.active = True
    assert await se._category_schedule_signature(env.cat, now) == {
        ("a1", "adult"),
        ("a2", "adult"),
    }


async def test_tick_skips_until_managers_ready(env):
    env.dfm._initialized = False
    assert await se.ScheduleEvaluator().tick() is False
    env.cat._initialized = False
    assert await se.ScheduleEvaluator().tick() is False
    env.dfm.apply_all_zones.assert_not_awaited()
