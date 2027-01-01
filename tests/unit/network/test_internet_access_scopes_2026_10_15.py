from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import ValidationError

from api.network.internet_access import service
from api.network.internet_access.enforce import (
    ZONE_CLOSED,
    ProfileIndex,
    destination_allowed,
    effective_rule,
)
from api.network.internet_access.learning import InternetLearning
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
    InternetRuleInput,
)
from api.network.internet_access.planner import (
    ActiveRule,
    build_plan,
    decide,
    most_restrictive,
)

P1 = "0123456789abcdef"
P2 = "fedcba9876543210"
KID_PHONE = "aa:bb:cc:dd:ee:01"
KID_TABLET = "aa:bb:cc:dd:ee:02"
DAD_PHONE = "aa:bb:cc:dd:ee:03"
NOW = datetime(2026, 10, 15, 12, tzinfo=UTC)


def _profiles():
    return [
        InternetProfile(profile_id=P1, name="School", domains=["school.example"]),
        InternetProfile(
            profile_id=P2,
            name="Updates",
            domains=["update.vendor.com"],
            cidrs=["1.1.1.0/24"],
            ports=[443],
        ),
    ]


def _policy(*rules) -> InternetPolicy:
    return InternetPolicy(profiles=_profiles(), rules=list(rules))


def _rule(scope, target, mode, profiles=(), **kw) -> InternetRule:
    return InternetRule(
        scope=scope, target=target, mode=mode, profiles=list(profiles), **kw
    )


def test_person_and_role_targets_are_validated():
    assert _rule("user", "kid", "block_all").target == "kid"
    assert _rule("role", "child", "block_all").target == "child"
    with pytest.raises(ValidationError):
        _rule("user", "bad name", "block_all")
    with pytest.raises(ValidationError):
        _rule("role", "", "block_all")
    _policy(_rule("user", "iot", "block_all"), _rule("zone", "iot", "allow_all"))


def test_suggestions_are_off_by_default():
    assert _rule("zone", "iot", "block_all").learn is False
    body = InternetRuleInput(scope="zone", target="iot", mode="block_all")
    assert body.learn is False


def test_person_rule_reaches_the_devices_they_own():
    plan = build_plan(
        _policy(_rule("user", "kid", "block_all")),
        NOW,
        user_macs={"kid": [KID_PHONE, "AA-BB-CC-DD-EE-02"], "dad": [DAD_PHONE]},
    )
    assert decide(plan, zone_id="trusted", mac=KID_PHONE)[0] == "block_all"
    assert decide(plan, zone_id="trusted", mac=KID_TABLET)[0] == "block_all"
    assert decide(plan, zone_id="trusted", mac=DAD_PHONE) == ("allow_all", None)
    assert plan.any_rule


def test_precedence_device_then_person_then_role_then_zone():
    plan = build_plan(
        _policy(
            _rule("zone", "trusted", "block_all"),
            _rule("role", "child", "allowlist", [P1]),
            _rule("user", "kid", "allowlist", [P2]),
            _rule("device", KID_TABLET, "allow_all"),
        ),
        NOW,
        user_macs={"kid": [KID_PHONE, KID_TABLET], "sis": ["aa:bb:cc:dd:ee:09"]},
        role_members={"child": {"kid", "sis"}},
    )
    assert decide(plan, zone_id="trusted", mac=KID_TABLET)[0] == "allow_all"
    mode, rule = decide(plan, zone_id="trusted", mac=KID_PHONE)
    assert (mode, rule.profiles) == ("allowlist", (P2,))
    mode, rule = decide(plan, zone_id="trusted", mac="aa:bb:cc:dd:ee:09")
    assert (mode, rule.profiles) == ("allowlist", (P1,))
    assert decide(plan, zone_id="trusted", mac=DAD_PHONE)[0] == "block_all"


def test_sleeping_person_rule_falls_back_to_the_role():
    never = {
        d: []
        for d in (
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        )
    }
    plan = build_plan(
        _policy(
            _rule("user", "kid", "allow_all", schedule=never),
            _rule("role", "child", "block_all"),
        ),
        NOW,
        user_macs={"kid": [KID_PHONE]},
        role_members={"child": {"kid"}},
    )
    assert decide(plan, zone_id=None, mac=KID_PHONE)[0] == "block_all"


def test_several_roles_give_the_strictest():
    a = ActiveRule("a", "allowlist", (P1, P2))
    b = ActiveRule("b", "allowlist", (P2,))
    assert most_restrictive([a, b]) == ActiveRule("a", "allowlist", (P2,))
    assert most_restrictive([a, ActiveRule("c", "allowlist", ())]).mode == "block_all"
    assert most_restrictive([a, ActiveRule("d", "block_all", ())]).rule_id == "d"
    assert most_restrictive([None, ActiveRule("e", "allow_all", ())]).rule_id == "e"
    assert most_restrictive([None, None]) is None

    plan = build_plan(
        _policy(
            _rule("role", "child", "allowlist", [P1, P2]),
            _rule("role", "school", "allowlist", [P1]),
        ),
        NOW,
        user_macs={"kid": [KID_PHONE]},
        role_members={"child": {"kid"}, "school": {"kid"}},
    )
    mode, rule = decide(plan, zone_id=None, mac=KID_PHONE)
    assert (mode, rule.profiles) == ("allowlist", (P1,))
    assert plan.memberships == {"kid": ("child", "school")}


def test_ownership_change_changes_the_digest():
    policy = _policy(_rule("user", "kid", "block_all"))
    before = build_plan(policy, NOW, user_macs={"kid": [KID_PHONE]})
    after = build_plan(policy, NOW, user_macs={"kid": [KID_PHONE, KID_TABLET]})
    assert before.digest() != after.digest()


def _gate_plan():
    return build_plan(
        _policy(
            _rule("zone", "iot", "allowlist", [P2]),
            _rule("user", "kid", "block_all"),
            _rule("device", KID_TABLET, "allow_all"),
        ),
        NOW,
        user_macs={"kid": [KID_PHONE]},
    )


def test_effective_rule_combines_device_zone_and_person():
    plan = _gate_plan()
    rule = effective_rule(plan, zone_ids=["iot"], macs=[DAD_PHONE])
    assert rule.mode == "allowlist"
    assert effective_rule(plan, zone_ids=["iot"], macs=[KID_TABLET]).mode == (
        "allow_all"
    )
    rule = effective_rule(plan, zone_ids=["iot"], macs=[KID_TABLET], username="kid")
    assert rule.mode == "block_all"
    assert effective_rule(plan) is None
    assert effective_rule(None, zone_ids=["iot"]) is None


def test_closed_zone_is_block_all_whatever_the_rules():
    rule = effective_rule(
        _gate_plan(), zone_ids=["guest"], macs=[KID_TABLET], closed_zones={"guest"}
    )
    assert rule == ActiveRule(ZONE_CLOSED, "block_all", ())
    rule = effective_rule(None, zone_ids=["guest"], closed_zones=["guest"])
    assert rule.mode == "block_all"


def test_destination_matching():
    profiles = {p.profile_id: p for p in _profiles()}
    allow = ActiveRule("r", "allowlist", (P2,))
    index = ProfileIndex(profiles)
    assert index.allows(allow, host="update.vendor.com", port=443)
    assert index.allows(allow, host="cdn.update.vendor.com.", port=443)
    assert not index.allows(allow, host="vendor.com", port=443)
    assert not index.allows(allow, host="update.vendor.com", port=80)
    assert index.allows(allow, ip="1.1.1.7", port=443)
    assert not index.allows(allow, ip="9.9.9.9", port=443)
    assert not index.allows(allow, ip="2001:db8::1", port=443)
    assert not index.allows(allow, ip="not-an-ip", port=443)
    any_port = ActiveRule("r", "allowlist", (P1,))
    assert destination_allowed(any_port, profiles, host="www.school.example", port=1)
    assert destination_allowed(None, profiles, host="x.example", port=1)
    assert destination_allowed(
        ActiveRule("r", "allow_all", ()), profiles, host="x", port=1
    )
    assert not destination_allowed(
        ActiveRule("r", "block_all", ()), profiles, host="school.example", port=1
    )
    assert not index.allows(
        ActiveRule("r", "allowlist", ("1111111111111111",)), host="a.b", port=1
    )


class _MemDb:
    def __init__(self, rows=None):
        self.rows: dict[str, object] = dict(rows or {})

    async def get(self, key, *a, **kw):
        return self.rows.get(key)

    async def set(self, key, value, *a, **kw):
        self.rows[key] = value
        return True

    async def delete(self, key, *a, **kw):
        self.rows.pop(key, None)
        return True


async def test_switching_learn_off_forgets_at_once():
    db = _MemDb()
    forget = AsyncMock()
    with (
        patch.object(service, "db", db),
        patch("api.network.internet_access.learning.forget", forget),
    ):
        await service.upsert_rule(_rule("zone", "iot", "block_all", learn=True), "a")
        forget.assert_not_awaited()
        await service.upsert_rule(_rule("zone", "iot", "block_all", learn=False), "a")
        rule_id = InternetPolicy(**db.rows[service.POLICY_KEY]).rules[0].rule_id
        forget.assert_awaited_once_with(rule_id)


async def test_forget_target_removes_a_person_rule():
    db = _MemDb(
        {
            service.POLICY_KEY: _policy(
                _rule("user", "kid", "block_all"), _rule("role", "child", "block_all")
            ).model_dump(mode="json")
        }
    )
    with (
        patch.object(service, "db", db),
        patch("api.network.internet_access.learning.forget", AsyncMock()),
        patch.object(service, "reconcile", AsyncMock()) as reconcile,
        patch.object(service, "_audit_removed", AsyncMock()) as audited,
    ):
        assert await service.forget_target("user", "kid", "admin") == 1
        assert await service.forget_target("user", "nobody", "admin") == 0
    left = InternetPolicy(**db.rows[service.POLICY_KEY]).rules
    assert [(r.scope, r.target) for r in left] == [("role", "child")]
    reconcile.assert_awaited_once()
    assert audited.await_args.args[2] == "user_deleted"


def test_entity_ref_names_the_principal():
    assert service.entity_ref("device", KID_PHONE) == {"device_mac": KID_PHONE}
    assert service.entity_ref("zone", "iot") == {"zone_id": "iot"}
    assert service.entity_ref("user", "kid") == {"target_username": "kid"}
    assert service.entity_ref("role", "child") == {"role": "child"}


async def test_principal_inputs_reads_owners_and_members():
    policy = _policy(
        _rule("user", "kid", "block_all"),
        _rule("role", "child", "block_all"),
        _rule("user", "off", "block_all", enabled=False),
    )
    owned = {"kid": [KID_PHONE.upper()], "sis": [KID_TABLET]}
    with (
        patch(
            "api.auth.roles.store.role_store.members_by_role",
            AsyncMock(return_value={"child": {"sis"}, "other": {"x"}}),
        ),
        patch(
            "api.devices.ownership.device_ownership_manager.get_user_devices",
            AsyncMock(side_effect=lambda u, **_kw: owned.get(u, [])),
        ),
    ):
        user_macs, role_members = await service.principal_inputs(policy)
    assert role_members == {"child": {"sis"}}
    assert user_macs == {"kid": [KID_PHONE], "sis": [KID_TABLET]}
    assert await service.principal_inputs(_policy()) == ({}, {})


async def test_principal_inputs_survives_a_failed_role_read(monkeypatch):
    monkeypatch.setattr(service, "_known_members", {})
    policy = _policy(_rule("role", "child", "block_all"))
    with patch(
        "api.auth.roles.store.role_store.members_by_role",
        AsyncMock(side_effect=RuntimeError("redis")),
    ):
        assert await service.principal_inputs(policy) == ({}, {})


async def test_learning_maps_person_and_role_rules_to_owned_macs():
    learning = InternetLearning()
    kid = _rule("user", "kid", "block_all", learn=True)
    child = _rule("role", "child", "block_all", learn=True)
    with patch(
        "api.network.infrastructure.lease_lookup.resolve_ips_for_mac",
        AsyncMock(side_effect=lambda mac: ["10.0.0.5"] if mac == KID_PHONE else []),
    ):
        await learning.refresh_targets(
            [child, kid],
            {},
            user_macs={"kid": [KID_PHONE], "sis": [KID_TABLET]},
            role_members={"child": {"kid", "sis"}},
        )
    targets = learning._targets
    assert targets.by_mac == {KID_PHONE: kid.rule_id, KID_TABLET: child.rule_id}
    assert targets.rule_for("10.0.0.5") == kid.rule_id


async def test_zone_states_follow_the_rules():
    zones = [
        SimpleNamespace(zone_id="iot", internet_access=True),
        SimpleNamespace(zone_id="guest", internet_access=True),
        SimpleNamespace(zone_id="kids", internet_access=True),
        SimpleNamespace(zone_id="lab", internet_access=False),
        SimpleNamespace(zone_id="trusted", internet_access=True),
    ]
    never = {
        d: []
        for d in (
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        )
    }
    policy = _policy(
        _rule("zone", "iot", "allowlist", [P2]),
        _rule("zone", "guest", "block_all"),
        _rule("zone", "kids", "block_all", schedule=never),
        _rule("zone", "lab", "allow_all"),
    )
    with patch.object(service, "load_policy", AsyncMock(return_value=policy)):
        states = await service.zone_internet_states(zones, NOW)
    assert states["iot"]["state"] == "allowlist"
    assert states["guest"]["state"] == "blocked"
    assert states["kids"] == {
        "state": "on",
        "rule_id": policy.rule_for("zone", "kids").rule_id,
        "rule_active": False,
        "scheduled": True,
    }
    assert states["lab"]["state"] == "off"
    assert states["trusted"] == {
        "state": "on",
        "rule_id": None,
        "rule_active": False,
        "scheduled": False,
    }


async def test_zone_states_without_the_policy_report_the_zone_flag():
    zones = [
        SimpleNamespace(zone_id="iot", internet_access=True),
        SimpleNamespace(zone_id="lab", internet_access=False),
    ]
    with patch.object(
        service, "load_policy", AsyncMock(side_effect=RuntimeError("redis"))
    ):
        states = await service.zone_internet_states(zones)
    assert states["iot"]["state"] == "on" and states["iot"]["rule_id"] is None
    assert states["lab"]["state"] == "off"
