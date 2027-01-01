from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

from ...infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from .models import InternetPolicy, InternetProfile, InternetRule

_logger = get_module_logger(__name__)


@dataclass(frozen=True)
class ActiveRule:
    rule_id: str
    mode: str
    profiles: tuple[str, ...]


_RESTRICTION = {"allow_all": 0, "allowlist": 1, "block_all": 2}


def most_restrictive(rules: Iterable[ActiveRule | None]) -> ActiveRule | None:
    present = [r for r in rules if r is not None]
    if not present:
        return None
    worst = max(_RESTRICTION.get(r.mode, 2) for r in present)
    picked = [r for r in present if _RESTRICTION.get(r.mode, 2) == worst]
    first = picked[0]
    if first.mode != "allowlist" or len(picked) == 1:
        return first
    shared = [
        pid for pid in first.profiles if all(pid in r.profiles for r in picked[1:])
    ]
    if not shared:
        return ActiveRule(first.rule_id, "block_all", ())
    return ActiveRule(first.rule_id, "allowlist", tuple(shared))


@dataclass
class Plan:
    zones: dict[str, ActiveRule] = field(default_factory=dict)
    devices: dict[str, ActiveRule] = field(default_factory=dict)
    profiles: dict[str, InternetProfile] = field(default_factory=dict)
    users: dict[str, ActiveRule] = field(default_factory=dict)
    roles: dict[str, ActiveRule] = field(default_factory=dict)
    memberships: dict[str, tuple[str, ...]] = field(default_factory=dict)
    games_vod: set[str] = field(default_factory=set)
    rule_versions: dict[str, datetime] = field(default_factory=dict, compare=False)
    device_policy_users: dict[str, str] = field(default_factory=dict, compare=False)

    def person_rule(self, username: str | None) -> ActiveRule | None:
        if not username:
            return None
        if username in self.users:
            return self.users[username]
        return most_restrictive(
            self.roles.get(slug) for slug in self.memberships.get(username, ())
        )

    @property
    def any_rule(self) -> bool:
        return bool(self.zones or self.devices)

    def digest(self, zone_inputs: object = None) -> str:
        doc = {
            "games_vod": sorted(self.games_vod),
            "zone_inputs": zone_inputs,
            "zones": {
                k: [v.rule_id, v.mode, v.profiles] for k, v in self.zones.items()
            },
            "devices": {
                k: [v.rule_id, v.mode, v.profiles] for k, v in self.devices.items()
            },
            "users": {
                k: [v.rule_id, v.mode, v.profiles] for k, v in self.users.items()
            },
            "roles": {
                k: [v.rule_id, v.mode, v.profiles] for k, v in self.roles.items()
            },
            "memberships": self.memberships,
            "profiles": {
                pid: [p.domains, p.cidrs, p.ports]
                for pid, p in sorted(self.profiles.items())
            },
        }
        raw = json.dumps(doc, sort_keys=True, default=list).encode()
        return hashlib.sha256(raw).hexdigest()[:16]


def rule_active(rule: InternetRule, now: datetime) -> bool:
    if not rule.enabled:
        return False
    if rule.schedule is None:
        return True
    try:
        return bool(rule.schedule.is_active(now))
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet rule {rule.rule_id}: schedule check failed: {exc}")
        return rule.mode != "games_vod"


def build_plan(
    policy: InternetPolicy,
    now: datetime,
    *,
    user_macs: Mapping[str, Iterable[str]] | None = None,
    role_members: Mapping[str, Iterable[str]] | None = None,
) -> Plan:
    plan = Plan()
    from .catalog import selected_profile_ids, selected_profiles

    profiles_by_id = {profile.profile_id: profile for profile in policy.profiles}
    all_services = sorted(
        {sid for rule in policy.rules if rule.enabled for sid in rule.services}
    )
    try:
        managed = selected_profiles(all_services) if all_services else {}
    except (OSError, ValueError, KeyError) as exc:
        _logger.error(
            "Games/VOD catalog unavailable; service destinations closed: %s", exc
        )
        managed = {}
    for rule in policy.rules:
        if not rule.enabled:
            continue
        plan.rule_versions[rule.rule_id] = rule.updated_at
        for pid in rule.profiles:
            profile = profiles_by_id.get(pid)
            if profile is not None:
                plan.profiles[pid] = profile
        mode = "allowlist" if rule.mode == "games_vod" else rule.mode
        service_profiles = (
            selected_profile_ids(rule.services) if rule.services and managed else ()
        )
        for pid in service_profiles:
            plan.profiles[pid] = managed[pid]
        if rule.mode == "games_vod":
            plan.games_vod.add(rule.target)
        if not rule_active(rule, now):
            if rule.mode == "games_vod":
                plan.devices[rule.target] = ActiveRule(rule.rule_id, "block_all", ())
            continue
        active = ActiveRule(
            rule.rule_id,
            mode,
            tuple(
                dict.fromkeys(
                    [
                        *rule.profiles,
                        *service_profiles,
                    ]
                )
            ),
        )
        if rule.scope == "device":
            plan.devices[rule.target] = active
        elif rule.scope == "user":
            plan.users[rule.target] = active
        elif rule.scope == "role":
            plan.roles[rule.target] = active
        else:
            plan.zones[rule.target] = active
    memberships: dict[str, list[str]] = {}
    for slug in sorted(plan.roles):
        for username in sorted((role_members or {}).get(slug, ())):
            memberships.setdefault(str(username), []).append(slug)
    plan.memberships = {u: tuple(s) for u, s in sorted(memberships.items())}
    if plan.users or plan.roles:
        for username, macs in sorted((user_macs or {}).items()):
            person = plan.person_rule(username)
            if person is None:
                continue
            for mac in macs:
                key = str(mac or "").strip().lower().replace("-", ":")
                if key and key not in plan.devices:
                    plan.devices[key] = person
                    plan.device_policy_users[key] = username
    return plan


def decide(
    plan: Plan, *, zone_id: str | None, mac: str | None
) -> tuple[str, ActiveRule | None]:
    device = plan.devices.get(str(mac or "").strip().lower().replace("-", ":"))
    if device is not None:
        return device.mode, device
    if zone_id and zone_id in plan.zones:
        return plan.zones[zone_id].mode, plan.zones[zone_id]
    return "allow_all", None


__all__ = [
    "ActiveRule",
    "Plan",
    "build_plan",
    "decide",
    "most_restrictive",
    "rule_active",
]
