from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime

from ...infrastructure.logging.logger_factory import get_module_logger
from .catalog import AICatalog
from .models import SCOPE_RANK, AIAccessPolicy, AIAccessRule

_logger = get_module_logger(__name__)

MANAGED_BY = "ai-access"


@dataclass(frozen=True)
class PlannedList:

    key: str
    name: str
    list_type: str
    domains: tuple[str, ...]


@dataclass(frozen=True)
class PlannedAssignment:

    list_key: str
    scope: str
    target: str | None
    action: str


@dataclass(frozen=True)
class PlannedPageRule:

    rule_id: str
    scope: str
    target: str | None
    blocked: frozenset[str]
    allowed: frozenset[str]


@dataclass
class Plan:

    lists: dict[str, PlannedList] = field(default_factory=dict)
    assignments: list[PlannedAssignment] = field(default_factory=list)
    page_rules: list[PlannedPageRule] = field(default_factory=list)
    active_rule_ids: list[str] = field(default_factory=list)

    def page_digest(self) -> str:
        doc = sorted(
            [r.rule_id, r.scope, r.target or "", sorted(r.blocked), sorted(r.allowed)]
            for r in self.page_rules
        )
        return hashlib.sha256(
            json.dumps(doc, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def digest(self) -> str:
        doc = {
            "lists": [
                [pl.key, pl.name, pl.list_type, list(pl.domains)]
                for pl in sorted(self.lists.values(), key=lambda p: p.key)
            ],
            "assignments": sorted(
                [a.list_key, a.scope, a.target or "", a.action]
                for a in self.assignments
            ),
            "page_rules": sorted(
                [
                    r.rule_id,
                    r.scope,
                    r.target or "",
                    sorted(r.blocked),
                    sorted(r.allowed),
                ]
                for r in self.page_rules
            ),
        }
        return hashlib.sha256(
            json.dumps(doc, sort_keys=True).encode("utf-8")
        ).hexdigest()


def rule_active(rule: AIAccessRule, now: datetime) -> bool:
    if not rule.enabled:
        return False
    if rule.schedule is None:
        return True
    try:
        return bool(rule.schedule.is_active(now))
    except Exception as exc:  # pragma: no cover
        _logger.warning("AI rule %s: schedule check failed (%s)", rule.rule_id, exc)
        return True


def _label(rule: AIAccessRule) -> str:
    if rule.scope == "all":
        return "everyone"
    target = rule.target or ""
    if rule.scope == "device" and ":" not in target:
        target = target[:8]
    return f"{rule.scope} {target}"


def _split(
    rule: AIAccessRule, every: set[str], chosen: set[str], restricted_above: bool
) -> tuple[set[str], set[str]]:
    if rule.mode == "block_all":
        return set(every), set()
    if rule.mode == "allow_all":
        return set(), (set(every) if restricted_above else set())
    return every - chosen, (chosen & every if restricted_above else set())


def _domains_for(
    rule: AIAccessRule, catalog: AICatalog, restricted_above: bool
) -> tuple[set[str], set[str]]:
    return _split(
        rule,
        catalog.all_domains(),
        catalog.domains_of(rule.services),
        restricted_above,
    )


def _page_services_for(
    rule: AIAccessRule, catalog: AICatalog, restricted_above: bool
) -> tuple[set[str], set[str]]:
    return _split(
        rule, catalog.page_service_ids(), set(rule.services), restricted_above
    )


def _merge_roles(
    active: list[AIAccessRule],
    halves: dict[str, tuple[set[str], set[str]]],
    role_members: dict[str, set[str]] | None,
) -> None:
    role_rules = [r for r in active if r.scope == "role"]
    for rule in role_rules:
        block, allow = halves[rule.rule_id]
        if not allow:
            continue
        for other in role_rules:
            if other is rule:
                continue
            if role_members is not None and not (
                role_members.get(rule.target or "", set())
                & role_members.get(other.target or "", set())
            ):
                continue
            allow -= halves[other.rule_id][0]
        halves[rule.rule_id] = (block, allow)


def build_plan(
    policy: AIAccessPolicy,
    catalog: AICatalog,
    now: datetime,
    role_members: dict[str, set[str]] | None = None,
) -> Plan:
    plan = Plan()
    active = [r for r in policy.rules if rule_active(r, now)]
    plan.active_rule_ids = sorted(r.rule_id for r in active)

    halves: dict[str, tuple[set[str], set[str]]] = {}
    page_halves: dict[str, tuple[set[str], set[str]]] = {}
    for rule in active:
        rank = SCOPE_RANK[rule.scope]
        restricted_above = any(
            SCOPE_RANK[o.scope] < rank and o.mode != "allow_all" for o in active
        )
        halves[rule.rule_id] = _domains_for(rule, catalog, restricted_above)
        page_halves[rule.rule_id] = _page_services_for(rule, catalog, restricted_above)

    _merge_roles(active, halves, role_members)
    _merge_roles(active, page_halves, role_members)

    for rule in sorted(active, key=lambda r: (SCOPE_RANK[r.scope], r.rule_id)):
        block, allow = halves[rule.rule_id]
        target = None if rule.scope == "all" else rule.target
        label = _label(rule)
        for half, domains, list_type in (
            ("block", block, "blacklist"),
            ("allow", allow, "whitelist"),
        ):
            if not domains:
                continue
            key = f"{rule.rule_id}:{half}"
            word = "blocked" if half == "block" else "allowed"
            plan.lists[key] = PlannedList(
                key=key,
                name=f"AI access: {label} ({word})"[:100],
                list_type=list_type,
                domains=tuple(sorted(domains)),
            )
            plan.assignments.append(
                PlannedAssignment(
                    list_key=key, scope=rule.scope, target=target, action=half
                )
            )
        page_block, page_allow = page_halves[rule.rule_id]
        if page_block or page_allow:
            plan.page_rules.append(
                PlannedPageRule(
                    rule_id=rule.rule_id,
                    scope=rule.scope,
                    target=target,
                    blocked=frozenset(page_block),
                    allowed=frozenset(page_allow),
                )
            )
    return plan


def _scope_order(
    *,
    zone_ids: list[str],
    roles: list[str] | None,
    username: str | None,
    device_uuid: str | None,
) -> list[tuple[str, str | None]]:
    order: list[tuple[str, str | None]] = []
    if device_uuid:
        order.append(("device", device_uuid))
    if username:
        order.append(("user", username))
    order.extend(("role", r) for r in sorted(set(roles or [])))
    order.extend(("zone", z) for z in sorted(set(zone_ids)))
    order.append(("all", None))
    return order


def _page_hit(
    plan: Plan, service_id: str, scope: str, target: str | None
) -> tuple[bool, str] | None:
    for rule in plan.page_rules:
        if rule.scope != scope or (rule.target or None) != (target or None):
            continue
        if service_id in rule.allowed:
            return True, rule.rule_id
        if service_id in rule.blocked:
            return False, rule.rule_id
    return None


def decide(
    plan: Plan,
    catalog: AICatalog,
    service_id: str,
    *,
    zone_id: str | None = None,
    roles: list[str] | None = None,
    username: str | None = None,
    device_uuid: str | None = None,
    zone_ids: list[str] | None = None,
) -> tuple[bool, str | None]:
    svc = catalog.get(service_id)
    if svc is None:
        return True, None
    zones = list(zone_ids or []) + ([zone_id] if zone_id else [])
    order = _scope_order(
        zone_ids=zones, roles=roles, username=username, device_uuid=device_uuid
    )
    if svc.in_page:
        for scope, target in order:
            page = _page_hit(plan, service_id, scope, target)
            if page is not None:
                return page
        return True, None
    probe = svc.domains[0]

    def _hit(scope: str, target: str | None) -> tuple[bool, str] | None:
        found = [
            a
            for a in plan.assignments
            if a.scope == scope
            and (a.target or None) == (target or None)
            and probe in plan.lists[a.list_key].domains
        ]
        if not found:
            return None
        allow = [a for a in found if a.action == "allow"]
        chosen = allow[0] if allow else found[0]
        return bool(allow), chosen.list_key.split(":", 1)[0]

    for scope, target in order:
        hit = _hit(scope, target)
        if hit is not None:
            return hit
    return True, None


def blocked_page_services(
    plan: Plan,
    catalog: AICatalog,
    *,
    zone_ids: list[str] | None = None,
    roles: list[str] | None = None,
    username: str | None = None,
    device_uuid: str | None = None,
) -> list[str]:
    if not plan.page_rules:
        return []
    return sorted(
        sid
        for sid in catalog.page_service_ids()
        if not decide(
            plan,
            catalog,
            sid,
            zone_ids=zone_ids,
            roles=roles,
            username=username,
            device_uuid=device_uuid,
        )[0]
    )


__all__ = [
    "MANAGED_BY",
    "Plan",
    "PlannedAssignment",
    "PlannedList",
    "PlannedPageRule",
    "blocked_page_services",
    "build_plan",
    "decide",
    "rule_active",
]
