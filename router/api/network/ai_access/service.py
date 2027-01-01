from __future__ import annotations

import asyncio
import os
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ..dns_filter.device_keys import normalize_device_key
from ..policy_records import (
    PolicyUnreadableError,
    keep_unknown_rules,
    split_rows,
    warn_unknown_entries,
)
from .catalog import AICatalog, load_catalog
from .models import AIAccessPolicy, AIAccessRule
from .planner import MANAGED_BY, Plan, build_plan

_logger = get_module_logger(__name__)

POLICY_KEY = "ai_access:policy"
STATE_KEY = "ai_access:state"
LOCK_KEY = "ai_access:reconcile_lock"
LOCK_TTL_SECONDS = 120

_local_lock = asyncio.Lock()


async def load_policy(*, raise_on_invalid: bool = False) -> AIAccessPolicy:
    raw = await db.get(POLICY_KEY)
    if raw is None:
        return AIAccessPolicy()
    try:
        return AIAccessPolicy.model_validate(raw)
    except ValidationError:
        if raise_on_invalid:
            raise
        if not isinstance(raw, dict):
            raise PolicyUnreadableError from None
    rules, unknown = split_rows(raw.get("rules"), AIAccessRule)
    try:
        policy = AIAccessPolicy(rules=rules)
    except ValidationError as exc:
        raise PolicyUnreadableError from exc
    policy._unknown_entries = len(unknown)
    return policy


async def save_policy(policy: AIAccessPolicy, username: str | None) -> None:
    policy.updated_at = datetime.now(UTC)
    policy.updated_by = username
    payload = policy.model_dump(mode="json")
    raw = await db.get(POLICY_KEY)
    if raw is not None and not isinstance(raw, dict):
        raise PolicyUnreadableError
    if raw:
        _rules, unknown = split_rows(raw.get("rules"), AIAccessRule)
        payload["rules"] = keep_unknown_rules(payload["rules"], unknown)
    if await db.set(POLICY_KEY, payload) is False:
        raise RuntimeError("Could not persist AI access policy")


async def upsert_rule(rule: AIAccessRule, username: str | None) -> AIAccessPolicy:
    policy = await load_policy()
    rule.updated_at = datetime.now(UTC)
    rule.updated_by = username
    existing = policy.rule_for(rule.scope, rule.target)
    rules = [r for r in policy.rules if r.key != rule.key]
    if existing:
        rule.rule_id = existing.rule_id
    rules.append(rule)
    new_policy = AIAccessPolicy(rules=rules)
    await save_policy(new_policy, username)
    return new_policy


async def delete_rule(rule_id: str, username: str | None) -> AIAccessRule | None:
    policy = await load_policy()
    gone = next((r for r in policy.rules if r.rule_id == rule_id), None)
    if gone is None:
        return None
    await save_policy(
        AIAccessPolicy(rules=[r for r in policy.rules if r.rule_id != rule_id]),
        username,
    )
    return gone


def audit_target_details(scope: str, target: str | None) -> dict[str, str]:
    if not target:
        return {}
    if scope == "user":
        return {"target_username": target}
    if scope == "zone":
        return {"zone_id": target}
    if scope == "device" and normalize_device_key(target) and ":" in target:
        return {"device_mac": target}
    return {}


async def _audit_removed(rule: AIAccessRule, username: str | None, reason: str) -> None:
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="ai_access_rule_deleted",
            username=username,
            details={
                "rule_id": rule.rule_id,
                "scope": rule.scope,
                "target": rule.target,
                "reason": reason,
                **audit_target_details(rule.scope, rule.target),
            },
            severity="medium",
        )
    except Exception as exc:
        _logger.warning("AI access audit of %s failed: %s", rule.rule_id, exc)


def _target_key(scope: str, target: str | None) -> str:
    if scope == "device":
        return normalize_device_key(target) or ""
    return target or ""


async def forget_target(scope: str, target: str, username: str | None = None) -> int:
    try:
        key = _target_key(scope, target)
        if not key:
            return 0
        policy = await load_policy()
        gone = [r for r in policy.rules if r.scope == scope and r.target == key]
        if not gone:
            return 0
        await save_policy(
            AIAccessPolicy(rules=[r for r in policy.rules if r not in gone]),
            username,
        )
        for rule in gone:
            await _audit_removed(rule, username, f"{scope}_removed")
        try:
            await reconcile(force=True)
        except Exception as exc:
            _logger.warning(
                "AI access reconcile after forgetting %s failed: %s", scope, exc
            )
        return len(gone)
    except Exception as exc:
        _logger.warning("AI access: forgetting %s %s failed: %s", scope, target, exc)
        return 0


async def move_device_target(
    old_key: str, new_key: str, username: str | None = None
) -> bool:
    try:
        old = normalize_device_key(old_key)
        new = normalize_device_key(new_key)
        if not old or not new or old == new:
            return False
        policy = await load_policy()
        rule = policy.rule_for("device", old)
        if rule is None or policy.rule_for("device", new) is not None:
            return False
        moved = rule.model_copy(update={"target": new})
        moved.updated_at = datetime.now(UTC)
        moved.updated_by = username
        rules = [moved if r.rule_id == rule.rule_id else r for r in policy.rules]
        await save_policy(AIAccessPolicy(rules=rules), username)
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="ai_access_rule_saved",
                username=username,
                details={
                    "rule_id": rule.rule_id,
                    "scope": "device",
                    "target": new,
                    "previous_target": old,
                    "reason": "device_merged",
                    **audit_target_details("device", new),
                },
                severity="medium",
            )
        except Exception as exc:
            _logger.warning("AI access audit of %s failed: %s", rule.rule_id, exc)
        try:
            await reconcile(force=True)
        except Exception as exc:
            _logger.warning("AI access reconcile after device move failed: %s", exc)
        return True
    except Exception as exc:
        _logger.warning("AI access: moving device rule %s failed: %s", old_key, exc)
        return False


async def _role_members() -> dict[str, set[str]] | None:
    try:
        from ...auth.roles.store import role_store

        return await role_store.members_by_role()
    except Exception as exc:
        _logger.debug("role membership unavailable for AI plan: %s", exc)
        return None


async def current_plan(
    now: datetime | None = None,
    *,
    require_complete: bool = False,
) -> tuple[AIAccessPolicy, AICatalog, Plan]:
    if require_complete:
        from ...auth.roles.store import role_store

        (raw,) = await db.mget_confirmed_records([POLICY_KEY])
        policy = (
            AIAccessPolicy.model_validate(raw) if raw is not None else AIAccessPolicy()
        )
        slugs = sorted(
            {
                rule.target
                for rule in policy.rules
                if rule.enabled and rule.scope == "role" and rule.target
            }
        )
        memberships = await asyncio.gather(
            *(role_store.members(slug, require_complete=True) for slug in slugs)
        )
        role_members = dict(zip(slugs, memberships, strict=True))
    else:
        policy = await load_policy()
        role_members = await _role_members()
    catalog = load_catalog()
    plan = build_plan(
        policy,
        catalog,
        now or datetime.now(UTC),
        role_members=role_members,
    )
    return policy, catalog, plan


async def _state() -> dict[str, Any]:
    raw = await db.get(STATE_KEY)
    return raw if isinstance(raw, dict) else {}


def _applied(state: dict[str, Any]) -> str | None:
    digest = state.get("digest")
    if not digest:
        return None
    return f"{digest}.{int(state.get('revision') or 0)}"


async def _drifted(plan: Plan, key_to_id: dict[str, str]) -> bool:
    from ..dns_filter.manager import dns_filter_manager as mgr

    if set(key_to_id) != set(plan.lists):
        return True
    for key, planned in plan.lists.items():
        current = await mgr.get_custom_list(key_to_id[key])
        if (
            current is None
            or current.created_by != MANAGED_BY
            or current.list_type.value != planned.list_type
            or current.name != planned.name
            or sorted(current.domains) != list(planned.domains)
        ):
            return True
    expected = sorted(
        (key_to_id[a.list_key], a.scope, a.target or "", a.action)
        for a in plan.assignments
    )
    found = sorted(
        (
            a.list_id or "",
            a.scope.value,
            a.target or "",
            a.action.value if a.enabled else "disabled",
        )
        for a in await mgr.list_assignments()
        if a.created_by == MANAGED_BY
    )
    return expected != found


async def reconcile(*, force: bool = False, now: datetime | None = None) -> str | None:
    from ..dns_filter.manager import dns_filter_manager

    if not getattr(dns_filter_manager, "_initialized", False):
        return None
    try:
        policy, _, plan = await current_plan(now)
    except PolicyUnreadableError:
        _logger.error("AI access policy not read, managed lists kept")
        await warn_unknown_entries("ai-access", "AI access rules cannot be read", 0)
        return _applied(await _state())
    if policy._unknown_entries:
        await warn_unknown_entries(
            "ai-access",
            "Some AI access rules are not in force",
            policy._unknown_entries,
        )
    digest = plan.digest()
    async with _local_lock:
        state = await _state()
        mapped = state.get("lists") or {}
        if (
            not force
            and state.get("digest") == digest
            and not await _drifted(plan, mapped)
        ):
            return _applied(state)
        if not await db.set_nx(LOCK_KEY, str(os.getpid()), expire=LOCK_TTL_SECONDS):
            _logger.debug("AI access reconcile already running elsewhere")
            return _applied(state)
        if not force and state.get("digest") == digest:
            _logger.warning("AI access: managed lists were edited by hand, restoring")
        try:
            new_map = await _materialize(plan, mapped)
            page_changed = state.get("page_digest") != plan.page_digest()
            state = {
                "digest": digest,
                "page_digest": plan.page_digest(),
                "revision": int(state.get("revision") or 0) + 1,
                "lists": new_map,
                "active_rules": plan.active_rule_ids,
                "applied_at": datetime.now(UTC).isoformat(),
            }
            await db.set(STATE_KEY, state)
        finally:
            await db.delete(LOCK_KEY)
    if page_changed:
        from ...browser.events import notify_browser_policy_dirty

        notify_browser_policy_dirty(reason="ai_access_page_rules")
    _logger.info(
        "AI access applied: %d lists, %d assignments, %d active rules",
        len(plan.lists),
        len(plan.assignments),
        len(plan.active_rule_ids),
    )
    return _applied(state)


async def _materialize(plan: Plan, key_to_id: dict[str, str]) -> dict[str, str]:
    from ..dns_filter.manager import dns_filter_manager
    from ..dns_filter.models import (
        CustomDomainListCreate,
        CustomDomainListUpdate,
        CustomListAction,
        CustomListAssignmentCreate,
        CustomListAssignmentScope,
        ListType,
    )

    mgr = dns_filter_manager
    managed = {
        dl.list_id: dl
        for dl in await mgr.list_custom_lists()
        if dl.created_by == MANAGED_BY
    }
    description = "Managed by the AI access page. Edits here are overwritten."

    new_map: dict[str, str] = {}
    for key, planned in plan.lists.items():
        list_type = ListType(planned.list_type)
        domains = list(planned.domains)
        list_id = key_to_id.get(key)
        current = managed.get(list_id) if list_id else None
        if current is not None and current.list_type == list_type:
            full = await mgr.get_custom_list(current.list_id)
            if (
                full is None
                or full.name != planned.name
                or sorted(full.domains) != domains
            ):
                await mgr.update_custom_list(
                    current.list_id,
                    CustomDomainListUpdate(
                        name=planned.name, description=description, domains=domains
                    ),
                )
            new_map[key] = current.list_id
            continue
        created = await mgr.create_custom_list(
            CustomDomainListCreate(
                name=planned.name,
                description=description,
                list_type=list_type,
                entry_type="domain",
                domains=domains,
            ),
            created_by=MANAGED_BY,
        )
        new_map[key] = created.list_id

    for assignment in await mgr.list_assignments():
        if assignment.created_by == MANAGED_BY:
            await mgr.delete_assignment(assignment.assignment_id)

    scope_field = {
        "zone": "zone_id",
        "role": "role",
        "user": "username",
        "device": "device_uuid",
    }
    for pa in plan.assignments:
        kwargs: dict[str, Any] = {
            "list_id": new_map[pa.list_key],
            "scope": CustomListAssignmentScope(pa.scope),
            "action": CustomListAction(pa.action),
        }
        if pa.scope in scope_field:
            kwargs[scope_field[pa.scope]] = pa.target
        await mgr.create_assignment(
            CustomListAssignmentCreate(**kwargs), created_by=MANAGED_BY
        )

    keep = set(new_map.values())
    for list_id in managed:
        if list_id not in keep:
            await mgr.delete_custom_list(list_id)
    return new_map


async def browser_page_controls(
    *,
    username: str | None,
    roles: list[str] | None,
    zone_ids: list[str] | None = None,
    device_uuid: str | None = None,
) -> list[dict[str, Any]]:
    from .planner import blocked_page_services

    try:
        _policy, catalog, plan = await current_plan()
    except Exception as exc:
        _logger.warning("AI page controls unavailable: %s", exc)
        return []
    out: list[dict[str, Any]] = []
    for sid in blocked_page_services(
        plan,
        catalog,
        zone_ids=zone_ids,
        roles=roles,
        username=username,
        device_uuid=device_uuid,
    ):
        svc = catalog.get(sid)
        if svc is None:
            continue
        for control in svc.page_controls:
            out.append({"service": sid, **control.to_json()})
    return out


async def status() -> dict[str, Any]:
    state = await _state()
    return {
        "applied_at": state.get("applied_at"),
        "active_rules": state.get("active_rules") or [],
        "managed_lists": len(state.get("lists") or {}),
    }


__all__ = [
    "LOCK_KEY",
    "POLICY_KEY",
    "STATE_KEY",
    "audit_target_details",
    "browser_page_controls",
    "current_plan",
    "delete_rule",
    "forget_target",
    "load_policy",
    "move_device_target",
    "reconcile",
    "save_policy",
    "status",
    "upsert_rule",
]
