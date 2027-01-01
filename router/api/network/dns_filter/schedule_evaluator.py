from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from .models import CategoryAction, ConditionalRuleMode, EffectiveCategoryRule

_logger = get_module_logger(__name__)


def _rule_active_now(rule: EffectiveCategoryRule | Any, now: datetime) -> bool:
    schedule = getattr(rule, "schedule", None)
    if schedule is None:
        return True
    try:
        return bool(schedule.is_active(now))
    except Exception as e:  # pragma: no cover
        _logger.warning(
            "schedule_evaluator: is_active() raised %s; treating as active "
            "(fail-open) so prior blocking does not silently lift.",
            e,
        )
        return True


def _rule_blocks(rule: EffectiveCategoryRule | Any) -> bool:
    return getattr(rule, "action", None) == CategoryAction.BLOCK


def schedule_active_set(
    assignments: list[Any],
    resolved: dict[str, Any],
    now: datetime,
) -> set[tuple[str, str]]:
    active: set[tuple[str, str]] = set()
    for assignment in assignments:
        if not getattr(assignment, "enabled", True):
            continue
        eff = resolved.get(getattr(assignment, "assignment_id", ""))
        if eff is None:
            continue
        for cat_key, rule in getattr(eff, "category_rules", {}).items():
            if not _rule_blocks(rule):
                continue
            if not _rule_active_now(rule, now):
                continue
            cat_value = getattr(cat_key, "value", str(cat_key))
            active.add((assignment.assignment_id, cat_value))
    return active


def hash_active_set(active: set[tuple[str, str]]) -> str:
    serialised = repr(sorted(active)).encode()
    return hashlib.sha256(serialised).hexdigest()


def zone_set_signature(*, require_complete: bool = False) -> set[tuple[str, str]]:
    try:
        from ..zones.manager import zone_manager

        zones = dict(getattr(zone_manager, "zones", {}) or {})
    except Exception as e:  # noqa: BLE001
        if require_complete:
            raise
        _logger.debug("schedule_evaluator: zone set unavailable: %s", e)
        return set()
    out: set[tuple[str, str]] = set()
    for zone_id, zone in zones.items():
        fields = (
            "bridge_name",
            "subnet",
            "subnet_v6",
            "ipv6_prefixes",
            "ipv6_hosts",
            "flat_mode_ip_start",
            "flat_mode_ip_end",
        )
        out.add(
            (
                "zone",
                f"{zone_id}|"
                + "|".join(str(getattr(zone, f, "") or "") for f in fields),
            )
        )
    return out


async def device_address_signature(
    *, require_complete: bool = False
) -> set[tuple[str, str]]:
    try:
        from .category_manager import CategoryManager, category_manager

        if require_complete:
            _subnets, device_ips, user_ips = await category_manager._build_zone_inputs(
                require_zones=True
            )
        else:
            _subnets, device_ips, user_ips = await category_manager._build_zone_inputs()
    except Exception as e:  # noqa: BLE001
        if require_complete:
            raise
        _logger.debug("schedule_evaluator: device addresses unavailable: %s", e)
        return set()
    out = {("device_ip", f"{key}@{ip}") for key, ip in device_ips.items()}
    for username, ips in user_ips.items():
        out.update(("owner_ip", f"{username}@{ip}") for ip in ips)
    if require_complete:
        role_ips = await CategoryManager._build_role_ips(
            user_ips, require_complete=True
        )
        out.update(
            ("role_ip", f"{slug}@{ip}") for slug, ips in role_ips.items() for ip in ips
        )
    return out


class ScheduleEvaluator:

    def __init__(self) -> None:
        self._last_active_hash: str | None = None
        self._category_applied_hash: str | None = None
        self._conditional_applied_hash: str | None = None
        self._last_entry_grants: dict[str, set[str]] | None = None
        self._tick_count = 0
        self._apply_count = 0

    async def _notify_entry_grant_changes(self) -> None:
        try:
            from ...auth.guardian import entry_grant_holders
            from ...browser.events import notify_browser_policy_dirty

            holders = await entry_grant_holders()
            if self._last_entry_grants is not None:
                changed = {
                    user
                    for user in set(holders) | set(self._last_entry_grants)
                    if holders.get(user) != self._last_entry_grants.get(user)
                }
                if changed:
                    notify_browser_policy_dirty(changed, reason="entry_grant")
            self._last_entry_grants = holders
        except Exception as e:
            _logger.debug("schedule_evaluator: entry grants unavailable: %s", e)

    async def tick(self) -> bool:
        self._tick_count += 1

        try:
            from .category_manager import category_manager
            from .conditional_manager import conditional_block_manager
            from .manager import dns_filter_manager
        except Exception as e:  # pragma: no cover
            _logger.error("schedule_evaluator: import failed: %s", e)
            return False

        if not getattr(category_manager, "_initialized", False):
            return False
        if not getattr(dns_filter_manager, "_initialized", False):
            return False

        await self._notify_entry_grant_changes()
        now = datetime.now(UTC)
        try:
            active = await _category_schedule_signature(category_manager, now)
            cond_active = await _conditional_schedule_signature(
                conditional_block_manager, now
            )
            runtime = await self._runtime_signature()
        except Exception as error:
            _logger.warning(
                "schedule_evaluator: input unavailable; deferring: %s", error
            )
            return False
        new_hash = hash_active_set(active | cond_active | runtime)
        if not await self._publish_schedule(
            new_hash, dns_filter_manager, conditional_block_manager
        ):
            return False

        self._apply_count += 1
        self._last_active_hash = new_hash
        _logger.info(
            "schedule_evaluator: schedule transition applied "
            "(category_pairs=%d, conditional_always=%d, hash=%s, "
            "total_applies=%d)",
            len(active),
            len(cond_active),
            new_hash[:12],
            self._apply_count,
        )
        return True

    async def _runtime_signature(self) -> set[tuple[str, str]]:
        from ...auth.guardian import active_grants
        from ..ai_access.service import reconcile as ai_access_reconcile

        runtime = {
            ("guardian_grant", f"{username}:{domain}")
            for username, domains in (
                await active_grants(require_complete=True)
            ).items()
            for domain in domains
        }
        ai_digest = await ai_access_reconcile()
        if ai_digest:
            runtime.add(("ai_access", ai_digest))
        runtime |= zone_set_signature(require_complete=True)
        runtime |= await device_address_signature(require_complete=True)
        return runtime

    async def _publish_schedule(
        self, digest: str, category: Any, conditional: Any
    ) -> bool:
        category_pending = digest != self._category_applied_hash
        conditional_pending = getattr(conditional, "_initialized", False) and (
            digest != self._conditional_applied_hash
        )
        if not (category_pending or conditional_pending):
            return False
        category_ok = not category_pending
        conditional_ok = not conditional_pending
        if category_pending:
            self._category_applied_hash = None
            category_ok = await _publish_categories(category)
            if category_ok:
                self._category_applied_hash = digest
        if conditional_pending:
            self._conditional_applied_hash = None
            conditional_ok = await _publish_conditional(conditional)
            if conditional_ok:
                self._conditional_applied_hash = digest
        return category_ok and conditional_ok


async def _category_schedule_signature(
    manager: Any, now: datetime
) -> set[tuple[str, str]]:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    primary_only = not (IS_DEVELOPMENT or IS_WINDOWS)
    assignments = [
        assignment
        for assignment in await manager.list_policy_assignments(
            require_complete=True, primary_only=primary_only
        )
        if assignment.enabled
    ]
    if not assignments:
        return set()
    policies = await manager.list_policies(
        include_templates=False, require_complete=True, primary_only=primary_only
    )
    active_by_policy = {
        policy.policy_id: {
            rule.category.value
            for rule in policy.category_rules
            if _rule_blocks(rule) and _rule_active_now(rule, now)
        }
        for policy in policies
    }
    if any(assignment.policy_id not in active_by_policy for assignment in assignments):
        raise RuntimeError("An enabled DNS assignment has no confirmed policy")
    return {
        (assignment.assignment_id, category)
        for assignment in assignments
        for category in active_by_policy[assignment.policy_id]
    }


async def _conditional_schedule_signature(
    manager: Any, now: datetime
) -> set[tuple[str, str]]:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    if not getattr(manager, "_initialized", False):
        return set()
    rules = await manager.get_rules(
        require_complete=True, primary_only=not (IS_DEVELOPMENT or IS_WINDOWS)
    )
    return {
        ("conditional_always", rule.rule_id)
        for rule in rules
        if rule.enabled
        and rule.mode == ConditionalRuleMode.ALWAYS
        and _rule_active_now(rule, now)
    }


async def _publish_categories(manager: Any) -> bool:
    try:
        if await manager.apply_all_zones(persist_state=False) is True:
            return True
        _logger.warning("schedule_evaluator: category publication was not confirmed")
    except Exception as error:
        _logger.warning("schedule_evaluator: category publication failed: %s", error)
    return False


async def _publish_conditional(manager: Any) -> bool:
    try:
        await manager._apply_always_rules(require_applied=True)
        await manager._regenerate_conditional_config(require_valid=True)
        if await manager._safe_reload_unbound() is True:
            return True
        _logger.warning("schedule_evaluator: conditional reload was not confirmed")
    except Exception as error:
        _logger.warning("schedule_evaluator: conditional publication failed: %s", error)
    return False


schedule_evaluator = ScheduleEvaluator()


__all__ = [
    "ScheduleEvaluator",
    "device_address_signature",
    "hash_active_set",
    "schedule_active_set",
    "schedule_evaluator",
]
