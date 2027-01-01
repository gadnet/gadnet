from __future__ import annotations

import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from math import isfinite

from ...auth.security_lock import security_lock
from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .models import InternetPolicy, InternetRule, RulePrecondition
from .planner import ActiveRule, Plan, decide

JOURNAL_KEY = "internet_access:temporary_rules"
_NOTE_PREFIX = "Temporary assistant rule "
logger = get_module_logger(__name__)


async def _save(records):
    if await db.set(JOURNAL_KEY, records) is False:
        raise RuntimeError("Could not persist temporary internet rule")


def _active_record(record: object, current: dict) -> dict | None:
    if not isinstance(record, dict):
        return None
    if record.get("applied") == current:
        return record
    previous = record.get("previous_override")
    if isinstance(previous, dict) and previous.get("applied") == current:
        return previous
    return None


async def pause_deadline(scope: str, target: str) -> datetime | None:
    from .service import POLICY_KEY, _norm_mac

    raw_policy, records = await db.mget_primary([POLICY_KEY, JOURNAL_KEY])
    policy, journal = _parse_snapshot(raw_policy, records)
    rule = policy.rule_for(scope, _norm_mac(target) if scope == "device" else target)
    return _rule_pause_deadline(rule, journal)


def _parse_snapshot(raw_policy, records) -> tuple[InternetPolicy, dict]:
    if records is not None and not isinstance(records, dict):
        raise ValueError("Invalid temporary internet rule journal")
    policy = (
        InternetPolicy()
        if raw_policy is None
        else InternetPolicy.model_validate(raw_policy)
    )
    return policy, records or {}


def _rule_pause_deadline(rule: InternetRule | None, records: dict) -> datetime | None:
    if rule is None or rule.mode != "block_all" or not rule.enabled:
        return None
    entry = records.get(rule.rule_id)
    record = _active_record(entry, rule.model_dump(mode="json"))
    if record is None:
        if rule.note.startswith(_NOTE_PREFIX):
            raise ValueError("No matching deadline for the saved internet pause")
        return None
    expires = record.get("expires")
    if type(expires) not in (int, float) or not isfinite(expires):
        raise ValueError("Invalid temporary internet pause deadline")
    return datetime.fromtimestamp(expires, UTC)


@dataclass(frozen=True)
class AppliedPause:
    scope: str
    target: str
    expires_at: datetime


@dataclass(frozen=True)
class DevicePauses:
    own: datetime | None = None
    inherited: tuple[AppliedPause, ...] = ()
    other_blocker: bool = False


def _blocking_rules(plan: Plan, mac: str, zone_id: str | None) -> list[ActiveRule]:
    mode, selected = decide(plan, zone_id=zone_id, mac=mac)
    if mode != "block_all" or selected is None:
        return []
    owner = plan.device_policy_users.get(mac)
    if owner is not None and owner not in plan.users:
        peers = (
            plan.roles[role]
            for role in plan.memberships.get(owner, ())
            if role in plan.roles
        )
        return [rule for rule in peers if rule.mode == "block_all"] or [selected]
    return [selected]


async def device_pauses(
    mac: str, resolve_zone: Callable[[], Awaitable[str | None]]
) -> DevicePauses:
    from . import service

    mac = service._norm_mac(mac)
    plan = service.stable_applied_plan()
    raw, records, state = await db.mget_primary(
        [service.POLICY_KEY, JOURNAL_KEY, service.STATE_KEY]
    )
    policy, journal = _parse_snapshot(raw, records)
    own = _rule_pause_deadline(policy.rule_for("device", mac), journal)
    if own is not None:
        return DevicePauses(own=own)
    candidates = {
        rule.rule_id
        for rule in policy.rules
        if rule.scope != "device"
        and rule.enabled
        and rule.mode == "block_all"
        and (rule.rule_id in journal or rule.note.startswith(_NOTE_PREFIX))
    }
    if not candidates:
        return DevicePauses()
    zones = await service._zones()
    zone_inputs = service._zone_inputs(zones)
    if not (
        plan is not None
        and zones
        and isinstance(state, dict)
        and plan.digest(zone_inputs) == state.get("digest")
    ):
        raise ValueError("The applied Internet Access plan is unverified")
    zone_id = await resolve_zone()
    latest = await db.mget_primary([service.POLICY_KEY, JOURNAL_KEY, service.STATE_KEY])
    if (
        latest != [raw, records, state]
        or plan is not service.stable_applied_plan()
        or service._zone_inputs(await service._zones()) != zone_inputs
    ):
        raise ValueError("The applied Internet Access plan changed")
    if (
        zone_id not in zones
        and mac not in plan.devices
        and candidates.intersection(rule.rule_id for rule in plan.zones.values())
    ):
        raise ValueError("The device's forwarding zone is unverified")
    scoped = []
    zone = zones.get(zone_id or "")
    other_blocker = zone is not None and not zone.internet_access
    saved = {rule.rule_id: rule for rule in policy.rules}
    for selected in _blocking_rules(plan, mac, zone_id):
        rule = saved.get(selected.rule_id)
        if rule is None or plan.rule_versions.get(rule.rule_id) != rule.updated_at:
            raise ValueError("The applied Internet Access rule changed")
        expiry = _rule_pause_deadline(rule, journal)
        if expiry is None:
            other_blocker = True
        else:
            scoped.append(AppliedPause(rule.scope, rule.target, expiry))
    return DevicePauses(inherited=tuple(scoped), other_blocker=other_blocker)


async def restore_baseline(current: dict | None) -> dict | None:
    if current is None:
        return None
    records = await db.get(JOURNAL_KEY)
    if isinstance(records, dict):
        record = _active_record(records.get(current["rule_id"]), current)
        if record is not None:
            return record.get("before")
    return current


async def pending_profile_rules(policy: InternetPolicy, profile_id: str) -> set[str]:
    records = await db.get(JOURNAL_KEY)
    if not isinstance(records, dict) or not records:
        return set()
    users = set()
    for rule in policy.rules:
        entry = records.get(rule.rule_id)
        if entry is None:
            continue
        record = _active_record(entry, rule.model_dump(mode="json"))
        before = record.get("before") if record else None
        if isinstance(before, dict) and profile_id in (before.get("profiles") or []):
            users.add(rule.rule_id)
    return users


async def upsert_temporary(
    rule: InternetRule,
    minutes: int,
    username: str,
    *,
    precondition: RulePrecondition | None = None,
):
    from . import service

    if not 1 <= minutes <= 1440:
        raise ValueError("Duration must be 1–1440 minutes")
    async with security_lock("internet-policy:all"):
        now = datetime.now(UTC)
        policy = await service.load_policy_for_mutation(precondition)
        records = await db.get(JOURNAL_KEY)
        records = records if isinstance(records, dict) else {}
        current = policy.rule_for(rule.scope, rule.target)
        if current:
            rule.rule_id = current.rule_id
        key = rule.rule_id
        if key not in records and len(records) >= 128:
            raise ValueError("Too many temporary internet rules")
        before = current.model_dump(mode="json") if current else None
        old = _active_record(records.get(key), before) if before else None
        if old:
            before = old.get("before")
        rule.updated_at = now
        rule.updated_by = username
        rule.note = f"{_NOTE_PREFIX}{secrets.token_hex(6)}"
        records[key] = {
            "expires": now.timestamp() + minutes * 60,
            "before": before,
            "applied": rule.model_dump(mode="json"),
            "actor": username,
        }
        if old:
            records[key]["previous_override"] = {
                name: old[name]
                for name in ("expires", "before", "applied", "actor")
                if name in old
            }
        await _save(
            records
        )
        await service.upsert_rule(rule, username, updated_at=now)
    applied = await service.reconcile(force=True)
    return {
        "success": True,
        "applied": applied is not None,
        "expires_at": records[key]["expires"],
        "rule": records[key]["applied"],
        "restore_rule": before,
    }


async def expire_temporary_rules(
    policy: InternetPolicy, now: datetime
) -> InternetPolicy:
    records = await db.get(JOURNAL_KEY)
    if not isinstance(records, dict) or not records:
        return policy
    async with security_lock("internet-policy:all"):
        return await _expire_locked(now)


async def _expire_locked(now: datetime) -> InternetPolicy:
    from . import service

    policy = await service.load_policy()

    records = await db.get(JOURNAL_KEY)
    if not isinstance(records, dict) or not records:
        return policy
    remaining = {}
    rules = {rule.rule_id: rule for rule in policy.rules}
    profile_ids = {profile.profile_id for profile in policy.profiles}
    expired = []
    for key, entry in records.items():
        current = rules.get(key)
        record = (
            _active_record(entry, current.model_dump(mode="json")) if current else None
        )
        candidate = record if record is not None else entry
        expires = candidate.get("expires") if isinstance(candidate, dict) else None
        if not isinstance(expires, (int, float)):
            logger.error("Invalid temporary internet rule expiry: %s", key)
            remaining[key] = entry
            continue
        if expires > now.timestamp():
            remaining[key] = entry
            continue
        if record is None or current is None:
            continue
        if "before" in record and record["before"] is None:
            del rules[key]
        else:
            rules[key] = _restore_rule(record.get("before"), current, profile_ids)
        expired.append(key)
    if expired:
        policy = await service.save_policy(
            InternetPolicy(profiles=policy.profiles, rules=list(rules.values())),
            "system:temporary-expiry",
        )
        for key in expired:
            logger.info("Temporary internet rule expired: %s", key)
    if remaining != records:
        await _save(remaining)
    return policy


def _restore_rule(
    before: object, current: InternetRule, profile_ids: set[str]
) -> InternetRule:
    try:
        rule = InternetRule.model_validate(before)
        if rule.rule_id != current.rule_id or rule.key != current.key:
            raise ValueError("Restored rule belongs to a different target")
    except ValueError:
        logger.error(
            "Invalid previous internet rule; restricting access: %s", current.rule_id
        )
        return current.model_copy(
            update={"mode": "block_all", "profiles": [], "services": [], "learn": False}
        )
    available = [profile for profile in rule.profiles if profile in profile_ids]
    if available == rule.profiles:
        return rule
    logger.warning(
        "Previous internet rule is missing one or more profiles: %s", rule.rule_id
    )
    if not available and not rule.services:
        rule.mode = "block_all"
    rule.profiles = available
    return rule
