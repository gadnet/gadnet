from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from functools import wraps
from ipaddress import IPv4Address, IPv4Network
from typing import Any

from pydantic import ValidationError

from ...auth.security_lock import security_lock
from ...core.database import db
from ...core.exceptions import HTTPConflictError, StorageError
from ...infrastructure.logging.logger_factory import get_module_logger
from ..policy_records import (
    PolicyUnreadableError,
    keep_unknown_rules,
    split_rows,
    warn_unknown_entries,
)
from . import firewall as inet_fw
from . import sets
from .learning import internet_learning
from .models import (
    InternetDestinationPreview,
    InternetPolicy,
    InternetProfile,
    InternetRule,
    RulePrecondition,
)
from .planner import ActiveRule, Plan, build_plan, decide

_logger = get_module_logger(__name__)

POLICY_KEY = "internet_access:policy"
STATE_KEY = "internet_access:state"

_lock = asyncio.Lock()
_last_plan: Plan | None = None
_vlan_any: bool | None = None


def policy_mutation(function):
    @wraps(function)
    async def serialized(*args, **kwargs):
        async with security_lock("internet-policy:all"):
            return await function(*args, **kwargs)

    return serialized


async def load_policy(
    *,
    raise_on_invalid: bool = False,
    verify_storage: bool = False,
    primary_only: bool = False,
) -> InternetPolicy:
    if primary_only:
        (raw,) = await db.mget_primary([POLICY_KEY])
        if raw is None and not await db.absence_confirmed_primary(POLICY_KEY):
            raise StorageError("Internet access policy could not be read from Redis")
        raise_on_invalid = True
    else:
        raw = await db.get(POLICY_KEY)
    if verify_storage and not await db.confirm_durable_value(POLICY_KEY, raw):
        raise HTTPConflictError(
            detail=(
                "Nie można potwierdzić aktualnej reguły dostępu do internetu. / "
                "The current internet access policy could not be verified."
            )
        )
    if raw is None:
        return InternetPolicy()
    try:
        return InternetPolicy.model_validate(raw)
    except ValidationError:
        if raise_on_invalid:
            raise
    return _readable_part(raw)


def _readable_part(raw: Any) -> InternetPolicy:
    if not isinstance(raw, dict):
        raise PolicyUnreadableError
    profiles, unknown_profiles = split_rows(raw.get("profiles"), InternetProfile)
    rules, unknown_rules = split_rows(raw.get("rules"), InternetRule)
    known = {p.profile_id for p in profiles}
    rules = [
        r.model_copy(update={"profiles": [p for p in r.profiles if p in known]})
        for r in rules
    ]
    try:
        policy = InternetPolicy(profiles=profiles, rules=rules)
    except ValidationError as exc:
        raise PolicyUnreadableError from exc
    policy._unknown_entries = len(unknown_profiles) + len(unknown_rules)
    return policy


def _with_unknown_entries(policy: InternetPolicy, raw: Any) -> dict[str, Any]:
    payload = policy.model_dump(mode="json")
    if raw is None:
        return payload
    try:
        InternetPolicy.model_validate(raw)
        return payload
    except ValidationError:
        if not isinstance(raw, dict):
            raise PolicyUnreadableError from None
    _profiles, unknown_profiles = split_rows(raw.get("profiles"), InternetProfile)
    stored, unknown_rules = split_rows(raw.get("rules"), InternetRule)
    untouched = {r.rule_id: r for r in stored}
    raw_by_id = {r["rule_id"]: r for r in raw.get("rules") or [] if "rule_id" in r}
    saved_profiles = {p.profile_id for p in policy.profiles}
    payload["profiles"] += [
        p for p in unknown_profiles if p.get("profile_id") not in saved_profiles
    ]
    payload["rules"] = keep_unknown_rules(
        [
            (
                raw_by_id[rule.rule_id]
                if rule.rule_id in untouched
                and untouched[rule.rule_id].updated_at == rule.updated_at
                else row
            )
            for rule, row in zip(policy.rules, payload["rules"], strict=True)
        ],
        unknown_rules,
    )
    return payload


async def is_games_vod_device(mac: str) -> bool:
    try:
        policy = await load_policy()
    except PolicyUnreadableError:
        return False
    rule = policy.rule_for("device", _norm_mac(mac))
    return rule is not None and rule.mode == "games_vod"


async def _sync_games_vod_browser_mode(
    current: set[str], previous: set[str], zones: dict[str, Any]
) -> bool:
    if not current and not previous:
        return True
    from ...devices import device_ownership_manager
    from ..browser.mode_manager import default_for_owner, get_browser_only_manager
    from ..zones.manager import zone_manager

    try:
        svc = zone_manager.device_service
        mgr = get_browser_only_manager()
        if svc is None or mgr is None:
            return False
        for zone_id in zones:
            for device in await svc.get_zone_devices(zone_id):
                mac = _norm_mac(device.device_mac)
                if mac not in current | previous:
                    continue
                desired = False
                if mac not in current:
                    owner, _uuid = await device_ownership_manager.get_device_owner(mac)
                    desired = await default_for_owner(owner)
                if bool(device.browser_only) != desired:
                    device.browser_only = desired
                    await svc.save_zone_device(zone_id, device)
        ok, message = await mgr.reapply(reason="games and VOD device mode")
        if not ok:
            _logger.error("Games/VOD browser mode apply failed: %s", message)
        return ok
    except Exception as exc:  # noqa: BLE001
        _logger.error("Games/VOD browser mode sync failed: %s", exc)
        return False


async def _apply_games_vod_transition(plan: Plan, state: dict, zones: dict) -> bool:
    previous = set(state.get("games_vod") or []) | set(
        state.get("games_vod_pending") or []
    )
    if plan.games_vod != previous:
        state["games_vod_pending"] = sorted(previous | plan.games_vod)
        await db.set(STATE_KEY, state)
    return await _sync_games_vod_browser_mode(plan.games_vod, previous, zones)


@policy_mutation
async def save_policy(policy: InternetPolicy, username: str | None) -> InternetPolicy:
    policy = InternetPolicy(
        profiles=policy.profiles,
        rules=policy.rules,
        updated_at=datetime.now(UTC),
        updated_by=username,
    )
    payload = _with_unknown_entries(policy, await db.get(POLICY_KEY))
    if await db.set(POLICY_KEY, payload) is False:
        raise RuntimeError("Could not persist internet access policy")
    return policy


async def load_policy_for_mutation(
    precondition: RulePrecondition | None,
) -> InternetPolicy:
    policy = (
        await load_policy(raise_on_invalid=True, verify_storage=True)
        if precondition is not None
        else await load_policy()
    )
    if precondition is None:
        return policy
    current = policy.rule_for(precondition.scope, precondition.target)
    rule = current.model_dump(mode="json") if current else None
    if rule != precondition.rule or any(
        (profile := policy.profile(profile_id)) is None
        or profile.model_dump(mode="json") != expected
        for profile_id, expected in precondition.profiles.items()
    ):
        raise HTTPConflictError(
            detail=(
                "Reguła lub profil dostępu do internetu się zmieniły. Powtórz polecenie. / "
                "The internet access rule or profile changed. Repeat the request."
            )
        )
    return policy


@policy_mutation
async def upsert_rule(
    rule: InternetRule,
    username: str | None,
    *,
    updated_at: datetime | None = None,
    precondition: RulePrecondition | None = None,
) -> InternetPolicy:
    policy = await load_policy_for_mutation(precondition)
    rule.updated_at = updated_at or datetime.now(UTC)
    rule.updated_by = username
    existing = policy.rule_for(rule.scope, rule.target)
    if existing:
        rule.rule_id = existing.rule_id
    rules = [r for r in policy.rules if r.key != rule.key] + [rule]
    saved = await save_policy(
        InternetPolicy(profiles=policy.profiles, rules=rules), username
    )
    if existing is not None and existing.learn and not rule.learn:
        from .learning import forget

        await forget(rule.rule_id)
    return saved


@policy_mutation
async def delete_rule(
    rule_id: str, username: str | None, *, precondition: RulePrecondition | None = None
) -> InternetRule | None:
    policy = await load_policy_for_mutation(precondition)
    gone = next((r for r in policy.rules if r.rule_id == rule_id), None)
    if gone is None:
        return None
    await save_policy(
        InternetPolicy(
            profiles=policy.profiles,
            rules=[r for r in policy.rules if r.rule_id != rule_id],
        ),
        username,
    )
    from .learning import forget

    await forget(rule_id)
    return gone


@policy_mutation
async def upsert_profile(
    profile: InternetProfile, username: str | None
) -> InternetPolicy:
    policy = await load_policy()
    profile.updated_at = datetime.now(UTC)
    profile.updated_by = username
    profiles = [p for p in policy.profiles if p.profile_id != profile.profile_id]
    profiles.append(profile)
    return await save_policy(
        InternetPolicy(profiles=profiles, rules=policy.rules), username
    )


@policy_mutation
async def delete_profile(profile_id: str, username: str | None) -> list[str] | None:
    policy = await load_policy()
    if policy.profile(profile_id) is None:
        return None
    from .temporary import pending_profile_rules

    users = {r.rule_id for r in policy.rules if profile_id in r.profiles}
    users |= await pending_profile_rules(policy, profile_id)
    if users:
        return sorted(users)
    await save_policy(
        InternetPolicy(
            profiles=[p for p in policy.profiles if p.profile_id != profile_id],
            rules=policy.rules,
        ),
        username,
    )
    return []


def _norm_mac(mac: str) -> str:
    return str(mac or "").strip().lower().replace("-", ":")


def entity_ref(scope: str, target: str) -> dict[str, str]:
    if scope == "device":
        return {"device_mac": target}
    if scope == "zone":
        return {"zone_id": target}
    if scope == "user":
        return {"target_username": target}
    return {"role": target}


async def _audit_removed(rules: list[InternetRule], username: str | None, why: str):
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        for rule in rules:
            ref = entity_ref(rule.scope, rule.target)
            await audit_logger.log_security_event(
                event_type="internet_access_rule_deleted",
                username=username or "system",
                details={
                    "rule_id": rule.rule_id,
                    "scope": rule.scope,
                    "target": rule.target,
                    "reason": why,
                    **ref,
                },
                severity="medium",
            )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: rule removal not audited: {exc}")


@policy_mutation
async def _remove_rules(
    scope: str, target: str, username: str | None, why: str
) -> list[InternetRule]:
    policy = await load_policy()
    gone = [r for r in policy.rules if r.key == (scope, target)]
    if not gone:
        return []
    await save_policy(
        InternetPolicy(
            profiles=policy.profiles,
            rules=[r for r in policy.rules if r.key != (scope, target)],
        ),
        username,
    )
    from .learning import forget

    for rule in gone:
        await forget(rule.rule_id)
    await _audit_removed(gone, username, why)
    return gone


async def forget_zone(zone_id: str, username: str | None = None) -> int:
    removed = 0
    try:
        removed = len(await _remove_rules("zone", zone_id, username, "zone_deleted"))
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: rules of zone {zone_id} kept: {exc}")
    try:
        await reconcile(force=True)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: re-render after zone delete: {exc}")
    return removed


async def forget_device(mac: str, username: str | None = None) -> int:
    try:
        gone = await _remove_rules("device", _norm_mac(mac), username, "device_removed")
        if gone:
            await reconcile(force=True)
        return len(gone)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: rule of device {mac} kept: {exc}")
        return 0


async def forget_target(scope: str, target: str, username: str | None = None) -> int:
    try:
        gone = await _remove_rules(scope, target, username, f"{scope}_deleted")
        if gone:
            await reconcile(force=True)
        return len(gone)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: rule of {scope} {target} kept: {exc}")
        return 0


async def move_device_rule(
    old_mac: str, new_mac: str, username: str | None = None
) -> bool:
    old, new = _norm_mac(old_mac), _norm_mac(new_mac)
    if not old or not new or old == new:
        return False
    try:
        moved = await _move_device_rule(old, new, username)
        if moved is not None:
            await reconcile(force=True)
        return moved is True
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: rule of {old_mac} not moved: {exc}")
        return False


@policy_mutation
async def _move_device_rule(old: str, new: str, username: str | None) -> bool | None:
    policy = await load_policy()
    rule = policy.rule_for("device", old)
    if rule is None:
        return None
    if policy.rule_for("device", new) is not None:
        await _remove_rules("device", old, username, "device_merged")
        return False
    moved = InternetRule(
        **{
            **rule.model_dump(),
            "target": new,
            "updated_at": datetime.now(UTC),
            "updated_by": username,
        }
    )
    rules = [r for r in policy.rules if r.key != ("device", old)] + [moved]
    await save_policy(InternetPolicy(profiles=policy.profiles, rules=rules), username)
    return True


async def device_zone_changed(mac: str, ip: str | None) -> None:
    try:
        await reconcile()
        plan = _last_plan
        if plan is None or not ip:
            return
        from ..zones.manager import zone_manager

        zone_id = await zone_manager.get_device_zone(_norm_mac(mac))
        mode, _rule = decide(plan, zone_id=zone_id, mac=_norm_mac(mac))
        if mode != "allow_all":
            schedule_flow_cut([ip])
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: zone change of {mac} not applied: {exc}")


_cut_tasks: set[asyncio.Task[Any]] = set()


def _cut_done(task: asyncio.Task[Any]) -> None:
    _cut_tasks.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        _logger.warning(f"internet access: open flows not cut: {exc}")


def schedule_flow_cut(addresses: list[str]) -> asyncio.Task[Any] | None:
    if not addresses:
        return None
    from .flows import cut_internet_flows

    try:
        task = asyncio.get_running_loop().create_task(
            cut_internet_flows(list(addresses)), name="internet_access_cut_flows"
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: flow cut not started: {exc}")
        return None
    _cut_tasks.add(task)
    task.add_done_callback(_cut_done)
    return task


def last_plan() -> Plan | None:
    return _last_plan


def stable_applied_plan() -> Plan | None:
    return None if _lock.locked() else last_plan()


async def preview_destination(
    *, zone_id: str, mac: str | None, address: IPv4Address, port: int
) -> InternetDestinationPreview:
    plan = last_plan()
    zone = (await _zones()).get(zone_id)
    unavailable = InternetDestinationPreview(verdict="unknown", reason="unavailable")
    if plan is None or zone is None or _lock.locked() or plan is not last_plan():
        return unavailable
    if not zone.internet_access:
        return InternetDestinationPreview(verdict="blocked", reason="zone_off")

    mode, rule = decide(plan, zone_id=zone_id, mac=mac)
    if rule is None or mode == "allow_all":
        return InternetDestinationPreview(
            verdict="allowed",
            reason="no_restriction",
            rule_id=rule.rule_id if rule else None,
        )
    if mode == "block_all":
        return InternetDestinationPreview(
            verdict="blocked", reason="rule_blocks", rule_id=rule.rule_id
        )

    profiles = [
        plan.profiles[pid]
        for pid in rule.profiles
        if pid in plan.profiles
        and (not plan.profiles[pid].ports or port in plan.profiles[pid].ports)
    ]
    matched = next(
        (
            p.profile_id
            for p in profiles
            if any(address in IPv4Network(cidr, strict=False) for cidr in p.cidrs)
        ),
        None,
    )
    incomplete = False
    try:
        async with asyncio.timeout(6):
            if matched is None:
                for profile in profiles:
                    member = await sets.ipv4_set_contains(profile.profile_id, address)
                    if member:
                        matched = profile.profile_id
                        break
                    incomplete |= member is None
    except TimeoutError:
        incomplete = True

    if _lock.locked() or plan is not last_plan():
        return unavailable
    if matched:
        return InternetDestinationPreview(
            verdict="allowed",
            reason="profile_matches",
            rule_id=rule.rule_id,
            profile_id=matched,
        )
    if incomplete:
        return unavailable.model_copy(update={"rule_id": rule.rule_id})
    return InternetDestinationPreview(
        verdict="blocked", reason="outside_profiles", rule_id=rule.rule_id
    )


def any_rule_rendered() -> bool:
    return bool(_last_plan and _last_plan.any_rule)


MAX_RESOLVED_DOMAINS = 5000


async def dns_list_choices() -> list[dict[str, Any]]:
    from ..dns_filter.manager import dns_filter_manager

    if not getattr(dns_filter_manager, "_initialized", False):
        return []
    out = []
    for dl in await dns_filter_manager.list_custom_lists():
        if getattr(dl, "entry_type", "domain") != "domain":
            continue
        if str(dl.created_by or "") == "ai-access":
            continue
        out.append(
            {
                "list_id": dl.list_id,
                "name": dl.name,
                "list_type": getattr(dl.list_type, "value", str(dl.list_type)),
                "domain_count": dl.domain_count,
            }
        )
    return sorted(out, key=lambda item: item["name"].lower())


async def resolve_dns_lists(policy: InternetPolicy) -> InternetPolicy:
    if not any(p.dns_lists for p in policy.profiles):
        return policy
    from ..dns_filter.manager import dns_filter_manager

    if not getattr(dns_filter_manager, "_initialized", False):
        return policy
    cache: dict[str, list[str]] = {}
    profiles = []
    for profile in policy.profiles:
        if not profile.dns_lists:
            profiles.append(profile)
            continue
        merged = list(profile.domains)
        seen = set(merged)
        for list_id in profile.dns_lists:
            if list_id not in cache:
                dl = await dns_filter_manager.get_custom_list(list_id)
                cache[list_id] = (
                    list(dl.domains)
                    if dl is not None
                    and getattr(dl, "entry_type", "domain") == "domain"
                    else []
                )
            for domain in cache[list_id]:
                if domain not in seen:
                    seen.add(domain)
                    merged.append(domain)
        if len(merged) > MAX_RESOLVED_DOMAINS:
            _logger.warning(
                f"internet profile {profile.name}: {len(merged)} domains, "
                f"only the first {MAX_RESOLVED_DOMAINS} are allowed"
            )
            merged = merged[:MAX_RESOLVED_DOMAINS]
        profiles.append(profile.model_copy(update={"domains": merged}))
    return policy.model_copy(update={"profiles": profiles})


class PrincipalsUnknownError(RuntimeError):
    pass


_known_members: dict[str, set[str]] = {}
_known_macs: dict[str, list[str]] = {}


async def principal_inputs(
    policy: InternetPolicy, *, require_known: bool = False
) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    rules = [r for r in policy.rules if r.enabled and r.scope in ("user", "role")]
    if not rules:
        return {}, {}
    role_members: dict[str, set[str]] = {}
    if any(r.scope == "role" for r in rules):
        try:
            from ...auth.roles.store import role_store

            members = await role_store.members_by_role()
            role_members = {
                r.target: set(members.get(r.target, set()))
                for r in rules
                if r.scope == "role"
            }
            _known_members.update(role_members)
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"internet access: role members not read: {exc}")
            slugs = {r.target for r in rules if r.scope == "role"}
            if require_known and not slugs <= _known_members.keys():
                raise PrincipalsUnknownError("role members") from exc
            role_members = {s: _known_members[s] for s in slugs if s in _known_members}
    people = {r.target for r in rules if r.scope == "user"}
    for usernames in role_members.values():
        people |= usernames
    user_macs: dict[str, list[str]] = {}
    if people:
        from ...devices.ownership import device_ownership_manager

        for person in sorted(people):
            try:
                macs = await device_ownership_manager.get_user_devices(
                    person, raise_on_error=True
                )
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"internet access: a person's devices not read: {exc}")
                if person in _known_macs:
                    user_macs[person] = _known_macs[person]
                elif require_known:
                    raise PrincipalsUnknownError("owned devices") from exc
                continue
            user_macs[person] = [_norm_mac(m) for m in macs or [] if m]
            _known_macs[person] = user_macs[person]
    return user_macs, role_members


async def current_plan(now: datetime | None = None) -> Plan:
    policy = await load_policy()
    try:
        resolved = await resolve_dns_lists(policy)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: DNS lists not read: {exc}")
        resolved = policy
    user_macs, role_members = await principal_inputs(policy)
    return build_plan(
        resolved,
        now or datetime.now(UTC),
        user_macs=user_macs,
        role_members=role_members,
    )


async def _zones() -> dict[str, Any]:
    from ..zones.manager import zone_manager

    return dict(getattr(zone_manager, "zones", None) or {})


def _zone_inputs(zones: dict[str, Any]) -> list[list[Any]]:
    return [
        [
            zid,
            getattr(z, "internet_access", None),
            str(getattr(z, "subnet", "") or ""),
            str(getattr(z, "flat_mode_ip_start", "") or ""),
            str(getattr(z, "flat_mode_ip_end", "") or ""),
        ]
        for zid, z in sorted(zones.items())
    ]


async def _teardown() -> None:
    global _last_plan, _vlan_any
    async with _lock:
        state = await db.get(STATE_KEY)
        state = state if isinstance(state, dict) else {}
        if not state.get("digest") and _last_plan is None:
            return
        zone_ids = sorted(set(state.get("zone_ids") or []) | set(await _zones()))
        from ..zones.manager import zone_manager

        try:
            await inet_fw.apply(
                Plan(), zone_ids, getattr(zone_manager, "_firewall_svc", None)
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"internet access: Stage 1 teardown failed: {exc}")
            return
        try:
            if await sets.sync_dnsmasq([]):
                await sets.reload_dnsmasq()
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"internet access: dnsmasq sets not cleared: {exc}")
        _last_plan = None
        _vlan_any = None
        await db.delete(STATE_KEY)
        _logger.info("Internet access: no admin, rules removed from the firewall")


async def reconcile(*, force: bool = False, now: datetime | None = None) -> str | None:
    global _last_plan, _vlan_any
    from ...core.admin_state import is_admin_configured

    try:
        admin = await is_admin_configured()
    except Exception:  # noqa: BLE001
        return None
    if not admin:
        try:
            await _teardown()
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"internet access: Stage 1 teardown failed: {exc}")
        return None
    zones = await _zones()
    if not zones:
        return None
    from .temporary import expire_temporary_rules

    observed_at = now or datetime.now(UTC)
    try:
        policy = await load_policy()
        unknown = policy._unknown_entries
        policy = await expire_temporary_rules(policy, observed_at)
    except Exception as exc:  # noqa: BLE001
        _logger.error(f"internet access: policy not read, rules kept: {exc}")
        if isinstance(exc, PolicyUnreadableError):
            await warn_unknown_entries(
                "internet-access", "Internet access rules cannot be read", 0
            )
        return None
    if unknown:
        _logger.error(f"internet access: {unknown} unknown entries not in force")
        await warn_unknown_entries(
            "internet-access", "Some internet access rules are not in force", unknown
        )
    try:
        resolved = await resolve_dns_lists(policy)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: DNS lists not read: {exc}")
        resolved = policy
    try:
        user_macs, role_members = await principal_inputs(policy, require_known=True)
    except PrincipalsUnknownError as exc:
        _logger.warning(f"internet access: {exc} not read, rules kept until retry")
        return None
    plan = build_plan(
        resolved,
        observed_at,
        user_macs=user_macs,
        role_members=role_members,
    )
    digest = plan.digest(_zone_inputs(zones))
    async with _lock:
        previous = _last_plan
        state = await db.get(STATE_KEY)
        state = state if isinstance(state, dict) else {}
        try:
            await internet_learning.refresh_targets(
                policy.rules, zones, user_macs=user_macs, role_members=role_members
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"internet access: learning targets not refreshed: {exc}")
        if not force and state.get("digest") == digest and _last_plan is not None:
            if not await _apply_games_vod_transition(plan, state, zones):
                return None
            if "games_vod_pending" in state:
                state.pop("games_vod_pending")
                state["games_vod"] = sorted(plan.games_vod)
                await db.set(STATE_KEY, state)
            _last_plan = plan
            return digest
        from ..zones.manager import zone_manager

        stale = sorted(set(state.get("zone_ids") or []) - set(zones))
        try:
            await inet_fw.apply(
                plan,
                sorted(zones),
                getattr(zone_manager, "_firewall_svc", None),
                stale,
            )
        except Exception as exc:  # noqa: BLE001
            _logger.error(f"internet access: firewall apply failed: {exc}")
            return None
        try:
            if await sets.sync_dnsmasq(plan.profiles.values()):
                await sets.reload_dnsmasq()
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"internet access: dnsmasq sync failed: {exc}")
        if not await _apply_games_vod_transition(plan, state, zones):
            return None
        _last_plan = plan
        if state.get("digest") != digest:
            from ...browser.events import notify_browser_policy_dirty

            notify_browser_policy_dirty(reason="internet_access")
        if previous is not None:
            try:
                schedule_flow_cut(await _tightened_addresses(previous, plan, zones))
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"internet access: open flows not cut: {exc}")
        seeded = state.get("seeded") or {}
        await _warm_reconciled_profiles(plan, seeded, reseed_all=previous is None)
        state = _reconciled_plan_state(plan, digest, zones, seeded)
        await db.set(STATE_KEY, state)
    if _vlan_any != plan.any_rule:
        await _refresh_vlan_wan_accepts()
        _vlan_any = plan.any_rule
    _logger.info(
        f"Internet access applied: {len(plan.zones)} zone rule(s), "
        f"{len(plan.devices)} device rule(s), {len(plan.profiles)} profile(s)"
    )
    return digest


async def _warm_reconciled_profiles(
    plan: Plan, seeded: dict[str, str], *, reseed_all: bool
) -> None:
    seed_gate = asyncio.Semaphore(4)

    async def seed_profile(pid: str, profile: InternetProfile) -> None:
        fingerprint = "|".join(profile.domains)
        if reseed_all or seeded.get(pid) != fingerprint:
            try:
                async with seed_gate:
                    await sets.warm_seed(profile)
                seeded[pid] = fingerprint
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"internet access: warm seed failed: {exc}")

    await asyncio.gather(*(seed_profile(pid, p) for pid, p in plan.profiles.items()))


def _reconciled_plan_state(
    plan: Plan, digest: str, zones: dict[str, Any], seeded: dict[str, str]
) -> dict[str, Any]:
    return {
        "games_vod": sorted(plan.games_vod),
        "digest": digest,
        "any_rule": plan.any_rule,
        "zone_ids": sorted(zones),
        "seeded": {k: v for k, v in seeded.items() if k in plan.profiles},
        "applied_at": datetime.now(UTC).isoformat(),
        "scheduled_blocks": sorted(
            plan.devices[mac].rule_id
            for mac in plan.games_vod
            if plan.devices[mac].mode == "block_all"
        ),
        "active_rules": sorted(
            {
                rule.rule_id
                for entries in (plan.zones, plan.devices, plan.users, plan.roles)
                for rule in entries.values()
            }
        ),
    }


def _destinations(plan: Plan, rule: Any) -> tuple:
    return tuple(
        (pid, tuple(p.domains), tuple(p.cidrs), tuple(p.ports))
        for pid in rule.profiles
        if (p := plan.profiles.get(pid)) is not None
    )


def _stricter(
    previous: Plan, old: ActiveRule | None, current: Plan, new: ActiveRule | None
) -> bool:
    if new is None or new.mode == "allow_all":
        return False
    if old is None or old.mode == "allow_all":
        return True
    if new.mode == "block_all":
        return old.mode != "block_all"
    return old.mode == "allowlist" and _destinations(previous, old) != _destinations(
        current, new
    )


def tightened(
    previous: Plan,
    current: Plan,
    device_zones: dict[str, str | None] | None = None,
) -> list[tuple[str, str]]:
    device_zones = device_zones or {}
    out: list[tuple[str, str]] = []
    for zone in sorted(set(previous.zones) | set(current.zones)):
        if _stricter(
            previous, previous.zones.get(zone), current, current.zones.get(zone)
        ):
            out.append(("zone", zone))
    for mac in sorted(set(previous.devices) | set(current.devices)):
        zone_id = device_zones.get(mac)
        old = previous.devices.get(mac) or (
            previous.zones.get(zone_id) if zone_id else None
        )
        new = current.devices.get(mac) or (
            current.zones.get(zone_id) if zone_id else None
        )
        if _stricter(previous, old, current, new):
            out.append(("device", mac))
    return out


async def _tightened_addresses(
    previous: Plan, current: Plan, zones: dict[str, Any]
) -> list[str]:
    from ..infrastructure.lease_lookup import resolve_ips_for_mac
    from ..zones.manager import zone_manager

    device_zones: dict[str, str | None] = {}
    for mac in set(previous.devices) | set(current.devices):
        try:
            device_zones[mac] = await zone_manager.get_device_zone(mac)
        except Exception:  # noqa: BLE001
            device_zones[mac] = None
    macs: list[str] = []
    for scope, target in tightened(previous, current, device_zones):
        if scope == "device":
            macs.append(target)
            continue
        if target not in zones:
            continue
        try:
            for assignment in await zone_manager.get_zone_devices(target) or []:
                mac = getattr(assignment, "device_mac", None)
                if mac and mac.lower() not in current.devices:
                    macs.append(mac.lower())
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"internet access: zone {target} devices unknown: {exc}")
    addresses: list[str] = []
    for mac in dict.fromkeys(macs):
        try:
            addresses.extend(await resolve_ips_for_mac(mac))
        except Exception:  # noqa: BLE001
            continue
    return addresses


async def _refresh_vlan_wan_accepts() -> None:
    try:
        from ..firewall import firewall_manager

        await firewall_manager.refresh_zone_wan_accepts()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: VLAN WAN accepts not refreshed: {exc}")


async def tick() -> None:
    try:
        await reconcile()
        await internet_learning.read_refusals()
        await internet_learning.flush()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access tick failed: {exc}")


_loop_task: asyncio.Task[None] | None = None


def tick_seconds() -> int:
    from ...core.config import _get_system_value

    try:
        return max(15, int(_get_system_value("INTERNET_ACCESS_TICK_SECONDS", 60, int)))
    except (TypeError, ValueError):
        return 60


async def _loop() -> None:
    while True:
        await asyncio.sleep(tick_seconds())
        await tick()


async def start() -> None:
    global _loop_task
    from .templates import seed_ready_profiles

    try:
        await seed_ready_profiles()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"internet access: ready profiles not stored: {exc}")
    await reconcile(force=True)
    if _loop_task is None or _loop_task.done():
        _loop_task = asyncio.create_task(_loop(), name="internet_access_tick")


async def stop() -> None:
    global _loop_task
    task, _loop_task = _loop_task, None
    if task is not None:
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass


async def zone_internet_states(
    zones: list[Any], now: datetime | None = None, *, require_policy: bool = False
) -> dict[str, dict[str, Any]]:
    try:
        policy: InternetPolicy | None = await (
            load_policy(raise_on_invalid=True) if require_policy else load_policy()
        )
    except Exception as exc:  # noqa: BLE001
        if require_policy:
            raise
        _logger.warning(f"internet access: zone states without the policy: {exc}")
        policy = None
    plan = build_plan(policy, now or datetime.now(UTC)) if policy else None
    out: dict[str, dict[str, Any]] = {}
    for zone in zones:
        zone_id = str(getattr(zone, "zone_id", "") or "")
        stored = policy.rule_for("zone", zone_id) if policy else None
        active = plan.zones.get(zone_id) if plan else None
        if getattr(zone, "internet_access", True) is False:
            state = "off"
        elif active is None or active.mode == "allow_all":
            state = "on"
        elif active.mode == "allowlist":
            state = "allowlist"
        else:
            state = "blocked"
        out[zone_id] = {
            "state": state,
            "rule_id": stored.rule_id if stored else None,
            "rule_active": active is not None,
            "scheduled": bool(stored and stored.schedule is not None),
        }
    return out


async def status() -> dict[str, Any]:
    state = await db.get(STATE_KEY)
    state = state if isinstance(state, dict) else {}
    return {
        "applied_at": state.get("applied_at"),
        "active_rules": state.get("active_rules") or [],
    }


__all__ = [
    "POLICY_KEY",
    "STATE_KEY",
    "any_rule_rendered",
    "current_plan",
    "delete_profile",
    "delete_rule",
    "device_zone_changed",
    "entity_ref",
    "forget_device",
    "forget_target",
    "forget_zone",
    "last_plan",
    "load_policy",
    "move_device_rule",
    "principal_inputs",
    "reconcile",
    "save_policy",
    "schedule_flow_cut",
    "start",
    "status",
    "stop",
    "tick",
    "zone_internet_states",
    "upsert_profile",
    "upsert_rule",
]
