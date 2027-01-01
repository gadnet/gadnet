#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import hashlib
import json
import time
import weakref
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from ..core.config import _get_system_value, router_hostname
from ..infrastructure.logging.logger_factory import get_module_logger
from .gateway import gateway_advert
from .notifications import client_settings as notification_client_settings
from .policy_generation import GenerationWatch

if TYPE_CHECKING:
    from ..network.dns_filter.unbound_config_generator import ScopedDomainList

_logger = get_module_logger(__name__)

SCRIPT_VERSION = 1

CONTAINER_SELECTORS: tuple[str, ...] = (
    "article",
    "[role=article]",
    "li",
    "ytd-rich-item-renderer",
    "ytd-video-renderer",
    "ytd-compact-video-renderer",
    "ytd-reel-item-renderer",
    "ytd-grid-video-renderer",
    "[data-testid*=post]",
    "[data-testid*=tweet]",
    "[data-e2e*=item]",
    "[data-e2e*=video]",
)

_NON_DOMAIN_BUCKETS = {
    "url_pattern": "url_patterns",
    "youtube_channel": "youtube_channels",
    "youtube_video": "youtube_videos",
    "social_handle": "social_handles",
}
_ALLOW_BUCKETS = {
    "youtube_channel": "youtube_channels_allow",
    "youtube_video": "youtube_videos_allow",
    "social_handle": "social_handles_allow",
}


def snapshot_ttl_seconds() -> int:
    try:
        value = int(_get_system_value("BROWSER_POLICY_TTL_SECONDS", 3600, int))
    except (TypeError, ValueError):
        value = 3600
    return max(300, min(value, 7 * 86400))


def feed_max_entries() -> int:
    try:
        value = int(_get_system_value("BROWSER_SNAPSHOT_FEED_MAX_ENTRIES", 50000, int))
    except (TypeError, ValueError):
        value = 50000
    return max(0, value)


def snapshot_memo_seconds() -> int:
    try:
        value = int(_get_system_value("BROWSER_POLICY_MEMO_TTL_SECONDS", 10, int))
    except (TypeError, ValueError):
        value = 10
    return max(0, min(value, 60))


_inputs_cache: tuple[float, Any, int | None] | None = None
_inputs_generation = 0
_inputs_refresh: asyncio.Task | None = None
_inputs_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)
_lookup_memo: tuple[Any, Any] | None = None
_lookup_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)
_generation = GenerationWatch()
_sorted_memo: tuple[Any, dict[int, tuple[list[str], list[str]]]] | None = None


def invalidate_scoped_inputs() -> None:
    global _inputs_cache, _inputs_generation, _lookup_memo, _sorted_memo
    _inputs_cache = None
    _lookup_memo = None
    _sorted_memo = None
    _inputs_generation += 1
    _snapshot_memo.clear()
    _snapshot_inflight.clear()


def _inputs_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _inputs_locks.get(loop)
    if lock is None:
        lock = _inputs_locks[loop] = asyncio.Lock()
    return lock


async def _load_scoped_locked() -> Any:
    global _inputs_cache
    from ..network.dns_filter.domain_lookup import load_scoped_inputs
    from .gateway import inputs_ttl_seconds

    async with _inputs_lock():
        cached = _inputs_cache
        if cached is not None and cached[0] > time.monotonic():
            redis_gen = await _generation.current()
            if redis_gen is None or cached[2] is None or cached[2] == redis_gen:
                return cached[1]
        generation = _inputs_generation
        redis_gen = await _generation.current(force=True)
        value = await load_scoped_inputs()
        if generation == _inputs_generation:
            _inputs_cache = (time.monotonic() + inputs_ttl_seconds(), value, redis_gen)
        return value


def _refresh_in_background() -> None:
    global _inputs_refresh
    task = _inputs_refresh
    if (
        task is not None
        and not task.done()
        and task.get_loop() is (asyncio.get_running_loop())
    ):
        return

    async def _refresh() -> None:
        try:
            await _load_scoped_locked()
        except Exception as exc:  # noqa: BLE001
            _logger.warning("snapshot inputs refresh failed: %s", exc)

    _inputs_refresh = asyncio.get_running_loop().create_task(_refresh())


async def _scoped_inputs() -> Any:
    cached = _inputs_cache
    if cached is not None:
        redis_gen = await _generation.current()
        same = redis_gen is None or cached[2] is None or cached[2] == redis_gen
        if same and _inputs_cache is cached:
            if cached[0] <= time.monotonic():
                _refresh_in_background()
            return cached[1]
    return await _load_scoped_locked()


async def _lookup_inputs(scoped: Any) -> Any:
    global _lookup_memo
    from ..network.dns_filter.domain_lookup import LookupInputs

    memo = _lookup_memo
    if memo is not None and memo[0] is scoped:
        return memo[1]
    loop = asyncio.get_running_loop()
    lock = _lookup_locks.get(loop)
    if lock is None:
        lock = _lookup_locks[loop] = asyncio.Lock()
    async with lock:
        memo = _lookup_memo
        if memo is not None and memo[0] is scoped:
            return memo[1]
        lookup = await LookupInputs.load(scoped=scoped)
        _lookup_memo = (scoped, lookup)
        return lookup


async def _load_inputs(username: str) -> Any:
    try:
        return await _scoped_inputs()
    except Exception as exc:
        _logger.warning("snapshot inputs unavailable for %s: %s", username, exc)
        return None


async def _domain_lists(
    username: str, roles: list[str], inputs: Any = None
) -> tuple[list[dict[str, Any]] | None, list[dict[str, str]]]:
    from ..network.dns_filter.domain_lookup import lists_reaching_person

    if inputs is None:
        inputs = await _load_inputs(username)
    if inputs is None:
        return None, []
    lists, _policies, assignments = inputs
    cap = feed_max_entries()
    carried: list[dict[str, Any]] = []
    home_only: list[dict[str, str]] = []
    for sl in lists_reaching_person(lists, assignments, username, roles):
        size = len(sl.whitelist) + len(sl.blacklist)
        if size > cap:
            home_only.append(
                {"scope": sl.scope, "name": sl.name, "reason": "too_large"}
            )
            continue
        allow, block = _sorted_halves(inputs, sl)
        carried.append(
            {
                "scope": sl.scope,
                "name": sl.name,
                "allow": list(allow),
                "block": list(block),
            }
        )
    shared_blocks = await _shared_zone_blocks(lists)
    if len(shared_blocks) > cap:
        home_only.append({"scope": "zone", "name": "all-zones", "reason": "too_large"})
    elif shared_blocks:
        position = next(
            (
                i
                for i, item in enumerate(carried)
                if item["scope"] not in {"device", "user", "role"}
            ),
            len(carried),
        )
        carried.insert(
            position,
            {
                "scope": "zone",
                "name": "all-zones",
                "allow": [],
                "block": sorted(shared_blocks),
            },
        )
    return carried, home_only


async def _shared_zone_blocks(lists: Sequence[ScopedDomainList]) -> set[str]:
    from ..network.dns_filter.domain_lookup import _suffixes
    from ..network.dns_filter.unbound_config_generator import EVERYONE_TARGET
    from ..network.zones.manager import zone_manager
    from ..network.zones.models import ZoneType

    zone_lists = {
        sl.targets[0]: sl
        for sl in lists
        if sl.scope == "zone"
        and len(sl.targets) == 1
        and sl.targets[0] != EVERYONE_TARGET
    }
    if len(zone_lists) < 2:
        return set()
    try:
        zones = await zone_manager.list_zone_definitions()
    except Exception as exc:
        _logger.debug("Could not verify household zones for browser policy: %s", exc)
        return set()
    zone_ids = {z.zone_id for z in zones if z.zone_type != ZoneType.ISOLATED}
    if len(zone_ids) < 2 or not zone_ids <= zone_lists.keys():
        return set()

    first, *rest = [zone_lists[zone_id] for zone_id in zone_ids]
    blocks = set(first.blacklist).intersection(*(sl.blacklist for sl in rest))
    if not blocks:
        return blocks

    allows = set(first.whitelist).union(*(sl.whitelist for sl in rest))
    for domain in allows:
        blocks.difference_update(_suffixes(domain))
    return {domain for domain in blocks if allows.isdisjoint(_suffixes(domain))}


def _sorted_halves(inputs: Any, sl: Any) -> tuple[list[str], list[str]]:
    global _sorted_memo
    memo = _sorted_memo
    if memo is None or memo[0] is not inputs:
        memo = _sorted_memo = (inputs, {})
    key = id(sl)
    halves = memo[1].get(key)
    if halves is None:
        halves = memo[1][key] = (sorted(sl.whitelist), sorted(sl.blacklist))
    return halves


def _ai_agents_enabled() -> bool:
    try:
        raw = _get_system_value("BROWSER_AI_AGENTS_ENABLED", "true")
    except Exception:
        return True
    return str(raw).strip().lower() not in ("false", "0", "no", "off")


async def _ai_agents(
    username: str, client_ip: str | None, inputs: Any, catalog: Any
) -> list[dict[str, str]]:
    from ..network.dns_filter.domain_lookup import LookupInputs, decide_for_person

    if not _ai_agents_enabled():
        _logger.info("AI agents off (BROWSER_AI_AGENTS_ENABLED) for %s", username)
        return []
    if not isinstance(inputs, LookupInputs):
        _logger.info("AI agents withheld for %s: no lookup inputs", username)
        return []
    agents: list[dict[str, str]] = []
    judged = 0
    for svc in catalog.services:
        if not svc.launch_url:
            continue
        judged += 1
        try:
            verdict = await decide_for_person(
                svc.launch_host, username, client_ip, inputs
            )
        except Exception as exc:
            _logger.warning("AI agent %s not judged: %s", svc.service_id, exc)
            continue
        if verdict.blocked:
            _logger.info(
                "AI agent %s withheld for %s at %s: %s %s",
                svc.service_id,
                username,
                client_ip,
                verdict.source,
                verdict.matched_entry,
            )
            continue
        agents.append(
            {
                "service": svc.service_id,
                "name": svc.name,
                "vendor": svc.vendor,
                "group": svc.group,
                "url": svc.launch_url,
            }
        )
    _logger.debug(
        "AI agents for %s at %s: %d of %d offered",
        username,
        client_ip,
        len(agents),
        judged,
    )
    return agents


async def _page_controls(
    username: str, roles: list[str], zone_ids: list[str], devices: set[str]
) -> list[dict[str, Any]]:
    from ..network.ai_access.service import browser_page_controls, current_plan

    async def controls_for(device: str | None) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        for control in await browser_page_controls(
            username=username, roles=roles, zone_ids=zone_ids, device_uuid=device
        ):
            out.setdefault(str(control.get("service")), []).append(control)
        return out

    if len(devices) <= 1:
        merged = await controls_for(next(iter(devices), None))
    else:
        _policy, _catalog, plan = await current_plan()
        decided: dict[str, str] = {}
        for key in sorted(devices):
            for rule in plan.page_rules:
                if rule.scope != "device" or rule.target != key:
                    continue
                for sid in rule.allowed | rule.blocked:
                    decided.setdefault(sid, key)
        merged = await controls_for(None)
        for key in sorted(set(decided.values())):
            per_key = await controls_for(key)
            for sid, owner in decided.items():
                if owner != key:
                    continue
                if sid in per_key:
                    merged[sid] = per_key[sid]
                else:
                    merged.pop(sid, None)
    return [c for sid in sorted(merged) for c in merged[sid]]


async def _ai_access(
    username: str,
    roles: list[str],
    client_ip: str | None,
    inputs: Any = None,
    scoped: Any = None,
) -> dict[str, Any]:
    from ..network.ai_access.catalog import load_catalog
    from .content_blocking import _place, _zone_inputs

    try:
        zone_subnets, device_ips = await _zone_inputs()
        zones, devices = _place(client_ip, zone_subnets, device_ips)
        controls = await _page_controls(username, roles, sorted(zones), devices)
        catalog = load_catalog()
        report_domains = sorted(catalog.all_domains())
    except Exception as exc:
        _logger.warning("AI access block unavailable for %s: %s", username, exc)
        return {"page_controls": [], "report_domains": [], "agents": []}
    if inputs is None and scoped is not None and _ai_agents_enabled():
        try:
            inputs = await _lookup_inputs(scoped)
        except Exception as exc:
            _logger.warning("AI lookup inputs unavailable for %s: %s", username, exc)
    agents = await _ai_agents(username, client_ip, inputs, catalog)
    return {
        "page_controls": controls,
        "report_domains": report_domains,
        "agents": agents,
    }


async def _content_blocking(
    username: str, roles: list[str], client_ip: str | None, inputs: Any
) -> dict[str, Any]:
    from .content_blocking import effective_content_blocking

    return await effective_content_blocking(username, roles, client_ip, inputs=inputs)


def _version(content: dict[str, Any]) -> str:
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def _add_unique(bucket: list, value: Any) -> None:
    if value not in bucket:
        bucket.append(value)


async def _entry_grants(
    username: str, channel_entries: list[str]
) -> list[dict[str, str]]:
    from ..auth.guardian import active_entry_grants
    from ..network.dns_filter.entry_types import channel_aliases

    try:
        grants = await active_entry_grants(username)
    except Exception as exc:
        _logger.warning("entry grants unavailable for %s: %s", username, exc)
        return []
    out: list[dict[str, str]] = []
    for grant in grants:
        values = [grant["value"]]
        if grant["type"] == "youtube_channel":
            wanted = grant["value"].lower()
            for entry in channel_entries:
                aliases = channel_aliases(entry)
                if wanted in (a.lower() for a in aliases):
                    values.extend(aliases)
        for value in values:
            _add_unique(out, {"type": grant["type"], "value": value})
    return out


def _social_rules() -> dict[str, Any] | None:
    try:
        from ..network.dns_filter.social_rules import load_social_rules

        return load_social_rules()
    except Exception as exc:
        _logger.warning("social site rules unavailable: %s", exc)
        return None


async def _assignments_for(username: str, roles: list[str]) -> list[Any]:
    from ..network.dns_filter.manager import dns_filter_manager

    found = list(await dns_filter_manager.get_assignments_for_user(username))
    for slug in roles:
        found.extend(await dns_filter_manager.get_assignments_for_role(slug))
    return [a for a in found if a.enabled and a.list_id]


_SAFE_SEARCH_LAST_KNOWN_MAX = 1024
_safe_search_last_known: dict[tuple[str, tuple[str, ...]], bool] = {}


async def _safe_search_for(username: str, roles: list[str]) -> bool:
    cache_key = (username, tuple(sorted(roles)))
    try:
        from ..network.dns_filter.category_manager import category_manager
        from ..network.dns_filter.manager import dns_filter_manager

        result = False
        settings = await dns_filter_manager.get_settings()
        if (
            settings.safe_search_router_wide
            or username in (settings.safe_search_usernames or [])
            or (set(roles) & set(getattr(settings, "safe_search_roles", []) or []))
        ):
            result = True
        else:
            policies = await category_manager.list_policies(include_templates=False)
            wanted = {p.policy_id for p in policies if p.enabled and p.safe_search}
            for a in await category_manager.list_policy_assignments():
                if not a.enabled or a.policy_id not in wanted:
                    continue
                if a.username == username or (a.role and a.role in roles):
                    result = True
                    break
        if len(_safe_search_last_known) >= _SAFE_SEARCH_LAST_KNOWN_MAX:
            _safe_search_last_known.clear()
        _safe_search_last_known[cache_key] = result
        return result
    except Exception as exc:
        _logger.warning("safe search lookup failed for %s: %s", username, exc)
        return _safe_search_last_known.get(cache_key, True)


async def _blocked_categories(username: str, roles: list[str]) -> list[str]:
    try:
        from ..network.dns_filter.category_manager import category_manager

        effective = await category_manager.resolve_effective_policy(
            username=username, roles=roles
        )
    except Exception as exc:
        _logger.debug("effective policy failed for %s: %s", username, exc)
        return []
    return sorted(
        key
        for key, rule in effective.category_rules.items()
        if getattr(rule.action, "value", rule.action) == "block"
    )


async def fraud_protection_block(username: str) -> dict[str, Any]:
    from ..detection.fraud_analyzer import fraud_analyzer
    from . import call_state

    try:
        rules = await fraud_analyzer.enabled_rules()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("fraud rules unavailable for the snapshot: %s", exc)
        rules = []
    return {
        **call_state.snapshot_block(await call_state.call_for(username) is not None),
        "trigger_domains": sorted(
            {r.trigger_domain.lower().strip(".") for r in rules if r.trigger_domain}
        ),
        "remote_tool_domains": sorted(
            {d.lower().strip(".") for r in rules for d in r.blocked_domains if d}
        ),
    }


async def _devtools_enabled(username: str) -> bool:
    from .devtools import enabled

    return await enabled(username)


async def listed_entry_keys(username: str) -> set[str]:
    from ..auth.roles.store import normalise_slugs
    from ..core.database import db
    from ..network.dns_filter.entry_types import channel_aliases
    from ..network.dns_filter.manager import dns_filter_manager
    from .block_stats import entry_key

    row = await db.get_user_by_username(username)
    if not row:
        return set()
    roles = normalise_slugs(row.get("policy_roles") or [])
    out: set[str] = set()
    seen: set[str] = set()
    for assignment in await _assignments_for(username, roles):
        if not assignment.list_id or assignment.list_id in seen:
            continue
        seen.add(assignment.list_id)
        named = await dns_filter_manager.get_custom_list(assignment.list_id)
        kind = getattr(named, "entry_type", None)
        if named is None or kind not in ("keyword", *_NON_DOMAIN_BUCKETS):
            continue
        for entry in named.domains:
            out.add(entry_key(kind, entry))
            if kind == "youtube_channel":
                for alias in channel_aliases(entry):
                    out.add(entry_key(kind, alias))
    return out


async def effective_policy_for_user(
    username: str, client_ip: str | None = None
) -> dict[str, Any] | None:
    from ..auth.guardian import active_grants
    from ..auth.roles.store import normalise_slugs, role_store
    from ..core.database import db
    from ..network.dns_filter.entry_types import channel_aliases
    from ..network.dns_filter.manager import dns_filter_manager
    from .notifications import is_admin

    row = await db.get_user_by_username(username)
    if not row:
        return None
    roles = normalise_slugs(row.get("policy_roles") or [])
    role_defaults = await role_store.defaults_for(roles)
    default_match = list(role_defaults.keyword_match_default)

    keywords: list[dict[str, Any]] = []
    buckets: dict[str, list[str]] = {
        name: [] for name in (*_NON_DOMAIN_BUCKETS.values(), *_ALLOW_BUCKETS.values())
    }
    domain_block: list[str] = []
    domain_allow: list[str] = []
    channel_entries: list[str] = []

    lists_cache: dict[str, Any] = {}
    for assignment in await _assignments_for(username, roles):
        if assignment.list_id not in lists_cache:
            lists_cache[assignment.list_id] = await dns_filter_manager.get_custom_list(
                assignment.list_id
            )
        named = lists_cache[assignment.list_id]
        if named is None:
            continue
        source = {
            "scope": assignment.scope.value,
            "target": assignment.role or assignment.username,
            "list": named.name,
        }
        if named.entry_type == "keyword":
            match = list(named.keyword_match or default_match)
            matching = getattr(named, "keyword_matching", None)
            for term in named.domains:
                keywords.append(
                    {
                        "term": term,
                        "match": match,
                        "action": named.keyword_action or "auto",
                        "source": source,
                        **(
                            {
                                "matching": matching,
                                "variants": getattr(named, "keyword_variants", {}).get(
                                    term, [term]
                                ),
                            }
                            if matching
                            else {}
                        ),
                    }
                )
        elif named.entry_type in _NON_DOMAIN_BUCKETS:
            allow = assignment.action.value == "allow"
            if allow and named.entry_type not in _ALLOW_BUCKETS:
                continue
            bucket = buckets[
                (_ALLOW_BUCKETS if allow else _NON_DOMAIN_BUCKETS)[named.entry_type]
            ]
            for entry in named.domains:
                if named.entry_type == "youtube_channel":
                    _add_unique(channel_entries, entry)
                    for alias in channel_aliases(entry):
                        _add_unique(bucket, alias)
                else:
                    _add_unique(bucket, entry)
        else:
            target = (
                domain_allow if assignment.action.value == "allow" else domain_block
            )
            for domain in named.domains:
                _add_unique(target, domain)

    grants = sorted((await active_grants()).get(username, set()))
    for domain in grants:
        _add_unique(domain_allow, domain)
    allowed_domains = set(domain_allow)
    domain_block = [domain for domain in domain_block if domain not in allowed_domains]

    from ..i18n.translator import get_configured_language

    inputs = await _load_inputs(username)
    domain_lists, home_only_lists = await _domain_lists(username, roles, inputs)

    content: dict[str, Any] = {
        "username": username,
        "language": get_configured_language(),
        "roles": roles,
        "role_defaults": role_defaults.model_dump(
            mode="json", exclude={"session_policy"}
        ),
        "keywords": keywords,
        **buckets,
        "domain_rules": {"block": sorted(domain_block), "allow": sorted(domain_allow)},
        **({"domain_lists": domain_lists} if domain_lists is not None else {}),
        "home_only_lists": home_only_lists,
        "exceptions": grants,
        "entry_grants": await _entry_grants(username, channel_entries),
        **({"social_rules": rules} if (rules := _social_rules()) else {}),
        "safe_search": await _safe_search_for(username, roles),
        "blocked_categories": await _blocked_categories(username, roles),
        "container_selectors": list(CONTAINER_SELECTORS),
        "script_version": (
            2 if any(k.get("matching") for k in keywords) else SCRIPT_VERSION
        ),
        "gateway": gateway_advert(),
        "content_blocking": await _content_blocking(username, roles, client_ip, inputs),
        "ai_access": await _ai_access(username, roles, client_ip, scoped=inputs),
        "router_host": router_hostname(),
        **(
            {"router_admin_port": _get_system_value("GADNET_PORT", 8443, int)}
            if is_admin(row)
            else {}
        ),
        "notifications": notification_client_settings(),
        "devtools": await _devtools_enabled(username),
        "fraud_protection": await fraud_protection_block(username),
    }
    now = datetime.now(UTC)
    ttl = snapshot_ttl_seconds()
    if _get_system_value("BROWSER_REQUIRE_FRESH_POLICY", False, bool):
        content["require_fresh_policy"] = True
        content["policy_renewal_period"] = int(now.timestamp()) // (ttl // 2)
    return {
        "version": _version(content),
        "generated_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl)).isoformat(),
        **content,
    }


class SnapshotEntry:

    __slots__ = (
        "_body",
        "expires_at",
        "generation",
        "minute",
        "redis_generation",
        "snapshot",
        "version",
    )

    def __init__(
        self,
        snapshot: dict[str, Any],
        *,
        expires_at: float,
        generation: int,
        redis_generation: int | None,
        minute: int,
    ) -> None:
        self.snapshot = snapshot
        self.version = str(snapshot.get("version"))
        self.expires_at = expires_at
        self.generation = generation
        self.redis_generation = redis_generation
        self.minute = minute
        self._body: bytes | None = None

    def body(self) -> bytes:
        if self._body is None:
            from . import store

            payload = {**self.snapshot, "poll_seconds": store.policy_poll_seconds()}
            self._body = json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        return self._body


_SNAPSHOT_MEMO_MAX = 1024
_snapshot_memo: dict[tuple[str, str | None], SnapshotEntry] = {}
_snapshot_inflight: dict[
    tuple[str, str | None], tuple[asyncio.Task, int, int | None, int]
] = {}


def _minute_now() -> int:
    return int(time.time() // 60)


async def cached_policy_snapshot(
    username: str, client_ip: str | None = None
) -> SnapshotEntry | None:
    key = (username, client_ip)
    ttl = snapshot_memo_seconds()
    generation = _inputs_generation
    minute = _minute_now()
    redis_gen = await _generation.current()
    if ttl > 0:
        entry = _snapshot_memo.get(key)
        if entry is not None:
            if (
                entry.expires_at > time.monotonic()
                and entry.generation == generation
                and entry.minute == minute
                and (redis_gen is None or entry.redis_generation == redis_gen)
            ):
                return entry
            _snapshot_memo.pop(key, None)
    loop = asyncio.get_running_loop()
    slot = _snapshot_inflight.get(key)
    if (
        slot is None
        or slot[0].done()
        or slot[0].get_loop() is not loop
        or slot[1] != generation
        or slot[2] != redis_gen
        or slot[3] != minute
    ):
        task = loop.create_task(
            _build_snapshot_entry(key, ttl, generation, minute, redis_gen)
        )
        _snapshot_inflight[key] = (task, generation, redis_gen, minute)
        task.add_done_callback(_forget_inflight)
    else:
        task = slot[0]
    return await asyncio.shield(task)


def _forget_inflight(task: asyncio.Task) -> None:
    for key, slot in list(_snapshot_inflight.items()):
        if slot[0] is task:
            _snapshot_inflight.pop(key, None)


async def _build_snapshot_entry(
    key: tuple[str, str | None],
    ttl: int,
    generation: int,
    minute: int,
    redis_gen: int | None,
) -> SnapshotEntry | None:
    snapshot = await effective_policy_for_user(*key)
    if snapshot is None:
        return None
    entry = SnapshotEntry(
        snapshot,
        expires_at=time.monotonic() + ttl,
        generation=generation,
        redis_generation=redis_gen,
        minute=minute,
    )
    if (
        ttl > 0
        and generation == _inputs_generation
        and minute == _minute_now()
        and (await _generation.current()) == redis_gen
    ):
        if len(_snapshot_memo) >= _SNAPSHOT_MEMO_MAX:
            _snapshot_memo.clear()
        _snapshot_memo[key] = entry
    return entry
