#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from typing import Any
from weakref import WeakKeyDictionary

from ...infrastructure.logging.logger_factory import get_module_logger
from .device_keys import normalize_device_key
from .models import CategoryAction, DomainLookupResult, PolicyAssignmentScope
from .parsers import normalize_domain
from .unbound_config_generator import (
    _ZONE_TARGETED_SCOPES,
    EVERYONE_TARGET,
    ScopedDomainList,
    scoped_list_precedence,
    unbound_config_generator,
    zone_locks_for,
)

NOT_MODELLED = "conditional rules and SafeSearch are not evaluated"
_PREVIEW_LIST_TTL = 15.0


def _suffixes(domain: str) -> list[str]:
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def _first_match(domain: str, entries: set[str] | frozenset[str]) -> str | None:
    for candidate in _suffixes(domain):
        if candidate in entries:
            return candidate
    return None


def _list_decision(
    domain: str, sl: ScopedDomainList, allow: bool = True
) -> tuple[str, str] | None:
    allowed = _first_match(domain, sl.whitelist) if allow else None
    if allowed:
        return ("allow", allowed)
    blocked = _first_match(domain, sl.blacklist)
    if blocked:
        return ("block", blocked)
    return None


class _Client:

    def __init__(
        self,
        zone_ids: set[str],
        device_uuid: str | None,
        usernames: set[str],
        roles: set[str] | None = None,
        device_keys: set[str] | None = None,
    ) -> None:
        self.zone_ids = zone_ids
        self.device_uuid = device_uuid
        self.usernames = usernames
        self.roles = roles or set()
        self.device_keys = set(device_keys or ())
        if device_uuid:
            self.device_keys.add(device_uuid)
        self._signature: str | None = None

    @property
    def shared(self) -> bool:
        return len(self.usernames) > 1

    def signature(self) -> str:
        sig = self._signature
        if sig is None:
            sig = self._signature = "|".join(
                ",".join(sorted(part))
                for part in (
                    self.zone_ids,
                    self.device_keys,
                    self.usernames,
                    self.roles,
                )
            )
        return sig

    def list_route(self, sl: ScopedDomainList, policy_ids: set[str]) -> str | None:
        if self.device_keys & set(sl.device_targets):
            return "device"
        if self.usernames & set(sl.user_targets) or self.roles & set(sl.role_targets):
            return "person"
        if sl.scope in _ZONE_TARGETED_SCOPES:
            if self.device_keys & set(sl.excluded_devices):
                return None
            if EVERYONE_TARGET in sl.targets:
                return "zone"
            return "zone" if self.zone_ids & set(sl.targets) else None
        if sl.scope == "device":
            if self.device_keys & set(sl.targets):
                return "device"
            return None
        if sl.scope == "user":
            return "person" if self.usernames & set(sl.targets) else None
        if sl.scope == "role":
            return "person" if self.roles & set(sl.targets) else None
        if sl.scope == "policy":
            return "policy" if policy_ids & set(sl.targets) else None
        return None

    def list_applies(self, sl: ScopedDomainList, policy_ids: set[str]) -> bool:
        return self.list_route(sl, policy_ids) is not None


def ordered_lists(lists: list[ScopedDomainList]) -> list[ScopedDomainList]:
    return sorted(lists, key=scoped_list_precedence)


def lists_reaching_person(
    lists: list[ScopedDomainList],
    assignments: list,
    username: str,
    roles: set[str] | list[str],
) -> list[ScopedDomainList]:
    client = _Client(set(), None, {username}, set(roles))
    policy_ids = _applicable_policy_ids(assignments, client)
    return [sl for sl in ordered_lists(lists) if client.list_route(sl, policy_ids)]


async def load_scoped_inputs(
    *, require_complete: bool = False
) -> tuple[list[ScopedDomainList], list, list]:
    from .category_manager import category_manager
    from .manager import dns_filter_manager

    if require_complete:
        collected, policies, assignments = await asyncio.gather(
            dns_filter_manager.collect_scoped_domain_lists(require_complete=True),
            category_manager.list_policies(
                include_templates=False, require_complete=True
            ),
            category_manager.list_policy_assignments(require_complete=True),
        )
    else:
        collected = await dns_filter_manager.collect_scoped_domain_lists()
        policies = await category_manager.list_policies(include_templates=False)
        assignments = await category_manager.list_policy_assignments()
    lists = list(collected)
    mapping = {
        p.policy_id: unbound_config_generator._sanitize_tag(p.policy_id)
        for p in policies
    }
    lists.extend(unbound_config_generator.policy_custom_lists(policies, mapping))
    return lists, policies, assignments


@dataclass
class _PreviewLists:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    generation: int | None = None
    expires_at: float = 0.0
    value: tuple[list[ScopedDomainList], list, list] | None = None


_preview_lists: WeakKeyDictionary[asyncio.AbstractEventLoop, _PreviewLists] = (
    WeakKeyDictionary()
)


async def _preview_scoped_inputs() -> tuple[list[ScopedDomainList], list, list]:
    from ...browser.policy_generation import read

    cache = _preview_lists.setdefault(asyncio.get_running_loop(), _PreviewLists())
    async with cache.lock:
        generation = await read(primary_only=True)
        if (
            generation is not None
            and generation == cache.generation
            and cache.expires_at > time.monotonic()
            and cache.value is not None
        ):
            return cache.value

        cache.value = None
        value = await load_scoped_inputs(require_complete=True)
        if generation is not None:
            current = await read(primary_only=True)
            if current is not None and current != generation:
                raise RuntimeError("DNS policy changed during the preview")
            if current == generation:
                cache.value = value
                cache.generation = current
                cache.expires_at = time.monotonic() + _PREVIEW_LIST_TTL
        return value


def _client_exempt(a: Any, client: _Client) -> bool:
    if client.device_keys & set(getattr(a, "excluded_device_uuids", None) or []):
        return True
    if client.shared:
        return False
    return bool(client.usernames & set(getattr(a, "excluded_usernames", None) or []))


def _applicable_policy_ids(assignments: list, client: _Client) -> set[str]:
    return set(_policy_routes(assignments, client))


def _policy_routes(assignments: list, client: _Client) -> dict[str, set[str]]:
    routes: dict[str, set[str]] = {}
    for a in assignments:
        if not a.enabled:
            continue
        excluded = _client_exempt(a, client)
        route = None
        if a.scope == PolicyAssignmentScope.ALL:
            if not excluded:
                route = "zone"
        elif a.scope == PolicyAssignmentScope.ZONE:
            if a.zone_id in client.zone_ids and not excluded:
                route = "zone"
        elif a.scope == PolicyAssignmentScope.DEVICE:
            key = normalize_device_key(a.device_uuid) or a.device_uuid
            if key and key in client.device_keys:
                route = "device"
        elif a.scope == PolicyAssignmentScope.USER:
            if a.username in client.usernames and not excluded:
                route = "person"
        elif a.scope == PolicyAssignmentScope.ROLE:
            if a.role in client.roles and not excluded:
                route = "person"
        if route:
            routes.setdefault(a.policy_id, set()).add(route)
    return routes


def _routed_lists(
    client: _Client,
    lists: list[ScopedDomainList],
    assignments: list,
    routes: dict[str, set[str]],
) -> Iterator[tuple[ScopedDomainList, bool]]:
    policy_ids = set(routes)
    unexempt = [
        a
        for a in assignments
        if not (
            client.device_keys & set(getattr(a, "excluded_device_uuids", None) or [])
        )
    ]
    person_locked, device_locked = zone_locks_for(
        client.zone_ids, unexempt, None, client.usernames
    )

    def _allows(route: str, sl: ScopedDomainList) -> bool:
        if route == "person":
            if client.shared:
                return False
            return not person_locked or sl.zone_lock_exempt
        if route == "device":
            return not device_locked
        return True

    def _list_allows(route: str, sl: ScopedDomainList) -> bool:
        if route != "policy":
            return _allows(route, sl)
        via = set().union(*(routes.get(pid, set()) for pid in sl.targets))
        return any(_allows(r, sl) for r in via)

    for sl in ordered_lists(lists):
        route = client.list_route(sl, policy_ids)
        if route is not None:
            yield sl, _list_allows(route, sl)


def lists_reaching_device(
    lists: list[ScopedDomainList],
    assignments: list,
    zone: str,
    device_keys: set[str],
    owner: str,
    roles: list[str],
) -> list[tuple[ScopedDomainList, bool]]:
    keys = {normalize_device_key(key) or key for key in device_keys}
    client = _Client({zone}, None, {owner}, set(roles), keys)
    return list(
        _routed_lists(client, lists, assignments, _policy_routes(assignments, client))
    )


async def _decide(
    domain: str,
    client: _Client,
    lists: list[ScopedDomainList],
    policies: list,
    assignments: list,
    category_domains: dict[str, frozenset[str]] | None = None,
    *,
    require_complete: bool = False,
) -> dict[str, Any]:
    routes = _policy_routes(assignments, client)
    for sl, allow in _routed_lists(client, lists, assignments, routes):
        decision = _list_decision(domain, sl, allow)
        if decision:
            action, entry = decision
            result = {
                "blocked": action == "block",
                "whitelisted": action == "allow",
                "source": f"{sl.scope}:{sl.name}",
                "matched_entry": entry,
            }
            if sl.display_name:
                result["matched_source_name"] = sl.display_name
            return result

    from .category_manager import category_manager

    policy_ids = set(routes)
    now = datetime.now(UTC)
    confirmed_categories: dict[str, set[str]] = {}
    for policy in policies:
        if policy.is_template or policy.policy_id not in policy_ids:
            continue
        for rule in policy.category_rules:
            if rule.action != CategoryAction.BLOCK:
                continue
            sched = getattr(rule, "schedule", None)
            if sched is not None:
                try:
                    if not sched.is_active(now):
                        continue
                except Exception:
                    pass
            domains = (category_domains or {}).get(rule.category.value)
            if domains is None:
                if require_complete:
                    name = rule.category.value
                    if name not in confirmed_categories:
                        confirmed_categories[name] = (
                            await category_manager.get_category_domains(
                                rule.category, require_complete=True
                            )
                        )
                    domains = confirmed_categories[name]
                else:
                    domains = await category_manager.get_category_domains(rule.category)
            entry = _first_match(domain, domains)
            if entry:
                return {
                    "blocked": True,
                    "whitelisted": False,
                    "source": f"category:{rule.category.value}",
                    "matched_entry": entry,
                }
    return {
        "blocked": False,
        "whitelisted": False,
        "source": None,
        "matched_entry": None,
    }


async def explain_domain(
    domain: str,
    zone_id: str | None = None,
    device_uuid: str | None = None,
    username: str | None = None,
) -> DomainLookupResult:
    normalized = normalize_domain(domain)
    if not normalized:
        return DomainLookupResult(domain=domain, blocked=False, whitelisted=False)

    from .manager import dns_filter_manager

    lists, policies, assignments = await load_scoped_inputs()

    device_override = False
    if device_uuid:
        device_uuid = normalize_device_key(device_uuid) or device_uuid
        override = await dns_filter_manager.get_device_override(device_uuid)
        device_override = bool(override and override.enabled)
        client = await _client_for_device(device_uuid, zone_id)
        verdict = await _decide(normalized, client, lists, policies, assignments)
        return DomainLookupResult(
            domain=normalized,
            zone_id=zone_id or next(iter(sorted(client.zone_ids)), None),
            device_override=device_override,
            note=NOT_MODELLED,
            **verdict,
        )

    if username:
        client = _Client(
            {zone_id} if zone_id else set(),
            None,
            {username},
            await _roles_of({username}),
        )
        verdict = await _decide(normalized, client, lists, policies, assignments)
        return DomainLookupResult(
            domain=normalized, zone_id=zone_id, note=NOT_MODELLED, **verdict
        )

    if zone_id:
        client = _Client({zone_id}, None, set())
        verdict = await _decide(normalized, client, lists, policies, assignments)
        return DomainLookupResult(
            domain=normalized, zone_id=zone_id, note=NOT_MODELLED, **verdict
        )

    per_zone: list[dict[str, Any]] = []
    zone_ids = sorted(
        {a.zone_id for a in await dns_filter_manager.list_zone_assignments()}
        | {a.zone_id for a in assignments if a.zone_id}
    )
    for zid in zone_ids:
        verdict = await _decide(
            normalized, _Client({zid}, None, set()), lists, policies, assignments
        )
        per_zone.append({"zone_id": zid, **verdict})
    blocking = [v for v in per_zone if v["blocked"]]
    first = blocking[0] if blocking else None
    return DomainLookupResult(
        domain=normalized,
        blocked=bool(blocking),
        whitelisted=bool(per_zone) and all(v["whitelisted"] for v in per_zone),
        source=first["source"] if first else None,
        matched_entry=first["matched_entry"] if first else None,
        zone_id=first["zone_id"] if first else None,
        per_zone=per_zone,
        note=NOT_MODELLED,
    )


async def _client_for_device(device_uuid: str, zone_id: str | None) -> _Client:
    from .category_manager import category_manager

    zones: set[str] = {zone_id} if zone_id else set()
    usernames: set[str] = set()
    try:
        zone_subnets, device_ips, user_device_ips = (
            await category_manager._build_zone_inputs()
        )
    except Exception as e:
        get_module_logger(__name__).info(f"lookup: zone inputs unavailable: {e}")
        return _Client(zones, device_uuid, usernames)

    ip = device_ips.get(device_uuid)
    keys: set[str] = set()
    if ip:
        keys = {normalize_device_key(k) or k for k, v in device_ips.items() if v == ip}
        addr = ip_address(ip)
        for zid, subnets in zone_subnets.items():
            for subnet in subnets:
                try:
                    if addr in ip_network(subnet, strict=False):
                        zones.add(zid)
                except ValueError:
                    continue
        usernames = {u for u, ips in (user_device_ips or {}).items() if ip in ips}
    roles = await _roles_of(usernames)
    return _Client(zones, device_uuid, usernames, roles, keys)


async def _roles_of(usernames: set[str]) -> set[str]:
    if not usernames:
        return set()
    try:
        from ...auth.roles.store import role_store

        members = await role_store.members_by_role()
        return {slug for slug, people in members.items() if people & usernames}
    except Exception as e:
        get_module_logger(__name__).debug(f"lookup: role membership unavailable: {e}")
        return set()


def _host_key(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        addr = ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return None
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


async def preview_domain_for_client(
    domain: str, *, client_ip: str | None = None, device_key: str | None = None
) -> DomainLookupResult | None:
    from ...auth.roles.store import role_store
    from .category_manager import category_manager

    normalized = normalize_domain(domain)
    if normalized is None:
        return None
    async with asyncio.TaskGroup() as reads:
        policy_read = reads.create_task(_preview_scoped_inputs())
        zone_subnets, device_ips, user_device_ips = (
            await category_manager._build_zone_inputs(
                require_zones=True, confirm_topology=True
            )
        )
        if device_key is not None:
            client_ip = device_ips.get(normalize_device_key(device_key) or device_key)
        host = _host_key(client_ip)
        if host is None:
            policy_read.cancel()
            return None
        address = ip_address(host)
        if address.is_loopback or address.is_unspecified or address.is_link_local:
            policy_read.cancel()
            return None

        zones = {
            zid for zid, net in _parse_zone_networks(zone_subnets) if address in net
        }
        keys = {key for key, ip in device_ips.items() if _host_key(ip) == host}
        if not zones and not keys:
            policy_read.cancel()
            return None
        people = {
            person
            for person, ips in user_device_ips.items()
            if any(_host_key(ip) == host for ip in ips)
        }
        roles = await role_store.dns_members_by_role(people)
    lists, policies, assignments = policy_read.result()
    client = _Client(
        zones, None, people, {role for role, members in roles.items() if members}, keys
    )
    verdict = await _decide(
        normalized, client, lists, policies, assignments, require_complete=True
    )
    return DomainLookupResult(domain=normalized, note=NOT_MODELLED, **verdict)


class CategoryDomainCache:

    def __init__(self) -> None:
        self._entries: dict[str, tuple[tuple, frozenset[str]]] = {}

    @staticmethod
    def _revision(sources: list) -> tuple:
        return tuple(
            sorted(
                (
                    str(s.source_id),
                    str(getattr(s, "last_refresh", None)),
                    int(getattr(s, "domain_count", 0) or 0),
                    str(getattr(s, "updated_at", None)),
                )
                for s in sources
                if s.enabled
            )
        )

    async def get_many(
        self, categories: set
    ) -> tuple[dict[str, frozenset[str]], tuple]:
        from .category_manager import category_manager

        if not categories:
            self._entries.clear()
            return {}, ()
        sources = await category_manager.list_category_sources()
        out: dict[str, frozenset[str]] = {}
        revision: list[tuple] = []
        for category in sorted(categories, key=lambda c: c.value):
            rev = self._revision([s for s in sources if s.category == category])
            cached = self._entries.get(category.value)
            if cached is None or cached[0] != rev:
                try:
                    domains = frozenset(
                        await category_manager.get_category_domains(category)
                    )
                except Exception as e:
                    get_module_logger(__name__).info(
                        f"lookup: category {category.value} unavailable: {e}"
                    )
                    continue
                cached = (rev, domains)
                self._entries[category.value] = cached
            out[category.value] = cached[1]
            revision.append((category.value, rev))
        for stale in set(self._entries) - {c.value for c in categories}:
            self._entries.pop(stale, None)
        return out, tuple(revision)


category_domain_cache = CategoryDomainCache()


def _block_categories(policies: list) -> set:
    return {
        rule.category
        for p in policies
        if not getattr(p, "is_template", False)
        for rule in getattr(p, "category_rules", None) or []
        if rule.action == CategoryAction.BLOCK
    }


def _dump(model: Any) -> str:
    dump = getattr(model, "model_dump_json", None)
    return dump() if callable(dump) else repr(model)


def inputs_revision(
    lists: list[ScopedDomainList],
    policies: list,
    assignments: list,
    zone_subnets: dict[str, list[str]],
    members_by_role: dict[str, set[str]],
    device_ips: dict[str, str],
    user_device_ips: dict[str, list[str]],
    category_revision: tuple = (),
) -> str:
    import hashlib

    parts: list[Any] = [
        sorted(
            (
                sl.scope,
                sl.name,
                sl.tag,
                sorted(sl.targets),
                sorted(sl.device_targets),
                sorted(sl.excluded_devices),
                sorted(sl.user_targets),
                sorted(sl.role_targets),
                bool(sl.zone_lock_exempt),
                len(sl.whitelist),
                hash(frozenset(sl.whitelist)),
                len(sl.blacklist),
                hash(frozenset(sl.blacklist)),
            )
            for sl in lists
        ),
        sorted(_dump(p) for p in policies),
        sorted(_dump(a) for a in assignments),
        sorted((z, sorted(s)) for z, s in zone_subnets.items()),
        sorted((r, sorted(m)) for r, m in members_by_role.items()),
        sorted(device_ips.items()),
        sorted((u, sorted(i)) for u, i in user_device_ips.items()),
        category_revision,
    ]
    return hashlib.sha256(repr(parts).encode()).hexdigest()


def _parse_zone_networks(zone_subnets: dict[str, list[str]]) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    for zid, subnets in zone_subnets.items():
        for subnet in subnets:
            try:
                out.append((zid, ip_network(subnet, strict=False)))
            except ValueError:
                continue
    return out


class LookupInputs:

    def __init__(
        self,
        lists: list[ScopedDomainList],
        policies: list,
        assignments: list,
        zone_subnets: dict[str, list[str]],
        members_by_role: dict[str, set[str]],
        device_ips: dict[str, str] | None = None,
        user_device_ips: dict[str, list[str]] | None = None,
        category_domains: dict[str, frozenset[str]] | None = None,
        revision: str = "",
    ) -> None:
        self.lists = lists
        self.policies = policies
        self.assignments = assignments
        self.zone_subnets = zone_subnets
        self.members_by_role = members_by_role
        self.device_ips = device_ips or {}
        self.user_device_ips = user_device_ips or {}
        self.category_domains = category_domains
        self.revision = revision or inputs_revision(
            lists,
            policies,
            assignments,
            zone_subnets,
            members_by_role,
            self.device_ips,
            self.user_device_ips,
        )
        self._keys_by_ip: dict[str, set[str]] = {}
        for key, ip in self.device_ips.items():
            host = _host_key(ip)
            norm = normalize_device_key(key) or key
            if host and norm:
                self._keys_by_ip.setdefault(host, set()).add(norm)
        self._people_by_ip: dict[str, set[str]] = {}
        for username, ips in self.user_device_ips.items():
            for ip in ips or []:
                host = _host_key(ip)
                if host:
                    self._people_by_ip.setdefault(host, set()).add(username)
        self.zone_networks: tuple[tuple[str, Any], ...] = tuple(
            _parse_zone_networks(zone_subnets)
        )
        self._clients: dict[tuple[str, str | None], _Client] = {}

    @classmethod
    async def load(cls, scoped: tuple | None = None) -> LookupInputs:
        from .category_manager import category_manager

        lists, policies, assignments = scoped or await load_scoped_inputs()
        zone_subnets: dict[str, list[str]] = {}
        device_ips: dict[str, str] = {}
        user_device_ips: dict[str, list[str]] = {}
        try:
            zone_inputs = await category_manager._build_zone_inputs()
            zone_subnets, device_ips, user_device_ips = zone_inputs
        except Exception as e:
            get_module_logger(__name__).info(f"lookup: zone inputs unavailable: {e}")
        members: dict[str, set[str]] = {}
        try:
            from ...auth.roles.store import role_store

            members = {
                slug: set(people)
                for slug, people in (await role_store.members_by_role()).items()
            }
        except Exception as e:
            get_module_logger(__name__).debug(
                f"lookup: role membership unavailable: {e}"
            )
        category_domains: dict[str, frozenset[str]] = {}
        category_revision: tuple = ()
        try:
            category_domains, category_revision = await category_domain_cache.get_many(
                _block_categories(policies)
            )
        except Exception as e:
            get_module_logger(__name__).info(f"lookup: category sets unavailable: {e}")
        revision = inputs_revision(
            lists,
            policies,
            assignments,
            zone_subnets,
            members,
            device_ips,
            user_device_ips,
            category_revision,
        )
        return cls(
            lists,
            policies,
            assignments,
            zone_subnets,
            members,
            device_ips,
            user_device_ips,
            category_domains,
            revision,
        )

    def zones_for_ip(self, ip: str | None) -> set[str]:
        zones: set[str] = set()
        host = _host_key(ip)
        if not host:
            return zones
        addr = ip_address(host)
        for zid, net in self.zone_networks:
            if addr.version == net.version and addr in net:
                zones.add(zid)
        return zones

    def roles_of(self, username: str) -> set[str]:
        return {
            slug for slug, people in self.members_by_role.items() if username in people
        }

    def device_keys_for_ip(self, ip: str | None) -> set[str]:
        host = _host_key(ip)
        return set(self._keys_by_ip.get(host, ())) if host else set()

    def people_for_ip(self, ip: str | None) -> set[str]:
        host = _host_key(ip)
        return set(self._people_by_ip.get(host, ())) if host else set()

    def client_for(self, username: str, client_ip: str | None) -> _Client:
        key = (username, _host_key(client_ip))
        cached = self._clients.get(key)
        if cached is not None:
            return cached
        usernames = {username} | self.people_for_ip(client_ip)
        roles: set[str] = set()
        for person in usernames:
            roles |= self.roles_of(person)
        client = _Client(
            self.zones_for_ip(client_ip),
            None,
            usernames,
            roles,
            device_keys=self.device_keys_for_ip(client_ip),
        )
        if len(self._clients) >= 4096:
            self._clients.clear()
        self._clients[key] = client
        return client


async def decide_for_person(
    domain: str, username: str, client_ip: str | None, inputs: LookupInputs
) -> DomainLookupResult:
    normalized = normalize_domain(domain)
    if not normalized:
        return DomainLookupResult(domain=domain, blocked=False, whitelisted=False)
    client = inputs.client_for(username, client_ip)
    verdict = await _decide(
        normalized,
        client,
        inputs.lists,
        inputs.policies,
        inputs.assignments,
        inputs.category_domains,
    )
    return DomainLookupResult(
        domain=normalized,
        zone_id=next(iter(sorted(client.zone_ids)), None),
        note=NOT_MODELLED,
        **verdict,
    )
