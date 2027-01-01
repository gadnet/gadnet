#!/usr/bin/env python3

import asyncio
import hashlib
import re
import time
from collections.abc import Callable, Iterator
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from os import stat_result
from pathlib import Path

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ...infrastructure.system.privileged import priv_chown_async
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from .models import (
    CategoryAction,
    DomainCategory,
    DomainFilterPolicy,
    OverrideDirection,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from .parsers import safe_rpz_value
from .rpz_generator import UNBOUND_RPZ_CONF as LEGACY_RPZ_CONF
from .safe_search_domains import GOOGLE_SEARCH_DOMAINS
from .unbound_utils import (
    CHECKCONF_TIMEOUT_SECONDS,
    checkconf_command,
    config_digest,
    finish_file_io,
    finish_task,
    negative_soa_local_data,
    restore_rpz,
    snapshot_rpz,
)
from .unbound_utils import (
    atomic_write as _atomic_write,
)
from .unbound_utils import (
    reload_needed as _reload_needed,
)
from .unbound_utils import (
    reload_unbound as _reload_unbound,
)
from .unbound_utils import (
    remember_validation as _remember_validation,
)
from .unbound_utils import (
    validation_snapshot as _validation_snapshot,
)

_audit_silent_logger = get_module_logger(__name__)

DEFAULT_RPZ_DIR = "/var/lib/unbound/rpz"

_FileSignature = tuple[int, int, int, int, int]


def _file_signature(info: stat_result) -> _FileSignature:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


_SAFE_LIST_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_SAFE_TAG_RE = re.compile(r"[A-Za-z0-9_]{1,64}")
_READABLE_TARGET_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,40}")


def scoped_list_name(prefix: str, target: str) -> str:
    if _READABLE_TARGET_RE.fullmatch(target or ""):
        return f"{prefix}-{target}"
    digest = hashlib.sha256((target or "").encode("utf-8")).hexdigest()[:16]
    return f"{prefix}--{digest}"


def is_safe_list_name(name: str) -> bool:
    return bool(_SAFE_LIST_NAME_RE.fullmatch(name or ""))


def _unsafe_list(sl: "ScopedDomainList") -> bool:
    if is_safe_list_name(sl.name) and _SAFE_TAG_RE.fullmatch(sl.tag or ""):
        return False
    get_module_logger(__name__).warning(
        "Skipping scoped DNS list with an unsafe name or tag: %r / %r",
        sl.name,
        sl.tag,
    )
    return True


@dataclass
class ScopedDomainList:

    name: str
    tag: str
    scope: str
    targets: list[str] = field(default_factory=list)
    blacklist: AbstractSet[str] = field(default_factory=set)
    whitelist: AbstractSet[str] = field(default_factory=set)
    device_targets: list[str] = field(default_factory=list)
    excluded_devices: list[str] = field(default_factory=list)
    user_targets: list[str] = field(default_factory=list)
    role_targets: list[str] = field(default_factory=list)
    split_of: str | None = None
    zone_lock_exempt: bool = False
    display_name: str | None = None

    @property
    def empty(self) -> bool:
        return not self.blacklist and not self.whitelist


_PERSON_SPLIT_SCOPES = frozenset({"user", "role", "device", "policy"})


def split_person_lists(
    lists: list[ScopedDomainList],
) -> tuple[list[ScopedDomainList], dict[str, str]]:
    out: list[ScopedDomainList] = []
    allow_tags: dict[str, str] = {}
    for sl in lists:
        mixed = sl.whitelist and (sl.blacklist or sl.scope == "policy")
        if sl.scope not in _PERSON_SPLIT_SCOPES or not mixed:
            out.append(sl)
            continue
        allow_tag = f"{sl.tag[:30]}_a"
        out.append(
            ScopedDomainList(
                name=f"{sl.name}-allow",
                tag=allow_tag,
                scope=sl.scope,
                targets=list(sl.targets),
                whitelist=set(sl.whitelist),
                device_targets=list(sl.device_targets),
                excluded_devices=list(sl.excluded_devices),
                user_targets=list(sl.user_targets),
                role_targets=list(sl.role_targets),
                split_of=sl.name,
                zone_lock_exempt=sl.zone_lock_exempt,
            )
        )
        if sl.blacklist:
            out.append(replace(sl, whitelist=set()))
        if sl.scope == "policy":
            allow_tags[sl.tag] = allow_tag
    return out, allow_tags


def assignment_locks(a: PolicyAssignment) -> tuple[bool, bool]:
    if a.scope != PolicyAssignmentScope.ZONE or not a.enabled:
        return False, False
    restrictive = a.override_direction == OverrideDirection.RESTRICTIVE_ONLY
    return (
        restrictive or not a.allow_user_override,
        restrictive or not a.allow_device_override,
    )


def zone_locks_for(
    zone_ids: set[str],
    assignments: list[PolicyAssignment],
    device_uuid: str | None,
    usernames: set[str],
) -> tuple[bool, bool]:
    person = device = False
    shared = len(usernames) > 1
    for a in assignments:
        if a.zone_id not in zone_ids:
            continue
        if a.exempts(device_uuid, None) or (
            not shared and usernames & set(a.excluded_usernames)
        ):
            continue
        p, d = assignment_locks(a)
        person, device = person or p, device or d
    return person, device


def override_locked_ips(
    assignments: list[PolicyAssignment],
    zone_subnets: dict[str, list[str]],
    host_ips: set[str],
    exception_ips,
) -> tuple[set[str], set[str]]:
    import ipaddress

    person: set[str] = set()
    device: set[str] = set()
    locking = [(a, *assignment_locks(a)) for a in assignments]
    locking = [t for t in locking if t[1] or t[2]]
    if not locking or not host_ips:
        return person, device
    nets: dict[str, list] = {}
    for zone_id, cidrs in zone_subnets.items():
        for cidr in cidrs:
            try:
                nets.setdefault(zone_id, []).append(
                    ipaddress.ip_network(cidr, strict=False)
                )
            except ValueError:
                continue
    for a, p_lock, d_lock in locking:
        zone_nets = nets.get(a.zone_id or "", [])
        if not zone_nets:
            continue
        exempt = exception_ips(a)
        for ip in host_ips:
            if ip in exempt:
                continue
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(addr.version == n.version and addr in n for n in zone_nets):
                continue
            if p_lock:
                person.add(ip)
            if d_lock:
                device.add(ip)
    return person, device


SCOPE_ORDER = ("device", "user", "role", "zone", "source_allow", "policy", "source")
_ZONE_TARGETED_SCOPES = ("zone", "source", "source_allow")
EVERYONE_TARGET = "*"


def scoped_list_precedence(sl: ScopedDomainList) -> tuple[int, int, str, int]:
    return (
        SCOPE_ORDER.index(sl.scope),
        1 if EVERYONE_TARGET in (sl.targets or []) else 0,
        sl.split_of or sl.name,
        0 if sl.split_of else 1,
    )


UNBOUND_CONF_DIR = "/etc/unbound/conf.d"
UNBOUND_RPZ_CONF = f"{UNBOUND_CONF_DIR}/rpz-zones.conf"
UNBOUND_TAGS_CONF = f"{UNBOUND_CONF_DIR}/rpz-tags.conf"
UNBOUND_INTERFACES_CONF = f"{UNBOUND_CONF_DIR}/interfaces.conf"
UNBOUND_SAFE_SEARCH_CONF = f"{UNBOUND_CONF_DIR}/gadnet-safe-search.conf"
UNBOUND_PRIVATE_RELAY_CONF = f"{UNBOUND_CONF_DIR}/gadnet-private-relay.conf"
PRIVATE_RELAY_HOSTS = ("mask.icloud.com", "mask-h2.icloud.com")
DOH_CANARY_HOST = "use-application-dns.net"
_DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")

# Scoped SafeSearch (deck claim #8, DNS-FILT-MED-10 closure): SafeSearch is
SAFE_SEARCH_TAG = "gadnet-safesearch"
EXEMPT_TAG = "gadnet-exempt"
SAFE_SEARCH_RPZ_BASENAME = "safesearch.rpz"

YOUTUBE_RESTRICT_MODERATE = "restrictmoderate.youtube.com."
YOUTUBE_RESTRICT_STRICT = "restrict.youtube.com."

SAFE_SEARCH_REDIRECTS: tuple[tuple[str, str], ...] = (
    *(
        (f"{prefix}{domain}.", "forcesafesearch.google.com.")
        for domain in GOOGLE_SEARCH_DOMAINS
        for prefix in ("www.", "")
    ),
    ("www.bing.com.", "strict.bing.com."),
    ("bing.com.", "strict.bing.com."),
    ("www.youtube.com.", "restrictmoderate.youtube.com."),
    ("m.youtube.com.", "restrictmoderate.youtube.com."),
    ("youtubei.googleapis.com.", "restrictmoderate.youtube.com."),
    ("youtube.googleapis.com.", "restrictmoderate.youtube.com."),
    ("www.youtube-nocookie.com.", "restrictmoderate.youtube.com."),
    ("duckduckgo.com.", "safe.duckduckgo.com."),
    ("www.duckduckgo.com.", "safe.duckduckgo.com."),
    ("yandex.ru.", "familysearch.yandex.ru."),
    ("www.yandex.ru.", "familysearch.yandex.ru."),
    ("yandex.com.", "familysearch.yandex.com."),
    ("www.yandex.com.", "familysearch.yandex.com."),
)


def build_safe_search_redirects(
    youtube_strict: bool = False,
) -> tuple[tuple[str, str], ...]:
    if not youtube_strict:
        return SAFE_SEARCH_REDIRECTS
    return tuple(
        (
            source,
            YOUTUBE_RESTRICT_STRICT if target == YOUTUBE_RESTRICT_MODERATE else target,
        )
        for source, target in SAFE_SEARCH_REDIRECTS
    )


@dataclass(frozen=True, slots=True)
class _SafeSearchTargets:

    zones: list[str] | None
    device_uuids: list[str] | None
    usernames: list[str] | None
    roles: list[str] | None
    router_wide: bool


@dataclass(frozen=True, slots=True)
class _DnsScopeAddresses:

    zone_subnets: dict[str, list[str]]
    device_ips: dict[str, str]
    user_ips_map: dict[str, list[str]]
    role_ips_map: dict[str, list[str]]


@dataclass(frozen=True, slots=True)
class _PolicyExemptions:

    addresses: _DnsScopeAddresses
    shared_ips: set[str]

    def exception_ips(self, a: PolicyAssignment) -> set[str]:
        ips: set[str] = set()
        for du in a.excluded_device_uuids:
            d_ip = self.addresses.device_ips.get(du)
            if d_ip:
                ips.add(d_ip)
        for un in a.excluded_usernames:
            ips.update(
                ip
                for ip in self.addresses.user_ips_map.get(un, [])
                if ip not in self.shared_ips
            )
        return ips


@dataclass(frozen=True, slots=True)
class _TagRestrictions:

    shared_ips: set[str]
    person_locked: set[str]
    device_locked: set[str]
    withhold_person: set[str]


@dataclass(frozen=True, slots=True)
class _ScopedFilteringState:

    restrictions: _TagRestrictions
    policy_allow_tags: dict[str, str]
    rendered_lists: list[ScopedDomainList]
    exemptions: _PolicyExemptions


@dataclass(frozen=True, slots=True)
class _TagConfiguration:

    policies: dict[str, str]
    assignments: dict[str, list[str]]
    lists: list[ScopedDomainList]
    withheld: dict[str, set[str]]


@dataclass(frozen=True, slots=True)
class _ConditionalTags:

    mapping: dict[str, str] | None
    assignments: dict[str, list[str]] | None


@dataclass(frozen=True, slots=True)
class _SafeSearchConfiguration:

    netblocks: list[str]
    router_wide: bool
    youtube_strict: bool


@dataclass(frozen=True, slots=True)
class _TagAllowState:

    policy_allow_tags: dict[str, str]
    rendered_tags: set[str]


@dataclass(frozen=True, slots=True)
class _TagAttachmentPlan:

    restrictions: _TagRestrictions
    allow_tags: _TagAllowState
    ip_tag_assignments: dict[str, list[str]]
    lock_withheld: set[tuple[str, str]]

    def person_list_allowed(self, ip: str, sl: ScopedDomainList) -> bool:
        if not sl.whitelist:
            return True
        if ip in self.restrictions.shared_ips:
            return False
        if ip in self.restrictions.person_locked and (not sl.zone_lock_exempt):
            self.lock_withheld.add((ip, sl.tag))
            return False
        return True

    def device_list_allowed(self, ip: str, sl: ScopedDomainList) -> bool:
        if sl.whitelist and ip in self.restrictions.device_locked:
            self.lock_withheld.add((ip, sl.tag))
            return False
        return True

    def attach(self, ip: str, tag: str) -> None:
        self.ip_tag_assignments.setdefault(ip, [])
        if tag not in self.ip_tag_assignments[ip]:
            self.ip_tag_assignments[ip].append(tag)

    def attach_policy(self, ip: str, policy_tag: str, kind: str) -> None:
        self.attach(ip, policy_tag)
        allow_tag = self.allow_tags.policy_allow_tags.get(policy_tag)
        if not allow_tag or allow_tag not in self.allow_tags.rendered_tags:
            return
        if kind == "person" and ip in self.restrictions.withhold_person:
            if ip in self.restrictions.person_locked:
                self.lock_withheld.add((ip, allow_tag))
            return
        if kind == "device" and ip in self.restrictions.device_locked:
            self.lock_withheld.add((ip, allow_tag))
            return
        self.attach(ip, allow_tag)


@dataclass(frozen=True, slots=True)
class _PolicyTagScope:

    addresses: _DnsScopeAddresses
    everyone_netblocks: list[str]
    policy_allow_tags: dict[str, str]


@dataclass(frozen=True, slots=True)
class _PolicyTagAttachers:

    attach_policy: Callable[[str, str, str], None]
    exception_ips: Callable[[PolicyAssignment], set[str]]


def _attach_zone_policy_assignment(
    assignment: PolicyAssignment,
    policy_tag: str,
    scope: _PolicyTagScope,
    withheld: dict[str, set[str]],
    attachments: _PolicyTagAttachers,
) -> None:
    if assignment.scope == PolicyAssignmentScope.ALL:
        netblocks = scope.everyone_netblocks
    elif assignment.zone_id is None:
        return
    else:
        netblocks = scope.addresses.zone_subnets.get(assignment.zone_id, [])
    for subnet in netblocks:
        attachments.attach_policy(subnet, policy_tag, "zone")
    zone_allow_tag = scope.policy_allow_tags.get(policy_tag)
    for ex_ip in attachments.exception_ips(assignment):
        withheld.setdefault(ex_ip, set()).add(policy_tag)
        if zone_allow_tag:
            withheld[ex_ip].add(zone_allow_tag)


def _attach_person_policy_assignment(
    assignment: PolicyAssignment,
    policy_tag: str,
    scope: _PolicyTagScope,
    attachments: _PolicyTagAttachers,
) -> None:
    if assignment.scope == PolicyAssignmentScope.USER:
        if assignment.username is None:
            return
        excluded_ips = attachments.exception_ips(assignment)
        user_ips = scope.addresses.user_ips_map.get(assignment.username, [])
        if not user_ips:
            get_module_logger(__name__).info(
                "USER-scope policy assignment %s for username=%s has no owned device online; nothing to tag this cycle.",
                assignment.assignment_id,
                assignment.username,
            )
        for u_ip in user_ips:
            if u_ip in excluded_ips:
                continue
            attachments.attach_policy(u_ip, policy_tag, "person")
    elif assignment.scope == PolicyAssignmentScope.ROLE:
        if assignment.role is None:
            return
        excluded_ips = attachments.exception_ips(assignment)
        member_ips = scope.addresses.role_ips_map.get(assignment.role, [])
        if not member_ips:
            get_module_logger(__name__).info(
                "ROLE-scope policy assignment %s for role=%s has no member online; nothing to tag this cycle.",
                assignment.assignment_id,
                assignment.role,
            )
        for r_ip in member_ips:
            if r_ip in excluded_ips:
                continue
            attachments.attach_policy(r_ip, policy_tag, "person")


def _attach_policy_assignment_tags(
    assignments: list[PolicyAssignment],
    policy_tag_mapping: dict[str, str],
    scope: _PolicyTagScope,
    withheld: dict[str, set[str]],
    attachments: _PolicyTagAttachers,
) -> None:
    for assignment in assignments:
        if not assignment.enabled:
            continue
        policy_tag = policy_tag_mapping.get(assignment.policy_id)
        if not policy_tag:
            continue
        if assignment.scope in (PolicyAssignmentScope.ZONE, PolicyAssignmentScope.ALL):
            _attach_zone_policy_assignment(
                assignment, policy_tag, scope, withheld, attachments
            )
        elif assignment.scope == PolicyAssignmentScope.DEVICE:
            if assignment.device_uuid is None:
                continue
            ip = scope.addresses.device_ips.get(assignment.device_uuid)
            if ip:
                attachments.attach_policy(ip, policy_tag, "device")
        elif assignment.scope in (
            PolicyAssignmentScope.USER,
            PolicyAssignmentScope.ROLE,
        ):
            _attach_person_policy_assignment(assignment, policy_tag, scope, attachments)


@dataclass(frozen=True, slots=True)
class _ScopedTagAttachers:

    attach: Callable[[str, str], None]
    person_allowed: Callable[[str, ScopedDomainList], bool]
    device_allowed: Callable[[str, ScopedDomainList], bool]


def _attach_scoped_extra_targets(
    sl: ScopedDomainList,
    addresses: _DnsScopeAddresses,
    attachments: _ScopedTagAttachers,
) -> None:
    for device_uuid in sl.device_targets:
        d_ip = addresses.device_ips.get(device_uuid)
        if d_ip and attachments.device_allowed(d_ip, sl):
            attachments.attach(d_ip, sl.tag)
    for username in sl.user_targets:
        for u_ip in addresses.user_ips_map.get(username, []):
            if attachments.person_allowed(u_ip, sl):
                attachments.attach(u_ip, sl.tag)
    for role in sl.role_targets:
        for r_ip in addresses.role_ips_map.get(role, []):
            if attachments.person_allowed(r_ip, sl):
                attachments.attach(r_ip, sl.tag)


def _attach_scoped_primary_targets(
    sl: ScopedDomainList,
    addresses: _DnsScopeAddresses,
    everyone_netblocks: list[str],
    attachments: _ScopedTagAttachers,
) -> None:
    if sl.scope in _ZONE_TARGETED_SCOPES:
        for zone_id in sl.targets:
            netblocks = (
                everyone_netblocks
                if zone_id == EVERYONE_TARGET
                else addresses.zone_subnets.get(zone_id, [])
            )
            for subnet in netblocks:
                attachments.attach(subnet, sl.tag)
    elif sl.scope == "device":
        for device_uuid in sl.targets:
            d_ip = addresses.device_ips.get(device_uuid)
            if d_ip and attachments.device_allowed(d_ip, sl):
                attachments.attach(d_ip, sl.tag)
    elif sl.scope == "user":
        for username in sl.targets:
            for u_ip in addresses.user_ips_map.get(username, []):
                if attachments.person_allowed(u_ip, sl):
                    attachments.attach(u_ip, sl.tag)
    elif sl.scope == "role":
        for role in sl.targets:
            for r_ip in addresses.role_ips_map.get(role, []):
                if attachments.person_allowed(r_ip, sl):
                    attachments.attach(r_ip, sl.tag)


def _attach_scoped_list_tags(
    rendered_lists: list[ScopedDomainList],
    addresses: _DnsScopeAddresses,
    everyone_netblocks: list[str],
    withheld: dict[str, set[str]],
    attachments: _ScopedTagAttachers,
) -> None:
    for sl in rendered_lists:
        _attach_scoped_extra_targets(sl, addresses, attachments)
        for device_uuid in sl.excluded_devices:
            d_ip = addresses.device_ips.get(device_uuid)
            if d_ip:
                withheld.setdefault(d_ip, set()).add(sl.tag)
        _attach_scoped_primary_targets(sl, addresses, everyone_netblocks, attachments)


def _category_tags_for_policies(
    policies: list[DomainFilterPolicy], policy_tag_mapping: dict[str, str]
) -> dict[DomainCategory, list[str]]:
    category_tags: dict[DomainCategory, list[str]] = {}

    from datetime import datetime as _dt

    try:
        from datetime import UTC as _UTC
    except ImportError:  # pragma: no cover

        _UTC = _UTC

    _now = _dt.now(_UTC)

    for policy in policies:
        if policy.is_template:
            continue

        policy_tag = policy_tag_mapping.get(policy.policy_id)
        if not policy_tag:
            continue

        for rule in policy.category_rules:
            if rule.action != CategoryAction.BLOCK:
                continue
            sched = getattr(rule, "schedule", None)
            if sched is not None:
                try:
                    if not sched.is_active(_now):
                        continue
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
            if rule.category not in category_tags:
                category_tags[rule.category] = []
            if policy_tag not in category_tags[rule.category]:
                category_tags[rule.category].append(policy_tag)

    return category_tags


def _attach_safe_search_netblock(
    netblock: str,
    safe_search_netblocks: list[str],
    ip_tag_assignments: dict[str, list[str]],
) -> None:
    if netblock not in safe_search_netblocks:
        safe_search_netblocks.append(netblock)
    ip_tag_assignments.setdefault(netblock, [])
    if SAFE_SEARCH_TAG not in ip_tag_assignments[netblock]:
        ip_tag_assignments[netblock].append(SAFE_SEARCH_TAG)


def _attach_safe_search_tags(
    targets: _SafeSearchTargets,
    addresses: _DnsScopeAddresses,
    ip_tag_assignments: dict[str, list[str]],
) -> list[str]:
    netblocks: list[str] = []
    for _, netblock in safe_search_netblocks(targets, addresses, warn_missing=True):
        _attach_safe_search_netblock(netblock, netblocks, ip_tag_assignments)
    return netblocks


def safe_search_netblocks(
    targets: _SafeSearchTargets,
    addresses: _DnsScopeAddresses,
    *,
    warn_missing: bool = False,
) -> Iterator[tuple[str, str]]:
    if targets.router_wide:
        return
    for scope, names, mapping in (
        ("zone", targets.zones, addresses.zone_subnets),
        ("device", targets.device_uuids, addresses.device_ips),
        ("account", targets.usernames, addresses.user_ips_map),
        ("role", targets.roles, addresses.role_ips_map),
    ):
        for name in names or []:
            values = mapping.get(name)
            if values:
                for netblock in [values] if isinstance(values, str) else values:
                    yield scope, netblock
            elif warn_missing:
                get_module_logger(__name__).warning(
                    "SafeSearch: %s %s opted in but has no current DNS netblock",
                    scope,
                    name,
                )


def _render_router_wide_safe_search(
    timestamp: str, youtube_mode: str, redirects: tuple[tuple[str, str], ...]
) -> str:
    lines = [
        "# GADNET DNS Filter - SafeSearch redirects (router-wide)",
        "# Generated automatically - DO NOT EDIT",
        f"# Updated: {timestamp}",
        "# Every client is covered: Unbound `local-zone` cannot be",
        "# tag-scoped without `view:` (which conflicts with",
        "# access-control-tag), so this form has no exceptions.",
        f"# YouTube Restricted Mode: {youtube_mode}",
        "",
        "server:",
    ]
    for source, target in redirects:
        lines.append(f'    local-zone: "{source}" transparent')
        lines.append(f'    local-data: "{source} CNAME {target}"')
    lines.append("")
    return "\n".join(lines)


def _render_scoped_safe_search(
    timestamp: str, youtube_mode: str, netblock_count: int, rpz_file: Path
) -> str:
    lines = [
        "# GADNET DNS Filter - SafeSearch (scoped, tag-scoped RPZ)",
        "# Generated automatically - DO NOT EDIT",
        f"# Updated: {timestamp}",
        f"# Netblocks opted-in: {netblock_count} "
        f"(access-control-tag rows in rpz-tags.conf)",
        f"# YouTube Restricted Mode: {youtube_mode}",
        "",
        "server:",
        f'    define-tag: "{SAFE_SEARCH_TAG}"',
        "",
        "rpz:",
        f'    name: "{SAFE_SEARCH_RPZ_BASENAME}"',
        f'    zonefile: "{rpz_file}"',
        "    rpz-log: yes",
        '    rpz-log-name: "gadnet-safesearch"',
        f'    tags: "{SAFE_SEARCH_TAG}"',
        "",
    ]
    return "\n".join(lines)


def _build_tag_configuration(
    assignments: list[PolicyAssignment],
    scope_addresses: _DnsScopeAddresses,
    client_netblocks: list[str] | None,
    scoped_filtering: _ScopedFilteringState,
    policy_tag_mapping: dict[str, str],
) -> _TagConfiguration:
    policy_allow_tags = scoped_filtering.policy_allow_tags
    rendered_lists = scoped_filtering.rendered_lists
    _exception_ips = scoped_filtering.exemptions.exception_ips

    ip_tag_assignments: dict[str, list[str]] = {}
    everyone_netblocks = [
        nb for nb in (client_netblocks or []) if nb.split("/")[-1] != "0"
    ]
    withheld: dict[str, set[str]] = {}
    rendered_tags = {sl.tag for sl in rendered_lists}

    lock_withheld: set[tuple[str, str]] = set()

    tag_restrictions = scoped_filtering.restrictions
    tag_allow_state = _TagAllowState(policy_allow_tags, rendered_tags)
    tag_plan = _TagAttachmentPlan(
        tag_restrictions, tag_allow_state, ip_tag_assignments, lock_withheld
    )
    _person_list_allowed = tag_plan.person_list_allowed
    _device_list_allowed = tag_plan.device_list_allowed
    _attach = tag_plan.attach
    _attach_policy = tag_plan.attach_policy

    policy_scope = _PolicyTagScope(
        scope_addresses, everyone_netblocks, policy_allow_tags
    )
    policy_attachments = _PolicyTagAttachers(_attach_policy, _exception_ips)
    _attach_policy_assignment_tags(
        assignments,
        policy_tag_mapping,
        policy_scope,
        withheld,
        policy_attachments,
    )

    scoped_attachments = _ScopedTagAttachers(
        _attach, _person_list_allowed, _device_list_allowed
    )
    _attach_scoped_list_tags(
        rendered_lists,
        scope_addresses,
        everyone_netblocks,
        withheld,
        scoped_attachments,
    )

    if lock_withheld:
        get_module_logger(__name__).info(
            "zone override lock withheld %d allow tag(s) on %d " "address(es) (BPA-O1)",
            len(lock_withheld),
            len({ip for ip, _ in lock_withheld}),
        )

    return _TagConfiguration(
        policy_tag_mapping, ip_tag_assignments, rendered_lists, withheld
    )


@dataclass
class _UnboundTransaction:
    conf: dict[Path, str | None] = field(default_factory=dict)
    rpz: dict[Path, Path | None] = field(default_factory=dict)

    def discard_snapshots(self) -> None:
        for snapshot in self.rpz.values():
            if snapshot is not None:
                try:
                    snapshot.unlink(missing_ok=True)
                except OSError as exc:
                    get_module_logger(__name__).warning(
                        "Could not discard RPZ snapshot %s: %s", snapshot, exc
                    )


class UnboundConfigGenerator:

    def __init__(
        self,
        rpz_directory: str = DEFAULT_RPZ_DIR,
        conf_directory: str = UNBOUND_CONF_DIR,
        ttl: int = 300,
    ):
        self.rpz_directory = Path(rpz_directory)
        self.conf_directory = Path(conf_directory)
        self.ttl = ttl
        self._lock = asyncio.Lock()
        self._txn: _UnboundTransaction | None = None
        self._digests: dict[Path, tuple[_FileSignature, str]] = {}
        self._changed: set[Path] = set()
        self.reload_pending = False

    async def initialize(self) -> bool:
        try:
            self.rpz_directory.mkdir(parents=True, exist_ok=True)
            self.conf_directory.mkdir(parents=True, exist_ok=True)

            try:
                await priv_chown_async(
                    "unbound:unbound", str(self.rpz_directory), recursive=True
                )
            except Exception as _audit_exc:
                get_module_logger(__name__).warning(
                    "F19.A3R3: priv_chown -R failed for %s: %s — "
                    "unbound may be unable to read RPZ files",
                    self.rpz_directory,
                    _audit_exc,
                )

            get_module_logger(__name__).info(
                f"Unbound config generator initialized: {self.rpz_directory}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to initialize: {e}")
            return False

    def _generate_rpz_header(self, name: str) -> str:
        serial = int(time.time())
        timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        return f"""; RPZ zone: {name}
; Generated by GADNET DNS Filter
; Updated: {timestamp}
; DO NOT EDIT MANUALLY - changes will be overwritten

$TTL {self.ttl}
@ IN SOA localhost. root.localhost. (
    {serial} ; serial (timestamp)
    3600 ; refresh
    600 ; retry
    86400 ; expire
    {self.ttl} ; minimum
)
@ IN NS localhost.

"""

    def _generate_rpz_entries(self, domains: set[str]) -> str:
        rejected = 0
        safe_domains: list[str] = []
        for raw in domains:
            safe = safe_rpz_value(raw)
            if safe is None:
                rejected += 1
                continue
            safe_domains.append(safe)

        if rejected:
            get_module_logger(__name__).warning(
                "D-COND-02 injection guard rejected %d domain(s) — category RPZ. "
                "Source list may have been tampered with.",
                rejected,
            )

        sorted_domains = sorted(safe_domains)

        lines = [
            f"; Blocked domains: {len(sorted_domains)}",
        ]
        if rejected:
            lines.append(f"; Rejected (D-COND-02 injection guard): {rejected}")
        lines.append("")

        for domain in sorted_domains:
            lines.append(f"{domain} CNAME .")
            lines.append(f"*.{domain} CNAME .")

        return "\n".join(lines) + "\n"

    def _generate_safe_search_rpz_entries(
        self, redirects: tuple[tuple[str, str], ...] | None = None
    ) -> str:
        entries = SAFE_SEARCH_REDIRECTS if redirects is None else redirects
        lines = [
            f"; SafeSearch redirects: {len(entries)}",
            "",
        ]
        for source, target in entries:
            safe_source = safe_rpz_value(source)
            safe_target = safe_rpz_value(target)
            if safe_source is None or safe_target is None:
                get_module_logger(__name__).warning(
                    "SafeSearch RPZ entry rejected by injection guard: %r -> %r",
                    source,
                    target,
                )
                continue
            lines.append(f"{safe_source} CNAME {safe_target}.")
        return "\n".join(lines) + "\n"

    async def _write_safe_search_rpz(
        self, redirects: tuple[tuple[str, str], ...] | None = None
    ) -> Path:
        header = self._generate_rpz_header("safesearch")
        content = header + self._generate_safe_search_rpz_entries(redirects)
        rpz_file = self.rpz_directory / SAFE_SEARCH_RPZ_BASENAME
        await self._atomic_write(rpz_file, content)
        try:
            await priv_chown_async("unbound:unbound", str(rpz_file))
        except Exception as _audit_exc:
            _audit_silent_logger.warning(
                "priv_chown failed for %s: %s — unbound may be unable to "
                "read the SafeSearch RPZ zone",
                rpz_file,
                _audit_exc,
            )
        return rpz_file

    async def generate_category_rpz(
        self, category: DomainCategory, domains: set[str]
    ) -> str | None:
        try:
            header = self._generate_rpz_header(f"category_{category.value}")
            entries = self._generate_rpz_entries(domains)
            content = header + entries

            rpz_file = self.rpz_directory / f"{category.value}.rpz"

            await self._atomic_write(rpz_file, content)

            try:
                await priv_chown_async("unbound:unbound", str(rpz_file))
            except Exception as _audit_exc:
                _audit_silent_logger.warning(
                    "F19.A3R3: priv_chown failed for %s: %s — "
                    "unbound may be unable to read this RPZ file",
                    rpz_file,
                    _audit_exc,
                )

            get_module_logger(__name__).info(
                f"Generated RPZ for category '{category.value}': {len(domains)} domains"
            )

            return str(rpz_file)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate RPZ for category '{category.value}': {e}"
            )
            return None

    def _generate_list_rpz_entries(
        self, blacklist: set[str], whitelist: set[str]
    ) -> str:
        rejected = 0
        safe_wl: list[str] = []
        for raw in whitelist:
            safe = safe_rpz_value(raw)
            if safe is None:
                rejected += 1
                continue
            safe_wl.append(safe)
        wl_set = set(safe_wl)
        safe_bl: list[str] = []
        for raw in blacklist:
            safe = safe_rpz_value(raw)
            if safe is None:
                rejected += 1
                continue
            if self._covered_by(safe, wl_set):
                continue
            safe_bl.append(safe)
        if rejected:
            get_module_logger(__name__).warning(
                "RPZ injection guard rejected %d domain(s) in a scoped list "
                "(D-COND-02).",
                rejected,
            )
        lines = [
            f"; Allowed (passthru): {len(safe_wl)}",
            f"; Blocked: {len(safe_bl)}",
            "",
        ]
        for domain in sorted(safe_wl):
            lines.append(f"{domain} CNAME rpz-passthru.")
            lines.append(f"*.{domain} CNAME rpz-passthru.")
        for domain in sorted(safe_bl):
            lines.append(f"{domain} CNAME .")
            lines.append(f"*.{domain} CNAME .")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _covered_by(domain: str, allowed: set[str]) -> bool:
        if not allowed:
            return False
        labels = domain.split(".")
        return any(".".join(labels[i:]) in allowed for i in range(len(labels)))

    async def generate_list_rpz(self, scoped: ScopedDomainList) -> str | None:
        if _unsafe_list(scoped):
            return None
        try:
            content = self._generate_rpz_header(
                scoped.name
            ) + self._generate_list_rpz_entries(scoped.blacklist, scoped.whitelist)
            rpz_file = self.rpz_directory / f"{scoped.name}.rpz"
            await self._atomic_write(rpz_file, content)
            try:
                await priv_chown_async("unbound:unbound", str(rpz_file))
            except Exception as _audit_exc:
                _audit_silent_logger.warning(
                    "priv_chown failed for %s: %s — unbound may be unable to "
                    "read this RPZ file",
                    rpz_file,
                    _audit_exc,
                )
            return str(rpz_file)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate RPZ for list '{scoped.name}': {e}"
            )
            return None

    @staticmethod
    def policy_custom_lists(
        policies: list[DomainFilterPolicy], policy_tag_mapping: dict[str, str]
    ) -> list[ScopedDomainList]:
        out: list[ScopedDomainList] = []
        for policy in policies:
            tag = policy_tag_mapping.get(policy.policy_id)
            if not tag or (not policy.custom_blacklist and not policy.custom_whitelist):
                continue
            out.append(
                ScopedDomainList(
                    name=f"policy-{tag}",
                    tag=tag,
                    scope="policy",
                    targets=[policy.policy_id],
                    blacklist=set(policy.custom_blacklist),
                    whitelist=set(policy.custom_whitelist),
                )
            )
        return out

    async def generate_all_category_rpz(
        self, category_domains: dict[DomainCategory, set[str]]
    ) -> dict[str, str]:
        results = {}

        for category, domains in category_domains.items():
            if not domains:
                continue

            path = await self.generate_category_rpz(category, domains)
            if path:
                results[category.value] = path

        return results

    @staticmethod
    def _netblock(key: str) -> str:
        import ipaddress

        try:
            return str(ipaddress.ip_network(key, strict=False))
        except ValueError:
            return key

    @staticmethod
    def _inherit_subnet_tags(
        ip_tag_assignments: dict[str, list[str]],
        withheld_tags: dict[str, set[str]] | None,
    ) -> int:
        import ipaddress

        withheld_tags = withheld_tags or {}

        def _net(key: str):
            try:
                return ipaddress.ip_network(key, strict=False)
            except ValueError:
                return None

        for host in withheld_tags:
            ip_tag_assignments.setdefault(host, [])
        own = {key: list(tags) for key, tags in ip_tag_assignments.items()}
        subnets = [
            (net, key)
            for key in own
            if (net := _net(key)) is not None and net.num_addresses > 1
        ]

        touched = 0
        for key in list(ip_tag_assignments):
            net = _net(key)
            if net is None:
                continue
            is_host = net.num_addresses == 1
            drop: set[str] = set()
            if is_host:
                drop = withheld_tags.get(key, set()) | withheld_tags.get(
                    str(net.network_address), set()
                )
            tags = ip_tag_assignments[key]
            for parent, parent_key in subnets:
                if (
                    parent_key == key
                    or parent.version != net.version
                    or parent.prefixlen >= net.prefixlen
                    or not net.subnet_of(parent)
                ):
                    continue
                for tag in own[parent_key]:
                    if tag in drop or tag in tags:
                        continue
                    tags.append(tag)
            if not is_host:
                continue
            if not tags:
                tags.append(EXEMPT_TAG)
            touched += 1
        return touched

    async def generate_tags_config(
        self,
        policy_tag_mapping: dict[str, str],
        ip_tag_assignments: dict[str, list[str]],
        extra_tag_mapping: dict[str, str] | None = None,
        extra_ip_tag_assignments: dict[str, list[str]] | None = None,
        withheld_tags: dict[str, set[str]] | None = None,
    ) -> bool:
        try:
            all_tags = set(policy_tag_mapping.values())
            for tags in ip_tag_assignments.values():
                all_tags.update(tags)

            if extra_tag_mapping:
                all_tags.update(extra_tag_mapping.values())
            if extra_ip_tag_assignments:
                spelled = {self._netblock(key): key for key in ip_tag_assignments}
                for raw, tags in extra_ip_tag_assignments.items():
                    ip = spelled.get(self._netblock(raw), raw)
                    if ip not in ip_tag_assignments:
                        ip_tag_assignments[ip] = []
                    for tag in tags:
                        if tag not in ip_tag_assignments[ip]:
                            ip_tag_assignments[ip].append(tag)

            self._inherit_subnet_tags(ip_tag_assignments, withheld_tags)
            for tags in ip_tag_assignments.values():
                all_tags.update(tags)

            if not all_tags:
                get_module_logger(__name__).warning("No tags to configure")
                return True

            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

            lines = [
                "# GADNET DNS Filter - Tag-based Filtering Configuration",
                "# Generated automatically - DO NOT EDIT",
                f"# Updated: {timestamp}",
                "",
                "server:",
                "",
                "    # Define tags for policy-based filtering",
                f'    define-tag: "{" ".join(sorted(all_tags))}"',
                "",
            ]

            if ip_tag_assignments:
                lines.append("    # IP/subnet to tag assignments")
                for ip_range, tags in sorted(ip_tag_assignments.items()):
                    tag_str = " ".join(sorted(tags))
                    lines.append(f'    access-control-tag: {ip_range} "{tag_str}"')
                lines.append("")

            content = "\n".join(lines)

            config_path = Path(UNBOUND_TAGS_CONF)
            await self._atomic_write(config_path, content)

            get_module_logger(__name__).info(
                f"Generated tags config: {len(all_tags)} tags, "
                f"{len(ip_tag_assignments)} IP assignments"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to generate tags config: {e}")
            return False

    async def _retire_legacy_rpz_conf(self) -> None:
        try:
            await self._atomic_write(
                Path(LEGACY_RPZ_CONF),
                "# Superseded 2026-09-15: zone/device/user lists are emitted as\n"
                "# tagged rpz: blocks in rpz-zones.conf. Intentionally empty.\n",
            )
        except Exception as exc:
            if self._txn is not None:
                raise
            get_module_logger(__name__).warning(
                "Could not retire legacy RPZ conf %s: %s", LEGACY_RPZ_CONF, exc
            )

    async def generate_rpz_zones_config(
        self,
        category_tags: dict[DomainCategory, list[str]],
        scoped_lists: list[ScopedDomainList] | None = None,
    ) -> bool:
        try:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

            lines = [
                "# GADNET DNS Filter - RPZ Zone Configuration",
                "# Generated automatically - DO NOT EDIT",
                f"# Updated: {timestamp}",
                "",
            ]

            ordered = sorted(scoped_lists or [], key=scoped_list_precedence)
            for sl in ordered:
                if _unsafe_list(sl):
                    continue
                rpz_file = self.rpz_directory / f"{sl.name}.rpz"
                lines.append(f"# {sl.scope} list: {sl.name}")
                lines.append("rpz:")
                lines.append(f'    name: "{sl.name}.rpz"')
                lines.append(f'    zonefile: "{rpz_file}"')
                lines.append("    rpz-log: yes")
                lines.append(f'    rpz-log-name: "gadnet-{sl.name}"')
                lines.append(f'    tags: "{sl.tag}"')
                lines.append("")

            for category in sorted(category_tags.keys(), key=lambda c: c.value):
                tags = category_tags.get(category, [])
                rpz_file = self.rpz_directory / f"{category.value}.rpz"

                if not rpz_file.exists():
                    continue

                lines.append(f"# RPZ for category: {category.value}")
                lines.append("rpz:")
                lines.append(f'    name: "{category.value}.rpz"')
                lines.append(f'    zonefile: "{rpz_file}"')
                lines.append("    rpz-log: yes")
                lines.append(f'    rpz-log-name: "gadnet-{category.value}"')

                if tags:
                    lines.append(f'    tags: "{" ".join(sorted(tags))}"')

                lines.append("")

            content = "\n".join(lines)

            config_path = Path(UNBOUND_RPZ_CONF)
            await self._atomic_write(config_path, content)

            get_module_logger(__name__).info(
                f"Generated RPZ zones config: {len(category_tags)} categories"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate RPZ zones config: {e}"
            )
            return False

    async def generate_safe_search_config(
        self,
        tagged_netblocks: list[str] | None = None,
        router_wide: bool = False,
        youtube_strict: bool = False,
    ) -> bool:
        try:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            netblocks = list(tagged_netblocks or [])
            redirects = build_safe_search_redirects(youtube_strict)
            youtube_mode = "strict" if youtube_strict else "moderate"

            if router_wide:
                content = _render_router_wide_safe_search(
                    timestamp, youtube_mode, redirects
                )
                mode = "router-wide"
            elif netblocks:
                rpz_file = await self._write_safe_search_rpz(redirects)
                content = _render_scoped_safe_search(
                    timestamp, youtube_mode, len(netblocks), rpz_file
                )
                mode = "scoped"
            else:
                content = (
                    "# GADNET DNS Filter - SafeSearch (disabled everywhere)\n"
                    f"# Updated: {timestamp}\n"
                )
                mode = "off"

            await self._atomic_write(Path(UNBOUND_SAFE_SEARCH_CONF), content)
            get_module_logger(__name__).info(
                "Generated SafeSearch config: mode=%s, %d netblock(s), "
                "%d redirects, youtube=%s",
                mode,
                len(netblocks),
                len(redirects) if mode != "off" else 0,
                youtube_mode,
            )
            return True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate SafeSearch config: {e}"
            )
            return False

    @staticmethod
    def render_private_relay_config(
        enabled: bool,
        *,
        doh_canary: bool = False,
        doh_hostnames: tuple[str, ...] | list[str] = (),
    ) -> str:
        lines = [
            "# GADNET - encrypted DNS opt-out (Private Relay, DoH canary, DoH hosts)",
            "# Generated automatically - DO NOT EDIT",
            "# Source: DNS_BLOCK_ICLOUD_PRIVATE_RELAY, DNS_BLOCK_DOH_CANARY,",
            "#         DNS_BLOCK_DOH_HOSTNAMES in system.conf",
        ]
        hosts: list[str] = []
        if enabled:
            hosts.extend(PRIVATE_RELAY_HOSTS)
        if doh_canary:
            hosts.append(DOH_CANARY_HOST)
        for host in doh_hostnames:
            name = str(host).strip().lower().rstrip(".")
            if name and _DNS_NAME.fullmatch(name) and name not in hosts:
                hosts.append(name)
        if hosts:
            lines.append("server:")
            for host in hosts:
                lines.append(f'    local-zone: "{host}." always_nxdomain')
                lines.append(f"    {negative_soa_local_data(host)}")
        else:
            lines.append("# disabled")
        return "\n".join(lines) + "\n"

    async def sync_private_relay_config(
        self,
        enabled: bool,
        *,
        doh_canary: bool = False,
        doh_hostnames: tuple[str, ...] | list[str] = (),
    ) -> bool:
        conf_path = Path(UNBOUND_PRIVATE_RELAY_CONF)
        content = self.render_private_relay_config(
            enabled, doh_canary=doh_canary, doh_hostnames=doh_hostnames
        )
        active = "local-zone" in content
        try:
            if (
                await asyncio.to_thread(conf_path.read_text, encoding="utf-8")
                == content
            ):
                return False
        except FileNotFoundError:
            if not active:
                return False
        except OSError as exc:
            get_module_logger(__name__).warning("Could not read %s: %s", conf_path, exc)
        try:
            await self._atomic_write(conf_path, content)
        except Exception as exc:
            if self._txn is not None:
                raise
            get_module_logger(__name__).error("Failed to write %s: %s", conf_path, exc)
            return False
        get_module_logger(__name__).info(
            "Encrypted DNS opt-out %s (private_relay=%s, doh_canary=%s, doh_hosts=%d)",
            "updated" if active else "cleared",
            enabled,
            doh_canary,
            len(doh_hostnames),
        )
        return True

    async def clear_safe_search_if_active(self) -> bool:
        conf_path = Path(UNBOUND_SAFE_SEARCH_CONF)
        try:
            existing = await asyncio.to_thread(conf_path.read_text, encoding="utf-8")
        except FileNotFoundError:
            return False
        except OSError as exc:
            if self._txn is not None:
                raise
            get_module_logger(__name__).warning(
                "Could not read %s to decide whether SafeSearch needs " "clearing: %s",
                conf_path,
                exc,
            )
            return False

        if "local-zone:" not in existing and "rpz:" not in existing:
            return False

        if not await self.generate_safe_search_config(
            tagged_netblocks=[], router_wide=False
        ):
            raise RuntimeError("Failed to clear SafeSearch configuration")
        get_module_logger(__name__).info(
            "SafeSearch is off at every scope — cleared %s", conf_path
        )
        return True

    async def _prepare_scoped_filtering(
        self,
        assignments: list[PolicyAssignment],
        scope_addresses: _DnsScopeAddresses,
        lists: list[ScopedDomainList],
    ) -> _ScopedFilteringState:
        principals_per_ip: dict[str, set[str]] = {}
        for _user, _ips in scope_addresses.user_ips_map.items():
            for _ip in _ips:
                principals_per_ip.setdefault(_ip, set()).add(_user)
        shared_ips = {ip for ip, people in principals_per_ip.items() if len(people) > 1}
        policy_exemptions = _PolicyExemptions(scope_addresses, shared_ips)
        _exception_ips = policy_exemptions.exception_ips
        host_ips = set(principals_per_ip) | set(scope_addresses.device_ips.values())
        for _ips in scope_addresses.role_ips_map.values():
            host_ips.update(_ips)
        person_locked, device_locked = override_locked_ips(
            assignments, scope_addresses.zone_subnets, host_ips, _exception_ips
        )
        withhold_person = shared_ips | person_locked
        policy_allow_tags: dict[str, str] = {}
        if withhold_person or device_locked:
            lists, policy_allow_tags = split_person_lists(lists)
        rendered_lists: list[ScopedDomainList] = []
        for sl in lists:
            if _unsafe_list(sl):
                continue
            if not await self.generate_list_rpz(sl):
                raise RuntimeError(f"Failed to write scoped DNS list '{sl.name}'")
            rendered_lists.append(sl)
        return _ScopedFilteringState(
            _TagRestrictions(shared_ips, person_locked, device_locked, withhold_person),
            policy_allow_tags,
            rendered_lists,
            policy_exemptions,
        )

    async def _prepare_policy_tags(
        self,
        policies: list[DomainFilterPolicy],
        assignments: list[PolicyAssignment],
        scoped_lists: list[ScopedDomainList] | None,
        scope_addresses: _DnsScopeAddresses,
        client_netblocks: list[str] | None,
    ) -> _TagConfiguration:
        policy_tag_mapping: dict[str, str] = {}
        for policy in policies:
            if not policy.is_template:
                tag = self._sanitize_tag(policy.policy_id)
                policy_tag_mapping[policy.policy_id] = tag

        lists: list[ScopedDomainList] = [
            sl for sl in (scoped_lists or []) if not sl.empty
        ]
        lists.extend(self.policy_custom_lists(policies, policy_tag_mapping))

        scoped_filtering = await self._prepare_scoped_filtering(
            assignments, scope_addresses, lists
        )
        return _build_tag_configuration(
            assignments,
            scope_addresses,
            client_netblocks,
            scoped_filtering,
            policy_tag_mapping,
        )

    async def generate_full_config(
        self,
        policies: list[DomainFilterPolicy],
        assignments: list[PolicyAssignment],
        zone_subnets: dict[str, list[str]],
        device_ips: dict[str, str],
        category_domains: dict[DomainCategory, set[str]],
        user_device_ips: dict[str, list[str]] | None = None,
        front_listen: list[str] | None = None,
        client_netblocks: list[str] | None = None,
        conditional_tag_mapping: dict[str, str] | None = None,
        conditional_ip_tag_assignments: dict[str, list[str]] | None = None,
        safe_search_zones: list[str] | None = None,
        safe_search_device_uuids: list[str] | None = None,
        safe_search_usernames: list[str] | None = None,
        safe_search_router_wide: bool = False,
        safe_search_youtube_strict: bool = False,
        scoped_lists: list[ScopedDomainList] | None = None,
        role_ips: dict[str, list[str]] | None = None,
        safe_search_roles: list[str] | None = None,
    ) -> bool:
        async with self._lock:
            try:
                if front_listen is not None:
                    if not await self.generate_interfaces_config(
                        front_listen, list(client_netblocks or []), zone_subnets
                    ):
                        return False

                category_files = await self.generate_all_category_rpz(category_domains)
                if any(
                    domains and category.value not in category_files
                    for category, domains in category_domains.items()
                ):
                    return False

                user_ips_map = user_device_ips or {}
                role_ips_map = role_ips or {}

                scope_addresses = _DnsScopeAddresses(
                    zone_subnets, device_ips, user_ips_map, role_ips_map
                )

                tag_configuration = await self._prepare_policy_tags(
                    policies,
                    assignments,
                    scoped_lists,
                    scope_addresses,
                    client_netblocks,
                )

                safe_search_targets = _SafeSearchTargets(
                    safe_search_zones,
                    safe_search_device_uuids,
                    safe_search_usernames,
                    safe_search_roles,
                    safe_search_router_wide,
                )
                safe_search_netblocks = _attach_safe_search_tags(
                    safe_search_targets, scope_addresses, tag_configuration.assignments
                )

                category_tags = _category_tags_for_policies(
                    policies, tag_configuration.policies
                )

                await self._write_filter_configuration(
                    tag_configuration,
                    _ConditionalTags(
                        conditional_tag_mapping, conditional_ip_tag_assignments
                    ),
                    category_tags,
                    _SafeSearchConfiguration(
                        safe_search_netblocks,
                        safe_search_router_wide,
                        safe_search_youtube_strict,
                    ),
                )

                get_module_logger(__name__).info("Generated full Unbound configuration")
                return True

            except Exception as e:
                get_module_logger(__name__).error(
                    f"Failed to generate full config: {e}"
                )
                return False

    async def _write_filter_configuration(
        self,
        tags: _TagConfiguration,
        conditional: _ConditionalTags,
        category_tags: dict[DomainCategory, list[str]],
        safe_search: _SafeSearchConfiguration,
    ) -> None:
        list_tag_mapping = {sl.tag: sl.tag for sl in tags.lists}
        if not await self.generate_tags_config(
            tags.policies,
            tags.assignments,
            extra_tag_mapping={
                **list_tag_mapping,
                **(conditional.mapping or {}),
            },
            extra_ip_tag_assignments=conditional.assignments,
            withheld_tags=tags.withheld,
        ):
            raise RuntimeError("Failed to write Unbound policy tags")

        if not await self.generate_rpz_zones_config(category_tags, tags.lists):
            raise RuntimeError("Failed to write Unbound RPZ configuration")
        await self._retire_legacy_rpz_conf()

        if not await self.generate_safe_search_config(
            tagged_netblocks=safe_search.netblocks,
            router_wide=safe_search.router_wide,
            youtube_strict=safe_search.youtube_strict,
        ):
            raise RuntimeError("Failed to write Unbound SafeSearch configuration")

    async def generate_interfaces_config(
        self,
        front_listen: list[str],
        client_netblocks: list[str],
        zone_subnets: dict[str, list[str]],
    ) -> bool:
        try:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

            lines = [
                "# GADNET DNS Filter - Policy Front Listener",
                "# Generated automatically - DO NOT EDIT",
                f"# Updated: {timestamp}",
                "",
            ]
            if front_listen or client_netblocks:
                lines.append("server:")
                if front_listen:
                    lines.append(
                        "    # Extra client-facing listeners (ROUTER_IP is in unbound.conf)"
                    )
                    lines += [
                        f"    interface: {addr}" for addr in dict.fromkeys(front_listen)
                    ]
                    lines.append("")
                lines.append("    # Clients this front answers")
                emitted: set[str] = set()
                netblocks = list(client_netblocks)
                for zone_id in sorted(zone_subnets):
                    netblocks.extend(zone_subnets[zone_id])
                for netblock in netblocks:
                    if netblock in emitted or netblock.split("/")[-1] == "0":
                        continue
                    emitted.add(netblock)
                    lines.append(f"    access-control: {netblock} allow")
                lines.append("")
            else:
                lines.append("# No client netblocks known yet")

            content = "\n".join(lines) + "\n"

            config_path = Path(UNBOUND_INTERFACES_CONF)
            await self._atomic_write(config_path, content)

            get_module_logger(__name__).info(
                "Generated front listener config: %d listener(s), %d netblock(s)",
                len(front_listen),
                len(client_netblocks),
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate interfaces config: {e}"
            )
            return False

    def _sanitize_tag(self, tag: str) -> str:
        import re

        sanitized = re.sub(r"[^a-zA-Z0-9_]", "_", tag)
        if len(sanitized) > 32:
            sanitized = sanitized[:32]
        return sanitized.lower()

    async def _atomic_write(self, path: Path, content: str) -> None:
        path = Path(path)
        if await asyncio.to_thread(self._same_content, path, content):
            return
        txn = self._txn
        if txn is not None:
            if path.parent == self.rpz_directory and path.suffix == ".rpz":
                if path not in txn.rpz:
                    await finish_file_io(snapshot_rpz, path, txn.rpz)
            elif self._is_conf_path(path) and path not in txn.conf:
                try:
                    txn.conf[path] = await asyncio.to_thread(
                        path.read_text, encoding="utf-8"
                    )
                except FileNotFoundError:
                    txn.conf[path] = None
        self._digests.pop(path, None)
        await _atomic_write(path, content, commit=txn is None, skip_if_unchanged=False)
        self._changed.add(path)

    def _same_content(self, path: Path, content: str) -> bool:
        known = self._digests.get(path)
        try:
            signature = _file_signature(path.stat())
            if known is None or known[0] != signature:
                data = path.read_bytes()
                if _file_signature(path.stat()) != signature:
                    return False
                known = self._digests[path] = (signature, config_digest(data))
        except OSError:
            return False
        return known[1] == config_digest(content)

    @property
    def changed_paths(self) -> set[Path]:
        return set(self._changed)

    def _is_conf_path(self, path: Path) -> bool:
        try:
            return Path(path).resolve().is_relative_to(self.conf_directory.resolve())
        except (OSError, ValueError):
            return str(path).startswith(str(self.conf_directory))

    def begin_transaction(self) -> None:
        if self._txn is not None:
            raise RuntimeError("Unbound write transaction already open")
        self._txn = _UnboundTransaction()
        self._changed = set()

    async def commit_transaction(self) -> None:
        txn, self._txn = self._txn, None
        if txn is None:
            return
        if self._changed:
            self.reload_pending = True
            schedule_lbu_commit_debounced("DNS config write")
        if txn.rpz:
            await finish_file_io(txn.discard_snapshots)

    async def rollback_transaction(self) -> int:
        txn, self._txn = self._txn, None
        if txn is None:
            return 0
        return await finish_task(asyncio.create_task(self._restore_transaction(txn)))

    async def _restore_transaction(self, txn: _UnboundTransaction) -> int:
        restored = 0
        for path, backup in txn.rpz.items():
            self._digests.pop(path, None)
            try:
                await finish_file_io(restore_rpz, path, backup)
                restored += 1
            except Exception as exc:
                get_module_logger(__name__).error(
                    "RPZ rollback of %s failed (snapshot: %s): %s", path, backup, exc
                )
        for path, previous in txn.conf.items():
            self._digests.pop(path, None)
            content = (
                previous
                if previous is not None
                else "# GADNET: rolled back - configuration was refused\n"
            )
            try:
                await _atomic_write(path, content, commit=False)
                restored += 1
            except Exception as e:
                get_module_logger(__name__).error(f"Rollback of {path} failed: {e}")
        if txn.rpz or txn.conf:
            get_module_logger(__name__).warning(
                "Unbound configuration refused; restored %d file(s)", restored
            )
        return restored

    async def reload_unbound(self) -> bool:
        return await _reload_unbound()

    async def check_config(self, *, only_if_changed: bool = False) -> tuple[bool, str]:
        if only_if_changed:
            try:
                if not await _reload_needed():
                    return (
                        True,
                        "Configuration unchanged since last successful reload",
                    )
            except Exception as exc:
                get_module_logger(__name__).debug(
                    "Unbound change check unavailable; validating configuration: %s",
                    exc,
                )
        try:
            snapshot = await _validation_snapshot()
            returncode, stdout, stderr = await run_command_with_timeout(
                checkconf_command(), timeout=CHECKCONF_TIMEOUT_SECONDS
            )

            if returncode == 0:
                await _remember_validation(snapshot)
                return (True, "Configuration valid")
            return (False, stderr.decode() if stderr else "Configuration error")

        except TimeoutError:
            return (
                False,
                f"Unbound validation timed out after {CHECKCONF_TIMEOUT_SECONDS:g} seconds",
            )
        except Exception as e:
            return (False, str(e))

    def get_rpz_path(self, category: DomainCategory) -> Path:
        return self.rpz_directory / f"{category.value}.rpz"

    def rpz_exists(self, category: DomainCategory) -> bool:
        return self.get_rpz_path(category).exists()


unbound_config_generator = UnboundConfigGenerator()


__all__ = [
    "DEFAULT_RPZ_DIR",
    "SAFE_SEARCH_REDIRECTS",
    "UNBOUND_CONF_DIR",
    "UNBOUND_INTERFACES_CONF",
    "UNBOUND_RPZ_CONF",
    "UNBOUND_SAFE_SEARCH_CONF",
    "UNBOUND_TAGS_CONF",
    "UnboundConfigGenerator",
    "unbound_config_generator",
]
