#!/usr/bin/env python3

import asyncio
import os
import re as _re
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

import aiohttp

from api.i18n import _

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPConflictError,
    NotFoundError,
    StorageError,
    ValidationError,
)
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.url_validator import (
    make_hardened_aiohttp_connector,
    make_pinned_aiohttp_connector,
    validate_and_pin,
)
from ._storage import save_model, scan_and_load
from .apply_observation import PolicyApplyState, record_policy_apply
from .device_keys import (
    add_device_ips,
    device_address,
    lease_addresses,
    normalize_device_key,
)
from .models import (
    _SCOPE_TARGET_FIELD,
    CategoryAction,
    CategoryListStatistics,
    CategoryRule,
    CategorySource,
    CategorySourceCreate,
    CategorySourceFormat,
    CategorySourceUpdate,
    CategoryStatistics,
    ContentBlockingRules,
    DNSFilterSettings,
    DomainCategory,
    DomainFilterPolicy,
    DomainFilterPolicyCreate,
    DomainFilterPolicyUpdate,
    EffectiveCategoryRule,
    EffectivePolicy,
    OverrideDirection,
    PolicyAssignment,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
    PolicyStatistics,
    dns_policy_definition_digest,
)
from .parsers import normalize_domain, parse_list
from .unbound_config_generator import (
    EVERYONE_TARGET,
    UNBOUND_CONF_DIR,
    ScopedDomainList,
    unbound_config_generator,
)
from .ut1_parser import (
    detect_ut1_format,
    parse_ut1_archive,
    parse_ut1_single_category,
    verify_ut1_archive_hash,
)

_audit_silent_logger = get_module_logger(__name__)

_BACKGROUND_TASKS: set[asyncio.Task] = set()

DOMAIN_CATEGORY_METADATA: dict[DomainCategory, dict[str, str]] = {
    DomainCategory.MALWARE: {
        "name": "Malware",
        "description": "Malicious domains hosting trojans, viruses, and malware distribution sites",
    },
    DomainCategory.PHISHING: {
        "name": "Phishing",
        "description": "Fraudulent websites attempting to steal credentials and financial data",
    },
    DomainCategory.RANSOMWARE: {
        "name": "Ransomware",
        "description": "Domains linked to ransomware delivery and command-and-control servers",
    },
    DomainCategory.CRYPTOJACKING: {
        "name": "Cryptojacking",
        "description": "Websites running unauthorized in-browser cryptocurrency miners",
    },
    DomainCategory.ADULT: {
        "name": "Adult Content",
        "description": "Pornography, sexually explicit media, and adult entertainment websites",
    },
    DomainCategory.MIXED_ADULT: {
        "name": "Mixed Adult",
        "description": "Provocative, mature, or mixed-audience content not strictly hardcore porn",
    },
    DomainCategory.GAMBLING: {
        "name": "Gambling",
        "description": "Online casinos, sports betting, lotteries, and unregulated gambling portals",
    },
    DomainCategory.DRUGS: {
        "name": "Drugs & Substances",
        "description": "Websites promoting, selling, or discussing illicit drugs and narcotics",
    },
    DomainCategory.VIOLENCE: {
        "name": "Violence",
        "description": "Graphic violence, gore, hate groups, and extremist material",
    },
    DomainCategory.WEAPONS: {
        "name": "Weapons",
        "description": "Firearms, ammunition, explosives, and illegal weapon trading",
    },
    DomainCategory.DATING: {
        "name": "Dating",
        "description": "Online dating sites, dating apps, and matchmaking platforms",
    },
    DomainCategory.SOCIAL_NETWORKS: {
        "name": "Social Networks",
        "description": "Social media platforms, microblogging, and photo/video sharing services",
    },
    DomainCategory.STREAMING: {
        "name": "Streaming Media",
        "description": "Video streaming services, internet TV, and commercial video platforms",
    },
    DomainCategory.GAMES: {
        "name": "Gaming",
        "description": "Online games, gaming stores, multiplayer platforms, and game servers",
    },
    DomainCategory.SHOPPING: {
        "name": "Shopping",
        "description": "E-commerce stores, marketplaces, auction portals, and classifieds",
    },
    DomainCategory.NEWS: {
        "name": "News & Media",
        "description": "News agencies, newspapers, editorial journals, and current events",
    },
    DomainCategory.ADVERTISING: {
        "name": "Advertising",
        "description": "Ad distribution servers, advertising banners, and promotional trackers",
    },
    DomainCategory.TRACKER: {
        "name": "Trackers & Analytics",
        "description": "Telemetry, behavioral analytics, fingerprinting, and user tracking scripts",
    },
    DomainCategory.AUDIO_VIDEO: {
        "name": "Audio & Video",
        "description": "Music streaming, podcasts, radio stations, and user audio clips",
    },
    DomainCategory.FORUMS: {
        "name": "Forums & Communities",
        "description": "Public discussion forums, bulletin boards, and hobby communities",
    },
    DomainCategory.WEBMAIL: {
        "name": "Webmail",
        "description": "Web-based email providers and mail client interfaces",
    },
    DomainCategory.CHAT: {
        "name": "Chat & Messaging",
        "description": "Instant messaging, group chats, IRC networks, and communication apps",
    },
    DomainCategory.VPN: {
        "name": "VPN & Anonymizers",
        "description": "Virtual Private Networks, web proxies, and anonymizing tunnel services",
    },
    DomainCategory.WAREZ: {
        "name": "Warez & Piracy",
        "description": "Copyright-infringing software downloads, cracked tools, and keygens",
    },
    DomainCategory.P2P: {
        "name": "P2P & Torrents",
        "description": "Peer-to-peer trackers, torrent indexers, and magnet directory sites",
    },
    DomainCategory.HACKING: {
        "name": "Hacking & Exploits",
        "description": "Exploit databases, attack scripts, vulnerability tools, and hacking forums",
    },
    DomainCategory.REDIRECT: {
        "name": "Redirects & Shorteners",
        "description": "URL shortening services, HTTP redirection hops, and cloaking services",
    },
}


_ConditionalTags = tuple[dict[str, str], dict[str, list[str]]]


_APPLY_LOCK = asyncio.Lock()
_APPLY_LOCK_DIR = (
    Path(__file__).resolve().parent if IS_DEVELOPMENT else Path(UNBOUND_CONF_DIR)
)
_APPLY_LOCK_WAIT_SECONDS = 150


@asynccontextmanager
async def _cross_process_apply_guard() -> AsyncIterator[None]:
    if os.name != "posix":
        yield
        return

    import fcntl

    fd = os.open(
        _APPLY_LOCK_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    )
    try:
        info = os.fstat(fd)
        if not IS_DEVELOPMENT and (info.st_uid != 0 or info.st_mode & 0o022):
            raise PermissionError("Unsafe Unbound configuration directory")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _APPLY_LOCK_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError("Unbound configuration is busy") from None
                await asyncio.sleep(min(0.5, remaining))
        yield
    finally:
        os.close(fd)


def _log_task_exception(task: asyncio.Task) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc:
        get_module_logger(__name__).error(f"Background task failed: {exc}")


class ZoneInputsUnavailableError(RuntimeError):
    pass


_MF_DOMAIN = _re.compile(r"<AdresDomeny>\s*([^<\s]+)\s*</AdresDomeny>")


def parse_mf_register(xml_text: str) -> list[str]:
    domains: set[str] = set()
    for raw in _MF_DOMAIN.findall(xml_text):
        name = raw.strip().lower().rstrip(".")
        for prefix in ("www.", "m."):
            if name.startswith(prefix) and name.count(".") > 1:
                name = name[len(prefix) :]
                break
        normalized = normalize_domain(name)
        if normalized:
            domains.add(normalized)
    return sorted(domains)


def safe_search_targets(
    policies: list[DomainFilterPolicy],
    assignments: list[PolicyAssignment],
) -> tuple[set[str], set[str], set[str]]:
    wanted = {p.policy_id for p in policies if p.enabled and p.safe_search}
    zones: set[str] = set()
    devices: set[str] = set()
    users: set[str] = set()
    for a in assignments:
        if not a.enabled or a.policy_id not in wanted:
            continue
        if a.zone_id:
            zones.add(a.zone_id)
        elif a.device_uuid:
            devices.add(a.device_uuid)
        elif a.username:
            users.add(a.username)
    return zones, devices, users


def safe_search_role_targets(
    policies: list[DomainFilterPolicy],
    assignments: list[PolicyAssignment],
) -> set[str]:
    wanted = {p.policy_id for p in policies if p.enabled and p.safe_search}
    return {
        a.role for a in assignments if a.enabled and a.policy_id in wanted and a.role
    }


def _browser_policy_dirty(reason: str) -> None:
    from ...browser.events import notify_browser_policy_dirty

    notify_browser_policy_dirty(reason=reason)


@dataclass(frozen=True)
class _CategorySafeSearch:
    zones: list[str]
    devices: list[str]
    users: list[str]
    roles: list[str]
    router_wide: bool
    youtube_strict: bool

    @property
    def requested(self) -> bool:
        return bool(
            self.zones or self.devices or self.users or self.roles or self.router_wide
        )


class CategoryManager:

    PREFIX_CATEGORY_SOURCE = DatabaseKeys.DNS_CATEGORY_SOURCE_PREFIX.rstrip(":")
    PREFIX_CATEGORY_DOMAINS = DatabaseKeys.DNS_CATEGORY_DOMAINS_PREFIX.rstrip(":")
    PREFIX_POLICY = DatabaseKeys.DNS_POLICY_PREFIX.rstrip(":")
    PREFIX_ASSIGNMENT = DatabaseKeys.DNS_POLICY_ASSIGNMENT_PREFIX.rstrip(":")

    HTTP_TIMEOUT = 120
    HTTP_MAX_SIZE = 100 * 1024 * 1024

    def __init__(self):
        self._initialized = False
        self._http_session: aiohttp.ClientSession | None = None
        self._refresh_locks: dict[str, asyncio.Lock] = {}
        self._policy_write_lock = asyncio.Lock()
        self.last_apply_reloaded = False

    async def initialize(self) -> bool:
        if self._initialized:
            return True

        try:
            get_module_logger(__name__).info("Initializing Category Manager...")

            self._http_session = aiohttp.ClientSession(
                connector=make_hardened_aiohttp_connector(),
                timeout=aiohttp.ClientTimeout(total=self.HTTP_TIMEOUT),
                headers={"User-Agent": "GADNET-DNS-Filter/1.0"},
            )

            await self._create_default_templates()

            self._initialized = True
            get_module_logger(__name__).info(
                "Category Manager initialized successfully"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize Category Manager: {e}"
            )
            return False

    async def shutdown(self) -> None:
        if self._http_session and not self._http_session.closed:
            await self._http_session.close()
            self._http_session = None

    async def _create_default_templates(self) -> None:
        specs = (
            (
                "template_security_only",
                "Security Only",
                "Blocks only security threats (malware, phishing). Allows all other content.",
                (
                    DomainCategory.MALWARE,
                    DomainCategory.PHISHING,
                    DomainCategory.RANSOMWARE,
                    DomainCategory.CRYPTOJACKING,
                ),
                True,
            ),
            (
                "template_child_safe",
                "Child Safe",
                "Safe browsing for children. Blocks adult content, violence, drugs, dating.",
                (
                    DomainCategory.MALWARE,
                    DomainCategory.PHISHING,
                    DomainCategory.ADULT,
                    DomainCategory.GAMBLING,
                    DomainCategory.DRUGS,
                    DomainCategory.VIOLENCE,
                    DomainCategory.WEAPONS,
                    DomainCategory.DATING,
                    DomainCategory.MIXED_ADULT,
                ),
                True,
            ),
            (
                "template_productivity",
                "Productivity",
                "Work-focused filtering. Blocks social media, streaming, games during work hours.",
                (
                    DomainCategory.MALWARE,
                    DomainCategory.PHISHING,
                    DomainCategory.SOCIAL_NETWORKS,
                    DomainCategory.STREAMING,
                    DomainCategory.GAMES,
                    DomainCategory.SHOPPING,
                ),
                True,
            ),
            (
                "template_guest",
                "Guest Network",
                "Restrictive policy for guest networks. Security + adult content blocking.",
                (
                    DomainCategory.MALWARE,
                    DomainCategory.PHISHING,
                    DomainCategory.RANSOMWARE,
                    DomainCategory.ADULT,
                    DomainCategory.GAMBLING,
                    DomainCategory.HACKING,
                    DomainCategory.WAREZ,
                    DomainCategory.VPN,
                ),
                False,
            ),
        )
        for policy_id, name, description, categories, allow_override in specs:
            if await self.get_policy(policy_id):
                continue
            template = DomainFilterPolicy(
                policy_id=policy_id,
                name=name,
                description=description,
                is_template=True,
                category_rules=[
                    CategoryRule(category=category, action=CategoryAction.BLOCK)
                    for category in categories
                ],
                allow_device_override=allow_override,
                allow_user_override=allow_override,
            )
            await self._save_policy(template)
            get_module_logger(__name__).info("Created default template: %s", name)

    async def create_category_source(
        self, request: CategorySourceCreate
    ) -> CategorySource:
        source = CategorySource(
            category=request.category,
            name=request.name,
            source_url=request.source_url,
            source_format=request.source_format,
            refresh_hours=request.refresh_hours,
            enabled=request.enabled,
            priority=request.priority,
        )

        await self._save_category_source(source)

        get_module_logger(__name__).info(
            f"Created category source: {source.name} for {source.category.value}"
        )

        if source.enabled:
            task = asyncio.create_task(
                self.refresh_category_source_and_apply(source.source_id)
            )
            task.add_done_callback(_log_task_exception)
            _BACKGROUND_TASKS.add(task)
            task.add_done_callback(_BACKGROUND_TASKS.discard)

        return source

    async def _save_category_source(self, source: CategorySource) -> None:
        await save_model(DatabaseKeys.dns_category_source_key(source.source_id), source)

    async def get_category_source(self, source_id: str) -> CategorySource | None:
        key = DatabaseKeys.dns_category_source_key(source_id)
        data = await db.get(key)
        if data:
            return CategorySource(**data)
        return None

    async def list_category_sources(
        self,
        category: DomainCategory | None = None,
        *,
        require_complete: bool = False,
        primary_only: bool = False,
    ) -> list[CategorySource]:
        return await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_CATEGORY_SOURCES,
            CategorySource,
            filter_fn=(lambda s: category is None or s.category == category),
            sort_key=lambda s: (s.category.value, s.priority, s.name),
            log_label="category source",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
        )

    async def update_category_source(
        self, source_id: str, updates: CategorySourceUpdate
    ) -> CategorySource | None:
        source = await self.get_category_source(source_id)
        if not source:
            return None

        update_data = updates.model_dump(exclude_unset=True)
        for key, value in update_data.items():
            setattr(source, key, value)

        source.updated_at = datetime.now(UTC)
        await self._save_category_source(source)

        get_module_logger(__name__).info(f"Updated category source: {source.name}")
        return source

    async def delete_category_source(self, source_id: str) -> bool:
        source = await self.get_category_source(source_id)
        if not source:
            return False

        await db.delete(DatabaseKeys.dns_category_source_key(source_id))
        await db.delete(
            DatabaseKeys.dns_category_domains_key(source.category.value, source_id)
        )
        self._refresh_locks.pop(source_id, None)
        get_module_logger(__name__).info(f"Deleted category source: {source.name}")
        return True

    async def refresh_category_source_and_apply(
        self, source_id: str
    ) -> tuple[bool, str]:
        success, message = await self.refresh_category_source(source_id)
        if success:
            applied, apply_msg = await self._trigger_reapply()
            if not applied:
                message = f"{message} (resolver re-apply failed: {apply_msg})"
        return (success, message)

    async def refresh_category_source(self, source_id: str) -> tuple[bool, str]:
        lock = self._refresh_locks.setdefault(source_id, asyncio.Lock())
        if lock.locked():
            return (False, "A refresh of this source is already running")
        async with lock:
            return await self._refresh_category_source_locked(source_id)

    async def _refresh_category_source_locked(self, source_id: str) -> tuple[bool, str]:
        source = await self.get_category_source(source_id)
        if not source:
            return (False, "Source not found")

        if not source.enabled:
            return (False, "Source is disabled")

        get_module_logger(__name__).info(f"Refreshing category source: {source.name}")

        try:
            from api.updates import policy_catalog

            snapshot = await policy_catalog.category_snapshot(source)
            parse_format = source.source_format
            if snapshot is not None:
                content = snapshot.decode("utf-8")
                parse_format = CategorySourceFormat.TXT
            else:
                pinned = validate_and_pin(source.source_url)
                if pinned is None:
                    raise ValidationError(
                        f"SSRF protection: refused to fetch private/loopback URL "
                        f"for category source {source.source_id}"
                    )

                connector = make_pinned_aiohttp_connector(pinned)
                session = aiohttp.ClientSession(
                    connector=connector,
                    timeout=aiohttp.ClientTimeout(total=self.HTTP_TIMEOUT),
                    headers={"User-Agent": "GADNET-DNS-Filter/1.0"},
                )
                async with session, session.get(
                    source.source_url, allow_redirects=False
                ) as response:
                    if response.status in (301, 302, 303, 307, 308):
                        redirect_loc = response.headers.get("Location", "unknown")
                        redirect_msg = (
                            f"SSRF protection: redirects disabled for category "
                            f"source fetch (HTTP {response.status} → "
                            f"{redirect_loc}); whitelist target explicitly "
                            f"if intended"
                        )
                        raise ValidationError(redirect_msg)
                    if response.status != 200:
                        raise Exception(f"HTTP {response.status}: {response.reason}")

                    content_length = response.headers.get("Content-Length")
                    if content_length and int(content_length) > self.HTTP_MAX_SIZE:
                        raise ValidationError(f"File too large: {content_length} bytes")

                    if source.source_format == CategorySourceFormat.UT1:
                        content = await response.read()
                    else:
                        content = await response.text()

                if source.source_format == CategorySourceFormat.UT1 and isinstance(
                    content, (bytes, bytearray)
                ):
                    try:
                        if not verify_ut1_archive_hash(
                            bytes(content), source.source_url
                        ):
                            raise ValueError(
                                "UT1 archive failed integrity verification"
                            )
                    except ValueError as e:
                        raise ValidationError(str(e)) from e

            domains = await self._parse_category_content(
                content, parse_format, source.category.value
            )

            if not domains:
                raise ValidationError(
                    f"No domains could be read from {source.name} as "
                    f"'{source.source_format.value}'; the last good copy is kept"
                )

            cache_key = DatabaseKeys.dns_category_domains_key(
                source.category.value, source.source_id
            )
            stored = await db.set(cache_key, domains)
            if stored is False:
                raise RuntimeError("Category domains write was not confirmed")

            source.last_refresh = datetime.now(UTC)
            source.last_error = None
            source.domain_count = len(domains)
            source.updated_at = datetime.now(UTC)
            await self._save_category_source(source)

            get_module_logger(__name__).info(
                f"Refreshed {source.name}: {len(domains)} domains"
            )
            return (True, f"Refreshed: {len(domains)} domains")

        except Exception as e:
            error_msg = str(e)
            get_module_logger(__name__).error(
                f"Failed to refresh {source.name}: {error_msg}"
            )

            source.last_error = error_msg
            source.updated_at = datetime.now(UTC)
            await self._save_category_source(source)

            return (False, error_msg)

    async def _parse_category_content(
        self, content: Any, format: CategorySourceFormat, category_name: str
    ) -> list[str]:
        if format == CategorySourceFormat.UT1:
            if detect_ut1_format(content):
                result = parse_ut1_archive(content, {category_name})
                if category_name in result:
                    return result[category_name]
                return parse_ut1_single_category(content, category_name)
            raise ValidationError("Invalid UT1 archive format")

        if format == CategorySourceFormat.MF_REGISTER:
            return parse_mf_register(str(content))

        from .models import ListFormat

        format_map = {
            CategorySourceFormat.HOSTS: ListFormat.HOSTS,
            CategorySourceFormat.TXT: ListFormat.TXT,
            CategorySourceFormat.RPZ: ListFormat.RPZ,
            CategorySourceFormat.JSON: ListFormat.JSON,
            CategorySourceFormat.ADBLOCK: ListFormat.ADBLOCK,
        }

        list_format = format_map.get(format, ListFormat.TXT)
        return parse_list(content, list_format)

    async def _get_all_category_domains(self) -> dict[DomainCategory, set[str]]:
        domains: dict[DomainCategory, set[str]] = {}
        for source in await self.list_category_sources(require_complete=True):
            if not source.enabled or source.category == DomainCategory.CUSTOM:
                continue
            cached = await db.get(
                DatabaseKeys.dns_category_domains_key(
                    source.category.value, source.source_id
                )
            )
            if cached and isinstance(cached, list):
                domains.setdefault(source.category, set()).update(cached)
        return domains

    async def get_category_domains(
        self,
        category: DomainCategory,
        *,
        require_complete: bool = False,
        primary_only: bool = False,
        sources: list[CategorySource] | None = None,
    ) -> set[str]:
        domains: set[str] = set()

        if sources is None:
            if primary_only:
                sources = await self.list_category_sources(
                    category=category, primary_only=True
                )
            elif require_complete:
                sources = await self.list_category_sources(
                    category=category, require_complete=True
                )
            else:
                sources = await self.list_category_sources(category=category)
        if require_complete or primary_only:
            enabled = [source for source in sources if source.enabled]
            keys = [
                DatabaseKeys.dns_category_domains_key(category.value, source.source_id)
                for source in enabled
            ]
            reader = db.mget_primary if primary_only else db.mget_confirmed_records
            for offset in range(0, len(keys), 100):
                batch = keys[offset : offset + 100]
                values = await reader(batch)
                for source, key, value in zip(
                    enabled[offset : offset + len(batch)], batch, values, strict=True
                ):
                    if value is None and not source.domain_count:
                        if not primary_only or await db.absence_confirmed_primary(key):
                            continue
                    if not isinstance(value, list) or not all(
                        isinstance(domain, str) for domain in value
                    ):
                        raise ValueError("DNS category source domains are unavailable")
                    domains.update(value)
            return domains

        for source in sources:
            if not source.enabled:
                continue

            cache_key = DatabaseKeys.dns_category_domains_key(
                category.value, source.source_id
            )
            cached = await db.get(cache_key)
            if cached and isinstance(cached, list):
                domains.update(cached)

        return domains

    async def apply_category_config(
        self,
        zone_subnets: dict[str, list[str]],
        device_ips: dict[str, str],
        user_device_ips: dict[str, list[str]] | None = None,
        *,
        load_conditional_tags: Callable[[], Awaitable[_ConditionalTags]] | None = None,
    ) -> tuple[bool, str]:
        try:
            async with _APPLY_LOCK, _cross_process_apply_guard():
                started = time.monotonic()
                result = await self._apply_category_config_unlocked(
                    zone_subnets,
                    device_ips,
                    user_device_ips,
                    load_conditional_tags=load_conditional_tags,
                )
                state: PolicyApplyState = "failed"
                if result[0]:
                    state = "reloaded" if self.last_apply_reloaded else "unchanged"
                    from ...browser.events import notify_browser_policy_dirty

                    notify_browser_policy_dirty(reason="dns_reapply")
                await record_policy_apply(
                    state, int((time.monotonic() - started) * 1000)
                )
        except OSError as exc:
            message = f"Cannot lock Unbound configuration: {exc}"
            get_module_logger(__name__).error(message)
            return False, message
        return result

    async def _apply_category_config_unlocked(
        self,
        zone_subnets: dict[str, list[str]],
        device_ips: dict[str, str],
        user_device_ips: dict[str, list[str]] | None = None,
        *,
        load_conditional_tags: Callable[[], Awaitable[_ConditionalTags]] | None = None,
    ) -> tuple[bool, str]:
        self.last_apply_reloaded = False
        try:
            if user_device_ips is None:
                user_device_ips = await self._build_user_device_ips()
            policies = await self.list_policies(
                include_templates=False, require_complete=True
            )
            assignments = await self.list_policy_assignments(require_complete=True)
            scoped_lists = await self._collect_scoped_lists()
            safe_search = await self._collect_safe_search(policies, assignments)
            front_listen, client_netblocks = await self._build_front_inputs(
                zone_subnets
            )
            collect_tags = load_conditional_tags or self._conditional_tags
            cond_tags, cond_ip_tags = await collect_tags()
            has_category_filters = bool(
                policies or scoped_lists or safe_search.requested
            )
            if not (has_category_filters or cond_tags or cond_ip_tags):
                return await self._apply_category_transaction(
                    partial(
                        unbound_config_generator.generate_interfaces_config,
                        front_listen,
                        client_netblocks,
                        zone_subnets,
                    ),
                    without_policies=True,
                )

            category_domains = (
                await self._get_all_category_domains() if has_category_filters else {}
            )
            role_ips = (
                await self._build_role_ips(user_device_ips, require_complete=True)
                if has_category_filters
                else {}
            )
            result = await self._apply_category_transaction(
                partial(
                    unbound_config_generator.generate_full_config,
                    policies=policies,
                    assignments=assignments,
                    zone_subnets=zone_subnets,
                    device_ips=device_ips,
                    user_device_ips=user_device_ips,
                    category_domains=category_domains,
                    conditional_tag_mapping=cond_tags,
                    conditional_ip_tag_assignments=cond_ip_tags,
                    safe_search_zones=safe_search.zones,
                    safe_search_device_uuids=safe_search.devices,
                    safe_search_usernames=safe_search.users,
                    safe_search_router_wide=safe_search.router_wide,
                    safe_search_youtube_strict=safe_search.youtube_strict,
                    scoped_lists=scoped_lists,
                    role_ips=role_ips,
                    safe_search_roles=safe_search.roles,
                    front_listen=front_listen,
                    client_netblocks=client_netblocks,
                ),
                without_policies=False,
            )
            if not result[0]:
                return result

            total_domains = sum(len(domains) for domains in category_domains.values())
            list_domains = sum(
                len(item.blacklist) + len(item.whitelist) for item in scoped_lists
            )
            everyone = sum(
                1 for item in scoped_lists if EVERYONE_TARGET in (item.targets or [])
            )
            msg = (
                f"Applied {len(policies)} policies, "
                f"{len(category_domains)} categories, "
                f"{total_domains} category domains, "
                f"{len(scoped_lists)} lists ({everyone} for every client), "
                f"{list_domains} list entries, "
                f"front listeners: {', '.join(front_listen) or 'off'}"
            )
            get_module_logger(__name__).info(msg)
            return True, msg
        except Exception as exc:
            get_module_logger(__name__).error(
                "Failed to apply category config: %s", exc
            )
            return False, str(exc)

    @staticmethod
    async def _collect_scoped_lists() -> list[ScopedDomainList]:
        from .manager import dns_filter_manager

        return await dns_filter_manager.collect_scoped_domain_lists(
            require_complete=True
        )

    @staticmethod
    async def _collect_safe_search(
        policies: list[DomainFilterPolicy], assignments: list[PolicyAssignment]
    ) -> _CategorySafeSearch:
        from .manager import dns_filter_manager

        settings = await dns_filter_manager.get_settings(for_policy_apply=True)
        return CategoryManager._safe_search_from_settings(
            policies, assignments, settings
        )

    @staticmethod
    def _safe_search_from_settings(
        policies: list[DomainFilterPolicy],
        assignments: list[PolicyAssignment],
        settings: DNSFilterSettings,
    ) -> _CategorySafeSearch:
        zones, devices, users = safe_search_targets(policies, assignments)
        roles = safe_search_role_targets(policies, assignments)
        return _CategorySafeSearch(
            zones=sorted(zones.union(getattr(settings, "safe_search_zones", []))),
            devices=sorted(
                devices.union(getattr(settings, "safe_search_device_uuids", []))
            ),
            users=sorted(users.union(getattr(settings, "safe_search_usernames", []))),
            roles=sorted(roles.union(getattr(settings, "safe_search_roles", []))),
            router_wide=bool(getattr(settings, "safe_search_router_wide", False)),
            youtube_strict=bool(getattr(settings, "safe_search_youtube_strict", False)),
        )

    @staticmethod
    async def _conditional_tags() -> _ConditionalTags:
        from .conditional_manager import conditional_block_manager

        return await conditional_block_manager.get_tag_requirements()

    @staticmethod
    async def _sync_category_private_relay() -> bool:
        from ...core.config import _get_system_value
        from ..doh_blocklist import DOH_HOSTNAMES

        return await unbound_config_generator.sync_private_relay_config(
            bool(_get_system_value("DNS_BLOCK_ICLOUD_PRIVATE_RELAY", True, bool)),
            doh_canary=bool(_get_system_value("DNS_BLOCK_DOH_CANARY", True, bool)),
            doh_hostnames=(
                DOH_HOSTNAMES
                if _get_system_value("DNS_BLOCK_DOH_HOSTNAMES", True, bool)
                else ()
            ),
        )

    async def _apply_category_transaction(
        self,
        write_config: Callable[[], Awaitable[bool]],
        *,
        without_policies: bool,
    ) -> tuple[bool, str]:
        generator = unbound_config_generator
        generator.begin_transaction()
        committed = False
        try:
            relay_changed = await self._sync_category_private_relay()
            if not await write_config():
                return False, "Failed to generate Unbound configuration"
            cleared = without_policies and await generator.clear_safe_search_if_active()
            if (
                not without_policies
                or cleared
                or relay_changed
                or generator.changed_paths
                or generator.reload_pending
            ):
                valid, check_msg = await generator.check_config(only_if_changed=True)
                if not valid:
                    get_module_logger(__name__).error(
                        "Configuration validation failed: %s", check_msg
                    )
                    return False, f"Configuration validation failed: {check_msg}"
            await generator.commit_transaction()
            committed = True
        finally:
            if not committed:
                await generator.rollback_transaction()

        if generator.reload_pending or cleared or relay_changed:
            if not await generator.reload_unbound():
                return False, "Failed to reload Unbound"
            generator.reload_pending = False
            self.last_apply_reloaded = True

        if not without_policies:
            return True, ""
        if cleared:
            return True, "SafeSearch cleared; no active policies to apply"
        if relay_changed:
            return True, "Private Relay setting applied; no active policies"
        if self.last_apply_reloaded:
            return True, "Front listeners applied; no active policies"
        return True, "No active policies to apply"

    @staticmethod
    async def _build_front_inputs(
        zone_subnets: dict[str, list[str]],
    ) -> tuple[list[str], list[str]]:
        from ...core.config import get_config
        from .encrypted_dns_zones import (
            ENCRYPTED_DNS_ZONE_IDS,
            build_listener_plan,
            load_zone_net_info,
        )

        cfg = get_config()
        netblocks: list[str] = []

        def _add(nb: str | None) -> None:
            if nb and nb not in netblocks and nb.split("/")[-1] != "0":
                netblocks.append(nb)

        _add(getattr(cfg.network, "ROUTER_SUBNET", None))
        for cidrs in zone_subnets.values():
            for cidr in cidrs:
                _add(cidr)
        if getattr(cfg.network, "IPV6_ENABLED", False):
            _add(getattr(cfg.network, "IPV6_ULA_PREFIX", None))

        if not cfg.dns.DNS_POLICY_FRONT_ENABLED:
            return [], netblocks

        port = int(cfg.dns.UNBOUND_FRONT_PORT)
        listen: list[str] = []
        try:
            plan = build_listener_plan(
                list(ENCRYPTED_DNS_ZONE_IDS), zone_info=await load_zone_net_info()
            )
            listen_ips = list(plan.listen_ips)
            for cidr in plan.source_cidrs:
                _add(cidr)
        except Exception as e:
            get_module_logger(__name__).warning(
                f"front listener plan unavailable, using ROUTER_IP only: {e}"
            )
            listen_ips = []
        router_ip = getattr(cfg.network, "ROUTER_IP", None)
        listen_ips = [ip for ip in listen_ips if ip and ip != router_ip]
        if getattr(cfg.network, "IPV6_ENABLED", False):
            try:
                from ..zones.manager import zone_manager

                for zone in await zone_manager.list_zones():
                    import ipaddress

                    from api.network.ipv6_policy import zone_prefixes

                    gateway = getattr(zone, "gateway_v6", None)
                    if gateway and gateway not in listen_ips:
                        listen_ips.append(str(ipaddress.IPv6Address(gateway)))
                    for prefix in zone_prefixes(zone):
                        gw6 = str(ipaddress.IPv6Network(prefix).network_address + 1)
                        if gw6 not in listen_ips:
                            listen_ips.append(gw6)
                from api.network.ipv6_ce import link_locals

                for bridge, ll in link_locals.items():
                    scoped = f"{ll}%{bridge}"
                    if scoped not in listen_ips:
                        listen_ips.append(scoped)

            except Exception as e:
                get_module_logger(__name__).debug(f"no IPv6 gateways: {e}")
        for ip in listen_ips:
            listen.append(f"{ip}@{port}")
        return listen, netblocks

    async def _build_zone_inputs(
        self, *, require_zones: bool = False, confirm_topology: bool = False
    ) -> tuple[dict[str, list[str]], dict[str, str], dict[str, list[str]]]:
        require_zones = require_zones or confirm_topology
        browser_ips: dict[str, list[str]] = {}
        if confirm_topology:
            async with asyncio.TaskGroup() as reads:
                topology = reads.create_task(self._confirmed_zone_tag_inputs())
                reads.create_task(
                    self._add_browser_session_ips(browser_ips, require_complete=True)
                )
            zone_subnets, devices = topology.result()
        else:
            zones = await self._load_zones_for_dns_tags(require_zones=require_zones)
            if zones is None:
                return {}, {}, {}
            zone_subnets, devices = await self._zone_tag_inputs(
                zones, require_zones=require_zones
            )
        device_ips: dict[str, str] = {}
        addressed, user_device_ips, leases = await self._dns_device_owner_inputs(
            devices, require_complete=require_zones
        )
        cert_devices = await self._certificate_devices_for_dns_tags(
            [
                str(device.certificate_serial)
                for device, _ip in addressed
                if device.certificate_serial
            ],
            require_complete=require_zones,
        )
        for device, ip in addressed:
            add_device_ips(
                device_ips, device, ip, cert_devices.get(str(device.certificate_serial))
            )

        await self._add_session_ips(
            user_device_ips, leases, require_complete=require_zones
        )
        if confirm_topology:
            for username, addresses in browser_ips.items():
                ips = user_device_ips.setdefault(username, [])
                ips.extend(ip for ip in addresses if ip not in ips)
        else:
            await self._add_browser_session_ips(
                user_device_ips, require_complete=require_zones
            )
        return zone_subnets, device_ips, user_device_ips

    async def _dns_device_owner_inputs(
        self, devices: list[Any], *, require_complete: bool
    ) -> tuple[list[tuple[Any, str]], dict[str, list[str]], dict[str, dict[str, str]]]:
        live = await lease_addresses(devices, require_complete=require_complete)
        addressed = [
            (device, ip) for device in devices if (ip := device_address(device, live))
        ]
        owners = await self._device_owners_for_dns_tags(
            [
                mac
                for device, _ip in addressed
                if (mac := getattr(device, "device_mac", None))
            ],
            require_complete=require_complete,
        )
        user_device_ips: dict[str, list[str]] = {}
        leases: dict[str, dict[str, str]] = {"by_mac": {}, "by_ip": {}}
        for device, ip in addressed:
            mac = getattr(device, "device_mac", None)
            self._note_lease(leases, mac, ip)
            if owner := owners.get(mac or ""):
                ips = user_device_ips.setdefault(owner, [])
                if ip not in ips:
                    ips.append(ip)
        return addressed, user_device_ips, leases

    async def _load_zones_for_dns_tags(
        self, *, require_zones: bool
    ) -> list[Any] | None:
        from ..zones.manager import zone_manager

        try:
            return await zone_manager.list_zones()
        except Exception as error:
            if require_zones:
                raise ZoneInputsUnavailableError(
                    "Zone inputs unavailable for scoped DNS tags"
                ) from error
            try:
                policies = await self.list_policies(include_templates=False)
            except Exception as list_error:
                get_module_logger(__name__).debug(
                    "DNS tag policy lookup failed: %s", list_error
                )
                policies = []
            if policies:
                raise ZoneInputsUnavailableError(
                    f"zone inputs unavailable ({error}); {len(policies)} policies "
                    "on file — keeping the previous Unbound config"
                ) from error
            get_module_logger(__name__).warning(
                "DNS tag zone lookup failed with no policies on file: %s", error
            )
            return None

    async def _confirmed_zone_tag_inputs(
        self,
    ) -> tuple[dict[str, list[str]], list[Any]]:
        from ..zones.models import DeviceZoneAssignment, NetworkZone

        async with asyncio.TaskGroup() as reads:
            zones = reads.create_task(
                scan_and_load(
                    "network_zone:*",
                    NetworkZone,
                    scan_count=1000,
                    require_complete=True,
                    primary_only=True,
                )
            )
            assignments = reads.create_task(
                scan_and_load(
                    "zone_assignment:*",
                    DeviceZoneAssignment,
                    scan_count=1000,
                    require_complete=True,
                    primary_only=True,
                )
            )
        devices = {
            row.assignment_id: row for row in assignments.result() if row.is_active
        }
        return await self._zone_tag_inputs(
            list({zone.zone_id: zone for zone in zones.result()}.values()),
            require_zones=True,
            confirmed_devices=list(devices.values()),
        )

    async def _zone_tag_inputs(
        self,
        zones: list[Any],
        *,
        require_zones: bool,
        confirmed_devices: list[Any] | None = None,
    ) -> tuple[dict[str, list[str]], list[Any]]:
        from ..zones.manager import zone_manager

        try:
            from .conditional_manager import conditional_block_manager

            flat_mode = conditional_block_manager._is_flat_mode()
        except Exception:
            if confirmed_devices is not None:
                raise
            flat_mode = False

        zone_subnets: dict[str, list[str]] = {}
        devices: list[Any] = []
        usable_zones: set[str] = set()
        for zone in zones:
            cidrs = await self._zone_tag_subnets(
                zone, flat_mode=flat_mode, audit_missing=confirmed_devices is None
            )
            if cidrs is None:
                continue
            if cidrs:
                zone_subnets[zone.zone_id] = cidrs
            if confirmed_devices is not None:
                usable_zones.add(zone.zone_id)
                continue
            try:
                devices.extend(await zone_manager.get_zone_devices(zone.zone_id))
            except Exception as error:
                if require_zones:
                    raise ZoneInputsUnavailableError(
                        f"Device addresses unavailable for zone {zone.zone_id}"
                    ) from error
        if confirmed_devices is not None:
            devices = [row for row in confirmed_devices if row.zone_id in usable_zones]
        return zone_subnets, devices

    async def _zone_tag_subnets(
        self, zone: Any, *, flat_mode: bool, audit_missing: bool = True
    ) -> list[str] | None:
        import ipaddress

        from ..ipv6_policy import zone_sources

        cidrs: list[str] = []
        flat_start = getattr(zone, "flat_mode_ip_start", None)
        flat_end = getattr(zone, "flat_mode_ip_end", None)
        if flat_start and flat_end:
            try:
                start_ip = ipaddress.ip_address(flat_start)
                end_ip = ipaddress.ip_address(flat_end)
                cidrs = [
                    str(net)
                    for net in ipaddress.summarize_address_range(start_ip, end_ip)
                ]
            except (ValueError, TypeError) as error:
                get_module_logger(__name__).warning(
                    "Zone %s: bad flat-mode range %s–%s: %s",
                    zone.zone_id,
                    flat_start,
                    flat_end,
                    error,
                )
        if not cidrs:
            if flat_mode:
                if audit_missing:
                    await self._report_missing_zone_range(
                        zone.zone_id, flat_start, flat_end
                    )
                return None
            if subnet := getattr(zone, "subnet", None):
                cidrs.append(subnet)
        cidrs.extend(zone_sources(zone))
        return cidrs

    @staticmethod
    async def _device_owners_for_dns_tags(
        macs: list[str], *, require_complete: bool
    ) -> dict[str, str]:
        try:
            from ...devices.ownership import device_ownership_manager

            return await device_ownership_manager.get_device_owner_usernames(
                macs, require_complete=require_complete
            )
        except Exception as error:
            if require_complete:
                raise
            get_module_logger(__name__).debug("DNS tag owner lookup failed: %s", error)
            return {}

    @staticmethod
    async def _certificate_devices_for_dns_tags(
        serials: list[str], *, require_complete: bool
    ) -> dict[str, str]:
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            return await cert_ip_binding_manager.get_device_uuids_for_certs(
                serials, require_complete=require_complete
            )
        except Exception as error:
            if require_complete:
                raise
            get_module_logger(__name__).debug(
                "DNS tag certificate devices lookup failed: %s", error
            )
            return {}

    @staticmethod
    async def _report_missing_zone_range(zone_id: str, start: Any, end: Any) -> None:
        from ...infrastructure.logging.audit_logger import audit_logger

        logger = get_module_logger(__name__)
        logger.error(
            "Skipping DNS tags for flat-mode zone %s without a valid range", zone_id
        )
        try:
            await audit_logger.log_security_event(
                event_type="dns_zone_tag_skipped_flat_mode_misconfig",
                username="system",
                details={
                    "zone_id": zone_id,
                    "flat_mode_ip_start": start,
                    "flat_mode_ip_end": end,
                },
                severity="high",
            )
        except Exception as exc:
            logger.warning("Could not audit invalid DNS zone range: %s", exc)

    @staticmethod
    def _note_lease(
        leases: dict[str, dict[str, str]], mac: str | None, ip: str
    ) -> None:
        if not mac:
            return
        mac = str(mac).lower()
        leases["by_mac"][mac] = str(ip)
        leases["by_ip"][str(ip)] = mac

    @staticmethod
    def _session_ip_is_current(
        ip: str, mac: str | None, leases: dict[str, dict[str, str]] | None
    ) -> bool:
        if not leases:
            return True
        mac = str(mac).lower() if mac else None
        holder = leases["by_ip"].get(ip)
        if holder and mac and holder != mac:
            return False
        current = leases["by_mac"].get(mac) if mac else None
        return not (current and current != ip)

    @staticmethod
    async def _add_session_ips(
        user_device_ips: dict[str, list[str]],
        leases: dict[str, dict[str, str]] | None = None,
        *,
        require_complete: bool = False,
    ) -> None:
        import ipaddress

        try:
            from ...auth.user_context.auth import user_context_authenticator

            read = user_context_authenticator.get_active_session_records
            records = (
                await read(require_complete=True) if require_complete else await read()
            )
        except Exception as _sess_exc:
            if require_complete:
                raise
            get_module_logger(__name__).debug(
                "active session lookup failed: %s", _sess_exc
            )
            return
        for record in records or []:
            if not isinstance(record, dict) or not record.get("is_active", True):
                continue
            username = record.get("username")
            raw_ip = record.get("ip_address")
            if not username or not raw_ip:
                continue
            try:
                ip = str(ipaddress.ip_address(str(raw_ip).strip()))
            except ValueError:
                get_module_logger(__name__).warning(
                    "session of %s carries a non-host address %r; ignored",
                    username,
                    raw_ip,
                )
                continue
            if not CategoryManager._session_ip_is_current(
                ip, record.get("device_mac"), leases
            ):
                get_module_logger(__name__).info(
                    "session of %s on %s is stale (lease moved); ignored",
                    username,
                    ip,
                )
                continue
            ips = user_device_ips.setdefault(str(username), [])
            if ip not in ips:
                ips.append(ip)

    @staticmethod
    async def _add_browser_session_ips(
        user_device_ips: dict[str, list[str]],
        *,
        require_complete: bool = False,
    ) -> None:
        try:
            from ...browser.store import live_browser_addresses

            pairs = (
                await live_browser_addresses(require_complete=True)
                if require_complete
                else await live_browser_addresses()
            )
        except Exception as _br_exc:
            if require_complete:
                raise
            get_module_logger(__name__).debug(
                "browser address lookup failed: %s", _br_exc
            )
            return
        for username, ip in pairs:
            ips = user_device_ips.setdefault(username, [])
            if ip not in ips:
                ips.append(ip)

    @staticmethod
    async def _build_role_ips(
        user_device_ips: dict[str, list[str]] | None,
        *,
        require_complete: bool = False,
    ) -> dict[str, list[str]]:
        role_ips: dict[str, list[str]] = {}
        if not user_device_ips:
            return role_ips
        try:
            from ...auth.roles.store import role_store

            members_by_role = await role_store.dns_members_by_role(user_device_ips)
        except Exception as _role_exc:
            if require_complete:
                raise
            get_module_logger(__name__).debug(
                "role membership lookup failed: %s", _role_exc
            )
            return role_ips
        for slug, members in members_by_role.items():
            ips = list(
                dict.fromkeys(
                    ip
                    for username in sorted(members)
                    for ip in user_device_ips.get(username, [])
                )
            )
            if ips:
                role_ips[slug] = ips
        return role_ips

    async def _build_user_device_ips(self) -> dict[str, list[str]]:
        from ..zones.manager import zone_manager

        try:
            zones = await zone_manager.list_zones()
        except Exception:
            return {}
        devices: list[Any] = []
        for zone in zones:
            try:
                devices.extend(await zone_manager.get_zone_devices(zone.zone_id))
            except Exception:
                continue
        _, user_device_ips, leases = await self._dns_device_owner_inputs(
            devices, require_complete=False
        )
        await self._add_session_ips(user_device_ips, leases)
        await self._add_browser_session_ips(user_device_ips)
        return user_device_ips

    async def _trigger_reapply(
        self,
        *,
        load_conditional_tags: Callable[[], Awaitable[_ConditionalTags]] | None = None,
        require_session_sources: bool = False,
    ) -> tuple[bool, str]:
        try:
            zone_subnets, device_ips, user_device_ips = await self._build_zone_inputs(
                require_zones=load_conditional_tags is not None
                or require_session_sources
            )
        except ZoneInputsUnavailableError as e:
            get_module_logger(__name__).error(f"DNS filter reapply refused: {e}")
            return (False, str(e))
        return await self.apply_category_config(
            zone_subnets=zone_subnets,
            device_ips=device_ips,
            user_device_ips=user_device_ips,
            load_conditional_tags=load_conditional_tags,
        )

    async def create_policy(
        self, request: DomainFilterPolicyCreate, created_by: str | None = None
    ) -> DomainFilterPolicy:
        policy = DomainFilterPolicy(
            name=request.name,
            description=request.description,
            priority=request.priority,
            category_rules=request.category_rules,
            custom_whitelist=request.custom_whitelist,
            custom_blacklist=request.custom_blacklist,
            is_template=request.is_template,
            safe_search=request.safe_search,
            content_blocking=request.content_blocking,
            allow_device_override=request.allow_device_override,
            allow_user_override=request.allow_user_override,
            override_direction=request.override_direction,
            created_by=created_by,
        )

        await self._save_policy(policy)
        _browser_policy_dirty("policy_created")

        get_module_logger(__name__).info(f"Created policy: {policy.name}")
        return policy

    @staticmethod
    def _build_kids_preset_template() -> DomainFilterPolicy:
        from ...auth.models import TimeRange
        from ...auth.models import WeeklySchedule as AuthWeeklySchedule

        weekday_school_hours = AuthWeeklySchedule(
            monday=[TimeRange(start="09:00", end="17:00")],
            tuesday=[TimeRange(start="09:00", end="17:00")],
            wednesday=[TimeRange(start="09:00", end="17:00")],
            thursday=[TimeRange(start="09:00", end="17:00")],
            friday=[TimeRange(start="09:00", end="17:00")],
            saturday=[],
            sunday=[],
            timezone="Europe/Warsaw",
        )

        from .models import WeeklySchedule

        soft_window = WeeklySchedule(**weekday_school_hours.model_dump())

        return DomainFilterPolicy(
            policy_id="template_kids_preset",
            name="Family-Safe (Kids)",
            description=(
                "Bundled family-safe preset: blocks adult/gambling/violence/"
                "drugs always, social/streaming/games during school hours "
                "(weekday 09:00-17:00), and all security threats, with "
                "search engines and YouTube forced into their safe versions. "
                "Companion: configure the NRD source and keep "
                "idn_homograph_action='block' (default)."
            ),
            is_template=True,
            safe_search=True,
            content_blocking=ContentBlockingRules(
                enabled=True,
                cookie_banners="reject",
                third_party_cookies="block",
                allow_site_pause=False,
            ),
            priority=10,
            allow_device_override=False,
            allow_user_override=False,
            category_rules=[
                CategoryRule(
                    category=DomainCategory.MALWARE, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.PHISHING, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.RANSOMWARE, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.CRYPTOJACKING,
                    action=CategoryAction.BLOCK,
                ),
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.GAMBLING, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.DRUGS, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.VIOLENCE, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.WEAPONS, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.DATING, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.MIXED_ADULT,
                    action=CategoryAction.BLOCK,
                ),
                CategoryRule(
                    category=DomainCategory.SOCIAL_NETWORKS,
                    action=CategoryAction.BLOCK,
                    schedule=soft_window,
                ),
                CategoryRule(
                    category=DomainCategory.STREAMING,
                    action=CategoryAction.BLOCK,
                    schedule=soft_window,
                ),
                CategoryRule(
                    category=DomainCategory.GAMES,
                    action=CategoryAction.BLOCK,
                    schedule=soft_window,
                ),
            ],
        )

    async def _check_kids_preset_recommendations(
        self, zone_id: str | None
    ) -> list[str]:
        hints: list[str] = []

        try:
            from .manager import dns_filter_manager

            sources = await dns_filter_manager.list_sources()
            nrd_url_marker = (
                "raw.githubusercontent.com/xRuffKez/NRD/main/lists/14-day_phishing"
            )
            has_nrd = any(nrd_url_marker in (s.url or "") for s in sources)
            if not has_nrd:
                hints.append(
                    "NRD source not configured. Add the xRuffKez/NRD 14-day "
                    "phishing list under DNS Filter → Sources to enable "
                    "automatic blocking of newly-registered domains."
                )
        except Exception as e:
            _audit_silent_logger.warning(f"kids preset recommendation check (NRD): {e}")

        return hints

    async def create_policy_from_kids_preset(
        self,
        zone_id: str | None = None,
        policy_name: str | None = None,
        created_by: str | None = None,
        role: str | None = None,
    ) -> tuple[DomainFilterPolicy, list[str]]:
        from ...infrastructure.logging.audit_logger import audit_logger

        template = self._build_kids_preset_template()
        policy = DomainFilterPolicy(
            name=policy_name or "Family-Safe (Kids)",
            description=template.description,
            priority=template.priority,
            category_rules=[r.model_copy() for r in template.category_rules],
            custom_whitelist=list(template.custom_whitelist),
            custom_blacklist=list(template.custom_blacklist),
            is_template=False,
            safe_search=template.safe_search,
            content_blocking=(
                template.content_blocking.model_copy(deep=True)
                if template.content_blocking is not None
                else None
            ),
            allow_device_override=template.allow_device_override,
            allow_user_override=template.allow_user_override,
            override_direction=template.override_direction,
            created_by=created_by,
        )
        await self._save_policy(policy)

        if zone_id is not None:
            try:
                request = PolicyAssignmentCreate(
                    policy_id=policy.policy_id,
                    scope=PolicyAssignmentScope.ZONE,
                    zone_id=zone_id,
                )
                await self.assign_policy(request, created_by=created_by)
            except Exception as e:
                _audit_silent_logger.warning(
                    f"kids preset zone assignment for '{zone_id}' failed: {e}"
                )

        if role is not None:
            try:
                request = PolicyAssignmentCreate(
                    policy_id=policy.policy_id,
                    scope=PolicyAssignmentScope.ROLE,
                    role=role,
                )
                await self.assign_policy(request, created_by=created_by)
            except Exception as e:
                _audit_silent_logger.warning(
                    f"kids preset role assignment for '{role}' failed: {e}"
                )

        recommendations = await self._check_kids_preset_recommendations(zone_id)

        await audit_logger.log_security_event(
            event_type="dns_kids_preset_applied",
            username=created_by or "system",
            details={
                "policy_id": policy.policy_id,
                "policy_name": policy.name,
                "zone_id": zone_id,
                "missing_recommendations_count": len(recommendations),
            },
            severity="low",
        )

        get_module_logger(__name__).info(
            f"Kids preset policy created: {policy.name} "
            f"(zone={zone_id}, missing_recs={len(recommendations)})"
        )
        return (policy, recommendations)

    async def create_policy_from_template(
        self,
        template_id: str,
        name: str | None = None,
        description: str | None = None,
        created_by: str | None = None,
    ) -> DomainFilterPolicy:
        template = await self.get_policy(template_id)
        if not template:
            raise NotFoundError(f"Template not found: {template_id}")

        if not template.is_template:
            raise ValidationError(f"Policy {template_id} is not a template")

        policy = DomainFilterPolicy(
            name=name or template.name,
            description=description or template.description,
            priority=template.priority,
            category_rules=template.category_rules.copy(),
            custom_whitelist=template.custom_whitelist.copy(),
            custom_blacklist=template.custom_blacklist.copy(),
            is_template=False,
            safe_search=template.safe_search,
            allow_device_override=template.allow_device_override,
            allow_user_override=template.allow_user_override,
            override_direction=template.override_direction,
            created_by=created_by,
        )

        await self._save_policy(policy)

        get_module_logger(__name__).info(
            f"Created policy '{policy.name}' from template '{template.name}'"
        )
        return policy

    async def _save_policy(self, policy: DomainFilterPolicy) -> None:
        await save_model(DatabaseKeys.dns_policy_key(policy.policy_id), policy)

    async def get_policy(self, policy_id: str) -> DomainFilterPolicy | None:
        key = DatabaseKeys.dns_policy_key(policy_id)
        data = await db.get(key)
        if data:
            return DomainFilterPolicy(**data)
        return None

    async def list_policies(
        self,
        include_templates: bool = True,
        *,
        require_complete: bool = False,
        primary_only: bool = False,
    ) -> list[DomainFilterPolicy]:
        return await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_POLICIES,
            DomainFilterPolicy,
            filter_fn=(lambda p: include_templates or not p.is_template),
            sort_key=lambda p: (p.is_template, p.priority, p.name),
            log_label="policy",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
        )

    async def list_policy_templates(self) -> list[DomainFilterPolicy]:
        all_policies = await self.list_policies(include_templates=True)
        return [p for p in all_policies if p.is_template]

    async def update_policy(
        self, policy_id: str, updates: DomainFilterPolicyUpdate
    ) -> DomainFilterPolicy | None:
        async with self._policy_write_lock:
            policy = await self.get_policy(policy_id)
            if not policy:
                return None
            for key in updates.model_fields_set:
                setattr(policy, key, getattr(updates, key))
            policy.updated_at = datetime.now(UTC)
            await self._save_policy(policy)

        get_module_logger(__name__).info(f"Updated policy: {policy.name}")
        _browser_policy_dirty("policy_updated")
        return policy

    async def delete_policy(self, policy_id: str) -> bool:
        last_removed: PolicyAssignment | None = None
        try:
            async with self._policy_write_lock:
                policy = await self.get_policy(policy_id)
                if not policy:
                    return False
                assignments = await self.list_policy_assignments(
                    policy_id=policy_id, require_complete=True
                )
                for assignment in assignments:
                    deleted = await self._delete_assignment(assignment.assignment_id)
                    if deleted is not None:
                        last_removed = deleted
                await db.delete(DatabaseKeys.dns_policy_key(policy_id))
            get_module_logger(__name__).info(f"Deleted policy: {policy.name}")
            _browser_policy_dirty("policy_deleted")
        finally:
            if last_removed is not None:
                await self._reapply_deleted_assignment(last_removed)
        return True

    async def assign_policy(
        self, request: PolicyAssignmentCreate, created_by: str | None = None
    ) -> PolicyAssignment:
        if request.scope == PolicyAssignmentScope.ZONE and not request.zone_id:
            raise ValidationError("zone_id required for zone scope")
        if request.scope == PolicyAssignmentScope.DEVICE and not request.device_uuid:
            raise ValidationError("device_uuid required for device scope")
        if request.scope == PolicyAssignmentScope.USER and not request.username:
            raise ValidationError("username required for user scope")
        if request.scope == PolicyAssignmentScope.ROLE and not request.role:
            raise ValidationError("role required for role scope")

        async with self._policy_write_lock:
            await self._validate_assignment_policy(request)
            assignment, action = await self._write_policy_assignment(
                request, created_by
            )
        await self._reapply_after_assignment_change(
            action=action,
            assignment_id=assignment.assignment_id,
            scope=assignment.scope,
            policy_id=assignment.policy_id,
        )
        return assignment

    async def _validate_assignment_policy(
        self, request: PolicyAssignmentCreate
    ) -> None:
        digest = request._expected_policy_digest
        if digest is not None:
            key = DatabaseKeys.dns_policy_key(request.policy_id)
            try:
                async with asyncio.timeout(1.5):
                    (row,) = await db.mget_primary([key])
            except (StorageError, TimeoutError) as exc:
                raise HTTPConflictError(
                    detail=_("DNS policy could not be verified. Repeat the request.")
                ) from exc
            if (
                not isinstance(row, dict)
                or row.get("policy_id") != request.policy_id
                or row.get("is_template") is True
                or dns_policy_definition_digest(row) != digest
            ):
                raise HTTPConflictError(
                    detail=_("DNS policy changed. Repeat the request.")
                )
            return
        policy = await self.get_policy(request.policy_id)
        if not policy:
            raise NotFoundError(f"Policy not found: {request.policy_id}")
        if policy.is_template:
            raise ValidationError(
                _("Create a policy from this template before assigning it.")
            )

    async def _write_policy_assignment(
        self, request: PolicyAssignmentCreate, created_by: str | None
    ) -> tuple[PolicyAssignment, str]:
        if request._expected_revision is not None:
            field = _SCOPE_TARGET_FIELD[request.scope]
            matches = await self.read_target_assignments(
                request.scope, getattr(request, field)
            )
            existing = matches[0] if matches else None
            revision = existing.model_dump_json() if existing is not None else ""
            if len(matches) > 1 or revision != request._expected_revision:
                raise HTTPConflictError(
                    detail=_("DNS policy assignment changed. Repeat the request.")
                )
        else:
            existing = await self._find_assignment_for_target(
                request.scope,
                request.zone_id,
                request.device_uuid,
                request.username,
                role=request.role,
            )
        if existing:
            existing.policy_id = request.policy_id
            provided = request.model_fields_set
            if "excluded_device_uuids" in provided:
                existing.excluded_device_uuids = list(request.excluded_device_uuids)
            if "excluded_usernames" in provided:
                existing.excluded_usernames = list(request.excluded_usernames)
            if "allow_device_override" in provided:
                existing.allow_device_override = request.allow_device_override
            if "allow_user_override" in provided:
                existing.allow_user_override = request.allow_user_override
            if "override_direction" in provided:
                existing.override_direction = request.override_direction
            if request._restored_enabled is not None:
                existing.enabled = request._restored_enabled
            existing.updated_at = datetime.now(UTC)
            await self._save_assignment(existing)

            get_module_logger(__name__).info(
                f"Updated policy assignment for {request.scope.value}"
            )
            return existing, "update"

        assignment = PolicyAssignment(
            policy_id=request.policy_id,
            scope=request.scope,
            zone_id=request.zone_id,
            device_uuid=request.device_uuid,
            username=request.username,
            role=request.role,
            excluded_device_uuids=request.excluded_device_uuids,
            excluded_usernames=request.excluded_usernames,
            allow_device_override=request.allow_device_override,
            allow_user_override=request.allow_user_override,
            override_direction=request.override_direction,
            enabled=(
                request._restored_enabled
                if request._restored_enabled is not None
                else True
            ),
            created_by=created_by,
        )

        await self._save_assignment(assignment)

        get_module_logger(__name__).info(
            f"Created policy assignment: {assignment.scope.value}"
        )
        return assignment, "create"

    async def read_target_assignments(
        self, scope: PolicyAssignmentScope, target: str
    ) -> list[PolicyAssignment]:
        field = _SCOPE_TARGET_FIELD[scope]
        if scope is PolicyAssignmentScope.DEVICE:
            target = normalize_device_key(target) or target
        assignments = await self.list_policy_assignments(
            scope=scope,
            require_complete=True,
            primary_only=not (IS_DEVELOPMENT or IS_WINDOWS),
        )
        return [
            assignment
            for assignment in assignments
            if getattr(assignment, field) == target
        ]

    async def _reapply_after_assignment_change(
        self,
        action: str,
        assignment_id: str,
        scope: PolicyAssignmentScope,
        policy_id: str,
    ) -> None:
        from ...core.exceptions import HTTPServiceUnavailableError
        from ...infrastructure.logging.audit_logger import audit_logger

        _browser_policy_dirty("dns_policy_assignment_changed")
        success, msg = await self._trigger_reapply()
        if success:
            return

        get_module_logger(__name__).error(
            "Policy assignment %s (%s, scope=%s) persisted but Unbound "
            "re-apply failed: %s",
            assignment_id,
            action,
            scope.value,
            msg,
        )
        try:
            await audit_logger.log_security_event(
                event_type="dns_policy_apply_failed",
                username="system",
                details={
                    "assignment_id": assignment_id,
                    "action": action,
                    "scope": scope.value,
                    "policy_id": policy_id,
                    "reason": msg,
                    "stage": "post-assignment-change",
                },
                severity="high",
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (DNS-FILT-CRIT-02 audit best-effort)",
                exc_info=_audit_exc,
            )
        raise HTTPServiceUnavailableError(
            detail=(
                f"Policy assignment was saved but the resolver could not "
                f"reload its configuration: {msg}. The change will be "
                f"reapplied on the next successful re-apply (next CRUD or "
                f"scheduled tick)."
            )
        )

    async def _save_assignment(self, assignment: PolicyAssignment) -> None:
        await save_model(
            DatabaseKeys.dns_policy_assignment_key(assignment.assignment_id),
            assignment,
        )

    async def _find_assignment_for_target(
        self,
        scope: PolicyAssignmentScope,
        zone_id: str | None,
        device_uuid: str | None,
        username: str | None,
        role: str | None = None,
        *,
        assignments: list[PolicyAssignment] | None = None,
    ) -> PolicyAssignment | None:
        if assignments is None:
            assignments = await self.list_policy_assignments()

        for assignment in assignments:
            if assignment.scope != scope:
                continue
            if scope == PolicyAssignmentScope.ZONE and assignment.zone_id == zone_id:
                return assignment
            if (
                scope == PolicyAssignmentScope.DEVICE
                and assignment.device_uuid == device_uuid
            ):
                return assignment
            if scope == PolicyAssignmentScope.USER and assignment.username == username:
                return assignment
            if scope == PolicyAssignmentScope.ROLE and assignment.role == role:
                return assignment
            if scope == PolicyAssignmentScope.ALL:
                return assignment

        return None

    async def get_policy_assignment(
        self, assignment_id: str
    ) -> PolicyAssignment | None:
        key = DatabaseKeys.dns_policy_assignment_key(assignment_id)
        data = await db.get(key)
        if data:
            return PolicyAssignment(**data)
        return None

    async def list_policy_assignments(
        self,
        policy_id: str | None = None,
        scope: PolicyAssignmentScope | None = None,
        *,
        require_complete: bool = False,
        primary_only: bool = False,
    ) -> list[PolicyAssignment]:

        def _matches(a: PolicyAssignment) -> bool:
            if policy_id and a.policy_id != policy_id:
                return False
            if scope and a.scope != scope:
                return False
            return True

        return await scan_and_load(
            DatabaseKeys.Patterns.ALL_DNS_POLICY_ASSIGNMENTS,
            PolicyAssignment,
            filter_fn=_matches,
            log_label="policy assignment",
            require_complete=require_complete or primary_only,
            primary_only=primary_only,
        )

    async def delete_policy_assignment(
        self, assignment_id: str, *, expected_revision: str | None = None
    ) -> bool:
        async with self._policy_write_lock:
            assignment = await self._delete_assignment(assignment_id, expected_revision)
        if assignment is None:
            return False
        await self._reapply_deleted_assignment(assignment)
        return True

    async def _delete_assignment(
        self, assignment_id: str, expected_revision: str | None = None
    ) -> PolicyAssignment | None:
        key = DatabaseKeys.dns_policy_assignment_key(assignment_id)
        (row,) = await db.mget_confirmed_records([key])
        assignment = PolicyAssignment.model_validate(row) if row is not None else None
        if expected_revision is not None and (
            assignment is None or assignment.model_dump_json() != expected_revision
        ):
            raise HTTPConflictError(
                detail=_("DNS policy assignment changed. Repeat the request.")
            )
        if assignment is None:
            return None
        await db.delete(key)
        (remaining,) = await db.mget_confirmed_records([key])
        if remaining is not None:
            raise StorageError("DNS policy assignment deletion was not confirmed")
        get_module_logger(__name__).info(
            f"Deleted policy assignment: {assignment.scope.value}"
        )
        return assignment

    async def _reapply_deleted_assignment(self, assignment: PolicyAssignment) -> None:
        await self._reapply_after_assignment_change(
            action="delete",
            assignment_id=assignment.assignment_id,
            scope=assignment.scope,
            policy_id=assignment.policy_id,
        )

    async def resolve_effective_policy(
        self,
        zone_id: str | None = None,
        device_uuid: str | None = None,
        username: str | None = None,
        roles: list[str] | None = None,
        *,
        require_complete: bool = False,
        device_alias: str | None = None,
    ) -> EffectivePolicy:
        if roles is None and username:
            roles = (
                await self._policy_roles_of(username, require_complete=True)
                if require_complete
                else await self._policy_roles_of(username)
            )
        assignments = (
            await self.list_policy_assignments(require_complete=True)
            if require_complete
            else None
        )

        async def find_assignment(*args, **kwargs):
            if assignments is not None:
                kwargs["assignments"] = assignments
            return await self._find_assignment_for_target(*args, **kwargs)

        async def assigned_policy(policy_id: str) -> DomainFilterPolicy | None:
            if require_complete:
                key = DatabaseKeys.dns_policy_key(policy_id)
                (record,) = await db.mget_confirmed_records([key])
                if record is None:
                    raise ValueError("Assigned DNS policy unavailable")
                return DomainFilterPolicy.model_validate(record)
            return await self.get_policy(policy_id)

        def exempts(assignment: PolicyAssignment, owner: str | None) -> bool:
            return assignment.exempts(device_uuid, owner) or (
                device_alias is not None and assignment.exempts(device_alias, owner)
            )

        roles = list(roles or [])
        effective = EffectivePolicy(
            zone_id=zone_id,
            device_uuid=device_uuid,
            username=username,
            roles=roles,
        )

        zone_assignment = None
        zone_policy = None
        if zone_id:
            zone_assignment = await find_assignment(
                PolicyAssignmentScope.ZONE, zone_id, None, None
            )
            if zone_assignment and exempts(zone_assignment, username):
                effective.exempted_from.append(zone_assignment.policy_id)
                await self._note_policy_name(effective, zone_assignment.policy_id)
                zone_assignment = None
            if zone_assignment and zone_assignment.enabled:
                zone_policy = await assigned_policy(zone_assignment.policy_id)

        if zone_policy:
            await self._apply_policy_to_effective(
                effective, zone_policy, PolicyAssignmentScope.ZONE
            )

        from .unbound_config_generator import assignment_locks

        person_locked, device_locked = (
            assignment_locks(zone_assignment) if zone_assignment else (False, False)
        )
        zone_direction = (
            zone_assignment.override_direction
            if zone_assignment
            else OverrideDirection.BOTH
        )

        def _direction(locked: bool) -> OverrideDirection:
            return OverrideDirection.RESTRICTIVE_ONLY if locked else zone_direction

        if device_uuid:
            device_assignment = await find_assignment(
                PolicyAssignmentScope.DEVICE, None, device_uuid, None
            )
            if device_alias and device_alias != device_uuid:
                alias_assignment = await find_assignment(
                    PolicyAssignmentScope.DEVICE, None, device_alias, None
                )
                if alias_assignment and alias_assignment.enabled:
                    if (
                        device_assignment
                        and device_assignment.enabled
                        and device_assignment.policy_id != alias_assignment.policy_id
                    ):
                        raise ValueError("Multiple DNS assignments for one device")
                    device_assignment = alias_assignment
            if device_assignment and device_assignment.enabled:
                device_policy = await assigned_policy(device_assignment.policy_id)
                if device_policy:
                    await self._merge_policy_to_effective(
                        effective,
                        device_policy,
                        PolicyAssignmentScope.DEVICE,
                        _direction(device_locked),
                        allow_whitelist=not device_locked,
                    )

        for role in roles:
            role_assignment = await find_assignment(
                PolicyAssignmentScope.ROLE, None, None, None, role=role
            )
            if role_assignment and exempts(role_assignment, username):
                effective.exempted_from.append(role_assignment.policy_id)
                await self._note_policy_name(effective, role_assignment.policy_id)
                continue
            if role_assignment and role_assignment.enabled:
                role_policy = await assigned_policy(role_assignment.policy_id)
                if role_policy:
                    await self._merge_policy_to_effective(
                        effective,
                        role_policy,
                        PolicyAssignmentScope.ROLE,
                        _direction(person_locked),
                        allow_whitelist=not person_locked,
                    )

        if username:
            user_assignment = await find_assignment(
                PolicyAssignmentScope.USER, None, None, username
            )
            if user_assignment and exempts(user_assignment, None):
                effective.exempted_from.append(user_assignment.policy_id)
                await self._note_policy_name(effective, user_assignment.policy_id)
                user_assignment = None
            if user_assignment and user_assignment.enabled:
                user_policy = await assigned_policy(user_assignment.policy_id)
                if user_policy:
                    await self._merge_policy_to_effective(
                        effective,
                        user_policy,
                        PolicyAssignmentScope.USER,
                        _direction(person_locked),
                        allow_whitelist=not person_locked,
                    )

        all_assignment = await find_assignment(
            PolicyAssignmentScope.ALL, None, None, None
        )
        if all_assignment and exempts(all_assignment, username):
            effective.exempted_from.append(all_assignment.policy_id)
            await self._note_policy_name(effective, all_assignment.policy_id)
        elif all_assignment and all_assignment.enabled:
            all_policy = await assigned_policy(all_assignment.policy_id)
            for rule in all_policy.category_rules if all_policy else []:
                if rule.action != CategoryAction.BLOCK:
                    continue
                current = effective.category_rules.get(rule.category.value)
                if current and current.action == CategoryAction.BLOCK:
                    continue
                effective.category_rules[rule.category.value] = EffectiveCategoryRule(
                    category=rule.category,
                    action=CategoryAction.BLOCK,
                    source_policy_id=all_assignment.policy_id,
                    source_scope=PolicyAssignmentScope.ALL,
                    schedule=getattr(rule, "schedule", None),
                )

        security_categories = [
            DomainCategory.MALWARE,
            DomainCategory.PHISHING,
            DomainCategory.RANSOMWARE,
        ]
        for cat in security_categories:
            if cat.value not in effective.category_rules:
                effective.category_rules[cat.value] = EffectiveCategoryRule(
                    category=cat,
                    action=CategoryAction.BLOCK,
                    source_policy_id="system",
                    source_scope=PolicyAssignmentScope.ZONE,
                )

        return effective

    @staticmethod
    async def _policy_roles_of(
        username: str, *, require_complete: bool = False
    ) -> list[str]:
        try:
            from ...auth.roles.store import normalise_slugs

            if require_complete:
                (user_uuid,) = await db.mget_confirmed_records(
                    [DatabaseKeys.username_index_key(username)]
                )
                if not isinstance(user_uuid, str) or not user_uuid:
                    raise ValueError("DNS owner index unavailable")
                (row,) = await db.mget_confirmed_records(
                    [DatabaseKeys.user_key_by_uuid(user_uuid)]
                )
                if not isinstance(row, dict):
                    raise ValueError("DNS owner record unavailable")
            else:
                row = await db.get_user_by_username(username)
        except Exception as _exc:
            if require_complete:
                raise
            get_module_logger(__name__).debug(
                "policy roles lookup failed for %s: %s", username, _exc
            )
            return []
        if not row:
            return []
        return normalise_slugs(row.get("policy_roles") or [])

    async def _note_policy_name(
        self, effective: EffectivePolicy, policy_id: str
    ) -> None:
        try:
            policy = await self.get_policy(policy_id)
        except Exception:
            policy = None
        if policy:
            effective.policy_names[policy_id] = policy.name

    async def _apply_policy_to_effective(
        self,
        effective: EffectivePolicy,
        policy: DomainFilterPolicy,
        scope: PolicyAssignmentScope,
    ) -> None:
        effective.policies_applied.append(policy.policy_id)
        effective.policy_names[policy.policy_id] = policy.name

        for rule in policy.category_rules:
            if rule.action != CategoryAction.INHERIT:
                effective.category_rules[rule.category.value] = EffectiveCategoryRule(
                    category=rule.category,
                    action=rule.action,
                    source_policy_id=policy.policy_id,
                    source_scope=scope,
                    schedule=rule.schedule,
                )

        effective.whitelist_domains.extend(policy.custom_whitelist)
        effective.blacklist_domains.extend(policy.custom_blacklist)

    async def _merge_policy_to_effective(
        self,
        effective: EffectivePolicy,
        policy: DomainFilterPolicy,
        scope: PolicyAssignmentScope,
        override_direction: OverrideDirection,
        allow_whitelist: bool = True,
    ) -> None:
        effective.policies_applied.append(policy.policy_id)
        effective.policy_names[policy.policy_id] = policy.name

        for rule in policy.category_rules:
            if rule.action == CategoryAction.INHERIT:
                continue

            cat_key = rule.category.value
            existing = effective.category_rules.get(cat_key)

            allow_override = True
            if existing:
                if override_direction == OverrideDirection.RESTRICTIVE_ONLY:
                    allow_override = rule.action == CategoryAction.BLOCK
                elif override_direction == OverrideDirection.PERMISSIVE_ONLY:
                    allow_override = rule.action == CategoryAction.ALLOW

            if allow_override:
                effective.category_rules[cat_key] = EffectiveCategoryRule(
                    category=rule.category,
                    action=rule.action,
                    source_policy_id=policy.policy_id,
                    source_scope=scope,
                    schedule=rule.schedule,
                )

        for domain in policy.custom_whitelist if allow_whitelist else []:
            if domain not in effective.whitelist_domains:
                effective.whitelist_domains.append(domain)
        for domain in policy.custom_blacklist:
            if domain not in effective.blacklist_domains:
                effective.blacklist_domains.append(domain)

    async def get_category_statistics(
        self, *, primary_only: bool = False
    ) -> CategoryListStatistics:
        stats = CategoryListStatistics()

        by_category: dict[DomainCategory, list[CategorySource]] = {}
        sources = (
            await self.list_category_sources(primary_only=True)
            if primary_only
            else await self.list_category_sources()
        )
        for source in {source.source_id: source for source in sources}.values():
            by_category.setdefault(source.category, []).append(source)

        for category in DomainCategory:
            if category == DomainCategory.CUSTOM:
                continue

            sources = by_category.get(category, [])
            domain_count = sum(s.domain_count for s in sources if s.enabled)

            meta = DOMAIN_CATEGORY_METADATA.get(category, {})
            cat_stats = CategoryStatistics(
                category=category,
                id=category.value,
                name=meta.get("name") or category.value.replace("_", " ").title(),
                description=meta.get("description")
                or f"{category.value.replace('_', ' ').title()} domains",
                domain_count=domain_count,
                source_count=len(sources),
                enabled_sources=len([s for s in sources if s.enabled]),
            )

            for source in sources:
                if source.last_refresh:
                    if (
                        not cat_stats.last_refresh
                        or source.last_refresh > cat_stats.last_refresh
                    ):
                        cat_stats.last_refresh = source.last_refresh

            stats.categories.append(cat_stats)
            stats.total_domains += domain_count
            stats.total_sources += len(sources)

        return stats

    async def get_policy_statistics(
        self, *, primary_only: bool = False
    ) -> PolicyStatistics:
        async with asyncio.TaskGroup() as reads:
            policy_read = reads.create_task(
                self.list_policies(primary_only=primary_only)
            )
            assignment_read = reads.create_task(
                self.list_policy_assignments(primary_only=primary_only)
            )
        policies = {policy.policy_id: policy for policy in policy_read.result()}
        assignments = {
            assignment.assignment_id: assignment
            for assignment in assignment_read.result()
        }
        by_scope = Counter(assignment.scope for assignment in assignments.values())

        return PolicyStatistics(
            total_policies=len(policies),
            template_policies=sum(policy.is_template for policy in policies.values()),
            zone_assignments=by_scope[PolicyAssignmentScope.ZONE],
            device_assignments=by_scope[PolicyAssignmentScope.DEVICE],
            user_assignments=by_scope[PolicyAssignmentScope.USER],
            role_assignments=by_scope[PolicyAssignmentScope.ROLE],
            global_assignments=by_scope[PolicyAssignmentScope.ALL],
        )


category_manager = CategoryManager()


__all__ = [
    "CategoryManager",
    "category_manager",
]
