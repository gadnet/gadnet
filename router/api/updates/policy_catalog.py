from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from api.core.database import db
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

from . import keyset
from .manifest import UpdateClient, UpdateFetchError, UpdateVerificationError
from .models import (
    CatalogCategorySource,
    CatalogConditionalRule,
    CatalogPolicy,
    CatalogSource,
    PolicyCatalog,
)

logger = get_module_logger(__name__)

CACHE_KEY = "updates:policy_catalog"
INSTALLED_KEY = "updates:policy_catalog:installed"
_LOCAL_NAME_MAX = 100
_CATALOG_MIN_AGE_MINUTES = 30

_freshen_lock = asyncio.Lock()


class CatalogUnavailable(RuntimeError):

    def __init__(self, message: str, kind: str = "unreachable") -> None:
        super().__init__(message)
        self.kind = kind


@asynccontextmanager
async def _client() -> AsyncIterator[UpdateClient]:
    from api.core.config import get_config

    from .checker import _reconcile_keyset

    cfg = get_config().updates
    if not cfg.ENABLED:
        raise CatalogUnavailable(
            "Updates are disabled (UPDATE_ENABLED=false); the policy catalogue "
            "and GADNET lists are served by the update server.",
            kind="disabled",
        )
    async with UpdateClient(
        manifest_url=cfg.MANIFEST_URL,
        pubkey_path=cfg.PUBKEY_PATH,
        allow_private_mirror=cfg.ALLOW_PRIVATE_MIRROR,
        device_cert_path=cfg.DEVICE_CERT_PATH,
        device_key_path=cfg.DEVICE_KEY_PATH,
        verify_when=keyset.trustworthy_now(datetime.now(UTC), Path(cfg.PUBKEY_PATH)),
        max_keys=cfg.KEYSET_MAX_KEYS,
        keyset_filename=cfg.KEYSET_FILENAME,
    ) as client:
        client.set_trust_store(await _reconcile_keyset(client, cfg))
        yield client


async def refresh_catalog(*, triggered_by: str = "admin") -> PolicyCatalog:
    from api.core.config import get_config

    try:
        async with _client() as client:
            catalog = await client.fetch_policy_catalog(
                get_config().updates.POLICY_CATALOG_FILENAME
            )
            verified_by = client.verified_by
    except (UpdateFetchError, UpdateVerificationError) as exc:
        logger.warning("policy catalogue unavailable (%s): %s", triggered_by, exc)
        kind = (
            "unverified" if isinstance(exc, UpdateVerificationError) else "unreachable"
        )
        raise CatalogUnavailable(str(exc), kind=kind) from exc

    await accept_catalog(catalog, verified_by, triggered_by)
    return catalog


async def download_mirror(path: str, sha256: str) -> bytes:
    try:
        async with _client() as client:
            return await client.fetch_list_mirror(path, sha256)
    except CatalogUnavailable as exc:
        raise UpdateFetchError(str(exc)) from exc


async def category_snapshot(source: Any) -> bytes | None:
    if source.source_format.value != "ut1":
        return None
    await freshen_for_scheduled_refresh(max_age_minutes=source.refresh_hours * 60)
    catalog, _ = await cached_catalog()
    if catalog is None:
        return None

    def matching(catalog: PolicyCatalog) -> list[CatalogCategorySource]:
        return [
            listed
            for policy in catalog.policies
            for listed in policy.category_sources
            if listed.url == source.source_url
            and listed.category == source.category.value
            and listed.format == source.source_format.value
        ]

    entries = matching(catalog)
    if entries and all(listed.mirror is None for listed in entries):
        try:
            await refresh_catalog(triggered_by="category-snapshot-upgrade")
        except CatalogUnavailable:
            return None
        catalog, _ = await cached_catalog()
        if catalog is None:
            return None
        entries = matching(catalog)
    mirrors = {
        (listed.mirror.path, listed.mirror.sha256)
        for listed in entries
        if listed.mirror is not None
    }
    if not mirrors:
        return None
    if len(mirrors) != 1:
        raise ValueError("Conflicting category snapshots in signed catalogue")
    path, digest = mirrors.pop()
    return await download_mirror(path, digest)


async def store_catalog(
    catalog: PolicyCatalog, verified_by: Any, triggered_by: str
) -> bool:
    current, _ = await cached_catalog()
    if current is not None and catalog.sequence < current.sequence:
        logger.warning(
            "policy catalogue sequence %d is older than the cached %d (%s); "
            "keeping the cached one",
            catalog.sequence,
            current.sequence,
            triggered_by,
        )
        return False
    await db.set(
        CACHE_KEY,
        {
            "catalog": catalog.model_dump(mode="json", by_alias=True),
            "fetched_at": datetime.now(UTC).isoformat(),
            "verified_by": getattr(verified_by, "id", None),
            "triggered_by": triggered_by,
        },
    )
    logger.info(
        "policy catalogue refreshed (%s): sequence %d, %d sources, %d policies",
        triggered_by,
        catalog.sequence,
        len(catalog.sources),
        len(catalog.policies),
    )
    return True


async def accept_catalog(
    catalog: PolicyCatalog, verified_by: Any, triggered_by: str
) -> list[str]:
    if not await store_catalog(catalog, verified_by, triggered_by):
        return []
    moved = await reconcile_installed(catalog)
    try:
        await reconcile_conditional_rules(catalog)
    except Exception as exc:
        logger.warning("catalogue conditional rule update failed: %s", exc)
    if moved:
        from api.network.dns_filter.enforcement_control import request_source_refreshes

        await request_source_refreshes(moved)
    return moved


async def reconcile_installed(catalog: PolicyCatalog) -> list[str]:
    from api.network.dns_filter.manager import dns_filter_manager

    entries = {e.id: e for e in catalog.sources}
    moved: list[str] = []
    for catalog_id, hit in (await installed_map()).items():
        if hit.get("kind") != "source":
            continue
        source = await dns_filter_manager.get_source(hit["local_id"])
        if source is None:
            continue
        if (source.catalog_sequence or 0) > catalog.sequence:
            continue
        entry = entries.get(catalog_id)
        if entry is None:
            if not source.catalog_withdrawn:
                source.catalog_withdrawn = True
                await dns_filter_manager._save_source(source)
                logger.info("catalogue source %s was withdrawn", catalog_id)
            continue
        if entry.mirror is not None:
            path, pin = entry.mirror.path, entry.mirror.sha256
        else:
            path, pin = None, entry.sha256
        changed = (source.mirror_path, source.expected_sha256) != (path, pin)
        source.origin = entry.origin
        source.mirror_path = path
        source.expected_sha256 = pin
        source.catalog_sequence = catalog.sequence
        source.catalog_withdrawn = False
        source.updated_at = datetime.now(UTC)
        await dns_filter_manager._save_source(source)
        if source.enabled and (changed or source.status == "error"):
            moved.append(source.source_id)
    return moved


def _rule_ports(entry: CatalogConditionalRule) -> tuple[list[str], list[str]]:
    from api.detection.fraud_analyzer import FraudAnalyzer

    return FraudAnalyzer._remote_desktop_ports(entry.block_remote_desktop_ports)


async def reconcile_conditional_rules(catalog: PolicyCatalog) -> list[str]:
    from api.network.dns_filter.conditional_manager import (
        conditional_block_manager as conditional_manager,
    )
    from api.network.dns_filter.models import ConditionalRuleUpdate

    entries = {e.id: e for e in catalog.conditional_rules}
    updated: list[str] = []
    for catalog_id, hit in (await installed_map()).items():
        entry = entries.get(catalog_id)
        if hit.get("kind") != "conditional" or entry is None:
            continue
        rule = await conditional_manager.get_rule(hit["local_id"])
        if rule is None:
            continue
        tcp, udp = _rule_ports(entry)
        if (
            set(rule.trigger_domains) == set(entry.trigger_domains)
            and set(rule.blocked_domains) == set(entry.blocked_domains)
            and (rule.blocked_ports_tcp, rule.blocked_ports_udp) == (tcp, udp)
        ):
            continue
        await conditional_manager.update_rule(
            rule.rule_id,
            ConditionalRuleUpdate(
                trigger_domains=list(entry.trigger_domains),
                blocked_domains=list(entry.blocked_domains),
                blocked_ports_tcp=tcp,
                blocked_ports_udp=udp,
            ),
        )
        updated.append(rule.rule_id)
        logger.info(
            "catalogue rule %s updated to sequence %d", catalog_id, catalog.sequence
        )
    return updated


async def freshen_for_scheduled_refresh(*, max_age_minutes: int) -> None:
    limit = max(_CATALOG_MIN_AGE_MINUTES, max_age_minutes // 2)
    async with _freshen_lock:
        _, meta = await cached_catalog()
        fetched = meta.get("fetched_at")
        if fetched:
            try:
                age = datetime.now(UTC) - datetime.fromisoformat(fetched)
                if age.total_seconds() < limit * 60:
                    return
            except ValueError:
                pass
        try:
            await refresh_catalog(triggered_by="schedule")
        except CatalogUnavailable as exc:
            logger.info("catalogue not refreshed before list refresh: %s", exc)


async def cached_catalog() -> tuple[PolicyCatalog | None, dict[str, Any]]:
    raw = await db.get(CACHE_KEY)
    if not raw or not isinstance(raw, dict) or "catalog" not in raw:
        return None, {}
    try:
        return PolicyCatalog.model_validate(raw["catalog"]), {
            k: raw.get(k) for k in ("fetched_at", "verified_by", "triggered_by")
        }
    except Exception as exc:
        logger.warning("cached policy catalogue does not parse: %s", exc)
        return None, {}


async def installed_map() -> dict[str, dict[str, str]]:
    raw = await db.get(INSTALLED_KEY)
    return raw if isinstance(raw, dict) else {}


async def _remember(catalog_id: str, kind: str, local_id: str, **extra: str) -> None:
    current = await installed_map()
    current[catalog_id] = {"kind": kind, "local_id": local_id, **extra}
    await db.set(INSTALLED_KEY, current)
    schedule_lbu_commit_debounced("policy catalogue subscription")


async def forget(catalog_id: str) -> None:
    current = await installed_map()
    if current.pop(catalog_id, None) is not None:
        await db.set(INSTALLED_KEY, current)
        schedule_lbu_commit_debounced("policy catalogue subscription")


async def install_source(
    entry: CatalogSource,
    *,
    installed_by: str,
    refresh_interval_minutes: int | None = None,
    catalog_sequence: int = 0,
) -> str:
    from api.network.dns_filter.manager import dns_filter_manager
    from api.network.dns_filter.models import (
        DNSListSourceCreate,
        ListFormat,
        ListType,
        SourceCategory,
    )

    if entry.entry_type != "domain":
        return await _install_entry_list(entry, installed_by=installed_by)

    existing = (await installed_map()).get(entry.id)
    if existing and existing.get("kind") == "source":
        if await dns_filter_manager.get_source(existing["local_id"]):
            return existing["local_id"]

    mirror = entry.mirror
    request = DNSListSourceCreate(
        name=entry.name[:_LOCAL_NAME_MAX],
        url=entry.url,
        description=entry.description or None,
        format=ListFormat(entry.format),
        list_type=ListType(entry.list_type),
        category=SourceCategory(entry.category),
        refresh_interval_minutes=refresh_interval_minutes
        or entry.refresh_interval_minutes,
        enabled=True,
        expected_sha256=mirror.sha256 if mirror else entry.sha256,
        catalog_id=entry.id,
        origin=entry.origin,
        mirror_path=mirror.path if mirror else None,
        catalog_sequence=catalog_sequence,
    )
    source = await dns_filter_manager.create_source(request)
    await _remember(entry.id, "source", source.source_id)
    logger.info(
        "catalogue source %s (%s) installed as %s by %s",
        entry.id,
        entry.origin,
        source.source_id,
        installed_by,
    )
    return source.source_id


async def _install_entry_list(entry: CatalogSource, *, installed_by: str) -> str:
    from api.network.dns_filter.entry_types import ENTRY_TYPES
    from api.network.dns_filter.manager import dns_filter_manager
    from api.network.dns_filter.models import CustomDomainListCreate, ListType

    if entry.entry_type not in ENTRY_TYPES:
        raise ValueError(
            f"catalogue entry {entry.id}: entry type {entry.entry_type!r} "
            "is not supported by this image"
        )
    if entry.mirror is None:
        raise ValueError(
            f"catalogue entry {entry.id}: a {entry.entry_type} feed is only "
            "installed from a GADNET-signed mirror"
        )

    existing = (await installed_map()).get(entry.id)
    if existing and existing.get("kind") == "list":
        if await dns_filter_manager.get_custom_list(existing["local_id"]):
            return existing["local_id"]

    body = await download_mirror(entry.mirror.path, entry.mirror.sha256)
    lines = [
        line.strip()
        for line in body.decode("utf-8", errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    created = await dns_filter_manager.create_custom_list(
        CustomDomainListCreate(
            name=entry.name[:_LOCAL_NAME_MAX],
            description=entry.description or None,
            list_type=ListType(entry.list_type),
            entry_type=entry.entry_type,
            domains=lines,
        ),
        created_by=installed_by,
    )
    await _remember(entry.id, "list", created.list_id)
    logger.info(
        "catalogue %s feed %s installed as named list %s by %s "
        "(%d entries, %d refused)",
        entry.entry_type,
        entry.id,
        created.list_id,
        installed_by,
        created.domain_count,
        len(created.rejected_domains),
    )
    return created.list_id


async def install_policy(entry: CatalogPolicy, *, installed_by: str) -> str:
    from api.network.dns_filter.category_manager import category_manager
    from api.network.dns_filter.models import (
        CategoryAction,
        CategoryRule,
        DomainCategory,
        DomainFilterPolicyCreate,
    )

    existing = (await installed_map()).get(entry.id)
    if existing and existing.get("kind") == "policy":
        if await category_manager.get_policy(existing["local_id"]):
            return existing["local_id"]

    rules: list[CategoryRule] = []
    for rule in entry.category_rules:
        try:
            rules.append(
                CategoryRule(
                    category=DomainCategory(rule.category),
                    action=CategoryAction(rule.action),
                )
            )
        except ValueError:
            logger.warning(
                "catalogue policy %s: skipping unsupported category/action %s/%s",
                entry.id,
                rule.category,
                rule.action,
            )
    request = DomainFilterPolicyCreate(
        name=entry.name[:_LOCAL_NAME_MAX],
        description=entry.description or None,
        priority=entry.priority,
        category_rules=rules,
        custom_blacklist=list(entry.custom_blacklist),
        custom_whitelist=list(entry.custom_whitelist),
        is_template=False,
        safe_search=entry.safe_search,
    )
    policy = await category_manager.create_policy(request, created_by=installed_by)
    owned = await _install_category_sources(entry)
    await _remember(
        entry.id, "policy", policy.policy_id, category_sources=",".join(owned)
    )
    logger.info(
        "catalogue policy %s installed as %s by %s",
        entry.id,
        policy.policy_id,
        installed_by,
    )
    return policy.policy_id


async def _install_category_sources(entry: CatalogPolicy) -> list[str]:
    from api.network.dns_filter.category_manager import category_manager
    from api.network.dns_filter.models import (
        CategorySourceCreate,
        CategorySourceFormat,
        DomainCategory,
    )

    owned: list[str] = []
    for listed in entry.category_sources:
        try:
            category = DomainCategory(listed.category)
            source_format = CategorySourceFormat(listed.format)
        except ValueError:
            logger.warning(
                "catalogue policy %s: skipping list %s for unsupported "
                "category/format %s/%s",
                entry.id,
                listed.name,
                listed.category,
                listed.format,
            )
            continue
        present = await category_manager.list_category_sources(category=category)
        if any(s.source_url == listed.url for s in present):
            continue
        source = await category_manager.create_category_source(
            CategorySourceCreate(
                category=category,
                name=listed.name[:_LOCAL_NAME_MAX],
                source_url=listed.url,
                source_format=source_format,
            )
        )
        owned.append(source.source_id)
    return owned


async def install_conditional(
    entry: CatalogConditionalRule, *, installed_by: str
) -> str:
    from api.network.dns_filter.conditional_manager import (
        conditional_block_manager as conditional_manager,
    )
    from api.network.dns_filter.models import ConditionalRuleCreate

    existing = (await installed_map()).get(entry.id)
    if existing and existing.get("kind") == "conditional":
        if await conditional_manager.get_rule(existing["local_id"]):
            return existing["local_id"]
    tcp, udp = _rule_ports(entry)
    rule = await conditional_manager.create_rule(
        ConditionalRuleCreate(
            name=entry.name[:_LOCAL_NAME_MAX],
            description=entry.description or None,
            trigger_domains=list(entry.trigger_domains),
            blocked_domains=list(entry.blocked_domains),
            blocked_ports_tcp=tcp,
            blocked_ports_udp=udp,
            timeout_minutes=entry.timeout_minutes,
            enabled=True,
        )
    )
    await _remember(entry.id, "conditional", rule.rule_id)
    logger.info(
        "catalogue conditional rule %s installed as %s by %s",
        entry.id,
        rule.rule_id,
        installed_by,
    )
    return rule.rule_id


async def uninstall(catalog_id: str, *, removed_by: str) -> bool:
    hit = (await installed_map()).get(catalog_id)
    if not hit:
        return False
    if hit.get("kind") == "source":
        from api.network.dns_filter.manager import dns_filter_manager

        await dns_filter_manager.delete_source(hit["local_id"])
    elif hit.get("kind") == "policy":
        from api.network.dns_filter.category_manager import category_manager

        await category_manager.delete_policy(hit["local_id"])
        for source_id in filter(None, hit.get("category_sources", "").split(",")):
            await category_manager.delete_category_source(source_id)
    elif hit.get("kind") == "conditional":
        from api.network.dns_filter.conditional_manager import (
            conditional_block_manager as conditional_manager,
        )

        await conditional_manager.delete_rule(hit["local_id"])
    elif hit.get("kind") == "list":
        from api.network.dns_filter.manager import dns_filter_manager

        await dns_filter_manager.delete_custom_list(hit["local_id"])
    await forget(catalog_id)
    logger.info("catalogue entry %s uninstalled by %s", catalog_id, removed_by)
    return True


async def catalog_view() -> dict[str, Any]:
    from api.network.dns_filter.category_manager import category_manager
    from api.network.dns_filter.manager import dns_filter_manager

    catalog, meta = await cached_catalog()
    installed = await installed_map()

    async def _source_rows(entries: list[CatalogSource]) -> list[dict[str, Any]]:
        out = []
        for e in entries:
            row = e.model_dump(mode="json")
            hit = installed.get(e.id)
            local = (
                await dns_filter_manager.get_source(hit["local_id"])
                if hit and hit.get("kind") == "source"
                else None
            )
            row["installed"] = local is not None
            row["local_id"] = local.source_id if local else None
            row["local"] = (
                {
                    "enabled": local.enabled,
                    "status": local.status.value,
                    "refresh_interval_minutes": local.refresh_interval_minutes,
                    "last_refresh": (
                        local.last_refresh.isoformat() if local.last_refresh else None
                    ),
                    "last_error": local.last_error,
                    "last_error_code": local.last_error_code,
                    "domain_count": local.domain_count,
                    "current": bool(
                        local.content_sha256
                        and local.content_sha256 == local.expected_sha256
                    ),
                }
                if local
                else None
            )
            out.append(row)
        return out

    async def _policy_rows(entries: list[CatalogPolicy]) -> list[dict[str, Any]]:
        out = []
        for e in entries:
            row = e.model_dump(mode="json")
            hit = installed.get(e.id)
            local = (
                await category_manager.get_policy(hit["local_id"])
                if hit and hit.get("kind") == "policy"
                else None
            )
            row["installed"] = local is not None
            row["local_id"] = local.policy_id if local else None
            out.append(row)
        return out

    async def _conditional_rows(
        entries: list[CatalogConditionalRule],
    ) -> list[dict[str, Any]]:
        from api.network.dns_filter.conditional_manager import (
            conditional_block_manager as conditional_manager,
        )

        out = []
        for e in entries:
            row = e.model_dump(mode="json")
            hit = installed.get(e.id)
            local = (
                await conditional_manager.get_rule(hit["local_id"])
                if hit and hit.get("kind") == "conditional"
                else None
            )
            row["installed"] = local is not None
            row["local_id"] = local.rule_id if local else None
            row["local"] = (
                {"enabled": local.enabled, "timeout_minutes": local.timeout_minutes}
                if local
                else None
            )
            out.append(row)
        return out

    return {
        "available": catalog is not None,
        "generated": catalog.generated.isoformat() if catalog else None,
        "sequence": catalog.sequence if catalog else None,
        "skipped_entries": catalog.skipped_entries if catalog else 0,
        "sources": await _source_rows(catalog.sources) if catalog else [],
        "policies": await _policy_rows(catalog.policies) if catalog else [],
        "conditional_rules": (
            await _conditional_rows(catalog.conditional_rules) if catalog else []
        ),
        **meta,
    }
