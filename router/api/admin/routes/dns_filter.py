#!/usr/bin/env python3

import asyncio
import time
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status
from pydantic import BaseModel, Field

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
    ValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.dns_filter import (
    BlockDomainRequest,
    CustomDomainBulkCreate,
    CustomDomainCreate,
    CustomDomainListCreate,
    CustomDomainListUpdate,
    CustomListAssignmentCreate,
    CustomListAssignmentScope,
    DeviceDNSOverrideUpdate,
    DNSFilterSettingsUpdate,
    DNSListSourceCreate,
    DNSListSourceUpdate,
    DomainStr,
    ListType,
    ZoneDNSAssignmentUpdate,
    dns_filter_manager,
    get_scheduled_jobs,
    schedule_source_refresh,
    sync_scheduler_jobs,
    unschedule_source_refresh,
)
from ...network.dns_filter.api_response_models import (
    ApplyResponse,
    BlockDomainResponse,
    BulkAddResponse,
    C2SuspectListResponse,
    ContentBlockingCatalogResponse,
    CustomDomainListResponse,
    CustomDomainResponse,
    DeviceListAssignmentsResponse,
    DeviceOverrideListResponse,
    DeviceOverrideResponse,
    DNSSourceListResponse,
    DNSSourceResponse,
    DomainListListResponse,
    DomainListResponse,
    EchObservationListResponse,
    ListAssignmentListResponse,
    ListAssignmentResponse,
    LookupResponse,
    RefreshSourceResponse,
    RoleListAssignmentsResponse,
    SchedulerJobsResponse,
    SettingsResponse,
    SettingsUpdateResponse,
    StatisticsResponse,
    SyncSchedulerResponse,
    UserListAssignmentsResponse,
    ZoneDNSConfigResponse,
    ZoneListAssignmentsResponse,
)
from ...network.dns_filter.device_keys import is_mac_key, normalize_device_key
from ...network.dns_filter.models import ListEntryType
from ...network.zones.manager import zone_manager
from .._bg_tasks import spawn_bg
from ._common import (
    DNS_FILTER_CACHE_TAG,
    DNS_FILTER_LIST_CACHE_TTL,
    crud_endpoint,
    invalidate_dns_filter_cache_on_write,
)

dns_filter_router = APIRouter(
    tags=["DNS Filter"],
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(require_admin),
        Depends(invalidate_dns_filter_cache_on_write),
    ],
)


from api.core.config import _get_system_value
from api.i18n import _

APPLY_RATE_LIMIT_SECONDS = _get_system_value("DNS_APPLY_RATE_LIMIT_SECONDS", 60, int)
LOOKUP_RATE_LIMIT_SECONDS = 6
BULK_RATE_LIMIT_SECONDS = _get_system_value("DNS_BULK_RATE_LIMIT_SECONDS", 10, int)

from ...infrastructure.middleware.rate_limiting.redis_limiter import (  # noqa: E402
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import (  # noqa: E402
    RateLimitStatus,
)

_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_DEVICE_KEY_PATTERN = (
    r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5})$"
)


async def _device_is_known(device_key: str) -> bool:
    if is_mac_key(device_key):
        return bool(await db.get(DatabaseKeys.device_info_key(device_key)))
    return bool(await db.get(DatabaseKeys.device_uuid_key(device_key.lower())))


_ZONE_ID_PATTERN = r"^[a-z][a-z0-9_-]{0,49}$"


def _remaining_seconds(rate_info: dict[str, float | int | str]) -> int:
    reset_at = float(rate_info.get("reset_at", 0))
    return max(1, int(reset_at - time.time()))


async def check_apply_rate_limit(zone_id: str) -> tuple[bool, int]:
    status, info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:dns_apply:{zone_id}",
        max_requests=1,
        window_seconds=APPLY_RATE_LIMIT_SECONDS,
    )
    if status == RateLimitStatus.ALLOWED:
        return (True, 0)
    return (False, _remaining_seconds(info))

async def check_bulk_rate_limit(username: str) -> tuple[bool, int]:
    status, info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:dns_bulk:{username}",
        max_requests=1,
        window_seconds=BULK_RATE_LIMIT_SECONDS,
    )
    if status == RateLimitStatus.ALLOWED:
        return (True, 0)
    return (False, _remaining_seconds(info))


_pending_apply_tasks: dict[str, asyncio.Task] = {}
_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _schedule_deferred_apply(zone_id: str | None, delay_seconds: int) -> None:
    rate_key = zone_id or "_all_"
    existing = _pending_apply_tasks.get(rate_key)
    if existing is not None and not existing.done():
        return

    logger = get_module_logger(__name__)

    async def _deferred() -> None:
        try:
            await asyncio.sleep(max(1, delay_seconds + 1))
            logger.info(
                "F19.A3R5: trailing auto-apply firing for '%s' "
                "(after %ds rate-limit window)",
                rate_key,
                delay_seconds,
            )
            await _auto_apply_zone(zone_id)
        finally:
            _pending_apply_tasks.pop(rate_key, None)

    task = spawn_bg(
        _deferred(),
        name=f"dns_filter.deferred_apply:{rate_key}",
        registry=_BACKGROUND_TASKS,
        module_name=__name__,
    )
    _pending_apply_tasks[rate_key] = task


async def _auto_apply_zone(zone_id: str | None) -> None:
    logger = get_module_logger(__name__)

    from ...browser.events import notify_browser_policy_dirty
    from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

    notify_browser_policy_dirty(reason="dns_filter_rule_changed")
    schedule_lbu_commit_debounced("dns filter rule change")

    rate_key = zone_id or "_all_"
    allowed, remaining = await check_apply_rate_limit(rate_key)
    if not allowed:
        logger.debug(
            f"Auto-apply skipped for '{rate_key}' (rate limited, {remaining}s remaining); "
            f"scheduling trailing apply"
        )
        _schedule_deferred_apply(zone_id, remaining)
        return

    try:
        if zone_id is None:
            success = await dns_filter_manager.apply_all_zones()
            if success:
                logger.info("Auto-applied DNS filter config for all zones")
            else:
                logger.warning("Auto-apply failed for all zones")
        else:
            success = await dns_filter_manager.apply_zone_configuration(zone_id)
            if success:
                logger.info(f"Auto-applied DNS filter config for zone {zone_id}")
            else:
                logger.warning(f"Auto-apply failed for zone {zone_id}")
    except Exception as e:
        logger.warning(f"Auto-apply error (zone_id={zone_id}): {e}", exc_info=True)


@dns_filter_router.get(
    "/dns-filter/sources",
    response_model=DNSSourceListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all DNS list sources",
)
async def list_sources(
    page: int = Query(1, ge=1, description="Page number"),
    per_page: int = Query(50, ge=1, le=200, description="Items per page"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        from ...cache.advanced_cache import advanced_cache

        async def _compute() -> list[dict[str, Any]]:
            sources = await dns_filter_manager.list_sources()
            return [s.model_dump(mode="json") for s in sources]

        all_sources = await advanced_cache.get_or_compute(
            key="cache:admin:dns_filter:sources",
            compute_fn=_compute,
            ttl=DNS_FILTER_LIST_CACHE_TTL,
            tags=[DNS_FILTER_CACHE_TAG],
        )
        total = len(all_sources)

        start = (page - 1) * per_page
        end = start + per_page
        paginated = all_sources[start:end]

        return {
            "success": True,
            "sources": paginated,
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }

    except Exception as e:
        get_module_logger(__name__).error(f"Error listing sources: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/sources",
    response_model=DNSSourceResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Create a new DNS list source",
)
@crud_endpoint("DNS source", "create")
async def create_source(
    request: DNSListSourceCreate, current_user: User = Depends(require_roles(["admin"]))
):
    try:
        source = await dns_filter_manager.create_source(request)

        await schedule_source_refresh(source.source_id, source.refresh_interval_minutes)

        get_module_logger(__name__).info(
            f"DNS source created by {current_user.username}: {source.name}"
        )

        return {
            "success": True,
            "message": _("Source '%(name)s' created") % {"name": source.name},
            "source": source.model_dump(mode="json"),
        }

    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=f"{_('Invalid request data')}: {e}") from e
    except Exception as e:
        get_module_logger(__name__).error(f"Error creating source: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/sources/{source_id}",
    response_model=DNSSourceResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get details of a specific DNS list source",
)
async def get_source(
    source_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        source = await dns_filter_manager.get_source(source_id)
        if not source:
            raise HTTPNotFoundError(detail=_("Source not found"))

        return {
            "success": True,
            "source": source.model_dump(mode="json"),
        }

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Error getting source: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.put(
    "/dns-filter/sources/{source_id}",
    response_model=DNSSourceResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Update a DNS list source",
)
@crud_endpoint("DNS source", "update")
async def update_source(
    request: DNSListSourceUpdate,
    source_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        source = await dns_filter_manager.update_source(source_id, request)
        if not source:
            raise HTTPNotFoundError(detail=_("Source not found"))

        if request.refresh_interval_minutes is not None or request.enabled is not None:
            if source.enabled:
                await schedule_source_refresh(
                    source.source_id,
                    source.refresh_interval_minutes,
                    last_refresh=source.last_refresh,
                )
            else:
                await unschedule_source_refresh(source.source_id)

        if request.enabled is not None:
            await _auto_apply_zone(None)

        get_module_logger(__name__).info(
            f"DNS source updated by {current_user.username}: {source.name}"
        )

        return {
            "success": True,
            "message": _("Source '%(name)s' updated") % {"name": source.name},
            "source": source.model_dump(mode="json"),
        }

    except HTTPException:
        raise
    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=_("Invalid request data")) from e
    except Exception as e:
        get_module_logger(__name__).error(f"Error updating source: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.delete(
    "/dns-filter/sources/{source_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="Delete a DNS list source",
)
@crud_endpoint("DNS source", "delete")
async def delete_source(
    source_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    try:
        source = await dns_filter_manager.get_source(source_id)
        if not source:
            raise HTTPNotFoundError(detail=_("Source not found"))

        await unschedule_source_refresh(source_id)

        await dns_filter_manager.delete_source(source_id)
        await _auto_apply_zone(None)

        get_module_logger(__name__).info(
            f"DNS source deleted by {current_user.username}: {source.name}"
        )

        return Response(status_code=204)

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Error deleting source: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/sources/{source_id}/refresh",
    response_model=RefreshSourceResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Manually refresh a DNS list source",
)
@crud_endpoint("DNS source", "refresh")
async def refresh_source(
    source_id: str = Path(..., pattern=_UUID_PATTERN),
    force: bool = Query(
        False,
        description="Accept a new body even when it shrinks the list beyond "
        "DNS_FILTER_SOURCE_MAX_SHRINK_PERCENT.",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        source = await dns_filter_manager.get_source(source_id)
        if not source:
            raise HTTPNotFoundError(detail=_("Source not found"))

        outcome = await dns_filter_manager.refresh_source_and_apply(
            source_id, force=force
        )

        get_module_logger(__name__).info(
            f"DNS source refresh triggered by {current_user.username}: "
            f"{source.name} (force={force}, success={outcome.success})"
        )

        return {
            "success": outcome.success,
            "message": outcome.message,
            "error_code": outcome.error_code,
        }

    except HTTPException:
        raise
    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=_("Invalid request data")) from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error refreshing source: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/domains",
    response_model=CustomDomainListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List custom domain entries",
)
async def list_custom_domains(
    list_type: ListType | None = Query(
        None, description="Filter by whitelist/blacklist"
    ),
    zone_id: str | None = Query(
        None, description="Filter by zone ID (use 'global' for global only)"
    ),
    page: int = Query(1, ge=1, description="Page number"),
    per_page: int = Query(50, ge=1, le=200, description="Items per page"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        if zone_id == "global":
            domains = await dns_filter_manager.list_custom_domains(
                list_type=list_type, global_only=True
            )
        elif zone_id is not None:
            domains = await dns_filter_manager.list_custom_domains(
                list_type=list_type, zone_id=zone_id
            )
        else:
            domains = await dns_filter_manager.list_custom_domains(list_type=list_type)
        total = len(domains)

        start = (page - 1) * per_page
        end = start + per_page
        paginated = domains[start:end]

        return {
            "success": True,
            "domains": [d.model_dump(mode="json") for d in paginated],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }

    except Exception as e:
        get_module_logger(__name__).error(f"Error listing domains: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/domains",
    response_model=CustomDomainResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Add a custom domain entry",
)
@crud_endpoint("DNS custom domain", "create")
async def add_custom_domain(
    request: CustomDomainCreate, current_user: User = Depends(require_roles(["admin"]))
):
    try:
        domain = await dns_filter_manager.add_custom_domain(
            request, created_by=current_user.username
        )

        get_module_logger(__name__).info(
            f"Custom domain added by {current_user.username}: {domain.domain}"
        )

        await _auto_apply_zone(request.zone_id)

        return {
            "success": True,
            "message": _("Domain '%(domain)s' added to %(list_type)s")
            % {"domain": domain.domain, "list_type": domain.list_type.value},
            "domain": domain.model_dump(mode="json"),
        }

    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=_("Invalid request data")) from e
    except Exception as e:
        get_module_logger(__name__).error(f"Error adding domain: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/domains/bulk",
    response_model=BulkAddResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Bulk add custom domain entries",
)
@crud_endpoint("DNS custom domain bulk", "create")
async def add_domains_bulk(
    request: CustomDomainBulkCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    allowed, remaining = await check_bulk_rate_limit(current_user.username)
    if not allowed:
        raise HTTPRateLimitError(
            detail=_("Bulk add rate limited. Try again in %(seconds)d seconds.")
            % {"seconds": remaining},
        )

    try:
        (
            success_count,
            error_count,
            rejected,
        ) = await dns_filter_manager.add_custom_domains_bulk(
            domains=request.domains,
            list_type=request.list_type,
            zone_id=request.zone_id,
            comment=request.comment,
            created_by=current_user.username,
        )

        get_module_logger(__name__).info(
            f"Bulk domain add by {current_user.username}: {success_count} added, {error_count} errors"
        )

        if success_count > 0:
            await _auto_apply_zone(request.zone_id)

        return {
            "success": True,
            "message": _("Added %(success_count)s domains, %(error_count)s errors")
            % {"success_count": success_count, "error_count": error_count},
            "added": success_count,
            "errors": error_count,
            "rejected": rejected[:200],
        }

    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=_("Invalid request data")) from e
    except Exception as e:
        get_module_logger(__name__).error(f"Error in bulk add: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.delete(
    "/dns-filter/domains/{domain_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="Delete a custom domain entry",
)
@crud_endpoint("DNS custom domain", "delete")
async def delete_custom_domain(
    domain_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    try:
        domain = await dns_filter_manager.get_custom_domain(domain_id)
        if not domain:
            raise HTTPNotFoundError(detail=_("Domain not found"))

        zone_id = domain.zone_id

        await dns_filter_manager.delete_custom_domain(domain_id)

        get_module_logger(__name__).info(
            f"Custom domain deleted by {current_user.username}: {domain.domain}"
        )

        await _auto_apply_zone(zone_id)

        return Response(status_code=204)

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Error deleting domain: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/lists",
    response_model=DomainListListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all named domain lists",
)
async def list_domain_lists(
    list_type: ListType | None = Query(
        None, description="Filter by whitelist/blacklist"
    ),
    page: int = Query(1, ge=1, description="Page number"),
    per_page: int = Query(50, ge=1, le=200, description="Items per page"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        lists = await dns_filter_manager.list_custom_lists(list_type=list_type)
        total = len(lists)

        start = (page - 1) * per_page
        end = start + per_page
        paginated = lists[start:end]

        return {
            "success": True,
            "lists": [dl.model_dump(mode="json") for dl in paginated],
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": (total + per_page - 1) // per_page,
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing domain lists: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/lists",
    response_model=DomainListResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Create a new named domain list",
)
@crud_endpoint("DNS domain list", "create")
async def create_domain_list(
    request: CustomDomainListCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        domain_list = await dns_filter_manager.create_custom_list(
            request, created_by=current_user.username
        )

        get_module_logger(__name__).info(
            f"Named domain list created by {current_user.username}: {domain_list.name}"
        )

        message = (
            f"List '{domain_list.name}' created with "
            f"{domain_list.domain_count} domains"
        )
        if domain_list.rejected_domains:
            message += f", {len(domain_list.rejected_domains)} entries refused"
        return {
            "success": True,
            "message": message,
            "list": domain_list.model_dump(mode="json"),
        }

    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=f"{_('Invalid request data')}: {e}") from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error creating domain list: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/lists/{list_id}",
    response_model=DomainListResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get details of a specific named domain list",
)
async def get_domain_list(
    list_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        domain_list = await dns_filter_manager.get_custom_list(list_id)
        if not domain_list:
            raise HTTPNotFoundError(detail=_("List not found"))

        return {
            "success": True,
            "list": domain_list.model_dump(mode="json"),
        }

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting domain list: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.put(
    "/dns-filter/lists/{list_id}",
    response_model=DomainListResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Update a named domain list",
)
@crud_endpoint("DNS domain list", "update")
async def update_domain_list(
    request: CustomDomainListUpdate,
    list_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        domain_list = await dns_filter_manager.update_custom_list(list_id, request)
        if not domain_list:
            raise HTTPNotFoundError(detail=_("List not found"))

        get_module_logger(__name__).info(
            f"Named domain list updated by {current_user.username}: {domain_list.name}"
        )
        await _auto_apply_zone(None)

        message = f"List '{domain_list.name}' updated"
        if domain_list.rejected_domains:
            message += f", {len(domain_list.rejected_domains)} entries refused"
        return {
            "success": True,
            "message": message,
            "list": domain_list.model_dump(mode="json"),
        }

    except HTTPException:
        raise
    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=f"{_('Invalid request data')}: {e}") from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating domain list: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.delete(
    "/dns-filter/lists/{list_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="Delete a named domain list and all its assignments",
)
@crud_endpoint("DNS domain list", "delete")
async def delete_domain_list(
    list_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    try:
        domain_list = await dns_filter_manager.get_custom_list(list_id)
        if not domain_list:
            raise HTTPNotFoundError(detail=_("List not found"))

        await dns_filter_manager.delete_custom_list(list_id)

        get_module_logger(__name__).info(
            f"Named domain list deleted by {current_user.username}: {domain_list.name}"
        )
        await _auto_apply_zone(None)

        return Response(status_code=204)

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error deleting domain list: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/list-assignments",
    response_model=ListAssignmentListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all list assignments",
)
async def list_assignments(
    scope: CustomListAssignmentScope | None = Query(
        None, description="Filter by scope"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignments = await dns_filter_manager.list_assignments(scope=scope)

        return {
            "success": True,
            "assignments": [a.model_dump(mode="json") for a in assignments],
            "total": len(assignments),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing assignments: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/list-assignments",
    response_model=ListAssignmentResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Create a list assignment to a zone, device, or user",
)
@crud_endpoint("DNS list assignment", "create")
async def create_assignment(
    request: CustomListAssignmentCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignment = await dns_filter_manager.create_assignment(
            request, created_by=current_user.username
        )

        scope_target = request.zone_id or request.device_uuid or request.username
        get_module_logger(__name__).info(
            f"List assignment created by {current_user.username}: "
            f"{request.list_id or request.source_id} -> "
            f"{request.scope.value}:{scope_target}"
        )
        await _auto_apply_zone(None)

        return {
            "success": True,
            "message": _("Assignment created"),
            "assignment": assignment.model_dump(mode="json"),
        }

    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=f"{_('Invalid request data')}: {e}") from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error creating assignment: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.delete(
    "/dns-filter/list-assignments/{assignment_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="Delete a list assignment",
)
@crud_endpoint("DNS list assignment", "delete")
async def delete_assignment(
    assignment_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    try:
        deleted = await dns_filter_manager.delete_assignment(assignment_id)

        if not deleted:
            raise HTTPNotFoundError(detail=_("Assignment not found"))

        get_module_logger(__name__).info(
            f"List assignment deleted by {current_user.username}: {assignment_id}"
        )
        await _auto_apply_zone(None)

        return Response(status_code=204)

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error deleting assignment: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


async def _enrich_assignments(assignments: list) -> list[dict]:
    list_ids = list({a.list_id for a in assignments if a.list_id})
    source_ids = list({a.source_id for a in assignments if a.source_id})
    list_results, source_results = await asyncio.gather(
        asyncio.gather(*(dns_filter_manager.get_custom_list(i) for i in list_ids)),
        asyncio.gather(*(dns_filter_manager.get_source(i) for i in source_ids)),
    )
    lists_cache: dict[str, Any] = {
        lid: dl for lid, dl in zip(list_ids, list_results) if dl is not None
    }
    sources_cache: dict[str, Any] = {
        sid: src for sid, src in zip(source_ids, source_results) if src is not None
    }

    enriched = []
    for assignment in assignments:
        data = assignment.model_dump(mode="json")
        domain_list = lists_cache.get(assignment.list_id or "")
        source = sources_cache.get(assignment.source_id or "")
        if domain_list:
            data["list_kind"] = "named"
            data["list_name"] = domain_list.name
            data["list_type"] = domain_list.list_type.value
            data["domain_count"] = domain_list.domain_count
            data["entry_type"] = domain_list.entry_type
        elif source:
            data["list_kind"] = "source"
            data["list_name"] = source.name
            data["list_type"] = source.list_type.value
            data["domain_count"] = source.domain_count
            data["origin"] = source.origin
        enriched.append(data)
    return enriched


@dns_filter_router.get(
    "/dns-filter/zones/{zone_id}/lists",
    response_model=ZoneListAssignmentsResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get list assignments for a specific zone",
)
async def get_zone_list_assignments(
    zone_id: str = Path(..., pattern=_ZONE_ID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignments = await dns_filter_manager.get_assignments_for_zone(zone_id)
        enriched = await _enrich_assignments(assignments)

        return {
            "success": True,
            "zone_id": zone_id,
            "assignments": enriched,
            "total": len(enriched),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting zone list assignments: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/devices/{device_uuid}/lists",
    response_model=DeviceListAssignmentsResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get list assignments for a specific device",
)
async def get_device_list_assignments(
    device_uuid: str = Path(..., pattern=_DEVICE_KEY_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...infrastructure.logging.audit_logger import audit_logger

    device_uuid = normalize_device_key(device_uuid) or device_uuid

    try:
        assignments = await dns_filter_manager.get_assignments_for_device(device_uuid)
        enriched = await _enrich_assignments(assignments)

        await audit_logger.log_security_event(
            event_type="dns_device_config_accessed",
            username=current_user.username,
            details={
                "device_uuid": device_uuid,
                "endpoint": "get_device_list_assignments",
                "assignment_count": len(enriched),
            },
            severity="low",
        )

        return {
            "success": True,
            "device_uuid": device_uuid,
            "assignments": enriched,
            "total": len(enriched),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting device list assignments: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


_USERNAME_PATTERN = r"^[a-zA-Z0-9_.@-]{1,64}$"


@dns_filter_router.get(
    "/dns-filter/users/{username}/lists",
    response_model=UserListAssignmentsResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get list assignments for a specific user",
)
async def get_user_list_assignments(
    username: str = Path(..., pattern=_USERNAME_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignments = await dns_filter_manager.get_assignments_for_user(username)
        enriched = await _enrich_assignments(assignments)

        return {
            "success": True,
            "username": username,
            "assignments": enriched,
            "total": len(enriched),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting user list assignments: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


_ROLE_SLUG_PATTERN = r"^[a-z0-9][a-z0-9_-]{1,31}$"


@dns_filter_router.get(
    "/dns-filter/roles/{slug}/lists",
    response_model=RoleListAssignmentsResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get list assignments for a household policy role",
)
async def get_role_list_assignments(
    slug: str = Path(..., pattern=_ROLE_SLUG_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignments = await dns_filter_manager.get_assignments_for_role(slug)
        enriched = await _enrich_assignments(assignments)

        return {
            "success": True,
            "role": slug,
            "assignments": enriched,
            "total": len(enriched),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting role list assignments: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/zones/{zone_id}",
    response_model=ZoneDNSConfigResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get DNS filter configuration for a zone",
)
async def get_zone_dns_config(
    zone_id: str = Path(..., pattern=_ZONE_ID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignment = await dns_filter_manager.get_or_create_zone_assignment(zone_id)

        return {
            "success": True,
            "zone_id": zone_id,
            "config": assignment.model_dump(mode="json"),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting zone config: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.put(
    "/dns-filter/zones/{zone_id}",
    response_model=ZoneDNSConfigResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Update DNS filter configuration for a zone",
)
@crud_endpoint("DNS zone assignment", "update")
async def update_zone_dns_config(
    request: ZoneDNSAssignmentUpdate,
    zone_id: str = Path(..., pattern=_ZONE_ID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    if await zone_manager.get_zone_info(zone_id) is None:
        raise HTTPNotFoundError(
            detail=_("Zone '%(zone_id)s' not found") % {"zone_id": zone_id}
        )

    try:
        assignment = await dns_filter_manager.update_zone_assignment(zone_id, request)

        get_module_logger(__name__).info(
            f"Zone DNS config updated by {current_user.username}: {zone_id}"
        )

        return {
            "success": True,
            "zone_id": zone_id,
            "message": _("DNS configuration for zone '%(zone_id)s' updated")
            % {"zone_id": zone_id},
            "config": assignment.model_dump(mode="json"),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating zone config: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/zones/{zone_id}/apply",
    response_model=ApplyResponse,
    status_code=202,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="Apply DNS filter configuration for a zone",
)
@crud_endpoint("DNS zone assignment", "apply")
async def apply_zone_dns_config(
    zone_id: str = Path(..., pattern=_ZONE_ID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    allowed, remaining = await check_apply_rate_limit(zone_id)
    if not allowed:
        get_module_logger(__name__).warning(
            f"Rate limit exceeded for zone '{zone_id}' apply by {current_user.username}"
        )
        raise HTTPRateLimitError(
            detail=_(
                "Rate limit exceeded. Please wait %(seconds)d seconds before applying again."
            )
            % {"seconds": remaining},
            headers={"Retry-After": str(remaining)},
        )

    try:
        success = await dns_filter_manager.apply_zone_configuration(zone_id)

        if success:
            get_module_logger(__name__).info(
                f"Zone DNS config applied by {current_user.username}: {zone_id}"
            )
            return {
                "success": True,
                "message": _("DNS configuration applied for zone '%(zone_id)s'")
                % {"zone_id": zone_id},
            }
        raise HTTPInternalError(detail=_("Failed to apply configuration"))

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error applying zone config: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/devices/overrides",
    response_model=DeviceOverrideListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all device DNS filter overrides in a single request",
)
async def list_device_overrides(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        overrides = await dns_filter_manager.list_device_overrides()

        return {
            "success": True,
            "overrides": [o.model_dump(mode="json") for o in overrides],
            "total": len(overrides),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing device overrides: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/devices/{device_uuid}",
    response_model=DeviceOverrideResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get DNS filter override for a device",
)
async def get_device_override(
    device_uuid: str = Path(..., pattern=_DEVICE_KEY_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...infrastructure.logging.audit_logger import audit_logger

    device_uuid = normalize_device_key(device_uuid) or device_uuid

    try:
        override = await dns_filter_manager.get_device_override(device_uuid)

        await audit_logger.log_security_event(
            event_type="dns_device_config_accessed",
            username=current_user.username,
            details={
                "device_uuid": device_uuid,
                "endpoint": "get_device_override",
                "override_exists": override is not None,
            },
            severity="low",
        )

        if not override:
            return {
                "success": True,
                "exists": False,
                "message": _("No override configured for this device"),
            }

        return {
            "success": True,
            "exists": True,
            "override": override.model_dump(mode="json"),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting device override: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.put(
    "/dns-filter/devices/{device_uuid}",
    response_model=DeviceOverrideResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Set DNS filter override for a device",
)
@crud_endpoint("DNS device override", "update")
async def set_device_override(
    request: DeviceDNSOverrideUpdate,
    device_uuid: str = Path(..., pattern=_DEVICE_KEY_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    device_uuid = normalize_device_key(device_uuid) or device_uuid
    if not await _device_is_known(device_uuid):
        raise HTTPNotFoundError(detail=_("Device not found"))

    try:
        override = await dns_filter_manager.set_device_override(device_uuid, request)

        get_module_logger(__name__).info(
            f"Device override set by {current_user.username}: {device_uuid[:16]}..."
        )
        await _auto_apply_zone(None)

        return {
            "success": True,
            "message": _("Device override configured"),
            "override": override.model_dump(mode="json"),
        }

    except (ValueError, ValidationError) as e:
        get_module_logger(__name__).warning(f"DNS filter validation error: {e}")
        raise HTTPValidationError(detail=f"{_('Invalid request data')}: {e}") from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error setting device override: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/devices/{device_uuid}/blacklist",
    response_model=BlockDomainResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="F-DNS.14.1 / D-FE-4 / §4.8: append one domain to a device's",
)
@crud_endpoint("DNS device blacklist", "create")
async def block_domain_for_device(
    request: BlockDomainRequest,
    device_uuid: str = Path(..., pattern=_DEVICE_KEY_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
):
    device_uuid = normalize_device_key(device_uuid) or device_uuid
    if not await _device_is_known(device_uuid):
        raise HTTPNotFoundError(detail=_("Device not found"))

    try:
        existing = await dns_filter_manager.get_device_override(device_uuid)
        current_blacklist = list(existing.custom_blacklist) if existing else []
        domain = request.domain
        already_blocked = domain in current_blacklist

        if already_blocked:
            override = existing
        else:
            current_blacklist.append(domain)
            override = await dns_filter_manager.set_device_override(
                device_uuid,
                DeviceDNSOverrideUpdate(custom_blacklist=current_blacklist),
            )

        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="dns_device_blacklist_appended",
            username=current_user.username,
            details={
                "device_uuid": device_uuid,
                "domain": domain,
                "already_blocked": already_blocked,
                "blacklist_size": len(current_blacklist),
            },
            severity="low",
        )

        get_module_logger(__name__).info(
            "Block-Now by %s: device=%s domain=%s already=%s",
            current_user.username,
            device_uuid[:16],
            domain,
            already_blocked,
        )
        await _auto_apply_zone(None)

        return {
            "success": True,
            "message": (
                "Domain already blocked for device"
                if already_blocked
                else "Domain blocked for device"
            ),
            "domain": domain,
            "already_blocked": already_blocked,
            "override": override.model_dump(mode="json") if override else None,
        }

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error blocking domain for device: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.delete(
    "/dns-filter/devices/{device_uuid}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Resource not found."}},
    summary="Remove DNS filter override for a device",
)
@crud_endpoint("DNS device override", "delete")
async def delete_device_override(
    device_uuid: str = Path(..., pattern=_DEVICE_KEY_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    device_uuid = normalize_device_key(device_uuid) or device_uuid
    try:
        deleted = await dns_filter_manager.delete_device_override(device_uuid)

        if not deleted:
            raise HTTPNotFoundError(detail=_("No override found"))

        get_module_logger(__name__).info(
            f"Device override deleted by {current_user.username}: {device_uuid[:16]}..."
        )
        await _auto_apply_zone(None)

        return Response(status_code=204)

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error deleting device override: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/lookup",
    response_model=LookupResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Check if a domain is blocked or whitelisted",
)
async def lookup_domain(
    domain: DomainStr = Query(..., max_length=253, description="Domain to look up"),
    zone_id: str | None = Query(
        None, pattern=_ZONE_ID_PATTERN, description="Zone ID for zone-specific lookup"
    ),
    device_uuid: str | None = Query(
        None,
        pattern=_DEVICE_KEY_PATTERN,
        description="Device UUID (or MAC) for device-specific lookup",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    status, info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:dns_lookup:{current_user.username}",
        max_requests=1,
        window_seconds=LOOKUP_RATE_LIMIT_SECONDS,
    )
    if status != RateLimitStatus.ALLOWED:
        remaining = _remaining_seconds(info)
        raise HTTPRateLimitError(
            detail=_("Rate limit exceeded. Please wait %(seconds)d seconds.")
            % {"seconds": remaining},
            headers={"Retry-After": str(remaining)},
        )

    try:
        result = await dns_filter_manager.lookup_domain(
            domain=domain,
            zone_id=zone_id,
            device_uuid=normalize_device_key(device_uuid),
        )

        return {
            "success": True,
            "result": result.model_dump(mode="json"),
        }

    except Exception as e:
        get_module_logger(__name__).error(f"Error in domain lookup: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/statistics",
    response_model=StatisticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get DNS filter statistics",
)
async def get_statistics(current_user: User = Depends(require_roles(["admin"]))):
    try:
        from ...cache.advanced_cache import advanced_cache

        async def _compute() -> dict[str, Any]:
            stats = await dns_filter_manager.get_statistics()
            return stats.model_dump(mode="json")

        statistics = await advanced_cache.get_or_compute(
            key="cache:admin:dns_filter:statistics",
            compute_fn=_compute,
            ttl=DNS_FILTER_LIST_CACHE_TTL,
            tags=[DNS_FILTER_CACHE_TAG],
        )

        return {
            "success": True,
            "statistics": statistics,
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting statistics: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/settings",
    response_model=SettingsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get global DNS filter settings",
)
async def get_settings(current_user: User = Depends(require_roles(["admin"]))):
    try:
        settings = await dns_filter_manager.get_settings()

        return {
            "success": True,
            "settings": settings.model_dump(mode="json"),
        }

    except Exception as e:
        get_module_logger(__name__).error(f"Error getting settings: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/content-blocking/catalog",
    response_model=ContentBlockingCatalogResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Filter lists the GADNET Browser's ad / cookie blocker can use",
)
async def get_content_blocking_catalog(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...browser.filter_lists import CATALOG, RESOURCES_ID, read_index

    index = await asyncio.to_thread(read_index)
    rows = []
    for list_id, spec in CATALOG.items():
        if list_id == RESOURCES_ID:
            continue
        meta = index.get(list_id) or {}
        rows.append(
            {
                "id": list_id,
                "kind": spec.kind,
                "license": spec.license,
                "url": spec.url,
                "downloaded": bool(meta.get("sha256")),
                "size": int(meta.get("size", 0) or 0),
                "updated_at": str(meta.get("updated_at", "")),
            }
        )
    return {"success": True, "lists": rows}


@dns_filter_router.put(
    "/dns-filter/settings",
    response_model=SettingsUpdateResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update global DNS filter settings",
)
@crud_endpoint("DNS filter settings", "update")
async def update_settings(
    request: DNSFilterSettingsUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        settings = await dns_filter_manager.update_settings(request)

        get_module_logger(__name__).info(
            f"DNS filter settings updated by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Settings updated"),
            "settings": settings.model_dump(mode="json"),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating settings: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/scheduler/jobs",
    response_model=SchedulerJobsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get information about scheduled refresh jobs",
)
async def get_scheduler_jobs(current_user: User = Depends(require_roles(["admin"]))):
    try:
        jobs = await get_scheduled_jobs()

        return {
            "success": True,
            "jobs": list(jobs.values()),
            "total": len(jobs),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting scheduler jobs: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/scheduler/sync",
    response_model=SyncSchedulerResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Synchronize scheduler jobs with configured sources",
)
@crud_endpoint("DNS filter scheduler", "sync")
async def sync_scheduler(current_user: User = Depends(require_roles(["admin"]))):
    try:
        count = await sync_scheduler_jobs()

        get_module_logger(__name__).info(
            f"Scheduler sync triggered by {current_user.username}: {count} jobs"
        )

        return {
            "success": True,
            "message": _("Synchronized %(count)s scheduler jobs") % {"count": count},
            "job_count": count,
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error syncing scheduler: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.post(
    "/dns-filter/apply-all",
    response_model=ApplyResponse,
    status_code=202,
    responses=ADMIN_RESPONSES,
    summary="Apply DNS filter configuration to all zones",
)
@crud_endpoint("DNS filter all zones", "apply")
async def apply_all_zones(current_user: User = Depends(require_roles(["admin"]))):
    allowed, remaining = await check_apply_rate_limit("_all_")
    if not allowed:
        get_module_logger(__name__).warning(
            f"Rate limit exceeded for apply-all by {current_user.username}"
        )
        raise HTTPRateLimitError(
            detail=_(
                "Rate limit exceeded. Please wait %(seconds)d seconds before applying again."
            )
            % {"seconds": remaining},
            headers={"Retry-After": str(remaining)},
        )

    try:
        success = await dns_filter_manager.apply_all_zones()

        if success:
            get_module_logger(__name__).info(
                f"All zone DNS configs applied by {current_user.username}"
            )
            return {
                "success": True,
                "message": _("DNS configuration applied to all zones"),
            }
        raise HTTPInternalError(detail=_("Failed to apply configuration"))

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error applying all configs: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/ech/observed",
    response_model=EchObservationListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List recent Encrypted ClientHello (ECH) observations",
)
async def list_ech_observations(
    limit: int = Query(50, ge=1, le=500, description="Max recent pairs to return"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        from ...network.dns_filter.ech_observer import ech_observer

        return {
            "success": True,
            "observations": ech_observer.list_recent(limit),
            "stats": ech_observer.get_stats(),
        }
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing ECH observations: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_filter_router.get(
    "/dns-filter/c2-suspects",
    response_model=C2SuspectListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List recent C2 beaconing suspects",
)
async def list_c2_suspects(
    limit: int = Query(50, ge=1, le=500, description="Max recent suspects to return"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        from ...network.dns_filter.c2_beacon_detector import c2_beacon_detector

        return {
            "success": True,
            "suspects": c2_beacon_detector.list_recent(limit),
            "enabled": c2_beacon_detector.is_enabled(),
            "stats": c2_beacon_detector.get_stats(),
        }
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing C2 suspects: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


_PARSE_MAX_LINES = 500
_SHORT_LINKS_PER_REQUEST = 10


class KeywordPreviewRequest(BaseModel):
    terms: list[str] = Field(default_factory=list, max_length=500)
    matching: Literal["exact", "inflections", "fuzzy"] = "inflections"
    sentence: str = Field(default="", max_length=4000)


@dns_filter_router.post("/dns-filter/keywords/preview", responses=ADMIN_RESPONSES)
async def preview_keyword_matching(
    request: KeywordPreviewRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...network.dns_filter.entry_types import normalise_entries
    from ...network.dns_filter.keyword_matching import compile_terms, test_sentence

    terms, rejected = normalise_entries("keyword", request.terms)
    try:
        entries = await asyncio.to_thread(compile_terms, terms, request.matching)
        hits = await asyncio.to_thread(
            test_sentence, entries, request.matching, request.sentence
        )
    except ValueError as exc:
        raise HTTPValidationError(detail=str(exc)) from exc
    return {
        "success": True,
        "entries": entries,
        "hits": hits,
        "rejected": rejected,
        "matching": request.matching,
    }


class EntryParseRequest(BaseModel):

    entry_type: ListEntryType | None = Field(
        default=None,
        description="The list's type; omitted = guess each line's type.",
    )
    lines: list[str] = Field(..., max_length=_PARSE_MAX_LINES)


class EntryParseLine(BaseModel):
    input: str
    entry_type: str | None = None
    value: str | None = None


class EntryParseResponse(BaseModel):
    success: bool = True
    entries: list[EntryParseLine]


class ChannelResolveRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=512)


class ChannelResolveResponse(BaseModel):
    success: bool = True
    found: bool
    channel_id: str | None = None
    handle: str | None = None
    title: str | None = None
    entry: str | None = None


@dns_filter_router.post(
    "/dns-filter/entries/parse",
    response_model=EntryParseResponse,
    responses=ADMIN_RESPONSES,
    summary="Preview what pasted lines become as list entries",
)
async def parse_list_entries(
    request: EntryParseRequest,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from ...network.dns_filter.entry_types import parse_entry_input
    from ...network.dns_filter.social_resolve import expand_short_link, is_short_link

    out = []
    expanded = 0
    for line in request.lines:
        text = (line or "").strip()[:2048]
        if not text:
            continue
        found = parse_entry_input(text, request.entry_type)
        if (
            request.entry_type in (None, "social_handle")
            and is_short_link(text)
            and expanded < _SHORT_LINKS_PER_REQUEST
        ):
            expanded += 1
            target = await expand_short_link(text)
            found = parse_entry_input(target, request.entry_type) if target else None
        out.append(
            {
                "input": text[:256],
                "entry_type": found[0] if found else None,
                "value": found[1] if found else None,
            }
        )
    return {"success": True, "entries": out}


@dns_filter_router.post(
    "/dns-filter/entries/resolve-channel",
    response_model=ChannelResolveResponse,
    responses=ADMIN_RESPONSES,
    summary="Look up a YouTube channel's id and handle",
)
async def resolve_channel(
    request: ChannelResolveRequest,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from ...network.dns_filter.social_resolve import resolve_youtube_channel

    found = await resolve_youtube_channel(request.value)
    if not found:
        return {"success": True, "found": False}
    return {"success": True, "found": True, **found}


class CreatorEntry(BaseModel):
    entry_type: str
    value: str


class CreatorOtherList(BaseModel):
    list_id: str
    name: str
    entry_type: str
    mode: str
    enabled: bool
    count: int


class CreatorListsResponse(BaseModel):
    success: bool = True
    scope: str
    target: str
    block: list[CreatorEntry]
    allow: list[CreatorEntry]
    other_lists: list[CreatorOtherList]


class CreatorListsUpdate(BaseModel):

    mode: Literal["block", "allow"]
    lines: list[str] = Field(default_factory=list, max_length=2000)
    entries: list[CreatorEntry] = Field(default_factory=list, max_length=2000)


class CreatorListsSaved(BaseModel):
    success: bool = True
    mode: str
    saved: list[CreatorEntry]
    rejected: list[str]


async def _creator_target_or_404(scope: str, target: str) -> None:
    if scope == "role":
        from ...auth.roles.store import role_store

        if not await role_store.exists(target):
            raise HTTPNotFoundError(detail=_("Role not found"))
    elif not await db.get_user_by_username(target):
        raise HTTPNotFoundError(detail=_("User not found"))


@dns_filter_router.get(
    "/dns-filter/creators/{scope}/{target}",
    response_model=CreatorListsResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "No such user or role."}},
    summary="Blocked and only-these channels and profiles of a user or role",
)
async def get_creator_lists(
    scope: Literal["user", "role"],
    target: str = Path(..., pattern=_USERNAME_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...network.dns_filter.creator_lists import get_creators

    await _creator_target_or_404(scope, target)
    return {
        "success": True,
        "scope": scope,
        "target": target,
        **await get_creators(scope, target),
    }


@dns_filter_router.put(
    "/dns-filter/creators/{scope}/{target}",
    response_model=CreatorListsSaved,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "No such user or role."}},
    summary="Replace the blocked or only-these channels and profiles of a user or role",
)
async def put_creator_lists(
    body: CreatorListsUpdate,
    scope: Literal["user", "role"],
    target: str = Path(..., pattern=_USERNAME_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from ...infrastructure.logging.audit_logger import audit_logger
    from ...network.dns_filter.creator_lists import set_creators

    await _creator_target_or_404(scope, target)
    result = await set_creators(
        scope,
        target,
        body.mode,
        body.lines,
        [(e.entry_type, e.value) for e in body.entries],
    )
    await audit_logger.log_security_event(
        event_type="creator_lists_updated",
        username=current_user.username,
        details={
            "scope": scope,
            "target": target,
            "mode": body.mode,
            "entries": len(result["saved"]),
            "rejected": len(result["rejected"]),
        },
        severity="low",
    )
    return {"success": True, "mode": body.mode, **result}


__all__ = ["dns_filter_router"]
