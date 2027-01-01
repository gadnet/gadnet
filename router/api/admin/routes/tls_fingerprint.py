#!/usr/bin/env python3

import time

from fastapi import APIRouter, Depends, Query, status

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
)
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope, NotFoundEnvelope
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.tls_fingerprint import (
    CaptureConfig,
    FingerprintAction,
    FingerprintType,
    TLSFingerprintBulkCreate,
    TLSFingerprintEntryCreate,
    TLSFingerprintEntryUpdate,
    TLSFingerprintFeedCreate,
    TLSFingerprintFeedUpdate,
    ZoneTLSFingerprintPolicyUpdate,
    refresh_feed,
    tls_capture_backend,
    tls_enforcer,
    tls_fingerprint_manager,
)
from ..models.responses import (
    SimpleSuccessResponse,
    TLSBlockedLogResponse,
    TLSBulkCreateResponse,
    TLSEnforcerRulesResponse,
    TLSEntriesListResponse,
    TLSEntryResponse,
    TLSFeedRefreshResponse,
    TLSFeedResponse,
    TLSFeedsListResponse,
    TLSObservedListResponse,
    TLSStatisticsResponse,
    TLSZonePolicyListResponse,
    TLSZonePolicyResponse,
)
from ._common import crud_endpoint, standard_response

tls_fingerprint_router = APIRouter(
    tags=["TLS Fingerprint"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

_FEED_REFRESH_RATE_LIMIT_SECONDS = 60

_BULK_CREATE_RATE_LIMIT_SECONDS = 30


async def _check_feed_refresh_rate_limit(feed_id: str) -> tuple[bool, int]:
    status, info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:tls_feed_refresh:{feed_id}",
        max_requests=1,
        window_seconds=_FEED_REFRESH_RATE_LIMIT_SECONDS,
    )
    if status == RateLimitStatus.ALLOWED:
        return (True, 0)
    reset_at = float(info.get("reset_at", 0))
    return (False, max(1, int(reset_at - time.time())))


async def _check_bulk_create_rate_limit(username: str) -> tuple[bool, int]:
    status, info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:tls_bulk_create:{username}",
        max_requests=1,
        window_seconds=_BULK_CREATE_RATE_LIMIT_SECONDS,
    )
    if status == RateLimitStatus.ALLOWED:
        return (True, 0)
    reset_at = float(info.get("reset_at", 0))
    return (False, max(1, int(reset_at - time.time())))


@tls_fingerprint_router.get(
    "/tls-fingerprint/entries",
    response_model=TLSEntriesListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List TLS fingerprint entries with filtering and pagination",
)
@crud_endpoint("TLS fingerprint entry", "list", audit_log=False)
async def list_entries(
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    action: FingerprintAction | None = Query(None),
    fingerprint_type: FingerprintType | None = Query(None),
    zone_id: str | None = Query(None),
    search: str | None = Query(None, max_length=100),
    current_user: User = Depends(require_roles(["admin"])),
):
    entries, total = await tls_fingerprint_manager.list_entries(
        page=page,
        per_page=per_page,
        action=action,
        fingerprint_type=fingerprint_type,
        zone_id=zone_id,
        search=search,
    )
    return standard_response(
        data=[e.model_dump(mode="json") for e in entries],
        message=_("Entries retrieved"),
        total=total,
        page=page,
        per_page=per_page,
    )


@tls_fingerprint_router.post(
    "/tls-fingerprint/entries",
    response_model=TLSEntryResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new TLS fingerprint entry",
)
@crud_endpoint("TLS fingerprint entry", "create")
async def create_entry(
    data: TLSFingerprintEntryCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    entry = await tls_fingerprint_manager.create_entry(
        data, created_by=current_user.username
    )
    return standard_response(
        data=entry.model_dump(mode="json"),
        message=_("Entry created: %(hash)s...") % {"hash": entry.hash_value[:16]},
    )


@tls_fingerprint_router.post(
    "/tls-fingerprint/entries/bulk",
    response_model=TLSBulkCreateResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Bulk add TLS fingerprint entries",
)
@crud_endpoint("TLS fingerprint entries", "bulk create")
async def bulk_create_entries(
    data: TLSFingerprintBulkCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    allowed, remaining = await _check_bulk_create_rate_limit(current_user.username)
    if not allowed:
        raise HTTPRateLimitError(
            detail=_("Rate limited. Please wait %(remaining)ss before bulk creating.")
            % {"remaining": remaining},
            headers={"Retry-After": str(remaining)},
        )
    result = await tls_fingerprint_manager.bulk_create_entries(data)
    return standard_response(
        data=result,
        message=_("Bulk create: %(created)s added, %(skipped)s skipped")
        % {"created": result["created"], "skipped": result["skipped"]},
    )


@tls_fingerprint_router.get(
    "/tls-fingerprint/entries/{entry_id}",
    response_model=TLSEntryResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Entry not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Get a specific TLS fingerprint entry",
)
@crud_endpoint("TLS fingerprint entry", "get", audit_log=False)
async def get_entry(
    entry_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    entry = await tls_fingerprint_manager.get_entry(entry_id)
    if not entry:
        raise HTTPNotFoundError(detail=_("Entry not found"))
    return standard_response(data=entry.model_dump(mode="json"))


@tls_fingerprint_router.put(
    "/tls-fingerprint/entries/{entry_id}",
    response_model=TLSEntryResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Entry not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Update a TLS fingerprint entry",
)
@crud_endpoint("TLS fingerprint entry", "update")
async def update_entry(
    entry_id: str,
    data: TLSFingerprintEntryUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    entry = await tls_fingerprint_manager.update_entry(entry_id, data)
    if not entry:
        raise HTTPNotFoundError(detail=_("Entry not found"))
    return standard_response(
        data=entry.model_dump(mode="json"), message=_("Entry updated")
    )


@tls_fingerprint_router.delete(
    "/tls-fingerprint/entries/{entry_id}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Entry not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Delete a TLS fingerprint entry",
)
@crud_endpoint("TLS fingerprint entry", "delete")
async def delete_entry(
    entry_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    deleted = await tls_fingerprint_manager.delete_entry(entry_id)
    if not deleted:
        raise HTTPNotFoundError(detail=_("Entry not found"))
    return standard_response(message=_("Entry deleted"))


@tls_fingerprint_router.get(
    "/tls-fingerprint/feeds",
    response_model=TLSFeedsListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all threat intelligence feeds",
)
@crud_endpoint("TLS fingerprint feed", "list", audit_log=False)
async def list_feeds(
    current_user: User = Depends(require_roles(["admin"])),
):
    feeds = await tls_fingerprint_manager.list_feeds()
    return standard_response(
        data=[f.model_dump(mode="json") for f in feeds],
        message=_("Feeds retrieved"),
        total=len(feeds),
    )


@tls_fingerprint_router.post(
    "/tls-fingerprint/feeds",
    response_model=TLSFeedResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new threat intelligence feed",
)
@crud_endpoint("TLS fingerprint feed", "create")
async def create_feed(
    data: TLSFingerprintFeedCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    feed = await tls_fingerprint_manager.create_feed(data)
    return standard_response(
        data=feed.model_dump(mode="json"),
        message=_("Feed '%(name)s' created") % {"name": feed.name},
    )


@tls_fingerprint_router.put(
    "/tls-fingerprint/feeds/{feed_id}",
    response_model=TLSFeedResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Feed not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Update a threat intelligence feed",
)
@crud_endpoint("TLS fingerprint feed", "update")
async def update_feed(
    feed_id: str,
    data: TLSFingerprintFeedUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    feed = await tls_fingerprint_manager.update_feed(feed_id, data)
    if not feed:
        raise HTTPNotFoundError(detail=_("Feed not found"))
    return standard_response(
        data=feed.model_dump(mode="json"), message=_("Feed updated")
    )


@tls_fingerprint_router.delete(
    "/tls-fingerprint/feeds/{feed_id}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Feed not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Delete a threat intelligence feed and its entries",
)
@crud_endpoint("TLS fingerprint feed", "delete")
async def delete_feed(
    feed_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    deleted = await tls_fingerprint_manager.delete_feed(feed_id)
    if not deleted:
        raise HTTPNotFoundError(detail=_("Feed not found"))
    return standard_response(message=_("Feed and its entries deleted"))


@tls_fingerprint_router.post(
    "/tls-fingerprint/feeds/{feed_id}/refresh",
    response_model=TLSFeedRefreshResponse,
    responses=ADMIN_RESPONSES
    | {
        500: {"model": ErrorEnvelope, "description": "Feed refresh failed upstream."},
    },
    status_code=status.HTTP_200_OK,
    summary="Manually refresh a threat intelligence feed",
)
@crud_endpoint("TLS fingerprint feed", "refresh")
async def refresh_feed_endpoint(
    feed_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    allowed, remaining = await _check_feed_refresh_rate_limit(feed_id)
    if not allowed:
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before refreshing this feed."
            )
            % {"remaining": remaining},
            headers={"Retry-After": str(remaining)},
        )

    result = await refresh_feed(feed_id)
    if not result.get("success"):
        raise HTTPInternalError(
            detail=_("Feed refresh failed: %(errors)s")
            % {"errors": result.get("errors")},
        )
    return standard_response(data=result, message=_("Feed refreshed"))


@tls_fingerprint_router.get(
    "/tls-fingerprint/zones",
    response_model=TLSZonePolicyListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List TLS fingerprint policies for every zone",
)
@crud_endpoint("TLS fingerprint zone policy", "list", audit_log=False)
async def list_zone_policies(
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...network.zones.manager import zone_manager

    zone_ids = [zone.zone_id for zone in await zone_manager.list_zones()]
    policies = [
        await tls_fingerprint_manager.get_zone_policy(zone_id) for zone_id in zone_ids
    ]
    return standard_response(
        data=[policy.model_dump(mode="json") for policy in policies],
        total=len(policies),
    )


@tls_fingerprint_router.get(
    "/tls-fingerprint/zones/{zone_id}",
    response_model=TLSZonePolicyResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get TLS fingerprint policy for a zone",
)
@crud_endpoint("TLS fingerprint zone policy", "get", audit_log=False)
async def get_zone_policy(
    zone_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    policy = await tls_fingerprint_manager.get_zone_policy(zone_id)
    return standard_response(data=policy.model_dump(mode="json"))


@tls_fingerprint_router.put(
    "/tls-fingerprint/zones/{zone_id}",
    response_model=TLSZonePolicyResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update TLS fingerprint policy for a zone",
)
@crud_endpoint("TLS fingerprint zone policy", "update")
async def update_zone_policy(
    zone_id: str,
    data: ZoneTLSFingerprintPolicyUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    policy = await tls_fingerprint_manager.update_zone_policy(zone_id, data)
    return standard_response(
        data=policy.model_dump(mode="json"), message=_("Zone policy updated")
    )


@tls_fingerprint_router.post(
    "/tls-fingerprint/capture/start",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {
        500: {
            "model": ErrorEnvelope,
            "description": "Capture backend failed to start.",
        },
    },
    status_code=status.HTTP_200_OK,
    summary="Start TLS fingerprint capture",
)
@crud_endpoint("TLS capture", "start")
async def start_capture(
    config: CaptureConfig | None = None,
    current_user: User = Depends(require_roles(["admin"])),
):
    success = await tls_capture_backend.start(config=config)
    if not success:
        raise HTTPInternalError(detail=_("Failed to start capture"))
    return standard_response(message=_("TLS capture started"))


@tls_fingerprint_router.post(
    "/tls-fingerprint/capture/stop",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Stop TLS fingerprint capture",
)
@crud_endpoint("TLS capture", "stop")
async def stop_capture(
    current_user: User = Depends(require_roles(["admin"])),
):
    await tls_capture_backend.stop()
    return standard_response(message=_("TLS capture stopped"))


@tls_fingerprint_router.get(
    "/tls-fingerprint/statistics",
    operation_id="Admin API-get_tls_fingerprint_statistics",
    response_model=TLSStatisticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get TLS fingerprint system statistics",
)
@crud_endpoint("TLS fingerprint statistics", "get", audit_log=False)
async def get_statistics(
    current_user: User = Depends(require_roles(["admin"])),
):
    stats = await tls_fingerprint_manager.get_statistics()
    return standard_response(data=stats.model_dump(mode="json"))


@tls_fingerprint_router.get(
    "/tls-fingerprint/observed",
    response_model=TLSObservedListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List recently observed TLS fingerprints",
)
@crud_endpoint("TLS fingerprint observed", "list", audit_log=False)
async def list_observed(
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(require_roles(["admin"])),
):
    observed = await tls_fingerprint_manager.list_observed(limit=limit)
    return standard_response(
        data=[o.model_dump(mode="json") for o in observed],
        total=len(observed),
    )


@tls_fingerprint_router.get(
    "/tls-fingerprint/blocked-log",
    response_model=TLSBlockedLogResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get recent blocked TLS connections",
)
@crud_endpoint("TLS fingerprint blocked log", "list", audit_log=False)
async def get_blocked_log(
    limit: int = Query(100, ge=1, le=1000),
    current_user: User = Depends(require_roles(["admin"])),
):
    blocked = await tls_fingerprint_manager.get_blocked_log(limit=limit)
    return standard_response(
        data=[b.model_dump(mode="json") for b in blocked],
        total=len(blocked),
    )


@tls_fingerprint_router.get(
    "/tls-fingerprint/enforcer/rules",
    response_model=TLSEnforcerRulesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get active iptables enforcement rules",
)
@crud_endpoint("TLS enforcer rules", "list", audit_log=False)
async def get_enforcer_rules(
    current_user: User = Depends(require_roles(["admin"])),
):
    rules = tls_enforcer.get_active_rules()
    return standard_response(data=rules, total=len(rules))
