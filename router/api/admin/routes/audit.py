#!/usr/bin/env python3

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query, status
from starlette.concurrency import run_in_threadpool

from api.admin.models.responses import AuditEventTypesResponse

from ...auth import User, require_admin, require_roles
from ...core.db_utils.constants import TTL_AUTH_ATTEMPT, TTL_SECURITY_EVENT
from ...infrastructure.configuration.config_store import get_config_store
from ...infrastructure.errors import ADMIN_RESPONSES
from ...network.geoip_service import geoip_service
from ..models.responses import AuditConfigResponse, AuditLogsResponse
from ._audit_query import (
    AUDIT_DEFAULT_LIMIT,
    AUDIT_MAX_LIMIT,
    audit_view_config,
    fetch_audit_page,
    parse_exclude_param,
    parse_status_exclude_param,
    read_recent_audit_event_types,
)
from ._common import crud_endpoint

audit_router = APIRouter(
    tags=["Activity & Audit"],
    dependencies=[Depends(require_admin)],
)


def _with_destination_geoip(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, str] | None] = {}
    output = []
    for row in rows:
        details = row.get("details")
        if isinstance(details, str):
            try:
                details = json.loads(details)
            except ValueError:
                details = None
        ip = details.get("destination_ip") if isinstance(details, dict) else None
        if isinstance(ip, str) and ip:
            if ip not in found:
                found[ip] = geoip_service.lookup_country(ip, include_registered=True)
            if geo := found[ip]:
                row = {**row, "destination_geoip": geo}
        output.append(row)
    return output


@audit_router.get(
    "/audit/logs",
    response_model=AuditLogsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get audit logs",
)
@crud_endpoint("audit logs", "list", audit_log=False)
async def get_audit_logs(
    limit: int = Query(AUDIT_DEFAULT_LIMIT, ge=1, le=AUDIT_MAX_LIMIT),
    offset: int = Query(0, ge=0),
    status_filter: str | None = Query(
        None, alias="status", description="Filter by severity or outcome"
    ),
    event: str | None = Query(None, description="Filter by event type"),
    time_start: int | None = Query(None, description="Start timestamp (ns)"),
    time_end: int | None = Query(None, description="End timestamp (ns)"),
    source: str | None = Query(None, description="Filter by source IP or username"),
    destination: str | None = Query(None, description="Filter by destination/target"),
    exclude_events: str | None = Query(
        None,
        description=(
            "Comma-separated event_type denylist. Omit for the operator default "
            "(AUDIT_VIEW_EXCLUDED_EVENTS); pass an empty value to show every "
            "event. Excluded rows are hidden from this view only - they are "
            "never deleted, unindexed, or unlinked from the hash chain."
        ),
    ),
    exclude_statuses: str | None = Query(
        None,
        description=(
            "Comma-separated severity/outcome denylist, case-insensitive. No "
            "operator default: audit noise is a property of the event type, so "
            "hiding a whole severity is always a deliberate per-request act. "
            "Like the event denylist, it hides from this view only."
        ),
    ),
    _current_user: User = Depends(require_roles(["admin"])),
) -> dict:
    default_excluded, scan_cap, chunk = audit_view_config()
    excluded = parse_exclude_param(exclude_events, default_excluded)
    excluded_statuses = parse_status_exclude_param(exclude_statuses)

    page = await fetch_audit_page(
        limit=limit,
        offset=offset,
        min_score=time_start if time_start is not None else 0,
        max_score=time_end if time_end is not None else float("inf"),
        excluded=excluded,
        excluded_statuses=excluded_statuses,
        status=status_filter,
        event=event,
        source=source,
        destination=destination,
        scan_cap=scan_cap,
        chunk=chunk,
    )

    return {
        "logs": await run_in_threadpool(_with_destination_geoip, page.rows),
        "total": page.total,
        "limit": limit,
        "offset": offset,
        "hidden": page.hidden,
        "excluded_events": sorted(excluded),
        "excluded_default": sorted(default_excluded),
        "excluded_statuses": sorted(excluded_statuses),
        "truncated": page.truncated,
        "scanned": page.scanned,
    }


@audit_router.get(
    "/audit/event-types",
    responses=ADMIN_RESPONSES | {200: {"model": AuditEventTypesResponse}},
    status_code=status.HTTP_200_OK,
    summary="Get recent unique audit event types for auto-complete",
)
@crud_endpoint("audit event types", "get", audit_log=False)
async def get_audit_event_types(
    _current_user: User = Depends(require_roles(["admin"])),
):
    from ...cache.advanced_cache import advanced_cache

    default_excluded, _scan_cap, _chunk = audit_view_config()

    async def _compute():
        sample = await read_recent_audit_event_types()
        return {"event_types": list(sample.event_types)}

    computed = await advanced_cache.get_or_compute(
        key="cache:admin:health:audit_event_types",
        compute_fn=_compute,
        ttl=300,
        tags=["audit", "health"],
    )
    return {**computed, "default_excluded": sorted(default_excluded)}


@audit_router.get(
    "/audit/config",
    response_model=AuditConfigResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get audit log configuration settings",
)
@crud_endpoint("audit config", "get", audit_log=False)
async def get_audit_config(_current_user: User = Depends(require_roles(["admin"]))):
    config_store = get_config_store()
    audit_config = await config_store.get("audit_config") or {}
    return {
        **audit_viewer_settings(),
        "auto_cleanup_enabled": audit_config.get("auto_cleanup_enabled", True),
    }


def audit_viewer_settings() -> dict[str, Any]:
    default_excluded, scan_cap, _chunk = audit_view_config()

    return {
        "default_limit": AUDIT_DEFAULT_LIMIT,
        "max_limit": AUDIT_MAX_LIMIT,
        "retention_days": TTL_SECURITY_EVENT // 86400,
        "auth_retention_days": TTL_AUTH_ATTEMPT // 86400,
        "excluded_events_default": sorted(default_excluded),
        "scan_cap": scan_cap,
    }
