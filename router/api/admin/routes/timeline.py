from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status

from ...auth import require_admin
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.logging.audit_entities import normalize_entity_id
from ..models.responses import TimelineResponse
from ._audit_query import audit_view_config
from ._common import crud_endpoint
from ._timeline_query import (
    CATEGORIES,
    TIMELINE_DEFAULT_LIMIT,
    TIMELINE_MAX_LIMIT,
    device_macs,
    fetch_timeline,
)

timeline_router = APIRouter(
    tags=["Timeline"],
    dependencies=[Depends(require_admin)],
)


def _zone_names() -> dict[str, str]:
    try:
        from ...network.zones import zone_manager

        return {zid: str(z.zone_name) for zid, z in zone_manager.zones.items()}
    except Exception:  # noqa: BLE001
        return {}


async def _device_names(macs: set[str]) -> dict[str, str]:
    if not macs:
        return {}
    try:
        from ...core.database_keys import DatabaseKeys
        from ...devices.identity import resolve_identities

        identities = await resolve_identities(sorted(macs))
        names: dict[str, str] = {}
        for mac in macs:
            identity = identities.get(DatabaseKeys.normalize_mac_for_key(mac))
            if identity is not None and identity.name:
                names[mac] = identity.name
        return names
    except Exception:  # noqa: BLE001
        return {}


@timeline_router.get(
    "/timeline/{kind}/{entity_id}",
    response_model=TimelineResponse,
    responses=ADMIN_RESPONSES | {400: {"description": "Invalid entity id"}},
    status_code=status.HTTP_200_OK,
    summary="History of one user, device or zone",
)
@crud_endpoint("timeline", "get", audit_log=False)
async def get_timeline(
    kind: Literal["user", "device", "zone"],
    entity_id: str,
    before: str | None = Query(
        None,
        max_length=200,
        description="Cursor: the previous answer's next_before",
    ),
    limit: int = Query(TIMELINE_DEFAULT_LIMIT, ge=1, le=TIMELINE_MAX_LIMIT),
    category: str | None = Query(
        None,
        description="Comma-separated: sign_in, zone, address, security, change",
    ),
) -> TimelineResponse:
    normalized = normalize_entity_id(kind, entity_id)
    if normalized is None:
        raise HTTPException(status_code=400, detail="invalid_entity_id")
    categories = {
        part.strip()
        for part in (category or "").split(",")
        if part.strip() in CATEGORIES
    }
    _excluded, scan_cap, chunk = audit_view_config()
    page = await fetch_timeline(
        kind=kind,
        entity_id=normalized,
        before=before,
        limit=limit,
        categories=categories,
        scan_cap=scan_cap,
        chunk=chunk,
    )
    macs = device_macs(page.entries)
    if kind == "device":
        macs.add(normalized)
    return TimelineResponse(
        kind=kind,
        entity_id=normalized,
        entries=page.entries,
        has_more=page.has_more,
        next_before=page.next_before,
        scan_limited=page.scan_limited,
        zone_names=_zone_names(),
        device_names=await _device_names(macs),
    )
