#!/usr/bin/env python3

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import require_recent_webauthn
from ...core.config import get_config
from ...core.exceptions import (
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus

_logger = get_module_logger(__name__)


traffic_destinations_router = APIRouter(
    prefix="/traffic-destinations",
    tags=["Traffic Destinations"],
    dependencies=[Depends(require_admin)],
)


class TrafficDestinationItem(BaseModel):
    domain: str | None = Field(
        None, description="Destination domain (SNI/DNS) when known, else null."
    )
    ip: str = Field(..., description="Destination IP address.")
    bytes_out: int = Field(0, description="Bytes sent device -> destination (upload).")
    bytes_in: int = Field(
        0, description="Bytes received destination -> device (download)."
    )
    conn_count: int = Field(0, description="Distinct tracked flows observed.")
    first_seen: str | None = None
    last_seen: str | None = None
    country_code: str = "XX"
    country_name: str = "Local / Private"
    country_source: Literal["registered"] | None = Field(
        None, description="Set when GeoIP only knows the country of IP registration."
    )
    traffic_class: Literal["internet", "local", "router"] | None = Field(
        None,
        alias="class",
        description=(
            "'internet' (public address), 'local' (another LAN address) or "
            "'router' (the router itself)."
        ),
    )

    model_config = {"populate_by_name": True}


class TrafficTopTalker(BaseModel):
    device_id: str
    total_bytes: int
    identity: dict[str, Any] | None = Field(
        None,
        description=(
            "Shared device identity (api/devices/identity.py) for device_id — "
            "name, vendor, device_type, icon — so the page labels the top "
            "talker the same way the Devices tab does. Null when unresolvable."
        ),
    )


class TrafficSummary(BaseModel):
    total_bytes_out: int = 0
    total_bytes_in: int = 0
    unique_destinations: int = 0
    total_connections: int = 0
    top_talker: TrafficTopTalker | None = None


class TrafficClassTotals(BaseModel):
    bytes_out: int = 0
    bytes_in: int = 0
    connections: int = 0


class TrafficSeriesPoint(BaseModel):
    start: str = Field(..., description="ISO-8601 start of the time bucket.")
    bytes_out: int = 0
    bytes_in: int = 0


class TrafficWindow(BaseModel):
    hours: int = Field(..., description="Requested period, clamped to retention.")
    since: str = Field(..., description="Start of the period (bucket-aligned).")
    until: str = Field(..., description="End of the period (the read time).")
    bucket_seconds: int = Field(..., description="Width of one time bucket.")
    retention_hours: int = Field(..., description="Longest period available.")
    history_since: str | None = Field(
        None,
        description=(
            "Start of the oldest bucket holding data inside the period; later "
            "than 'since' when history does not reach back that far."
        ),
    )


class TrafficDestinationsResponse(BaseModel):
    device_id: str = Field(..., description="Resolved device id ('all' or a MAC/ip:*).")
    items: list[TrafficDestinationItem]
    count: int
    summary: TrafficSummary
    top_talkers: list[TrafficTopTalker] = Field(default_factory=list)
    by_class: dict[str, TrafficClassTotals] = Field(
        default_factory=dict,
        description="Period totals per destination class, whatever was selected.",
    )
    series: list[TrafficSeriesPoint] = Field(
        default_factory=list,
        description="Period totals per time bucket for the selected classes.",
    )
    classes: list[str] = Field(
        default_factory=list, description="Destination classes the figures cover."
    )
    source: Literal["devices", "router", "device"] = Field(
        "devices",
        description=(
            "Whose traffic: every household device, the router's own, or the "
            "one device named by device_id."
        ),
    )
    window: TrafficWindow | None = None
    volume_basis: Literal["since_first_seen"] = Field(
        "since_first_seen",
        description=(
            "Per-destination bytes are totals since the destination was first "
            "seen; the summary, by_class and series cover the window exactly."
        ),
    )
    enabled: bool = Field(
        ..., description="Whether traffic accounting collection is enabled."
    )
    mode: Literal["off", "aggregate", "per-device"] = Field(
        "off",
        description=(
            "Collection mode: 'off' (nothing), 'aggregate' (network-wide totals, "
            "no per-device data), 'per-device' (full per-device history)."
        ),
    )
    conntrack_acct_warning: bool = Field(
        False,
        description=(
            "True when conntrack reports flows but all byte counters are zero "
            "(net.netfilter.nf_conntrack_acct is off) — explains zero volume."
        ),
    )
    aggregated_at: str | None = None


def _traffic_destination_device_id(
    source: str, mode: str, device_mac: str | None
) -> str | None:
    from ...core.database_keys import DatabaseKeys

    if source == "router":
        return DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID
    if mode == "aggregate":
        return DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
    if device_mac:
        from ...infrastructure.validation.validators.unified import validate_mac_address

        normalized = validate_mac_address(device_mac)
        if not normalized:
            raise HTTPValidationError(detail=_("Invalid MAC address."))
        return normalized
    return None


async def _limit_traffic_destination_view(username: str, max_requests: int) -> None:
    import time as _time

    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:traffic_destinations:{username}",
        max_requests=max_requests,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - _time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before requesting "
                "traffic destinations again."
            )
            % {"remaining": remaining},
        )


async def _read_traffic_destination_aggregate(
    device_id: str | None,
    limit: int,
    direction: str,
    hours: int | None,
    classes: tuple[str, ...],
) -> dict[str, Any]:
    result: dict[str, Any]
    try:
        from ...network.traffic_accounting.aggregator import (
            traffic_destinations_aggregator,
        )

        result = await traffic_destinations_aggregator.get_cached(
            device_id,
            limit=limit,
            direction=direction,
            hours=hours,
            classes=classes,
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"traffic_destinations: aggregate failed: {exc!r}")
        result = {
            "device_id": device_id or "all",
            "items": [],
            "count": 0,
            "summary": {
                "total_bytes_out": 0,
                "total_bytes_in": 0,
                "unique_destinations": 0,
                "total_connections": 0,
                "top_talker": None,
            },
            "aggregated_at": None,
        }
    return result.copy()


async def _label_traffic_destination_talkers(result: dict[str, Any]) -> None:
    try:
        from ...devices.identity import resolve_identity_for_device_id

        summary = result.get("summary")
        if isinstance(summary, dict) and isinstance(summary.get("top_talker"), dict):
            top_talker = summary["top_talker"].copy()
            result["summary"] = {**summary, "top_talker": top_talker}
        else:
            top_talker = None

        entries = result.get("top_talkers") or []
        if isinstance(entries, list):
            entries = [
                entry.copy() if isinstance(entry, dict) else entry for entry in entries
            ]
            if entries:
                result["top_talkers"] = entries
        talkers = [entry for entry in entries if isinstance(entry, dict)]
        if top_talker is not None:
            talkers.append(top_talker)

        identities: dict[str, dict[str, Any] | None] = {}
        for entry in talkers:
            if not entry.get("device_id") or entry.get("identity"):
                continue
            device_id = str(entry["device_id"])
            if device_id not in identities:
                identity = await resolve_identity_for_device_id(device_id)
                identities[device_id] = (
                    identity.to_public_dict() if identity is not None else None
                )
            if identities[device_id] is not None:
                entry["identity"] = identities[device_id]
    except Exception as exc:
        _logger.debug(f"traffic_destinations: top talker identity skipped: {exc!r}")


async def _traffic_conntrack_accounting_warning(mode: str) -> bool:
    try:
        from ...network.traffic_accounting.collector import (
            no_byte_accounting_reported,
        )

        return mode != "off" and await no_byte_accounting_reported()
    except Exception:  # noqa: BLE001
        return False


@traffic_destinations_router.get(
    "",
    response_model=TrafficDestinationsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List destination byte volume for a device (or all devices)",
)
async def list_traffic_destinations(
    current_user: User = Depends(require_roles(["admin"])),
    device_mac: str | None = Query(
        None, description="Filter to one device by MAC; omit for all devices."
    ),
    direction: Literal["upload", "download", "both"] = Query("both"),
    limit: int = Query(50, ge=1, le=500),
    hours: Annotated[
        int | None,
        Query(ge=1, description="Period in hours; omitted = whole retention."),
    ] = None,
    types: Annotated[
        str | None,
        Query(
            max_length=64,
            description=(
                "Comma-separated destination classes: internet, local, router. "
                "Omitted = all."
            ),
        ),
    ] = None,
    source: Annotated[
        Literal["devices", "router"],
        Query(description="'devices' (household) or 'router' (its own traffic)."),
    ] = "devices",
) -> dict[str, Any]:
    from ...core.database_keys import DatabaseKeys
    from ...network.traffic_accounting.classify import normalize_classes

    mon = get_config().monitoring
    mode = mon.TRAFFIC_ACCT_MODE
    if mode == "off":
        from ...core.config import IS_DEVELOPMENT

        if IS_DEVELOPMENT:
            from api.dev.seed import _seed_is_enabled

            if _seed_is_enabled():
                mode = "per-device"

    bounded = max(1, min(int(limit), int(mon.TRAFFIC_ACCT_TOP_N), 500))
    await _limit_traffic_destination_view(
        current_user.username, int(mon.TRAFFIC_ACCT_VIEW_RATE_PER_MIN)
    )
    classes = normalize_classes(types)
    device_id = _traffic_destination_device_id(source, mode, device_mac)
    result = await _read_traffic_destination_aggregate(
        device_id, bounded, direction, hours, classes
    )

    try:
        await audit_logger.log_security_event(
            event_type="security.traffic_destinations_viewed",
            username=current_user.username,
            details={
                "device_mac": device_mac,
                "direction": direction,
                "limit": bounded,
                "hours": hours,
                "types": list(classes),
                "source": source,
                "count_returned": result.get("count", 0),
            },
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"traffic_destinations: audit emit failed: {exc!r}")

    result["enabled"] = mode != "off"
    result["mode"] = mode
    result["source"] = (
        source
        if source == "router"
        or device_id in (None, DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID)
        else "device"
    )
    await _label_traffic_destination_talkers(result)
    result["conntrack_acct_warning"] = await _traffic_conntrack_accounting_warning(mode)
    return result


class TrafficFlowItem(BaseModel):
    ts_bucket: int = Field(..., description="Unix-hour bucket index (epoch // 3600).")
    bucket_start: str = Field(..., description="ISO-8601 start of the hour bucket.")
    domain: str | None = None
    ip: str
    bytes_out: int = 0
    bytes_in: int = 0
    conn_count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    country_code: str = "XX"
    country_name: str = "Local / Private"
    country_source: Literal["registered"] | None = None


class TrafficFlowsSummary(BaseModel):
    total_bytes_out: int = 0
    total_bytes_in: int = 0
    unique_buckets: int = 0
    total_connections: int = 0
    omitted_destinations: int = 0


class TrafficFlowsResponse(BaseModel):
    device_id: str
    since_ts: int
    until_ts: int
    buckets_returned: int
    items: list[TrafficFlowItem]
    count: int
    summary: TrafficFlowsSummary
    aggregated_at: str | None = None


@traffic_destinations_router.get(
    "/flows",
    response_model=TrafficFlowsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Per-flow destination history for a device (forensic preset)",
)
async def list_traffic_flows(
    current_user: User = Depends(require_roles(["admin"])),
    device_mac: str = Query(
        ..., description="Required: target device MAC for forensic replay."
    ),
    since_ts: int = Query(
        ..., ge=0, description="Window start as a unix-hour bucket (epoch // 3600)."
    ),
    until_ts: int = Query(
        ..., ge=0, description="Window end as a unix-hour bucket (inclusive)."
    ),
    direction: Literal["upload", "download", "both"] = Query("both"),
    limit: int = Query(50, ge=1, le=500),
) -> dict[str, Any]:
    mon = get_config().monitoring
    if not mon.flow_enabled:
        raise HTTPNotFoundError(
            detail=_(
                "Forensic flow records are unavailable — enable "
                "TRAFFIC_ACCT_PRESET='forensic' in Settings → Privacy."
            ),
        )
    if until_ts < since_ts:
        raise HTTPValidationError(detail=_("until_ts must be >= since_ts."))

    from ...infrastructure.validation.validators.unified import validate_mac_address

    normalized = validate_mac_address(device_mac)
    if not normalized:
        raise HTTPValidationError(detail=_("Invalid MAC address."))

    bounded = max(1, min(int(limit), int(mon.TRAFFIC_ACCT_TOP_N), 500))

    from ...network.traffic_accounting.aggregator import (
        traffic_destinations_aggregator,
    )

    try:
        result = await traffic_destinations_aggregator.aggregate_flows_for_device(
            normalized,
            since_ts=since_ts,
            until_ts=until_ts,
            limit=bounded,
            direction=direction,
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"traffic_flows: aggregate failed: {exc!r}")
        raise HTTPValidationError(detail=_("Flow aggregate failed."))

    try:
        await audit_logger.log_security_event(
            event_type="security.traffic_flows_viewed",
            username=current_user.username,
            details={
                "device_mac": normalized,
                "since_ts": since_ts,
                "until_ts": until_ts,
                "direction": direction,
                "limit": bounded,
                "count_returned": result.get("count", 0),
                "forensic_mode": True,
            },
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"traffic_flows: audit emit failed: {exc!r}")

    return result


@traffic_destinations_router.delete(
    "/flows",
    responses=ADMIN_RESPONSES
    | {
        503: {
            "model": ErrorEnvelope,
            "description": "Flow deletion could not be confirmed.",
        }
    },
    status_code=status.HTTP_200_OK,
    summary="Active wipe of every traffic:flow:* key (forensic preset)",
)
async def wipe_traffic_flows(
    current_user: User = Depends(require_recent_webauthn(max_age_sec=300)),
    confirm: bool = Query(False, description="Must be true — confirms the wipe."),
) -> dict[str, Any]:
    if not confirm:
        raise HTTPValidationError(detail=_("Refused: confirm=true is required."))

    from ...core.database import db
    from ...core.database_keys import DatabaseKeys

    if not (
        hasattr(db, "redis_backend")
        and db.redis_backend.client is not None
        and await db._should_attempt_redis()
    ):
        raise HTTPServiceUnavailableError(detail=_("Flow wipe encountered an error."))

    client = db.redis_backend.client
    deleted = 0
    scanned = 0
    chunk: list[str] = []
    patterns = (
        f"{DatabaseKeys.TRAFFIC_FLOW_PREFIX}*",
        f"{DatabaseKeys.TRAFFIC_FLOW_INDEX_PREFIX}*",
        f"{DatabaseKeys.TRAFFIC_FLOW_HOURS_PREFIX}*",
    )
    try:
        for pattern in patterns:
            async for raw_key in client.scan_iter(match=pattern, count=500):
                scanned += 1
                key = raw_key.decode() if isinstance(raw_key, bytes) else str(raw_key)
                chunk.append(key)
                if len(chunk) >= 500:
                    deleted += int(await client.unlink(*chunk))
                    chunk = []
            if chunk:
                deleted += int(await client.unlink(*chunk))
                chunk = []
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"traffic_flows wipe failed: {exc!r}")
        raise HTTPServiceUnavailableError(
            detail=_("Flow wipe encountered an error.")
        ) from exc

    try:
        await audit_logger.log_security_event(
            event_type="privacy.forensic_active_wipe",
            username=current_user.username,
            details={"scanned": scanned, "deleted": deleted},
            severity="high",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"forensic_active_wipe audit emit failed: {exc!r}")

    return {"deleted": deleted, "scanned": scanned}


class TrafficHistoryResponse(BaseModel):

    device_id: str
    range: str
    step_seconds: int
    since: str
    until: str
    points: list[dict[str, Any]]
    history_days: int
    first_data_at: str | None = None
    enabled: bool = True
    alerts: list[dict[str, Any]] = Field(default_factory=list)
    sign_ins: list[dict[str, Any]] = Field(default_factory=list)


async def _device_alert_marks(mac: str, since: str) -> list[dict[str, Any]]:
    from ...detection.anomaly_detector import anomaly_detector

    marks = []
    for alert in await anomaly_detector.get_active_alerts():
        md = alert.metadata or {}
        if str((md.get("subject") or {}).get("mac") or "").lower() != mac:
            continue
        last = md.get("last_detected_at") or alert.detected_at.isoformat()
        if last < since:
            continue
        marks.append(
            {
                "id": alert.id,
                "first": md.get("first_detected_at") or alert.detected_at.isoformat(),
                "last": last,
                "severity": alert.severity.value,
            }
        )
    return marks


@traffic_destinations_router.get(
    "/history",
    response_model=TrafficHistoryResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="One device's traffic volume over time, with alerts and sign-ins",
)
async def get_traffic_history(
    device_mac: Annotated[str, Query(max_length=32)],
    range_key: Annotated[
        Literal["1h", "24h", "7d", "30d"], Query(alias="range")
    ] = "24h",
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from datetime import datetime

    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.traffic_accounting.history import device_history
    from ._timeline_query import sign_ins_between

    mac = validate_mac_address(device_mac)
    if not mac:
        raise HTTPValidationError(detail=_("Invalid MAC address."))
    mac = mac.lower()
    mon = get_config().monitoring
    await _limit_traffic_destination_view(
        current_user.username, int(mon.TRAFFIC_ACCT_VIEW_RATE_PER_MIN)
    )
    result = await device_history(mac, range_key)
    result["enabled"] = mon.TRAFFIC_ACCT_MODE == "per-device"
    try:
        result["alerts"] = await _device_alert_marks(mac, result["since"])
    except Exception as exc:  # noqa: BLE001
        _logger.debug("traffic history: alerts unavailable: %s", exc)
    try:
        since_ns = int(datetime.fromisoformat(result["since"]).timestamp() * 1e9)
        until_ns = int(datetime.fromisoformat(result["until"]).timestamp() * 1e9)
        result["sign_ins"] = [
            {
                "at": e["timestamp"],
                "actor": e.get("actor"),
                "event_type": e["event_type"],
            }
            for e in await sign_ins_between(mac, since_ns, until_ns)
        ]
    except Exception as exc:  # noqa: BLE001
        _logger.debug("traffic history: sign-ins unavailable: %s", exc)
    try:
        await audit_logger.log_security_event(
            event_type="security.traffic_history_viewed",
            username=current_user.username,
            details={"device_mac": mac, "range": range_key},
            severity="low",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"traffic_history: audit emit failed: {exc!r}")
    return result


__all__ = ["traffic_destinations_router"]
