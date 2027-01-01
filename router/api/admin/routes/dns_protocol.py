#!/usr/bin/env python3

import time

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.dns_filter.dns_protocol_manager import dns_protocol_manager
from ...network.dns_filter.dns_protocol_models import (
    ApplyResponse,
    DNSApplyAuditEventResponse,
    DNSApplyAuditEventsResponse,
    DNSProtocolSettingsResponse,
    DNSProtocolSettingsUpdate,
    DNSProtocolSettingsUpdateResponse,
    DNSProtocolStatusResponse,
    DNSSECStatusResponse,
    InsecureDomainAdd,
    InsecureDomainListResponse,
    InsecureDomainResponse,
    ResolverHealthResponse,
    ResolverPreset,
    ResolverPresetsResponse,
    ResolverReorder,
    UpstreamResolverBatchResponse,
    UpstreamResolverCreate,
    UpstreamResolverListResponse,
    UpstreamResolverResponse,
    UpstreamResolverUpdate,
)
from ...network.dns_filter.encrypted_dns_zones import DoQUnsupportedError
from ._common import crud_endpoint

dns_protocol_router = APIRouter(
    tags=["DNS Protocol"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

from api.i18n import _

from ...core.config import _get_system_value

_TYPED_HTTP_ERRORS = (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)

_apply_rate_limit_seconds = _get_system_value("DNS_APPLY_RATE_LIMIT_SECONDS", 30, int)

from ...infrastructure.middleware.rate_limiting.redis_limiter import (  # noqa: E402
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import (  # noqa: E402
    RateLimitStatus,
)

_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


async def _check_apply_rate_limit() -> tuple[bool, int]:
    status, info = await redis_rate_limiter.check_rate_limit(
        identifier="admin:dns_protocol_apply",
        max_requests=1,
        window_seconds=_apply_rate_limit_seconds,
    )
    if status == RateLimitStatus.ALLOWED:
        return (True, 0)
    reset_at = float(info.get("reset_at", 0))
    return (False, max(1, int(reset_at - time.time())))


@dns_protocol_router.get(
    "/dns-protocol/settings",
    operation_id="Admin API-get_dns_protocol_settings",
    response_model=DNSProtocolSettingsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get DNS protocol settings",
)
async def get_settings(
    current_user: User = Depends(require_roles(["admin"])),
) -> DNSProtocolSettingsResponse:
    try:
        settings = await dns_protocol_manager.get_settings()
        return DNSProtocolSettingsResponse(success=True, settings=settings)
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting protocol settings: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.put(
    "/dns-protocol/settings",
    operation_id="Admin API-update_dns_protocol_settings",
    response_model=DNSProtocolSettingsUpdateResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update DNS protocol settings",
)
@crud_endpoint("DNS protocol settings", "update")
async def update_settings(
    request: DNSProtocolSettingsUpdate,
    current_user: User = Depends(require_roles(["admin"])),
) -> DNSProtocolSettingsUpdateResponse:
    try:
        settings = await dns_protocol_manager.update_settings(
            request, updated_by=current_user.username
        )
        get_module_logger(__name__).info(
            f"DNS protocol settings updated by {current_user.username}"
        )
        return DNSProtocolSettingsUpdateResponse(
            success=True, message=_("Settings updated"), settings=settings
        )
    except DoQUnsupportedError as e:
        raise HTTPValidationError(
            detail=_(
                "DNS-over-QUIC cannot be enabled: this router's DNS resolver "
                "was built without QUIC support. DNS-over-HTTPS is available."
            )
        ) from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating protocol settings: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.get(
    "/dns-protocol/resolvers",
    response_model=UpstreamResolverListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all upstream resolvers sorted by priority",
)
async def list_resolvers(
    current_user: User = Depends(require_roles(["admin"])),
) -> UpstreamResolverListResponse:
    try:
        resolvers = await dns_protocol_manager.list_resolvers()
        return UpstreamResolverListResponse(
            success=True, resolvers=resolvers, total=len(resolvers)
        )
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing resolvers: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.post(
    "/dns-protocol/resolvers",
    response_model=UpstreamResolverResponse,
    status_code=201,
    responses=WRITE_RESPONSES,
    summary="Add a custom upstream resolver",
)
async def add_resolver(
    request: UpstreamResolverCreate,
    current_user: User = Depends(require_roles(["admin"])),
) -> UpstreamResolverResponse:
    from ...infrastructure.logging.audit_logger import audit_logger
    from ...network.dns_filter.dns_protocol_models import _is_public_ip

    try:
        resolver = await dns_protocol_manager.add_resolver(request)
        get_module_logger(__name__).info(
            f"Resolver added by {current_user.username}: {resolver.name}"
        )
        is_external = _is_public_ip(resolver.address)
        await audit_logger.log_security_event(
            event_type=(
                "dns_resolver_created_external"
                if is_external
                else "dns_resolver_created"
            ),
            username=current_user.username,
            details={
                "name": resolver.name,
                "protocol": resolver.protocol,
                "address": resolver.address,
                "tls_hostname": resolver.tls_hostname,
                "is_public_ip": is_external,
                "confirm_external": request.confirm_external,
            },
            severity="critical" if is_external else "high",
        )
        return UpstreamResolverResponse(
            success=True,
            message=_("Resolver '%(name)s' added") % {"name": resolver.name},
            resolver=resolver,
        )
    except Exception as e:
        get_module_logger(__name__).error(f"Error adding resolver: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.put(
    "/dns-protocol/resolvers/{resolver_id}",
    response_model=UpstreamResolverResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update an upstream resolver",
)
async def update_resolver(
    request: UpstreamResolverUpdate,
    resolver_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> UpstreamResolverResponse:
    from pydantic import ValidationError

    from ...infrastructure.logging.audit_logger import audit_logger
    from ...network.dns_filter.dns_protocol_models import _is_public_ip

    try:
        resolver = await dns_protocol_manager.update_resolver(resolver_id, request)
        if not resolver:
            raise HTTPNotFoundError(detail=_("Resolver not found"))

        is_external = _is_public_ip(resolver.address)
        await audit_logger.log_security_event(
            event_type=(
                "dns_resolver_updated_external"
                if is_external
                else "dns_resolver_updated"
            ),
            username=current_user.username,
            details={
                "resolver_id": resolver_id,
                "name": resolver.name,
                "protocol": resolver.protocol,
                "address": resolver.address,
                "tls_hostname": resolver.tls_hostname,
                "is_public_ip": is_external,
                "confirm_external": request.confirm_external,
            },
            severity="critical" if is_external else "high",
        )
        return UpstreamResolverResponse(
            success=True,
            message=_("Resolver '%(name)s' updated") % {"name": resolver.name},
            resolver=resolver,
        )
    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except ValidationError as ve:
        first_msg = (
            ve.errors()[0].get("msg", "Invalid resolver update")
            if ve.errors()
            else "Invalid resolver update"
        )
        raise HTTPValidationError(detail=_(first_msg)) from ve
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating resolver: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.delete(
    "/dns-protocol/resolvers/{resolver_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Resolver not found."},
    },
    summary="Delete an upstream resolver",
)
async def delete_resolver(
    resolver_id: str = Path(..., pattern=_UUID_PATTERN),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    from ...infrastructure.logging.audit_logger import audit_logger

    try:
        deleted = await dns_protocol_manager.delete_resolver(resolver_id)
        if not deleted:
            raise HTTPNotFoundError(detail=_("Resolver not found"))

        await audit_logger.log_security_event(
            event_type="dns_resolver_deleted",
            username=current_user.username,
            details={"resolver_id": resolver_id},
            severity="high",
        )
        return Response(status_code=204)
    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error deleting resolver: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.post(
    "/dns-protocol/resolvers/reorder",
    response_model=UpstreamResolverBatchResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Reorder upstream resolvers by priority",
)
@crud_endpoint("DNS resolver order", "update")
async def reorder_resolvers(
    request: ResolverReorder,
    current_user: User = Depends(require_roles(["admin"])),
) -> UpstreamResolverBatchResponse:
    try:
        resolvers = await dns_protocol_manager.reorder_resolvers(request.resolver_ids)
        return UpstreamResolverBatchResponse(
            success=True, message=_("Resolvers reordered"), resolvers=resolvers
        )
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error reordering resolvers: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.get(
    "/dns-protocol/resolver-presets",
    response_model=ResolverPresetsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get available resolver presets",
)
async def get_resolver_presets(
    current_user: User = Depends(require_roles(["admin"])),
) -> ResolverPresetsResponse:
    try:
        presets = dns_protocol_manager.get_presets()
        return ResolverPresetsResponse(success=True, presets=presets)
    except Exception as e:
        get_module_logger(__name__).error(f"Error getting presets: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.post(
    "/dns-protocol/resolvers/from-preset",
    response_model=UpstreamResolverBatchResponse,
    status_code=201,
    responses=WRITE_RESPONSES,
    summary="Add resolvers from a preset (Cloudflare, Google, Quad9)",
)
@crud_endpoint("DNS resolver preset", "create")
async def add_from_preset(
    preset: ResolverPreset = Query(..., description="Preset name"),
    current_user: User = Depends(require_roles(["admin"])),
) -> UpstreamResolverBatchResponse:
    try:
        added = await dns_protocol_manager.add_from_preset(preset)
        return UpstreamResolverBatchResponse(
            success=True,
            message=_("Added %(count)s resolvers from %(preset)s")
            % {"count": len(added), "preset": preset.value},
            resolvers=added,
        )
    except Exception as e:
        get_module_logger(__name__).error(f"Error adding preset: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.post(
    "/dns-protocol/apply",
    response_model=ApplyResponse,
    status_code=202,
    responses=ADMIN_RESPONSES
    | {
        429: {
            "model": ErrorEnvelope,
            "description": "Apply rate-limited (per DNS_APPLY_RATE_LIMIT_SECONDS).",
        },
    },
    summary="Apply DNS protocol configuration to Unbound (rate limited: 1/min)",
)
@crud_endpoint("DNS protocol config", "apply")
async def apply_configuration(
    current_user: User = Depends(require_roles(["admin"])),
) -> ApplyResponse:
    allowed, remaining = await _check_apply_rate_limit()
    if not allowed:
        raise HTTPRateLimitError(
            detail=_("Rate limited. Try again in %(seconds)d seconds.")
            % {"seconds": remaining},
        )

    try:
        success, message = await dns_protocol_manager.apply_configuration()

        get_module_logger(__name__).info(
            f"DNS protocol apply by {current_user.username}: {message}"
        )
        return ApplyResponse(success=success, message=message)
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error applying configuration: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.get(
    "/dns-protocol/audit-events",
    response_model=DNSApplyAuditEventsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Recent dns_apply / dns_doq_listener / dns_port_desync audit events (last 10)",
)
async def get_recent_apply_audit_events(
    current_user: User = Depends(require_roles(["admin"])),
) -> DNSApplyAuditEventsResponse:
    try:
        return DNSApplyAuditEventsResponse(
            success=True, events=await read_dns_apply_events()
        )
    except Exception as e:  # pragma: no cover
        get_module_logger(__name__).warning("Audit-event fetch failed: %s", e)
        return DNSApplyAuditEventsResponse(success=True, events=[])


async def read_dns_apply_events(
    *, primary_only: bool = False
) -> list[DNSApplyAuditEventResponse]:
    import json

    from ...core import database
    from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

    db_ = database.db
    if primary_only:
        from ._audit_query import read_scored_index

        window = await read_scored_index(
            AUDIT_INDEX_SECURITY, 0, float("inf"), offset=0, count=50, primary_only=True
        )
        keys = [key for key, _score in window]
        payloads = await db_.mget_primary(keys) if keys else []
    else:
        keys = await db_.zrevrangebyscore(
            AUDIT_INDEX_SECURITY, 0, float("inf"), offset=0, count=50
        )
        payloads = await db_.mget(keys) if keys else []

    events: list[DNSApplyAuditEventResponse] = []
    for raw in payloads:
        if not raw:
            continue
        try:
            evt = raw if isinstance(raw, dict) else json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(evt, dict):
            continue
        evt_type = str(evt.get("event_type", ""))
        if not (
            evt_type.startswith("dns_apply")
            or evt_type.startswith("dns_doq_listener")
            or evt_type == "dns_port_desync_warning"
        ):
            continue
        events.append(
            DNSApplyAuditEventResponse(
                event_type=evt_type,
                severity=str(evt.get("severity", "info")),
                username=evt.get("username"),
                details=(
                    evt.get("details") if isinstance(evt.get("details"), dict) else {}
                ),
                timestamp=(
                    evt.get("timestamp")
                    if isinstance(evt.get("timestamp"), (int, float))
                    else None
                ),
            )
        )
        if len(events) >= 10:
            break
    return events


@dns_protocol_router.get(
    "/dns-protocol/status",
    operation_id="Admin API-get_dns_protocol_status",
    response_model=DNSProtocolStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get full DNS protocol status",
)
async def get_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> DNSProtocolStatusResponse:
    try:
        status = await dns_protocol_manager.get_status()
        return DNSProtocolStatusResponse(success=True, status=status)
    except Exception as e:
        get_module_logger(__name__).error(f"Error getting status: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.get(
    "/dns-protocol/resolvers/health",
    response_model=ResolverHealthResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Check health of all upstream resolvers",
)
async def check_resolvers_health(
    current_user: User = Depends(require_roles(["admin"])),
) -> ResolverHealthResponse:
    try:
        health = await dns_protocol_manager.check_all_resolvers_health()
        return ResolverHealthResponse(success=True, resolvers=health)
    except Exception as e:
        get_module_logger(__name__).error(f"Error checking health: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.get(
    "/dns-protocol/dnssec/status",
    response_model=DNSSECStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get DNSSEC validation status and statistics",
)
async def get_dnssec_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> DNSSECStatusResponse:
    try:
        status = await dns_protocol_manager.get_dnssec_status()
        return DNSSECStatusResponse(success=True, dnssec=status)
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting DNSSEC status: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.post(
    "/dns-protocol/dnssec/update-anchor",
    response_model=ApplyResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Refresh DNSSEC trust anchor",
)
@crud_endpoint("DNSSEC trust anchor", "update")
async def update_trust_anchor(
    current_user: User = Depends(require_roles(["admin"])),
) -> ApplyResponse:
    try:
        success, message = await dns_protocol_manager.update_trust_anchor()
        return ApplyResponse(success=success, message=message)
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error updating trust anchor: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.get(
    "/dns-protocol/dnssec/insecure-domains",
    response_model=InsecureDomainListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List DNSSEC insecure domains (exceptions)",
)
async def list_insecure_domains(
    current_user: User = Depends(require_roles(["admin"])),
) -> InsecureDomainListResponse:
    try:
        domains = await dns_protocol_manager.list_insecure_domains()
        return InsecureDomainListResponse(
            success=True, domains=domains, total=len(domains)
        )
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing insecure domains: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.post(
    "/dns-protocol/dnssec/insecure-domains",
    response_model=InsecureDomainResponse,
    status_code=201,
    responses=WRITE_RESPONSES,
    summary="Add a domain to DNSSEC insecure list",
)
@crud_endpoint("DNSSEC insecure domain", "create")
async def add_insecure_domain(
    request: InsecureDomainAdd,
    current_user: User = Depends(require_roles(["admin"])),
) -> InsecureDomainResponse:
    try:
        domains = await dns_protocol_manager.add_insecure_domain(request.domain)
        return InsecureDomainResponse(
            success=True,
            message=_("Domain '%(domain)s' added to insecure list")
            % {"domain": request.domain},
            domains=domains,
        )
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error adding insecure domain: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e


@dns_protocol_router.delete(
    "/dns-protocol/dnssec/insecure-domains/{domain}",
    status_code=204,
    response_class=Response,
    responses=WRITE_RESPONSES,
    summary="Remove a domain from DNSSEC insecure list",
)
@crud_endpoint("DNSSEC insecure domain", "delete")
async def remove_insecure_domain(
    domain: str = Path(..., min_length=1),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    try:
        removed = await dns_protocol_manager.remove_insecure_domain(domain)
        if not removed:
            raise HTTPValidationError(
                detail=_(
                    "Domain not found or cannot be removed (gadnet.local is required)"
                ),
            )

        return Response(status_code=204)
    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error removing insecure domain: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_(
                "DNS service temporarily unavailable. Check router logs or restart the DNS service."
            )
        ) from e
