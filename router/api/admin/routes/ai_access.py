#!/usr/bin/env python3

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Path, Query, status
from pydantic import ValidationError

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import get_user_by_username, verify_csrf_token_state_changing
from ...auth.roles.store import schedule_dns_reapply
from ...core.exceptions import HTTPNotFoundError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.ai_access import service as ai_service
from ...network.ai_access.catalog import AICatalog, load_catalog
from ...network.ai_access.models import AIAccessRule, AIAccessRuleInput
from ...network.ai_access.planner import decide
from ...network.ai_access.service import audit_target_details
from ...network.ai_access.usage import (
    attach_devices,
    read_usage_with_daily,
    retention_days,
    summarise_usage,
    usage_enabled,
)
from ...network.dns_filter.device_keys import normalize_device_key

_logger = get_module_logger(__name__)

ai_access_router = APIRouter(
    tags=["AI Access"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_RULE_ID = Path(..., pattern=r"^[0-9a-f]{16}$")


def _catalog_view(catalog: AICatalog) -> dict[str, Any]:
    return {
        "version": catalog.version,
        "source": catalog.source,
        "groups": catalog.groups,
        "services": [
            {
                "id": s.service_id,
                "name": s.name,
                "vendor": s.vendor,
                "group": s.group,
                "domains": list(s.domains),
                "note": s.note,
                "in_page": s.in_page,
            }
            for s in catalog.services
        ],
    }


async def _check_target(rule: AIAccessRule) -> None:
    if rule.scope == "zone":
        from ...network.zones.manager import zone_manager

        zones = {z.zone_id for z in await zone_manager.list_zones()}
        if rule.target not in zones:
            raise HTTPValidationError(detail=_("Unknown zone"))
    elif rule.scope == "role":
        from ...auth.roles.store import role_store

        if not await role_store.exists(rule.target or ""):
            raise HTTPValidationError(detail=_("Unknown role"))
    elif rule.scope == "user":
        if not await get_user_by_username(rule.target or ""):
            raise HTTPValidationError(detail=_("Unknown user"))


async def _apply(reason: str) -> None:
    try:
        await ai_service.reconcile(force=True)
    except Exception as exc:
        _logger.error("AI access reconcile after %s failed: %s", reason, exc)
    schedule_dns_reapply(f"ai-access:{reason}")
    from ..pwa import invalidate_dashboard_cache

    invalidate_dashboard_cache(panels=["ai_summary"])


@ai_access_router.get(
    "/ai-access",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="AI access rules, the service catalogue and the last apply",
)
async def get_ai_access(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    policy = await ai_service.load_policy()
    return {
        "success": True,
        "rules": [r.model_dump(mode="json") for r in policy.rules],
        "catalog": _catalog_view(load_catalog()),
        "status": await ai_service.status(),
        "usage": {"enabled": usage_enabled(), "retention_days": retention_days()},
    }


@ai_access_router.put(
    "/ai-access/rules",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Create or replace the AI rule of one scope and target",
)
async def put_ai_access_rule(
    body: AIAccessRuleInput,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        rule = AIAccessRule(**body.model_dump())
    except ValidationError as exc:
        raise HTTPValidationError(detail=str(exc.errors()[0].get("msg"))) from exc
    catalog = load_catalog()
    unknown = [s for s in rule.services if catalog.get(s) is None]
    if unknown:
        raise HTTPValidationError(
            detail=_("Unknown AI service: {ids}").format(ids=", ".join(unknown))
        )
    await _check_target(rule)
    try:
        policy = await ai_service.upsert_rule(rule, current_user.username)
    except ValueError as exc:
        raise HTTPValidationError(detail=str(exc)) from exc
    saved = policy.rule_for(rule.scope, rule.target)
    await _apply(f"{rule.scope}:{rule.target or 'all'}")
    await audit_logger.log_security_event(
        event_type="ai_access_rule_saved",
        username=current_user.username,
        details={
            "rule_id": saved.rule_id if saved else None,
            "scope": rule.scope,
            "target": rule.target,
            "mode": rule.mode,
            "services": rule.services,
            "scheduled": rule.schedule is not None,
            "enabled": rule.enabled,
            **audit_target_details(rule.scope, rule.target),
        },
        severity="medium",
    )
    return {
        "success": True,
        "rule": saved.model_dump(mode="json") if saved else None,
        "status": await ai_service.status(),
    }


@ai_access_router.delete(
    "/ai-access/rules/{rule_id}",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Delete one AI rule",
)
async def delete_ai_access_rule(
    rule_id: str = _RULE_ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    gone = await ai_service.delete_rule(rule_id, current_user.username)
    if gone is None:
        raise HTTPNotFoundError(detail=_("Rule not found"))
    await _apply(f"delete:{rule_id}")
    await audit_logger.log_security_event(
        event_type="ai_access_rule_deleted",
        username=current_user.username,
        details={
            "rule_id": rule_id,
            "scope": gone.scope,
            "target": gone.target,
            **audit_target_details(gone.scope, gone.target),
        },
        severity="medium",
    )
    return {"success": True, "status": await ai_service.status()}


@ai_access_router.get(
    "/ai-access/preview",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Which AI services a zone / person / device may reach now",
)
async def preview_ai_access(
    zone_id: str | None = Query(None, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
    username: str | None = Query(None, max_length=128),
    device_uuid: str | None = Query(
        None, max_length=36, description="Device MAC, or a certificate device uuid"
    ),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    device_key: str | None = None
    if device_uuid:
        device_key = normalize_device_key(device_uuid)
        if device_key is None:
            raise HTTPValidationError(detail=_("Unknown device"))
    roles: list[str] = []
    if username:
        row = await get_user_by_username(username)
        if not row:
            raise HTTPNotFoundError(detail=_("Unknown user"))
        roles = list(row.get("policy_roles") or [])
    _policy, catalog, plan = await ai_service.current_plan(datetime.now(UTC))
    services = []
    for svc in catalog.services:
        allowed, rule_id = decide(
            plan,
            catalog,
            svc.service_id,
            zone_id=zone_id,
            roles=roles,
            username=username,
            device_uuid=device_key,
        )
        services.append({"id": svc.service_id, "allowed": allowed, "rule_id": rule_id})
    return {"success": True, "roles": roles, "services": services}


@ai_access_router.get(
    "/ai-access/usage",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="AI services asked for per device over the last days",
)
async def ai_access_usage(
    days: int = Query(7, ge=1, le=90),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    rows, daily = await read_usage_with_daily(days)
    await attach_devices(rows)
    return {
        "success": True,
        "enabled": usage_enabled(),
        "days": len(daily),
        "rows": rows,
        "daily": daily,
        "summary": summarise_usage(rows),
    }


__all__ = ["ai_access_router"]
