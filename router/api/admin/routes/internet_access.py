#!/usr/bin/env python3

from __future__ import annotations

from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, status
from pydantic import ValidationError

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import get_user_by_username, verify_csrf_token_state_changing
from ...auth.models import WeeklySchedule
from ...core.exceptions import HTTPNotFoundError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.internet_access import service
from ...network.internet_access.catalog import choices, validate_services
from ...network.internet_access.learning import suggestions
from ...network.internet_access.models import (
    InternetPreviewResponse,
    InternetProfile,
    InternetProfileInput,
    InternetRule,
    InternetRuleInput,
    RulePrecondition,
)
from ...network.internet_access.planner import decide
from ...network.internet_access.templates import load_templates

_logger = get_module_logger(__name__)

internet_access_router = APIRouter(
    tags=["Internet Access"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_ID = Path(..., pattern=r"^[0-9a-f]{16}$")


def _first_error(exc: ValidationError | ValueError) -> str:
    if isinstance(exc, ValidationError):
        errors = exc.errors()
        if errors:
            return str(errors[0].get("msg"))
    return str(exc)


async def _zone_ids() -> set[str]:
    from ...network.zones.manager import zone_manager

    return {z.zone_id for z in await zone_manager.list_zones()}


async def _apply(reason: str) -> bool:
    try:
        return await service.reconcile(force=True) is not None
    except Exception as exc:  # noqa: BLE001
        _logger.error(f"internet access apply after {reason} failed: {exc}")
        return False


@internet_access_router.get(
    "/internet-access",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Internet access profiles, rules, templates and the last apply",
)
async def get_internet_access(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    policy = await service.load_policy()
    return {
        "success": True,
        "schedule_timezone": WeeklySchedule().timezone,
        "profiles": [p.model_dump(mode="json") for p in policy.profiles],
        "rules": [r.model_dump(mode="json") for r in policy.rules],
        "templates": load_templates(),
        "service_catalog": choices(),
        "dns_lists": await service.dns_list_choices(),
        "status": await service.status(),
    }


@internet_access_router.put(
    "/internet-access/rules",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Create or replace the internet rule of one zone, role, person or device",
)
async def put_internet_rule(
    body: InternetRuleInput,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        if body.mode == "games_vod":
            body.services = validate_services(body.services)
        rule = InternetRule(**body.model_dump())
    except (ValidationError, ValueError) as exc:
        raise HTTPValidationError(detail=_first_error(exc)) from exc
    if rule.scope == "zone" and rule.target not in await _zone_ids():
        raise HTTPValidationError(detail=_("Unknown zone"))
    if rule.scope == "role":
        from ...auth.roles.store import role_store

        if not await role_store.exists(rule.target):
            raise HTTPValidationError(detail=_("Unknown role"))
    if rule.scope == "user" and not await get_user_by_username(rule.target):
        raise HTTPValidationError(detail=_("Unknown user"))
    if rule.mode in ("allowlist", "games_vod") and not (rule.profiles or rule.services):
        raise HTTPValidationError(
            detail=_("Choose at least one profile, or block the internet instead.")
        )
    try:
        if body._precondition is None:
            policy = await service.upsert_rule(rule, current_user.username)
        else:
            policy = await service.upsert_rule(
                rule, current_user.username, precondition=body._precondition
            )
    except (ValidationError, ValueError) as exc:
        raise HTTPValidationError(detail=_first_error(exc)) from exc
    saved = policy.rule_for(rule.scope, rule.target)
    applied = await _apply(f"rule:{rule.scope}:{rule.target}")
    await audit_logger.log_security_event(
        event_type="internet_access_rule_saved",
        username=current_user.username,
        details={
            "rule_id": saved.rule_id if saved else None,
            "scope": rule.scope,
            "target": rule.target,
            **service.entity_ref(rule.scope, rule.target),
            "mode": rule.mode,
            "profiles": rule.profiles,
            "services": rule.services,
            "scheduled": rule.schedule is not None,
            "enabled": rule.enabled,
            "learn": rule.learn,
        },
        severity="medium",
    )
    return {
        "success": True,
        "rule": saved.model_dump(mode="json") if saved else None,
        "applied": applied,
        "status": await service.status(),
    }


@internet_access_router.delete(
    "/internet-access/rules/{rule_id}",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Delete one internet rule",
)
async def delete_internet_rule(
    rule_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    return await _delete_internet_rule(rule_id, current_user)


async def _delete_internet_rule(
    rule_id: str, current_user: User, *, precondition: RulePrecondition | None = None
) -> dict[str, Any]:
    if precondition is None:
        gone = await service.delete_rule(rule_id, current_user.username)
    else:
        gone = await service.delete_rule(
            rule_id, current_user.username, precondition=precondition
        )
    if gone is None:
        raise HTTPNotFoundError(detail=_("Rule not found"))
    applied = await _apply(f"delete-rule:{rule_id}")
    await audit_logger.log_security_event(
        event_type="internet_access_rule_deleted",
        username=current_user.username,
        details={
            "rule_id": rule_id,
            "scope": gone.scope,
            "target": gone.target,
            **service.entity_ref(gone.scope, gone.target),
        },
        severity="medium",
    )
    return {"success": True, "applied": applied, "status": await service.status()}


async def _save_profile(
    existing: InternetProfile | None, body: InternetProfileInput, username: str
) -> tuple[InternetProfile, bool]:
    if existing is None and body.template_id is not None:
        if body.template_id not in {t.get("id") for t in load_templates()}:
            raise HTTPValidationError(detail=_("Profile not found"))
    try:
        data = body.model_dump()
        if existing is not None:
            data["profile_id"] = existing.profile_id
            data["template_id"] = existing.template_id
        profile = InternetProfile(**data)
    except (ValidationError, ValueError) as exc:
        raise HTTPValidationError(detail=_first_error(exc)) from exc
    if not (profile.domains or profile.cidrs or profile.dns_lists):
        raise HTTPValidationError(
            detail=_("A profile needs at least one domain, list or address.")
        )
    if profile.dns_lists:
        known = {item["list_id"] for item in await service.dns_list_choices()}
        unknown = [lid for lid in profile.dns_lists if lid not in known]
        if unknown:
            raise HTTPValidationError(detail=_("Unknown domain list"))
    try:
        await service.upsert_profile(profile, username)
    except (ValidationError, ValueError) as exc:
        raise HTTPValidationError(detail=_first_error(exc)) from exc
    applied = await _apply(f"profile:{profile.profile_id}")
    await audit_logger.log_security_event(
        event_type="internet_access_profile_saved",
        username=username,
        details={
            "profile_id": profile.profile_id,
            "name": profile.name,
            "domains": len(profile.domains),
            "dns_lists": profile.dns_lists,
            "cidrs": len(profile.cidrs),
            "ports": profile.ports,
        },
        severity="low",
    )
    return profile, applied


@internet_access_router.post(
    "/internet-access/profiles",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Create an internet access profile",
)
async def create_internet_profile(
    body: InternetProfileInput,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    profile, applied = await _save_profile(None, body, current_user.username)
    return {
        "success": True,
        "profile": profile.model_dump(mode="json"),
        "applied": applied,
    }


@internet_access_router.put(
    "/internet-access/profiles/{profile_id}",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Replace an internet access profile",
)
async def update_internet_profile(
    body: InternetProfileInput,
    profile_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    policy = await service.load_policy()
    existing = policy.profile(profile_id)
    if existing is None:
        raise HTTPNotFoundError(detail=_("Profile not found"))
    profile, applied = await _save_profile(existing, body, current_user.username)
    return {
        "success": True,
        "profile": profile.model_dump(mode="json"),
        "applied": applied,
    }


@internet_access_router.delete(
    "/internet-access/profiles/{profile_id}",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Delete an internet access profile no rule uses",
)
async def delete_internet_profile(
    profile_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    users = await service.delete_profile(profile_id, current_user.username)
    if users is None:
        raise HTTPNotFoundError(detail=_("Profile not found"))
    if users:
        raise HTTPValidationError(
            detail=_("The profile is used by %(count)d rule(s); remove it there first.")
            % {"count": len(users)}
        )
    await _apply(f"delete-profile:{profile_id}")
    await audit_logger.log_security_event(
        event_type="internet_access_profile_deleted",
        username=current_user.username,
        details={"profile_id": profile_id},
        severity="low",
    )
    return {"success": True}


@internet_access_router.get(
    "/internet-access/rules/{rule_id}/suggestions",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Domains asked for and destinations refused under one rule",
)
async def internet_rule_suggestions(
    rule_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    policy = await service.load_policy()
    rule = next((r for r in policy.rules if r.rule_id == rule_id), None)
    if rule is None:
        raise HTTPNotFoundError(detail=_("Rule not found"))
    return {"success": True, "learn": rule.learn, **(await suggestions(rule_id))}


@internet_access_router.get(
    "/internet-access/preview",
    response_model=InternetPreviewResponse,
    response_model_exclude_unset=True,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="What decides a device's internet right now",
)
async def preview_internet_access(
    zone_id: str | None = Query(None, max_length=20, pattern=r"^[A-Za-z0-9_-]+$"),
    mac: str | None = Query(None, max_length=17),
    username: str | None = Query(None, max_length=64, pattern=r"^[A-Za-z0-9_.@-]+$"),
    destination_ip: Annotated[
        IPv4Address | None,
        Query(description="Public destination IPv4 to check without sending traffic"),
    ] = None,
    destination_port: Annotated[
        int | None, Query(ge=1, le=65535, description="Destination TCP or UDP port")
    ] = None,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.internet_access.enforce import effective_rule

    device = validate_mac_address(mac.strip().lower()) if mac else None
    if mac and not device:
        raise HTTPValidationError(detail=_("Invalid MAC address"))
    if (destination_ip is None) != (destination_port is None):
        raise HTTPValidationError(detail=_("Enter both the destination IPv4 and port."))
    if destination_ip is not None and (
        not destination_ip.is_global or destination_ip.is_multicast
    ):
        raise HTTPValidationError(detail=_("Enter a public IPv4 address."))
    if destination_ip is not None and destination_port is not None:
        if not zone_id:
            raise HTTPValidationError(
                detail=_("Choose a zone to check the connection.")
            )
        check = await service.preview_destination(
            zone_id=zone_id, mac=device, address=destination_ip, port=destination_port
        )
    else:
        check = None
    plan = await service.current_plan(datetime.now(UTC))
    if username:
        rule = effective_rule(
            plan,
            zone_ids=[zone_id] if zone_id else [],
            macs=[device] if device else [],
            username=username,
        )
        mode = rule.mode if rule else "allow_all"
    else:
        mode, rule = decide(plan, zone_id=zone_id, mac=device)
    result: dict[str, Any] = {
        "success": True,
        "mode": mode,
        "rule_id": rule.rule_id if rule else None,
        "profiles": list(rule.profiles) if rule else [],
    }
    if check is not None:
        result["destination"] = check.model_dump(mode="json")
    return result


__all__ = ["internet_access_router"]
