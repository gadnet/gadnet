#!/usr/bin/env python3

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, Path, Query, Response, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.constants import POLICY_ROLE_SLUG_PATTERN
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.roles import (
    RoleBuiltinError,
    RoleCloneRequest,
    RoleCreateRequest,
    RoleDefinition,
    RoleExistsError,
    RoleHasMembersError,
    RoleNotFoundError,
    RoleUpdateRequest,
    role_store,
)
from ...auth.roles.seed import BUILTIN_TEMPLATES, seed_builtin_roles
from ...auth.roles.store import schedule_dns_reapply
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPConflictError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

roles_router = APIRouter(
    tags=["Roles"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

SLUG_PATH = Path(..., pattern=POLICY_ROLE_SLUG_PATTERN)


class RoleSummary(RoleDefinition):
    member_count: int = 0


class RolesListResponse(BaseModel):
    success: bool = True
    roles: list[RoleSummary]
    total: int


class RoleDetailResponse(BaseModel):
    success: bool = True
    role: RoleDefinition
    members: list[str] = Field(default_factory=list)
    policy_assignment_ids: list[str] = Field(default_factory=list)
    list_assignment_ids: list[str] = Field(default_factory=list)
    safe_search: bool = False


class RoleActionResponse(BaseModel):
    success: bool = True
    message: str
    role: RoleDefinition | None = None
    removed_from: list[str] = Field(default_factory=list)


async def _role_or_404(slug: str) -> RoleDefinition:
    role = await role_store.get_role(slug)
    if role is None:
        raise HTTPNotFoundError(detail=_("Role not found"))
    return role


async def _role_dns_state(slug: str) -> tuple[list[str], list[str], bool]:
    policy_ids: list[str] = []
    list_ids: list[str] = []
    safe_search = False
    try:
        from ...network.dns_filter.category_manager import category_manager
        from ...network.dns_filter.models import PolicyAssignmentScope

        for a in await category_manager.list_policy_assignments(
            scope=PolicyAssignmentScope.ROLE
        ):
            if a.role == slug:
                policy_ids.append(a.assignment_id)
    except Exception as exc:
        _logger.debug("role %s: policy assignments unavailable: %s", slug, exc)
    try:
        from ...network.dns_filter.manager import dns_filter_manager

        list_ids = [
            a.assignment_id
            for a in await dns_filter_manager.get_assignments_for_role(slug)
        ]
        settings = await dns_filter_manager.get_settings()
        safe_search = slug in (getattr(settings, "safe_search_roles", []) or [])
    except Exception as exc:
        _logger.debug("role %s: list assignments unavailable: %s", slug, exc)
    return policy_ids, list_ids, safe_search


async def _purge_role_dns(slug: str, username: str | None = None) -> None:
    try:
        from ...network.dns_filter.category_manager import category_manager
        from ...network.dns_filter.models import PolicyAssignmentScope

        for a in await category_manager.list_policy_assignments(
            scope=PolicyAssignmentScope.ROLE
        ):
            if a.role == slug:
                await db.delete(DatabaseKeys.dns_policy_assignment_key(a.assignment_id))
    except Exception as exc:
        _logger.warning("role %s: policy assignment purge failed: %s", slug, exc)
    try:
        from ...network.dns_filter.manager import dns_filter_manager
        from ...network.dns_filter.models import DNSFilterSettingsUpdate

        for a in await dns_filter_manager.get_assignments_for_role(slug):
            await dns_filter_manager.delete_assignment(a.assignment_id)
        settings = await dns_filter_manager.get_settings()
        roles = list(getattr(settings, "safe_search_roles", []) or [])
        if slug in roles:
            await dns_filter_manager.update_settings(
                DNSFilterSettingsUpdate(
                    safe_search_roles=[r for r in roles if r != slug]
                )
            )
    except Exception as exc:
        _logger.warning("role %s: list assignment purge failed: %s", slug, exc)
    from ...network.ai_access.service import forget_target

    await forget_target("role", slug, username)
    from ...network.internet_access import service as internet_access

    await internet_access.forget_target("role", slug, username)


async def _copy_role_dns(source: str, target: str, created_by: str) -> None:
    try:
        from ...network.dns_filter.category_manager import category_manager
        from ...network.dns_filter.models import (
            PolicyAssignment,
            PolicyAssignmentScope,
        )

        for a in await category_manager.list_policy_assignments(
            scope=PolicyAssignmentScope.ROLE
        ):
            if a.role != source:
                continue
            await category_manager._save_assignment(
                PolicyAssignment(
                    policy_id=a.policy_id,
                    scope=PolicyAssignmentScope.ROLE,
                    role=target,
                    excluded_device_uuids=list(a.excluded_device_uuids),
                    excluded_usernames=list(a.excluded_usernames),
                    allow_device_override=a.allow_device_override,
                    allow_user_override=a.allow_user_override,
                    override_direction=a.override_direction,
                    created_by=created_by,
                )
            )
    except Exception as exc:
        _logger.warning(
            "role clone %s->%s: policy copy failed: %s", source, target, exc
        )
    try:
        from ...network.dns_filter.manager import dns_filter_manager
        from ...network.dns_filter.models import (
            CustomListAssignmentCreate,
            CustomListAssignmentScope,
            DNSFilterSettingsUpdate,
        )

        for a in await dns_filter_manager.get_assignments_for_role(source):
            await dns_filter_manager.create_assignment(
                CustomListAssignmentCreate(
                    list_id=a.list_id,
                    source_id=a.source_id,
                    scope=CustomListAssignmentScope.ROLE,
                    action=a.action,
                    role=target,
                    priority=a.priority,
                    enabled=a.enabled,
                ),
                created_by=created_by,
            )
        settings = await dns_filter_manager.get_settings()
        roles = list(getattr(settings, "safe_search_roles", []) or [])
        if source in roles and target not in roles:
            await dns_filter_manager.update_settings(
                DNSFilterSettingsUpdate(safe_search_roles=[*roles, target])
            )
    except Exception as exc:
        _logger.warning("role clone %s->%s: list copy failed: %s", source, target, exc)


async def _audit(event: str, actor: str, slug: str, **details) -> None:
    await audit_logger.log_security_event(
        event_type=event,
        username=actor,
        details={"role": slug, **details},
        severity="medium",
    )


@roles_router.get(
    "/roles",
    response_model=RolesListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List household policy roles",
)
async def list_roles(current_user: User = Depends(require_roles(["admin"]))):
    roles = await role_store.list_roles()
    members = await role_store.members_by_role()
    return {
        "success": True,
        "roles": [
            RoleSummary(**r.model_dump(), member_count=len(members.get(r.slug, ())))
            for r in roles
        ],
        "total": len(roles),
    }


@roles_router.post(
    "/roles",
    response_model=RoleActionResponse,
    responses=WRITE_RESPONSES
    | {409: {"model": ErrorEnvelope, "description": "Slug already in use."}},
    status_code=status.HTTP_201_CREATED,
    summary="Create a household policy role",
)
async def create_role(
    request: RoleCreateRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        role = await role_store.create_role(request, created_by=current_user.username)
    except RoleExistsError as exc:
        raise HTTPConflictError(
            detail=_("A role with this slug already exists")
        ) from exc
    await _audit("policy_role_created", current_user.username, role.slug)
    return {"success": True, "message": _("Role created"), "role": role}


@roles_router.get(
    "/roles/{slug}",
    response_model=RoleDetailResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Role not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get one role with its members and DNS assignments",
)
async def get_role(
    slug: str = SLUG_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    role = await _role_or_404(slug)
    members, (policy_ids, list_ids, safe_search) = await asyncio.gather(
        role_store.members(slug), _role_dns_state(slug)
    )
    return {
        "success": True,
        "role": role,
        "members": sorted(members),
        "policy_assignment_ids": policy_ids,
        "list_assignment_ids": list_ids,
        "safe_search": safe_search,
    }


@roles_router.patch(
    "/roles/{slug}",
    response_model=RoleActionResponse,
    responses=WRITE_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Role not found."}},
    status_code=status.HTTP_200_OK,
    summary="Update a role's name, description or defaults",
)
async def update_role(
    request: RoleUpdateRequest,
    slug: str = SLUG_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        role = await role_store.update_role(slug, request)
    except RoleNotFoundError as exc:
        raise HTTPNotFoundError(detail=_("Role not found")) from exc
    await _audit("policy_role_updated", current_user.username, slug)
    from ...browser.events import notify_browser_policy_dirty

    notify_browser_policy_dirty(reason="role_updated")
    return {"success": True, "message": _("Role updated"), "role": role}


@roles_router.delete(
    "/roles/{slug}",
    response_model=RoleActionResponse,
    responses=WRITE_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Role not found."},
        409: {
            "model": ErrorEnvelope,
            "description": "Built-in role, or role still has members.",
        },
    },
    status_code=status.HTTP_200_OK,
    summary="Delete a custom role",
)
async def delete_role(
    slug: str = SLUG_PATH,
    force: bool = Query(
        False,
        description="Remove the role from every member and delete its DNS assignments",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        removed_from = await role_store.delete_role(slug, force=force)
    except RoleNotFoundError as exc:
        raise HTTPNotFoundError(detail=_("Role not found")) from exc
    except RoleBuiltinError as exc:
        raise HTTPConflictError(
            detail=_("Built-in roles cannot be deleted; reset them instead")
        ) from exc
    except RoleHasMembersError as exc:
        raise HTTPConflictError(
            detail=_(
                "Role still has %(count)d member(s); pass force=1 to remove it from them"
            )
            % {"count": len(exc.members)}
        ) from exc
    await _purge_role_dns(slug, current_user.username)
    schedule_dns_reapply(f"role-deleted:{slug}")
    await _audit(
        "policy_role_deleted", current_user.username, slug, removed_from=removed_from
    )
    return {
        "success": True,
        "message": _("Role deleted"),
        "removed_from": removed_from,
    }


@roles_router.post(
    "/roles/{slug}/clone",
    response_model=RoleActionResponse,
    responses=WRITE_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Role not found."},
        409: {"model": ErrorEnvelope, "description": "Slug already in use."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Clone a role (defaults and DNS assignments) under a new slug",
)
async def clone_role(
    request: RoleCloneRequest,
    slug: str = SLUG_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _role_or_404(slug)
    if request.slug == slug:
        raise HTTPValidationError(detail=_("The clone needs a different slug"))
    try:
        role = await role_store.clone_role(
            slug, request, created_by=current_user.username
        )
    except RoleExistsError as exc:
        raise HTTPConflictError(
            detail=_("A role with this slug already exists")
        ) from exc
    await _copy_role_dns(slug, role.slug, current_user.username)
    schedule_dns_reapply(f"role-cloned:{role.slug}")
    await _audit("policy_role_cloned", current_user.username, role.slug, source=slug)
    return {"success": True, "message": _("Role cloned"), "role": role}


@roles_router.post(
    "/roles/{slug}/reset",
    response_model=RoleActionResponse,
    responses=WRITE_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Role not found."},
        409: {"model": ErrorEnvelope, "description": "Not a built-in role."},
    },
    status_code=status.HTTP_200_OK,
    summary="Restore a built-in role's template",
)
async def reset_role(
    slug: str = SLUG_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    if slug not in BUILTIN_TEMPLATES:
        raise HTTPConflictError(detail=_("Only built-in roles can be reset"))
    await seed_builtin_roles(only=slug, reset=True, created_by=current_user.username)
    role = await _role_or_404(slug)
    schedule_dns_reapply(f"role-reset:{slug}")
    await _audit("policy_role_reset", current_user.username, slug)
    return {"success": True, "message": _("Role reset to its template"), "role": role}


@roles_router.get(
    "/roles/{slug}/members",
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Role not found."}},
    status_code=status.HTTP_200_OK,
    summary="Usernames holding a role",
    response_class=Response,
    include_in_schema=False,
)
async def role_members(
    slug: str = SLUG_PATH,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _role_or_404(slug)
    import json

    return Response(
        content=json.dumps({"members": sorted(await role_store.members(slug))}),
        media_type="application/json",
    )


__all__ = ["roles_router"]
