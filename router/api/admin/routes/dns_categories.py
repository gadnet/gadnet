#!/usr/bin/env python3

import heapq

from fastapi import APIRouter, Depends, Query, Response, status
from pydantic import BaseModel

from api.admin.models.responses import P2PBlockStatusResponse, P2PBlockUpdatedResponse
from api.core.responses import APIResponse
from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
    NotFoundError,
    ValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope, NotFoundEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.dns_filter.api_response_models import (
    CategoryDetailResponse,
    CategoryListResponse,
    CategoryRefreshAllResponse,
    CategoryRefreshResponse,
    CategorySourceListResponse,
    CategorySourceResponse,
    CategoryStatisticsResponse,
    EffectivePolicyResponse,
    EnhancedLookupResponse,
    KidsPresetResponse,
    PolicyAssignmentListResponse,
    PolicyAssignmentResponse,
    PolicyListResponse,
    PolicyResponse,
    PolicyStatisticsResponse,
    PolicyTemplateListResponse,
)
from ...network.dns_filter.category_manager import category_manager
from ...network.dns_filter.device_keys import is_mac_key, normalize_device_key
from ...network.dns_filter.models import (
    CategorySourceCreate,
    CategorySourceUpdate,
    DomainCategory,
    DomainFilterPolicyCreate,
    DomainFilterPolicyUpdate,
    PolicyAssignment,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)
from ...network.dns_filter.parsers import DomainStr
from ...network.zones.manager import zone_manager
from ._common import (
    DNS_FILTER_CACHE_TAG,
    DNS_FILTER_LIST_CACHE_TTL,
    crud_endpoint,
    invalidate_dns_filter_cache_on_write,
    standard_response,
)

dns_categories_router = APIRouter(
    tags=["DNS Categories"],
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(require_admin),
        Depends(invalidate_dns_filter_cache_on_write),
    ],
)


@dns_categories_router.get(
    "/dns-filter/category-sources",
    response_model=CategorySourceListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all category sources",
)
@crud_endpoint("category sources", "list", audit_log=False)
async def list_category_sources(
    category: DomainCategory | None = Query(None, description="Filter by category"),
    current_user: User = Depends(require_roles(["admin"])),
):
    sources = await category_manager.list_category_sources(category=category)

    return standard_response(
        sources=[s.model_dump(mode="json") for s in sources], total=len(sources)
    )


@dns_categories_router.post(
    "/dns-filter/category-sources",
    response_model=CategorySourceResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Create a new category source",
)
@crud_endpoint("category source", "create")
async def create_category_source(
    request: CategorySourceCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    source = await category_manager.create_category_source(request)

    return standard_response(
        message=_("Source '%(name)s' created for category '%(category)s'")
        % {"name": source.name, "category": source.category.value},
        source=source.model_dump(mode="json"),
    )


@dns_categories_router.get(
    "/dns-filter/category-sources/{source_id}",
    response_model=CategorySourceResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Source not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Get details of a specific category source",
)
@crud_endpoint("category source", "get", audit_log=False)
async def get_category_source(
    source_id: str, current_user: User = Depends(require_roles(["admin"]))
):
    source = await category_manager.get_category_source(source_id)
    if not source:
        raise HTTPNotFoundError(detail=_("Source not found"))

    return standard_response(source=source.model_dump(mode="json"))


@dns_categories_router.put(
    "/dns-filter/category-sources/{source_id}",
    response_model=CategorySourceResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Source not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Update a category source",
)
@crud_endpoint("category source", "update")
async def update_category_source(
    source_id: str,
    request: CategorySourceUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    source = await category_manager.update_category_source(source_id, request)
    if not source:
        raise HTTPNotFoundError(detail=_("Source not found"))

    return standard_response(
        message=_("Source '%(name)s' updated") % {"name": source.name},
        source=source.model_dump(mode="json"),
    )


@dns_categories_router.delete(
    "/dns-filter/category-sources/{source_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Source not found."},
    },
    summary="Delete a category source",
)
@crud_endpoint("category source", "delete")
async def delete_category_source(
    source_id: str, current_user: User = Depends(require_roles(["admin"]))
) -> Response:
    deleted = await category_manager.delete_category_source(source_id)
    if not deleted:
        raise HTTPNotFoundError(detail=_("Source not found"))

    return Response(status_code=204)


@dns_categories_router.post(
    "/dns-filter/category-sources/{source_id}/refresh",
    response_model=CategoryRefreshResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Source not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Manually refresh a category source",
)
@crud_endpoint("category source", "refresh")
async def refresh_category_source(
    source_id: str, current_user: User = Depends(require_roles(["admin"]))
):
    source = await category_manager.get_category_source(source_id)
    if not source:
        raise HTTPNotFoundError(detail=_("Source not found"))

    success, message = await category_manager.refresh_category_source_and_apply(
        source_id
    )

    return {"success": success, "message": message}


@dns_categories_router.get(
    "/dns-filter/categories",
    response_model=CategoryListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all available domain categories with statistics",
)
@crud_endpoint("categories", "list", audit_log=False)
async def list_categories(current_user: User = Depends(require_roles(["admin"]))):
    from ...cache.advanced_cache import advanced_cache

    async def _compute():
        stats = await category_manager.get_category_statistics()
        return {
            "categories": [c.model_dump(mode="json") for c in stats.categories],
            "total_domains": stats.total_domains,
            "total_sources": stats.total_sources,
        }

    payload = await advanced_cache.get_or_compute(
        key="cache:admin:dns_filter:categories_stats",
        compute_fn=_compute,
        ttl=DNS_FILTER_LIST_CACHE_TTL,
        tags=[DNS_FILTER_CACHE_TAG],
    )

    return standard_response(**payload)


@dns_categories_router.get(
    "/dns-filter/categories/{category}",
    response_model=CategoryDetailResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get detailed information about a specific category",
)
@crud_endpoint("category details", "get", audit_log=False)
async def get_category_details(
    category: DomainCategory, current_user: User = Depends(require_roles(["admin"]))
):
    sources = await category_manager.list_category_sources(category=category)
    domains = await category_manager.get_category_domains(category)

    sample_domains = heapq.nsmallest(100, domains)

    return standard_response(
        category=category.value,
        domain_count=len(domains),
        sources=[s.model_dump(mode="json") for s in sources],
        sample_domains=sample_domains,
    )


@dns_categories_router.post(
    "/dns-filter/categories/{category}/refresh",
    response_model=CategoryRefreshAllResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Refresh all sources for a category",
)
@crud_endpoint("category", "refresh")
async def refresh_category(
    category: DomainCategory, current_user: User = Depends(require_roles(["admin"]))
):
    sources = await category_manager.list_category_sources(category=category)
    results = []

    for source in sources:
        if source.enabled:
            success, message = await category_manager.refresh_category_source(
                source.source_id
            )
            results.append(
                {
                    "source_id": source.source_id,
                    "source_name": source.name,
                    "success": success,
                    "message": message,
                }
            )

    if any(r["success"] for r in results):
        await category_manager._trigger_reapply()

    return standard_response(category=category.value, results=results)


@dns_categories_router.get(
    "/dns-filter/policies",
    response_model=PolicyListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all filtering policies",
)
@crud_endpoint("policies", "list", audit_log=False)
async def list_policies(
    include_templates: bool = Query(True, description="Include template policies"),
    current_user: User = Depends(require_roles(["admin"])),
):
    policies = await category_manager.list_policies(include_templates=include_templates)

    return standard_response(
        policies=[p.model_dump(mode="json") for p in policies], total=len(policies)
    )


@dns_categories_router.get(
    "/dns-filter/policies/templates",
    response_model=PolicyTemplateListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List only policy templates",
)
@crud_endpoint("policy templates", "list", audit_log=False)
async def list_policy_templates(current_user: User = Depends(require_roles(["admin"]))):
    templates = await category_manager.list_policy_templates()

    return standard_response(
        templates=[t.model_dump(mode="json") for t in templates], total=len(templates)
    )


@dns_categories_router.post(
    "/dns-filter/policies",
    response_model=PolicyResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Create a new filtering policy",
)
@crud_endpoint("policy", "create")
async def create_policy(
    request: DomainFilterPolicyCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    policy = await category_manager.create_policy(
        request, created_by=current_user.username
    )

    return standard_response(
        message=_("Policy '%(name)s' created") % {"name": policy.name},
        policy=policy.model_dump(mode="json"),
    )


class CreateFromTemplateRequest(BaseModel):

    template_id: str
    name: str | None = None
    description: str | None = None


class CreateKidsPresetRequest(BaseModel):

    zone_id: str | None = None
    policy_name: str | None = None


@dns_categories_router.post(
    "/dns-filter/policies/from-kids-preset",
    response_model=KidsPresetResponse,
    status_code=201,
    responses=ADMIN_RESPONSES,
    summary="Create a Family-Safe (Kids) policy from the bundled preset template",
)
@crud_endpoint("kids preset policy", "create")
async def create_policy_from_kids_preset(
    request: CreateKidsPresetRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    policy, recommendations = await category_manager.create_policy_from_kids_preset(
        zone_id=request.zone_id,
        policy_name=request.policy_name,
        created_by=current_user.username,
    )

    return standard_response(
        message=_("Kids preset policy '%(name)s' created") % {"name": policy.name},
        policy=policy.model_dump(mode="json"),
        missing_recommendations=recommendations,
    )


@dns_categories_router.post(
    "/dns-filter/policies/from-template",
    response_model=PolicyResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid template ID or policy parameters.",
        },
    },
    summary="Create a new policy based on a template",
)
@crud_endpoint("policy from template", "create")
async def create_policy_from_template(
    request: CreateFromTemplateRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        policy = await category_manager.create_policy_from_template(
            template_id=request.template_id,
            name=request.name,
            description=request.description,
            created_by=current_user.username,
        )

        return standard_response(
            message=_("Policy '%(name)s' created from template")
            % {"name": policy.name},
            policy=policy.model_dump(mode="json"),
        )
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e


@dns_categories_router.get(
    "/dns-filter/policies/{policy_id}",
    response_model=PolicyResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Policy not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Get details of a specific policy",
)
@crud_endpoint("policy", "get", audit_log=False)
async def get_policy(
    policy_id: str, current_user: User = Depends(require_roles(["admin"]))
):
    policy = await category_manager.get_policy(policy_id)
    if not policy:
        raise HTTPNotFoundError(detail=_("Policy not found"))

    return standard_response(policy=policy.model_dump(mode="json"))


@dns_categories_router.put(
    "/dns-filter/policies/{policy_id}",
    response_model=PolicyResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Policy not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Update a filtering policy",
)
@crud_endpoint("policy", "update")
async def update_policy(
    policy_id: str,
    request: DomainFilterPolicyUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    policy = await category_manager.update_policy(policy_id, request)
    if not policy:
        raise HTTPNotFoundError(detail=_("Policy not found"))

    return standard_response(
        message=_("Policy '%(name)s' updated") % {"name": policy.name},
        policy=policy.model_dump(mode="json"),
    )


@dns_categories_router.delete(
    "/dns-filter/policies/{policy_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Policy not found."},
    },
    summary="Delete a filtering policy",
)
@crud_endpoint("policy", "delete")
async def delete_policy(
    policy_id: str, current_user: User = Depends(require_roles(["admin"]))
) -> Response:
    deleted = await category_manager.delete_policy(policy_id)
    if not deleted:
        raise HTTPNotFoundError(detail=_("Policy not found"))

    return Response(status_code=204)


async def _assign_policy(
    request: PolicyAssignmentCreate, created_by: str
) -> PolicyAssignment:
    try:
        return await category_manager.assign_policy(request, created_by=created_by)
    except NotFoundError as e:
        raise HTTPNotFoundError(detail=_("Policy not found")) from e
    except ValidationError as e:
        raise HTTPValidationError(detail=e.message) from e


@dns_categories_router.get(
    "/dns-filter/policy-assignments",
    response_model=PolicyAssignmentListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all policy assignments",
)
@crud_endpoint("policy assignments", "list", audit_log=False)
async def list_policy_assignments(
    policy_id: str | None = Query(None, description="Filter by policy ID"),
    scope: PolicyAssignmentScope | None = Query(None, description="Filter by scope"),
    current_user: User = Depends(require_roles(["admin"])),
):
    assignments = await category_manager.list_policy_assignments(
        policy_id=policy_id, scope=scope
    )

    return standard_response(
        assignments=[a.model_dump(mode="json") for a in assignments],
        total=len(assignments),
    )


@dns_categories_router.post(
    "/dns-filter/policy-assignments",
    response_model=PolicyAssignmentResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Policy not found."},
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid assignment target or template policy.",
        },
    },
    summary="Create or update a policy assignment",
)
@crud_endpoint("policy assignment", "create")
async def create_policy_assignment(
    request: PolicyAssignmentCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        assignment = await _assign_policy(request, current_user.username)

        return standard_response(
            message=_("Policy assigned to %(scope)s")
            % {"scope": assignment.scope.value},
            assignment=assignment.model_dump(mode="json"),
        )
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e


@dns_categories_router.post(
    "/dns-filter/zones/{zone_id}/policy",
    response_model=PolicyAssignmentResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Zone not found."},
        422: {"model": ErrorEnvelope, "description": "Invalid zone or policy ID."},
    },
    summary="Assign a policy to a zone",
)
@crud_endpoint("zone policy", "assign")
async def assign_policy_to_zone(
    zone_id: str,
    policy_id: str = Query(..., description="Policy ID to assign"),
    excluded_device_uuids: list[str] = Query(
        default_factory=list,
        description="Devices in the zone this policy must not apply to",
    ),
    excluded_usernames: list[str] = Query(
        default_factory=list,
        description="Users in the zone this policy must not apply to",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    if await zone_manager.get_zone_info(zone_id) is None:
        raise HTTPNotFoundError(
            detail=_("Zone '%(zone_id)s' not found") % {"zone_id": zone_id}
        )

    try:
        request = PolicyAssignmentCreate(
            policy_id=policy_id,
            scope=PolicyAssignmentScope.ZONE,
            zone_id=zone_id,
            excluded_device_uuids=excluded_device_uuids,
            excluded_usernames=excluded_usernames,
        )
        assignment = await _assign_policy(request, current_user.username)

        return standard_response(
            message=_("Policy assigned to zone '%(zone_id)s'") % {"zone_id": zone_id},
            assignment=assignment.model_dump(mode="json"),
        )
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e


@dns_categories_router.post(
    "/dns-filter/devices/{device_uuid}/policy",
    response_model=PolicyAssignmentResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Device not found."},
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid device UUID or policy ID.",
        },
    },
    summary="Assign a policy to a device",
)
@crud_endpoint("device policy", "assign")
async def assign_policy_to_device(
    device_uuid: str,
    policy_id: str = Query(..., description="Policy ID to assign"),
    current_user: User = Depends(require_roles(["admin"])),
):
    device_key = normalize_device_key(device_uuid)
    if device_key is None:
        raise HTTPValidationError(detail=_("Invalid device UUID or MAC"))
    if is_mac_key(device_key):
        known = await db.get(DatabaseKeys.device_info_key(device_key))
    else:
        known = await db.get(DatabaseKeys.device_uuid_key(device_key))
    if not known:
        raise HTTPNotFoundError(detail=_("Device not found"))

    try:
        request = PolicyAssignmentCreate(
            policy_id=policy_id,
            scope=PolicyAssignmentScope.DEVICE,
            device_uuid=device_key,
        )
        assignment = await _assign_policy(request, current_user.username)

        return standard_response(
            message=_("Policy assigned to device"),
            assignment=assignment.model_dump(mode="json"),
        )
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e


@dns_categories_router.post(
    "/dns-filter/users/{username}/policy",
    response_model=PolicyAssignmentResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "User not found."},
        422: {"model": ErrorEnvelope, "description": "Invalid username or policy ID."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Assign a policy to a user",
)
@crud_endpoint("user policy", "assign")
async def assign_policy_to_user(
    username: str,
    policy_id: str = Query(..., description="Policy ID to assign"),
    excluded_device_uuids: list[str] = Query(
        default_factory=list,
        description="Devices of this user the policy must not apply to",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    if await db.get_user_safe(username) is None:
        raise HTTPNotFoundError(detail=_("User not found"))

    try:
        request = PolicyAssignmentCreate(
            policy_id=policy_id,
            scope=PolicyAssignmentScope.USER,
            username=username,
            excluded_device_uuids=excluded_device_uuids,
        )
        assignment = await _assign_policy(request, current_user.username)

        return standard_response(
            message=_("Policy assigned to user '%(username)s'")
            % {"username": username},
            assignment=assignment.model_dump(mode="json"),
        )
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e


@dns_categories_router.post(
    "/dns-filter/roles/{slug}/policy",
    response_model=PolicyAssignmentResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Role not found."},
        422: {"model": ErrorEnvelope, "description": "Invalid role or policy ID."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Assign a policy to a household policy role",
)
@crud_endpoint("role policy", "assign")
async def assign_policy_to_role(
    slug: str,
    policy_id: str = Query(..., description="Policy ID to assign"),
    excluded_device_uuids: list[str] = Query(
        default_factory=list,
        description="Devices the policy must not apply to",
    ),
    excluded_usernames: list[str] = Query(
        default_factory=list,
        description="Members of the role the policy must not apply to",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...auth.roles import role_store

    if await role_store.get_role(slug) is None:
        raise HTTPNotFoundError(detail=_("Role not found"))

    try:
        request = PolicyAssignmentCreate(
            policy_id=policy_id,
            scope=PolicyAssignmentScope.ROLE,
            role=slug,
            excluded_device_uuids=excluded_device_uuids,
            excluded_usernames=excluded_usernames,
        )
        assignment = await _assign_policy(request, current_user.username)

        return standard_response(
            message=_("Policy assigned to role '%(slug)s'") % {"slug": slug},
            assignment=assignment.model_dump(mode="json"),
        )
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e


@dns_categories_router.delete(
    "/dns-filter/policy-assignments/{assignment_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Assignment not found."},
    },
    summary="Delete a policy assignment",
)
async def delete_policy_assignment(
    assignment_id: str, current_user: User = Depends(require_roles(["admin"]))
) -> Response:
    return await _delete_policy_assignment(assignment_id, current_user=current_user)


@crud_endpoint("policy assignment", "delete")
async def _delete_policy_assignment(
    assignment_id: str, current_user: User, *, expected_revision: str | None = None
) -> Response:
    if expected_revision is None:
        deleted = await category_manager.delete_policy_assignment(assignment_id)
    else:
        deleted = await category_manager.delete_policy_assignment(
            assignment_id, expected_revision=expected_revision
        )
    if not deleted:
        raise HTTPNotFoundError(detail=_("Assignment not found"))

    return Response(status_code=204)


@dns_categories_router.get(
    "/dns-filter/effective-policy",
    response_model=EffectivePolicyResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get the effective policy for a given context",
)
@crud_endpoint("effective policy", "resolve", audit_log=False)
async def get_effective_policy(
    zone_id: str | None = Query(None, description="Zone ID"),
    device_uuid: str | None = Query(None, description="Device UUID"),
    username: str | None = Query(None, description="Username"),
    role: str | None = Query(
        None,
        description="Policy-role slug: describe the role alone",
        pattern=r"^[a-z0-9][a-z0-9_-]{1,31}$",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    if device_uuid and (zone_id is None or username is None):
        zone_id, username = await _complete_device_context(
            device_uuid, zone_id, username
        )
    effective = await category_manager.resolve_effective_policy(
        zone_id=zone_id,
        device_uuid=device_uuid,
        username=username,
        roles=[role] if role else None,
    )

    return standard_response(effective_policy=effective.model_dump(mode="json"))


async def _complete_device_context(
    device_uuid: str, zone_id: str | None, username: str | None
) -> tuple[str | None, str | None]:
    try:
        record = await db.get(DatabaseKeys.device_uuid_key(device_uuid.lower())) or {}
        mac = record.get("mac_address")
        if not mac:
            return zone_id, username
        if zone_id is None:
            zone_id = await zone_manager.get_device_zone(mac)
        if username is None:
            from ...devices.ownership import device_ownership_manager

            owner, _owner_uuid = await device_ownership_manager.get_device_owner(mac)
            username = owner or None
    except Exception as exc:
        get_module_logger(__name__).debug(
            f"effective-policy: could not complete context for {device_uuid}: {exc}"
        )
    return zone_id, username


_LOOKUP_RATE_LIMIT_SECONDS = 6


@dns_categories_router.post(
    "/dns-filter/enhanced-lookup",
    response_model=EnhancedLookupResponse,
    responses=ADMIN_RESPONSES
    | {
        422: {"model": ErrorEnvelope, "description": "Invalid domain format."},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded."},
    },
    status_code=status.HTTP_200_OK,
    summary="Look up a domain with full policy context",
)
@crud_endpoint("domain", "lookup", audit_log=False)
async def enhanced_domain_lookup(
    domain: DomainStr = Query(..., description="Domain to look up"),
    zone_id: str | None = Query(None, description="Zone ID for context"),
    device_uuid: str | None = Query(None, description="Device UUID"),
    username: str | None = Query(None, description="Username"),
    current_user: User = Depends(require_roles(["admin"])),
):
    import time as _time

    rl_status, rl_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:dns_enhanced_lookup:{current_user.username}",
        max_requests=1,
        window_seconds=_LOOKUP_RATE_LIMIT_SECONDS,
    )
    if rl_status != RateLimitStatus.ALLOWED:
        reset_at = float(rl_info.get("reset_at", 0))
        remaining = max(1, int(reset_at - _time.time()))
        raise HTTPRateLimitError(
            detail=_("Rate limit exceeded. Please wait %(seconds)d seconds.")
            % {"seconds": remaining},
            headers={"Retry-After": str(remaining)},
        )

    from api.network.dns_filter.domain_lookup import explain_domain

    verdict = await explain_domain(
        domain, zone_id=zone_id, device_uuid=device_uuid, username=username
    )
    source = verdict.source or "no_match"
    category = source.split(":", 1)[1] if source.startswith("category:") else None
    return standard_response(
        result={
            "domain": verdict.domain,
            "blocked": verdict.blocked,
            "whitelisted": verdict.whitelisted,
            "category": category,
            "action": "block" if verdict.blocked else "allow",
            "source": source,
            "matched_entry": verdict.matched_entry,
            "per_zone": verdict.per_zone,
            "note": verdict.note,
        }
    )


@dns_categories_router.get(
    "/dns-filter/category-statistics",
    response_model=CategoryStatisticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get statistics for all categories",
)
@crud_endpoint("category statistics", "get", audit_log=False)
async def get_category_statistics(
    current_user: User = Depends(require_roles(["admin"])),
):
    stats = await category_manager.get_category_statistics()

    return standard_response(statistics=stats.model_dump(mode="json"))


@dns_categories_router.get(
    "/dns-filter/policy-statistics",
    response_model=PolicyStatisticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get statistics for policies",
)
@crud_endpoint("policy statistics", "get", audit_log=False)
async def get_policy_statistics(current_user: User = Depends(require_roles(["admin"]))):
    stats = await category_manager.get_policy_statistics()

    return standard_response(statistics=stats.model_dump(mode="json"))


class P2PBlockConfigRequest(BaseModel):
    enabled: bool = False


def _p2p_block_status() -> dict:
    from ...core.config import get_config

    net = get_config().network
    return {
        "enabled": net.P2P_BLOCK_ENABLED,
        "tcp_ports": net.P2P_BLOCK_TCP_PORTS,
        "udp_ports": net.P2P_BLOCK_UDP_PORTS,
    }


@dns_categories_router.get(
    "/dns-filter/p2p-block/status",
    responses=ADMIN_RESPONSES | {200: {"model": APIResponse[P2PBlockStatusResponse]}},
    status_code=status.HTTP_200_OK,
    summary="Get P2P/BitTorrent firewall port-block status",
)
@crud_endpoint("P2P block status", "get", audit_log=False)
async def get_p2p_block_status(
    current_user: User = Depends(require_roles(["admin"])),
):
    return standard_response(data=_p2p_block_status())


@dns_categories_router.put(
    "/dns-filter/p2p-block",
    responses=ADMIN_RESPONSES | {200: {"model": APIResponse[P2PBlockUpdatedResponse]}},
    status_code=status.HTTP_200_OK,
    summary="Toggle P2P/BitTorrent firewall port blocking and apply it live",
)
@crud_endpoint("P2P block configuration", "update")
async def update_p2p_block(
    body: P2PBlockConfigRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...core.admin_state import is_admin_configured
    from ...core.config import _set_system_value, get_config
    from ...network.p2p_block import p2p_block_manager

    _set_system_value("P2P_BLOCK_ENABLED", "true" if body.enabled else "false")
    get_config().network.P2P_BLOCK_ENABLED = body.enabled

    admin_configured = await is_admin_configured()
    applied = await p2p_block_manager.apply_p2p_block(admin_configured=admin_configured)

    return standard_response(
        data={**_p2p_block_status(), "last_apply": applied},
        message=_("P2P block configuration applied"),
    )


__all__ = ["dns_categories_router"]
