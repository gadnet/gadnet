#!/usr/bin/env python3

from fastapi import APIRouter, Body, Depends, Query, Response, status

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.dns_filter.api_response_models import (
    ActivationListResponse,
    ActivationLogResponse,
    ActivationResponse,
    ConditionalHealthFixResponse,
    ConditionalHealthResponse,
    ConditionalPresetsResponse,
    ConditionalRuleListResponse,
    ConditionalRuleResponse,
    ConditionalStatisticsResponse,
    DeactivateResponse,
    TestTriggerResponse,
)
from ...network.dns_filter.conditional_manager import conditional_block_manager
from ...network.dns_filter.enforcement_control import DeactivationUnconfirmedError
from ...network.dns_filter.models import (
    ConditionalPresetScope,
    ConditionalRuleCreate,
    ConditionalRuleMode,
    ConditionalRuleUpdate,
)
from ...network.dns_filter.parsers import DomainStr
from ._common import (
    DNS_FILTER_CACHE_TAG,
    DNS_FILTER_LIST_CACHE_TTL,
    crud_endpoint,
    invalidate_dns_filter_cache_on_write,
)

__all__ = ["dns_conditional_router"]

dns_conditional_router = APIRouter(
    tags=["DNS Conditional Blocking"],
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(require_admin),
        Depends(invalidate_dns_filter_cache_on_write),
    ],
)


@dns_conditional_router.get(
    "/dns-filter/conditional/rules",
    response_model=ConditionalRuleListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all conditional blocking rules",
)
async def list_conditional_rules(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        from ...cache.advanced_cache import advanced_cache

        async def _compute():
            rules = await conditional_block_manager.get_rules()
            return [r.model_dump(mode="json") for r in rules]

        rules = await advanced_cache.get_or_compute(
            key="cache:admin:dns_filter:conditional_rules",
            compute_fn=_compute,
            ttl=DNS_FILTER_LIST_CACHE_TTL,
            tags=[DNS_FILTER_CACHE_TAG],
        )
        return {
            "rules": rules,
            "total": len(rules),
        }
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to list conditional rules: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.post(
    "/dns-filter/conditional/rules",
    response_model=ConditionalRuleResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {422: {"description": "Trigger or blocked domains missing"}},
    summary="Create a new conditional blocking rule",
)
@crud_endpoint("conditional rule", "create")
async def create_conditional_rule(
    data: ConditionalRuleCreate,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        if not data.trigger_domains:
            raise HTTPValidationError(
                detail=_("At least one trigger domain is required")
            )
        if not data.blocked_domains:
            raise HTTPValidationError(
                detail=_("At least one blocked domain is required")
            )

        rule = await conditional_block_manager.create_rule(data)
        return {"rule": rule.model_dump(mode="json"), "message": _("Rule created")}
    except HTTPValidationError:
        raise
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to create conditional rule: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.get(
    "/dns-filter/conditional/rules/{rule_id}",
    response_model=ConditionalRuleResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "Rule not found"}},
    status_code=status.HTTP_200_OK,
    summary="Get a conditional rule by ID",
)
async def get_conditional_rule(
    rule_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    rule = await conditional_block_manager.get_rule(rule_id)
    if not rule:
        raise HTTPNotFoundError(detail=_("Rule not found"))
    return {"rule": rule.model_dump(mode="json")}


@dns_conditional_router.put(
    "/dns-filter/conditional/rules/{rule_id}",
    response_model=ConditionalRuleResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Rule not found"},
        422: {"description": "Invalid update payload"},
    },
    status_code=status.HTTP_200_OK,
    summary="Update a conditional rule",
)
@crud_endpoint("conditional rule", "update")
async def update_conditional_rule(
    rule_id: str,
    data: ConditionalRuleUpdate,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        rule = await conditional_block_manager.update_rule(rule_id, data)
        if not rule:
            raise HTTPNotFoundError(detail=_("Rule not found"))
        return {"rule": rule.model_dump(mode="json"), "message": _("Rule updated")}
    except HTTPNotFoundError:
        raise
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to update conditional rule: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.delete(
    "/dns-filter/conditional/rules/{rule_id}",
    status_code=204,
    response_class=Response,
    responses=ADMIN_RESPONSES | {404: {"description": "Rule not found"}},
    summary="Delete a conditional rule",
)
@crud_endpoint("conditional rule", "delete")
async def delete_conditional_rule(
    rule_id: str,
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    try:
        deleted = await conditional_block_manager.delete_rule(rule_id)
        if not deleted:
            raise HTTPNotFoundError(detail=_("Rule not found"))
        return Response(status_code=204)
    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to delete conditional rule: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.get(
    "/dns-filter/conditional/presets",
    response_model=ConditionalPresetsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List available preset templates",
)
async def list_presets(
    current_user: User = Depends(require_roles(["admin"])),
):
    presets = conditional_block_manager.get_presets()
    return {"presets": presets}


@dns_conditional_router.post(
    "/dns-filter/conditional/from-preset/{preset_name}",
    response_model=ConditionalRuleResponse,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Preset not found"},
        422: {"description": "Invalid scope or duplicate rule"},
    },
    summary="Create a rule from a preset template",
)
@crud_endpoint("conditional rule preset", "create")
async def create_from_preset(
    preset_name: str,
    scope: ConditionalPresetScope | None = Body(default=None),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        scope = scope or ConditionalPresetScope()
        rule = await conditional_block_manager.create_from_preset(
            preset_name, usernames=scope.usernames, device_ids=scope.device_ids
        )
        if not rule:
            raise HTTPNotFoundError(
                detail=_("Preset '%(preset_name)s' not found")
                % {"preset_name": preset_name},
            )
        return {
            "rule": rule.model_dump(mode="json"),
            "message": _("Rule created from preset '%(preset_name)s'")
            % {"preset_name": preset_name},
        }
    except HTTPNotFoundError:
        raise
    except ValueError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to create from preset: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.get(
    "/dns-filter/conditional/activations",
    response_model=ActivationListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List active conditional blocking activations",
)
async def list_activations(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        activations = await conditional_block_manager.get_active_activations()
        return {
            "activations": [a.model_dump(mode="json") for a in activations],
            "total": len(activations),
        }
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to list activations: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.post(
    "/dns-filter/conditional/activate/{rule_id}",
    response_model=ActivationResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Rule not found or disabled"},
        422: {"description": "The rule names nobody to activate it for"},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Manually activate a conditional rule",
)
@crud_endpoint("conditional rule activation", "create")
async def manual_activate(
    rule_id: str,
    zone_id: str = Query(default="default", description="Zone to activate for"),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        rule = await conditional_block_manager.get_rule(rule_id)
        if (
            rule
            and rule.mode == ConditionalRuleMode.TRIGGERED
            and zone_id == "default"
            and not (rule.usernames or rule.device_ids or rule.zone_ids)
        ):
            raise HTTPValidationError(
                detail=_("Choose the people or devices this rule applies to first")
            )
        activation = await conditional_block_manager.activate_rule(
            rule_id, zone_id, "manual", "manual-activation"
        )
        if not activation:
            if conditional_block_manager.enforcement_is_remote:
                raise HTTPInternalError(
                    detail=_(
                        "Enforcement worker did not confirm the activation in "
                        "time. Check the gadnet-enforcer service."
                    )
                )
            raise HTTPNotFoundError(detail=_("Rule not found or disabled"))
        return {
            "activation": activation.model_dump(mode="json"),
            "message": _("Rule activated"),
        }
    except (HTTPNotFoundError, HTTPInternalError, HTTPValidationError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to activate rule: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.post(
    "/dns-filter/conditional/deactivate/{activation_id}",
    response_model=DeactivateResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Activation not found"},
        503: {"description": "Enforcer did not confirm deactivation"},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Manually deactivate a conditional blocking activation",
)
@crud_endpoint("conditional rule activation", "delete")
async def manual_deactivate(
    activation_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        success = await conditional_block_manager.deactivate(activation_id)
        if not success:
            raise HTTPNotFoundError(detail=_("Activation not found"))
        return {"message": _("Activation deactivated"), "activation_id": activation_id}
    except DeactivationUnconfirmedError as exc:
        raise HTTPServiceUnavailableError(
            detail=_(
                "Enforcement worker did not confirm deactivation. Check the gadnet-enforcer service."
            )
        ) from exc
    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to deactivate: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.get(
    "/dns-filter/conditional/log",
    response_model=ActivationLogResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get activation history log",
)
async def get_activation_log(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=10000),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        log = await conditional_block_manager.get_activation_log(limit, offset)
        return {"log": log, "total": len(log), "limit": limit, "offset": offset}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to get activation log: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.get(
    "/dns-filter/conditional/statistics",
    response_model=ConditionalStatisticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get conditional blocking statistics including infrastructure health",
)
async def get_conditional_statistics(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        stats = await conditional_block_manager.get_statistics()
        health = await conditional_block_manager.get_health()
        return {"statistics": stats, "health": health}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to get statistics: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.get(
    "/dns-filter/conditional/health",
    response_model=ConditionalHealthResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get conditional blocking infrastructure health status",
)
async def get_conditional_health(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        health = await conditional_block_manager.get_health()
        return health
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to get health: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.post(
    "/dns-filter/conditional/health/fix",
    response_model=ConditionalHealthFixResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Attempt to auto-fix conditional blocking prerequisites (enable log-queries)",
)
@crud_endpoint("conditional rule health", "update")
async def fix_conditional_health(
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        fixed = await conditional_block_manager._ensure_log_queries_enabled()
        health = await conditional_block_manager.get_health()
        return {
            "fixed": fixed,
            "health": health,
            "message": (
                "Log-queries enabled in dnsmasq config"
                if fixed
                else "Could not auto-fix prerequisites"
            ),
        }
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to fix health: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e


@dns_conditional_router.post(
    "/dns-filter/conditional/test-trigger",
    response_model=TestTriggerResponse,
    responses=ADMIN_RESPONSES | {422: {"description": "Invalid IP or domain"}},
    status_code=status.HTTP_200_OK,
    summary="Manually simulate a DNS trigger event for diagnostic purposes",
)
@crud_endpoint("conditional rule trigger test", "create")
async def test_trigger(
    domain: DomainStr = Body(..., embed=True, min_length=3, max_length=253),
    source_ip: str = Body(..., embed=True),
    current_user: User = Depends(require_roles(["admin"])),
):
    import ipaddress as _ipaddress

    try:
        _ipaddress.ip_address(source_ip)
    except ValueError as e:
        raise HTTPValidationError(
            detail=_("Invalid IP address: %(source_ip)s") % {"source_ip": source_ip}
        ) from e

    if "." not in domain:
        raise HTTPValidationError(
            detail=_("Domain must have at least 2 labels (e.g., example.com)")
        )

    try:
        before = await conditional_block_manager.get_active_activations()
        before_ids = {a.activation_id for a in before}

        await conditional_block_manager.check_trigger(domain, source_ip)

        after = await conditional_block_manager.get_active_activations()
        new_activations = [
            a.model_dump(mode="json")
            for a in after
            if a.activation_id not in before_ids
        ]
        extended = len(after) == len(before) and len(after) > 0

        return {
            "domain": domain,
            "source_ip": source_ip,
            "new_activations": new_activations,
            "activations_extended": extended,
            "message": (
                f"Trigger simulated: {len(new_activations)} new activation(s)"
                if new_activations
                else (
                    "Trigger matched existing activation (timeout extended)"
                    if extended
                    else "No matching rules found for this domain/IP combination"
                )
            ),
        }
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to test trigger: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Internal server error")) from e
