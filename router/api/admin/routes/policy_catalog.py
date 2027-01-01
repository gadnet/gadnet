#!/usr/bin/env python3

from typing import Any

from fastapi import APIRouter, Body, Depends, Path, status
from pydantic import BaseModel, ConfigDict, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import HTTPNotFoundError, HTTPServiceUnavailableError
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...updates import policy_catalog
from ._common import (
    crud_endpoint,
    invalidate_dns_filter_cache_on_write,
    standard_response,
)

policy_catalog_router = APIRouter(
    tags=["DNS Categories"],
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(require_admin),
        Depends(invalidate_dns_filter_cache_on_write),
    ],
)

_CATALOG_ID = r"^[a-z0-9][a-z0-9_-]{1,63}$"


class CatalogInstallOptions(BaseModel):

    model_config = ConfigDict(extra="forbid")

    refresh_interval_minutes: int | None = Field(default=None, ge=5, le=10080)


@policy_catalog_router.get(
    "/dns-filter/catalog",
    response_model=dict,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List the update server's policy catalogue and what is installed",
)
@crud_endpoint("policy catalogue", "list", audit_log=False)
async def get_catalog(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    return standard_response(**await policy_catalog.catalog_view())


@policy_catalog_router.post(
    "/dns-filter/catalog/refresh",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {503: {"model": ErrorEnvelope, "description": "Catalogue unavailable."}},
    status_code=status.HTTP_200_OK,
    summary="Fetch, verify and cache the policy catalogue now",
)
@crud_endpoint("policy catalogue", "refresh")
async def refresh_catalog(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        await policy_catalog.refresh_catalog(triggered_by=current_user.username)
    except policy_catalog.CatalogUnavailable as exc:
        reasons = {
            "disabled": _(
                "Updates are turned off on this router, so the catalogue cannot be fetched."
            ),
            "unverified": _(
                "The catalogue from the update server did not pass verification. "
                "The previous copy is kept."
            ),
        }
        reason = reasons.get(
            exc.kind,
            _(
                "The update server could not be reached. The previous copy is kept; "
                "try again later."
            ),
        )
        raise HTTPServiceUnavailableError(detail=reason) from exc
    return standard_response(**await policy_catalog.catalog_view())


@policy_catalog_router.post(
    "/dns-filter/catalog/sources/{catalog_id}/install",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Not in the catalogue."}},
    status_code=status.HTTP_201_CREATED,
    summary="Install a catalogue blocklist source",
)
@crud_endpoint("catalogue source", "install")
async def install_catalog_source(
    catalog_id: str = Path(..., pattern=_CATALOG_ID),
    options: CatalogInstallOptions | None = Body(default=None),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    catalog, _meta = await policy_catalog.cached_catalog()
    entry = next(
        (s for s in (catalog.sources if catalog else []) if s.id == catalog_id), None
    )
    if entry is None:
        raise HTTPNotFoundError(detail=_("Catalogue source not found"))
    local_id = await policy_catalog.install_source(
        entry,
        installed_by=current_user.username,
        refresh_interval_minutes=(
            options.refresh_interval_minutes if options else None
        ),
        catalog_sequence=catalog.sequence if catalog else 0,
    )
    return standard_response(
        message=_("Source '%(name)s' installed") % {"name": entry.name},
        source_id=local_id,
        catalog_id=catalog_id,
    )


@policy_catalog_router.post(
    "/dns-filter/catalog/policies/{catalog_id}/install",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Not in the catalogue."}},
    status_code=status.HTTP_201_CREATED,
    summary="Install a catalogue DNS policy preset",
)
@crud_endpoint("catalogue policy", "install")
async def install_catalog_policy(
    catalog_id: str = Path(..., pattern=_CATALOG_ID),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    catalog, _meta = await policy_catalog.cached_catalog()
    entry = next(
        (p for p in (catalog.policies if catalog else []) if p.id == catalog_id), None
    )
    if entry is None:
        raise HTTPNotFoundError(detail=_("Catalogue policy not found"))
    local_id = await policy_catalog.install_policy(
        entry, installed_by=current_user.username
    )
    return standard_response(
        message=_("Policy '%(name)s' installed") % {"name": entry.name},
        policy_id=local_id,
        catalog_id=catalog_id,
    )


@policy_catalog_router.post(
    "/dns-filter/catalog/conditional/{catalog_id}/install",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Not in the catalogue."}},
    status_code=status.HTTP_201_CREATED,
    summary="Install a catalogue conditional rule",
)
@crud_endpoint("catalogue conditional rule", "install")
async def install_catalog_conditional(
    catalog_id: str = Path(..., pattern=_CATALOG_ID),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    catalog, _meta = await policy_catalog.cached_catalog()
    entry = next(
        (
            r
            for r in (catalog.conditional_rules if catalog else [])
            if r.id == catalog_id
        ),
        None,
    )
    if entry is None:
        raise HTTPNotFoundError(detail=_("Catalogue rule not found"))
    local_id = await policy_catalog.install_conditional(
        entry, installed_by=current_user.username
    )
    return standard_response(
        message=_("Rule '%(name)s' installed") % {"name": entry.name},
        rule_id=local_id,
        catalog_id=catalog_id,
    )


@policy_catalog_router.delete(
    "/dns-filter/catalog/installed/{catalog_id}",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Nothing installed."}},
    status_code=status.HTTP_200_OK,
    summary="Cancel a catalogue subscription",
)
@crud_endpoint("catalogue entry", "uninstall")
async def uninstall_catalog_entry(
    catalog_id: str = Path(..., pattern=_CATALOG_ID),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    if not await policy_catalog.uninstall(catalog_id, removed_by=current_user.username):
        raise HTTPNotFoundError(detail=_("Nothing is installed from this entry"))
    return standard_response(message=_("Subscription cancelled"), catalog_id=catalog_id)
