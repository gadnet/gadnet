#!/usr/bin/env python3

from fastapi import APIRouter, Depends, Path, status

from api.i18n import _

from ...auth import User, require_roles
from ...auth.dependencies import require_admin, verify_csrf_token_state_changing
from ...core.exceptions import HTTPNotFoundError
from ...devices import policy_manager
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ..models.requests import UserDevicePolicyRequest
from ..models.responses import (
    CreateDevicePolicyResponse,
    GetUserPoliciesResponse,
    SimpleSuccessResponse,
)
from ._common import crud_endpoint, standard_response

policies_router = APIRouter(
    tags=["Policies"],
    dependencies=[Depends(require_admin)],
)


@policies_router.post(
    "/policies/device",
    response_model=CreateDevicePolicyResponse,
    responses=ADMIN_RESPONSES,
    summary="Create device policy for a user",
    status_code=status.HTTP_201_CREATED,
)
@crud_endpoint("device policy", "create")
async def create_device_policy(
    request: UserDevicePolicyRequest,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    policy = await policy_manager.create_device_policy(
        username=request.username,
        device_mac=request.device_mac,
        device_name=request.device_name,
        allowed_zones=request.allowed_zones,
        created_by=current_user.username,
        session_duration_hours=request.session_duration_hours,
    )

    return standard_response(
        data=policy.model_dump(),
        message=_("Device policy created successfully"),
        policy=policy.model_dump(),
    )


@policies_router.get(
    "/policies/user/{username}",
    response_model=GetUserPoliciesResponse,
    responses=ADMIN_RESPONSES,
    summary="List device policies for a user",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("user policies", "list", audit_log=False)
async def get_user_policies(
    username: str = Path(..., pattern=r"^[a-zA-Z0-9_-]+$", max_length=64),
    current_user: User = Depends(require_roles(["admin"])),
):
    get_module_logger(__name__).info(
        f"Admin {current_user.username} accessing policies for user {username}"
    )

    policies = await policy_manager.get_user_policies(username, current_user)
    return {
        "username": username,
        "policies": [policy.model_dump() for policy in policies],
        "count": len(policies),
    }


@policies_router.delete(
    "/policies/device/{username}/{device_id}",
    response_model=SimpleSuccessResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Policy not found."}},
    summary="Delete a device policy",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("device policy", "delete")
async def delete_device_policy(
    username: str = Path(..., pattern=r"^[a-zA-Z0-9_-]+$", max_length=64),
    device_id: str = Path(..., pattern=r"^[a-zA-Z0-9:_-]+$", max_length=64),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    from .devices import resolve_device_identifier

    device_key, mac_address = await resolve_device_identifier(device_id)

    success = await policy_manager.delete_device_policy(username, mac_address)

    if not success:
        raise HTTPNotFoundError(detail=_("Policy not found"))

    return standard_response(message=_("Device policy deleted successfully"))
