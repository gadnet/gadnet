#!/usr/bin/env python3

import time

from fastapi import APIRouter, Depends, status
from fastapi.responses import Response

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.credentials import credential_manager
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ..models.requests import (
    CredentialAddRequest,
    CredentialRemoveRequest,
    CredentialUpdateRequest,
    SetPrimaryRequest,
)
from ..models.responses import (
    ListCredentialsResponse,
    SimpleSuccessResponse,
)
from ._common import crud_endpoint

logger = get_module_logger(__name__)

credentials_router = APIRouter(
    tags=["Credentials"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


async def _enforce_credential_rate_limit(action: str, username: str) -> None:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"credential_{action}:{username}",
        max_requests=10,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before performing another credential operation."
            )
            % {"remaining": remaining},
        )


def _credential_summary(cred) -> dict:
    return {
        "credential_id": cred.credential_id,
        "device_name": cred.device_name,
        "device_type": cred.device_type,
        "created_at": cred.created_at,
        "last_used": cred.last_used,
        "is_primary": cred.is_primary,
        "is_active": cred.is_active,
        "transports": cred.transports,
        "backup_eligible": cred.backup_eligible,
        "backup_state": cred.backup_state,
        "device_mac": getattr(cred, "device_mac", None),
    }


async def _with_network_devices(username: str, summaries: list[dict]) -> list[dict]:
    if not any(s.get("device_mac") for s in summaries):
        return summaries
    from ...auth.services.member_enrolment import admin_device_facts

    try:
        names = {d["mac"]: d.get("name") for d in await admin_device_facts(username)}
    except Exception as e:  # noqa: BLE001
        logger.debug(f"device names for passkeys unavailable: {e}")
        return summaries
    for summary in summaries:
        summary["network_device"] = names.get(summary.get("device_mac") or "")
    return summaries


async def _other_accounts_passkeys(current_username: str) -> list[dict]:
    try:
        from .users import _fetch_all_users_batch

        accounts = []
        for row in await _fetch_all_users_batch():
            username = row.get("username")
            if not username or username == current_username:
                continue
            if not row.get("credential_count"):
                continue
            creds = await credential_manager.list_credentials(username)
            if not creds:
                continue
            accounts.append(
                {
                    "username": username,
                    "display_name": row.get("full_name") or "",
                    "is_admin": "admin" in (row.get("roles") or []),
                    "credentials": [_credential_summary(c) for c in creds],
                }
            )
        accounts.sort(key=lambda a: a["username"].lower())
        return accounts
    except Exception as e:  # noqa: BLE001
        logger.warning(f"Listing other accounts' passkeys failed: {e}", exc_info=True)
        return []


@credentials_router.get(
    "/credentials",
    response_model=ListCredentialsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all WebAuthn credentials for current admin",
)
async def list_credentials(current_user: User = Depends(require_roles(["admin"]))):
    try:
        credentials = await credential_manager.list_credentials(current_user.username)

        return {
            "success": True,
            "credentials": await _with_network_devices(
                current_user.username,
                [_credential_summary(cred) for cred in credentials],
            ),
            "total_count": len(credentials),
            "other_accounts": await _other_accounts_passkeys(current_user.username),
        }

    except Exception as e:
        logger.error(f"Error listing credentials: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_("An internal error occurred while listing credentials"),
        ) from e


@credentials_router.post(
    "/credentials/add",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
    summary="DEPRECATED: Direct credential add without attestation verification",
    response_class=Response,
    deprecated=True,
)
async def add_credential(
    request: CredentialAddRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    logger.warning(
        f"Rejected deprecated /credentials/add from {current_user.username} - "
        f"use /webauthn/register/begin + /webauthn/register/complete instead"
    )
    raise HTTPValidationError(
        detail=(
            _(
                "Direct credential registration is no longer supported. "
                "Use /webauthn/register/begin followed by /webauthn/register/complete "
                "for proper WebAuthn attestation verification."
            )
        ),
    )


@credentials_router.post(
    "/credentials/remove",
    response_model=SimpleSuccessResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Remove WebAuthn credential",
)
@crud_endpoint("credential", "remove")
async def remove_credential(
    request: CredentialRemoveRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_credential_rate_limit("remove", current_user.username)
    try:
        removed = await credential_manager.remove_credential(
            username=current_user.username,
            credential_id=request.credential_id,
            require_min_credentials=True,
        )

        if not removed:
            raise HTTPNotFoundError(detail=_("Credential not found"))

        logger.info(f"Credential removed for {current_user.username}")

        return {"success": True, "message": _("Credential removed successfully")}

    except ValueError as e:
        raise HTTPValidationError(detail=_("Internal server error")) from e
    except (HTTPNotFoundError, HTTPValidationError, HTTPInternalError):
        raise
    except Exception as e:
        logger.error(f"Error removing credential: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_("An internal error occurred while removing credential"),
        ) from e


@credentials_router.post(
    "/credentials/set-primary",
    response_model=SimpleSuccessResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Set a credential as the primary device",
)
@crud_endpoint("credential primary", "update")
async def set_primary_credential(
    request: SetPrimaryRequest, current_user: User = Depends(require_roles(["admin"]))
):
    await _enforce_credential_rate_limit("set_primary", current_user.username)
    try:
        await credential_manager.set_primary(
            username=current_user.username, credential_id=request.credential_id
        )

        logger.info(f"Primary device updated for {current_user.username}")

        return {"success": True, "message": _("Primary device updated successfully")}

    except ValueError as e:
        raise HTTPValidationError(detail=_("Internal server error")) from e
    except Exception as e:
        logger.error(f"Error setting primary credential: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_("An internal error occurred while setting primary credential"),
        ) from e


@credentials_router.post(
    "/credentials/update",
    response_model=SimpleSuccessResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Update credential metadata (device name)",
)
@crud_endpoint("credential", "update")
async def update_credential(
    request: CredentialUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_credential_rate_limit("update", current_user.username)
    try:
        await credential_manager.update_credential(
            username=current_user.username,
            credential_id=request.credential_id,
            device_name=request.device_name,
        )

        logger.info(
            f"Credential updated for {current_user.username}: {request.device_name}"
        )

        return {
            "success": True,
            "message": _("Device renamed to '%(device_name)s' successfully")
            % {"device_name": request.device_name},
        }

    except ValueError as e:
        raise HTTPValidationError(detail=_("Internal server error")) from e
    except Exception as e:
        logger.error(f"Error updating credential: {e}", exc_info=True)
        raise HTTPInternalError(
            detail=_("An internal error occurred while updating credential"),
        ) from e
