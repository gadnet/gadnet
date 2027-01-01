from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...i18n import _
from ...infrastructure.logging.audit_logger import audit_logger
from ...network.wireguard import service

wireguard_router = APIRouter(
    tags=["WireGuard"],
    dependencies=[Depends(require_admin), Depends(verify_csrf_token_state_changing)],
)


@wireguard_router.get("/wireguard")
async def get_wireguard() -> dict[str, Any]:
    try:
        return {"success": True, **await service.status()}
    except Exception:
        raise HTTPException(
            503,
            _(
                "WireGuard is unavailable. Check the router service and installed tools."
            ),
        ) from None


@wireguard_router.put("/wireguard")
async def put_wireguard(
    body: dict[str, Any], current_user: User = Depends(require_admin)
) -> dict[str, Any]:
    try:
        result = await service.save(body)
    except (ValidationError, ValueError):
        raise HTTPException(
            422,
            _(
                "Invalid WireGuard settings. Check the addresses, keys and selected users."
            ),
        ) from None
    except Exception:
        raise HTTPException(
            503,
            _(
                "WireGuard could not be applied. Internet protection has not been released; check the router."
            ),
        ) from None
    await audit_logger.log_security_event(
        event_type="wireguard_policy_saved",
        username=current_user.username,
        details={
            "enabled": result["config"]["enabled"],
            "scope": result["config"]["scope"],
            "users": result["config"]["users"],
            "devices": result["config"]["devices"],
        },
        severity="high",
    )
    return {"success": True, **result}
