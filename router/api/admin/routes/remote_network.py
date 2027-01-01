from __future__ import annotations

import base64
import io
from uuid import UUID

import qrcode
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import ValidationError

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.fresh_proof import has_fresh_proof
from ...i18n import _
from ...infrastructure.logging.audit_logger import audit_logger
from ...network.remote_access import ddns, service
from ...network.remote_access.models import DdnsConfig, PeerInput, ServerSettings

remote_network_router = APIRouter(
    prefix="/remote-network",
    tags=["Remote network"],
    dependencies=[Depends(require_admin), Depends(verify_csrf_token_state_changing)],
)


async def fresh(request: Request, actor: User) -> None:
    if not await has_fresh_proof(request, actor.username, 300):
        raise HTTPException(
            401,
            detail={
                "message": _("Confirm it is you before changing remote access."),
                "step_up_required": True,
                "username": actor.username,
            },
        )


def no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store, private"
    response.headers["Pragma"] = "no-cache"


async def audit(action: str, actor: User) -> None:
    await audit_logger.log_event(
        "remote_network:" + action,
        username=actor.username,
        details={"actor": actor.username},
        severity="INFO",
    )


@remote_network_router.get("")
async def get_status(response: Response) -> dict:
    no_store(response)
    try:
        return {"success": True, **await service.status()}
    except Exception:
        raise HTTPException(
            503, _("Remote access status is unavailable. Check the router services.")
        ) from None


@remote_network_router.put("/ddns")
async def save_ddns(
    body: dict,
    request: Request,
    response: Response,
    actor: User = Depends(require_admin),
) -> dict:
    no_store(response)
    await fresh(request, actor)
    try:
        result = await ddns.save(DdnsConfig(**body))
    except (ValidationError, ValueError):
        raise HTTPException(
            422, _("Check the DDNS name, provider identifiers and token.")
        ) from None
    except Exception:
        raise HTTPException(503, _("DDNS settings could not be saved.")) from None
    await audit("ddns_saved", actor)
    status = await ddns.update(force=True)
    return {
        "success": True,
        "config_saved": True,
        "config": result,
        "published": status.get("state") == "updated",
        "status": status,
    }


@remote_network_router.put("/relay")
async def save_relay(
    body: dict,
    request: Request,
    response: Response,
    actor: User = Depends(require_admin),
) -> dict:
    no_store(response)
    await fresh(request, actor)
    from ...browser.remote_config import normalise_relay_url
    from .settings import SettingsUpdateRequest, update_section

    url = normalise_relay_url(body.get("url"))
    if set(body) != {"url"} or url is None:
        raise HTTPException(
            422,
            _("Use wss://host[:port][/path] without credentials, query or fragment."),
        )
    result = await update_section(
        "remote_access",
        SettingsUpdateRequest(values={"BROWSER_REMOTE_RELAY_URL": url}),
        http_request=request,
        current_user=actor,
    )
    return {"success": True, "url": url, "settings": result}


@remote_network_router.post("/ddns/check")
async def check_ddns(
    request: Request, response: Response, actor: User = Depends(require_admin)
) -> dict:
    no_store(response)
    await fresh(request, actor)
    try:
        status = await ddns.update(force=True)
        return {
            "success": status.get("state") == "updated",
            "published": status.get("state") == "updated",
            "status": status,
        }
    except Exception:
        raise HTTPException(503, _("DDNS settings could not be saved.")) from None


@remote_network_router.put("/server")
async def save_server(
    body: dict,
    request: Request,
    response: Response,
    actor: User = Depends(require_admin),
) -> dict:
    no_store(response)
    await fresh(request, actor)
    try:
        result = await service.save_settings(ServerSettings(**body), actor.username)
    except (ValidationError, ValueError):
        raise HTTPException(
            422, _("Check the endpoint, tunnel subnet and pending changes.")
        ) from None
    except Exception:
        raise HTTPException(
            503,
            _(
                "The VPN change could not be applied. Previous settings are being restored. Check the outgoing VPN and firewall hooks."
            ),
        ) from None
    await audit("server_staged", actor)
    return {"success": True, "server": result}


@remote_network_router.post("/peers")
async def create_peer(
    body: dict,
    request: Request,
    response: Response,
    actor: User = Depends(require_admin),
) -> dict:
    no_store(response)
    await fresh(request, actor)
    try:
        result = await service.create_peer(PeerInput(**body), actor.username)
        profile = result.pop("client_config", None)
        qr = None
        if profile:
            output = io.BytesIO()
            qrcode.make(profile).save(output, format="PNG")
            qr = base64.b64encode(output.getvalue()).decode("ascii")
    except (ValidationError, ValueError):
        raise HTTPException(
            422,
            _(
                "Enable and confirm the server, then choose an active LAN device and a valid service port."
            ),
        ) from None
    except Exception:
        raise HTTPException(
            503, _("The VPN client could not be created. Check pending changes.")
        ) from None
    await audit("peer_staged", actor)
    return {"success": True, "server": result, "client_config": profile, "qr_png": qr}


@remote_network_router.delete("/peers/{identifier}")
async def delete_peer(
    identifier: UUID,
    request: Request,
    response: Response,
    actor: User = Depends(require_admin),
) -> dict:
    no_store(response)
    await fresh(request, actor)
    try:
        result = await service.delete_peer(str(identifier), actor.username)
    except ValueError:
        raise HTTPException(
            409, _("The VPN client no longer exists. Refresh this page.")
        ) from None
    except Exception:
        raise HTTPException(503, _("The VPN client could not be removed.")) from None
    await audit("peer_revoked", actor)
    return {"success": True, "server": result}


@remote_network_router.post("/changes/{nonce}/{action}")
async def finish_change(
    nonce: str,
    action: str,
    request: Request,
    response: Response,
    actor: User = Depends(require_admin),
) -> dict:
    no_store(response)
    await fresh(request, actor)
    if (
        action not in ("confirm", "undo")
        or len(nonce) != 32
        or any(c not in "0123456789abcdef" for c in nonce)
    ):
        raise HTTPException(422, _("Invalid network change."))
    try:
        result = await service.confirm(nonce, actor.username, undo=action == "undo")
    except ValueError:
        raise HTTPException(
            409,
            _(
                "The change expired or belongs to another administrator. Refresh this page."
            ),
        ) from None
    except Exception:
        raise HTTPException(
            503,
            _(
                "The network change could not be completed. Refresh and check its status."
            ),
        ) from None
    await audit("change_" + action, actor)
    return {"success": True, "server": result}
