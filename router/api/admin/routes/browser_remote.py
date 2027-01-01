from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path as FilePath
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Path
from fastapi.responses import FileResponse

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...browser.partner_profile import PartnerProfile
from ...browser.remote_admission import candidates
from ...browser.remote_config import (
    SETTINGS_KEY,
    IdentityProbeInput,
    RemoteSettings,
    ResourceInput,
    get_settings,
    list_resources,
    resource_key,
)
from ...core.database import db
from ...i18n import _
from ...infrastructure.logging.audit_logger import audit_logger

PARTNER_PROFILE_PREFIX = "browser:partner:profile:"
_PARTNER_PROFILE_READ_BATCH = 100

__all__ = ["browser_remote_router", "candidates"]

browser_remote_router = APIRouter(
    prefix="/browser/remote",
    tags=["Browser"],
    dependencies=[Depends(require_admin), Depends(verify_csrf_token_state_changing)],
)
ID_PATH = Path(
    pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


@browser_remote_router.get("/guide", response_class=FileResponse)
async def download_partner_ztna_guide() -> FileResponse:
    return FileResponse(
        FilePath(__file__).resolve().parents[1]
        / "guides"
        / "gadnet-partner-ztna-instrukcja.pdf",
        media_type="application/pdf",
        filename="gadnet-partner-ztna-instrukcja.pdf",
        headers={"Cache-Control": "no-store"},
    )


async def validate_members(payload: ResourceInput) -> dict:
    selected = next(
        (d for d in await candidates() if d["device_mac"] == payload.device_mac), None
    )
    if selected is None:
        raise HTTPException(
            422, "Choose an active LAN device outside the admin and isolation zones."
        )
    user_uuids = {}
    for username in payload.users:
        user = await db.get_user_by_username(username)
        if not user or not user.get("is_active", True):
            raise HTTPException(422, "Choose existing active users.")
        try:
            user_uuids[username] = str(UUID(user["uuid"]))
        except (KeyError, ValueError, TypeError) as exc:
            raise HTTPException(422, "User identity is unavailable.") from exc
    return {
        "user_uuids": user_uuids,
        "device_binding": {
            "assignment_id": selected["assignment_id"],
            "assigned_at": selected["assigned_at"],
            "zone_id": selected["zone_id"],
        },
    }


async def audit(
    action: str, actor: User, resource_id: str | None = None, **extra
) -> None:
    await audit_logger.log_event(
        "browser_remote:" + action,
        details={"actor": actor.username, "resource_id": resource_id, **extra},
        severity="INFO",
    )


@browser_remote_router.get("/partners", response_model=dict[UUID, PartnerProfile])
async def list_partner_profiles() -> dict[UUID, PartnerProfile]:
    keys = sorted(await db.keys(PARTNER_PROFILE_PREFIX + "*") or [])
    profiles = {}
    for offset in range(0, len(keys), _PARTNER_PROFILE_READ_BATCH):
        batch = keys[offset : offset + _PARTNER_PROFILE_READ_BATCH]
        for key, stored in zip(batch, await db.mget(batch), strict=True):
            if stored is not None:
                profiles[UUID(key.removeprefix(PARTNER_PROFILE_PREFIX))] = (
                    PartnerProfile.model_validate(stored)
                )
    return profiles


@browser_remote_router.put("/partners/{partner_id}", response_model=PartnerProfile)
async def save_partner_profile(
    partner_id: UUID,
    payload: PartnerProfile,
    current_user: User = Depends(require_admin),
) -> PartnerProfile:
    if payload.access_policy == "certificate_fido2":
        raise HTTPException(
            422, _("Partner certificate and FIDO2 enforcement is unavailable.")
        )
    if not await db.set(
        PARTNER_PROFILE_PREFIX + str(partner_id), payload.model_dump(mode="json")
    ):
        raise HTTPException(503, "Partner profile could not be saved.")
    await audit("partner_profile_saved", current_user, str(partner_id))
    return payload


@browser_remote_router.delete("/partners/{partner_id}", status_code=204)
async def delete_partner_profile(
    partner_id: UUID, current_user: User = Depends(require_admin)
) -> None:
    if await db.delete(PARTNER_PROFILE_PREFIX + str(partner_id)):
        await audit("partner_profile_deleted", current_user, str(partner_id))


PROBE_RATE_PREFIX = "browser:remote:probe_rate:"
PROBE_RECEIPT_PREFIX = "browser:remote:probe_receipt:"
PROBE_RATE_LIMIT = 20
PROBE_RECEIPT_TTL = 1800


def _receipt_key(mac: str, service: str, port: int, fingerprint: str) -> str:
    import hashlib

    material = f"{mac.lower()}|{service}|{port}|{fingerprint}".encode()
    return PROBE_RECEIPT_PREFIX + hashlib.sha256(material).hexdigest()


async def _identity_was_read(payload: ResourceInput, existing: dict | None) -> None:
    if payload.identity is None:
        return
    unchanged = (
        isinstance(existing, dict)
        and existing.get("identity") == payload.identity.model_dump(mode="json")
        and existing.get("device_mac") == payload.device_mac
        and existing.get("service") == payload.service
        and existing.get("port") == payload.port
    )
    if unchanged:
        return
    receipt = _receipt_key(
        payload.device_mac, payload.service, payload.port, payload.identity.sha256
    )
    if not await db.get(receipt):
        raise HTTPException(
            422, "Read the device identity again before saving this resource."
        )


@browser_remote_router.get("")
async def status(current_user: User = Depends(require_admin)) -> dict:
    from ...browser.remote_connector import STATE
    from ...devices.presence import presence_by_mac

    presence = await presence_by_mac()
    devices = await candidates()
    for device in devices:
        device["is_online"] = presence.get(device["device_mac"])

    return {
        "success": True,
        "settings": (await get_settings()).model_dump(),
        "resources": await list_resources(),
        "devices": devices,
        "operational": STATE["connected"],
        "stage": STATE["stage"],
        "configured": STATE["configured"],
        "last_error": STATE.get("last_error"),
        "last_error_at": STATE.get("last_error_at"),
        "bridge_failures": STATE.get("bridge_failures", 0),
        "last_bridge_error": STATE.get("last_bridge_error"),
        "last_bridge_error_at": STATE.get("last_bridge_error_at"),
        "message": "Remote connections require relay provisioning and a paired browser with a fresh passkey.",
    }


@browser_remote_router.put("/settings")
async def save_settings(
    payload: RemoteSettings, current_user: User = Depends(require_admin)
) -> dict:
    stored = payload.model_dump(mode="json")
    stored.pop("relay_url", None)
    await db.set(SETTINGS_KEY, stored)
    if payload.requested_enabled:
        from ...browser.remote_transport import ensure_transport

        await ensure_transport()
    await audit("settings_saved", current_user)
    return {"success": True, "operational": False}


@browser_remote_router.post("/transport/rotate")
async def rotate_transport(current_user: User = Depends(require_admin)) -> dict:
    from ...browser.remote_transport import rotate_transport as rotate

    config = await rotate()
    await audit("transport_rotated", current_user)
    return {"success": True, "channel": config["channel"]}


@browser_remote_router.post("/identity")
async def read_identity(
    payload: IdentityProbeInput, current_user: User = Depends(require_admin)
) -> dict:
    from ...browser.remote_admission import snapshot
    from ...browser.remote_config import safe_target
    from ...browser.remote_identity import ProbeFailed, probe

    rate_key = PROBE_RATE_PREFIX + current_user.username
    attempts = await db.incr(rate_key)
    if attempts == 1:
        await db.expire(rate_key, 60)
    if attempts > PROBE_RATE_LIMIT:
        raise HTTPException(429, "Too many identity reads. Wait a minute.")
    target = {
        "device_mac": payload.device_mac,
        "service": payload.service,
        "port": payload.port,
    }
    try:
        inputs = await snapshot(fresh=True)
    except LookupError as exc:
        raise HTTPException(503, "lease_state_unavailable") from exc
    device = next(
        (d for d in inputs.candidates if d["device_mac"] == payload.device_mac), None
    )
    address = inputs.leases.get(payload.device_mac)
    if (
        device is None
        or not address
        or address != device.get("current_ip")
        or not safe_target(address, inputs.router_addresses)
    ):
        raise HTTPException(
            422, "Choose an active LAN device outside the admin and isolation zones."
        )
    try:
        identity = await probe(payload.service, address, payload.port)
    except ProbeFailed as exc:
        error = str(exc.args[0] if exc.args else "failed")
        await audit("identity_probe_failed", current_user, error=error, **target)
        return {"success": False, "error": error}
    await db.set(
        _receipt_key(
            payload.device_mac, payload.service, payload.port, identity.sha256
        ),
        True,
        expire=PROBE_RECEIPT_TTL,
    )
    await audit("identity_read", current_user, fingerprint=identity.sha256, **target)
    return {"success": True, "identity": identity.model_dump(mode="json")}


@browser_remote_router.post("/resources", status_code=201)
async def create_resource(
    payload: ResourceInput, current_user: User = Depends(require_admin)
) -> dict:
    bindings = await validate_members(payload)
    await _identity_was_read(payload, None)
    resource_id = str(uuid4())
    record = {
        **payload.model_dump(mode="json"),
        **bindings,
        "id": resource_id,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    await db.set(resource_key(resource_id), record)
    await audit("resource_created", current_user, resource_id)
    return {"success": True, "resource": record}


@browser_remote_router.put("/resources/{resource_id}")
async def update_resource(
    payload: ResourceInput,
    resource_id: str = ID_PATH,
    current_user: User = Depends(require_admin),
) -> dict:
    key = resource_key(resource_id)
    existing = await db.get(key)
    if not existing:
        raise HTTPException(404, "Resource not found.")
    bindings = await validate_members(payload)
    await _identity_was_read(payload, existing)
    record = {
        **payload.model_dump(mode="json"),
        **bindings,
        "id": resource_id,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    await db.set(key, record)
    await audit("resource_updated", current_user, resource_id)
    return {"success": True, "resource": record}


@browser_remote_router.delete("/resources/{resource_id}")
async def delete_resource(
    resource_id: str = ID_PATH, current_user: User = Depends(require_admin)
) -> dict:
    key = resource_key(resource_id)
    if not await db.get(key):
        raise HTTPException(404, "Resource not found.")
    await db.delete(key)
    await audit("resource_deleted", current_user, resource_id)
    return {"success": True}
