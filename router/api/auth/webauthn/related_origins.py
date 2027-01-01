from fastapi import APIRouter
from fastapi.responses import JSONResponse

from api.auth.schemas import WebAuthnRelatedOriginsResponse

from ...core.config import _get_system_value
from ...infrastructure.errors import PUBLIC_RESPONSES

WELL_KNOWN_WEBAUTHN_PATH = "/.well-known/webauthn"

related_origins_router = APIRouter(tags=["WebAuthn"])


def related_origins() -> list[str]:
    hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    port = _get_system_value("GADNET_PORT", 8443, value_type=int)
    origins: list[str] = []
    for sub in ("setup", "admin"):
        origins.append(f"https://{sub}.{hostname}:{port}")
        origins.append(f"https://{sub}.{hostname}")
    return origins


@related_origins_router.get(
    WELL_KNOWN_WEBAUTHN_PATH,
    responses=PUBLIC_RESPONSES | {200: {"model": WebAuthnRelatedOriginsResponse}},
    summary="WebAuthn Related Origin Requests: origins allowed to use this RP ID.",
)
async def well_known_webauthn() -> JSONResponse:
    return JSONResponse(
        content={"origins": related_origins()},
        media_type="application/json",
        headers={"Cache-Control": "public, max-age=300"},
    )
