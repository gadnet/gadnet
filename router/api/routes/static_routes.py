from pathlib import Path

from fastapi import APIRouter, Request, status
from fastapi.responses import FileResponse, RedirectResponse, Response

static_router = APIRouter(tags=["routing"])

_FAVICON_PATH = Path(__file__).resolve().parents[1] / "static" / "favicon.ico"


@static_router.get(
    "/",
    status_code=status.HTTP_302_FOUND,
    summary="Smart redirect based on domain",
    response_class=Response,
    responses={302: {"description": "Redirect to the dashboard or admin panel."}},
)
async def root(request: Request):
    host = request.headers.get("host", "").lower()

    if host.startswith("admin."):
        return RedirectResponse(url="/admin/", status_code=302)
    return RedirectResponse(url="/dashboard/", status_code=302)


@static_router.get("/favicon.ico", include_in_schema=False)
async def favicon() -> FileResponse:
    return FileResponse(_FAVICON_PATH, media_type="image/x-icon")
