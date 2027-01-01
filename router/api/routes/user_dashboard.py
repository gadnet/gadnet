from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from api.auth.models import User
from api.core.config import LEGACY_WEBPUSH_PAGE_PATHS, get_webpush_page_path
from api.startup.router_config import _get_error_templates

user_dashboard_router = APIRouter(tags=["user_dashboard"])

WEBPUSH_PAGE_PATH = get_webpush_page_path()


def _legacy_push_redirect(request: Request) -> RedirectResponse:
    from api.onboarding.hosting import onboarding_https_url

    return RedirectResponse(
        url=onboarding_https_url(WEBPUSH_PAGE_PATH), status_code=301
    )


for _legacy_path in LEGACY_WEBPUSH_PAGE_PATHS:
    if _legacy_path != WEBPUSH_PAGE_PATH:
        user_dashboard_router.add_api_route(
            _legacy_path,
            _legacy_push_redirect,
            methods=["GET"],
            include_in_schema=False,
        )


@user_dashboard_router.get(WEBPUSH_PAGE_PATH, response_class=HTMLResponse)
async def security_optin_page(request: Request):
    templates = _get_error_templates()
    csp_nonce = getattr(request.state, "csp_nonce", None)

    current_user: User | None = None
    try:
        from api.auth.dependencies import get_current_user_from_request

        current_user = await get_current_user_from_request(request)
    except Exception:
        current_user = None

    active_devices = []
    if current_user:
        try:
            from api.core.database import db

            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor,
                    match=f"push_subscription:{current_user.uuid}:*",
                    count=100,
                )
                from api.devices.ua_display import friendly_user_agent

                for key, data in zip(keys, await db.mget(list(keys)), strict=False):
                    if data:
                        raw_ua = data.get("user_agent", "Unknown device")
                        active_devices.append(
                            {
                                "user_agent": raw_ua,
                                "browser_label": friendly_user_agent(raw_ua),
                                "client_ip": data.get("client_ip", "No IP"),
                                "created_at": data.get("created_at", ""),
                                "endpoint_hash": key.rsplit(":", 1)[-1][:8],
                            }
                        )
                if cursor == 0:
                    break
        except Exception:
            pass

    return templates.TemplateResponse(
        request=request,
        name="security_optin.html",
        context={
            "request": request,
            "csp_nonce": csp_nonce,
            "csrf_token": request.cookies.get("__Host-csrf_token", ""),
            "user": current_user,
            "active_devices": active_devices,
        },
    )
