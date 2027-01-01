from __future__ import annotations

from pathlib import Path as FsPath
from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Path, Request, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates

from api.infrastructure.errors.responses import media_response
from api.onboarding.schemas import BrowserInstallerIndex

from ..core.admin_state import is_admin_configured
from ..core.config import (
    _get_system_value,
    get_config,
    get_webpush_page_path,
    router_host_names,
)
from ..i18n import register_asset_version, register_jinja_globals
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ..infrastructure.middleware.rate_limiting.types import (
    RateLimitStatus,
    parse_numeric_rate_limit,
)
from ..network.utilities import get_client_ip
from .client_apps import (
    MEDIA_TYPES,
    SIGNATURE_SUFFIX,
    has_signature,
    installer_file,
    latest_apps,
    media_type_for,
    signature_file,
)
from .hosting import (
    ONBOARDING_PREFIX,
    download_refused_for,
    household_https_base,
    household_sign_in_url,
    isolated_device_source,
    onboarding_https_url,
)

_logger = get_module_logger(__name__)

onboarding_router = APIRouter(prefix=ONBOARDING_PREFIX, tags=["Onboarding"])
browser_apps_router = APIRouter(prefix="/browser/apps", tags=["Onboarding"])

_templates = Jinja2Templates(
    directory=str(FsPath(__file__).parent.parent / "templates")
)
register_jinja_globals(_templates)
register_asset_version(_templates)

PLATFORMS = ("android", "windows")


def _rate(name: str, default: tuple[int, int]) -> tuple[int, int]:
    raw = str(_get_system_value(name, f"{default[0]}/{default[1]}"))
    return parse_numeric_rate_limit(raw, default)


async def _limited(request: Request, bucket: str, limit: tuple[int, int]) -> bool:
    ip = get_client_ip(request)
    try:
        rate_status, _info = await redis_rate_limiter.check_rate_limit(
            identifier=f"onboarding:{bucket}:{ip}",
            max_requests=limit[0],
            window_seconds=limit[1],
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("onboarding rate limiter unavailable: %s", exc)
        return False
    return rate_status != RateLimitStatus.ALLOWED


def detect_platform(user_agent: str | None) -> str:
    ua = (user_agent or "").lower()
    if "android" in ua:
        return "android"
    if "iphone" in ua or "ipad" in ua or "ipod" in ua:
        return "ios"
    if "windows" in ua:
        return "windows"
    return "other"


def _root_ca_sha256() -> str | None:
    from ..routes.pki import compute_root_ca_fingerprint

    try:
        fp = compute_root_ca_fingerprint()
    except Exception:  # noqa: BLE001
        _logger.warning("Root CA fingerprint unavailable", exc_info=True)
        return None
    return fp.replace(":", "").lower() if fp else None


def setup_payload() -> dict[str, Any]:
    hostname = str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan"))
    from .hosting import onboarding_host

    return {
        "host": hostname,
        "api_port": int(str(_get_system_value("BROWSER_API_PORT", "8445"))),
        "ca_sha256": _root_ca_sha256(),
        "onboarding_host": onboarding_host(),
    }


def setup_uri(payload: dict[str, Any]) -> str:
    scheme = str(_get_system_value("BROWSER_REDIRECT_SCHEMES", "gadnet-browser"))
    scheme = scheme.split(",", 1)[0].strip() or "gadnet-browser"
    query = {k: v for k, v in payload.items() if v not in (None, "")}
    return f"{scheme}://setup?{urlencode(query)}"


def _download_path(entry: dict[str, Any]) -> str:
    return f"{ONBOARDING_PREFIX}/apps/{entry['platform']}/{entry['filename']}"


def _public_entry(entry: dict[str, Any]) -> dict[str, Any]:
    public = {
        "version": entry.get("version"),
        "filename": entry.get("filename"),
        "size": entry.get("size"),
        "sha256": entry.get("sha256"),
        "signer_fingerprint": entry.get("signer_fingerprint"),
        "released": entry.get("released"),
        "url": _download_path(entry),
    }
    if has_signature(str(entry.get("platform", "")), entry):
        public["signature_url"] = _download_path(entry) + SIGNATURE_SUFFIX
    return public


def _format_size(size: Any) -> str:
    try:
        return f"{int(size) / (1024 * 1024):.1f} MB"
    except (TypeError, ValueError):
        return ""


def _group(value: str | None, width: int = 4) -> str:
    text = (value or "").upper()
    return " ".join(text[i : i + width] for i in range(0, len(text), width))


async def _paired_browser(request: Request) -> bool:
    if not getattr(request.state, "household_listener", False):
        return False
    from ..browser.listener import resolve_certificate

    try:
        if await resolve_certificate(request) is not None:
            return True
    except Exception as exc:  # noqa: BLE001
        _logger.warning("installer download: certificate lookup failed: %s", exc)
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return False
    from ..browser import store

    try:
        resolved = await store.verify_tunnel_token(
            auth[7:].strip(), get_client_ip(request)
        )
    except Exception:  # noqa: BLE001
        return False
    return bool(resolved)


async def _download_refused(request: Request) -> bool:
    if not download_refused_for(get_client_ip(request)):
        return False
    return not await _paired_browser(request)


def _verify_url(platform: str, entry: dict[str, Any] | None) -> str:
    from ..updates.site import client_app_page_url

    if not entry:
        return ""
    return client_app_page_url(platform, entry.get("version")) or ""


def _verify_host() -> str:
    from urllib.parse import urlparse

    from ..updates.site import update_site_origin

    return urlparse(update_site_origin() or "").netloc


def _portal_css() -> str:
    from ..network.captive_portal._inline_assets import PORTAL_CSS

    return PORTAL_CSS


@onboarding_router.get(
    "/",
    response_class=HTMLResponse,
    summary="GADNET Browser download page",
    responses={
        200: {"description": "Download page."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
    },
)
async def onboarding_page(request: Request) -> Response:
    if not await is_admin_configured():
        return HTMLResponse(status_code=404, content="Not found")
    if await isolated_device_source(get_client_ip(request)):
        return HTMLResponse(
            status_code=404, content="Not found", headers={"Cache-Control": "no-store"}
        )
    if await _limited(request, "page", _rate("ONBOARDING_RATE_PAGE", (60, 300))):
        return HTMLResponse(status_code=429, content="Too many requests")

    detected = detect_platform(request.headers.get("user-agent"))
    refused = await _download_refused(request)
    apps = {} if refused else latest_apps()
    ordered = sorted(PLATFORMS, key=lambda p: (p != detected, p))
    cards = [
        {
            "platform": platform,
            "detected": platform == detected,
            "entry": apps.get(platform),
            "url": _download_path(apps[platform]) if platform in apps else "",
            "size": (
                _format_size(apps[platform].get("size")) if platform in apps else ""
            ),
            "sha256": _group(apps[platform].get("sha256")) if platform in apps else "",
            "signer": (
                _group(apps[platform].get("signer_fingerprint"))
                if platform in apps
                else ""
            ),
            "verify_url": _verify_url(platform, apps.get(platform)),
            "verify_host": _verify_host(),
        }
        for platform in ordered
    ]
    payload = setup_payload()
    scan_enabled = request.url.scheme == "https"
    if scan_enabled:
        request.state.allow_camera_self = True
    context = {
        "request": request,
        "csp_nonce": getattr(request.state, "csp_nonce", None),
        "config": {"domain": "GADNET"},
        "version": get_config().pwa.APP_VERSION,
        "portal_css": _portal_css(),
        "detected": detected,
        "download_refused": refused,
        "cards": [] if refused else cards,
        "setup_uri": setup_uri(payload),
        "https_url": (
            onboarding_https_url("/") if request.url.scheme == "http" else ""
        ),
        "push_url": onboarding_https_url(get_webpush_page_path()),
        "account_url": household_sign_in_url(),
        "enrol_base": household_https_base() + "/auth/enrol/",
        "ca_sha256": _group(payload.get("ca_sha256")),
        "router_host": payload["host"],
        "scan_enabled": scan_enabled,
        "scan_hosts": " ".join(router_host_names()),
    }
    return _templates.TemplateResponse(
        request=request,
        name="onboarding.html",
        context=context,
        headers={"Cache-Control": "no-store"},
    )


@browser_apps_router.get(
    "/latest.json",
    summary="Newest GADNET Browser installer per platform (household listener)",
    responses={
        404: {"description": "No admin configured yet (Stage 1)."},
        200: {"description": "Installer index and router setup data."}
        | {"model": BrowserInstallerIndex},
    },
)
@onboarding_router.get(
    "/apps/latest.json",
    summary="Newest GADNET Browser installer per platform",
    responses={
        404: {"description": "Stage 1, or a guest / isolation / Setup-AP address."},
        200: {"description": "Installer index and router setup data."}
        | {"model": BrowserInstallerIndex},
    },
)
async def latest_json(request: Request) -> JSONResponse:
    if not await is_admin_configured() or await _download_refused(request):
        return JSONResponse(
            status_code=404,
            content={"error": "not_found"},
            headers={"Cache-Control": "no-store"},
        )
    try:
        from .client_apps import maybe_refresh_from_poll

        maybe_refresh_from_poll()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("client apps refresh not started: %s", exc)
    apps = latest_apps()
    payload = setup_payload()
    return JSONResponse(
        content={
            "apps": {p: _public_entry(e) for p, e in apps.items()},
            "setup": payload,
            "setup_uri": setup_uri(payload),
        },
        headers={"Cache-Control": "no-cache"},
    )


_INSTALLER_SUCCESS_RESPONSE = {
    200: media_response(
        "Browser installer or its detached JSON signature.",
        binary=(*MEDIA_TYPES.values(), "application/octet-stream"),
    )
    | {"model": dict[str, Any]},
}


@browser_apps_router.get(
    "/{platform}/{filename}",
    summary="Download a GADNET Browser installer (household listener)",
    responses=(
        {
            200: {"description": "The installer, or its release signature."},
            304: {"description": "Unchanged (If-None-Match)."},
            404: {"description": "Unknown platform or file, or Stage 1."},
            429: {"description": "Too many downloads from this address."},
        }
    )
    | _INSTALLER_SUCCESS_RESPONSE,
    response_class=Response,
)
@onboarding_router.get(
    "/apps/{platform}/{filename}",
    summary="Download a GADNET Browser installer",
    responses=(
        {
            200: {"description": "The installer, or its release signature."},
            304: {"description": "Unchanged (If-None-Match)."},
            404: {"description": "Unknown platform or file, or Stage 1."},
            429: {"description": "Too many downloads from this address."},
        }
    )
    | _INSTALLER_SUCCESS_RESPONSE,
    response_class=Response,
)
async def download_installer(
    request: Request,
    platform: str = Path(..., pattern=r"^(android|windows)$"),
    filename: str = Path(..., pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"),
) -> Response:
    if not await is_admin_configured() or await _download_refused(request):
        return Response(status_code=404, headers={"Cache-Control": "no-store"})
    if filename.endswith(SIGNATURE_SUFFIX):
        signature = signature_file(platform, filename[: -len(SIGNATURE_SUFFIX)])
        if signature is None:
            return Response(status_code=404, headers={"Cache-Control": "no-store"})
        return FileResponse(
            signature,
            media_type="application/json",
            headers={
                "Cache-Control": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )
    found = installer_file(platform, filename)
    if found is None:
        return Response(status_code=404, headers={"Cache-Control": "no-store"})
    path, entry = found
    etag = f'"{entry["sha256"]}"'
    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag}
        )
    if await _limited(
        request, "download", _rate("ONBOARDING_RATE_DOWNLOAD", (10, 3600))
    ):
        return Response(status_code=429, headers={"Retry-After": "600"})
    return FileResponse(
        path,
        media_type=media_type_for(filename),
        filename=filename,
        headers={
            "ETag": etag,
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
            "X-Installer-SHA256": entry["sha256"],
        },
    )
