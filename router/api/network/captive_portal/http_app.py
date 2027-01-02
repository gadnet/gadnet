#!/usr/bin/env python3

import asyncio
import html
import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.routing import Mount

from api.i18n import _, get_current_language
from api.infrastructure.errors.request_validation import (
    register_request_validation_errors,
)
from api.infrastructure.errors.responses import media_response
from api.network.captive_portal.schemas import (
    CaptivePinStatus,
    CaptivePinVerified,
    CaptiveQrResponse,
    CaptiveSessionToken,
    CaptiveSetupUnavailable,
)

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.access_log import AccessLogMiddleware
from ...infrastructure.middleware.body_size import (
    OCSP_BODY_LIMIT,
    BodySizeLimitMiddleware,
    decode_request_json,
)
from ...infrastructure.middleware.csrf.utils import CSRFTokenManager
from ._inline_assets import PORTAL_COPY_JS, PORTAL_CSS
from .ca_downloads import register_ca_download_routes, register_pq_ca_download_routes
from .detection import register_detection_routes, resolve_gateway_ip
from .pending_approval import SETUP_ONLY_PORT80_PATHS, render_pending_approval

from .pin_storage import (
    PIN_FILE_PATH,
    _get_ip_captive_release_state,
    _get_validated_ip_session,
    _is_ip_validated,
    _mark_ip_captive_released,
    _validate_pin_from_file,
)
from .pki_distribution import register_pki_routes
from .schemas import CaptiveHealthDiagnostics, CaptiveHealthResponse

logger = get_module_logger(__name__)

from api.core.config import _get_system_value, is_setup_ap_ip
from api.version import BACKEND_VERSION

_audit_silent_logger = get_module_logger(__name__)

SETUP_IP = _get_system_value("SETUP_AP_IP", "192.168.100.1")
GADNET_HOSTNAME = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
SETUP_DOMAIN = f"setup.{GADNET_HOSTNAME}"
SETUP_ALT_DOMAIN = f"setup.{GADNET_HOSTNAME.split('.', 1)[0]}"
HTTPS_PORT = _get_system_value("GADNET_PORT", 8443, value_type=int)
CA_PATH = Path(_get_system_value("CA_CERT_PATH", "/etc/gadnet/ca/root_ca.crt"))
PQ_CA_PATH = Path(
    _get_system_value("CA_PQ_ROOT_CERT_PATH", "/etc/gadnet/ca/pq/root_ca_pq.crt")
)


def _get_portal_host(request: Request) -> str:
    return resolve_gateway_ip(request, SETUP_IP)


def _setup_https_url(domain: str, setup_id: str, token: str) -> str:
    query = urlencode({"setup_id": setup_id, "token": token})
    return f"https://{domain}:{HTTPS_PORT}/registration/certificate/setup?{query}"


def _setup_ap_is_isolated() -> bool:
    return _get_system_value("SETUP_AP_MODE", "bridged").strip().lower() == "isolated"


STATIC_DIR = Path(__file__).parent.parent.parent / "static"
TEMPLATES_DIR = Path(__file__).parent.parent.parent / "templates"

jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
    enable_async=False,
    auto_reload=False,
)

from types import SimpleNamespace  # noqa: E402

from ...i18n import register_asset_version as _register_asset_version  # noqa: E402
from ...i18n import register_jinja_globals as _register_jinja_globals  # noqa: E402

_register_jinja_globals(SimpleNamespace(env=jinja_env))
_register_asset_version(SimpleNamespace(env=jinja_env))

http_captive_app = FastAPI(
    title="GADNET Captive Portal HTTP",
    description="Lightweight HTTP server for captive portal detection",
    version=BACKEND_VERSION,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
register_request_validation_errors(http_captive_app)

if STATIC_DIR.exists():
    http_captive_app.mount(
        "/static", StaticFiles(directory=str(STATIC_DIR)), name="static"
    )
    logger.info(f"HTTP captive portal: static files mounted from {STATIC_DIR}")
else:
    logger.error(
        f"HTTP captive portal: STATIC_DIR not found at {STATIC_DIR} "
        "— CSS/JS/images will NOT be served. "
        "Captive portal will use inline fallback only."
    )

register_detection_routes(http_captive_app, SETUP_IP, SETUP_DOMAIN, HTTPS_PORT)
register_ca_download_routes(http_captive_app, CA_PATH, release_stage1_captive=True)
register_pq_ca_download_routes(http_captive_app, PQ_CA_PATH)

from ...onboarding.routes import onboarding_router as _onboarding_router  # noqa: E402

http_captive_app.include_router(_onboarding_router)


from ...network.utilities import get_client_ip
from ...routes.pki import (  # noqa: E402
    ocsp_responder as _canonical_ocsp_responder,
)
from ...routes.pki import (
    pq_ocsp_responder as _canonical_pq_ocsp_responder,
)


@http_captive_app.post(
    "/pki/ocsp",
    response_class=Response,
    responses={
        200: media_response(
            "DER-encoded OCSP response.", binary=("application/ocsp-response",)
        )
    },
    tags=["PKI"],
)
async def captive_portal_ocsp_post(request: Request):
    return await _canonical_ocsp_responder(request, encoded_request=None)


@http_captive_app.get(
    "/pki/ocsp/{encoded_request}",
    response_class=Response,
    responses={
        200: media_response(
            "DER-encoded OCSP response.", binary=("application/ocsp-response",)
        )
    },
    tags=["PKI"],
)
async def captive_portal_ocsp_get(request: Request, encoded_request: str):
    return await _canonical_ocsp_responder(request, encoded_request=encoded_request)


@http_captive_app.post(
    "/pki/pq-ocsp",
    response_class=Response,
    responses={
        200: media_response(
            "DER-encoded PQ OCSP response.", binary=("application/ocsp-response",)
        )
    },
    tags=["PKI"],
)
async def captive_portal_pq_ocsp_post(request: Request):
    return await _canonical_pq_ocsp_responder(request, encoded_request=None)


@http_captive_app.get(
    "/pki/pq-ocsp/{encoded_request}",
    response_class=Response,
    responses={
        200: media_response(
            "DER-encoded PQ OCSP response.", binary=("application/ocsp-response",)
        )
    },
    tags=["PKI"],
)
async def captive_portal_pq_ocsp_get(request: Request, encoded_request: str):
    return await _canonical_pq_ocsp_responder(request, encoded_request=encoded_request)


register_pki_routes(http_captive_app)


@http_captive_app.middleware("http")
async def record_device_os(request: Request, call_next):
    if request.headers.get("user-agent"):
        from ...devices.ua_identity import schedule_user_agent_os

        schedule_user_agent_os(
            request.client.host if request.client else None, request.headers
        )
    return await call_next(request)


@http_captive_app.middleware("http")
async def add_cache_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/static/"):
        if response.status_code in (200, 304):
            response.headers["Cache-Control"] = "public, max-age=86400"
        else:
            response.headers["Cache-Control"] = "no-store"
    return response


_CSP_EXEMPT_PATHS = frozenset(
    {
        "/hotspot-detect.html",
        "/library/test/success.html",
        "/generate_204",
        "/gen_204",
        "/connecttest.txt",
        "/ncsi.txt",
        "/canonical.html",
        "/success.txt",
        "/check_network_status.txt",
        "/.well-known/captive-portal",
        "/health",
    }
)


def _port80_csp(nonce: str) -> str:
    from ...auth.services.admin_wifi_device import recognize_origin

    return (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data: {recognize_origin()}; "
        "font-src 'self' data:; "
        "connect-src 'self' http: https:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )


@http_captive_app.middleware("http")
async def add_content_security_policy(request: Request, call_next):
    path = request.url.path
    if path in _CSP_EXEMPT_PATHS:
        return await call_next(request)
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    response = await call_next(request)
    content_type = response.headers.get("content-type", "")
    if content_type.startswith("text/html"):
        response.headers["Content-Security-Policy"] = _port80_csp(nonce)
    return response


@http_captive_app.middleware("http")
async def route_onboarding_host(request: Request, call_next):
    from ...onboarding.hosting import is_onboarding_host, rewrite_onboarding_scope

    if is_onboarding_host(request.headers.get("host")):
        from ...core.admin_state import household_surface_active

        if not household_surface_active():
            return RedirectResponse(url="/captive-portal/portal", status_code=302)
        rewrite_onboarding_scope(request.scope)
    return await call_next(request)


@http_captive_app.middleware("http")
async def household_source_gate(request: Request, call_next):
    from ...core.admin_state import household_surface_active
    from ...onboarding.hosting import (
        ISOLATION_REFUSED_PORT80_PREFIXES,
        is_onboarding_host,
        isolated_device_source,
        port80_public,
        portal_audience,
    )

    if not household_surface_active():
        return await call_next(request)
    client_ip = request.client.host if request.client else None
    isolated = await isolated_device_source(client_ip)
    if isolated and (
        is_onboarding_host(request.headers.get("host"))
        or request.url.path.startswith(ISOLATION_REFUSED_PORT80_PREFIXES)
    ):
        return Response(status_code=404, headers={"Cache-Control": "no-store"})
    if request.url.path in SETUP_ONLY_PORT80_PATHS:
        return Response(
            status_code=410,
            content='{"success": false, "message": "Setup is complete"}',
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )
    if not isolated:
        from ...onboarding.hosting import onboarding_http_url
        from ..browser.onboarding import (
            ANDROID_PROBE_HOSTS,
            WINDOWS_PROBE_HOSTS,
            browser_onboarding_state,
            windows_onboarding_state,
        )

        host = (request.headers.get("host") or "").lower().split(":", 1)[0].rstrip(".")
        path = request.url.path
        if host in ANDROID_PROBE_HOSTS and path in {"/generate_204", "/gen_204"}:
            try:
                android_state = await browser_onboarding_state(client_ip)
            except Exception:
                logger.warning("Android onboarding lookup failed", exc_info=True)
            else:
                if android_state == "onboarding":
                    return RedirectResponse(
                        url=onboarding_http_url(),
                        status_code=302,
                        headers={"Cache-Control": "no-store"},
                    )
                if android_state == "paired":
                    return await call_next(request)
        installer = path.startswith("/browser-install/apps/")
        if host in WINDOWS_PROBE_HOSTS and (
            installer
            or path in {"/connecttest.txt", "/redirect", "/captive-portal/portal"}
        ):
            try:
                state = await windows_onboarding_state(client_ip)
            except Exception:
                logger.warning("Windows onboarding lookup failed", exc_info=True)
                state = None
            if path == "/connecttest.txt":
                if state == "onboarding":
                    return RedirectResponse(
                        url="/captive-portal/portal",
                        status_code=302,
                        headers={"Cache-Control": "no-store"},
                    )
                return await call_next(request)
            if installer:
                if state:
                    return await call_next(request)
            elif state == "onboarding":
                request.scope["path"] = "/browser-install/"
                request.scope["raw_path"] = b"/browser-install/"
                return await call_next(request)
    if (
        is_onboarding_host(request.headers.get("host"))
        or port80_public(request.url.path)
        or portal_audience(client_ip)
        or isolated
    ):
        return await call_next(request)
    return Response(status_code=404, headers={"Cache-Control": "no-store"})


http_captive_app.add_middleware(
    BodySizeLimitMiddleware,
    max_body_size=64 * 1024,
    max_json_size=16 * 1024,
    exempt_paths=set(),
    validate_json=True,
    json_paths={"/validate-pin"},
    path_limits={"/pki/ocsp": OCSP_BODY_LIMIT, "/validate-pin": 4096},
)
http_captive_app.middleware("http")(AccessLogMiddleware())


def detect_captive_sandbox_flavour(
    user_agent: str | None, request: Request
) -> str | None:
    if not user_agent:
        return None
    ua = user_agent.lower()
    if "edg/" in ua and "windows" in ua:
        referer = (request.headers.get("referer") or "").lower()
        if any(s in referer for s in ("connecttest", "msftconnecttest", "ncsi")):
            return "windows"
    if "captiveportallogin" in ua:
        return "android"
    requested_with = (request.headers.get("x-requested-with") or "").lower()
    if "captiveportallogin" in requested_with:
        return "android"
    if "; wv)" in ua and not _is_direct_router_host(request):
        return "android"
    if "wispr" in ua or "captivenetworksupport" in ua:
        return "apple"
    if (
        any(tok in ua for tok in ("iphone", "ipad", "ipod"))
        and "applewebkit" in ua
        and "mobile/" in ua
        and "safari/" not in ua
        and not any(
            browser in ua
            for browser in (
                "crios/",
                "fxios/",
                "edgios/",
                "opios/",
                "brave",
                "duckduckgo",
                "vivaldi",
                "gsa/",
            )
        )
    ):
        return "apple"
    return None


def _is_direct_router_host(request: Request) -> bool:
    host_header = (request.headers.get("host") or "").split(":")[0].strip().lower()
    if not host_header:
        return False
    router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
    base = GADNET_HOSTNAME.lower()
    label = base.split(".", 1)[0]
    known = {
        base,
        f"setup.{base}",
        f"admin.{base}",
        f"www.{base}",
        label,
        f"setup.{label}",
        f"admin.{label}",
        f"www.{label}",
        router_ip,
        SETUP_IP,
        "localhost",
        "127.0.0.1",
    }
    return host_header in known


def _is_admin_range(client_ip: str | None) -> bool:
    from ipaddress import ip_address

    from ...onboarding.hosting import _in_flat_range, _in_zone_subnet

    try:
        addr = ip_address(client_ip or "")
    except ValueError:
        return False
    return _in_flat_range(
        addr, "FLAT_ADMIN_IP_START", "FLAT_ADMIN_IP_END"
    ) or _in_zone_subnet(addr, "ADMIN_SUBNET", str(_get_system_value("ROUTER_IP", "")))


@http_captive_app.post(
    "/captive-portal/release-for-browser",
    response_class=Response,
    tags=["captive-portal"],
)
async def release_for_browser_http(request: Request):
    from ...core.admin_state import household_surface_active
    from .setup_https_grant import grant_setup_https

    if household_surface_active():
        return Response(
            status_code=410,
            content='{"success": false, "message": "Setup is complete"}',
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )
    client_ip = get_client_ip(request)
    if client_ip:
        _mark_ip_captive_released(client_ip, ca_downloaded=False)
        await grant_setup_https(client_ip)
    return RedirectResponse(
        url="/captive-portal/portal?wifi_ready=1",
        status_code=303,
        headers={"Cache-Control": "no-store"},
    )


@http_captive_app.get(
    "/captive-portal/portal",
    response_class=HTMLResponse,
    tags=["captive-portal"],
)
async def captive_portal_page(request: Request):
    logger.info("HTTP captive portal page accessed")
    client_ip = get_client_ip(request)

    from ...core.admin_state import household_surface_active

    if household_surface_active():
        if _is_admin_range(client_ip):
            return RedirectResponse(
                url=f"https://admin.{GADNET_HOSTNAME}:{HTTPS_PORT}/", status_code=302
            )
        return await render_pending_approval(request, jinja_env, client_ip)

    return await _render_http_setup_portal(request, client_ip)


async def _render_http_setup_portal(request: Request, client_ip: str) -> HTMLResponse:
    from ...routes.pki import compute_root_ca_fingerprint

    user_agent = request.headers.get("user-agent")

    try:
        from ..wireless.setup_ap import setup_ap_manager
        from ..wireless.setup_ap_identity import get_live_setup_ssid

        ap_info = setup_ap_manager.ap_info
        setup_id = ap_info.setup_id if ap_info else ""
        live_setup_ssid = get_live_setup_ssid()
    except Exception:
        setup_id = ""
        live_setup_ssid = None

    csp_nonce = getattr(request.state, "csp_nonce", None)
    csrf_token = await _http_setup_csrf_token(request, client_ip, user_agent)
    ip_already_validated = _is_ip_validated(client_ip)
    if ip_already_validated:
        logger.info(f"IP {client_ip} already validated - skipping PIN step")
    captive_released, ca_already_downloaded = _get_ip_captive_release_state(client_ip)
    ca_fingerprint = await asyncio.to_thread(compute_root_ca_fingerprint, CA_PATH)

    sandbox_flavour = detect_captive_sandbox_flavour(user_agent, request)
    is_sandbox = sandbox_flavour is not None
    if is_sandbox:
        logger.info(
            f"Captive portal sandbox detected for {client_ip} "
            f"(flavour={sandbox_flavour}, UA: {user_agent})"
        )

    is_direct_router_access = _is_direct_router_host(request)

    template = jinja_env.get_template("http_captive_portal.html")
    portal_host = _get_portal_host(request)

    sandbox_on_ap = is_setup_ap_ip(client_ip)
    sandbox_wifi_url = (
        f"http://{SETUP_IP}/captive-portal/portal"
        if _setup_ap_is_isolated() and not sandbox_on_ap
        else None
    )

    html_content = template.render(
        setup_id=setup_id,
        setup_ip=portal_host,
        setup_ap_ip=SETUP_IP,
        setup_domain=SETUP_DOMAIN,
        setup_alt_domain=SETUP_ALT_DOMAIN,
        https_port=HTTPS_PORT,
        csp_nonce=csp_nonce,
        csrf_token=csrf_token,
        config={"domain": "GADNET"},
        version=BACKEND_VERSION,
        current_year=str(datetime.now(UTC).year),
        ip_already_validated=ip_already_validated,
        ca_already_downloaded=(ca_already_downloaded or ip_already_validated),
        ca_fingerprint=ca_fingerprint,
        is_sandbox=is_sandbox,
        sandbox_flavour=sandbox_flavour,
        sandbox_purpose="setup",
        sandbox_url=f"http://{portal_host}/captive-portal/portal",
        sandbox_ssid=live_setup_ssid,
        sandbox_on_ap=sandbox_on_ap,
        sandbox_wifi_url=sandbox_wifi_url,
        sandbox_wifi_released=(captive_released or ip_already_validated),
        is_direct_router_access=is_direct_router_access,
        portal_css=PORTAL_CSS,
        portal_copy_js=PORTAL_COPY_JS,
    )
    return _http_setup_portal_response(html_content, csrf_token)


async def _http_setup_csrf_token(
    request: Request, client_ip: str, user_agent: str | None
) -> str:
    existing_token = request.cookies.get("csrf_token")

    if existing_token and len(existing_token) >= 32:
        csrf_token = existing_token
        logger.debug(f"Reusing existing CSRF token for {client_ip}")
    else:
        csrf_token = await CSRFTokenManager.generate_token(
            client_ip=client_ip,
            user_agent=user_agent,
            portal_type="http",
            store_in_redis=False,
        )
        logger.debug(f"Generated new CSRF token for {client_ip}")
    return csrf_token


def _http_setup_portal_response(html_content: str, csrf_token: str) -> HTMLResponse:
    response = HTMLResponse(content=html_content)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        samesite="lax",
        secure=False,
        max_age=3600,
        path="/",
    )

    return response


def _probe_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


@http_captive_app.get("/health", tags=["health"])
async def health_check(
    request: Request, response: Response
) -> CaptiveHealthDiagnostics | CaptiveHealthResponse:
    response.headers["Cache-Control"] = "no-store"
    if request.client is None or request.client.host not in {"127.0.0.1", "::1"}:
        return CaptiveHealthResponse()

    return CaptiveHealthDiagnostics(
        server="http-captive",
        port=80,
        ca_available=_probe_file(CA_PATH),
        static_mounted=any(
            isinstance(route, Mount) and route.path == "/static"
            for route in http_captive_app.routes
        ),
        static_probe_ok=_probe_file(STATIC_DIR / "css" / "setup-portal.css"),
        asset_version=str(jinja_env.globals.get("asset_version", "")),
        css_inlined=bool(PORTAL_CSS),
        static_dir=str(STATIC_DIR),
    )


@http_captive_app.post(
    "/validate-pin",
    responses={200: {"model": CaptivePinVerified}},
    tags=["captive-portal"],
)
async def validate_pin_http(request: Request):
    try:
        csrf_cookie = request.cookies.get("csrf_token")
        csrf_header = request.headers.get("X-CSRF-Token")

        if not csrf_cookie or not csrf_header:
            logger.warning("CSRF token missing in PIN validation request")
            return _pin_http_error("CSRF token required", 403)

        is_valid, error_msg = await CSRFTokenManager.validate_token(
            token=csrf_header,
            cookie_token=csrf_cookie,
            check_redis=False,
        )

        if not is_valid:
            logger.warning("CSRF validation failed in PIN validation: %s", error_msg)
            return _pin_http_error(f"Invalid CSRF token: {error_msg}", 403)

        from ..wireless.setup_ap import setup_ap_manager

        try:
            data = decode_request_json(await request.body())
        except (ValueError, RecursionError):
            return _pin_http_error("Invalid JSON", 400)
        if not isinstance(data, dict):
            return _pin_http_error("Invalid PIN request", 400)
        pin = data.get("pin", "")
        setup_id = data.get("setup_id")
        if setup_id is not None and not isinstance(setup_id, str):
            return _pin_http_error("Invalid setup identifier", 400)

        if not setup_id and setup_ap_manager.ap_info:
            setup_id = setup_ap_manager.ap_info.setup_id

        if not setup_id:
            logger.warning("PIN validation attempted without setup_id")
            return _pin_http_error("Setup not active", 400)

        if not _is_six_digit_pin(pin):
            return _pin_http_error("Invalid PIN format", 400)

        client_ip = get_client_ip(request)

        success, message, retry_after, session_token = await _validate_pin_from_file(
            entered_pin=pin, setup_id=setup_id, client_ip=client_ip
        )

        if success:
            logger.info(f"PIN validated successfully on HTTP from {client_ip}")

            redirect_url = _setup_https_url(SETUP_DOMAIN, setup_id, session_token)

            response_data = {
                "success": True,
                "message": message,
                "redirect_url": redirect_url,
                "setup_id": setup_id,
                "session_token": session_token,
            }
            response = Response(
                status_code=200,
                content=json.dumps(response_data),
                media_type="application/json",
            )
            return response
        logger.warning(f"PIN validation failed on HTTP from {client_ip}: {message}")
        status_code = 429 if retry_after else 400
        response_data = {"success": False, "message": message}
        if retry_after:
            response_data["retry_after"] = retry_after
        return Response(
            status_code=status_code,
            content=json.dumps(response_data),
            media_type="application/json",
        )

    except Exception as e:
        logger.error(f"PIN validation error: {e}")
        return _pin_http_error("Validation error", 500)


def _is_six_digit_pin(pin: object) -> bool:
    return isinstance(pin, str) and len(pin) == 6 and pin.isdigit()


def _pin_http_error(message: str, status_code: int) -> Response:
    return Response(
        status_code=status_code,
        content=json.dumps({"success": False, "message": message}),
        media_type="application/json",
    )


@http_captive_app.get(
    "/pin-status",
    responses={200: {"model": CaptivePinStatus}},
    tags=["captive-portal"],
)
async def get_pin_status():
    try:
        from ..wireless.setup_ap import setup_ap_manager

        setup_id = None
        if setup_ap_manager.ap_info:
            setup_id = setup_ap_manager.ap_info.setup_id

        if not setup_id:
            return {"active": False, "message": _("Setup not active")}

        if not PIN_FILE_PATH.exists():
            return {
                "active": True,
                "remaining_seconds": 0,
                "setup_id": setup_id,
                "message": _("PIN refreshing..."),
            }

        try:
            content = PIN_FILE_PATH.read_text().strip().split("\n")
            if len(content) >= 4:
                validity_seconds = int(content[2].strip())
                expires_at_str = content[3].strip()
                expires_at = datetime.fromisoformat(expires_at_str)
                remaining = (expires_at - datetime.now(UTC)).total_seconds()
                return {
                    "active": True,
                    "remaining_seconds": max(0, int(remaining)),
                    "validity_seconds": validity_seconds,
                    "setup_id": setup_id,
                }
        except Exception as e:
            logger.warning(f"Error reading PIN file: {e}")

        return {
            "active": True,
            "remaining_seconds": 0,
            "setup_id": setup_id,
            "message": _("PIN refreshing..."),
        }

    except Exception as e:
        logger.error(f"PIN status error: {e}")
        return {"active": False, "error": _("Status unavailable")}


@http_captive_app.post(
    "/captive-portal/validate-pin-form",
    response_class=Response,
    responses={
        200: media_response("PIN verification result page.", text=("text/html",))
    },
    tags=["captive-portal"],
)
async def validate_pin_form(request: Request):
    try:
        form_data = await request.form()
        pin = str(form_data.get("pin", "")).strip().replace(" ", "")
        setup_id = str(form_data.get("setup_id", "")).strip()
        client_ip = get_client_ip(request)
        portal_host = _get_portal_host(request)

        csrf_cookie = request.cookies.get("csrf_token")
        if csrf_cookie:
            csrf_field = str(form_data.get("csrf_token", "")).strip()
            is_valid, error_msg = await CSRFTokenManager.validate_token(
                token=csrf_field,
                cookie_token=csrf_cookie,
                check_redis=False,
            )
            if not is_valid:
                logger.warning(
                    f"CSRF validation failed in form PIN validation from "
                    f"{client_ip}: {error_msg}"
                )
                return _render_pin_result_page(
                    portal_host,
                    success=False,
                    message=_("Session expired. Reload the page and try again."),
                    setup_id=setup_id,
                    pin_value="",
                )

        if not setup_id:
            try:
                from ..wireless.setup_ap import setup_ap_manager

                if setup_ap_manager.ap_info:
                    setup_id = setup_ap_manager.ap_info.setup_id
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        if not setup_id:
            return _render_pin_result_page(
                portal_host,
                success=False,
                message=_("Setup not active. Please try again."),
                setup_id="",
                pin_value=pin,
            )

        if not _is_six_digit_pin(pin):
            return _render_pin_result_page(
                portal_host,
                success=False,
                message=_("Invalid PIN format. Enter exactly 6 digits."),
                setup_id=setup_id,
                pin_value=pin,
            )

        success, message, retry_after, session_token = await _validate_pin_from_file(
            entered_pin=pin, setup_id=setup_id, client_ip=client_ip
        )

        if success:
            logger.info(f"PIN validated via HTML form from {client_ip}")
            redirect_url = _setup_https_url(SETUP_DOMAIN, setup_id, session_token)
            alt_redirect_url = (
                _setup_https_url(SETUP_ALT_DOMAIN, setup_id, session_token)
                if SETUP_ALT_DOMAIN != SETUP_DOMAIN
                else ""
            )
            return _render_pin_result_page(
                portal_host,
                success=True,
                message=_(
                    "PIN accepted. This page will hand off to the HTTPS setup URL below. If that page does not load, finish installing the certificate on the previous screen first."
                ),
                setup_id=setup_id,
                redirect_url=redirect_url,
                alt_redirect_url=alt_redirect_url,
            )

        logger.warning(f"PIN form validation failed from {client_ip}: {message}")
        return _render_pin_result_page(
            portal_host,
            success=False,
            message=message,
            setup_id=setup_id,
            pin_value=pin,
            retry_after=retry_after,
        )

    except Exception as e:
        logger.error(f"PIN form validation error: {e}")
        portal_host = _get_portal_host(request)
        return _render_pin_result_page(
            portal_host,
            success=False,
            message=_("An error occurred. Please try again."),
            setup_id="",
            pin_value="",
        )


def _render_pin_result_page(
    portal_host: str,
    success: bool,
    message: str,
    setup_id: str = "",
    redirect_url: str = "",
    alt_redirect_url: str = "",
    pin_value: str = "",
    retry_after: int | None = None,
) -> HTMLResponse:
    esc = html.escape
    msg = esc(message)
    redirect_url = esc(redirect_url, quote=True)
    alt_redirect_url = esc(alt_redirect_url, quote=True)
    if success:
        body = f"""
        <div style="background:#065f46;border:1px solid #34d399;border-radius:8px;padding:20px;margin-bottom:16px;">
            <h2 style="color:#34d399;margin:0 0 12px;">{esc(_("PIN verified"))}</h2>
            <p style="color:#d1fae5;">{msg}</p>
        </div>
        <h3 style="color:#d1d5db;">{esc(_("Next: open the HTTPS setup page"))}</h3>
        <p style="color:#d1d5db;">{esc(_("Open this URL in your browser to continue setup:"))}</p>
        <code style="background:#374151;padding:8px 12px;border-radius:4px;color:#60a5fa;word-break:break-all;display:block;margin:12px 0;">{redirect_url}</code>
        <a href="{redirect_url}" style="display:inline-block;background:#2563eb;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;margin-top:8px;">{esc(_("Open HTTPS setup page"))}</a>
        <p style="color:#9ca3af;font-size:0.85rem;margin-top:16px;">{esc(_("If this link does not work, copy the URL above and paste it into Chrome, Edge, or Firefox."))}</p>
        """
        if alt_redirect_url and alt_redirect_url != redirect_url:
            body += f"""
        <h3 style="color:#d1d5db;margin-top:24px;">{esc(_("If that address will not open"))}</h3>
        <p style="color:#d1d5db;">{esc(_("Some phones never ask this router for names ending in .local. This address reaches the same page without that suffix:"))}</p>
        <code style="background:#374151;padding:8px 12px;border-radius:4px;color:#60a5fa;word-break:break-all;display:block;margin:12px 0;">{alt_redirect_url}</code>
        <a href="{alt_redirect_url}" style="display:inline-block;background:#374151;color:#fff;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;margin-top:8px;">{esc(_("Open alternative setup page"))}</a>
        """
    else:
        retry_msg = ""
        if retry_after:
            wait_text = esc(
                _("Please wait %(seconds)s seconds before trying again.")
                % {"seconds": retry_after}
            )
            retry_msg = f'<p style="color:#fde68a;">{wait_text}</p>'

        body = f"""
        <div style="background:#7f1d1d;border:1px solid #ef4444;border-radius:8px;padding:20px;margin-bottom:16px;">
            <h2 style="color:#fca5a5;margin:0 0 12px;">{esc(_("PIN Verification Failed"))}</h2>
            <p style="color:#fecaca;">{msg}</p>
            {retry_msg}
        </div>
        <h3 style="color:#d1d5db;">{esc(_("Try Again"))}</h3>
        <form method="POST" action="/captive-portal/validate-pin-form">
            <input type="hidden" name="setup_id" value="{esc(setup_id)}">
            <label for="pin-retry" style="color:#d1d5db;display:block;margin-bottom:8px;">{esc(_("Enter 6-digit PIN from router console:"))}</label>
            <input type="text" id="pin-retry" name="pin" maxlength="7" inputmode="numeric" pattern="[0-9 ]*"
                   value="{esc(pin_value)}" autocomplete="off"
                   style="font-size:1.5rem;letter-spacing:0.2em;padding:12px;width:100%;box-sizing:border-box;background:#374151;border:1px solid #4b5563;border-radius:6px;color:#f3f4f6;text-align:center;">
            <button type="submit"
                    style="display:block;width:100%;margin-top:12px;padding:12px;background:#2563eb;color:#fff;border:none;border-radius:6px;font-size:1rem;font-weight:600;cursor:pointer;">
                {esc(_("Verify PIN"))}
            </button>
        </form>
        """

    page = f"""<!DOCTYPE html>
<html lang="{esc(get_current_language())}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{esc(_("GADNET Setup - PIN Verification"))}</title>
    <style>
        body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 16px; background: #111827; color: #f3f4f6; line-height: 1.5; }}
        .container {{ max-width: 480px; margin: 0 auto; }}
    </style>
</head>
<body>
    <div class="container">
        <h1 style="color:#f3f4f6;font-size:1.3rem;border-bottom:1px solid #374151;padding-bottom:12px;">{esc(_("GADNET Zero Trust Router"))}</h1>
        {body}
        <p style="margin-top:24px;"><a href="http://{portal_host}/captive-portal/portal" style="color:#60a5fa;">{esc(_("Back to Setup Portal"))}</a></p>
    </div>
</body>
</html>"""
    return HTMLResponse(content=page)


@http_captive_app.get(
    "/get-session-token",
    responses={200: {"model": CaptiveSessionToken | CaptiveSetupUnavailable}},
    tags=["captive-portal"],
)
async def get_session_token_for_ip(request: Request):
    try:
        client_ip = get_client_ip(request)
        if not client_ip:
            logger.warning("Cannot determine client IP for session token request")
            return {"success": False, "message": _("Cannot determine client IP")}

        session_data = _get_validated_ip_session(client_ip)
        if not session_data:
            logger.debug("No valid session for IP requesting token")
            return {"success": False, "message": _("No valid session for this IP")}

        logger.info(
            f"Session token retrieved for validated IP (setup_id: {session_data['setup_id'][:8]}...)"
        )

        response_data = {
            "success": True,
            "setup_id": session_data["setup_id"],
            "session_token": session_data["session_token"],
        }
        return Response(
            status_code=200,
            content=json.dumps(response_data),
            media_type="application/json",
        )

    except Exception as e:
        logger.error(f"Error getting session token: {e}")
        return {"success": False, "message": _("Error retrieving session")}


@http_captive_app.get(
    "/qr-codes",
    responses={200: {"model": CaptiveQrResponse | CaptiveSetupUnavailable}},
    tags=["captive-portal"],
)
async def get_qr_codes(request: Request):
    try:
        from ..wireless.setup_ap import setup_ap_manager

        if not setup_ap_manager.ap_info:
            return {"success": False, "message": _("Setup not active")}

        ssid = setup_ap_manager.ap_info.ssid
        password = setup_ap_manager.ap_info.password

        def escape_wifi_field(value: str) -> str:
            for char in ["\\", ";", ",", '"', ":"]:
                value = value.replace(char, "\\" + char)
            return value

        escaped_ssid = escape_wifi_field(ssid)
        escaped_password = escape_wifi_field(password)

        return {
            "success": True,
            "wifi_qr": f"WIFI:T:WPA;S:{escaped_ssid};P:{escaped_password};;",
            "ca_url": f"http://{_get_portal_host(request)}/ca.crt",
            "setup_url": f"https://{SETUP_DOMAIN}:{HTTPS_PORT}/",
        }

    except Exception as e:
        logger.error(f"QR codes error: {e}")
        return {"success": False, "message": _("Error generating QR data")}


@http_captive_app.get(
    "/registration/certificate/setup",
    response_class=HTMLResponse,
    tags=["captive-portal"],
)
async def http_registration_fallback(
    request: Request, setup_id: str = "", token: str = ""
):
    client_ip = get_client_ip(request)
    logger.info(f"HTTP registration fallback accessed from {client_ip}")

    if not token or not setup_id:
        logger.warning("HTTP registration fallback accessed without valid session")
        portal_host = _get_portal_host(request)
        return RedirectResponse(
            url=f"http://{portal_host}/captive-portal/portal", status_code=302
        )

    session_data = _get_validated_ip_session(client_ip)
    if not session_data or not secrets.compare_digest(
        str(session_data.get("session_token") or ""), str(token or "")
    ):
        logger.warning(f"Invalid session token for HTTP registration from {client_ip}")
        portal_host = _get_portal_host(request)
        return RedirectResponse(
            url=f"http://{portal_host}/captive-portal/portal", status_code=302
        )

    portal_host = _get_portal_host(request)

    https_url = html.escape(
        _setup_https_url(
            SETUP_DOMAIN,
            str(session_data.get("setup_id") or setup_id),
            str(session_data.get("session_token") or ""),
        ),
        quote=True,
    )

    return HTMLResponse(
        content=_render_registration_fallback_page(portal_host, https_url)
    )


def _render_registration_fallback_page(portal_host: str, https_url: str) -> str:
    portal_style = (
        f"<style>{PORTAL_CSS}</style>"
        if PORTAL_CSS
        else '<link rel="stylesheet" href="/static/css/setup-portal.css">'
    )

    esc = html.escape
    t_store = esc(
        _(
            "This is common with Microsoft Edge. The certificate must be "
            "installed in the %(store)s store."
        )
    ) % {"store": '<strong>"Local Machine"</strong>'}
    t_popup = esc(
        _("If you are in a %(popup)s — close it and open a regular browser.")
    ) % {"popup": "<strong>" + esc(_('"Network Login" popup')) + "</strong>"}
    t_cmd = esc(_("Open %(cmd)s and run:")) % {
        "cmd": "<strong>" + esc(_("Command Prompt as Administrator")) + "</strong>"
    }
    t_close = esc(
        _("%(close)s (Task Manager → End all Edge processes), then reopen")
    ) % {"close": "<strong>" + esc(_("Close Edge completely")) + "</strong>"}
    return f"""<!DOCTYPE html>
<html lang="{esc(get_current_language())}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{esc(_("GADNET Setup - Certificate Issue"))}</title>
    {portal_style}
</head>
<body class="portal-body">
    <div class="portal-container" style="max-width: 600px; margin: 40px auto; padding: 20px;">
        <div class="portal-card" style="padding: 24px;">
            <h2 style="margin: 0 0 16px 0;">{esc(_("Certificate Trust Issue"))}</h2>
            <div class="portal-info-box portal-info-box--warning" style="margin-bottom: 16px;">
                <strong>{esc(_("Your browser does not trust the GADNET CA certificate."))}</strong>
                <p style="margin: 8px 0 0 0;">{t_store}</p>
            </div>

            <h3 style="margin: 16px 0 8px 0;">{esc(_("Quick Fix (recommended):"))}</h3>
            <ol style="padding-left: 20px;">
                <li>{t_popup}</li>
                <li><a href="http://{portal_host}/ca.crt" download style="color: #2563eb; font-weight: bold;">{esc(_("Download CA Certificate"))}</a> {esc(_("(if not already downloaded)"))}</li>
                <li>{t_cmd}
                    <pre style="background: #1f2937; color: #e5e7eb; padding: 8px 12px; border-radius: 4px; overflow-x: auto; margin: 4px 0;"><code>cd %USERPROFILE%\\Downloads
certutil -addstore Root gadnet-root-ca.crt</code></pre>
                </li>
                <li>{t_close}</li>
            </ol>

            <div style="margin-top: 20px; display: flex; flex-direction: column; gap: 10px;">
                <a href="{https_url}" class="portal-btn portal-btn--primary" style="text-align: center;">
                    {esc(_("Retry Secure Connection (HTTPS)"))}
                </a>
                <p style="margin: 4px 0; font-size: 0.85em; color: #6b7280; text-align: center;">
                    {esc(_("HTTP is used here only because the router's certificate is not trusted yet. The setup network has no internet access — install the certificate to switch to a secure (HTTPS) page."))}
                </p>
                <a href="http://{portal_host}/captive-portal/portal" class="portal-btn portal-btn--secondary" style="text-align: center;">
                    {esc(_("Back to Setup Portal"))}
                </a>
            </div>

        </div>
    </div>
</body>
</html>"""


@http_captive_app.get(
    "/msdownload/{path:path}",
    response_class=Response,
    responses={404: {"description": "File not found."}},
    status_code=404,
    tags=["captive-portal"],
)
async def windows_ctldl_sink(path: str):
    logger.debug(f"Blocked Windows CTL request: /msdownload/{path}")
    return Response(status_code=404)


_DIRECT_PAC = 'function FindProxyForURL(url, host) { return "DIRECT"; }\n'
_PAC_CONTENT_TYPE = "application/x-ns-proxy-autoconfig"


def _direct_pac_response() -> Response:
    return Response(
        content=_DIRECT_PAC,
        media_type=_PAC_CONTENT_TYPE,
        headers={"Cache-Control": "max-age=3600"},
    )


@http_captive_app.get(
    "/wpad.dat",
    response_class=Response,
    responses={
        200: media_response(
            "No-proxy auto-configuration script.",
            text=("application/x-ns-proxy-autoconfig",),
        )
    },
    tags=["captive-portal"],
)
async def wpad_dat_sink():
    logger.debug("WPAD request: /wpad.dat -> DIRECT")
    return _direct_pac_response()


@http_captive_app.get(
    "/wpad.da",
    response_class=Response,
    responses={
        200: media_response(
            "No-proxy auto-configuration script.",
            text=("application/x-ns-proxy-autoconfig",),
        )
    },
    tags=["captive-portal"],
)
async def wpad_da_sink():
    logger.debug("WPAD request: /wpad.da -> DIRECT")
    return _direct_pac_response()


@http_captive_app.get(
    "/proxy.pac",
    response_class=Response,
    responses={
        200: media_response(
            "No-proxy auto-configuration script.",
            text=("application/x-ns-proxy-autoconfig",),
        )
    },
    tags=["captive-portal"],
)
async def proxy_pac_sink():
    logger.debug("PAC request: /proxy.pac -> DIRECT")
    return _direct_pac_response()


@http_captive_app.get(
    "/{path:path}",
    response_class=Response,
    responses={
        302: {"description": "Redirect to the captive portal."},
        404: {"description": "File not found."},
    },
    status_code=302,
    tags=["captive-portal"],
)
async def redirect_to_captive_portal(path: str, request: Request):
    if path.startswith("static/"):
        logger.error(
            f"/static/ miss reached the catch-all for {path} - STATIC_DIR "
            f"{STATIC_DIR} is not mounted on this process"
        )
        return Response(status_code=404, headers={"Cache-Control": "no-store"})
    from ...onboarding.hosting import ONBOARDING_PREFIX

    if f"/{path}".startswith(ONBOARDING_PREFIX + "/"):
        return Response(status_code=404, headers={"Cache-Control": "no-store"})
    logger.debug(f"Redirecting {path} to HTTP captive portal (relative URL)")
    return RedirectResponse(url="/captive-portal/portal", status_code=302)


def create_http_captive_app() -> FastAPI:
    return http_captive_app


def get_http_captive_app() -> FastAPI:
    return http_captive_app
