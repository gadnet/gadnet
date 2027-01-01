from __future__ import annotations

import asyncio
import contextlib
import secrets
import ssl
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse

if TYPE_CHECKING:
    from starlette.middleware.base import RequestResponseEndpoint

from ..core.config import _get_system_value, get_config
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

ADMIN_DEVICE_RECOGNIZE_PATH = "/admin-device/recognize"
_RECOGNIZE_PIXEL = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c000000000100010000020144003b"
)

OPEN_PREFIXES = (
    "/ca.",
    "/browser/pair",
    "/auth/enrol/",
    "/auth/member-login",
    "/browser/token",
    "/browser/rekey",
    "/browser/cert",
    "/browser/vault/unlock",
    "/browser/apps/",
    "/browser-install/",
    "/static/",
    ADMIN_DEVICE_RECOGNIZE_PATH,
)
PAGE_POST_PREFIXES = (
    "/auth/enrol/",
    "/auth/member-login/",
    "/browser/pair/challenge",
    "/browser/pair/complete",
    "/browser/pair/cert-pin",
    "/browser/pair/approve",
    "/browser/pair/cancel",
    "/browser/pair/native/",
    "/member/",
)
SESSION_PREFIXES = (
    "/member/",
    "/auth/logout",
    "/auth/refresh",
    "/api/v1/push/",
    "/api/v1/provisioning/",
    "/sw.js",
)
CREDENTIAL_PATHS = (
    "/browser/policy",
    "/browser/events",
    "/browser/unlock-requests",
    "/browser/usage",
    "/browser/call-state",
    "/browser/passkey-status",
    "/browser/notifications",
    "/browser/notifications/ack",
    "/browser/turn",
    "/browser/remote/bootstrap",
)
CREDENTIAL_PREFIXES = ("/browser/filters/",)
ISOLATION_APP_PREFIXES = (
    "/browser/token",
    "/browser/rekey",
    "/browser/cert",
    "/browser/vault/unlock",
    "/browser/apps/",
    ADMIN_DEVICE_RECOGNIZE_PATH,
)


def _matches(path: str, entries: tuple[str, ...]) -> bool:
    for entry in entries:
        if entry.endswith(("/", ".")):
            if path.startswith(entry):
                return True
        elif path == entry or path.startswith(entry + "/"):
            return True
    return False


async def _refused_in_isolation(request: Request, path: str) -> bool:
    from ..network.utilities import get_client_ip
    from ..onboarding.hosting import isolated_device_source

    if not await isolated_device_source(get_client_ip(request)):
        return False
    return not (
        path in CREDENTIAL_PATHS
        or path.startswith(CREDENTIAL_PREFIXES)
        or _matches(path, ISOLATION_APP_PREFIXES)
    )


def _household_page_paths() -> tuple[str, ...]:
    from ..core.config import (
        LEGACY_WEBPUSH_PAGE_PATHS,
        get_faq_page_path,
        get_webpush_page_path,
    )

    return (get_webpush_page_path(), get_faq_page_path(), *LEGACY_WEBPUSH_PAGE_PATHS)


_server: Any = None
_task: asyncio.Task | None = None


def browser_api_port() -> int:
    return int(str(_get_system_value("BROWSER_API_PORT", "8445")))


def running_browser_api_port() -> int | None:
    if (
        _server is not None
        and _server.started
        and _task is not None
        and not _task.done()
    ):
        return int(_server.config.port)
    return None


async def resolve_certificate(request: Request) -> dict[str, Any] | None:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    from ..certificates import certificate_manager
    from ..certificates.tls_peer import get_tls_peer_cert_pem
    from .certs import HOUSEHOLD_OU, certificate_key_thumbprint, session_for_serial

    pem = get_tls_peer_cert_pem(request)
    if not pem:
        return None
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        return None
    units = [
        a.value
        for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    ]
    if HOUSEHOLD_OU not in units:
        return None
    thumbprint = certificate_key_thumbprint(cert)
    if thumbprint is None:
        return None
    serial = str(cert.serial_number)
    session = await session_for_serial(serial, expected_thumbprint=thumbprint)
    if session is None:
        return None
    if not await certificate_manager.verify_certificate(pem, str(session["username"])):
        return None
    request.state.browser_cert_serial = serial
    request.state.browser_cert_thumbprint = thumbprint
    return session


def create_browser_api_app() -> FastAPI:
    from ..infrastructure.errors.request_validation import (
        register_request_validation_errors,
    )
    from ..infrastructure.middleware.body_size import BodySizeLimitMiddleware

    app = FastAPI(
        title="GADNET Browser API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    register_request_validation_errors(app)
    _mount_household_routes(app)
    page_paths = _household_page_paths()
    security_headers = _security_headers()

    @app.middleware("http")
    async def household_certificate(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        return await _serve_household_http(
            request, call_next, page_paths, security_headers
        )

    app.add_middleware(
        BodySizeLimitMiddleware,
        exempt_paths=set(),
        validate_json=True,
        json_paths={"/auth/member-login/complete", "/browser/posture"},
        path_limits={
            "/auth/member-login/complete": 64 * 1024,
            "/browser/posture": 4096,
        },
    )
    return app


def _mount_household_routes(app: FastAPI) -> None:
    from fastapi.staticfiles import StaticFiles

    from ..auth.dependencies import verify_csrf_token_state_changing
    from ..auth.enrol.endpoints import enrol_router
    from ..auth.member.endpoints import member_router
    from ..auth.member.login import household_logout_router, member_login_router
    from .routes import browser_router

    app.include_router(browser_router)
    from .remote_routes import remote_router

    app.router.routes.extend(
        route
        for route in remote_router.routes
        if route.path == "/browser/remote/bootstrap"
    )
    app.include_router(enrol_router)
    app.include_router(member_login_router)
    app.include_router(member_router)
    app.include_router(household_logout_router)
    from ..onboarding.routes import browser_apps_router, onboarding_router

    app.include_router(browser_apps_router)
    app.include_router(onboarding_router)
    from ..app_factory import _add_sw_route
    from ..routes.faq import faq_router
    from ..routes.provisioning import router as provisioning_router
    from ..routes.user_dashboard import user_dashboard_router
    from ..routes.webpush import webpush_router

    app.include_router(user_dashboard_router)
    app.include_router(faq_router)
    app.include_router(webpush_router)
    app.include_router(provisioning_router)
    _add_sw_route(app)
    _mount_admin_device_recognition(app)
    app.dependency_overrides[verify_csrf_token_state_changing] = _origin_gate_applied
    _mount_session_refresh(app)
    from ..network.captive_portal.ca_downloads import register_ca_download_routes

    register_ca_download_routes(
        app,
        Path(str(_get_system_value("CA_CERT_PATH", "/etc/gadnet/ca/root_ca.crt"))),
    )
    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


def _mount_admin_device_recognition(app: FastAPI) -> None:
    @app.get(ADMIN_DEVICE_RECOGNIZE_PATH, include_in_schema=False)
    async def recognize_admin_device(request: Request) -> Response:
        from ..auth.services.admin_wifi_device import recognize
        from ..certificates.tls_peer import get_tls_peer_cert_pem
        from ..network.utilities import get_client_ip

        try:
            await recognize(get_tls_peer_cert_pem(request), get_client_ip(request))
        except Exception as err:  # noqa: BLE001
            _logger.warning(f"Admin device recognition failed: {err}")
        return Response(
            content=_RECOGNIZE_PIXEL,
            media_type="image/gif",
            headers={"Cache-Control": "no-store"},
        )


async def _serve_household_http(
    request: Request,
    call_next: RequestResponseEndpoint,
    page_paths: tuple[str, ...],
    security_headers: Any,
) -> Response:
    from ..onboarding.hosting import (
        is_onboarding_host,
        rewrite_household_onboarding_scope,
    )

    if is_onboarding_host(request.headers.get("host")):
        rewrite_household_onboarding_scope(request.scope)
    if request.headers.get("user-agent"):
        from ..devices.ua_identity import schedule_user_agent_os

        schedule_user_agent_os(
            request.client.host if request.client else None, request.headers
        )
    path = request.url.path
    if await _refused_in_isolation(request, path):
        return JSONResponse(
            status_code=404,
            content={"error": "not_found"},
            headers={"Cache-Control": "no-store"},
        )
    request.state.household_listener = True
    if security_headers is not None and security_headers.nonce_enabled:
        request.state.csp_nonce = secrets.token_urlsafe(16)
    if path in page_paths or path.rstrip("/") in page_paths:
        return await _serve_household_page(request, call_next, path, security_headers)
    if _matches(path, OPEN_PREFIXES):
        if request.method == "POST" and path.startswith(PAGE_POST_PREFIXES):
            refusal = _cross_origin_refusal(request)
            if refusal is not None:
                return refusal
            if path.rstrip("/") == "/auth/member-login/complete":
                from ..auth.member.login import member_login_complete_rate_refusal

                refusal = await member_login_complete_rate_refusal(request)
                if refusal is not None:
                    return refusal
        return await _serve_household_page(request, call_next, path, security_headers)
    if path == "/member" or _matches(path, SESSION_PREFIXES):
        return await _serve_household_session(
            request, call_next, path, security_headers
        )
    return await _serve_household_credential(request, call_next, path, security_headers)


async def _serve_household_page(
    request: Request,
    call_next: RequestResponseEndpoint,
    path: str,
    security_headers: Any,
) -> Response:
    response = await call_next(request)
    _page_headers(response, path, request, security_headers)
    return response


async def _serve_household_session(
    request: Request,
    call_next: RequestResponseEndpoint,
    path: str,
    security_headers: Any,
) -> Response:
    if path == "/auth/logout" and request.method in ("GET", "HEAD"):
        refusal = _logout_get_refusal(request)
        if refusal is not None:
            return refusal
    elif request.method not in ("GET", "HEAD", "OPTIONS"):
        refusal = _cross_origin_refusal(
            request,
            require_signal=path == "/member"
            or path.startswith("/member/")
            or path.startswith("/api/v1/provisioning/")
            or path in ("/auth/logout", "/auth/refresh"),
        )
        if refusal is not None:
            return refusal
    response = await call_next(request)
    redirect = _member_sign_in_redirect(request, response)
    if redirect is not None:
        response = redirect
    _page_headers(response, path, request, security_headers)
    return response


async def _serve_household_credential(
    request: Request,
    call_next: RequestResponseEndpoint,
    path: str,
    security_headers: Any,
) -> Response:
    if path in ("/browser/remote/bootstrap", "/browser/posture"):
        return await _serve_household_page(request, call_next, path, security_headers)
    if path not in CREDENTIAL_PATHS and not path.startswith(CREDENTIAL_PREFIXES):
        return JSONResponse(status_code=404, content={"error": "not_found"})
    session = await resolve_certificate(request)
    if session is not None:
        from ..network.utilities import get_client_ip
        from . import store

        request.state.browser_tunnel = {
            "username": session["username"],
            "session_id": session["session_id"],
            "user_uuid": session.get("user_uuid"),
        }
        await store.touch_session_throttled(
            str(session["session_id"]), get_client_ip(request)
        )
        return await call_next(request)
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        from ..network.utilities import get_client_ip
        from . import store

        try:
            resolved = await store.verify_tunnel_token(
                auth[7:].strip(), get_client_ip(request)
            )
        except store.TokenAddressMismatch:
            return JSONResponse(
                status_code=401,
                content={
                    "success": False,
                    "error": "token_ip_mismatch",
                    "message": "Token used from another address; refresh it.",
                },
            )
        if resolved:
            request.state.browser_tunnel = resolved
            return await call_next(request)
    return JSONResponse(
        status_code=401,
        content={
            "error": "browser_credential_required",
            "message": "Present the GADNET Browser certificate or token.",
        },
    )


async def _origin_gate_applied() -> bool:
    return True


def _cross_origin_refusal(
    request: Request, *, require_signal: bool = False
) -> JSONResponse | None:
    site = (request.headers.get("sec-fetch-site") or "").lower()
    if site and site not in ("same-origin", "none"):
        return JSONResponse(status_code=403, content={"error": "cross_site_request"})
    origin = request.headers.get("origin")
    if origin is None:
        if require_signal and not site:
            return JSONResponse(status_code=403, content={"error": "origin_required"})
        return None
    expected = f"{request.url.scheme}://{request.url.netloc}"
    if origin.rstrip("/").lower() != expected.lower():
        return JSONResponse(status_code=403, content={"error": "cross_origin_request"})
    return None


def _logout_get_refusal(request: Request) -> Any:
    site = (request.headers.get("sec-fetch-site") or "").lower()
    if site in ("same-origin", "none"):
        return None
    return RedirectResponse(url="/member/", status_code=303)


def _mount_session_refresh(app: FastAPI) -> None:
    from slowapi import _rate_limit_exceeded_handler
    from slowapi.errors import RateLimitExceeded

    from ..auth import endpoints

    if endpoints.limiter is not None:
        app.state.limiter = endpoints.limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    app.add_api_route(
        "/auth/refresh",
        endpoints.refresh_token,
        methods=["POST"],
        include_in_schema=False,
    )


def _security_headers() -> Any:
    try:
        from ..infrastructure.middleware.security_headers import (
            SecurityHeadersMiddleware,
        )

        builder = SecurityHeadersMiddleware()
        return builder if builder.enabled else None
    except Exception as exc:  # noqa: BLE001
        _logger.warning("household listener: security headers unavailable: %s", exc)
        return None


def _member_sign_in_redirect(request: Request, response: Any) -> Any:
    path = request.url.path
    if (
        response.status_code != 401
        or request.method not in ("GET", "HEAD")
        or not path.startswith("/member/")
        or path.startswith("/member/api/")
        or "text/html" not in (request.headers.get("accept") or "")
    ):
        return None
    from urllib.parse import quote

    from ..auth.member.login import safe_redirect

    target = safe_redirect(path)
    return RedirectResponse(
        url=f"/auth/member-login?redirect={quote(target, safe='/')}",
        status_code=303,
    )


def _page_headers(
    response: Any,
    path: str,
    request: Request | None = None,
    security_headers: Any = None,
) -> None:
    if security_headers is not None and request is not None:
        security_headers._add_security_headers(
            response, getattr(request.state, "csp_nonce", None), request
        )
    if "Strict-Transport-Security" in response.headers:
        del response.headers["Strict-Transport-Security"]
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not path.startswith("/static/"):
        response.headers["X-Frame-Options"] = "DENY"
        response.headers.setdefault("Cache-Control", "no-store")


def _server_class():
    import uvicorn

    class _QuietServer(uvicorn.Server):

        def capture_signals(self):
            return contextlib.nullcontext()

    return _QuietServer


def _signals_can_be_left_alone() -> bool:
    import uvicorn

    return hasattr(uvicorn.Server, "capture_signals")


async def start_browser_api_listener() -> bool:
    global _server, _task
    from ..core.admin_state import is_admin_configured
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return False
    if _task is not None and not _task.done():
        return True
    try:
        if not await is_admin_configured():
            _logger.info("GADNET Browser API listener not started: Stage 1")
            return False
        if not _signals_can_be_left_alone():
            _logger.error(
                "GADNET Browser API listener not started: uvicorn.Server has no "
                "capture_signals hook, so a second server would take the "
                "primary server's SIGTERM handler"
            )
            return False
        import uvicorn

        from ..certificates.household_cert import household_tls_files
        from ..certificates.ssl_manager import STRICT_CIPHER_SUITES
        from ..infrastructure.middleware.access_log import (
            install_uvicorn_access_redaction,
        )
        from ..infrastructure.middleware.http_protocol import BoundedHTTPProtocol

        install_uvicorn_access_redaction()
        cert_file, key_file = household_tls_files()
        config = uvicorn.Config(
            app=create_browser_api_app(),
            host=str(get_config().network.API_HOST),
            port=browser_api_port(),
            log_level="info",
            access_log=True,
            lifespan="off",
            http=BoundedHTTPProtocol,
            limit_concurrency=_get_system_value(
                "UVICORN_HOUSEHOLD_CONCURRENCY", 96, int
            ),
            ssl_keyfile=key_file,
            ssl_certfile=cert_file,
            ssl_cert_reqs=int(ssl.CERT_OPTIONAL),
            ssl_ca_certs=str(get_config().security.CA_BUNDLE_PATH),
            ssl_ciphers=STRICT_CIPHER_SUITES,
        )
        from ..certificates.client_ca_names import advertise_client_ca_names

        config.load()
        ca_names_sent = config.ssl is not None and advertise_client_ca_names(
            config.ssl, str(get_config().security.CA_BUNDLE_PATH)
        )
        if not ca_names_sent:
            _logger.warning(
                "GADNET Browser API listener: client CA names not advertised - "
                "browsers may offer unrelated certificates"
            )
        from ..certificates.household_cert import register_household_context

        if config.ssl is not None:
            from ..certificates.ssl_manager import apply_http_alpn

            apply_http_alpn(config.ssl)
        register_household_context(config.ssl)
        _server = _server_class()(config)
        _task = asyncio.get_running_loop().create_task(_server.serve())
        _logger.info(
            "GADNET Browser API listener on :%s (CERT_OPTIONAL, household "
            "certificate required on policy routes)",
            browser_api_port(),
        )
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.warning("GADNET Browser API listener failed to start: %s", exc)
        return False


async def stop_browser_api_listener(timeout: float = 5.0) -> None:
    global _server, _task
    if _server is None or _task is None:
        return
    _server.should_exit = True
    with contextlib.suppress(Exception):
        await asyncio.wait_for(_task, timeout=timeout)
    _server = None
    _task = None
