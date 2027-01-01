from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Literal

from fastapi import Request  # noqa: TC002
from fastapi.responses import JSONResponse, RedirectResponse, Response

from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

_IOS_SUCCESS_BODY = b"<HTML><BODY>Success</BODY></HTML>"
_IOS_LEGACY_SUCCESS_BODY = (
    b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
)
_MS_CONNECTTEST_BODY = b"Microsoft Connect Test"
_MS_NCSI_BODY = b"Microsoft NCSI"
_FIREFOX_SUCCESS_BODY = b"success"


def _probe_response(body: bytes, content_type: str) -> Response:
    return Response(content=body, headers={"Content-Type": content_type})


def _setup_redirect_url() -> str:
    return "/captive-portal/portal"


async def client_held_in_isolation(request: Request) -> bool:
    try:
        from ...core.admin_state import household_surface_active

        if not household_surface_active():
            return False
        from ...onboarding.hosting import isolated_device_source

        client_ip = request.client.host if request.client else None
        return bool(await isolated_device_source(client_ip))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"captive probe: isolation lookup failed: {exc!r}")
        return False


async def client_setup_pin_validated(request: Request) -> bool:
    try:
        from .pin_storage import _is_ip_validated

        client_ip = request.client.host if request.client else None
        if not client_ip:
            return False
        return bool(_is_ip_validated(client_ip))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"captive probe: pin-validated lookup failed: {exc!r}")
        return False


async def client_setup_captive_released(request: Request) -> bool:
    try:
        from .pin_storage import _is_ip_captive_released, _is_ip_validated

        client_ip = request.client.host if request.client else None
        if not client_ip:
            return False
        return bool(_is_ip_validated(client_ip) or _is_ip_captive_released(client_ip))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"captive probe: captive-release lookup failed: {exc!r}")
        return False


def register_vendor_probes(
    app,
    *,
    mode: Literal["http", "https"],
    setup_active_callable=None,
    client_captive_callable: Callable[[Request], Awaitable[bool]] | None = None,
    client_setup_released_callable: (
        Callable[[Request], Awaitable[bool] | bool] | None
    ) = None,
    rfc8908_user_portal_url: str = "",
    rfc8908_waiting_portal_url: str = "",
    can_extend_session: bool = False,
) -> None:

    def _is_setup() -> bool:
        if setup_active_callable is None:
            return False
        try:
            return bool(setup_active_callable())
        except Exception:  # pragma: no cover
            return False

    async def _client_captive(request: Request) -> bool:
        if client_captive_callable is None:
            return False
        try:
            return bool(await client_captive_callable(request))
        except Exception:  # pragma: no cover
            return False

    async def _client_setup_released(request: Request) -> bool:
        if client_setup_released_callable is None:
            return False
        try:
            result = client_setup_released_callable(request)
            if inspect.isawaitable(result):
                return bool(await result)
            return bool(result)
        except Exception:  # pragma: no cover
            return False

    async def _redirect_to_portal(request: Request) -> bool:
        if _is_setup():
            return not await _client_setup_released(request)
        return await _client_captive(request)

    _register_os_vendor_probes(app, _redirect_to_portal)
    if mode == "https":
        _register_rfc8908_probe(
            app,
            is_setup=_is_setup,
            client_captive=_client_captive,
            client_setup_released=_client_setup_released,
            setup_url=rfc8908_user_portal_url,
            waiting_url=rfc8908_waiting_portal_url,
            can_extend_session=can_extend_session,
        )


def _register_os_vendor_probes(
    app, redirect_to_portal: Callable[[Request], Awaitable[bool]]
) -> None:
    async def probe(
        request: Request, body: bytes | None = None, content_type: str = "text/plain"
    ) -> Response:
        if await redirect_to_portal(request):
            return RedirectResponse(url=_setup_redirect_url(), status_code=302)
        if body is None:
            return Response(status_code=204)
        return _probe_response(body, content_type)

    @app.get("/hotspot-detect.html", include_in_schema=False)
    async def ios_hotspot_detect(request: Request) -> Response:
        return await probe(request, _IOS_SUCCESS_BODY, "text/html")

    @app.get("/library/test/success.html", include_in_schema=False)
    async def ios_legacy_hotspot_detect(request: Request) -> Response:
        return await probe(request, _IOS_LEGACY_SUCCESS_BODY, "text/html")

    @app.get("/generate_204", include_in_schema=False)
    async def android_generate_204(request: Request) -> Response:
        return await probe(request)

    @app.get("/gen_204", include_in_schema=False)
    async def android_gen_204_alt(request: Request) -> Response:
        return await probe(request)

    @app.get("/connecttest.txt", include_in_schema=False)
    async def windows_connecttest(request: Request) -> Response:
        return await probe(request, _MS_CONNECTTEST_BODY)

    @app.get("/ncsi.txt", include_in_schema=False)
    async def windows_ncsi(request: Request) -> Response:
        return await probe(request, _MS_NCSI_BODY)

    @app.get("/canonical.html", include_in_schema=False)
    async def firefox_canonical(request: Request) -> Response:
        return await probe(request, _FIREFOX_SUCCESS_BODY)


def _register_rfc8908_probe(
    app,
    *,
    is_setup: Callable[[], bool],
    client_captive: Callable[[Request], Awaitable[bool]],
    client_setup_released: Callable[[Request], Awaitable[bool]],
    setup_url: str,
    waiting_url: str,
    can_extend_session: bool,
) -> None:
    @app.get(
        "/.well-known/captive-portal",
        tags=["captive-portal"],
        summary="RFC 8908 Captive Portal API",
        response_class=Response,
        responses={
            200: {
                "description": (
                    "Captive-portal status of the requesting client per "
                    "RFC 8908 §5. Media type is ``application/captive+json``. "
                    "Always carries ``captive`` and ``can-extend-session``. "
                    "``user-portal-url`` is present only when ``captive`` is "
                    "true. ``seconds-remaining`` is never sent: RFC 8908 §5 "
                    "says omit it for captive clients and for sessions that "
                    "are not time-limited, which an admitted GADNET client "
                    "never is (RFC-CP-05)."
                ),
                "content": {
                    "application/captive+json": {
                        "schema": {
                            "type": "object",
                            "required": ["captive", "can-extend-session"],
                            "properties": {
                                "captive": {"type": "boolean"},
                                "user-portal-url": {
                                    "type": "string",
                                    "format": "uri",
                                },
                                "can-extend-session": {"type": "boolean"},
                            },
                        }
                    }
                },
            }
        },
    )
    async def rfc8908_captive_portal(request: Request) -> JSONResponse:
        payload: dict[str, object]
        if is_setup():
            if await client_setup_released(request):
                payload = {
                    "captive": False,
                    "can-extend-session": can_extend_session,
                }
            else:
                payload = {
                    "captive": True,
                    "user-portal-url": setup_url,
                    "can-extend-session": can_extend_session,
                }
        elif await client_captive(request):
            payload = {
                "captive": True,
                "user-portal-url": (waiting_url or setup_url),
                "can-extend-session": can_extend_session,
            }
        else:
            payload = {
                "captive": False,
                "can-extend-session": can_extend_session,
            }

        return JSONResponse(
            payload,
            media_type="application/captive+json",
            headers={"Cache-Control": "private, no-store, no-cache, must-revalidate"},
        )
