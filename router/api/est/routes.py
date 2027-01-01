from __future__ import annotations

from fastapi import APIRouter, Request, Response, status

from ..certificates.est_enrollment import (
    ESTAuthError,
    ESTError,
    ESTForbiddenError,
    ESTNotFoundError,
    ESTUnavailableError,
    ESTValidationError,
    get_ca_certs,
    get_csr_attrs,
    simple_enroll,
    simple_reenroll,
)
from ..certificates.tls_peer import get_tls_peer_cert_pem, request_tls_connection
from ..core.config import resolve_effective_est_config
from ..infrastructure.errors import PUBLIC_RESPONSES
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.rate_limiting import (
    RateLimitStatus,
    redis_rate_limiter,
)
from ..network.utilities import get_client_ip

_logger = get_module_logger(__name__)

est_router = APIRouter(prefix="/.well-known/est", tags=["EST"])

_PKCS7_MEDIA_TYPE = "application/pkcs7-mime; smime-type=certs-only"
_CSRATTRS_MEDIA_TYPE = "application/csrattrs"
_WWW_AUTH_HEADER = {"WWW-Authenticate": 'Basic realm="GADNET EST"'}


def _plain_error(
    status_code: int,
    message: str,
    *,
    www_auth: bool = False,
    retry_after: int | None = None,
) -> Response:
    headers = {"Cache-Control": "no-store"}
    if www_auth:
        headers.update(_WWW_AUTH_HEADER)
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return Response(
        content=message,
        media_type="text/plain",
        status_code=status_code,
        headers=headers,
    )


def _validate_pkcs10_content_type(request: Request) -> Response | None:
    raw_ct = request.headers.get("content-type") or ""
    media_type = raw_ct.split(";", 1)[0].strip().lower()
    if media_type != "application/pkcs10":
        return _plain_error(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/pkcs10",
        )
    return None


async def _rate_limit(request: Request, op: str, max_requests: int) -> Response | None:
    ip = get_client_ip(request) or "unknown"
    try:
        rate, _ = await redis_rate_limiter.check_rate_limit(
            identifier=f"est:{op}:{ip}",
            max_requests=max_requests,
            window_seconds=60,
        )
        if rate != RateLimitStatus.ALLOWED:
            return _plain_error(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "EST rate limit exceeded",
                retry_after=60,
            )
    except Exception:
        pass
    return None


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    payload = bytearray()
    async for chunk in request.stream():
        payload.extend(chunk)
        if len(payload) > limit:
            raise ValueError("Payload exceeds EST_MAX_CSR_BYTES")
    return bytes(payload)


def _map_est_error(exc: ESTError, *, www_auth_on_401: bool = True) -> Response:
    if isinstance(exc, ESTAuthError):
        return _plain_error(
            status.HTTP_401_UNAUTHORIZED, str(exc), www_auth=www_auth_on_401
        )
    if isinstance(exc, ESTForbiddenError):
        return _plain_error(status.HTTP_403_FORBIDDEN, str(exc))
    if isinstance(exc, ESTNotFoundError):
        return _plain_error(status.HTTP_404_NOT_FOUND, str(exc))
    if isinstance(exc, ESTUnavailableError):
        return _plain_error(
            status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), retry_after=30
        )
    if isinstance(exc, ESTValidationError):
        return _plain_error(status.HTTP_400_BAD_REQUEST, str(exc))
    return _plain_error(status.HTTP_500_INTERNAL_SERVER_ERROR, "EST processing error")


async def _handle_cacerts(request: Request, label: str | None) -> Response:
    limited = await _rate_limit(request, "cacerts", 60)
    if limited is not None:
        return limited
    try:
        body = await get_ca_certs(label=label)
    except ESTError as exc:
        return _map_est_error(exc, www_auth_on_401=False)
    return Response(
        content=body,
        media_type=_PKCS7_MEDIA_TYPE,
        headers={
            "Content-Transfer-Encoding": "base64",
            "Cache-Control": "no-cache",
        },
    )


async def _handle_csrattrs(request: Request, label: str | None) -> Response:
    limited = await _rate_limit(request, "csrattrs", 60)
    if limited is not None:
        return limited
    try:
        body = await get_csr_attrs(label=label)
    except ESTError as exc:
        return _map_est_error(exc, www_auth_on_401=False)
    return Response(
        content=body,
        media_type=_CSRATTRS_MEDIA_TYPE,
        headers={
            "Content-Transfer-Encoding": "base64",
            "Cache-Control": "no-cache",
        },
    )


async def _handle_simpleenroll(request: Request, label: str | None) -> Response:
    limited = await _rate_limit(request, "simpleenroll", 10)
    if limited is not None:
        return limited

    bad_ct = _validate_pkcs10_content_type(request)
    if bad_ct is not None:
        return bad_ct

    est_cfg, _ = resolve_effective_est_config()
    try:
        raw = await _read_bounded_body(request, est_cfg.EST_MAX_CSR_BYTES)
    except ValueError as exc:
        return _plain_error(status.HTTP_413_CONTENT_TOO_LARGE, str(exc))

    client_ip = get_client_ip(request)
    ssl_obj = request_tls_connection(request)
    auth_header = request.headers.get("authorization")

    try:
        cert_b64 = await simple_enroll(
            raw,
            auth_header=auth_header,
            client_ip=client_ip,
            ssl_object=ssl_obj,
            label=label,
        )
    except ESTError as exc:
        _logger.warning("EST simpleenroll rejected (%s): %s", type(exc).__name__, exc)
        return _map_est_error(exc, www_auth_on_401=True)

    return Response(
        content=cert_b64,
        media_type=_PKCS7_MEDIA_TYPE,
        headers={
            "Content-Transfer-Encoding": "base64",
            "Cache-Control": "no-store",
        },
    )


async def _handle_simplereenroll(request: Request, label: str | None) -> Response:
    limited = await _rate_limit(request, "simplereenroll", 20)
    if limited is not None:
        return limited

    bad_ct = _validate_pkcs10_content_type(request)
    if bad_ct is not None:
        return bad_ct

    est_cfg, _ = resolve_effective_est_config()
    try:
        raw = await _read_bounded_body(request, est_cfg.EST_MAX_CSR_BYTES)
    except ValueError as exc:
        return _plain_error(status.HTTP_413_CONTENT_TOO_LARGE, str(exc))

    client_ip = get_client_ip(request)
    ssl_obj = request_tls_connection(request)
    peer_pem = get_tls_peer_cert_pem(request)

    try:
        cert_b64 = await simple_reenroll(
            raw,
            peer_cert_pem=peer_pem,
            client_ip=client_ip,
            ssl_object=ssl_obj,
            label=label,
        )
    except ESTError as exc:
        _logger.warning("EST simplereenroll rejected (%s): %s", type(exc).__name__, exc)
        return _map_est_error(exc, www_auth_on_401=False)

    return Response(
        content=cert_b64,
        media_type=_PKCS7_MEDIA_TYPE,
        headers={
            "Content-Transfer-Encoding": "base64",
            "Cache-Control": "no-store",
        },
    )


@est_router.get("/cacerts", response_class=Response, responses=PUBLIC_RESPONSES)
async def est_cacerts(request: Request) -> Response:
    return await _handle_cacerts(request, None)


@est_router.get("/{label}/cacerts", response_class=Response, responses=PUBLIC_RESPONSES)
async def est_labeled_cacerts(label: str, request: Request) -> Response:
    return await _handle_cacerts(request, label)


@est_router.get("/csrattrs", response_class=Response, responses=PUBLIC_RESPONSES)
async def est_csrattrs(request: Request) -> Response:
    return await _handle_csrattrs(request, None)


@est_router.get(
    "/{label}/csrattrs", response_class=Response, responses=PUBLIC_RESPONSES
)
async def est_labeled_csrattrs(label: str, request: Request) -> Response:
    return await _handle_csrattrs(request, label)


@est_router.post("/simpleenroll", response_class=Response, responses=PUBLIC_RESPONSES)
async def est_simpleenroll(request: Request) -> Response:
    return await _handle_simpleenroll(request, None)


@est_router.post(
    "/{label}/simpleenroll", response_class=Response, responses=PUBLIC_RESPONSES
)
async def est_labeled_simpleenroll(label: str, request: Request) -> Response:
    return await _handle_simpleenroll(request, label)


@est_router.post("/simplereenroll", response_class=Response, responses=PUBLIC_RESPONSES)
async def est_simplereenroll(request: Request) -> Response:
    return await _handle_simplereenroll(request, None)


@est_router.post(
    "/{label}/simplereenroll", response_class=Response, responses=PUBLIC_RESPONSES
)
async def est_labeled_simplereenroll(label: str, request: Request) -> Response:
    return await _handle_simplereenroll(request, label)


@est_router.post("/serverkeygen", response_class=Response, responses=PUBLIC_RESPONSES)
@est_router.post(
    "/{label}/serverkeygen", response_class=Response, responses=PUBLIC_RESPONSES
)
async def est_serverkeygen_unsupported(label: str | None = None) -> Response:
    return _plain_error(
        status.HTTP_501_NOT_IMPLEMENTED,
        "Server-side key generation is disabled by Zero Trust policy",
    )


@est_router.post("/fullcmc", response_class=Response, responses=PUBLIC_RESPONSES)
@est_router.post(
    "/{label}/fullcmc", response_class=Response, responses=PUBLIC_RESPONSES
)
async def est_fullcmc_unsupported(label: str | None = None) -> Response:
    return _plain_error(
        status.HTTP_501_NOT_IMPLEMENTED,
        "Full CMC enrollment is not implemented; use simpleenroll/simplereenroll",
    )
