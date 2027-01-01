#!/usr/bin/env python3

from __future__ import annotations

import hmac
import inspect
import re
from pathlib import Path as FsPath
from typing import Any, Literal

from fastapi import (
    APIRouter,
    Body,
    Depends,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ConfigDict, StrictBool

from api.browser.schemas import (
    BrowserCallStateResponse,
    BrowserCertificateResponse,
    BrowserFilterIndexResponse,
    BrowserNotificationAck,
    BrowserNotificationsResponse,
    BrowserPasskeyStatusResponse,
    BrowserPolicyResponse,
    BrowserUnlockRequestResponse,
    BrowserUnlockRequestsResponse,
    BrowserUsageResponse,
    GatewayTokenResponse,
    PairApprovedResponse,
    PairCancelledResponse,
    PairConfirmationResponse,
    PairRedeemedResponse,
    PostureReportResponse,
    PostureSettingsResponse,
    TunnelTokenResponse,
    TurnCredentialsResponse,
    VaultKeyResponse,
)
from api.i18n import _
from api.infrastructure.errors.responses import media_response

from ..auth import User, require_admin, require_roles
from ..auth.dependencies import (
    get_current_user_from_request,
    verify_csrf_token_state_changing,
)
from ..certificates.tls_peer import get_tls_peer_cert_pem
from ..core.admin_state import is_admin_configured
from ..core.config import _get_system_value, get_config
from ..core.exceptions import HTTPNotFoundError
from ..i18n import register_asset_version, register_jinja_globals
from ..infrastructure.errors import ADMIN_RESPONSES
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ..infrastructure.middleware.rate_limiting.types import (
    RateLimitStatus,
    parse_numeric_rate_limit,
)
from ..network.utilities import get_client_ip
from . import store
from .dpop import DPoPError, dpop_header, verify_proof
from .policy import cached_policy_snapshot, effective_policy_for_user

_logger = get_module_logger(__name__)

browser_router = APIRouter(prefix="/browser", tags=["Browser"])
browser_admin_router = APIRouter(
    tags=["Browser"], dependencies=[Depends(require_admin)]
)
browser_internal_router = APIRouter(
    prefix="/internal/browser", tags=["Browser-Internal"]
)

_templates = Jinja2Templates(
    directory=str(FsPath(__file__).parent.parent / "templates")
)
register_jinja_globals(_templates)
register_asset_version(_templates)

_CODE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_SESSION_ID_RE = r"^[A-Za-z0-9_-]{8,64}$"
_USERNAME_RE = r"^[a-zA-Z0-9_.@-]{1,64}$"


def _rate(name: str, default: tuple[int, int]) -> tuple[int, int]:
    raw = str(_get_system_value(name, f"{default[0]}/{default[1]}"))
    return parse_numeric_rate_limit(raw, default)


def _page_limit() -> tuple[int, int]:
    return _rate("BROWSER_RATE_PAGE", (30, 300))


def _ceremony_limit() -> tuple[int, int]:
    return _rate("BROWSER_RATE_CEREMONY", (10, 300))


def _token_limit() -> tuple[int, int]:
    return _rate("BROWSER_RATE_TOKEN", (60, 300))


def _webauthn_manager():
    from ..auth.webauthn import webauthn_manager as manager

    return manager


def _json_error(code: int, error: str, message: str, **headers: str) -> JSONResponse:
    if code == 401 and error in {"invalid_dpop_proof", "unknown_key", "use_dpop_nonce"}:
        challenge = "DPoP" if error == "unknown_key" else f'DPoP error="{error}"'
        headers.setdefault("WWW-Authenticate", challenge)
    return JSONResponse(
        status_code=code,
        content={"success": False, "error": error, "message": message},
        headers=dict(headers) or None,
    )


async def _limited(request: Request, bucket: str, limit: tuple[int, int]) -> bool:
    ip = get_client_ip(request)
    try:
        rate_status, _info = await redis_rate_limiter.check_rate_limit(
            identifier=f"browser:{bucket}:{ip}",
            max_requests=limit[0],
            window_seconds=limit[1],
        )
    except Exception as exc:
        _logger.warning("browser rate limiter unavailable: %s", exc)
        return True
    return rate_status != RateLimitStatus.ALLOWED


def _snapshot_response(request: Request, snapshot: dict) -> Response:
    etag = f'"{snapshot["version"]}"'
    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag}
        )
    return JSONResponse(
        content=snapshot,
        headers={"ETag": etag, "Cache-Control": "private, no-cache"},
    )


@browser_router.head("/pair", include_in_schema=False)
async def pairing_redirect_capability() -> Response:
    if not await is_admin_configured():
        return Response(status_code=404)
    return Response(
        status_code=204,
        headers={
            "GADNET-Pair-Redirect-Scheme": store.PAIR_REDIRECT_SCHEME,
            "Cache-Control": "no-store",
        },
    )


@browser_router.get(
    "/pair",
    response_class=HTMLResponse,
    summary="GADNET Browser pairing page (passkey sign-in, PKCE)",
    responses={
        200: {"description": "Pairing page."},
        400: {"description": "redirect_uri or code_challenge not acceptable."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
    },
)
async def pair_page(
    request: Request,
    redirect_uri: str = "",
    code_challenge: str = "",
    device_label: str = "",
    device_platform: str = "",
    mobile_passkey_only: bool = False,
) -> HTMLResponse:
    if not await is_admin_configured():
        return HTMLResponse(status_code=404, content="Not found")
    if await _limited(request, "page", _page_limit()):
        return HTMLResponse(status_code=429, content="Too many requests")
    valid = store.validate_redirect_uri(redirect_uri) and bool(
        _CODE_CHALLENGE_RE.match(code_challenge or "")
    )
    cert_cn: str | None = None
    peer_cert = _parse_peer_certificate(get_tls_peer_cert_pem(request))
    if peer_cert is not None:
        from .member_cert import certificate_cn

        cert_cn = (certificate_cn(peer_cert) or "")[:64]
    context = {
        "request": request,
        "csp_nonce": getattr(request.state, "csp_nonce", None),
        "config": {"domain": "GADNET"},
        "version": get_config().pwa.APP_VERSION,
        "valid": valid,
        "redirect_uri": redirect_uri if valid else "",
        "code_challenge": code_challenge if valid else "",
        "device_label": (device_label or "")[:64],
        "device_platform": "android" if device_platform == "android" else "desktop",
        "mobile_passkey_only": device_platform == "android" and mobile_passkey_only,
        "unlock": valid and store.redirect_purpose(redirect_uri) == "unlock",
        "cert_presented": cert_cn is not None,
        "cert_cn": cert_cn,
    }
    return _templates.TemplateResponse(
        request=request,
        name="browser_pair.html",
        context=context,
        status_code=status.HTTP_200_OK if valid else status.HTTP_400_BAD_REQUEST,
    )


@browser_router.post("/pair/native/challenge", include_in_schema=False)
@browser_router.post(
    "/pair/challenge",
    summary="WebAuthn authentication options for pairing (discoverable)",
    responses={
        200: {"description": "PublicKeyCredentialRequestOptions."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
    },
)
async def pair_challenge(
    request: Request, response: Response, payload: dict | None = Body(default=None)
) -> Any:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    from ..auth.webauthn.utils import hash_ceremony_binding, issue_ceremony_cookie

    native = request.url.path.endswith("/native/challenge")
    payload = payload or {}
    mode = payload.get("mode", "external")
    username = payload.get("username") or None
    if native and (
        mode not in {"external", "platform"}
        or (
            username is not None
            and (
                not isinstance(username, str)
                or not re.fullmatch(_USERNAME_RE, username)
            )
        )
    ):
        return _json_error(400, "bad_request", "Invalid native sign-in request")
    if native and mode == "platform" and not username:
        return _json_error(400, "username_required", "Choose your account first")

    try:
        binding = issue_ceremony_cookie(response)
        options = await _webauthn_manager().generate_authentication_options(
            username=None, ceremony_binding=binding
        )
        if native:
            db = store.db

            await db.set(
                "browser:native_ceremony:" + hash_ceremony_binding(binding),
                {"mode": mode, "username": username},
                expire=get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT,
            )
            options["nativePasskeys"] = 1
            options["pairRedirectScheme"] = store.PAIR_REDIRECT_SCHEME
    except Exception as exc:
        _logger.warning("browser pair challenge failed: %s", exc)
        return _json_error(503, "options_failed", "Could not start sign-in. Try again.")
    return options


@browser_router.post(
    "/pair/native/complete",
    include_in_schema=False,
    responses={200: {"model": PairConfirmationResponse}},
)
@browser_router.post(
    "/pair/complete",
    summary="Verify the passkey; the person confirms before a pair code exists",
    responses={
        400: {"description": "redirect_uri / code_challenge not acceptable."},
        401: {"description": "The passkey assertion did not verify."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {
            "description": "``confirm`` {approval, username, purpose}: the page shows it, then POSTs /browser/pair/approve or /browser/pair/cancel."
        }
        | {"model": PairConfirmationResponse},
    },
)
async def pair_complete(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )

    redirect_uri = str(payload.get("redirect_uri") or "")
    code_challenge = str(payload.get("code_challenge") or "")
    device_label = str(payload.get("device_label") or "GADNET Browser")[:64]
    if not store.validate_redirect_uri(redirect_uri) or not _CODE_CHALLENGE_RE.match(
        code_challenge
    ):
        return _json_error(400, "bad_request", "This pairing request is not valid.")

    client_ip = get_client_ip(request)
    if request.url.path.endswith("/native/complete"):
        from ..auth.webauthn.utils import hash_ceremony_binding, read_ceremony_cookie

        db = store.db

        if not await db.get(
            "browser:native_ceremony:"
            + hash_ceremony_binding(read_ceremony_cookie(request) or "")
        ):
            return _json_error(401, "passkey_failed", "Native sign-in expired")
    try:
        from ..auth.schemas import WebAuthnAuthenticationResponse
        from ..auth.webauthn.utils import read_ceremony_cookie

        assertion = WebAuthnAuthenticationResponse(**(payload.get("credential") or {}))
        ok, user = await _webauthn_manager().verify_authentication(
            assertion, username=None, ceremony_binding=read_ceremony_cookie(request)
        )
    except Exception as exc:
        _logger.warning("browser pair passkey verification failed: %s", exc)
        ok, user = False, None
    if not ok or user is None:
        try:
            await audit_logger.log_auth_attempt(
                username="unknown",
                success=False,
                ip_address=client_ip,
                method="webauthn_browser_pair",
                failure_reason="passkey_verification_failed",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("audit emit failed: %s", exc)
        return _json_error(401, "passkey_failed", "Passkey verification failed.")
    if not getattr(user, "is_active", True):
        return _json_error(401, "passkey_failed", "Passkey verification failed.")

    from ..auth.webauthn.utils import hash_ceremony_binding, read_ceremony_cookie

    db = store.db

    binding = read_ceremony_cookie(request)
    native_key = "browser:native_ceremony:" + hash_ceremony_binding(binding or "")
    native = await db.get(native_key)
    method = "passkey"
    if native:
        await db.delete(native_key)
        if native.get("username") and native["username"] != user.username:
            try:
                await audit_logger.log_security_event(
                    event_type="browser_pair_other_person",
                    username=str(native["username"]),
                    details={"passkey_owner": user.username, "ip": client_ip},
                    severity="medium",
                )
            except Exception as exc:  # noqa: BLE001
                _logger.debug("audit emit failed: %s", exc)
            return _json_error(
                401, "other_person", "This passkey belongs to another person"
            )
        method = (
            "native_platform" if native.get("mode") == "platform" else "native_external"
        )

    try:
        await audit_logger.log_auth_attempt(
            username=user.username,
            success=True,
            ip_address=client_ip,
            method="webauthn_browser_pair",
            additional_context={
                "device_label": device_label,
                "awaiting_approval": True,
            },
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("audit emit failed: %s", exc)
    return await _await_approval(
        username=user.username,
        user_uuid=str(getattr(user, "uuid", "") or user.username),
        code_challenge=code_challenge,
        redirect_uri=redirect_uri,
        device_label=device_label,
        method=method,
        device_platform=str(payload.get("device_platform") or "desktop"),
        mobile_passkey_only=payload.get("mobile_passkey_only") is True,
    )


async def _await_approval(
    *,
    username: str,
    user_uuid: str,
    code_challenge: str,
    redirect_uri: str,
    device_label: str,
    method: str,
    device_platform: str = "desktop",
    mobile_passkey_only: bool = False,
) -> JSONResponse:
    from ..auth.webauthn.utils import new_ceremony_binding, set_ceremony_cookie

    binding = new_ceremony_binding()
    from .profile_code import key as profile_code_key

    db = store.db
    code_row = await db.get(profile_code_key(username))
    mobile_code_choice = (
        method == "passkey"
        and device_platform == "android"
        and store.redirect_purpose(redirect_uri) == "pair"
    )
    mobile_passkey_only = (
        method == "passkey"
        and device_platform == "android"
        and store.redirect_purpose(redirect_uri) == "unlock"
        and mobile_passkey_only is True
    )
    code_required = True
    code_setup = code_required and (
        not isinstance(code_row, dict) or code_row.get("must_change", True)
    )
    approval, ttl = await store.create_pair_approval(
        binding=binding,
        username=username,
        user_uuid=user_uuid,
        code_challenge=code_challenge,
        redirect_uri=redirect_uri,
        device_label=device_label,
        method=method,
        mobile_code_choice=mobile_code_choice,
        mobile_passkey_only=mobile_passkey_only,
    )
    response = JSONResponse(
        content={
            "success": True,
            "confirm": {
                "approval": approval,
                "username": username,
                "purpose": store.redirect_purpose(redirect_uri),
                "profile_code_required": code_required,
                "profile_code_setup": code_setup,
                "profile_code_current_required": isinstance(code_row, dict),
                "mobile_code_choice": mobile_code_choice,
                "mobile_passkey_only": mobile_passkey_only,
            },
            "expires_in": ttl,
        },
        headers={"Cache-Control": "no-store"},
    )
    set_ceremony_cookie(response, binding, max_age=ttl)
    return response


def _approval_id(payload: Any) -> str:
    value = payload.get("approval") if isinstance(payload, dict) else None
    return value if isinstance(value, str) and len(value) <= 128 else ""


_APPROVAL_GONE = "This sign-in has expired. Start again from the GADNET Browser."


@browser_router.post(
    "/pair/approve",
    summary="The person confirms a verified pairing; mint the one-time pair code",
    responses={
        400: {
            "description": "``approval_invalid``: unknown, expired, used, or sent from another browser than the one that signed in."
        },
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {"description": "``redirect`` carries the app's URI with the code."}
        | {"model": PairApprovedResponse},
    },
)
async def pair_approve(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    from ..auth.webauthn.utils import read_ceremony_cookie

    try:
        from .profile_code import CODE_RE, set_code, verify_code
        from .profile_code import key as profile_code_key

        db = store.db
        _, pending = await store._approval_record(
            _approval_id(payload), read_ceremony_cookie(request)
        )
        try:
            username = str(pending.get("username") or "")
            code_row = await db.get(profile_code_key(username))
            mobile_passkey_only = pending.get("mobile_passkey_only") is True or (
                pending.get("mobile_code_choice") is True
                and payload.get("use_profile_code") is False
            )
            required = not mobile_passkey_only
            setup = required and (
                not isinstance(code_row, dict) or code_row.get("must_change", True)
            )
            new_code = payload.get("new_profile_code") if required else None
            if setup and not new_code:
                raise ValueError("profile_code_change_required")
            if new_code is not None:
                if not isinstance(new_code, str) or not CODE_RE.fullmatch(new_code):
                    raise ValueError("profile_code_format")
                if new_code != payload.get("repeat_profile_code"):
                    raise ValueError("profile_code_mismatch")
                if isinstance(code_row, dict) and new_code == str(
                    payload.get("profile_code") or ""
                ):
                    raise ValueError("profile_code_same")
            revision = (
                None
                if mobile_passkey_only
                else await verify_code(
                    db,
                    str(pending.get("username") or ""),
                    str(payload.get("profile_code") or ""),
                    required=required and isinstance(code_row, dict),
                )
            )
        except ValueError as exc:
            return _json_error(
                403, str(exc), "The private GADNET code was not accepted"
            )
        record = await store.consume_pair_approval(
            _approval_id(payload), read_ceremony_cookie(request)
        )
        if new_code is not None:
            try:
                revision = await set_code(
                    db, username, new_code, expected_revision=revision
                )
            except ValueError as exc:
                return _json_error(
                    403, str(exc), "Restart sign-in to set your private code"
                )
    except store.PairingRefused:
        return _json_error(400, "approval_invalid", _APPROVAL_GONE)
    redirect_uri = str(record.get("redirect_uri") or "")
    username = str(record.get("username") or "")
    if not store.validate_redirect_uri(redirect_uri) or not username:
        return _json_error(400, "approval_invalid", _APPROVAL_GONE)
    method = str(record.get("method") or "passkey")
    code, ttl = await store.issue_pair_code(
        username=username,
        user_uuid=str(record.get("user_uuid") or username),
        code_challenge=str(record.get("code_challenge") or ""),
        redirect_uri=redirect_uri,
        device_label=str(record.get("device_label") or "GADNET Browser"),
        method=method,
        profile_code_revision=revision,
        remote_profile_session=record.get("remote_profile_session"),
        mobile_passkey_only=mobile_passkey_only,
    )
    try:
        await audit_logger.log_security_event(
            event_type="browser_pair_approved",
            username=username,
            ip_address=get_client_ip(request),
            details={
                "method": method,
                "purpose": store.redirect_purpose(redirect_uri),
                "device_label": record.get("device_label"),
            },
            severity="low",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("audit emit failed: %s", exc)
    return JSONResponse(
        content={
            "success": True,
            "redirect": f"{redirect_uri}?code={code}",
            "expires_in": ttl,
        },
        headers={"Cache-Control": "no-store"},
    )


@browser_router.post(
    "/pair/cancel",
    summary="The person declines a verified pairing; nothing is minted",
    responses={
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {"description": "``cancelled``: whether an approval was dropped."}
        | {"model": PairCancelledResponse},
    },
)
async def pair_cancel(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    from ..auth.webauthn.utils import read_ceremony_cookie

    record = await store.discard_pair_approval(
        _approval_id(payload), read_ceremony_cookie(request)
    )
    if record is not None:
        try:
            await audit_logger.log_security_event(
                event_type="browser_pair_cancelled",
                username=str(record.get("username") or ""),
                ip_address=get_client_ip(request),
                details={
                    "method": record.get("method"),
                    "purpose": store.redirect_purpose(
                        str(record.get("redirect_uri") or "")
                    ),
                },
                severity="low",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("audit emit failed: %s", exc)
    return JSONResponse(content={"success": True, "cancelled": record is not None})


_PIN_ATTEMPT_LOCK_STEPS = (3, 7, 10)


def _pin_failure(result: Any) -> JSONResponse:
    attempts = int(getattr(result, "attempts", 0) or 0)
    if (
        getattr(result, "is_locked", False)
        or attempts in _PIN_ATTEMPT_LOCK_STEPS
        or attempts >= _PIN_ATTEMPT_LOCK_STEPS[-1]
    ):
        retry = int(getattr(result, "remaining_seconds", 0) or 0)
        response = _json_error(
            429, "pin_locked", "Too many wrong PINs. The PIN is locked for a while."
        )
        if retry > 0:
            response.headers["Retry-After"] = str(retry)
        return response
    remaining = next(
        (step - attempts for step in _PIN_ATTEMPT_LOCK_STEPS if step > attempts), 0
    )
    return JSONResponse(
        status_code=401,
        content={
            "success": False,
            "error": "pin_invalid",
            "message": "Wrong PIN.",
            "attempts_remaining": remaining,
        },
    )


def _parse_peer_certificate(pem: str | None) -> Any:
    if not pem:
        return None
    try:
        from cryptography import x509

        return x509.load_pem_x509_certificate(pem.encode())
    except Exception:  # noqa: BLE001
        return None


async def _cert_pin_identity(
    pem: str, cert: Any, pin: str, client_ip: str
) -> tuple[dict[str, Any] | None, JSONResponse | None]:
    from ..auth.services.pin_validator import pin_validator
    from ..core.database import db
    from . import member_cert
    from .certs import HOUSEHOLD_OU

    rejected = _json_error(
        403, "certificate_rejected", "This certificate cannot sign in here."
    )
    serial = str(cert.serial_number)
    ou = member_cert.certificate_ou(cert)
    cn = member_cert.certificate_cn(cert) or ""

    if ou == member_cert.MEMBER_OU:
        from ..certificates import certificate_manager

        record = await member_cert.pin_record(serial)
        if (
            record is None
            or record.get("status") != "active"
            or str(record.get("username") or "") != cn
        ):
            return None, rejected
        try:
            chain_ok = await certificate_manager.verify_certificate(pem, cn)
        except Exception as exc:  # noqa: BLE001
            _logger.warning("member certificate verification error: %s", exc)
            chain_ok = False
        if not chain_ok:
            return None, rejected
        result = await pin_validator.validate_member_certificate_pin(
            serial, pin, client_ip
        )
        if result.is_revoked:
            return None, rejected
        if not result.is_valid:
            return None, _pin_failure(result)
        row = await db.get_user_by_username(cn)
        if (
            not isinstance(row, dict)
            or not row.get("is_active", True)
            or "admin" in (row.get("roles") or [])
        ):
            return None, rejected
        return row, None

    if ou == HOUSEHOLD_OU:
        return None, rejected
    admin_record = await db.get(f"cert_pin:{serial}")
    if not isinstance(admin_record, dict):
        return None, rejected
    if admin_record.get("two_fa_method") == "passkey" and not admin_record.get(
        "pin_hash"
    ):
        return None, rejected
    username = str(admin_record.get("username") or "")
    if not username:
        return None, rejected
    from ..certificates.tls_peer import verify_peer_cert_for

    ok, reason = await verify_peer_cert_for(pem, serial, username)
    if not ok:
        _logger.info("browser cert-pin: admin certificate refused (%s)", reason)
        return None, rejected
    result = await pin_validator.validate_certificate_pin(
        serial, pin, client_ip, identifier_type="cert", caller_bound=False
    )
    if result.is_revoked:
        return None, rejected
    if not result.is_valid:
        return None, _pin_failure(result)
    row = await db.get_user_by_username(username)
    if not isinstance(row, dict) or not row.get("is_active", True):
        return None, rejected
    return row, None


@browser_router.post(
    "/pair/cert-pin",
    summary="Sign in with the device certificate and its PIN; await approval",
    responses={
        400: {"description": "redirect_uri / code_challenge not acceptable."},
        401: {
            "description": "``certificate_not_presented`` or ``pin_invalid`` (with ``attempts_remaining``)."
        },
        403: {"description": "``certificate_rejected``."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "``rate_limited`` or ``pin_locked``."},
        200: {
            "description": "``confirm`` {approval, username, purpose}, as ``/pair/complete``."
        }
        | {"model": PairConfirmationResponse},
    },
)
async def pair_cert_pin(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )

    redirect_uri = str(payload.get("redirect_uri") or "")
    code_challenge = str(payload.get("code_challenge") or "")
    device_label = str(payload.get("device_label") or "GADNET Browser")[:64]
    if not store.validate_redirect_uri(redirect_uri) or not _CODE_CHALLENGE_RE.match(
        code_challenge
    ):
        return _json_error(400, "bad_request", "This pairing request is not valid.")

    client_ip = get_client_ip(request)
    pem = get_tls_peer_cert_pem(request)
    cert = _parse_peer_certificate(pem)
    if not pem or cert is None:
        return _json_error(
            401,
            "certificate_not_presented",
            "This browser did not present a certificate.",
        )
    pin = payload.get("pin")
    if not isinstance(pin, str) or not pin or len(pin) > 64:
        return _json_error(401, "pin_invalid", "Wrong PIN.")

    user, refusal = await _cert_pin_identity(pem, cert, pin, client_ip)
    if refusal is not None or user is None:
        try:
            await audit_logger.log_auth_attempt(
                username="unknown",
                success=False,
                ip_address=client_ip,
                method="cert_pin_browser_pair",
                failure_reason=f"refused_{getattr(refusal, 'status_code', 403)}",
                additional_context={"certificate_serial": str(cert.serial_number)[:16]},
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("audit emit failed: %s", exc)
        return refusal or _json_error(
            403, "certificate_rejected", "This certificate cannot sign in here."
        )

    username = str(user.get("username") or "")
    try:
        await audit_logger.log_auth_attempt(
            username=username,
            success=True,
            ip_address=client_ip,
            method="cert_pin_browser_pair",
            additional_context={
                "device_label": device_label,
                "certificate_serial": str(cert.serial_number)[:16],
                "awaiting_approval": True,
            },
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("audit emit failed: %s", exc)
    return await _await_approval(
        username=username,
        user_uuid=str(user.get("uuid") or username),
        code_challenge=code_challenge,
        redirect_uri=redirect_uri,
        device_label=device_label,
        method="cert_pin",
    )


async def _notify_new_browser(session: dict[str, Any]) -> None:
    try:
        from ..core.database import db
        from ..infrastructure.notifications.dispatch import (
            active_admin_uuids,
            notify_targets,
        )

        username = str(session.get("username") or "")
        person_uuid = str(session.get("user_uuid") or "")
        admins = await active_admin_uuids(db)
        is_admin = bool(person_uuid) and person_uuid in admins
        title = "New GADNET Browser"
        body = f"New GADNET Browser signed in as {username}."

        def _admins(data: dict[str, Any]) -> bool:
            return str(data.get("user_uuid") or "") in admins

        await notify_targets(
            db,
            notification_type="browser_paired",
            predicate=_admins,
            admin_only_message=True,
            title=title,
            body=body,
            url="/admin/users",
        )
        if not is_admin and person_uuid:
            await notify_targets(
                db,
                notification_type="browser_paired",
                predicate=lambda data: str(data.get("user_uuid") or "") == person_uuid,
                title=title,
                body=body,
                url="/member/",
            )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(
            "new-browser push for %s failed: %s", session.get("username"), exc
        )


_PUBLIC_REFUSAL_REASONS = {
    "invalid": "expired_or_used",
    "key_in_use": "key_in_use",
}


async def _record_redeem_refusal(
    client_ip: str, device_label: str | None, reason: str
) -> None:
    _logger.warning(
        "browser pair redeem from %s refused: %s (device %r)",
        client_ip,
        reason,
        device_label,
    )
    try:
        await audit_logger.log_security_event(
            event_type="browser_pair_refused",
            username=None,
            ip_address=client_ip,
            details={"reason": reason, "device_label": device_label},
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("browser_pair_refused audit write failed: %s", exc)


async def _guardian_passkey_setup(
    payload: dict[str, Any], session: dict[str, Any], client_ip: str
) -> dict[str, str]:
    if not payload.get("enrol_code") or payload.get("prepare_passkey") is not True:
        return {}
    from ..auth.services.member_enrolment import issue_child_passkey_setup

    try:
        setup_url = await issue_child_passkey_setup(session, client_ip)
    except Exception as exc:
        _logger.warning(
            "Child passkey setup link could not be issued: %s", type(exc).__name__
        )
        return {}
    return {"passkey_setup_url": setup_url} if setup_url else {}


@browser_router.post(
    "/pair/redeem",
    summary="Exchange a pair code for a browser session and first token",
    responses={
        400: {"description": "Code, verifier or key refused."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {
            "description": "Session, tunnel token, DPoP nonce and optional vault key. An eligible child pairing can include a first-passkey setup link."
        }
        | {"model": PairRedeemedResponse},
    },
)
async def pair_redeem(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    client_ip = get_client_ip(request)
    device_label = (
        str(payload["device_label"])[:64] if payload.get("device_label") else None
    )
    app_jwk = payload.get("app_public_key_jwk")
    skew = store.dpop_skew_seconds()
    try:
        proof = verify_proof(
            dpop_header(request),
            method="POST",
            url=str(request.url),
            skew_seconds=skew,
        )
    except DPoPError as exc:
        await _record_redeem_refusal(client_ip, device_label, f"dpop_{exc.code}")
        return _json_error(
            400, "invalid_dpop_proof", f"DPoP proof refused ({exc.code})."
        )
    if not isinstance(app_jwk, dict) or not store.jwk_matches_thumbprint(
        app_jwk, proof["thumbprint"]
    ):
        await _record_redeem_refusal(client_ip, device_label, "dpop_key_mismatch")
        return _json_error(
            400, "invalid_dpop_proof", "The proof is not signed by that key."
        )
    if not await store.consume_jti(str(proof["claims"]["jti"]), ttl=2 * skew + 60):
        await _record_redeem_refusal(client_ip, device_label, "dpop_replayed")
        return _json_error(400, "invalid_dpop_proof", "DPoP proof replayed.")
    enrol_code = payload.get("enrol_code")
    key_protection = payload.get("key_protection")
    if key_protection is not None and not store.normalise_key_protection(
        key_protection
    ):
        return _json_error(
            400, "bad_request", "key_protection must be tpm, software or keystore."
        )
    try:
        if enrol_code:
            session = await store.redeem_enrol_code(
                code=str(enrol_code),
                app_public_key_jwk=payload.get("app_public_key_jwk"),
                ip=client_ip,
                device_label=device_label,
                key_protection=key_protection,
            )
        else:
            session = await store.redeem_pair_code(
                code=str(payload.get("code") or ""),
                code_verifier=str(payload.get("code_verifier") or ""),
                app_public_key_jwk=payload.get("app_public_key_jwk"),
                ip=client_ip,
                device_label=device_label,
                key_protection=key_protection,
            )
    except store.PairingRefused as exc:
        reason = str(exc) or "invalid"
        await _record_redeem_refusal(client_ip, device_label, reason)
        refusal: dict[str, Any] = {
            "success": False,
            "error": "pairing_refused",
            "message": "This pairing code is not valid.",
        }
        public_reason = _PUBLIC_REFUSAL_REASONS.get(reason)
        if public_reason:
            refusal["reason"] = public_reason
        return JSONResponse(status_code=400, content=refusal)
    certificate: dict[str, Any] | None = None
    try:
        token, ttl = await store.issue_token(
            session["session_id"], expected_thumbprint=session["key_thumbprint"]
        )
        nonce = await store.new_nonce(session["session_id"])
        if payload.get("csr"):
            from .certs import CertificateRefused, issue_certificate

            try:
                certificate = await issue_certificate(session, str(payload["csr"]))
            except CertificateRefused as exc:
                certificate = {"error": exc.code}
        await audit_logger.log_security_event(
            event_type="browser_paired",
            username=session["username"],
            ip_address=client_ip,
            details={
                "session_id": session["session_id"],
                "device_label": session.get("device_label"),
                "key_thumbprint": session.get("key_thumbprint"),
                "method": "guardian_code" if enrol_code else "passkey",
                "certificate_serial": (certificate or {}).get("serial"),
                "key_protection": session.get("key_protection"),
            },
            severity="low",
        )
    except Exception:  # noqa: BLE001
        _logger.exception(
            "browser pairing for %s failed after the code was spent",
            session.get("username"),
        )
        try:
            await store.revoke_session(
                session["session_id"], reason="pairing incomplete"
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning(
                "could not revoke half-made browser session %s: %s",
                session.get("session_id"),
                exc,
            )
        return _json_error(
            500,
            "pairing_incomplete",
            "The router could not finish the pairing. Start it again.",
        )
    await _notify_new_browser(session)
    content: dict[str, Any] = {
        "success": True,
        "session_id": session["session_id"],
        "username": session["username"],
        "profile_code_required": session.get("profile_code_required", True),
        "token": token,
        "token_type": "Bearer",
        "expires_in": ttl,
        "policy_poll_seconds": store.policy_poll_seconds(),
    }
    if certificate is not None:
        content["certificate"] = certificate
    if enrol_code and not await store.guardian_code_opens_vault(session["username"]):
        content["vault_key_withheld"] = True
    else:
        try:
            content["vault_key"] = await store.vault_key(session["username"])
        except store.PairingRefused:
            pass
    content.update(await _guardian_passkey_setup(payload, session, client_ip))
    return JSONResponse(
        content=content, headers={"DPoP-Nonce": nonce, "Cache-Control": "no-store"}
    )


@browser_router.post(
    "/token",
    summary="Refresh the tunnel token with a DPoP proof",
    responses={
        401: {"description": "Proof refused; ``use_dpop_nonce`` carries a nonce."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        503: {"description": "Tunnel token storage is unavailable."},
        200: {"description": "A fresh token and the next nonce."}
        | {"model": TunnelTokenResponse},
    },
)
async def refresh_token(request: Request) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "token", _token_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )

    skew = store.dpop_skew_seconds()
    try:
        proof = verify_proof(
            dpop_header(request),
            method="POST",
            url=str(request.url),
            skew_seconds=skew,
        )
    except DPoPError as exc:
        return _json_error(
            401, "invalid_dpop_proof", f"DPoP proof refused ({exc.code})."
        )

    session = await store.session_by_thumbprint(proof["thumbprint"])
    if session is None or session.get("revoked"):
        return _json_error(401, "unknown_key", "This browser is not paired.")
    session_id = str(session["session_id"])

    if not await store.nonce_matches(session_id, proof["claims"].get("nonce")):
        nonce = await store.new_nonce(session_id)
        return _json_error(
            401,
            "use_dpop_nonce",
            "Retry with the DPoP-Nonce header value.",
            **{"DPoP-Nonce": nonce},
        )
    if not await store.consume_jti(str(proof["claims"]["jti"]), ttl=2 * skew + 60):
        return _json_error(401, "invalid_dpop_proof", "DPoP proof replayed.")

    try:
        token, ttl = await store.issue_token(
            session_id, expected_thumbprint=proof["thumbprint"]
        )
    except store.PairingRefused as exc:
        if str(exc) == "token_unavailable":
            return _json_error(503, "token_unavailable", "Could not issue a token.")
        return _json_error(401, "unknown_key", "This browser is not paired.")
    nonce = await store.new_nonce(session_id)
    await store.touch_session(session_id, get_client_ip(request))
    return _tunnel_token_response(token, ttl, nonce)


def _tunnel_token_response(token: str, ttl: int, nonce: str) -> JSONResponse:
    return JSONResponse(
        content={
            "success": True,
            "token": token,
            "token_type": "Bearer",
            "expires_in": ttl,
            "policy_poll_seconds": store.policy_poll_seconds(),
        },
        headers={"DPoP-Nonce": nonce},
    )


async def _validate_rekey_proof(
    proof_header: Any,
    new_jwk: dict[str, Any],
    *,
    old_thumbprint: str,
    nonce_claim: Any,
    url: str,
    skew: int,
) -> JSONResponse | None:
    try:
        new_proof = verify_proof(
            proof_header if isinstance(proof_header, str) else None,
            method="POST",
            url=url,
            skew_seconds=skew,
        )
    except DPoPError as exc:
        return _json_error(
            400, "invalid_new_key_proof", f"New key proof refused ({exc.code})."
        )
    claims = new_proof["claims"]
    if (
        not store.jwk_matches_thumbprint(new_jwk, new_proof["thumbprint"])
        or not isinstance(claims.get("nonce"), str)
        or not hmac.compare_digest(str(claims["nonce"]), str(nonce_claim))
        or not isinstance(claims.get("old_jkt"), str)
        or not hmac.compare_digest(str(claims["old_jkt"]), old_thumbprint)
    ):
        return _json_error(
            400,
            "invalid_new_key_proof",
            "The new key proof does not match this key, nonce or session.",
        )
    if not await store.consume_jti(str(claims["jti"]), ttl=2 * skew + 60):
        return _json_error(400, "invalid_new_key_proof", "New key proof replayed.")
    return None


def _rekey_refusal(code: str) -> JSONResponse:
    details = {
        "rekey_unavailable": (503, "Could not change the paired key."),
        "token_unavailable": (503, "Could not issue a token."),
        "key_in_use": (400, "That key is already paired with a browser."),
        "invalid_key": (400, "The new key is not a P-256 public key."),
    }
    if code in details:
        status_code, message = details[code]
        return _json_error(status_code, code, message)
    return _json_error(401, "unknown_key", "This browser is not paired.")


@browser_router.post(
    "/rekey",
    summary="Move the paired session to a new app key (DPoP by both keys)",
    responses={
        400: {
            "description": "``invalid_key``, ``invalid_new_key_proof``, ``key_in_use`` or ``bad_request`` (key_protection)."
        },
        401: {
            "description": "Outer proof refused (``invalid_dpop_proof``, ``unknown_key``); ``use_dpop_nonce`` carries a nonce."
        },
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        503: {"description": "Key rotation or token storage is unavailable."},
        200: {"description": "A fresh token for the new key and the next nonce."}
        | {"model": TunnelTokenResponse},
    },
)
async def rekey_browser(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "token", _token_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    skew = store.dpop_skew_seconds()
    url = str(request.url)
    try:
        proof = verify_proof(
            dpop_header(request), method="POST", url=url, skew_seconds=skew
        )
    except DPoPError as exc:
        return _json_error(
            401, "invalid_dpop_proof", f"DPoP proof refused ({exc.code})."
        )
    session = await store.session_by_thumbprint(proof["thumbprint"])
    if session is None:
        return _json_error(401, "unknown_key", "This browser is not paired.")
    session_id = str(session["session_id"])
    nonce_claim = proof["claims"].get("nonce")
    if not await store.nonce_matches(session_id, nonce_claim):
        nonce = await store.new_nonce(session_id)
        return _json_error(
            401,
            "use_dpop_nonce",
            "Retry with the DPoP-Nonce header value.",
            **{"DPoP-Nonce": nonce},
        )
    if not await store.consume_jti(str(proof["claims"]["jti"]), ttl=2 * skew + 60):
        return _json_error(401, "invalid_dpop_proof", "DPoP proof replayed.")

    new_jwk = payload.get("new_public_key_jwk")
    if not isinstance(new_jwk, dict) or not store.valid_app_jwk(new_jwk):
        return _json_error(400, "invalid_key", "The new key is not a P-256 public key.")
    key_protection = payload.get("key_protection")
    if key_protection is not None and not store.normalise_key_protection(
        key_protection
    ):
        return _json_error(
            400, "bad_request", "key_protection must be tpm, software or keystore."
        )
    old_thumbprint = session["key_thumbprint"]
    refusal = await _validate_rekey_proof(
        payload.get("new_key_proof"),
        new_jwk,
        old_thumbprint=old_thumbprint,
        nonce_claim=nonce_claim,
        url=url,
        skew=skew,
    )
    if refusal is not None:
        return refusal

    client_ip = get_client_ip(request)
    try:
        record = await store.rekey_session(
            session_id=session_id,
            old_thumbprint=old_thumbprint,
            new_public_key_jwk=new_jwk,
            key_protection=key_protection,
        )
        token, ttl = await store.issue_token(
            session_id, expected_thumbprint=record["key_thumbprint"]
        )
    except store.PairingRefused as exc:
        return _rekey_refusal(str(exc))
    nonce = await store.new_nonce(session_id)
    await store.touch_session(session_id, client_ip)
    await audit_logger.log_security_event(
        event_type="browser_rekeyed",
        username=str(record.get("username") or ""),
        ip_address=client_ip,
        details={
            "session_id": session_id,
            "old_key_thumbprint": old_thumbprint,
            "key_thumbprint": record.get("key_thumbprint"),
            "key_protection": record.get("key_protection"),
        },
        severity="low",
    )
    return _tunnel_token_response(token, ttl, nonce)


@browser_router.post(
    "/vault/unlock",
    summary="The person's vault key, after they proved themselves again",
    responses={
        400: {"description": "The code is not valid or belongs to someone else."},
        401: {"description": "Proof refused; ``use_dpop_nonce`` carries a nonce."},
        403: {
            "description": "``vault_passkey_required``: a guardian's code for someone without a policy role; only their passkey opens the vault."
        },
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {
            "description": "Vault key, the next nonce and an optional first-passkey setup link."
        }
        | {"model": VaultKeyResponse},
    },
)
async def unlock_vault(request: Request, payload: dict = Body(...)) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _ceremony_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    skew = store.dpop_skew_seconds()
    try:
        proof = verify_proof(
            dpop_header(request),
            method="POST",
            url=str(request.url),
            skew_seconds=skew,
        )
    except DPoPError as exc:
        return _json_error(
            401, "invalid_dpop_proof", f"DPoP proof refused ({exc.code})."
        )
    session = await store.session_by_thumbprint(proof["thumbprint"])
    if session is None or session.get("revoked"):
        return _json_error(401, "unknown_key", "This browser is not paired.")
    session_id = str(session["session_id"])
    if not await store.nonce_matches(session_id, proof["claims"].get("nonce")):
        nonce = await store.new_nonce(session_id)
        return _json_error(
            401,
            "use_dpop_nonce",
            "Retry with the DPoP-Nonce header value.",
            **{"DPoP-Nonce": nonce},
        )
    if not await store.consume_jti(str(proof["claims"]["jti"]), ttl=2 * skew + 60):
        return _json_error(401, "invalid_dpop_proof", "DPoP proof replayed.")

    client_ip = get_client_ip(request)
    enrol_code = payload.get("enrol_code")
    try:
        key = await store.unlock_vault(
            session=session,
            code=str(payload.get("code") or ""),
            code_verifier=str(payload.get("code_verifier") or ""),
            enrol_code=str(enrol_code) if enrol_code else None,
        )
    except store.PairingRefused as exc:
        await audit_logger.log_security_event(
            event_type="browser_vault_unlock_refused",
            username=str(session.get("username") or ""),
            ip_address=client_ip,
            details={"session_id": session_id, "reason": str(exc)},
            severity="medium" if str(exc) == "other_person" else "low",
        )
        if str(exc) == "vault_passkey_required":
            return _json_error(
                403,
                "vault_passkey_required",
                "Only this person's own passkey opens their saved data.",
            )
        return _json_error(
            400, "unlock_refused", "This sign-in cannot open this profile."
        )
    nonce = await store.new_nonce(session_id)
    await store.touch_session(session_id, client_ip)
    await audit_logger.log_security_event(
        event_type="browser_vault_unlocked",
        username=str(session.get("username") or ""),
        ip_address=client_ip,
        details={
            "session_id": session_id,
            "method": "guardian_code" if enrol_code else "passkey",
        },
        severity="low",
    )
    return JSONResponse(
        content={
            "success": True,
            "vault_key": key,
            **await _guardian_passkey_setup(payload, session, client_ip),
        },
        headers={"DPoP-Nonce": nonce, "Cache-Control": "no-store"},
    )


@browser_router.post(
    "/cert",
    summary="Issue or renew the household client certificate (DPoP + CSR)",
    responses={
        400: {"description": "CSR refused (not the paired key, bad shape)."},
        401: {"description": "Proof refused; ``use_dpop_nonce`` carries a nonce."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {"description": "Certificate, CA chain, serial, expiry."}
        | {"model": BrowserCertificateResponse},
    },
)
async def issue_browser_certificate(
    request: Request, payload: dict = Body(...)
) -> JSONResponse:
    from .certs import CertificateRefused, issue_certificate

    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "token", _token_limit()):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    skew = store.dpop_skew_seconds()
    try:
        proof = verify_proof(
            dpop_header(request),
            method="POST",
            url=str(request.url),
            skew_seconds=skew,
        )
    except DPoPError as exc:
        return _json_error(
            401, "invalid_dpop_proof", f"DPoP proof refused ({exc.code})."
        )
    session = await store.session_by_thumbprint(proof["thumbprint"])
    if session is None or session.get("revoked"):
        return _json_error(401, "unknown_key", "This browser is not paired.")
    session_id = str(session["session_id"])
    if not await store.nonce_matches(session_id, proof["claims"].get("nonce")):
        nonce = await store.new_nonce(session_id)
        return _json_error(
            401,
            "use_dpop_nonce",
            "Retry with the DPoP-Nonce header value.",
            **{"DPoP-Nonce": nonce},
        )
    if not await store.consume_jti(str(proof["claims"]["jti"]), ttl=2 * skew + 60):
        return _json_error(401, "invalid_dpop_proof", "DPoP proof replayed.")
    try:
        certificate = await issue_certificate(session, str(payload.get("csr") or ""))
    except CertificateRefused as exc:
        return _json_error(400, exc.code, "The certificate request was refused.")
    nonce = await store.new_nonce(session_id)
    await store.touch_session(session_id, get_client_ip(request))
    return JSONResponse(
        content={"success": True, **certificate}, headers={"DPoP-Nonce": nonce}
    )


async def _policy_principal(request: Request) -> str:
    resolved = getattr(request.state, "browser_tunnel", None)
    auth = request.headers.get("Authorization", "")
    if resolved is None and auth.lower().startswith("bearer "):
        try:
            resolved = await store.verify_tunnel_token(
                auth[7:].strip(), get_client_ip(request)
            )
        except store.TokenAddressMismatch as exc:
            from fastapi import HTTPException

            raise HTTPException(
                status_code=401,
                detail={"success": False, "error": "token_ip_mismatch"},
            ) from exc
    if resolved:
        request.state.browser_session_id = resolved["session_id"]
        return resolved["username"]
    overrides = getattr(request.app, "dependency_overrides", None) or {}
    resolver = overrides.get(
        get_current_user_from_request, get_current_user_from_request
    )
    user = resolver(request) if _takes_arguments(resolver) else resolver()
    if inspect.isawaitable(user):
        user = await user
    return str(user.username)


def _takes_arguments(fn: Any) -> bool:
    try:
        return bool(inspect.signature(fn).parameters)
    except (TypeError, ValueError):
        return True


async def _notification_session(request: Request) -> dict:
    from fastapi import HTTPException

    principal = getattr(request.state, "browser_tunnel", None)
    if not isinstance(principal, dict) or not principal.get("session_id"):
        auth = request.headers.get("Authorization", "")
        if not auth.lower().startswith("bearer "):
            raise HTTPException(401, detail="paired_browser_required")
        try:
            principal = await store.verify_tunnel_token(
                auth[7:].strip(), get_client_ip(request)
            )
        except store.TokenAddressMismatch as exc:
            raise HTTPException(401, detail="token_ip_mismatch") from exc
    record = await store.get_session(principal["session_id"]) if principal else None
    if not record or record.get("revoked"):
        raise HTTPException(401, detail="paired_browser_required")
    return record


@browser_router.get(
    "/passkey-status",
    response_model=BrowserPasskeyStatusResponse,
    responses={401: {"description": "A live paired-browser credential is required."}},
)
async def browser_passkey_status(
    response: Response, session: dict = Depends(_notification_session)
) -> BrowserPasskeyStatusResponse:
    from ..auth.services.member_enrolment import has_active_passkey

    response.headers["Cache-Control"] = "no-store"
    return {"registered": await has_active_passkey(session["username"])}


@browser_router.get(
    "/notifications",
    responses={200: {"model": BrowserNotificationsResponse}},
)
async def native_notifications(
    request: Request, response: Response, session: dict = Depends(_notification_session)
):
    from api.core.database import db

    from .notifications import PAGE_SIZE, pending, touch_device

    await touch_device(db, session["session_id"])
    response.headers["Cache-Control"] = "no-store"
    return {"notifications": (await pending(db, session))[:PAGE_SIZE]}


@browser_router.get(
    "/turn",
    responses={200: {"model": TurnCredentialsResponse}},
)
async def browser_turn_credentials(
    response: Response, session: dict = Depends(_notification_session)
):
    from fastapi import HTTPException

    from .turn import issue_credentials, turn_enabled

    if not turn_enabled():
        raise HTTPException(404, detail="turn_disabled")
    response.headers["Cache-Control"] = "no-store"
    return await issue_credentials(str(session["session_id"]))


@browser_router.post(
    "/notifications/ack",
    responses={200: {"model": BrowserNotificationAck}},
)
async def ack_native_notifications(
    request: Request,
    payload: dict = Body(...),
    session: dict = Depends(_notification_session),
):
    from fastapi import HTTPException

    from api.core.database import db

    from .notifications import PAGE_SIZE, acknowledge

    ids = payload.get("ids")
    if (
        not isinstance(ids, list)
        or len(ids) > PAGE_SIZE
        or any(not isinstance(i, str) or len(i) > 64 for i in ids)
    ):
        raise HTTPException(422, detail="invalid_notification_ids")
    return {"acknowledged": await acknowledge(db, session, ids)}


@browser_router.get(
    "/policy",
    summary="The caller's GADNET Browser policy snapshot",
    responses={
        304: {"description": "Unchanged since the given ETag."},
        200: {"model": BrowserPolicyResponse},
    },
    status_code=status.HTTP_200_OK,
)
async def my_browser_policy(
    request: Request, username: str = Depends(_policy_principal)
) -> Response:
    entry = await cached_policy_snapshot(username, get_client_ip(request))
    if entry is None:
        raise HTTPNotFoundError(detail=_("User not found"))
    etag = f'"{entry.version}"'
    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag}
        )
    return Response(
        content=entry.body(),
        media_type="application/json",
        headers={"ETag": etag, "Cache-Control": "private, no-cache"},
    )


@browser_router.get(
    "/filters/index",
    summary="Content-filter lists the router holds for the ad / cookie blocker",
    responses={
        304: {"description": "Unchanged since the given ETag."},
        200: {"model": BrowserFilterIndexResponse},
    },
    status_code=status.HTTP_200_OK,
)
async def browser_filter_index(
    request: Request, username: str = Depends(_policy_principal)
) -> Response:
    import asyncio

    from .filter_lists import configured_list_ids, public_index

    index = await asyncio.to_thread(public_index, await configured_list_ids())
    etag = f'"{index["version"]}"'
    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag}
        )
    return JSONResponse(
        content=index, headers={"ETag": etag, "Cache-Control": "private, no-cache"}
    )


@browser_router.get(
    "/filters/{list_id}.txt",
    summary="One content-filter list (Adblock Plus / uBlock Origin syntax)",
    responses={
        304: {"description": "Unchanged since the given ETag."},
        404: {"description": "Not configured, or not downloaded yet."},
        200: media_response("Filter rules, one per line.", text=("text/plain",)),
    },
    status_code=status.HTTP_200_OK,
    response_class=Response,
)
async def browser_filter_list(
    request: Request,
    list_id: str = Path(..., pattern=r"^[a-z0-9][a-z0-9-]{1,40}$"),
    username: str = Depends(_policy_principal),
) -> Response:
    import asyncio

    from .filter_lists import configured_list_ids, list_path, read_index

    if list_id not in await configured_list_ids():
        raise HTTPNotFoundError(detail=_("Filter list not found"))
    meta = (await asyncio.to_thread(read_index)).get(list_id) or {}
    path = list_path(list_id)
    if not meta.get("sha256") or not path.is_file():
        raise HTTPNotFoundError(detail=_("Filter list not found"))
    etag = f'"{meta["sha256"]}"'
    if request.headers.get("if-none-match") == etag:
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag}
        )
    body = await asyncio.to_thread(path.read_bytes)
    return Response(
        content=body,
        media_type="text/plain; charset=utf-8",
        headers={"ETag": etag, "Cache-Control": "private, no-cache"},
    )


@browser_router.get(
    "/events",
    summary="Policy push stream for a paired GADNET Browser (SSE)",
    responses={
        401: {"description": "No paired-browser credential."},
        503: {"description": "Too many open streams."},
        200: media_response("Browser policy events.", text=("text/event-stream",)),
    },
    status_code=status.HTTP_200_OK,
    response_class=Response,
)
async def my_policy_events(
    request: Request, username: str = Depends(_policy_principal)
) -> Response:
    from fastapi.responses import StreamingResponse

    from . import events

    session_id = getattr(request.state, "browser_session_id", None)
    if not session_id:
        return _json_error(
            401, "browser_credential_required", "A paired GADNET Browser is required."
        )
    ip = get_client_ip(request)
    stream = await events.register_stream(username, str(session_id), ip)
    if stream is None:
        return _json_error(503, "too_many_streams", "Too many open policy streams.")

    auth = request.headers.get("Authorization", "")
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else None

    async def still_authorised() -> bool:
        record = await store.get_session(session_id)
        if record is None or record.get("revoked"):
            return False
        if token is not None:
            try:
                return await store.verify_tunnel_token(token, ip) is not None
            except store.TokenAddressMismatch:
                return False
        return await _certificate_still_valid(request)

    async def on_check() -> None:
        await store.touch_session(session_id, ip)

    return StreamingResponse(
        events.policy_event_stream(
            stream,
            is_disconnected=request.is_disconnected,
            still_authorised=still_authorised,
            on_check=on_check,
        ),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _paired_browser_or_401(request: Request) -> str | None:
    return getattr(request.state, "browser_session_id", None)


@browser_router.get(
    "/unlock-requests",
    summary="The paired browser's person: their own unlock requests",
    responses={
        401: {"description": "No paired-browser credential."},
        200: {"model": BrowserUnlockRequestsResponse},
    },
    status_code=status.HTTP_200_OK,
)
async def browser_unlock_requests(
    request: Request, username: str = Depends(_policy_principal)
) -> Response:
    from ..auth import guardian

    if not _paired_browser_or_401(request):
        return _json_error(
            401, "browser_credential_required", "A paired GADNET Browser is required."
        )
    reqs = await guardian.list_requests(username=username)
    return JSONResponse(
        content={"success": True, "requests": [guardian.request_view(r) for r in reqs]}
    )


@browser_router.post(
    "/unlock-requests",
    summary="Ask the guardian to unblock a site from the block page",
    responses={
        401: {"description": "No paired-browser credential."},
        422: {"description": "Not a valid site name."},
        429: {"description": "Too many requests this hour."},
        201: {"model": BrowserUnlockRequestResponse},
    },
    status_code=201,
)
async def browser_request_unlock(
    request: Request,
    payload: dict = Body(...),
    username: str = Depends(_policy_principal),
) -> Response:
    session_id = _paired_browser_or_401(request)
    if not session_id:
        return _json_error(
            401, "browser_credential_required", "A paired GADNET Browser is required."
        )
    return await submit_browser_unlock(
        username, session_id, payload, source_ip=get_client_ip(request)
    )


async def submit_browser_unlock(
    username: str,
    session_id: str,
    payload: dict,
    *,
    source_ip: str | None = None,
    remote: bool = False,
) -> Response:
    from ..auth import guardian

    try:
        req, created = await guardian.create_request(
            username,
            str(payload.get("domain") or ""),
            str(payload.get("reason") or ""),
            source_ip,
            str(payload.get("target_type") or "domain"),
            str(payload.get("target") or "") or None,
        )
    except guardian.GuardianError as exc:
        code = 429 if exc.code == "rate_limited" else 422
        return _json_error(code, exc.code, str(exc))
    if created:
        await guardian.notify_guardians(req)
        await audit_logger.log_security_event(
            event_type="guardian_unlock_requested",
            username=username,
            details={
                "request_id": req.request_id,
                "domain": req.domain,
                "target_type": req.target_type,
                "target": req.target,
                "via": "gadnet_browser_remote" if remote else "gadnet_browser",
                "session_id": session_id,
            },
            severity="low",
        )
    return JSONResponse(
        status_code=201,
        content={
            "success": True,
            "created": created,
            "request": (
                guardian.member_request_view if remote else guardian.request_view
            )(req),
        },
    )


def _usage_limit() -> tuple[int, int]:
    return _rate("BROWSER_RATE_USAGE", (10, 300))


_USAGE_MAX_ITEMS = 200
_USAGE_MAX_COUNT = 1000


@browser_router.post(
    "/usage",
    summary="The paired browser reports AI requests it refused itself",
    responses={
        401: {"description": "No paired-browser credential."},
        422: {"description": "Not a usage report."},
        429: {"description": "Too many reports."},
        200: {"model": BrowserUsageResponse},
    },
    status_code=status.HTTP_200_OK,
)
async def browser_usage_report(
    request: Request,
    payload: dict = Body(...),
    username: str = Depends(_policy_principal),
) -> Response:
    from ..network.ai_access.usage import browser_usage_recorder
    from . import block_stats

    if not _paired_browser_or_401(request):
        return _json_error(
            401, "browser_credential_required", "A paired GADNET Browser is required."
        )
    if await _limited(request, "usage", _usage_limit()):
        return _json_error(429, "rate_limited", "Too many usage reports.")
    items = payload.get("items")
    if not isinstance(items, list) or len(items) > _USAGE_MAX_ITEMS:
        return _json_error(
            422,
            "invalid_report",
            f"items must be a list of at most {_USAGE_MAX_ITEMS}.",
        )
    ip = get_client_ip(request)
    counted = 0
    entry_blocks: list[tuple[str, int]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if "kind" in item:
            cleaned = block_stats.clean_item(item)
            if cleaned:
                entry_blocks.append(cleaned)
            continue
        try:
            n = int(item.get("n", 1))
        except (TypeError, ValueError):
            continue
        n = max(0, min(n, _USAGE_MAX_COUNT))
        host = item.get("host")
        service = item.get("service")
        if browser_usage_recorder.record(
            ip,
            str(host)[:253] if isinstance(host, str) else None,
            blocked=bool(item.get("blocked", True)),
            service_id=str(service)[:48] if isinstance(service, str) else None,
            count=n,
        ):
            counted += 1
    if counted:
        await browser_usage_recorder.flush()
    if entry_blocks:
        try:
            from .policy import listed_entry_keys

            entry_blocks = block_stats.only_listed(
                entry_blocks, await listed_entry_keys(username)
            )
            counted += await block_stats.record(username, entry_blocks)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("block stats not recorded for %s: %s", username, exc)
    return JSONResponse(content={"success": True, "counted": counted})


def _call_state_limit() -> tuple[int, int]:
    return _rate("BROWSER_RATE_CALL_STATE", (40, 300))


@browser_router.post(
    "/call-state",
    summary="The paired browser reports whether its phone is in a call",
    responses={
        401: {"description": "No paired-browser credential."},
        404: {"description": "Call protection is switched off on this router."},
        422: {"description": "Not a call-state report."},
        429: {"description": "Too many reports."},
        200: {"model": BrowserCallStateResponse},
    },
    status_code=status.HTTP_200_OK,
)
async def browser_call_state(
    request: Request,
    payload: dict = Body(...),
    username: str = Depends(_policy_principal),
) -> Response:
    from . import call_state

    session_id = _paired_browser_or_401(request)
    if not session_id:
        return _json_error(
            401, "browser_credential_required", "A paired GADNET Browser is required."
        )
    if not call_state.enabled():
        return _json_error(
            404, "call_protection_disabled", "Call protection is switched off."
        )
    if await _limited(request, "call_state", _call_state_limit()):
        return _json_error(429, "rate_limited", "Too many call-state reports.")
    report = call_state.parse_report(payload)
    if report is None:
        return _json_error(422, "invalid_report", "Not a call-state report.")
    await call_state.ingest(username, session_id, report)
    return JSONResponse(content=call_state.answer())


async def _certificate_still_valid(request: Request) -> bool:
    serial = getattr(request.state, "browser_cert_serial", None)
    thumbprint = getattr(request.state, "browser_cert_thumbprint", None)
    if not serial or not thumbprint:
        return False
    from .certs import session_for_serial

    return await session_for_serial(serial, expected_thumbprint=thumbprint) is not None


@browser_router.get(
    "/sessions",
    summary="The caller's paired GADNET Browsers",
    status_code=status.HTTP_200_OK,
)
async def my_browser_sessions(
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    return {
        "success": True,
        "sessions": await store.list_sessions(current_user.username),
    }


@browser_router.delete(
    "/sessions/{session_id}",
    summary="Unpair one of the caller's own GADNET Browsers",
    status_code=status.HTTP_200_OK,
    responses={404: {"description": "No such paired browser of yours."}},
)
async def revoke_my_browser_session(
    session_id: str = Path(..., pattern=_SESSION_ID_RE),
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    if not await store.revoke_session(
        session_id, username=current_user.username, reason="unpaired by the member"
    ):
        raise HTTPNotFoundError(detail=_("No such paired browser"))
    await audit_logger.log_security_event(
        event_type="browser_unpaired",
        username=current_user.username,
        details={"session_id": session_id, "by": "member"},
        severity="low",
    )
    return {"success": True}


@browser_admin_router.get(
    "/users/{username}/browsers",
    responses=ADMIN_RESPONSES,
    summary="A user's paired GADNET Browsers",
    status_code=status.HTTP_200_OK,
)
async def user_browsers(
    username: str = Path(..., pattern=_USERNAME_RE),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from . import call_state

    sessions = await store.list_sessions(username)
    status_by_session = {
        row["session_id"]: row for row in await call_state.protection_status(username)
    }
    from .posture import status as posture_status

    for session in sessions:
        session["posture"] = await posture_status(str(session.get("session_id")))
        row = status_by_session.get(str(session.get("session_id")))
        session["call_protection"] = (
            {
                "status": row["status"],
                "last_report_seconds": row["last_report_seconds"],
            }
            if row
            else None
        )
    return {"success": True, "sessions": sessions}


class BrowserProfileCodeInput(BaseModel):

    code: str


@browser_admin_router.put(
    "/users/{username}/browser-profile-code",
    responses=ADMIN_RESPONSES,
    summary="Set a private GADNET browser code, independent of Windows Hello",
)
async def set_browser_profile_code(
    username: str = Path(..., pattern=_USERNAME_RE),
    payload: BrowserProfileCodeInput = Body(...),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from .profile_code import set_code

    db = store.db
    row = await db.get_user_by_username(username)
    if not row or not row.get("is_active", True):
        raise HTTPException(status_code=404, detail="Unknown or inactive user")
    try:
        await set_code(db, username, payload.code, must_change=True)
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail="The code must contain 8 to 12 digits"
        ) from exc
    await audit_logger.log_security_event(
        event_type="browser_profile_code_changed",
        username=username,
        details={"by": current_user.username},
        severity="medium",
    )
    return {"success": True}


@browser_admin_router.delete(
    "/users/{username}/browser-profile-code",
    responses=ADMIN_RESPONSES,
    summary="Remove a person's private GADNET browser code",
)
async def clear_browser_profile_code(
    username: str = Path(..., pattern=_USERNAME_RE),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from .profile_code import clear_code

    removed = await clear_code(store.db, username)
    await audit_logger.log_security_event(
        event_type="browser_profile_code_cleared",
        username=username,
        details={"by": current_user.username, "existed": removed},
        severity="medium",
    )
    return {"success": True, "removed": removed}


class BrowserDevtoolsInput(BaseModel):
    enabled: bool


@browser_admin_router.get(
    "/users/{username}/browser-devtools",
    responses=ADMIN_RESPONSES,
    summary="Whether a person's GADNET Browsers may open developer tools",
)
async def get_browser_devtools(
    username: str = Path(..., pattern=_USERNAME_RE),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from .devtools import enabled

    return {"success": True, "enabled": await enabled(username)}


@browser_admin_router.put(
    "/users/{username}/browser-devtools",
    responses=ADMIN_RESPONSES,
    summary="Allow or forbid developer tools in a person's GADNET Browsers",
)
async def set_browser_devtools(
    username: str = Path(..., pattern=_USERNAME_RE),
    payload: BrowserDevtoolsInput = Body(...),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from .devtools import set_enabled
    from .events import notify_browser_policy_dirty

    row = await store.db.get_user_by_username(username)
    if not row:
        raise HTTPNotFoundError(detail=_("User not found"))
    await set_enabled(username, payload.enabled)
    notify_browser_policy_dirty([username], reason="devtools")
    await audit_logger.log_security_event(
        event_type="browser_devtools_changed",
        username=username,
        details={"by": current_user.username, "enabled": payload.enabled},
        severity="medium" if payload.enabled else "low",
    )
    return {"success": True, "enabled": payload.enabled}


@browser_admin_router.delete(
    "/users/{username}/browsers",
    responses=ADMIN_RESPONSES,
    summary="Unpair every GADNET Browser of a user",
    status_code=status.HTTP_200_OK,
)
async def revoke_user_browsers(
    username: str = Path(..., pattern=_USERNAME_RE),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    count = await store.revoke_all_for_user(username, reason="revoked by admin")
    await audit_logger.log_security_event(
        event_type="browser_unpaired",
        username=username,
        details={"count": count, "by": current_user.username},
        severity="low",
    )
    return {"success": True, "revoked": count}


@browser_admin_router.post(
    "/users/{username}/browser-code",
    responses=ADMIN_RESPONSES,
    summary="Issue a one-time GADNET Browser pairing code for a user",
    status_code=status.HTTP_200_OK,
)
async def issue_browser_pairing_code(
    username: str = Path(..., pattern=_USERNAME_RE),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from datetime import UTC, datetime, timedelta

    from ..core.database import db

    row = await db.get_user_by_username(username)
    if not row:
        raise HTTPNotFoundError(detail=_("User not found"))
    if not row.get("is_active", True):
        from ..core.exceptions import HTTPConflictError

        raise HTTPConflictError(detail=_("A disabled account cannot pair a browser."))
    code, ttl = await store.issue_enrol_code(
        username=username, user_uuid=str(row.get("uuid") or username)
    )
    await audit_logger.log_security_event(
        event_type="browser_pairing_code_issued",
        username=username,
        details={"by": current_user.username, "ttl_seconds": ttl},
        severity="low",
    )
    return {
        "success": True,
        "username": username,
        "code": code,
        "expires_at": (datetime.now(UTC) + timedelta(seconds=ttl)).isoformat(),
        "vault_opens_with_code": store.household_managed(row),
    }


@browser_admin_router.delete(
    "/users/{username}/browsers/{session_id}",
    responses=ADMIN_RESPONSES,
    summary="Unpair one GADNET Browser of a user",
    status_code=status.HTTP_200_OK,
)
async def revoke_user_browser(
    username: str = Path(..., pattern=_USERNAME_RE),
    session_id: str = Path(..., pattern=_SESSION_ID_RE),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    if not await store.revoke_session(
        session_id,
        username=username,
        reason=f"revoked by admin {current_user.username}",
    ):
        raise HTTPNotFoundError(detail=_("No such paired browser"))
    await audit_logger.log_security_event(
        event_type="browser_unpaired",
        username=username,
        details={"session_id": session_id, "by": current_user.username},
        severity="low",
    )
    return {"success": True}


@browser_admin_router.get(
    "/browser/policy/{username}",
    responses=ADMIN_RESPONSES | {200: {"model": BrowserPolicyResponse}},
    summary="Preview a user's GADNET Browser policy snapshot",
    status_code=status.HTTP_200_OK,
)
async def preview_browser_policy(
    request: Request,
    username: str = Path(..., pattern=_USERNAME_RE),
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    snapshot = await effective_policy_for_user(username)
    if snapshot is None:
        raise HTTPNotFoundError(detail=_("User not found"))
    snapshot["poll_seconds"] = store.policy_poll_seconds()
    return _snapshot_response(request, snapshot)


@browser_admin_router.get(
    "/browser/blocks/{username}",
    responses=ADMIN_RESPONSES,
    summary="What a user's GADNET Browser blocked from their lists, per day",
    status_code=status.HTTP_200_OK,
)
async def browser_block_stats(
    username: str = Path(..., pattern=_USERNAME_RE),
    days: int | None = Query(default=None, ge=1, le=90),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from . import block_stats

    return {
        "success": True,
        "days": block_stats.retention_days(),
        "entries": await block_stats.summary(username, days),
    }


@browser_internal_router.post(
    "/verify",
    summary="Resolve a tunnel token for the CONNECT gateway (loopback only)",
    status_code=status.HTTP_200_OK,
    responses={
        403: {"description": "Not a loopback caller."},
        200: {"model": GatewayTokenResponse},
    },
)
async def verify_for_gateway(
    request: Request, payload: dict = Body(...)
) -> JSONResponse:
    client_host = request.client.host if request.client else None
    if client_host not in ("127.0.0.1", "::1"):
        return _json_error(403, "not_localhost", "not localhost")
    try:
        resolved = await store.verify_tunnel_token(
            str(payload.get("token") or ""), str(payload.get("ip") or "") or None
        )
    except store.TokenAddressMismatch:
        return JSONResponse(content={"ok": False, "error": "token_ip_mismatch"})
    if not resolved:
        return JSONResponse(content={"ok": False})
    return JSONResponse(content={"ok": True, **resolved})


__all__ = ["browser_admin_router", "browser_internal_router", "browser_router"]


async def _posture_session(
    request: Request, *, expected_body_hash: str | None = None
) -> dict[str, Any] | JSONResponse:
    from .remote_routes import key_identity

    try:
        return await key_identity(request, expected_body_hash=expected_body_hash)
    except HTTPException as exc:
        if exc.status_code != 401 or exc.detail != "use_dpop_nonce":
            raise
        return JSONResponse(
            {"detail": exc.detail, "error": exc.detail},
            status_code=exc.status_code,
            headers={**(exc.headers or {}), "Cache-Control": "no-store"},
        )


@browser_router.post(
    "/posture",
    summary="Report native browser device security state",
    responses={200: {"model": PostureReportResponse}},
)
async def browser_posture(request: Request, payload: dict = Body(...)) -> JSONResponse:
    import hashlib

    from pydantic import ValidationError

    from .posture import PostureReport, record, required_for

    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "posture", (6, 60)):
        return _json_error(429, "rate_limited", "Too many reports.")
    raw = await request.body()
    if len(raw) > 4096:
        return _json_error(413, "report_too_large", "Report too large.")
    session = await _posture_session(
        request, expected_body_hash=hashlib.sha256(raw).hexdigest()
    )
    if isinstance(session, JSONResponse):
        return session
    required = await required_for(session, ip=get_client_ip(request))
    if required is None:
        return _json_error(
            403,
            "device_identity_unavailable",
            "Identify this device on the home network first.",
        )
    if required is False:
        return JSONResponse(
            {"success": True, "status": "disabled"},
            headers={"Cache-Control": "no-store"},
        )
    try:
        report = PostureReport.model_validate(payload)
    except ValidationError:
        return _json_error(422, "invalid_posture_report", "Invalid report.")
    result = await record(session, report, ip=get_client_ip(request))
    return JSONResponse(
        {"success": True, **result}, headers={"Cache-Control": "no-store"}
    )


@browser_router.get(
    "/posture",
    summary="Get this paired browser's security requirements",
    responses={200: {"model": PostureSettingsResponse}},
)
async def browser_posture_settings(request: Request) -> JSONResponse:
    from .posture import policy, required_for

    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "posture-settings", (30, 60)):
        return _json_error(429, "rate_limited", "Too many requests.")
    session = await _posture_session(request)
    if isinstance(session, JSONResponse):
        return session
    required = await required_for(session, ip=get_client_ip(request))
    return JSONResponse(
        {
            "required": required is True,
            "device_identification_required": required is None,
            "requirements": policy(),
        },
        headers={"Cache-Control": "no-store"},
    )


class PostureRequirementInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    required: StrictBool


async def _posture_selection_target(scope: str, target: str) -> str:
    from .posture import posture_device_selector

    if scope == "user":
        row = await store.db.get_user_by_username(target)
        if not row:
            raise HTTPException(404, "user_unavailable")
        return str(row.get("uuid") or target)
    if scope == "device":
        mac = posture_device_selector(target)
        if mac is None:
            raise HTTPException(422, "invalid_device")
        return mac
    raise HTTPException(422, "invalid_scope")


@browser_admin_router.get(
    "/browser/posture/requirements/{scope}/{target}", responses=ADMIN_RESPONSES
)
async def get_posture_requirement(
    scope: Literal["user", "device"], target: str
) -> dict:
    from .posture import policy, selection

    value = await _posture_selection_target(scope, target)
    selected = await selection()
    values = selected.users if scope == "user" else selected.devices
    return {"required": value in values, "requirements": policy()}


@browser_admin_router.put(
    "/browser/posture/requirements/{scope}/{target}", responses=ADMIN_RESPONSES
)
async def set_posture_requirement(
    scope: Literal["user", "device"],
    target: str,
    payload: PostureRequirementInput,
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict:
    from .posture import select_target

    value = await _posture_selection_target(scope, target)
    await select_target(scope, value, payload.required)
    await audit_logger.log_security_event(
        event_type="browser_posture_requirement_changed",
        username=current_user.username,
        details={"scope": scope, "target": value, "required": payload.required},
        severity="medium",
    )
    return {"success": True, "required": payload.required}
