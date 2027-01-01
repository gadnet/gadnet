#!/usr/bin/env python3

import base64
import ipaddress
import secrets
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.background import BackgroundTask

from api.i18n import _
from api.infrastructure.logging.audit_logger import audit_logger

from ...auth.services import pin_validator
from ...core.config import get_config
from ...core.database import db
from ...core.exceptions import AuthenticationError, AuthorizationError, NetworkError
from ...infrastructure.error_handling.error_responses import APIResponseHelper
from ...infrastructure.errors import PUBLIC_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ._helpers import (
    build_admin_migration_descriptor,
    create_2fa_complete_response,
    handle_vlan_transition,
    set_auth_cookie,
)
from ._helpers.token_utils import verified_certificate_account
from .schemas import (
    AssertionOptionsRequest,
    CertificatePasskeyVerifyRequest,
    CertificatePinVerifyRequest,
    ExportClientErrorRequest,
    InstallationChallengeRequest,
    VerifyInstallationRequest,
)

if TYPE_CHECKING:
    from ...auth.models import User

_templates_dir = Path(__file__).parent.parent.parent / "templates"
_templates = Jinja2Templates(directory=str(_templates_dir))
from api.i18n import register_asset_version as _register_asset_version
from api.i18n import register_jinja_globals as _register_jinja_globals

from ...network.utilities import get_client_ip

_audit_silent_logger = get_module_logger(__name__)

_PIN_RATE_LIMITER: Any = None


def _certificate_account_denial(
    error: AuthenticationError | AuthorizationError,
) -> JSONResponse:
    if isinstance(error, AuthorizationError):
        return APIResponseHelper.forbidden(_("Access denied"))
    return APIResponseHelper.unauthorized(_("Authentication required"))


async def _refuse_pin_pending_keystore(
    pending: dict[str, Any], username: str, client_ip: str, identifier: str
) -> JSONResponse:
    from .core_routes import mint_certificate_resume

    get_module_logger(__name__).warning(
        f"FLOW[CERT-PIN]: PIN correct for {username} from {client_ip} but the "
        f"certificate {str(pending.get('serial', ''))[:16]}... was never presented "
        "to the setup probe — no session, resuming the certificate step"
    )
    try:
        await audit_logger.log_security_event(
            event_type="certificate_pin_refused_keystore_pending",
            username=username,
            ip_address=client_ip,
            details={
                "certificate_serial": pending.get("serial"),
                "identifier": identifier[:64],
            },
            severity="medium",
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "certificate_pin_refused_keystore_pending audit emit failed",
            exc_info=_audit_exc,
        )
    resume_url = None
    if pending.get("serial") and not pending.get("lookup_failed"):
        try:
            resume_url = await mint_certificate_resume(pending, client_ip)
        except Exception as resume_err:
            get_module_logger(__name__).error(
                f"FLOW[CERT-PIN]: could not mint a resume link: {resume_err}"
            )
    return JSONResponse(
        status_code=409,
        content={
            "success": False,
            "error": "certificate_not_installed",
            "message": (
                _(
                    "This administrator's certificate was never installed on a "
                    "device, so the PIN alone cannot sign in. Finish installing "
                    "the certificate first."
                )
            ),
            "resume_url": resume_url,
        },
    )


async def _serial_for_identifier(identifier: str) -> str:
    try:
        if "-" in identifier and len(identifier) == 36:
            record = await db.get(f"cert_pin:device:{identifier}")
            if record and record.get("certificate_serial"):
                return str(record["certificate_serial"])
    except Exception as e:
        get_module_logger(__name__).debug(
            f"FLOW[CERT-PIN]: serial lookup for {identifier[:16]}... failed: {e}"
        )
    return identifier


async def _peer_cert_gate(
    request: Request, identifier: str, caller_bound: bool
) -> tuple[bool, str | None]:
    from ...certificates.mtls_mode import mtls_active
    from ...certificates.tls_peer import get_tls_peer_cert_pem, verify_peer_cert_for

    if caller_bound or not mtls_active():
        return False, None

    pem = get_tls_peer_cert_pem(request)
    if not pem:
        return True, "certificate_required"

    expected = await _serial_for_identifier(identifier)
    record = await db.get(f"cert_pin:{expected}")
    username = record.get("username") if record else None
    ok, reason = await verify_peer_cert_for(pem, expected, username)
    if not ok:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-PIN]: presented certificate rejected for "
            f"{identifier[:16]}... from {get_client_ip(request)}: {reason}"
        )
        return True, "certificate_mismatch"
    return True, None


async def _caller_is_bound(client_ip: str) -> bool:
    try:
        from ...certificates.network import cert_ip_binding_manager

        ids = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip)
        return bool(ids and (ids.get("device_uuid") or ids.get("certificate_serial")))
    except Exception as ids_err:
        get_module_logger(__name__).debug(
            f"FLOW[CERT-PIN]: caller binding lookup failed for {client_ip}: {ids_err}"
        )
        return False


def _safe_redirect(redirect: str | None) -> str | None:
    if not redirect:
        return None
    from ...core.redirects import safe_local_path

    if safe_local_path(redirect) is None:
        get_module_logger(__name__).warning(
            f"FLOW[VERIFY-PIN-PAGE]: dropped unsafe redirect target: {redirect!r}"
        )
        return None
    return redirect


def _pin_rate_limiter() -> Any:
    global _PIN_RATE_LIMITER
    if _PIN_RATE_LIMITER is None:
        from ...infrastructure.middleware.rate_limiting.enhanced import (
            get_enhanced_auth_rate_limiter,
        )

        _PIN_RATE_LIMITER = get_enhanced_auth_rate_limiter()
    return _PIN_RATE_LIMITER


_register_jinja_globals(_templates)
_register_asset_version(_templates)

router = APIRouter()

@router.post(
    "/verify-assertion-options",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def get_verify_assertion_options(
    request: Request, body: AssertionOptionsRequest
) -> JSONResponse:
    try:
        from ...auth.models import User
        from ...auth.services.session_validator import session_validator
        from ...auth.webauthn import WebAuthnManager
        from ...auth.webauthn.utils import new_ceremony_binding, set_ceremony_cookie

        client_ip = get_client_ip(request)

        session_result = await session_validator.validate_for_webauthn(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )
        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

        setup_data = await db.get(f"setup_challenge:{body.setup_id}")
        if not setup_data:
            return APIResponseHelper.validation_error("Setup session expired")

        username = setup_data.get("admin_username", "admin")
        user_data = await db.get_user_safe(username)
        if not user_data:
            return APIResponseHelper.validation_error("Admin user not found")

        user = User(**user_data)

        webauthn_manager = WebAuthnManager()
        binding = new_ceremony_binding()
        options = await webauthn_manager.generate_authentication_options(
            user.username, ceremony_binding=binding
        )

        get_module_logger(__name__).info(
            f"Verification assertion options generated for {username} from {client_ip}"
        )

        response = JSONResponse(content=options, headers={"Cache-Control": "no-store"})
        set_ceremony_cookie(response, binding)
        return response

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error generating verification assertion options: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to generate assertion options")


@router.get(
    "/verify-pin",
    response_class=HTMLResponse,
    responses=PUBLIC_RESPONSES,
)
async def verify_pin_page(
    request: Request,
    device_uuid: str | None = None,
    cert_serial: str | None = None,
    redirect: str | None = None,
    reason: str | None = None,
):
    client_ip = get_client_ip(request)
    redirect = _safe_redirect(redirect)

    get_module_logger(__name__).info(
        f"FLOW[VERIFY-PIN-PAGE]: PIN verification page requested from {client_ip}, "
        f"device_uuid={device_uuid[:16] if device_uuid else 'none'}..., redirect={redirect}"
    )

    if not device_uuid and cert_serial:
        device_uuid = cert_serial
    if not device_uuid:
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            identifiers = await cert_ip_binding_manager.get_identifiers_for_ip(
                client_ip
            )
            device_uuid = identifiers.get("device_uuid") or identifiers.get(
                "certificate_serial"
            )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not get device UUID for IP {client_ip}: {e}"
            )

    if not device_uuid:
        get_module_logger(__name__).warning(
            f"FLOW[VERIFY-PIN-PAGE]: No device_uuid for {client_ip}, redirecting to setup"
        )
        redirect_url = "/registration/certificate/setup"
        if redirect:
            redirect_url += f"?redirect={urllib.parse.quote(redirect, safe='/')}"
        return RedirectResponse(url=redirect_url, status_code=303)

    tls_cert_required = False
    if not await _caller_is_bound(client_ip):
        required, gate_error = await _peer_cert_gate(request, device_uuid, False)
        tls_cert_required = required and gate_error is not None
        if tls_cert_required:
            get_module_logger(__name__).info(
                f"FLOW[VERIFY-PIN-PAGE]: {gate_error} for {client_ip} "
                f"(UA: {request.headers.get('user-agent', '')[:80]}) — "
                f"rendering the certificate-required page"
            )

    has_passkey = False
    has_pin = False
    try:
        cert_data = await db.get(f"cert_pin:{device_uuid}")
        if cert_data:
            if cert_data.get("two_fa_method") == "passkey":
                has_passkey = True
                get_module_logger(__name__).info(
                    f"FLOW[VERIFY-PIN-PAGE]: Device {device_uuid[:16]}... has passkey 2FA configured"
                )
            if cert_data.get("pin_hash"):
                has_pin = True
    except Exception as e:
        get_module_logger(__name__).debug(f"Could not check passkey status: {e}")

    if not has_passkey and not has_pin:
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            identifiers = await cert_ip_binding_manager.get_identifiers_for_ip(
                client_ip
            )
            real_device = identifiers.get("device_uuid") if identifiers else None
            if real_device and real_device != device_uuid:
                real_data = await db.get(f"cert_pin:{real_device}")
                if (
                    real_data
                    and real_data.get("two_fa_method") == "passkey"
                    and not real_data.get("pin_hash")
                ):
                    has_passkey = True
                    device_uuid = real_device
                    get_module_logger(__name__).info(
                        f"FLOW[VERIFY-PIN-PAGE]: Resolved real passkey device "
                        f"{real_device[:16]}... for {client_ip} — routing to passkey login"
                    )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"FLOW[VERIFY-PIN-PAGE]: real-device fallback failed: {e}"
            )

    if has_passkey and not has_pin:
        get_module_logger(__name__).info(
            f"FLOW[VERIFY-PIN-PAGE]: Passkey-only device {device_uuid[:16]}..."
            f" — redirecting to /auth/login"
        )
        login_url = "/auth/login?reason=session_expired"
        if redirect:
            login_url += f"&redirect={urllib.parse.quote(redirect, safe='/')}"
        return RedirectResponse(url=login_url, status_code=303)

    csrf_token = secrets.token_urlsafe(32)

    await db.set(
        f"csrf_token:{csrf_token}",
        {
            "token": csrf_token,
            "created_at": datetime.now(UTC).isoformat(),
            "ip": client_ip,
        },
        expire=3600,
    )

    return _templates.TemplateResponse(
        request=request,
        name="verify_pin.html",
        context={
            "request": request,
            "device_uuid": device_uuid,
            "has_passkey": has_passkey,
            "tls_cert_required": tls_cert_required,
            "redirect": redirect or "/admin/",
            "reason": reason,
            "csrf_token": csrf_token,
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "config": {"domain": "GADNET"},
            "version": get_config().pwa.APP_VERSION,
            "debug_mode": get_config().frontend_debug_mode,
        },
    )


async def _ensure_binding_for_caller(
    manager: Any,
    identifier: str,
    client_ip: str,
    username: str | None,
    *,
    user_uuid: str | None = None,
) -> tuple[bool, str, str | None]:
    from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

    async with security_lock(IPS_MUTATION_LOCK_KEY):
        return await _confirm_pin_caller_binding(
            manager, identifier, client_ip, username, user_uuid=user_uuid
        )


async def _confirm_pin_caller_binding(
    manager: Any,
    identifier: str,
    client_ip: str,
    username: str | None,
    *,
    user_uuid: str | None = None,
) -> tuple[bool, str, str | None]:
    binding = await manager.get_owned_binding(
        identifier, username=username, user_uuid=user_uuid
    )
    ids = await manager.get_identifiers_for_ip(client_ip) or {}
    serial = str(binding.certificate_serial) if binding else identifier
    device_uuid = binding.device_uuid if binding else None
    already_here = binding is not None and (
        binding.ip_address == client_ip
        or (bool(device_uuid) and ids.get("device_uuid") == device_uuid)
        or ids.get("certificate_serial") == serial
    )
    if not already_here:
        created = await manager.bind(
            certificate_serial=serial,
            device_uuid=device_uuid,
            ip_address=client_ip,
            zone="admin",
            username=username,
            user_uuid=user_uuid,
            duration_hours=8,
            create_firewall_rule=False,
            resolve_device_uuid=False,
        )
        device_uuid = _confirmed_pin_publication(
            created, serial, device_uuid, client_ip, username, user_uuid
        )
    if (
        await manager.mark_2fa_verified(
            identifier=serial,
            method="pin",
            identifier_type="cert",
            expected_username=username,
            expected_user_uuid=user_uuid,
        )
        is not True
    ):
        raise NetworkError("Certificate second-factor publication was not confirmed")
    if not already_here:
        from ...certificates.network.rebind_cleanup import (
            purge_stale_certificate_artifacts,
        )

        await purge_stale_certificate_artifacts(
            serial, current_ip=client_ip, current_mac=None
        )
    return (not already_here), serial, device_uuid


def _confirmed_pin_publication(
    created: Any,
    serial: str,
    device_uuid: str | None,
    client_ip: str,
    username: str | None,
    user_uuid: str | None,
) -> str | None:
    from ...certificates.network.ip_binding import CertificateIPBinding

    if not isinstance(created, CertificateIPBinding):
        raise NetworkError("Certificate binding publication was not confirmed")
    if (
        created.certificate_serial != serial
        or created.username != username
        or created.zone != "admin"
        or (user_uuid is not None and created.user_uuid != user_uuid)
        or ipaddress.ip_address(created.ip_address) != ipaddress.ip_address(client_ip)
        or created.device_uuid != device_uuid
        or (
            created.expires_at is not None
            and (
                created.expires_at.utcoffset() is None
                or created.expires_at <= datetime.now(UTC)
            )
        )
    ):
        raise NetworkError(
            "Certificate binding publisher returned a different authority"
        )
    return created.device_uuid


def _attach_admin_provisioning(
    response: JSONResponse,
    *,
    device_uuid: str,
    cert_serial: str,
    username: str,
    client_ip: str,
    user_uuid: str | None = None,
) -> None:
    response.background = BackgroundTask(
        _run_admin_provisioning,
        device_uuid=device_uuid,
        cert_serial=cert_serial,
        username=username,
        client_ip=client_ip,
        is_on_setup_ap=False,
        vlan_lookup_key=cert_serial,
        user_uuid=user_uuid,
    )


@router.post(
    "/verify-pin",
    response_model=dict,
    responses={
        **PUBLIC_RESPONSES,
        503: {
            "model": ErrorEnvelope,
            "description": "Binding or second-factor publication unavailable.",
        },
        401: {
            "model": ErrorEnvelope,
            "description": "Account or partial login unavailable.",
        },
        403: {
            "model": ErrorEnvelope,
            "description": "Certificate or admin authority required.",
        },
    },
)
async def verify_certificate_pin(
    request: Request, body: CertificatePinVerifyRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)
        factor = await _verify_certificate_pin_factor(request, body, client_ip)
        if isinstance(factor, JSONResponse):
            return factor
        context = await _certificate_pin_context(body, factor[0], client_ip, factor[1])
        if isinstance(context, JSONResponse):
            return context
        async with verified_certificate_account(
            context.username, require_admin=True
        ) as account:
            from .tls_probe import keystore_pending_for_user

            pending = await keystore_pending_for_user(account.username)
            if pending is not None:
                return await _refuse_pin_pending_keystore(
                    pending, account.username, client_ip, str(body.device_uuid)
                )
            return await _complete_certificate_pin(request, body, context, account)
    except (AuthenticationError, AuthorizationError) as error:
        return _certificate_account_denial(error)
    except Exception as error:
        get_module_logger(__name__).error(
            "Certificate PIN verification failed", exc_info=error
        )
        return APIResponseHelper.internal_error("PIN verification failed")


async def _check_certificate_pin_rate_limit(
    request: Request, client_ip: str
) -> JSONResponse | None:
    limiter = _pin_rate_limiter()
    allowed, limit_details = await limiter.check_auth_rate_limit(
        identifier=client_ip, auth_type="certificate", request_metadata=None
    )
    if not allowed:
        retry_after = int(
            limit_details.get("retry_after") or limit_details.get("delay_seconds") or 60
        )
        get_module_logger(__name__).warning(
            f"FLOW[CERT-PIN]: per-IP throttle hit for {client_ip} "
            f"({limit_details.get('reason', 'rate_limited')})"
        )
        return JSONResponse(
            status_code=429,
            content={
                "success": False,
                "message": _("Too many attempts. Please wait before retrying."),
                "retry_after": retry_after,
            },
            headers={"Retry-After": str(retry_after)},
        )

    return None


async def _verify_certificate_pin_factor(
    request: Request, body: CertificatePinVerifyRequest, client_ip: str
) -> tuple[Any, bool] | JSONResponse:
    limiter = _pin_rate_limiter()
    denial = await _check_certificate_pin_rate_limit(request, client_ip)
    if denial is not None:
        return denial

    caller_bound = await _caller_is_bound(client_ip)

    cert_required, gate_error = await _peer_cert_gate(
        request, str(body.device_uuid), caller_bound
    )
    if gate_error:
        await limiter.record_auth_failure(
            client_ip, "certificate", failure_reason=gate_error
        )
        return JSONResponse(
            status_code=403,
            content={
                "success": False,
                "error": gate_error,
                "message": (
                    _(
                        "Present your device certificate to continue. Reopen "
                        "the admin page and choose the GADNET certificate when "
                        "the browser asks."
                    )
                ),
            },
        )

    pin_result = await pin_validator.validate_certificate_pin(
        identifier=body.device_uuid,
        entered_pin=body.cert_pin,
        client_ip=client_ip,
        caller_bound=caller_bound,
    )

    if not pin_result.is_valid:
        await limiter.record_auth_failure(
            client_ip, "certificate", failure_reason="pin_invalid"
        )
        if pin_result.is_locked:
            return JSONResponse(
                status_code=429,
                content={
                    "success": False,
                    "message": pin_result.error_message,
                    "retry_after": pin_result.remaining_seconds,
                },
            )
        if pin_result.is_revoked:
            return JSONResponse(
                status_code=403,
                content={
                    "success": False,
                    "message": _(
                        "Certificate has been revoked due to too many failed attempts"
                    ),
                },
            )
        return APIResponseHelper.validation_error(pin_result.error_message)

    await limiter.record_auth_success(client_ip)
    get_module_logger(__name__).info(
        f"FLOW[CERT-2FA]: Certificate PIN verified for {body.device_uuid} from {client_ip}"
    )

    return pin_result, cert_required


@dataclass(frozen=True)
class _CertificatePinContext:
    username: str | None
    auth_method: str
    device_fingerprint: dict | None
    flow_label: str
    audit_event: str
    audit_method: str
    client_ip: str
    cert_required: bool


async def _certificate_pin_context(
    body: CertificatePinVerifyRequest,
    pin_result: Any,
    client_ip: str,
    cert_required: bool,
) -> _CertificatePinContext | JSONResponse:
    if body.partial_token:
        partial_auth_data = await db.get(f"cert_partial_auth:{body.partial_token}")

        if not partial_auth_data:
            get_module_logger(__name__).warning(
                f"FLOW[CERT-2FA]: Invalid or expired partial_token from {client_ip}"
            )
            return JSONResponse(
                status_code=401,
                content={
                    "success": False,
                    "message": _(
                        "Partial authentication expired. Please start login again."
                    ),
                },
            )

        if str(partial_auth_data.get("certificate_serial")) != str(body.device_uuid):
            get_module_logger(__name__).warning(
                f"FLOW[CERT-2FA]: Certificate serial mismatch - expected {partial_auth_data.get('certificate_serial')}"
            )
            return JSONResponse(
                status_code=401,
                content={"success": False, "message": _("Certificate mismatch")},
            )

        flow_label = "CERT-2FA"
        username = partial_auth_data["username"]
        auth_method = "webauthn"
        device_fingerprint = partial_auth_data.get("device_fingerprint")
        audit_event = "certificate_2fa_complete"
        audit_method = "certificate_2fa"
    else:
        flow_label = "CERT-PIN"
        username = pin_result.username
        auth_method = "certificate_pin"
        device_fingerprint = None
        audit_event = "certificate_pin_verified"
        audit_method = "certificate_pin"

    return _CertificatePinContext(
        username,
        auth_method,
        device_fingerprint,
        flow_label,
        audit_event,
        audit_method,
        client_ip,
        cert_required,
    )


async def _complete_certificate_pin(
    request: Request,
    body: CertificatePinVerifyRequest,
    context: _CertificatePinContext,
    account: "User",
) -> JSONResponse:
    client_ip = context.client_ip
    flow_label = context.flow_label
    auth_method = context.auth_method
    device_fingerprint = context.device_fingerprint
    try:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        new_ip_bound, cert_serial, device_uuid = await _ensure_binding_for_caller(
            cert_ip_binding_manager,
            str(body.device_uuid),
            client_ip,
            account.username,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
        )
    except Exception as binding_error:
        get_module_logger(__name__).error(
            f"FLOW[{flow_label}]: Certificate state could not be confirmed: {binding_error}",
            exc_info=True,
        )
        from ...core.responses import service_unavailable_response

        return service_unavailable_response(
            _("Certificate binding could not be completed. Please retry verification.")
        )

    response, tokens = await create_2fa_complete_response(
        username=account.username,
        roles=account.roles,
        client_ip=client_ip,
        cert_serial=cert_serial,
        auth_method=auth_method,
        device_fingerprint=device_fingerprint,
        request=request,
    )

    if body.partial_token:
        await db.delete(f"cert_partial_auth:{body.partial_token}")
        get_module_logger(__name__).info(
            f"FLOW[CERT-2FA]: 2FA complete for {account.username}, "
            f"serial: {cert_serial[:16]}..., tokens issued"
        )

    return await _finish_certificate_pin(
        body,
        context,
        account,
        response,
        tokens,
        (new_ip_bound, cert_serial, device_uuid),
    )


async def _finish_certificate_pin(
    body: CertificatePinVerifyRequest,
    context: _CertificatePinContext,
    account: "User",
    response: JSONResponse,
    tokens: Any,
    binding: tuple[bool, str, str | None],
) -> JSONResponse:
    client_ip = context.client_ip
    flow_label = context.flow_label
    audit_event = context.audit_event
    audit_method = context.audit_method
    new_ip_bound, cert_serial, device_uuid = binding
    if new_ip_bound:
        vlan_transition_data = await build_admin_migration_descriptor(flow_label)
    else:
        vlan_transition_data = await handle_vlan_transition(
            client_ip=client_ip,
            certificate_serial=cert_serial,
            username=account.username,
            flow_label=flow_label,
        )

    await audit_logger.log_security_event(
        event_type=audit_event,
        username=account.username,
        ip_address=client_ip,
        details={
            "success": True,
            "method": audit_method,
            "serial": body.device_uuid,
            "rebound_ip": client_ip if new_ip_bound else None,
            "certificate_presented": context.cert_required,
        },
        severity="low",
    )
    from ...auth.services.admin_alerts import announce_admin_sign_in

    await announce_admin_sign_in(
        {"username": account.username, "roles": account.roles},
        client_ip=client_ip,
        method="the certificate and PIN",
        new_address=new_ip_bound,
    )

    import json

    response_data = json.loads(response.body.decode())
    if vlan_transition_data:
        response_data["vlan_transition"] = vlan_transition_data

    response = JSONResponse(content=response_data)
    set_auth_cookie(response, tokens)

    if new_ip_bound:
        _attach_admin_provisioning(
            response,
            device_uuid=device_uuid or cert_serial,
            cert_serial=cert_serial,
            username=account.username,
            client_ip=client_ip,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
        )

    return response


@router.post(
    "/verify-passkey",
    response_model=dict,
    responses={
        **PUBLIC_RESPONSES,
        400: {"model": ErrorEnvelope, "description": "Second-factor method mismatch."},
        401: {
            "model": ErrorEnvelope,
            "description": "Invalid partial login or passkey.",
        },
        503: {
            "model": ErrorEnvelope,
            "description": "WebAuthn or binding state unavailable.",
        },
    },
)
async def verify_certificate_passkey(
    request: Request, body: CertificatePasskeyVerifyRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)

        get_module_logger(__name__).info(
            f"FLOW[CERT-2FA-PASSKEY]: Passkey verification request from {client_ip}"
        )

        partial_auth_data = await db.get(f"cert_partial_auth:{body.partial_token}")

        if not partial_auth_data:
            get_module_logger(__name__).warning(
                f"FLOW[CERT-2FA-PASSKEY]: Invalid or expired partial_token from {client_ip}"
            )
            return JSONResponse(
                status_code=401,
                content={
                    "success": False,
                    "message": _(
                        "Partial authentication expired. Please start login again."
                    ),
                },
            )

        if str(partial_auth_data.get("certificate_serial")) != str(body.device_uuid):
            get_module_logger(__name__).warning(
                "FLOW[CERT-2FA-PASSKEY]: Certificate serial mismatch"
            )
            return JSONResponse(
                status_code=401,
                content={"success": False, "message": _("Certificate mismatch")},
            )

        if partial_auth_data.get("two_fa_method") != "passkey":
            get_module_logger(__name__).warning(
                f"FLOW[CERT-2FA-PASSKEY]: Wrong 2FA method - expected passkey, got {partial_auth_data.get('two_fa_method')}"
            )
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "message": _(
                        "This certificate requires PIN verification, not passkey"
                    ),
                },
            )

        proof_error = await _verify_certificate_passkey_proof(
            request, body, partial_auth_data.get("username"), client_ip
        )
        if proof_error is not None:
            return proof_error
        return await _complete_certificate_passkey(
            request, body, partial_auth_data, client_ip
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Certificate passkey verification error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Passkey verification failed")


async def _verify_certificate_passkey_proof(
    request: Request,
    body: CertificatePasskeyVerifyRequest,
    username: str | None,
    client_ip: str,
) -> JSONResponse | None:
    try:
        from ...auth.webauthn import webauthn_manager

        if not webauthn_manager:
            return JSONResponse(
                status_code=503,
                content={
                    "success": False,
                    "message": _("WebAuthn service unavailable"),
                },
            )

        from ...auth.schemas import WebAuthnAuthenticationResponse
        from ...auth.webauthn.utils import read_ceremony_cookie

        auth_response = WebAuthnAuthenticationResponse(**body.credential)
        verification_result = await webauthn_manager.verify_authentication_enhanced(
            auth_response,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
            username=None,
            ceremony_binding=read_ceremony_cookie(request),
        )

        verified_user = verification_result.get("user")
        if not verification_result.get("success") or verified_user is None:
            get_module_logger(__name__).warning(
                f"FLOW[CERT-2FA-PASSKEY]: WebAuthn verification failed for {username}: "
                f"{verification_result.get('failure_reason')}"
            )
            return JSONResponse(
                status_code=401,
                content={
                    "success": False,
                    "message": _("Passkey verification failed"),
                },
            )

        if verified_user.username != username:
            get_module_logger(__name__).critical(
                f"FLOW[CERT-2FA-PASSKEY]: passkey belongs to {verified_user.username}, "
                f"partial auth is for {username} — refusing cross-account 2FA"
            )
            return JSONResponse(
                status_code=401,
                content={
                    "success": False,
                    "message": _("Passkey verification failed"),
                },
            )

    except Exception as webauthn_error:
        get_module_logger(__name__).error(
            f"FLOW[CERT-2FA-PASSKEY]: WebAuthn error: {webauthn_error}"
        )
        return JSONResponse(
            status_code=401,
            content={"success": False, "message": _("Passkey verification failed")},
        )

    return None


async def _complete_certificate_passkey(
    request: Request,
    body: CertificatePasskeyVerifyRequest,
    partial_auth_data: dict[str, Any],
    client_ip: str,
) -> JSONResponse:
    try:
        async with verified_certificate_account(
            partial_auth_data.get("username"), require_admin=True
        ) as account:
            return await _complete_certificate_passkey_locked(
                request, body, partial_auth_data, client_ip, account
            )
    except (AuthenticationError, AuthorizationError) as error:
        return _certificate_account_denial(error)


async def _complete_certificate_passkey_locked(
    request: Request,
    body: CertificatePasskeyVerifyRequest,
    partial_auth_data: dict[str, Any],
    client_ip: str,
    account: "User",
) -> JSONResponse:
    import json

    from ...certificates.network.ip_binding import cert_ip_binding_manager
    from ...core.config import is_setup_ap_ip
    from ...core.responses import service_unavailable_response

    serial = str(body.device_uuid)
    try:
        confirmed = await _confirm_passkey_binding_owner(
            cert_ip_binding_manager, serial, account
        )
    except NetworkError as state_error:
        get_module_logger(__name__).warning(
            "FLOW[CERT-2FA-PASSKEY]: Binding ownership unconfirmed (%s)",
            type(state_error).__name__,
        )
        return service_unavailable_response(_("Passkey verification failed"))
    if confirmed is not True:
        return service_unavailable_response(_("Passkey verification failed"))
    username = partial_auth_data["username"]
    if is_setup_ap_ip(client_ip):
        await _store_passkey_transition(serial, username, client_ip)
    vlan_transition_data = await handle_vlan_transition(
        client_ip=client_ip,
        certificate_serial=serial,
        username=username,
        flow_label="CERT-2FA-PASSKEY",
    )
    response, tokens = await create_2fa_complete_response(
        username=username,
        roles=partial_auth_data["roles"],
        client_ip=client_ip,
        cert_serial=serial,
        auth_method="webauthn",
        device_fingerprint=partial_auth_data.get("device_fingerprint"),
        request=request,
    )
    await db.delete(f"cert_partial_auth:{body.partial_token}")
    await audit_logger.log_security_event(
        event_type="certificate_2fa_passkey_complete",
        username=username,
        ip_address=client_ip,
        details={
            "success": True,
            "method": "certificate_2fa_passkey",
            "serial": body.device_uuid,
        },
        severity="low",
    )
    response_content = json.loads(response.body.decode())
    if vlan_transition_data:
        response_content["vlan_transition"] = vlan_transition_data
    response = JSONResponse(content=response_content)
    set_auth_cookie(response, tokens)
    return response


async def _confirm_passkey_binding_owner(
    manager: Any, serial: str, account: "User"
) -> bool:
    from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

    async with security_lock(IPS_MUTATION_LOCK_KEY):
        binding = await manager.get_owned_binding(
            serial,
            identifier_type="cert",
            username=account.username,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
        )
        if binding is None:
            return False
        return (
            await manager.mark_2fa_verified(
                identifier=serial,
                method="passkey",
                identifier_type="cert",
                expected_username=account.username,
                expected_user_uuid=(
                    account.uuid if "uuid" in account.model_fields_set else None
                ),
            )
            is True
        )


async def _store_passkey_transition(
    certificate_serial: str, username: str, client_ip: str
) -> None:
    key = f"zone_transition:{certificate_serial}"
    existing = await db.get(key)
    token = (
        dict(existing)
        if isinstance(existing, dict) and existing.get("status") == "pending"
        else {"status": "pending", "from_ip": client_ip}
    )
    now = datetime.now(UTC).isoformat()
    token.setdefault("created_at", now)
    token.setdefault("username", username)
    token.setdefault("target_zone", "admin")
    token.update(two_fa_verified=True, two_fa_method="passkey", two_fa_verified_at=now)
    if await db.set_durable(key, token, expire=1800) is not True:
        raise RuntimeError("Passkey transition publication was not confirmed")


async def _run_admin_provisioning(
    device_uuid: str,
    cert_serial: str,
    username: str,
    client_ip: str,
    is_on_setup_ap: bool,
    vlan_lookup_key: str | None = None,
    user_uuid: str | None = None,
) -> None:
    try:
        async with verified_certificate_account(
            username, require_admin=True, expected_uuid=user_uuid
        ):
            from ...auth.services.zone_assigner import zone_assigner

            await zone_assigner.assign_admin_device(
                device_uuid=device_uuid,
                cert_serial=cert_serial,
                username=username,
                client_ip=client_ip,
                zone="admin",
                defer_ip_migration=is_on_setup_ap,
                use_current_ip=not is_on_setup_ap,
            )
            get_module_logger(__name__).info(
                f"FLOW[CERT-VERIFY]: (deferred) zone assignment completed for "
                f"{device_uuid[:16]}... (setup_ap={is_on_setup_ap})"
            )

            if not is_on_setup_ap and cert_serial:
                from ...certificates.network.rebind_cleanup import purge_for_caller

                await purge_for_caller(cert_serial, client_ip)

            await handle_vlan_transition(
                client_ip=client_ip,
                certificate_serial=vlan_lookup_key or device_uuid,
                username=username,
                flow_label="CERT-VERIFY",
            )
    except Exception as prov_err:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: deferred admin provisioning failed (non-fatal): {prov_err}"
        )


_SETUP_PROOF_TTL_SECONDS = 600


async def _refresh_setup_proof(
    *, client_ip: str, verification_data: dict[str, Any], device_uuid: str
) -> bool:
    try:
        await db.set(
            f"setup_verified_key:{client_ip}",
            {
                "username": verification_data.get("username"),
                "user_uuid": verification_data.get("user_uuid"),
                "device_uuid": device_uuid,
                "auth_method": "certificate",
                "verified_at": verification_data.get("verified_at"),
                "client_ip": client_ip,
                "context": "first_boot_setup",
            },
            expire=_SETUP_PROOF_TTL_SECONDS,
        )
        return True
    except Exception as proof_err:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: setup_verified_key refresh for {client_ip} "
            f"failed: {proof_err}"
        )
        return False


@router.post(
    "/export/client-error",
    status_code=204,
    responses=PUBLIC_RESPONSES,
)
async def export_client_error(
    request: Request, body: ExportClientErrorRequest
) -> Response:
    client_ip = get_client_ip(request)

    try:
        owner: dict | None = None
        if body.verification_token:
            record = await db.get(f"cert_verification:{body.verification_token}")
            if record and secrets.compare_digest(
                body.device_uuid, str(record.get("device_uuid", ""))
            ):
                owner = record
        elif body.mobile_setup_id:
            record = await db.get(f"mobile_setup:{body.mobile_setup_id}")
            if record and secrets.compare_digest(
                body.device_uuid, str(record.get("device_uuid", ""))
            ):
                owner = record

        if owner is None:
            return Response(status_code=204)

        username = str(owner.get("username") or owner.get("admin_username") or "admin")

        get_module_logger(__name__).error(
            f"FLOW[CERT-EXPORT]: browser-side .p12 export failed for {username} "
            f"from {client_ip}: stage={body.stage} name={body.error_name} "
            f"message={body.error_message!r} ua={body.user_agent!r}"
        )

        await audit_logger.log_security_event(
            event_type="admin_p12_export_failure",
            username=username,
            ip_address=client_ip,
            details={
                "success": False,
                "method": "certificate",
                "stage": body.stage,
                "error_name": body.error_name,
                "error_message": body.error_message,
                "user_agent": body.user_agent,
                "device_uuid": body.device_uuid,
            },
            severity="high",
        )
    except Exception as e:  # noqa: BLE001
        _audit_silent_logger.error(
            f"Export client-error report failed: {e}", exc_info=True
        )

    return Response(status_code=204)


async def _evaluate_keystore_proof(
    request: Request,
    body: VerifyInstallationRequest,
    verification_data: dict[str, Any],
    is_tpm_path: bool,
) -> tuple[bool, str, JSONResponse | None]:
    from ...certificates.tls_peer import verify_peer_cert_for
    from .tls_probe import (
        attestation_matches,
        is_keystore_verified,
        keystore_proof_waived,
    )

    if is_tpm_path:
        return True, "not_applicable", None
    if keystore_proof_waived():
        return True, "waived", None
    serial = str(verification_data.get("cert_serial") or "")
    if serial and await is_keystore_verified(serial):
        return True, "already_verified", None

    client_ip = get_client_ip(request)
    username = verification_data.get("username")

    from ...certificates.tls_peer import get_tls_peer_cert_pem

    own_pem = get_tls_peer_cert_pem(request) if serial else None
    if own_pem:
        own_ok, _own_reason = await verify_peer_cert_for(own_pem, serial, username)
        if own_ok:
            await _record_keystore_proof(
                request, serial, username, client_ip, "main_listener"
            )
            return True, "verified", None

    probe = body.tls_probe
    if probe is None:
        get_module_logger(__name__).info(
            f"FLOW[CERT-VERIFY]: no TLS probe result from {client_ip} — "
            "keystore proof missing"
        )
        return False, "probe_missing", None

    if not attestation_matches(
        body.verification_token, probe.cert_pem, probe.attestation
    ):
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: TLS probe attestation mismatch from {client_ip}"
        )
        await audit_logger.log_security_event(
            event_type="certificate_verification_failed",
            username=username or "unknown",
            ip_address=client_ip,
            details={
                "success": False,
                "method": "certificate",
                "reason": "probe_attestation_invalid",
            },
            severity="high",
        )
        return (
            False,
            "probe_attestation_invalid",
            JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "error": "probe_attestation_invalid",
                    "message": _(
                        "The certificate probe result could not be authenticated"
                    ),
                },
            ),
        )

    if not probe.presented or not probe.cert_pem:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: no certificate presented to the TLS probe from "
            f"{client_ip} (UA: {request.headers.get('user-agent', '')[:80]}) — "
            "the .p12 is not in this device's keystore"
        )
        await audit_logger.log_security_event(
            event_type="admin_certificate_not_presented",
            username=username or "unknown",
            ip_address=client_ip,
            details={"certificate_serial": serial, "stage": "wizard_verify"},
            severity="medium",
        )
        return False, "certificate_not_installed", None

    ok, reason = await verify_peer_cert_for(probe.cert_pem, serial, username)
    if not ok:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: the certificate presented to the TLS probe from "
            f"{client_ip} is not this enrolment's: {reason}"
        )
        await audit_logger.log_security_event(
            event_type="admin_certificate_not_presented",
            username=username or "unknown",
            ip_address=client_ip,
            details={
                "certificate_serial": serial,
                "stage": "wizard_verify",
                "reason": reason,
            },
            severity="medium",
        )
        return False, "certificate_mismatch", None

    await _record_keystore_proof(request, serial, username, client_ip, "probe")
    return True, "verified", None


async def _record_keystore_proof(
    request: Request, serial: str, username: str | None, client_ip: str, source: str
) -> None:
    from .tls_probe import mark_keystore_verified

    await mark_keystore_verified(
        serial, client_ip, request.headers.get("user-agent", "")
    )
    get_module_logger(__name__).info(
        f"FLOW[CERT-VERIFY]: keystore proof recorded — certificate "
        f"{serial[:16]}... presented in a TLS handshake from {client_ip} "
        f"(source={source})"
    )
    await audit_logger.log_security_event(
        event_type="admin_certificate_keystore_verified",
        username=username or "unknown",
        ip_address=client_ip,
        details={"certificate_serial": serial, "source": source},
        severity="low",
    )


_FIRST_BOOT_CERT_CONTEXTS = frozenset(
    {"first_boot_setup", "first_boot_setup_tpm", "first_boot_setup_mobile"}
)


async def _create_installation_binding(
    verification_data: dict[str, Any],
    body: VerifyInstallationRequest,
    client_ip: str,
    account: "User",
) -> JSONResponse | None:
    from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

    async with security_lock(IPS_MUTATION_LOCK_KEY):
        return await _create_installation_binding_locked(
            verification_data, body, client_ip, account
        )


async def _create_installation_binding_locked(
    verification_data: dict[str, Any],
    body: VerifyInstallationRequest,
    client_ip: str,
    account: "User",
) -> JSONResponse | None:
    try:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        first_boot = verification_data.get("context", "") in _FIRST_BOOT_CERT_CONTEXTS
        username = verification_data.get("username")
        existing = await cert_ip_binding_manager.get_owned_binding(
            str(verification_data.get("cert_serial") or body.device_uuid),
            identifier_type="cert",
            username=account.username,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
        )
        device_binding = await cert_ip_binding_manager.get_owned_binding(
            body.device_uuid,
            identifier_type="uuid",
            username=account.username,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
        )
        serial = str(verification_data.get("cert_serial") or body.device_uuid)
        if device_binding is not None and device_binding.certificate_serial != serial:
            raise NetworkError("Installation certificate identity changed")
        if existing is not None and existing.device_uuid not in (
            None,
            body.device_uuid,
        ):
            raise NetworkError("Installation device identity changed")
        if first_boot and username:
            zone, duration_hours, create_firewall_rule = "admin", 8, True
        elif existing and existing.zone:
            zone, duration_hours, create_firewall_rule = existing.zone, 8, True
        else:
            zone, duration_hours, create_firewall_rule = "setup_ap", 1, False
        if zone == "admin" and "admin" not in account.roles:
            return APIResponseHelper.forbidden(_("Access denied"))
        binding = await cert_ip_binding_manager.bind(
            certificate_serial=verification_data.get("cert_serial") or body.device_uuid,
            device_uuid=body.device_uuid,
            ip_address=client_ip,
            zone=zone,
            username=username,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
            duration_hours=duration_hours,
            create_firewall_rule=create_firewall_rule,
        )
        if not binding:
            raise RuntimeError("Certificate binding was not created")
        if first_boot:
            method = (
                "passkey"
                if verification_data.get("key_storage_method")
                in ("tpm_webauthn", "secure_enclave_webauthn")
                else "pin"
            )
            if not await cert_ip_binding_manager.mark_2fa_verified(
                body.device_uuid,
                method,
                expected_username=account.username,
                expected_user_uuid=(
                    account.uuid if "uuid" in account.model_fields_set else None
                ),
            ):
                raise RuntimeError("Certificate second factor was not persisted")
    except Exception as error:
        get_module_logger(__name__).warning(
            "FLOW[CERT-VERIFY]: Binding could not be completed (%s)",
            type(error).__name__,
        )
        return JSONResponse(
            status_code=503,
            content={
                "success": False,
                "error": "binding_creation_failed",
                "message": _(
                    "Certificate binding could not be completed. Please retry verification."
                ),
            },
        )
    return None


@router.post(
    "/installation-challenge",
    response_model=dict,
    responses={
        **PUBLIC_RESPONSES,
        400: {"description": "Invalid certificate issue or device."},
        503: {"description": "Challenge storage or certificate status unavailable."},
    },
)
async def get_installation_challenge(
    request: Request, body: InstallationChallengeRequest
) -> JSONResponse:
    from ...auth.webauthn.utils import new_ceremony_binding, set_ceremony_cookie
    from .installation_challenge import (
        InstallationChallengeUnavailable,
        issue_challenge,
    )

    try:
        record = await db.get(f"cert_verification:{body.verification_token}")
        if not record:
            return await _installation_token_error(get_client_ip(request))
        denial = await _verify_installation_device(record, body, get_client_ip(request))
        if denial is not None:
            return denial
        denial = await _installation_revocation_gate(record, body)
        if denial is not None:
            return denial
        binding = new_ceremony_binding()
        challenge = await issue_challenge(
            body.verification_token, body.device_uuid, binding
        )
        response = JSONResponse(
            content={"challenge": challenge}, headers={"Cache-Control": "no-store"}
        )
        set_ceremony_cookie(response, binding)
        return response
    except InstallationChallengeUnavailable:
        return _installation_challenge_unavailable()
    except Exception as error:
        get_module_logger(__name__).warning(
            "Installation challenge unavailable (%s)", type(error).__name__
        )
        return _installation_challenge_unavailable()


def _installation_challenge_unavailable() -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "success": False,
            "error": "verification_challenge_unavailable",
            "message": _(
                "Certificate verification is temporarily unavailable. Please retry."
            ),
        },
    )


async def _consume_software_installation_challenge(
    request: Request, body: VerifyInstallationRequest
) -> JSONResponse | None:
    from ...auth.webauthn.utils import read_ceremony_cookie
    from .installation_challenge import (
        InstallationChallengeUnavailable,
        InvalidInstallationChallenge,
        consume_challenge,
    )

    try:
        await consume_challenge(
            body.challenge,
            body.verification_token,
            body.device_uuid,
            read_ceremony_cookie(request),
        )
    except InvalidInstallationChallenge:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "invalid_challenge",
                "message": _(
                    "Certificate verification challenge is invalid or expired. Please retry verification."
                ),
            },
        )
    except InstallationChallengeUnavailable:
        return _installation_challenge_unavailable()
    return None


async def _installation_revocation_gate(
    verification_data: dict[str, Any], body: InstallationChallengeRequest
) -> JSONResponse | None:
    serial = verification_data.get("cert_serial") or body.device_uuid
    passkey_only = (
        "cert_serial" not in verification_data
        and verification_data.get("context") in _FIRST_BOOT_CERT_CONTEXTS
        and verification_data.get("key_storage_method")
        in ("tpm_webauthn", "secure_enclave_webauthn")
    )
    try:
        revoked = await db.get(f"cert_revoked:{serial}")
        if passkey_only and not revoked:
            return None
        issuer_record = None
        if not revoked:
            from ...certificates.internal_ca import get_internal_ca_manager

            issuer_record = await get_internal_ca_manager().get_certificate_by_serial(
                int(serial), strict=True
            )
    except Exception as error:
        get_module_logger(__name__).warning(
            "FLOW[CERT-VERIFY]: Revocation check unavailable (%s)",
            type(error).__name__,
        )
        return _installation_status_unavailable()
    status = str((issuer_record or {}).get("status", "")).lower()
    if revoked or status == "revoked":
        get_module_logger(__name__).warning(
            "FLOW[CERT-VERIFY]: Attempt to verify revoked certificate"
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "certificate_revoked",
                "message": _("Certificate has been revoked"),
            },
        )
    if status != "active":
        return _installation_status_unavailable()
    return None


def _installation_status_unavailable() -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "success": False,
            "error": "revocation_check_unavailable",
            "message": _(
                "Certificate status could not be checked. Please retry verification."
            ),
        },
    )


@dataclass(frozen=True)
class _InstallationEvidence:
    keystore_verified: bool
    keystore_reason: str
    was_verified: bool


async def _installation_token_error(client_ip: str) -> JSONResponse:
    get_module_logger(__name__).warning(
        f"FLOW[CERT-VERIFY]: Invalid or expired verification token from {client_ip}"
    )
    await audit_logger.log_security_event(
        event_type="certificate_verification_failed",
        username="unknown",
        ip_address=client_ip,
        details={
            "success": False,
            "method": "certificate",
            "reason": "invalid_token",
        },
        severity="medium",
    )
    return JSONResponse(
        status_code=400,
        content={
            "success": False,
            "error": "invalid_token",
            "message": _("Invalid or expired verification token"),
        },
    )


async def _verify_installation_device(
    verification_data: dict[str, Any], body: VerifyInstallationRequest, client_ip: str
) -> JSONResponse | None:
    expected_device_uuid = verification_data.get("device_uuid", "")
    if not secrets.compare_digest(body.device_uuid, expected_device_uuid):
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: Device UUID mismatch from {client_ip}"
        )
        await audit_logger.log_security_event(
            event_type="certificate_verification_failed",
            username=verification_data.get("username", "unknown"),
            ip_address=client_ip,
            details={
                "success": False,
                "method": "certificate",
                "reason": "device_uuid_mismatch",
            },
            severity="medium",
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "device_uuid_mismatch",
                "message": _("Device UUID does not match"),
            },
        )
    return None


async def _installation_public_key(
    verification_data: dict[str, Any], body: VerifyInstallationRequest
) -> str | JSONResponse:
    public_key_pem = verification_data.get("public_key_pem")
    if not public_key_pem:
        persistent_data = await db.get(f"cert_pin:device:{body.device_uuid}")
        if persistent_data:
            public_key_pem = persistent_data.get("public_key_pem")
            get_module_logger(__name__).info(
                "FLOW[CERT-VERIFY]: Using public key from persistent cert_pin:device data"
            )

    if not public_key_pem:
        get_module_logger(__name__).error(
            "FLOW[CERT-VERIFY]: Missing public key in verification data"
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "missing_public_key",
                "message": _("Public key not found in verification data"),
            },
        )
    return cast("str", public_key_pem)


def _check_installation_tpm_signature(
    body: VerifyInstallationRequest, public_key_pem: str
) -> None:
    import hashlib

    from cryptography.hazmat.primitives.asymmetric import (
        ec as ec_module,
    )

    def _b64url_decode(s: str) -> bytes:
        s = s.replace("-", "+").replace("_", "/")
        padding_needed = 4 - len(s) % 4
        if padding_needed != 4:
            s += "=" * padding_needed
        return base64.b64decode(s)

    authenticator_data = _b64url_decode(body.authenticator_data)
    client_data_json = _b64url_decode(body.client_data_json)
    webauthn_sig = _b64url_decode(body.webauthn_signature)

    client_data_hash = hashlib.sha256(client_data_json).digest()
    signed_data = authenticator_data + client_data_hash

    public_key = serialization.load_pem_public_key(public_key_pem.encode())
    public_key.verify(webauthn_sig, signed_data, ec_module.ECDSA(hashes.SHA256()))


async def _verify_installation_assertion(
    request: Request, body: VerifyInstallationRequest, verification_data: dict[str, Any]
) -> None:
    from ...auth.schemas import WebAuthnAuthenticationResponse
    from ...auth.webauthn import WebAuthnManager
    from ...auth.webauthn.utils import read_ceremony_cookie

    username = verification_data.get("username")
    credential_id = body.credential_id
    expected_id = verification_data.get("credential_id_b64url")
    if not username or not credential_id:
        raise InvalidSignature
    if expected_id and not secrets.compare_digest(credential_id, expected_id):
        raise InvalidSignature
    assertion = WebAuthnAuthenticationResponse(
        id=credential_id,
        rawId=credential_id,
        response={
            "authenticatorData": body.authenticator_data,
            "clientDataJSON": body.client_data_json,
            "signature": body.webauthn_signature,
        },
    )
    verified, user = await WebAuthnManager().verify_authentication(
        assertion,
        username=username,
        ceremony_binding=read_ceremony_cookie(request),
        require_ceremony_binding=True,
    )
    if not verified or user is None or user.username != username:
        raise InvalidSignature


async def _verify_installation_tpm_key(
    request: Request,
    body: VerifyInstallationRequest,
    verification_data: dict[str, Any],
    public_key_pem: str,
) -> JSONResponse | None:
    client_ip = get_client_ip(request)
    stored_key_method = verification_data.get("key_storage_method", "software")
    context = verification_data.get("context", "")
    if context in ("first_boot_setup_mobile", "first_boot_setup_tpm"):
        return None
    if (
        not body.authenticator_data
        or not body.client_data_json
        or not body.webauthn_signature
        or not body.credential_id
    ):
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: Missing WebAuthn assertion fields for TPM verification from {client_ip}"
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "missing_webauthn_data",
                "message": _("WebAuthn assertion data required for TPM verification"),
            },
        )
    try:
        _check_installation_tpm_signature(body, public_key_pem)
        await _verify_installation_assertion(request, body, verification_data)
    except InvalidSignature:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: Invalid WebAuthn assertion signature from {client_ip}"
        )
        await audit_logger.log_security_event(
            event_type="certificate_verification_failed",
            username=verification_data.get("username", "unknown"),
            ip_address=client_ip,
            details={
                "success": False,
                "method": "certificate",
                "reason": "invalid_webauthn_signature",
                "key_method": stored_key_method,
            },
            severity="medium",
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "invalid_signature",
                "message": _(
                    "WebAuthn assertion verification failed - hardware key mismatch"
                ),
            },
        )
    except Exception as sig_error:
        get_module_logger(__name__).error(
            f"FLOW[CERT-VERIFY]: WebAuthn assertion verification error: {sig_error}"
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "signature_error",
                "message": _("Could not verify WebAuthn assertion"),
            },
        )
    return None


async def _verify_installation_software_key(
    request: Request,
    body: VerifyInstallationRequest,
    verification_data: dict[str, Any],
    public_key_pem: str,
) -> JSONResponse | None:
    client_ip = get_client_ip(request)
    if not body.signature:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: Missing signature for software key verification from {client_ip}"
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "missing_signature",
                "message": _("Signature required for software key verification"),
            },
        )

    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        signature_bytes = base64.b64decode(body.signature)

        public_key.verify(
            signature_bytes,
            body.challenge.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        get_module_logger(__name__).info(
            f"FLOW[CERT-VERIFY]: Signature verified for cert:{body.device_uuid[:16]}..."
        )

    except InvalidSignature:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-VERIFY]: Invalid signature from {client_ip}"
        )
        await audit_logger.log_security_event(
            event_type="certificate_verification_failed",
            username=verification_data.get("username", "unknown"),
            ip_address=client_ip,
            details={
                "success": False,
                "method": "certificate",
                "reason": "invalid_signature",
            },
            severity="medium",
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "invalid_signature",
                "message": _(
                    "Signature verification failed - client does not own private key"
                ),
            },
        )
    except Exception as sig_error:
        get_module_logger(__name__).error(
            f"FLOW[CERT-VERIFY]: Signature verification error: {sig_error}"
        )
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": "signature_error",
                "message": _("Could not verify signature"),
            },
        )
    return None


async def _verify_installation_factor(
    body: VerifyInstallationRequest, client_ip: str, is_tpm_path: bool
) -> JSONResponse | None:
    if body.cert_pin:
        pin_result = await pin_validator.validate_certificate_pin(
            identifier=body.device_uuid,
            entered_pin=body.cert_pin,
            client_ip=client_ip,
        )
        if not pin_result.is_valid:
            get_module_logger(__name__).warning(
                f"FLOW[CERT-VERIFY]: 2FA PIN verification failed for {body.device_uuid[:16]}... from {client_ip}: {pin_result.error_message}"
            )
            status_code = 400
            if pin_result.is_locked:
                status_code = 429
            elif pin_result.is_revoked:
                status_code = 403
            return JSONResponse(
                status_code=status_code,
                content={
                    "success": False,
                    "error": "pin_verification_failed",
                    "message": pin_result.error_message or "Invalid PIN",
                },
            )
        get_module_logger(__name__).info(
            f"FLOW[CERT-VERIFY]: 2FA PIN verified for {body.device_uuid[:16]}... from {client_ip}"
        )
    elif is_tpm_path:
        get_module_logger(__name__).info(
            f"FLOW[CERT-VERIFY]: Skipping website-side PIN requirement for hardware-backed key (WebAuthn) for cert:{body.device_uuid[:16]}..."
        )
    else:
        pin_status = await pin_validator.get_pin_status(body.device_uuid)
        if pin_status and pin_status.get("configured"):
            get_module_logger(__name__).warning(
                f"FLOW[CERT-VERIFY]: PIN required but not provided for {body.device_uuid[:16]}..."
            )
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "error": "pin_required",
                    "message": _("Certificate PIN is required for 2FA verification"),
                },
            )
        if not pin_status or not pin_status.get("configured"):
            get_module_logger(__name__).warning(
                f"FLOW[CERT-VERIFY]: No 2FA PIN configuration found for {body.device_uuid[:16]}..."
            )
            return JSONResponse(
                status_code=400,
                content={
                    "success": False,
                    "error": "pin_not_configured",
                    "message": _(
                        "2FA configuration not found. Please set a certificate PIN first."
                    ),
                },
            )
    return None


async def _prepare_installation_response(
    request: Request,
    body: VerifyInstallationRequest,
    verification_data: dict[str, Any],
    evidence: _InstallationEvidence,
    account: "User",
) -> JSONResponse:
    client_ip = get_client_ip(request)
    is_first_boot = verification_data.get("context", "") in _FIRST_BOOT_CERT_CONTEXTS
    jwt_tokens = None
    username = verification_data.get("username")
    if is_first_boot and username:
        try:
            response_obj, jwt_tokens = await create_2fa_complete_response(
                username=username,
                roles=["admin"],
                client_ip=client_ip,
                cert_serial=body.device_uuid,
                auth_method="webauthn",
                device_fingerprint=None,
                request=request,
            )
            get_module_logger(__name__).info(
                f"FLOW[CERT-VERIFY]: JWT cookie tokens created for {username}"
            )
        except Exception as token_error:
            get_module_logger(__name__).error(
                f"FLOW[CERT-VERIFY]: CRITICAL - JWT token creation failed during first boot: {token_error}",
                exc_info=True,
            )
            return JSONResponse(
                status_code=500,
                content={
                    "success": False,
                    "error": "token_creation_failed",
                    "message": _(
                        "Failed to create admin session. Please retry verification."
                    ),
                },
            )

    if is_first_boot and username:
        vlan_transition_data = await build_admin_migration_descriptor("CERT-VERIFY")
    elif "admin" in account.roles:
        vlan_transition_data = await handle_vlan_transition(
            client_ip=client_ip,
            certificate_serial=body.device_uuid,
            username=username,
            flow_label="CERT-VERIFY",
        )
    else:
        vlan_transition_data = None

    response_data = {
        "success": True,
        "message": _("Certificate installation verified successfully"),
        "username": username,
        "verified_at": verification_data["verified_at"],
        "keystore_verified": evidence.keystore_verified,
        "keystore_reason": evidence.keystore_reason,
    }
    if evidence.was_verified:
        response_data["already_verified"] = True
    if jwt_tokens:
        response_data["access_token"] = (
            getattr(jwt_tokens, "access_token", jwt_tokens)
            if not isinstance(jwt_tokens, str)
            else jwt_tokens
        )
        response_data["token_type"] = "bearer"
        response_data["expires_in"] = (
            getattr(jwt_tokens, "expires_in", 28800)
            if not isinstance(jwt_tokens, str)
            else 28800
        )
    if vlan_transition_data:
        response_data["vlan_transition"] = vlan_transition_data

    response = JSONResponse(content=response_data)

    if jwt_tokens:
        set_auth_cookie(response, jwt_tokens)
        get_module_logger(__name__).info(
            f"FLOW[CERT-VERIFY]: gadnet_access_token cookie set for {username}"
        )
    return response


async def _persist_installation_completion(
    verification_data: dict[str, Any], body: VerifyInstallationRequest, client_ip: str
) -> None:
    is_first_boot = verification_data.get("context", "") in _FIRST_BOOT_CERT_CONTEXTS
    if not await db.set(
        f"cert_verification:{body.verification_token}",
        verification_data,
        expire=86400,
    ):
        raise RuntimeError("Could not persist completed certificate verification")

    try:
        cert_record = await db.get(f"cert_pin:{body.device_uuid}")
        if cert_record:
            cert_record["installation_verified"] = True
            cert_record["installation_verified_at"] = datetime.now(UTC).isoformat()
            await db.set(f"cert_pin:{body.device_uuid}", cert_record)
    except Exception as cert_update_error:
        get_module_logger(__name__).warning(
            f"Could not update cert record: {cert_update_error}"
        )

    if is_first_boot and verification_data.get("username"):
        await _refresh_setup_proof(
            client_ip=client_ip,
            verification_data=verification_data,
            device_uuid=body.device_uuid,
        )

    try:
        await audit_logger.log_security_event(
            event_type="certificate_installation_verified",
            username=verification_data.get("username", "unknown"),
            ip_address=client_ip,
            details={
                "success": True,
                "method": "certificate",
                "serial_prefix": body.device_uuid[:16],
                "verification_token_prefix": body.verification_token[:8],
            },
            severity="low",
        )
    except Exception as error:
        get_module_logger(__name__).warning(
            "FLOW[CERT-VERIFY]: Completion audit failed (%s)", type(error).__name__
        )


def _installation_on_setup_ap(client_ip: str) -> bool:
    try:
        from ...network import setup_ap_manager

        return setup_ap_manager.is_client_on_setup_ap(client_ip)
    except Exception as error:
        get_module_logger(__name__).debug(
            "FLOW[CERT-VERIFY]: setup-AP check failed (%s)", type(error).__name__
        )
        return False


async def _verify_installation_evidence(
    request: Request, body: VerifyInstallationRequest, verification_data: dict[str, Any]
) -> _InstallationEvidence | JSONResponse:
    client_ip = get_client_ip(request)
    denial = await _installation_revocation_gate(verification_data, body)
    if denial is not None:
        return denial
    denial = await _verify_installation_device(verification_data, body, client_ip)
    if denial is not None:
        return denial
    is_tpm_path = verification_data.get("key_storage_method", "software") in (
        "tpm_webauthn",
        "secure_enclave_webauthn",
    )
    keystore_verified, keystore_reason, denial = await _evaluate_keystore_proof(
        request, body, verification_data, is_tpm_path
    )
    if denial is not None:
        return denial
    evidence = _InstallationEvidence(
        keystore_verified, keystore_reason, bool(verification_data.get("verified"))
    )
    public_key = await _installation_public_key(verification_data, body)
    if isinstance(public_key, JSONResponse):
        return public_key
    verify_key = (
        _verify_installation_tpm_key
        if is_tpm_path
        else _verify_installation_software_key
    )
    denial = await verify_key(request, body, verification_data, public_key)
    if denial is not None:
        return denial
    if not is_tpm_path:
        denial = await _consume_software_installation_challenge(request, body)
        if denial is not None:
            return denial
    denial = await _verify_installation_factor(body, client_ip, is_tpm_path)
    if denial is not None:
        return denial
    return evidence


@router.post(
    "/verify-installation",
    response_model=dict,
    responses={
        **PUBLIC_RESPONSES,
        401: {"model": ErrorEnvelope, "description": "Account identity unavailable."},
        403: {
            "model": ErrorEnvelope,
            "description": "Administrator authority required for admin grants.",
        },
        503: {
            "description": "Certificate status or binding unavailable; retry verification."
        },
    },
)
async def verify_certificate_installation(
    request: Request, body: VerifyInstallationRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)
        verification_data = await db.get(f"cert_verification:{body.verification_token}")
        if not verification_data:
            return await _installation_token_error(client_ip)
        evidence = await _verify_installation_evidence(request, body, verification_data)
        if isinstance(evidence, JSONResponse):
            return evidence
        async with verified_certificate_account(
            verification_data.get("username"),
            require_admin=verification_data.get("context", "")
            in _FIRST_BOOT_CERT_CONTEXTS,
            expected_uuid=verification_data.get("user_uuid"),
        ) as account:
            return await _complete_certificate_installation(
                request, body, verification_data, evidence, account
            )
    except (AuthenticationError, AuthorizationError) as error:
        return _certificate_account_denial(error)
    except Exception as error:
        get_module_logger(__name__).error(
            "Certificate installation verification failed (%s)",
            type(error).__name__,
            exc_info=True,
        )
        return APIResponseHelper.internal_error("Verification failed")


async def _complete_certificate_installation(
    request: Request,
    body: VerifyInstallationRequest,
    verification_data: dict[str, Any],
    evidence: _InstallationEvidence,
    account: "User",
) -> JSONResponse:
    client_ip = get_client_ip(request)
    verification_data = dict(verification_data)
    verification_data.update(
        verified=True,
        verified_at=verification_data.get("verified_at")
        or datetime.now(UTC).isoformat(),
        verified_ip=client_ip,
    )
    denial = await _create_installation_binding(
        verification_data, body, client_ip, account
    )
    if denial is not None:
        return denial
    response = await _prepare_installation_response(
        request, body, verification_data, evidence, account
    )
    if response.status_code >= 400:
        return response
    await _persist_installation_completion(verification_data, body, client_ip)
    is_first_boot = verification_data.get("context", "") in _FIRST_BOOT_CERT_CONTEXTS
    username = verification_data.get("username")
    _is_on_setup_ap = (
        _installation_on_setup_ap(client_ip) if is_first_boot and username else False
    )
    if is_first_boot and username:
        response.background = BackgroundTask(
            _run_admin_provisioning,
            device_uuid=body.device_uuid,
            cert_serial=verification_data.get("cert_serial") or body.device_uuid,
            username=username,
            client_ip=client_ip,
            is_on_setup_ap=_is_on_setup_ap,
            user_uuid=account.uuid if "uuid" in account.model_fields_set else None,
        )

    return response
