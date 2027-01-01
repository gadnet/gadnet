import asyncio
import ipaddress
import os
import urllib.parse
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

if TYPE_CHECKING:
    from api.certificates.network.ip_binding import (
        CertificateIPBinding,
        CertificateIPBindingManager,
    )
    from api.devices.fingerprinting import FingerprintVerifyResult

from ..http.client_ip import get_client_ip
from ..logging.logger_factory import get_module_logger

_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _get_db():
    from api.core.database import db

    return db


def _authentication_required(error: str, message: str) -> JSONResponse:
    from ...core.exceptions import HTTPAuthenticationError

    refusal = HTTPAuthenticationError(message)
    get_module_logger(__name__).debug(
        "Admin authentication refused (%s): %s",
        error,
        refusal.detail["error_reference"],
    )
    return JSONResponse(
        status_code=refusal.status_code,
        headers=refusal.headers,
        content={
            "detail": refusal.detail,
            "error": error,
            "message": message,
            "login_url": "/auth/login",
        },
    )


def _track_active_admin_bg(username: str | None) -> None:
    if not username:
        return
    if username == "__prewarm__":
        return

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return

    async def _track():
        try:
            db = _get_db()
            await db.sadd("admin:active_last_5min", username)
            await db.expire("admin:active_last_5min", 300)
        except Exception:
            pass

    from ...admin._bg_tasks import spawn_bg

    spawn_bg(
        _track(),
        name="track_active_admin",
        registry=_BACKGROUND_TASKS,
        module_name=__name__,
    )


_LOOPBACK_IPS = {"127.0.0.1", "::1"}

CERT_PRESENTED_TTL_SECONDS = 3600


def _record_ua_os_in_background(client_ip: str | None, headers: dict[str, str]) -> None:
    from api.devices.ua_identity import schedule_user_agent_os

    schedule_user_agent_os(client_ip, headers)


class AdminCertificateMiddleware(BaseHTTPMiddleware):

    BYPASS_PATHS = [
        "/auth/",
        "/pki/",
        "/registration/",
        "/static/",
        "/sw.js",
        "/health",
        "/favicon.ico",
        "/internal/dhcp/",
        "/admin/emergency-recovery",
        "/member/",
        "/browser/",
        "/.well-known/captive-portal",
    ]

    def __init__(self, app):
        super().__init__(app)
        from ...core.config import _get_system_value

        hostname = (
            str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan")).strip().lower()
        )
        prefixes = ["admin.gadnet"]
        if hostname and f"admin.{hostname}" not in prefixes:
            prefixes.append(f"admin.{hostname}")
        self._admin_host_prefixes: tuple[str, ...] = tuple(prefixes)
        from ...core.config import get_faq_page_path
        from ...network.captive_portal.ca_downloads import ROOT_CA_ALIAS_PATHS

        self.BYPASS_PATHS = [
            *self.BYPASS_PATHS,
            get_faq_page_path(),
            *ROOT_CA_ALIAS_PATHS,
        ]

    def _is_bypass_path(self, path: str) -> bool:
        for bypass in self.BYPASS_PATHS:
            if bypass.endswith("/"):
                if path.startswith(bypass):
                    return True
            elif path == bypass or path.startswith(bypass + "/"):
                return True
        return False

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        host = request.headers.get("host", "").lower()

        from api.core.config import IS_PRODUCTION, IS_WINDOWS

        if (
            IS_WINDOWS
            and not IS_PRODUCTION
            and os.environ.get("GADNET_DEV_CERT_BYPASS") == "1"
            and get_client_ip(request) in _LOOPBACK_IPS
        ):
            get_module_logger(__name__).warning(
                "SECURITY: Windows dev mode - ALL certificate authentication BYPASSED for %s %s",
                request.method,
                request.url.path,
            )
            request.state.cert_verified = True
            request.state.windows_test_mode = True
            request.state.device_uuid = "windows-test-device"
            request.state.cert_username = "windows-test-admin"
            return await call_next(request)

        path = request.url.path

        if not host.startswith(self._admin_host_prefixes) and not (
            self._is_admin_path(path) and self._household_active()
        ):
            return await call_next(request)

        if self._is_bypass_path(path):
            return await call_next(request)

        client_ip = get_client_ip(request)

        get_module_logger(__name__).debug(
            f"FLOW[MIDDLEWARE]: Checking access for IP:{client_ip} path:{path}"
        )

        try:
            passkey = await self._authenticate_passkey(request, client_ip)
            if isinstance(passkey, Response):
                return passkey
            if not passkey:
                denial = await self._authenticate_certificate(request, client_ip)
                if denial is not None:
                    return denial
            return await call_next(request)
        except Exception as error:
            get_module_logger(__name__).error(
                "ADMIN-CERT: Request failed for IP:%s path:%s (%s)",
                client_ip,
                path,
                type(error).__name__,
                exc_info=True,
            )
            return self._authentication_error_response(request)

    async def _authenticate_passkey(
        self, request: Request, client_ip: str
    ) -> bool | Response:
        jwt_token = request.cookies.get("gadnet_access_token")
        if not jwt_token:
            return False
        try:
            from api.auth.middleware import AuthenticationMiddleware

            claims = await AuthenticationMiddleware.authorise_jwt_for_request(
                jwt_token, request
            )

        except Exception as error:
            get_module_logger(__name__).info(
                "ADMIN-CERT: JWT verification failed for IP:%s (%s)",
                client_ip,
                type(error).__name__,
            )
            return False

        if claims and claims.get("auth_method") == "webauthn":
            username = claims.get("username") or claims.get("sub")

            if not await self._is_active_admin(username):
                return self._non_admin_response(request, username, client_ip)

            get_module_logger(__name__).debug(
                f"FLOW[MIDDLEWARE]: WebAuthn admin access granted for {username} IP:{client_ip}"
            )

            request.state.webauthn_admin = True
            request.state.verified_passkey_claims = claims
            request.state.cert_username = username
            request.state.cert_verified = True
            request.state.auth_method = "webauthn"

            _track_active_admin_bg(username)
            await self._maybe_schedule_passkey_rebind(
                username, client_ip, claims.get("webauthn_credential_id")
            )
            return True
        return False

    def _authentication_error_response(self, request: Request) -> Response:
        if self._is_api_request(request):
            return JSONResponse(
                status_code=500,
                content={
                    "error": "authentication_error",
                    "message": "Internal authentication error. Try logging in again.",
                    "login_url": "/auth/login",
                },
            )
        return RedirectResponse(
            url=f"/auth/login?reason=internal_error&redirect={urllib.parse.quote(request.url.path, safe='/')}",
            status_code=303,
        )

    @staticmethod
    async def _lookup_certificate_binding(
        cert_ip_binding_manager: "CertificateIPBindingManager",
        device_uuid: str | None,
        cert_serial: str | None,
    ) -> "CertificateIPBinding | None":
        binding = None
        if device_uuid:
            binding = await cert_ip_binding_manager.get_binding_by_uuid(device_uuid)
        if not binding and cert_serial:
            binding = await cert_ip_binding_manager.get_binding(
                cert_serial, identifier_type="cert"
            )
        return binding

    async def _client_binding_identifiers(
        self,
        request: Request,
        client_ip: str,
        manager: "CertificateIPBindingManager",
    ) -> dict[str, str | None]:
        identifiers = await manager.get_identifiers_for_ip(client_ip)
        if not identifiers.get("certificate_serial") and not identifiers.get(
            "device_uuid"
        ):
            return await self._check_pending_transition(client_ip, request) or {}
        return identifiers

    @staticmethod
    def _binding_lifetime_valid(binding: "CertificateIPBinding") -> bool:
        expires = getattr(binding, "expires_at", None)
        return expires is None or (
            isinstance(expires, datetime)
            and expires.utcoffset() is not None
            and expires > datetime.now(UTC)
        )

    @staticmethod
    def _binding_context_valid(
        binding: "CertificateIPBinding",
        identity: tuple[str | None, str | None],
        client_ip: str,
    ) -> bool:
        device_uuid, cert_serial = identity
        if not isinstance(cert_serial, str) or not cert_serial:
            return False
        if device_uuid is not None and (
            not isinstance(device_uuid, str) or not device_uuid
        ):
            return False
        try:
            if not isinstance(binding.ip_address, str):
                return False
            return (
                binding.certificate_serial == cert_serial
                and binding.device_uuid == device_uuid
                and ipaddress.ip_address(binding.ip_address)
                == ipaddress.ip_address(client_ip)
            )
        except (AttributeError, TypeError, ValueError):
            return False

    def _binding_denial_reason(
        self,
        binding: "CertificateIPBinding",
        identity: tuple[str | None, str | None],
        client_ip: str,
    ) -> str | None:
        if not self._binding_lifetime_valid(binding):
            return "session_expired"
        if identity[1] and not self._binding_context_valid(
            binding, identity, client_ip
        ):
            return "authentication_failed"
        return None

    async def _authenticate_certificate(
        self, request: Request, client_ip: str
    ) -> Response | None:
        path = request.url.path
        try:
            from api.certificates.network import cert_ip_binding_manager
        except ImportError as import_err:
            get_module_logger(__name__).error(
                f"ADMIN-CERT: Failed to import cert_ip_binding_manager: {import_err}. "
                f"Falling back to login redirect for IP:{client_ip}"
            )
            if self._is_api_request(request):
                return JSONResponse(
                    status_code=503,
                    content={
                        "error": "auth_service_unavailable",
                        "message": "Certificate authentication service temporarily unavailable. Use WebAuthn login.",
                        "login_url": "/auth/login",
                    },
                )
            return RedirectResponse(
                url=f"/auth/login?reason=service_unavailable&redirect={urllib.parse.quote(request.url.path, safe='/')}",
                status_code=303,
            )
        identifiers = await self._client_binding_identifiers(
            request, client_ip, cert_ip_binding_manager
        )
        device_uuid = identifiers.get("device_uuid")
        cert_serial = identifiers.get("certificate_serial")
        identity = (device_uuid, cert_serial)
        if not cert_serial and not device_uuid:
            return await self._unbound_certificate_response(request, client_ip)
        binding = await self._lookup_certificate_binding(
            cert_ip_binding_manager, device_uuid, cert_serial
        )
        if not binding:
            return await self._missing_binding_response(
                request, client_ip, device_uuid, cert_serial, cert_ip_binding_manager
            )
        reason = self._binding_denial_reason(binding, identity, client_ip)
        if reason is not None:
            return self._unauthorized_response(request, reason, path)
        if not cert_serial:
            return self._unauthorized_response(request, "certificate_rejected", path)
        revocation = asyncio.create_task(self._check_revocation(cert_serial))
        try:
            denial = await self._verify_bound_transport(request, cert_serial, binding)
            if denial is not None:
                return denial
            if not binding.two_fa_verified:
                return await self._second_factor_response(request, cert_serial)
            if await revocation:
                get_module_logger(__name__).warning(
                    "SECURITY: Certificate revoked: %s...", cert_serial[:16]
                )
                return self._unauthorized_response(
                    request, "certificate_rejected", path
                )
            if (
                await self._verify_jwt_if_present(
                    request, cert_serial, cert_ip_binding_manager
                )
                is False
            ):
                get_module_logger(__name__).warning(
                    "SECURITY: JWT claims invalid for cert:%s...", cert_serial[:16]
                )
                return self._unauthorized_response(
                    request, "authentication_failed", path
                )
            requires_stepup, fp_checked = await self._verify_device_fingerprint(
                request, cert_serial
            )
            if requires_stepup:
                return self._fingerprint_stepup_response(request, cert_serial)
            if not await self._is_active_admin(
                binding.username, expected_uuid=binding.user_uuid
            ):
                return self._non_admin_response(request, binding.username, client_ip)
            reason = self._binding_denial_reason(binding, identity, client_ip)
            if reason is not None:
                return self._unauthorized_response(request, reason, path)
            await self._attach_certificate_identity(
                request,
                client_ip,
                device_uuid,
                cert_serial,
                binding,
                fp_checked,
                cert_ip_binding_manager,
            )
            return None
        finally:
            if not revocation.done():
                revocation.cancel()
            await asyncio.gather(revocation, return_exceptions=True)

    async def _unbound_certificate_response(
        self, request: Request, client_ip: str
    ) -> Response:
        path = request.url.path
        tls_serial = await self._tls_rebind_serial(request)
        if tls_serial:
            get_module_logger(__name__).info(
                f"ADMIN-CERT: TLS client cert {tls_serial[:16]}... presented "
                f"from unbound IP:{client_ip} - redirecting to PIN re-bind"
            )
            if self._is_api_request(request):
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "binding_data_unavailable",
                        "message": "Certificate binding needs re-verification. Please enter your PIN.",
                        "certificate_serial": tls_serial,
                        "verify_url": f"/registration/certificate/verify-pin?cert_serial={tls_serial}&reason=rebind",
                    },
                )
            return RedirectResponse(
                url=f"/registration/certificate/verify-pin?cert_serial={tls_serial}&reason=rebind&redirect={urllib.parse.quote(path, safe='/')}",
                status_code=303,
            )

        get_module_logger(__name__).info(
            f"ADMIN-CERT: No cert binding for IP:{client_ip} - redirecting to login"
        )

        if self._is_api_request(request):
            return _authentication_required(
                "certificate_required",
                "Certificate authentication required for admin access",
            )

        return RedirectResponse(
            url=f"/auth/login?reason=cert_required&redirect={urllib.parse.quote(path, safe='/')}",
            status_code=303,
        )

    async def _missing_binding_response(
        self,
        request: Request,
        client_ip: str,
        device_uuid: str | None,
        cert_serial: str | None,
        manager: "CertificateIPBindingManager",
    ) -> Response:
        path = request.url.path
        try:
            from api.core.database import db

            await db.delete(f"{manager.PREFIX_IP_TO_CERT}:{client_ip}")
        except Exception as heal_err:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: could not clear stale reverse key for {client_ip}: {heal_err}"
            )

        is_passkey = False
        try:
            from api.certificates.network.ip_binding import is_passkey_cert

            if device_uuid:
                is_passkey = await is_passkey_cert(device_uuid)
            if not is_passkey and cert_serial:
                is_passkey = await is_passkey_cert(cert_serial)
        except Exception as pk_err:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: passkey check failed for {client_ip}: {pk_err}"
            )

        if is_passkey:
            get_module_logger(__name__).info(
                f"ADMIN-CERT: Passkey admin with missing binding for IP:{client_ip} "
                f"- redirecting to passkey login"
            )
            if self._is_api_request(request):
                return _authentication_required(
                    "authentication_required", "Please sign in with your passkey."
                )
            return RedirectResponse(
                url=f"/auth/login?reason=session_expired&redirect={urllib.parse.quote(path, safe='/')}",
                status_code=303,
            )

        verify_id = device_uuid or cert_serial
        get_module_logger(__name__).warning(
            f"ADMIN-CERT: Cert binding found in Redis but data missing/corrupted for id:{str(verify_id)[:16]}... "
            f"- redirecting to PIN verification to re-establish binding"
        )

        if self._is_api_request(request):
            return JSONResponse(
                status_code=403,
                content={
                    "error": "binding_data_unavailable",
                    "message": "Certificate binding needs re-verification. Please enter your PIN.",
                    "certificate_serial": verify_id,
                    "verify_url": f"/registration/certificate/verify-pin?cert_serial={verify_id}&reason=rebind",
                },
            )

        return RedirectResponse(
            url=f"/registration/certificate/verify-pin?cert_serial={verify_id}&reason=rebind&redirect={urllib.parse.quote(path, safe='/')}",
            status_code=303,
        )

    async def _verify_bound_transport(
        self, request: Request, cert_serial: str, binding: "CertificateIPBinding"
    ) -> Response | None:
        path = request.url.path
        client_ip = get_client_ip(request)
        tls_valid, tls_error = await self._verify_tls_certificate(
            request, cert_serial, binding.username
        )
        if not tls_valid:
            if tls_error == "no_tls_certificate":
                request.state.tls_cert_verified = False
                await self._note_certificate_not_presented(
                    request, cert_serial, client_ip
                )
                if not await self._has_bound_session(
                    request, cert_serial, binding.username
                ):
                    return self._unauthorized_response(
                        request, "authentication_failed", path
                    )
            else:
                get_module_logger(__name__).warning(
                    f"SECURITY: TLS certificate verification FAILED for IP:{client_ip} "
                    f"cert:{cert_serial[:16]}... reason:{tls_error}"
                )
                return self._unauthorized_response(
                    request, "certificate_rejected", path
                )
        else:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: TLS certificate cryptographically verified for IP:{client_ip} "
                f"cert:{cert_serial[:16]}..."
            )
            request.state.tls_cert_verified = True
            await self._note_certificate_presented(cert_serial, client_ip)

            tls_cert_pem = self._get_tls_peer_cert_pem(request)
            if tls_cert_pem:
                uuid_valid, uuid_error = await self._verify_user_uuid(
                    tls_cert_pem, binding.user_uuid
                )
                if not uuid_valid and uuid_error != "no_uuid_in_cert":
                    get_module_logger(__name__).warning(
                        f"SECURITY: User UUID verification FAILED for IP:{client_ip} "
                        f"cert:{cert_serial[:16]}... reason:{uuid_error}"
                    )
                    return self._unauthorized_response(
                        request, "certificate_rejected", path
                    )
                if uuid_valid:
                    get_module_logger(__name__).debug(
                        f"ADMIN-CERT: User UUID verified for cert:{cert_serial[:16]}..."
                    )
        return None

    async def _second_factor_response(
        self, request: Request, cert_serial: str
    ) -> Response:
        path = request.url.path
        from api.certificates.network.ip_binding import is_passkey_cert

        is_passkey_user = await is_passkey_cert(cert_serial)

        if is_passkey_user:
            get_module_logger(__name__).info(
                f"FLOW[MIDDLEWARE]: Passkey binding without 2FA for cert:{cert_serial[:16]}... "
                f"redirecting to login (not verify-pin)"
            )
            redirect_url = f"/auth/login?reason=session_expired&redirect={urllib.parse.quote(path, safe='/')}"
        else:
            get_module_logger(__name__).info(
                f"FLOW[MIDDLEWARE]: 2FA required for cert:{cert_serial[:16]}... "
                f"redirecting to verify-pin"
            )
            redirect_url = f"/registration/certificate/verify-pin?cert_serial={cert_serial}&redirect={urllib.parse.quote(path, safe='/')}"

        if self._is_api_request(request):
            if is_passkey_user:
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "session_expired",
                        "message": "WebAuthn session expired. Please re-authenticate with passkey.",
                        "login_url": "/auth/login",
                    },
                )
            return JSONResponse(
                status_code=403,
                content={
                    "error": "2fa_required",
                    "message": "Two-factor authentication required",
                    "certificate_serial": cert_serial,
                    "verify_url": f"/registration/certificate/verify-pin?cert_serial={cert_serial}",
                },
            )

        return RedirectResponse(url=redirect_url, status_code=303)

    def _fingerprint_stepup_response(
        self, request: Request, cert_serial: str
    ) -> Response:
        path = request.url.path
        if self._is_api_request(request):
            return JSONResponse(
                status_code=403,
                content={
                    "error": "fingerprint_mismatch",
                    "message": "Device verification required. Please re-authenticate.",
                    "certificate_serial": cert_serial,
                    "verify_url": f"/registration/certificate/verify-pin?cert_serial={cert_serial}&reason=fingerprint",
                },
            )
        return RedirectResponse(
            url=f"/registration/certificate/verify-pin?cert_serial={cert_serial}&reason=fingerprint&redirect={urllib.parse.quote(path, safe='/')}",
            status_code=303,
        )

    async def _attach_certificate_identity(
        self,
        request: Request,
        client_ip: str,
        device_uuid: str | None,
        cert_serial: str,
        binding: "CertificateIPBinding",
        fp_checked: bool,
        manager: "CertificateIPBindingManager",
    ) -> None:
        request.state.device_uuid = device_uuid
        request.state.cert_serial = cert_serial
        request.state.cert_binding = binding
        request.state.cert_username = binding.username
        request.state.cert_verified = True
        request.state.fingerprint_verified = fp_checked

        identifier = device_uuid or cert_serial
        await self._extend_transition_token_if_setup_ap(identifier, client_ip)

        if device_uuid:
            await manager.touch(device_uuid, identifier_type="uuid")
        elif cert_serial:
            await manager.touch(cert_serial, identifier_type="cert")

        _track_active_admin_bg(binding.username)

    @staticmethod
    def _is_admin_path(path: str) -> bool:
        return path == "/admin" or path.startswith("/admin/")

    @staticmethod
    def _household_active() -> bool:
        from ...core.admin_state import household_surface_active

        return household_surface_active()

    async def _tls_rebind_serial(self, request: Request) -> str | None:
        try:
            pem = self._get_tls_peer_cert_pem(request)
            if not pem:
                return None
            from cryptography import x509

            serial = str(x509.load_pem_x509_certificate(pem.encode()).serial_number)

            from api.core.database import db

            pin_record = await db.get(f"cert_pin:{serial}")
            if not pin_record:
                return None
            if pin_record.get("status") == "revoked":
                return None
            if pin_record.get("two_fa_method") == "passkey" or not pin_record.get(
                "pin_hash"
            ):
                return None

            ok, reason = await self._verify_tls_certificate(
                request, serial, pin_record.get("username")
            )
            if not ok:
                get_module_logger(__name__).warning(
                    f"ADMIN-CERT: TLS cert {serial[:16]}... from unbound IP rejected: {reason}"
                )
                return None
            if await self._check_revocation(serial):
                return None
            return serial
        except Exception as e:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: TLS re-bind probe failed: {e}"
            )
            return None

    def _get_tls_peer_cert_pem(self, request: Request) -> str | None:
        from api.certificates.tls_peer import get_tls_peer_cert_pem

        return get_tls_peer_cert_pem(request)

    async def _maybe_schedule_passkey_rebind(
        self, username: str | None, client_ip: str, credential_id: str | None = None
    ) -> None:
        if not username:
            return
        try:
            from api.certificates.network import cert_ip_binding_manager

            ids = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip) or {}
            if ids.get("certificate_serial") or ids.get("device_uuid"):
                return
            from api.auth.services.passkey_rebind import schedule_session_rebind

            if credential_id:
                await schedule_session_rebind(username, client_ip, credential_id)
            else:
                await schedule_session_rebind(username, client_ip)
        except Exception as err:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: passkey rebind check for {client_ip} failed: {err}"
            )

    async def _verify_user_uuid(
        self, cert_pem: str, expected_uuid: str | None
    ) -> tuple[bool, str | None]:
        try:
            from api.certificates import certificate_manager

            cert_uuid = certificate_manager.extract_user_uuid_from_cert(cert_pem)

            if not cert_uuid:
                get_module_logger(__name__).debug(
                    "ADMIN-CERT: Certificate has no embedded UUID (old certificate)"
                )
                return False, "no_uuid_in_cert"

            if not expected_uuid:
                get_module_logger(__name__).debug(
                    f"ADMIN-CERT: Binding has no UUID for comparison, cert has UUID: {cert_uuid[:8]}..."
                )
                return True, None

            if cert_uuid != expected_uuid:
                get_module_logger(__name__).warning(
                    f"ADMIN-CERT: UUID mismatch! cert_uuid={cert_uuid[:8]}... "
                    f"expected={expected_uuid[:8]}..."
                )
                return False, "uuid_mismatch"

            return True, None

        except Exception as e:
            get_module_logger(__name__).error(
                f"ADMIN-CERT: UUID verification error: {e}"
            )
            return True, None

    async def _note_certificate_not_presented(
        self, request: Request, cert_serial: str, client_ip: str
    ) -> None:
        try:
            from api.certificates.mtls_mode import mtls_active
            from api.certificates.network.ip_binding import is_passkey_cert
            from api.core.database import db

            if not mtls_active() or await is_passkey_cert(cert_serial):
                return
            now = datetime.now(UTC).isoformat()
            await db.set(
                f"cert_presented:{cert_serial}",
                {
                    "presented": False,
                    "ip": client_ip,
                    "ts": now,
                    "user_agent": request.headers.get("user-agent", "")[:120],
                },
                expire=CERT_PRESENTED_TTL_SECONDS,
            )
            if await db.set_nx(f"cert_not_presented:{cert_serial}", now, expire=3600):
                get_module_logger(__name__).info(
                    f"ADMIN-CERT: certificate admin at {client_ip} requires session "
                    f"proof — the listener asked for certificate "
                    f"{cert_serial[:16]}... and the browser presented none. An "
                    "address change (Wi-Fi apply, MAC rotation) will need it."
                )
        except Exception as note_err:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: could not record cert-not-presented state: {note_err}"
            )

    async def _note_certificate_presented(
        self, cert_serial: str, client_ip: str
    ) -> None:
        try:
            from api.core.database import db

            await db.set(
                f"cert_presented:{cert_serial}",
                {
                    "presented": True,
                    "ip": client_ip,
                    "ts": datetime.now(UTC).isoformat(),
                },
                expire=CERT_PRESENTED_TTL_SECONDS,
            )
            await db.delete(f"cert_not_presented:{cert_serial}")
        except Exception as note_err:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: could not record cert-presented state: {note_err}"
            )

    async def _verify_tls_certificate(
        self,
        request: Request,
        expected_cert_serial: str,
        expected_username: str | None = None,
    ) -> tuple[bool, str | None]:
        from api.certificates.tls_peer import verify_peer_cert_for

        pem = self._get_tls_peer_cert_pem(request)
        if pem is None:
            return False, "no_tls_certificate"
        verdict = await verify_peer_cert_for(
            pem, expected_cert_serial, expected_username
        )
        if verdict[0]:
            get_module_logger(__name__).info(
                "ADMIN-CERT: TLS certificate verified successfully serial=%s... user=%s",
                expected_cert_serial[:16],
                expected_username,
            )
        return verdict

    @staticmethod
    async def _is_active_admin(
        username: str | None, *, expected_uuid: str | None = None
    ) -> bool:
        if not isinstance(username, str) or not username:
            return False
        try:
            from api.auth.dependencies import get_user_by_username

            row = await get_user_by_username(username)
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"ADMIN-CERT: role lookup failed for {username}: {exc}"
            )
            return False
        if not isinstance(row, dict) or row.get("username") != username:
            return False
        if row.get("is_active", True) is not True:
            return False
        if expected_uuid is not None and (
            not isinstance(expected_uuid, str)
            or not expected_uuid
            or not isinstance(row.get("uuid"), str)
            or row["uuid"] != expected_uuid
        ):
            return False
        roles = row.get("roles")
        return isinstance(roles, list) and "admin" in roles

    def _non_admin_response(self, request: Request, username: str | None, ip: str):
        get_module_logger(__name__).warning(
            f"ADMIN-CERT: passkey session of non-admin '{username}' refused on "
            f"admin host (IP:{ip} path:{request.url.path})"
        )
        if self._is_api_request(request) or request.url.path.startswith("/admin/api/"):
            return JSONResponse(
                status_code=403,
                content={
                    "error": "admin_role_required",
                    "message": "This account is not an administrator.",
                },
            )
        return RedirectResponse(url="/member/", status_code=303)

    def _is_api_request(self, request: Request) -> bool:
        accept = request.headers.get("accept", "")
        content_type = request.headers.get("content-type", "")

        return (
            "application/json" in accept
            or "application/json" in content_type
            or request.url.path.startswith("/api/")
        )

    def _unauthorized_response(self, request: Request, reason: str, redirect_path: str):
        if self._is_api_request(request):
            return _authentication_required(
                reason, "Certificate authentication required"
            )

        return RedirectResponse(
            url=f"/auth/login?reason={reason}&redirect={urllib.parse.quote(redirect_path, safe='/')}",
            status_code=303,
        )

    async def _check_revocation(self, cert_serial: str, max_retries: int = 3) -> bool:
        import asyncio
        import time

        MIN_RESPONSE_TIME = 0.05
        start_time = time.monotonic()

        result = await self._do_revocation_check(cert_serial, max_retries)

        elapsed = time.monotonic() - start_time
        if elapsed < MIN_RESPONSE_TIME:
            await asyncio.sleep(MIN_RESPONSE_TIME - elapsed)

        return result

    async def _do_revocation_check(self, cert_serial: str, max_retries: int) -> bool:
        import asyncio

        db = _get_db()
        last_error = None

        for attempt in range(max_retries):
            try:
                revocation_key = f"cert_revoked:{cert_serial}"
                crl_key = f"crl_entry:{cert_serial}"
                results = await asyncio.gather(
                    db.get(revocation_key),
                    db.get(crl_key),
                    return_exceptions=True,
                )
                revoked = results[0]
                crl_entry = results[1]

                if isinstance(revoked, BaseException):
                    raise revoked
                if isinstance(crl_entry, BaseException):
                    raise crl_entry

                if revoked:
                    get_module_logger(__name__).info(
                        f"ADMIN-CERT: Certificate {cert_serial[:16]}... is revoked"
                    )
                    return True

                if crl_entry:
                    get_module_logger(__name__).info(
                        f"ADMIN-CERT: Certificate {cert_serial[:16]}... found in CRL"
                    )
                    return True

                return False

            except Exception as e:
                last_error = e
                get_module_logger(__name__).warning(
                    f"ADMIN-CERT: Revocation check failed (attempt {attempt + 1}/{max_retries}): {e}"
                )
                if attempt < max_retries - 1:
                    await asyncio.sleep(0.1)

        get_module_logger(__name__).error(
            f"ADMIN-CERT: Revocation check failed after {max_retries} attempts for "
            f"cert:{cert_serial[:16]}... - DENYING ACCESS (fail closed). Error: {last_error}"
        )
        return True

    @staticmethod
    def _jwt_is_merely_expired(jwt_token: str) -> bool:
        try:
            import jwt as _jwt

            from ...auth.tokens.manager import token_kind_ok
            from ...core.config import get_config

            security_cfg = get_config().security
            claims = _jwt.decode(
                jwt_token,
                security_cfg.JWT_SECRET_KEY,
                algorithms=[security_cfg.JWT_ALGORITHM],
                audience=security_cfg.JWT_AUDIENCE,
                issuer=security_cfg.JWT_ISSUER,
                options={
                    "require": ["exp", "iat", "aud", "iss"],
                    "verify_exp": False,
                },
            )
            return token_kind_ok(jwt_token, claims, "access")
        except Exception:
            return False

    async def _has_bound_session(
        self, request: Request, cert_serial: str, username: str
    ) -> bool:
        from api.auth.middleware import AuthenticationMiddleware

        token = request.cookies.get("gadnet_access_token")
        if not token:
            header = request.headers.get("authorization", "")
            token = header[7:] if header.lower().startswith("bearer ") else None
        if not token:
            return False
        try:
            claims = await AuthenticationMiddleware.authorise_jwt_for_request(
                token, request
            )
            return bool(
                claims
                and isinstance(claims.get("sid"), str)
                and bool(claims["sid"])
                and (claims.get("username") or claims.get("sub")) == username
                and claims.get("certificate_serial") == cert_serial
                and claims.get("2fa_verified") is True
            )
        except Exception:
            return False

    async def _verify_jwt_if_present(
        self, request: Request, cert_serial: str, cert_ip_binding_manager
    ) -> bool | None:
        try:
            jwt_token = request.cookies.get("gadnet_access_token")

            if not jwt_token:
                auth_header = request.headers.get("authorization", "")
                if auth_header.startswith("Bearer "):
                    jwt_token = auth_header[7:]

            if not jwt_token:
                return None

            return await self._verify_certificate_jwt(
                jwt_token, cert_serial, cert_ip_binding_manager
            )

        except Exception as e:
            get_module_logger(__name__).warning(
                f"ADMIN-CERT: JWT verification error: {e}"
            )
            return None

    async def _verify_certificate_jwt(
        self,
        jwt_token: str,
        cert_serial: str,
        cert_ip_binding_manager: "CertificateIPBindingManager",
    ) -> bool | None:
        from api.core.lazy import get_security_manager

        claims = get_security_manager().verify_jwt_token(jwt_token)
        if claims is not None and claims.get("type", "access") != "access":
            get_module_logger(__name__).warning(
                "ADMIN-CERT: non-access JWT presented as the session token - denying"
            )
            return False
        if claims is None:
            if self._jwt_is_merely_expired(jwt_token):
                get_module_logger(__name__).debug(
                    "ADMIN-CERT: JWT expired but otherwise authentic - "
                    "treating as absent; certificate stands on its own"
                )
                return None
            get_module_logger(__name__).warning(
                "ADMIN-CERT: JWT present but failed signature/audience/issuer "
                "validation - denying"
            )
            return False

        jwt_cert_serial = claims.get("certificate_serial")
        jwt_2fa_verified = claims.get("2fa_verified", False)

        if not jwt_cert_serial:
            return None

        is_valid = await cert_ip_binding_manager.verify_jwt_claims(
            certificate_serial=cert_serial,
            jwt_cert_serial=jwt_cert_serial,
            jwt_2fa_verified=jwt_2fa_verified,
        )

        return is_valid

    async def _verify_device_fingerprint(
        self, request: Request, cert_serial: str
    ) -> tuple[bool, bool]:
        try:
            from api.core.config import get_config

            config = get_config()

            if not getattr(config.security, "DEVICE_FINGERPRINTING_ENABLED", True):
                return (False, False)

            from api.devices.fingerprinting import (
                FingerprintFactors,
                FingerprintVerifyResult,
                device_fingerprint_manager,
            )

            headers = {k.lower(): v for k, v in request.headers.items()}
            factors = FingerprintFactors.from_request_headers(headers)

            device_uuid_val = getattr(request.state, "device_uuid", None) or cert_serial
            result, confidence = await device_fingerprint_manager.verify_fingerprint(
                device_uuid=device_uuid_val,
                factors=factors,
                client_ip=get_client_ip(request),
                certificate_serial=cert_serial,
            )

            _record_ua_os_in_background(get_client_ip(request), headers)

            if result == FingerprintVerifyResult.NEW_DEVICE:
                await device_fingerprint_manager.register_fingerprint(
                    device_uuid=device_uuid_val,
                    factors=factors,
                    client_ip=get_client_ip(request),
                    certificate_serial=cert_serial,
                )
                get_module_logger(__name__).info(
                    f"ADMIN-CERT: Registered new device fingerprint for cert:{cert_serial[:16]}..."
                )
                return (False, True)

            return self._fingerprint_stepup_result(result, confidence, cert_serial)

        except Exception as e:
            get_module_logger(__name__).warning(
                f"ADMIN-CERT: Fingerprint verification error: {e}"
            )
            return (False, False)

    @staticmethod
    def _fingerprint_stepup_result(
        result: "FingerprintVerifyResult", confidence: float, cert_serial: str
    ) -> tuple[bool, bool]:
        from api.devices.fingerprinting import (
            STEPUP_AUTH_THRESHOLD,
            FingerprintVerifyResult,
        )

        if result == FingerprintVerifyResult.MATCH:
            return (False, True)

        if result == FingerprintVerifyResult.PARTIAL_MATCH:
            get_module_logger(__name__).info(
                f"ADMIN-CERT: Partial fingerprint match for cert:{cert_serial[:16]}... "
                f"confidence:{confidence:.2f}"
            )
            return (False, True)

        if result == FingerprintVerifyResult.MISMATCH:
            if confidence < STEPUP_AUTH_THRESHOLD:
                get_module_logger(__name__).warning(
                    f"ADMIN-CERT: Fingerprint mismatch for cert:{cert_serial[:16]}... "
                    f"confidence:{confidence:.2f} - requiring step-up auth"
                )
                return (True, True)

            get_module_logger(__name__).warning(
                f"ADMIN-CERT: Fingerprint mismatch for cert:{cert_serial[:16]}... "
                f"confidence:{confidence:.2f} - below CONFIDENCE_HIGH but at or "
                f"above STEPUP_AUTH_THRESHOLD, allowing without step-up"
            )
            return (False, True)

        return (False, False)

    async def _extend_transition_token_if_setup_ap(
        self, cert_serial: str, client_ip: str
    ) -> None:
        try:
            from api.core.config import is_setup_ap_ip

            if not is_setup_ap_ip(client_ip):
                return

            from api.auth.services import zone_assigner

            extended = await zone_assigner.extend_transition_token(cert_serial)

            if extended:
                get_module_logger(__name__).debug(
                    f"ADMIN-CERT: Extended transition token for cert:{cert_serial[:16]}... "
                    f"(Setup AP IP: {client_ip})"
                )

        except Exception as e:
            get_module_logger(__name__).debug(
                f"ADMIN-CERT: Failed to extend transition token: {e}"
            )

    async def _check_pending_transition(
        self, client_ip: str, request: Request | None = None
    ) -> dict | None:
        if request is None:
            return None
        try:
            from api.certificates.network import cert_ip_binding_manager
            from api.registration.certificate._helpers.token_utils import (
                verified_certificate_account,
            )

            binding = await cert_ip_binding_manager.get_pending_binding(client_ip)
            if binding is None:
                return None
            async with verified_certificate_account(
                binding.username, require_admin=True, expected_uuid=binding.user_uuid
            ):
                if await self._check_revocation(binding.certificate_serial):
                    return None
                if (
                    await self._verify_bound_transport(
                        request, binding.certificate_serial, binding
                    )
                    is not None
                ):
                    return None
                return await cert_ip_binding_manager.consume_pending_binding(
                    client_ip, binding
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "ADMIN-CERT: Pending transition could not be confirmed: %s", exc
            )
            return None
