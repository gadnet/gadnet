#!/usr/bin/env python3

import asyncio
import base64
import io
import json
import secrets
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..network.wireless.setup_ap import SetupAPManager

import qrcode
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from PIL import Image, ImageDraw, ImageFont
from pydantic import BaseModel

from ..auth.models import QRSetupRequest, User
from ..core.config import SYSTEM_CONFIG, get_config
from ..core.database import db
from ..core.db_utils.constants import mac_cert_binding_key
from ..core.exceptions import QRCodeError
from ..i18n import _
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from ._bg_tasks import spawn_bg as _spawn_bg_impl

_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _spawn_bg(coro, name: str) -> asyncio.Task:
    return _spawn_bg_impl(coro, name, registry=_BACKGROUND_TASKS, module_name=__name__)


class _AdminFlagWriteError(RuntimeError):
    pass


class SetupQRCode(BaseModel):

    request_id: str
    qr_data: str
    setup_url: str
    expires_at: datetime
    device_info: dict[str, Any]


class DeviceSetupData(BaseModel):

    setup_id: str
    server_url: str
    device_name: str
    network_info: dict[str, Any]
    expires_at: str
    challenge_nonce: str
    pin_required: bool = True
    pin_length: int = 6


async def _setup_pin_limit_message(setup_id: str, client_ip: str) -> str | None:
    from ..core.config import _get_system_value
    from ..infrastructure.middleware.rate_limiting import (
        RateLimitStatus,
        unified_rate_limiter,
    )
    from ..infrastructure.middleware.rate_limiting.types import parse_rate_limit
    from ..infrastructure.setup import is_pre_admin_phase

    if await is_pre_admin_phase():
        return None

    checks = [
        (
            f"setup_pin_per_ip:{client_ip}:{setup_id}",
            "SETUP_PIN_PER_IP_RATE",
            "60/minute",
            "per-ip",
        ),
        (
            f"setup_pin_per_session:{setup_id}",
            "SETUP_PIN_PER_SESSION_RATE",
            "300/minute",
            "per-session",
        ),
    ]
    for rate_key, config_key, default_rate, label in checks:
        max_requests, window_seconds = parse_rate_limit(
            _get_system_value(config_key, default_rate)
        )
        rate_status, rate_details = await unified_rate_limiter.check_rate_limit(
            identifier=rate_key,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )
        if rate_status != RateLimitStatus.ALLOWED:
            retry_after = rate_details.get("retry_after_seconds", 60)
            get_module_logger(__name__).warning(
                f"PIN rate limit ({label}) exceeded for setup "
                f"{setup_id} from {client_ip}"
            )
            return _("Too many attempts. Please wait %(seconds)s seconds.") % {
                "seconds": retry_after
            }
    return None


def _load_setup_rsa_key(
    device_public_key_pem: str, setup_id: str, client_ip: str
) -> tuple[rsa.RSAPublicKey | None, str]:
    try:
        device_public_key = serialization.load_pem_public_key(
            device_public_key_pem.encode()
        )

        if not isinstance(device_public_key, rsa.RSAPublicKey):
            get_module_logger(__name__).warning(
                f"Rejected non-RSA public key for setup {setup_id} from {client_ip}"
            )
            return None, "Only RSA keys are supported"

        if device_public_key.key_size < 2048:
            get_module_logger(__name__).warning(
                f"Rejected weak RSA key ({device_public_key.key_size} bits) "
                f"for setup {setup_id} from {client_ip}"
            )
            return None, "RSA key must be at least 2048 bits"

        if device_public_key.key_size > 8192:
            get_module_logger(__name__).warning(
                f"Rejected oversized RSA key ({device_public_key.key_size} bits) "
                f"for setup {setup_id} from {client_ip}"
            )
            return None, "RSA key must not exceed 8192 bits"

        return device_public_key, ""
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to load device public key: {e}", exc_info=True
        )
        return None, "Invalid device public key format"


async def _verify_setup_key_challenge(
    setup_id: str,
    client_ip: str,
    challenge: str,
    signed_challenge: str,
    device_public_key: rsa.RSAPublicKey,
    device_public_key_pem: str,
) -> tuple[bool, str]:
    try:
        challenge_message = challenge.encode()
        signature_bytes = base64.b64decode(signed_challenge)

        device_public_key.verify(
            signature_bytes,
            challenge_message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

        get_module_logger(__name__).info(
            f"PIN and public key verification successful for setup: {setup_id}"
        )

        await audit_logger.log_security_event(
            event_type="device_key_verified",
            username="setup_device",
            ip_address=client_ip,
            details={
                "success": True,
                "method": "rsa_signature",
                "setup_id": setup_id,
                "key_size": device_public_key.key_size,
            },
            severity="low",
        )

        try:
            await db.set(
                f"setup_verified_key:{setup_id}",
                {
                    "device_public_key": device_public_key_pem,
                    "pin_verified": True,
                    "verified_at": datetime.now(UTC).isoformat(),
                    "client_ip": client_ip,
                },
                expire=300,
            )
        except Exception as db_error:
            get_module_logger(__name__).error(
                f"Redis error storing verified key: {db_error}", exc_info=True
            )
            return False, "Failed to store verification. Please try again."

        return True, "PIN and public key verified successfully"

    except Exception as e:
        get_module_logger(__name__).warning(
            f"Challenge signature verification failed: {e}", exc_info=True
        )

        try:
            await audit_logger.log_security_event(
                event_type="device_key_verification_failed",
                username="setup_device",
                ip_address=client_ip,
                details={
                    "success": False,
                    "method": "rsa_signature",
                    "setup_id": setup_id,
                    "error": str(e),
                    "threat_type": "invalid_signature",
                },
                severity="medium",
            )
        except Exception as audit_err:
            get_module_logger(__name__).error(
                f"Canonical audit mirror failed for "
                f"device_key_verification_failed: {audit_err}"
            )

        return (
            False,
            "Signature verification failed. Invalid challenge response.",
        )


class SetupManager:

    RSA_KEY_SIZE = 2048

    def __init__(self):
        config = get_config()
        self.https_port = getattr(config.network, "GADNET_PORT", 8443)

        gadnet_hostname = SYSTEM_CONFIG.get("GADNET_HOSTNAME", "gadnet.lan")
        self.gadnet_hostname = gadnet_hostname
        self.setup_domain = f"setup.{gadnet_hostname}"
        self.base_url = f"https://{self.setup_domain}:{self.https_port}"

        self.setup_timeout_minutes = config.network.SETUP_AP_TIMEOUT_MINUTES

    async def generate_setup_qr(
        self, device_info: dict[str, Any], admin_username: str
    ) -> SetupQRCode:
        try:
            challenge_nonce = secrets.token_urlsafe(32)

            setup_request = QRSetupRequest(
                device_info=device_info,
                ip_address=device_info.get("ip_address", "unknown"),
            )

            setup_data = DeviceSetupData(
                setup_id=setup_request.request_id,
                server_url=self.base_url,
                device_name=device_info.get("hostname", "Unknown Device"),
                network_info={
                    "router_ip": get_config().network.ROUTER_IP,
                    "admin_portal": f"https://admin.{self.gadnet_hostname}",
                },
                expires_at=setup_request.expires_at.isoformat(),  # pylint: disable=no-member
                challenge_nonce=challenge_nonce,
                pin_required=True,
                pin_length=6,
            )

            await db.set(
                f"setup_challenge:{setup_request.request_id}",
                {
                    "nonce": challenge_nonce,
                    "admin_username": admin_username,
                    "created_at": datetime.now(UTC).isoformat(),
                },
                expire=self.setup_timeout_minutes * 60,
            )

            qr_image = await self._create_branded_qr_code(setup_data.model_dump())

            img_buffer = io.BytesIO()
            qr_image.save(img_buffer, format="PNG")
            qr_base64 = base64.b64encode(img_buffer.getvalue()).decode()

            setup_url = f"{self.base_url}/admin/setup/{setup_request.request_id}"

            await db.set(
                f"setup_request:{setup_request.request_id}",
                setup_request.model_dump(),
                expire=self.setup_timeout_minutes * 60,
            )

            result = SetupQRCode(
                request_id=setup_request.request_id,
                qr_data=qr_base64,
                setup_url=setup_url,
                expires_at=setup_request.expires_at,
                device_info=device_info,
            )

            get_module_logger(__name__).info(
                f"Generated setup QR code for device {device_info.get('hostname')} by {admin_username}"
            )

            await audit_logger.log_security_event(
                event_type="setup_session_created",
                username=admin_username,
                ip_address=device_info.get("ip_address", "unknown"),
                details={
                    "success": True,
                    "method": "qr_code",
                    "setup_id": setup_request.request_id,
                    "device_name": device_info.get("hostname", "Unknown"),
                    "expires_at": setup_request.expires_at.isoformat(),  # pylint: disable=no-member
                },
                severity="low",
            )

            return result

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error generating setup QR code: {e}", exc_info=True
            )
            raise QRCodeError(f"Failed to generate QR code: {e!s}")

    async def _create_branded_qr_code(self, data: dict[str, Any]) -> Image.Image:
        try:
            qr_data = json.dumps(data)

            qr = qrcode.QRCode(
                version=1,
                error_correction=qrcode.constants.ERROR_CORRECT_M,
                box_size=get_config().pwa.QR_CODE_SIZE // 25,
                border=get_config().pwa.QR_CODE_BORDER,
            )
            qr.add_data(qr_data)
            qr.make(fit=True)

            qr_img = qr.make_image(fill_color="black", back_color="white")

            qr_img = qr_img.convert("RGB")

            img_width, img_height = qr_img.size

            branded_img = Image.new("RGB", (img_width + 60, img_height + 100), "white")

            branded_img.paste(qr_img, (30, 50))

            draw = ImageDraw.Draw(branded_img)

            try:
                title_font = ImageFont.truetype(
                    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf", 24
                )
                subtitle_font = ImageFont.truetype(
                    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
                    16,
                )
            except OSError:
                title_font = ImageFont.load_default()
                subtitle_font = ImageFont.load_default()

            title_text = SYSTEM_CONFIG.get("DEFAULT_HOSTNAME", "gadnet")
            title_bbox = draw.textbbox((0, 0), title_text, font=title_font)
            title_width = title_bbox[2] - title_bbox[0]
            title_x = (branded_img.width - title_width) // 2
            draw.text((title_x, 10), title_text, fill="#1f2937", font=title_font)

            subtitle_text = "Zero Trust Network"
            subtitle_bbox = draw.textbbox((0, 0), subtitle_text, font=subtitle_font)
            subtitle_width = subtitle_bbox[2] - subtitle_bbox[0]
            subtitle_x = (branded_img.width - subtitle_width) // 2
            draw.text(
                (subtitle_x, 35), subtitle_text, fill="#6b7280", font=subtitle_font
            )

            footer_text = "Scan to connect device"
            footer_bbox = draw.textbbox((0, 0), footer_text, font=subtitle_font)
            footer_width = footer_bbox[2] - footer_bbox[0]
            footer_x = (branded_img.width - footer_width) // 2
            footer_y = img_height + 60
            draw.text(
                (footer_x, footer_y), footer_text, fill="#6b7280", font=subtitle_font
            )

            return branded_img

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error creating branded QR code: {e}", exc_info=True
            )
            qr = qrcode.QRCode(
                version=1, error_correction=qrcode.constants.ERROR_CORRECT_M
            )
            qr.add_data(json.dumps(data))
            qr.make(fit=True)
            return qr.make_image(fill_color="black", back_color="white")

    async def verify_pin_and_public_key(
        self,
        setup_id: str,
        pin: str,
        device_public_key_pem: str,
        signed_challenge: str,
        client_ip: str = "unknown",
    ) -> tuple[bool, str]:
        try:
            from ..infrastructure.setup import setup_pin_manager

            limited = await _setup_pin_limit_message(setup_id, client_ip)
            if limited is not None:
                return False, limited

            pin_valid, pin_message, _retry_after = await setup_pin_manager.validate_pin(
                setup_id=setup_id, entered_pin=pin, client_ip=client_ip
            )
            if not pin_valid:
                get_module_logger(__name__).warning(
                    f"PIN validation failed for setup {setup_id}: {pin_message}"
                )
                return False, pin_message

            try:
                challenge_data = await db.get(f"setup_challenge:{setup_id}")
            except Exception as db_error:
                get_module_logger(__name__).error(
                    f"Redis error getting challenge data: {db_error}", exc_info=True
                )
                return False, "Service temporarily unavailable. Please try again."
            if not challenge_data:
                return False, "Setup challenge not found or expired"

            nonce = challenge_data["nonce"]
            public_key, error = _load_setup_rsa_key(
                device_public_key_pem, setup_id, client_ip
            )
            if public_key is None:
                return False, error
            return await _verify_setup_key_challenge(
                setup_id,
                client_ip,
                f"{nonce}:{pin}",
                signed_challenge,
                public_key,
                device_public_key_pem,
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error in PIN and public key verification: {e}", exc_info=True
            )
            return False, "Verification failed"

    async def complete_device_setup(
        self, setup_id: str, device_registration: dict[str, Any], user: User
    ) -> tuple[bool, str]:
        try:
            setup_data = await db.get(f"setup_request:{setup_id}")
            if not setup_data:
                return False, "Setup request not found or expired"

            setup_request = QRSetupRequest(**setup_data)

            if setup_request.completed:
                return False, "Setup already completed"

            if setup_request.is_expired:
                await db.delete(f"setup_request:{setup_id}")
                return False, "Setup request expired"

            verified_key_data = await db.get(f"setup_verified_key:{setup_id}")
            if not verified_key_data or not verified_key_data.get("pin_verified"):
                return (
                    False,
                    "PIN and public key verification required before device registration",
                )

            required_fields = ["device_name", "mac_address"]
            missing_fields = [
                field for field in required_fields if field not in device_registration
            ]
            if missing_fields:
                return False, f"Missing required fields: {', '.join(missing_fields)}"

            from ..auth.models import Device

            device = Device(
                device_id=f"setup_{setup_id}",
                mac_address=device_registration["mac_address"],
                device_name=device_registration["device_name"],
                device_type=device_registration.get("device_type", "unknown"),
                owner_username=user.username,
                device_fingerprint=device_registration.get("device_fingerprint", ""),
                allowed_zones=device_registration.get("allowed_zones", ["guest"]),
                is_trusted=False,
            )

            await db.set(f"devices:{device.device_id}", device.model_dump())

            setup_request.completed = True
            await db.set(
                f"setup_request:{setup_id}", setup_request.model_dump(), expire=3600
            )

            get_module_logger(__name__).info(
                f"Device setup completed: {device.device_name} ({device.mac_address}) by {user.username}"
            )

            return True, f"Device {device.device_name} registered successfully"

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error completing device setup: {e}", exc_info=True
            )
            return False, f"Setup failed: {e!s}"

    async def get_setup_status(self, setup_id: str) -> dict[str, Any] | None:
        try:
            setup_data = await db.get(f"setup_request:{setup_id}")
            if not setup_data:
                return None

            setup_request = QRSetupRequest(**setup_data)

            return {
                "setup_id": setup_id,
                "device_info": setup_request.device_info,
                "created_at": setup_request.created_at,
                "expires_at": setup_request.expires_at,
                "completed": setup_request.completed,
                "is_expired": setup_request.is_expired,
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting setup status: {e}", exc_info=True
            )
            return None

    async def _emit_authenticator_missing_audit(
        self, username: str, reason: str
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="admin_authenticator_missing",
                username=username,
                severity="critical",
                details={
                    "reason": reason,
                    "phase": "complete_initial_admin_setup",
                    "outcome": "aborted_finalize",
                },
            )
        except Exception as _audit_exc:
            get_module_logger(__name__).warning(
                f"admin_authenticator_missing audit emit failed: {_audit_exc}"
            )

    async def _verify_admin_authenticator_or_raise(self, username: str) -> None:
        user_data = await db.get_user_safe(username)
        if not user_data or not user_data.get("uuid"):
            await self._emit_authenticator_missing_audit(
                username, "admin user row missing or has no uuid"
            )
            raise RuntimeError(
                "admin authenticator gate: user row not retrievable — "
                "aborting finalize"
            )

        has_authenticator = False

        try:
            from ..auth.webauthn import WebAuthnManager

            creds = await WebAuthnManager().get_user_credentials(username)
            if creds:
                has_authenticator = True
        except Exception as _cred_exc:
            get_module_logger(__name__).warning(
                f"admin authenticator gate: credential lookup failed for "
                f"{username}: {_cred_exc}"
            )

        if not has_authenticator and user_data.get("auth_method") == "certificate":
            cert_serial = user_data.get("certificate_serial")
            if cert_serial and await db.get(f"cert_pin:{cert_serial}"):
                has_authenticator = True

        if not has_authenticator:
            await self._emit_authenticator_missing_audit(
                username,
                "no retrievable passkey credential or certificate 2FA record",
            )
            raise RuntimeError(
                "admin authenticator gate: no usable authenticator — "
                "aborting finalize"
            )

    async def complete_initial_admin_setup(
        self,
        username: str,
        client_ip: str | None = None,
        connection_type: str | None = None,
    ) -> bool:
        from time import monotonic

        from ..monitoring.metrics import transition_seconds

        _phase_b_start = monotonic()
        try:
            from ..network import setup_ap_manager

            get_module_logger(__name__).info(
                f"Completing initial admin setup for: {username}"
            )
            connection_type = self._initial_admin_connection_type(
                setup_ap_manager, client_ip, connection_type
            )
            is_setup_ap = connection_type in ("wifi", "wifi-bridged")
            get_module_logger(__name__).info(
                f"Admin connection type: {connection_type} (client_ip={client_ip})"
            )
            await db.set("setup:admin_connection_type", connection_type, expire=86400)
            await self._verify_admin_authenticator_or_raise(username)
            post_flag_incomplete = await self._run_initial_admin_transition(
                setup_ap_manager, username, client_ip, is_setup_ap
            )
            await self._record_initial_admin_finalize(
                username, client_ip, post_flag_incomplete
            )
            if post_flag_incomplete:
                get_module_logger(__name__).warning(
                    "Initial admin setup incomplete after flag transition: %s", username
                )
            else:
                get_module_logger(__name__).info(
                    f"✅ Initial admin setup completed: {username}"
                )
            return True
        except RuntimeError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error completing initial admin setup: {e}", exc_info=True
            )
            return False
        finally:
            try:
                transition_seconds.labels(phase="B").observe(
                    monotonic() - _phase_b_start
                )
            except Exception as _metric_exc:
                get_module_logger(__name__).debug(
                    "transition_seconds{phase=B} emit failed", exc_info=_metric_exc
                )

    async def _run_initial_admin_transition(
        self,
        setup_ap_manager: "SetupAPManager",
        username: str,
        client_ip: str | None,
        is_setup_ap: bool,
    ) -> bool:
        post_flag_incomplete = False
        deferral_open = False
        flush_reason = "admin finalize"
        try:
            setup_ap_manager.begin_deferred_lbu_commits()
            deferral_open = True
            await self._mark_initial_admin_flag(setup_ap_manager, username)
            await self._notify_initial_admin_registration()
            _spawn_bg(
                setup_ap_manager._create_zones_background(username),
                "setup_create_zones_background",
            )
            _binding_ok = await self._write_admin_mac_cert_binding(username, client_ip)
            if not _binding_ok:
                post_flag_incomplete = True
            connectivity_ok = await self._finish_initial_admin_connectivity(
                setup_ap_manager, is_setup_ap
            )
            if connectivity_ok is not True:
                post_flag_incomplete = True
        except _AdminFlagWriteError:
            flush_reason = "admin finalize aborted"
            raise
        except asyncio.CancelledError:
            flush_reason = "admin finalize cancelled"
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"Post-flag finalize step failed for {username}: {e}", exc_info=True
            )
            post_flag_incomplete = True
        finally:
            if deferral_open:
                try:
                    await setup_ap_manager.flush_deferred_lbu_commits(flush_reason)
                except Exception as _lbu_exc:
                    get_module_logger(__name__).warning(
                        f"finalize lbu commit failed: {_lbu_exc} (state reverts on reboot until the next commit)"
                    )
        return post_flag_incomplete

    def _initial_admin_connection_type(
        self,
        setup_ap_manager: "SetupAPManager",
        client_ip: str | None,
        connection_type: str | None,
    ) -> str:
        if connection_type is None:
            if not client_ip or client_ip in ("unknown", "127.0.0.1", "::1"):
                connection_type = "wifi"
            elif setup_ap_manager.setup_ap_mode == "bridged":
                connection_type = "wifi-bridged"
            elif setup_ap_manager.is_client_on_setup_ap(client_ip):
                connection_type = "wifi"
            else:
                connection_type = "lan"
        return connection_type

    async def _mark_initial_admin_flag(
        self, setup_ap_manager: "SetupAPManager", username: str
    ) -> None:
        _flag_ok = False
        try:
            _flag_ok = await setup_ap_manager._mark_admin_flag(username)
        except Exception as _flag_exc:
            get_module_logger(__name__).critical(
                "admin_flag write raised for %s: %s", username, _flag_exc, exc_info=True
            )
            try:
                await audit_logger.log_security_event(
                    event_type="admin_flag_write_failed",
                    username=username,
                    severity="critical",
                    details={
                        "error": str(_flag_exc),
                        "phase": "complete_initial_admin_setup",
                        "outcome": "aborted_finalize",
                    },
                )
            except Exception as _audit_exc:
                get_module_logger(__name__).warning(
                    f"admin_flag_write_failed audit emit failed: {_audit_exc}"
                )
            raise _AdminFlagWriteError(
                "admin flag write failed — aborting finalize"
            ) from _flag_exc
        if not _flag_ok:
            get_module_logger(__name__).critical(
                "admin_flag Redis write returned False for %s — aborting finalize (zones + file markers NOT spawned)",
                username,
            )
            try:
                await audit_logger.log_security_event(
                    event_type="admin_flag_write_failed",
                    username=username,
                    severity="critical",
                    details={
                        "error": "redis_set_returned_false",
                        "phase": "complete_initial_admin_setup",
                        "outcome": "aborted_finalize",
                    },
                )
            except Exception as _audit_exc:
                get_module_logger(__name__).warning(
                    f"admin_flag_write_failed audit emit failed: {_audit_exc}"
                )
            raise _AdminFlagWriteError(
                "admin flag write returned False — aborting finalize"
            )

    async def _notify_initial_admin_registration(self) -> None:
        try:
            from ..infrastructure.setup.pin_manager import setup_pin_manager

            await setup_pin_manager.stop_pin_rotation()
            await setup_pin_manager._display_admin_registered_message()
        except Exception as _tui_err:
            get_module_logger(__name__).warning(
                f"boot-display notify failed: {_tui_err}", exc_info=True
            )

    async def _finish_initial_admin_connectivity(
        self, setup_ap_manager: "SetupAPManager", is_setup_ap: bool
    ) -> bool:
        complete = True
        try:
            if await setup_ap_manager._stop_unified_pre_admin_dnsmasq() is not True:
                complete = False
                get_module_logger(__name__).warning(
                    "Pre-admin dnsmasq teardown was not confirmed"
                )
        except Exception as dns_err:
            complete = False
            get_module_logger(__name__).warning(
                f"Pre-admin dnsmasq teardown failed (will retry post-restart): {dns_err}"
            )
        if is_setup_ap:
            get_module_logger(__name__).info(
                "Admin on Setup AP WiFi, keeping AP running for WiFi configuration"
            )
            try:
                if await setup_ap_manager.enable_post_registration_internet() is True:
                    get_module_logger(__name__).info(
                        "Internet enabled on Setup AP after admin registration"
                    )
                else:
                    complete = False
                    get_module_logger(__name__).error(
                        "Post-registration internet on Setup AP was not confirmed"
                    )
            except Exception as inet_err:
                complete = False
                get_module_logger(__name__).error(
                    f"Failed to enable internet on Setup AP: {inet_err}", exc_info=True
                )
        else:
            get_module_logger(__name__).info(
                "Admin on LAN, stopping Setup AP immediately"
            )
            try:
                if await setup_ap_manager.stop_setup_ap(reason="admin_on_lan") is True:
                    get_module_logger(__name__).info(
                        "Setup AP stopped after LAN admin registration"
                    )
                else:
                    complete = False
                    get_module_logger(__name__).error(
                        "Setup AP stop after LAN admin registration was not confirmed"
                    )
            except Exception as stop_err:
                complete = False
                get_module_logger(__name__).error(
                    f"Failed to stop Setup AP: {stop_err}", exc_info=True
                )
        return complete

    async def _record_initial_admin_finalize(
        self, username: str, client_ip: str | None, post_flag_incomplete: bool
    ) -> None:
        try:
            if post_flag_incomplete:
                await db.set(
                    "setup:finalize_incomplete",
                    {
                        "username": username,
                        "client_ip": client_ip,
                        "recorded_at": datetime.now(UTC).isoformat(),
                        "reason": "post_flag_step_failed",
                    },
                    expire=604800,
                )
                await audit_logger.log_security_event(
                    event_type="setup_finalize_incomplete",
                    username=username,
                    severity="high",
                    details={
                        "phase": "complete_initial_admin_setup",
                        "outcome": "admin_flag_set_but_post_flag_step_failed",
                    },
                )
            else:
                await db.delete("setup:finalize_incomplete")
        except Exception as _marker_exc:
            get_module_logger(__name__).warning(
                f"setup:finalize_incomplete marker update failed: {_marker_exc}"
            )

    async def _write_admin_mac_cert_binding(
        self, username: str, client_ip: str | None
    ) -> bool:
        logger = get_module_logger(__name__)
        if not client_ip or client_ip in ("unknown", "127.0.0.1", "::1"):
            logger.info(
                "mac_cert_binding write skipped: no usable client_ip "
                f"(username={username}, client_ip={client_ip})"
            )
            return True

        try:
            from ..network.infrastructure.lease_lookup import resolve_mac_from_ip
            from ..network.utilities import get_mac_from_ip

            mac = await resolve_mac_from_ip(client_ip)
            if not mac:
                mac = await get_mac_from_ip(client_ip)
                if mac:
                    logger.info(
                        f"mac_cert_binding: MAC for {client_ip} resolved via "
                        f"ARP fallback (username={username})"
                    )
            if not mac:
                logger.warning(
                    f"mac_cert_binding write skipped: MAC not found for "
                    f"{client_ip} via dnsmasq leases or ARP (username={username})"
                )
                return True

            user_record = await db.get_user_safe(username)
            if not user_record:
                logger.warning(
                    f"mac_cert_binding write skipped: user {username} not found"
                )
                return True

            cert_serial = user_record.get("certificate_serial")
            if not cert_serial:
                logger.warning(
                    "mac_cert_binding write skipped: user record has no "
                    f"certificate_serial (username={username})"
                )
                return True
            from ..certificates.network.ip_binding import cert_ip_binding_manager

            serial = str(cert_serial)
            device_uuid = await cert_ip_binding_manager.resolve_device_uuid_for_cert(
                serial, exclude={str(user_record.get("uuid") or "")}
            )

            stored = await db.set(
                mac_cert_binding_key(mac),
                {
                    "certificate_serial": serial,
                    "device_uuid": device_uuid,
                    "username": username,
                    "zone": "admin",
                    "created_at": datetime.now(UTC).isoformat(),
                    "source": "admin_enrollment_finalize",
                },
            )
            if stored is False:
                raise RuntimeError("MAC certificate binding write was not confirmed")

            from ..utils.pii import mask_mac

            masked_mac = mask_mac(mac) or mac
            logger.info(
                f"mac_cert_binding written for admin enrollment: mac={masked_mac} "
                f"username={username} cert={serial[:16]}…"
            )
            try:
                from ..infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="admin_mac_cert_bound",
                    severity="medium",
                    username=username,
                    details={
                        "mac_masked": masked_mac,
                        "cert_serial_prefix": serial[:16],
                        "device_uuid": device_uuid,
                        "zone": "admin",
                        "source": "admin_enrollment_finalize",
                    },
                )
            except Exception as _audit_exc:
                logger.debug(
                    "admin_mac_cert_bound audit emit failed",
                    exc_info=_audit_exc,
                )
            return True
        except Exception as e:
            logger.error(
                f"mac_cert_binding write failed for {username}: {e}", exc_info=True
            )
            return False


setup_manager = SetupManager()
