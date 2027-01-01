#!/usr/bin/env python3

import base64
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from .emergency_access import EmergencySession

from ..auth.tokens import token_manager
from ..auth.user_authenticator import user_authenticator
from ..core.config import IS_DEVELOPMENT, _data_subpath, get_config
from ..core.db_utils.constants import TTL_AUDIT_LOG

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security.crypto_utils import (
    CryptoUtils,
    hash_password_async,
    verify_password_async,
)

from .emergency_access import EmergencyAccessType, emergency_access

_NOT_SIGN_IN_ATTEMPTS = frozenset({"refresh_token_missing", "refresh_token_error"})


async def _notify_repeated_sign_in_failures(
    identifier: str, attempt_type: str, new_count: int
) -> None:
    try:
        from ..core.database import db
        from ..infrastructure.notifications.dispatch import notify_threat

        await notify_threat(
            db,
            event_key=f"lockout:{identifier}",
            alert_id="account_lockout",
            notification_type="security",
            title="Repeated failed sign-ins",
            body=(
                f"{new_count} failed sign-ins from {identifier} "
                f"within 24 h (last: {attempt_type})."
            ),
            severity="high",
            cooldown_seconds=900,
        )
    except Exception as _notify_exc:  # noqa: BLE001
        get_module_logger(__name__).warning(
            f"Lockout push notification failed: {_notify_exc}"
        )


class SecurityManager:

    def __init__(self):
        self._certificate_manager = None
        self.token_manager = token_manager
        self.user_authenticator = user_authenticator
        self._webauthn_manager = None

        from ..infrastructure.middleware.rate_limiting import redis_rate_limiter

        self.rate_limiter = redis_rate_limiter

        self._failed_attempts: dict[str, int] = {}
        self._rate_limits: dict[str, list[datetime]] = {}
        self._blocked_ips: set = set()
        self._security_state_restored = False

        self._memory_token_blacklist: dict[str, float] = {}

        self.emergency_access = emergency_access

    @property
    def certificate_manager(self):
        if self._certificate_manager is None:
            from ..certificates import certificate_manager

            self._certificate_manager = certificate_manager
        return self._certificate_manager

    @property
    def webauthn_manager(self):
        if self._webauthn_manager is None:
            from ..auth.webauthn import webauthn_manager

            self._webauthn_manager = webauthn_manager
        return self._webauthn_manager

    def create_jwt_token(
        self, data: dict[str, Any], expires_delta: timedelta | None = None
    ) -> str:
        return self.token_manager.create_token(data, expires_delta)

    def verify_jwt_token(
        self, token: str, device_fingerprint: str | None = None
    ) -> dict[str, Any] | None:
        return self.token_manager.verify_token(token, device_fingerprint)

    async def validate_jwt_token(
        self, token: str, required_type: str = "access"
    ) -> dict[str, Any] | None:
        return await self.token_manager.validate_token(token, required_type)

    def refresh_jwt_token(self, refresh_token: str) -> dict[str, str] | None:
        return self.token_manager.refresh_token(refresh_token)

    async def verify_certificate(self, cert_pem: str, expected_username: str) -> bool:
        return await self.certificate_manager.verify_certificate(
            cert_pem, expected_username
        )

    async def verify_certificate_enhanced(
        self,
        cert_pem: str,
        username: str,
        client_ip: str | None = None,
        device_fingerprint: str | None = None,
    ) -> Any:
        if not await self.verify_certificate(cert_pem, username):
            return type(
                "CertResult",
                (),
                {"valid": False, "failure_reason": "invalid_certificate"},
            )()

        if device_fingerprint:
            device_bound = await self.validate_device_binding(
                username, device_fingerprint, client_ip
            )
            if not device_bound:
                return type(
                    "CertResult",
                    (),
                    {"valid": False, "failure_reason": "device_binding_failed"},
                )()

        cert_info = self.certificate_manager.get_certificate_info_from_pem(cert_pem)
        serial = cert_info.get("serial_number", "unknown") if cert_info else "unknown"

        return type(
            "CertResult",
            (),
            {"valid": True, "certificate_serial": serial, "failure_reason": None},
        )()

    def hash_password(self, password: str) -> str:
        return CryptoUtils.hash_password(password)

    def verify_password(self, password: str, hashed_password: str) -> bool:
        return CryptoUtils.verify_password(password, hashed_password)

    async def hash_password_async(self, password: str) -> str:
        return await hash_password_async(password)

    async def verify_password_async(self, password: str, hashed_password: str) -> bool:
        return await verify_password_async(password, hashed_password)

    async def authenticate_user(self, username: str, password: str) -> Any | None:
        return await self.user_authenticator.authenticate_user(username, password)

    async def create_tokens(
        self,
        user: Any,
        request: Any | None = None,
        extra_claims: dict[str, Any] | None = None,
    ) -> Any:
        return await self.token_manager.create_tokens(
            user, request, extra_claims=extra_claims
        )

    async def generate_webauthn_challenge(
        self, user_id: str, challenge_type: str = "authentication"
    ) -> str:
        try:
            if challenge_type == "registration":
                from ..auth.models import User

                user = User(
                    username=user_id,
                    email=f"{user_id}@gadnet.pl",
                    full_name=user_id,
                    hashed_password="placeholder_hash",
                )
                options = await self.webauthn_manager.generate_registration_options(
                    user
                )
                return options.get("challenge", "")
            options = await self.webauthn_manager.generate_authentication_options(
                user_id
            )
            return options.get("challenge", "")

        except Exception as e:
            get_module_logger(__name__).error(
                f"WebAuthn challenge generation error: {e}"
            )
            import secrets

            return (
                base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
            )

    async def verify_webauthn_response(
        self,
        user_id: str,
        response_data: dict[str, Any],
        challenge_type: str = "authentication",
    ) -> tuple[bool, dict[str, Any] | None]:
        try:
            from ..auth.webauthn import WebAuthnAuthenticationResponse

            webauthn_response = WebAuthnAuthenticationResponse(**response_data)

            success, user = await self.webauthn_manager.verify_authentication(
                webauthn_response, user_id
            )

            if success and user:
                challenge_data = {
                    "user_id": user.username,
                    "challenge_type": challenge_type,
                    "verified_at": datetime.now(UTC).isoformat(),
                    "authenticator_used": True,
                }
                return True, challenge_data
            return False, None

        except Exception as e:
            get_module_logger(__name__).error(f"WebAuthn verification error: {e}")
            return False, None

    async def _is_nonce_used(self, nonce: str) -> bool:
        from ..core.database import db

        nonce_key = f"nonce_used:{nonce}"

        try:
            nonce_data = await db.get(nonce_key)
            return nonce_data is not None
        except Exception as e:
            get_module_logger(__name__).error(f"Error checking nonce usage: {e}")
            return True

    async def _mark_nonce_used(self, nonce: str, expire_seconds: int = 300) -> None:
        from ..core.database import db

        nonce_key = f"nonce_used:{nonce}"

        try:
            await db.set(
                nonce_key, datetime.now(UTC).isoformat(), expire=expire_seconds
            )
            get_module_logger(__name__).debug(
                f"Nonce marked as used: {nonce[:16]}... (expires in {expire_seconds}s)"
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Error marking nonce as used: {e}")

    async def check_rate_limit(
        self,
        identifier: str,
        limit_per_minute: int = 30,
        admin_id: str | None = None,
        increment: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        emergency_info: dict[str, Any] = {}
        try:
            if admin_id:
                emergency_session = await self._check_emergency_session_from_context(
                    admin_id
                )
                if emergency_session:
                    elevated_limit = limit_per_minute * 3
                    get_module_logger(__name__).warning(
                        f"Emergency session active for admin {admin_id}, elevated limit: {elevated_limit}"
                    )
                    limit_per_minute = elevated_limit

                    await self._audit_emergency_rate_limit_usage(
                        admin_id, emergency_session.session_id
                    )

            status, details = await self.rate_limiter.check_rate_limit(
                identifier=identifier, max_requests=limit_per_minute, window_seconds=60
            )

            from api.infrastructure.middleware.rate_limiting import RateLimitStatus

            result_mapping = {
                RateLimitStatus.ALLOWED: False,
                RateLimitStatus.LIMITED: True,
                RateLimitStatus.BLOCKED: True,
            }

            is_limited = result_mapping.get(status, True)

            if (
                is_limited
                and admin_id
                and details.get("current_count", 0) > limit_per_minute * 0.8
            ):
                emergency_info = await emergency_access.get_emergency_access_status(
                    admin_id
                )
                get_module_logger(__name__).warning(
                    f"Admin {admin_id} approaching rate limit. Emergency access status: "
                    f"remaining uses: {emergency_info.get('remaining_uses', 0)}"
                )

            limit_info = {
                "current_count": details.get("current_count", 0),
                "limit": details.get("limit", limit_per_minute),
                "reset_time": datetime.fromtimestamp(
                    details.get("reset_at", time.time())
                ).isoformat(),
                "is_limited": is_limited,
                "remaining": details.get("remaining", 0),
                "blocked": details.get("blocked", False),
                "emergency_access_available": (
                    emergency_info.get("remaining_uses", 0) > 0 if admin_id else False
                ),
            }

            return is_limited, limit_info

        except Exception as e:
            get_module_logger(__name__).error(
                f"Unified rate limiting error for {identifier}: {e}"
            )
            return await self._fallback_rate_limit_check(identifier, limit_per_minute)

    async def _fallback_rate_limit_check(
        self, identifier: str, limit_per_minute: int
    ) -> tuple[bool, dict[str, Any]]:
        get_module_logger(__name__).warning(
            f"Using fallback in-memory rate limiting for {identifier}"
        )
        now = datetime.now(UTC)

        if not self._security_state_restored:
            await self._load_security_state_from_backup()
            self._security_state_restored = True

        if identifier in self._rate_limits:
            self._rate_limits[identifier] = [
                timestamp
                for timestamp in self._rate_limits[identifier]
                if now - timestamp < timedelta(minutes=1)
            ]
        else:
            self._rate_limits[identifier] = []

        current_count = len(self._rate_limits[identifier])
        is_limited = current_count >= limit_per_minute

        if not is_limited:
            self._rate_limits[identifier].append(now)

        try:
            await self._save_security_state_to_backup()
        except Exception as backup_error:
            get_module_logger(__name__).error(
                f"Failed to save security state backup: {backup_error}"
            )

        limit_info = {
            "current_count": current_count,
            "limit": limit_per_minute,
            "reset_time": (now + timedelta(minutes=1)).isoformat(),
            "is_limited": is_limited,
            "remaining": max(
                0, limit_per_minute - current_count - (0 if is_limited else 1)
            ),
            "fallback_mode": True,
        }

        return is_limited, limit_info

    async def _save_security_state_to_backup(self) -> None:
        import json
        import os
        from pathlib import Path

        import aiofiles

        backup_dir = Path(_data_subpath("security_backup"))
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_file = backup_dir / "security_state.json"

        try:
            security_state = {
                "rate_limits": {
                    identifier: [ts.isoformat() for ts in timestamps]
                    for identifier, timestamps in self._rate_limits.items()
                },
                "failed_attempts": dict(self._failed_attempts),
                "blocked_ips": list(self._blocked_ips),
                "backup_timestamp": datetime.now(UTC).isoformat(),
            }

            temp_file = backup_file.with_suffix(".tmp")
            async with aiofiles.open(temp_file, "w") as f:
                await f.write(json.dumps(security_state, indent=2))

            temp_file.replace(backup_file)

            os.chmod(backup_file, 0o600)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to save security state backup: {e}"
            )
            raise

    async def _load_security_state_from_backup(self) -> None:
        import json
        from pathlib import Path

        import aiofiles

        backup_file = Path(_data_subpath("security_backup/security_state.json"))

        if not backup_file.exists():
            return

        try:
            async with aiofiles.open(backup_file) as f:
                content = await f.read()
                security_state = json.loads(content)

            for identifier, timestamp_strs in security_state.get(
                "rate_limits", {}
            ).items():
                try:
                    timestamps = [
                        datetime.fromisoformat(ts.replace("Z", "+00:00"))
                        for ts in timestamp_strs
                    ]
                    now = datetime.now(UTC)
                    recent_timestamps = [
                        ts for ts in timestamps if now - ts < timedelta(hours=1)
                    ]
                    if recent_timestamps:
                        self._rate_limits[identifier] = recent_timestamps
                except (ValueError, TypeError) as ts_error:
                    get_module_logger(__name__).warning(
                        f"Invalid timestamp in backup for {identifier}: {ts_error}"
                    )

            self._failed_attempts.update(security_state.get("failed_attempts", {}))

            self._blocked_ips.update(security_state.get("blocked_ips", []))

            get_module_logger(__name__).info("Security state restored from backup")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to load security state backup: {e}"
            )

    async def check_enhanced_rate_limit(
        self,
        identifier: str,
        device_fingerprint: str | None = None,
        user_id: str | None = None,
        limit_type: str = "api",
        increment: bool = True,
        limit_per_minute: int = 30,
    ) -> tuple[bool, dict[str, Any]]:
        if IS_DEVELOPMENT:
            return False, {
                "remaining": -1,
                "reset_time": (datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
                "blocked_layers": 0,
                "total_layers": 1,
                "violations": [],
                "limit_type": limit_type,
                "dev_mode_bypass": True,
            }
        try:
            identifiers = [identifier]

            if device_fingerprint:
                identifiers.append(f"device:{device_fingerprint}")

            if user_id:
                identifiers.append(f"user:{user_id}")

            identifiers.append(f"type:{limit_type}")

            composite_identifier = ":".join(identifiers)

            sec_cfg = get_config().security
            type_limits = {
                "auth": 10,
                "api": sec_cfg.RATE_LIMIT_API_PER_MINUTE,
                "auth_recovery": sec_cfg.RATE_LIMIT_AUTH_RECOVERY_PER_MINUTE,
                "auth_refresh": sec_cfg.RATE_LIMIT_AUTH_REFRESH_PER_MINUTE,
                "webauthn": 20,
                "admin": sec_cfg.RATE_LIMIT_API_PER_MINUTE,
                "captive_portal": 1000,
                "captive_portal_api": 500,
            }

            effective_limit = type_limits.get(limit_type, limit_per_minute)

            is_limited, limit_info = await self.check_rate_limit(
                composite_identifier, effective_limit
            )

            limit_info.update(
                {
                    "blocked_layers": 1 if is_limited else 0,
                    "total_layers": 1,
                    "violations": (
                        [
                            {
                                "identifier": composite_identifier,
                                "remaining": limit_info.get("remaining", 0),
                            }
                        ]
                        if is_limited
                        else []
                    ),
                    "limit_type": limit_type,
                }
            )

            return is_limited, limit_info

        except Exception as e:
            get_module_logger(__name__).error(
                f"Enhanced rate limiting error for {identifier}: {e}"
            )
            get_module_logger(__name__).critical(
                "SECURITY: Enhanced rate limiting failed - DENYING ACCESS for safety"
            )
            return True, {
                "error": "rate_limiting_system_error",
                "remaining": 0,
                "reset_time": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
                "blocked_layers": 1,
                "total_layers": 1,
                "violations": [{"identifier": identifier, "remaining": 0}],
                "security_block": True,
            }

    async def record_failed_attempt(self, identifier: str, attempt_type: str) -> None:
        if attempt_type in _NOT_SIGN_IN_ATTEMPTS:
            get_module_logger(__name__).debug(
                f"Ignoring {attempt_type} for lockout: {identifier}"
            )
            return

        from ..core.database import db

        failed_attempts_key = f"failed_attempts:{identifier}"

        try:
            current_data = await db.get(failed_attempts_key) or 0

            if isinstance(current_data, dict):
                current_count = current_data.get("count", 0)
            elif isinstance(current_data, int):
                current_count = current_data
            else:
                current_count = 0

            new_count = current_count + 1

            await db.set(failed_attempts_key, new_count, expire=86400)

            from ..core.config import get_config

            max_attempts = get_config().security.MAX_FAILED_ATTEMPTS
            if new_count >= max_attempts:
                lockout_count = new_count - max_attempts + 1
                if lockout_count == 1:
                    lockout_minutes = 15
                elif lockout_count == 2:
                    lockout_minutes = 60
                else:
                    lockout_minutes = 1440

                lockout_until = datetime.now(UTC) + timedelta(minutes=lockout_minutes)
                lockout_key = f"lockout:{identifier}"

                lockout_data = {
                    "lockout_until": lockout_until.isoformat(),
                    "reason": f"too_many_failed_{attempt_type}_attempts",
                    "attempt_count": new_count,
                    "lockout_count": lockout_count,
                }

                await db.set(lockout_key, lockout_data, expire=lockout_minutes * 60)

                get_module_logger(__name__).critical(
                    f"SECURITY: Account {identifier} locked out until {lockout_until} "
                    f"(lockout #{lockout_count}, duration: {lockout_minutes} min)"
                )

                await _notify_repeated_sign_in_failures(
                    identifier, attempt_type, new_count
                )

            await self.log_security_event(
                severity="MEDIUM",
                event_type=f"failed_{attempt_type}_attempt",
                details={
                    "identifier": identifier,
                    "attempt_count": new_count,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            )

            get_module_logger(__name__).warning(
                f"Failed {attempt_type} attempt #{new_count} for {identifier}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error recording failed attempt for {identifier}: {e}"
            )
            if identifier not in self._failed_attempts:
                self._failed_attempts[identifier] = 0
            self._failed_attempts[identifier] += 1

            await self.log_security_event(
                severity="MEDIUM",
                event_type=f"failed_{attempt_type}_attempt",
                details={
                    "identifier": identifier,
                    "attempt_count": self._failed_attempts[identifier],
                    "timestamp": datetime.now(UTC).isoformat(),
                    "fallback_mode": True,
                },
            )

    async def reset_failed_attempts(self, identifier: str) -> None:
        from ..core.database import db

        failed_attempts_key = f"failed_attempts:{identifier}"

        try:
            await db.delete(failed_attempts_key)
            get_module_logger(__name__).info(f"Reset failed attempts for {identifier}")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error resetting failed attempts for {identifier}: {e}"
            )

        if identifier in self._failed_attempts:
            del self._failed_attempts[identifier]

    async def is_account_locked(self, identifier: str) -> tuple[bool, dict[str, Any]]:
        from ..core.database import db

        failed_attempts_key = f"failed_attempts:{identifier}"

        try:
            current_data = await db.get(failed_attempts_key) or 0

            if isinstance(current_data, dict):
                attempt_count = current_data.get("count", 0)
            elif isinstance(current_data, int):
                attempt_count = current_data
            else:
                attempt_count = 0
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking account lock status for {identifier}: {e}"
            )
            attempt_count = self._failed_attempts.get(identifier, 0)
        is_locked = attempt_count >= get_config().security.MAX_FAILED_ATTEMPTS

        lock_info = {
            "is_locked": is_locked,
            "attempt_count": attempt_count,
            "max_attempts": get_config().security.MAX_FAILED_ATTEMPTS,
            "lockout_duration": get_config().security.LOCKOUT_DURATION_MINUTES,
        }

        return is_locked, lock_info

    async def add_to_memory_blacklist(self, token: str, ttl_seconds: int) -> bool:
        try:
            current_time = time.time()
            expired_tokens = [
                t
                for t, expiry in self._memory_token_blacklist.items()
                if expiry <= current_time
            ]
            for expired_token in expired_tokens:
                del self._memory_token_blacklist[expired_token]

            expiry_time = current_time + ttl_seconds
            self._memory_token_blacklist[token] = expiry_time

            get_module_logger(__name__).warning(
                f"Token added to in-memory blacklist (fallback mode), expires: {datetime.fromtimestamp(expiry_time, tz=UTC)}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to add token to memory blacklist: {e}"
            )
            return False

    async def is_token_in_memory_blacklist(self, token: str) -> bool:
        try:
            current_time = time.time()

            if token in self._memory_token_blacklist:
                expiry_time = self._memory_token_blacklist[token]
                if expiry_time > current_time:
                    return True
                del self._memory_token_blacklist[token]

            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to check memory blacklist: {e}")
            return True

    async def validate_device_binding(
        self, username: str, device_fingerprint: str, client_ip: str | None = None
    ) -> bool:
        try:
            from ..core.database import db

            if not device_fingerprint or len(device_fingerprint) < 32:
                get_module_logger(__name__).warning(
                    f"Invalid device fingerprint for {username}: too short"
                )
                return False

            from ..infrastructure.validation.validation_utils import ValidationUtils

            if not ValidationUtils.validate_session_token(device_fingerprint):
                get_module_logger(__name__).warning(
                    f"Invalid device fingerprint format for {username}"
                )
                return False

            is_admin = await self._verify_admin_status(username)
            if is_admin:
                is_blocked, block_info = await self.is_device_blocked_for_admin(
                    username, device_fingerprint
                )
                if is_blocked:
                    get_module_logger(__name__).warning(
                        f"Blocked device attempted access for admin {username}: {device_fingerprint[:16]}..."
                    )

                    await self.log_security_event(
                        severity="HIGH",
                        event_type="blocked_device_access_attempt",
                        details={
                            "admin_username": username,
                            "device_fingerprint": device_fingerprint[:16] + "...",
                            "client_ip": client_ip,
                            "block_reason": block_info.get("reason", "unknown"),
                            "blocked_by": block_info.get("blocked_by", "unknown"),
                        },
                    )

                    return False

            device_bindings_key = f"device_bindings:{username}"
            user_devices = await db.get(device_bindings_key) or {}

            if device_fingerprint in user_devices:
                stored_device = user_devices[device_fingerprint]

                is_consistent = await self._validate_device_consistency(
                    stored_device, device_fingerprint, client_ip
                )

                if is_consistent:
                    stored_device["last_seen"] = datetime.now(UTC).isoformat()
                    stored_device["access_count"] = (
                        stored_device.get("access_count", 0) + 1
                    )

                    user_devices[device_fingerprint] = stored_device
                    await db.set(
                        device_bindings_key, user_devices, expire=TTL_AUDIT_LOG
                    )

                    return True
                get_module_logger(__name__).warning(
                    f"Device consistency check failed for {username}, device: {device_fingerprint[:16]}..."
                )
                return False
            get_module_logger(__name__).info(
                f"Unknown device detected for {username}: {device_fingerprint[:16]}..."
            )

            await self._store_pending_device(username, device_fingerprint, client_ip)

            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Device binding validation error for {username}: {e}"
            )
            return False

    async def _validate_device_consistency(
        self,
        stored_device: dict[str, Any],
        device_fingerprint: str,
        client_ip: str | None,
    ) -> bool:
        try:
            current_time = datetime.now(UTC)

            if stored_device.get("disabled", False):
                get_module_logger(__name__).warning(
                    f"Device is disabled: {device_fingerprint[:16]}..."
                )
                return False

            expires_at = stored_device.get("expires_at")
            if expires_at:
                expires_date = datetime.fromisoformat(expires_at)
                if current_time > expires_date:
                    get_module_logger(__name__).warning(
                        f"Device expired: {device_fingerprint[:16]}..."
                    )
                    return False

            stored_ips = stored_device.get("ip_addresses", [])
            if client_ip and stored_ips:
                if client_ip not in stored_ips:
                    is_suspicious_location = await self._check_suspicious_ip_change(
                        stored_ips, client_ip
                    )

                    if is_suspicious_location:
                        get_module_logger(__name__).warning(
                            f"Suspicious IP change detected for device {device_fingerprint[:16]}..."
                        )
                        return False

                    stored_ips.append(client_ip)
                    stored_device["ip_addresses"] = stored_ips[-10:]

            last_seen = stored_device.get("last_seen")
            if last_seen:
                last_seen_time = datetime.fromisoformat(last_seen)
                time_diff = (current_time - last_seen_time).total_seconds()

                if time_diff < 5:
                    access_count_recent = stored_device.get("rapid_access_count", 0)
                    if access_count_recent > 10:
                        get_module_logger(__name__).warning(
                            f"Rapid access pattern detected for device {device_fingerprint[:16]}..."
                        )
                        return False
                    stored_device["rapid_access_count"] = access_count_recent + 1
                else:
                    stored_device["rapid_access_count"] = 0

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Device consistency validation error: {e}"
            )
            return False

    async def _check_suspicious_ip_change(
        self, stored_ips: list[str], new_ip: str
    ) -> bool:
        try:

            if not stored_ips or not new_ip:
                return False

            new_ip_parts = new_ip.split(".")
            if len(new_ip_parts) != 4:
                return True

            new_network = ".".join(new_ip_parts[:3])

            for stored_ip in stored_ips[-3:]:
                stored_parts = stored_ip.split(".")
                if len(stored_parts) == 4:
                    stored_network = ".".join(stored_parts[:3])
                    if new_network == stored_network:
                        return False

            get_module_logger(__name__).info(
                f"IP change detected: {stored_ips[-1] if stored_ips else 'unknown'} -> {new_ip}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"IP change analysis error: {e}")
            return False

    async def _store_pending_device(
        self, username: str, device_fingerprint: str, client_ip: str | None
    ):
        try:
            from ..core.database import db

            pending_key = f"pending_devices:{username}"
            pending_devices = await db.get(pending_key) or {}

            device_info = {
                "device_fingerprint": device_fingerprint,
                "first_seen": datetime.now(UTC).isoformat(),
                "ip_address": client_ip,
                "status": "pending_approval",
                "approval_required": True,
            }

            pending_devices[device_fingerprint] = device_info
            await db.set(pending_key, pending_devices, expire=86400 * 7)

            get_module_logger(__name__).info(
                f"New device stored for approval: {username}, device: {device_fingerprint[:16]}..."
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to store pending device: {e}")

    async def is_device_blocked_for_admin(
        self, admin_username: str, device_fingerprint: str
    ) -> tuple[bool, dict | None]:
        try:
            from ..core.database import db

            blocked_device_key = (
                f"blocked_devices:{admin_username}:{device_fingerprint}"
            )
            block_data = await db.get(blocked_device_key)

            if not block_data:
                return False, None

            expires_at = block_data.get("expires_at")
            if expires_at:
                expires_time = datetime.fromisoformat(expires_at)
                if datetime.now(UTC) > expires_time:
                    await db.delete(blocked_device_key)
                    await self._remove_from_blocked_index(
                        admin_username, device_fingerprint
                    )
                    return False, None

            return True, block_data

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking device block status: {e}"
            )
            return False, None

    async def _remove_from_blocked_index(
        self, admin_username: str, device_fingerprint: str
    ):
        try:
            from ..core.database import db

            blocked_devices_index = f"blocked_devices_index:{admin_username}"
            current_blocked = await db.get(blocked_devices_index) or []

            if device_fingerprint in current_blocked:
                current_blocked.remove(device_fingerprint)
                if current_blocked:
                    await db.set(blocked_devices_index, current_blocked)
                else:
                    await db.delete(blocked_devices_index)

        except Exception as e:
            get_module_logger(__name__).error(f"Error removing from blocked index: {e}")

    async def _verify_admin_status(self, username: str) -> bool:
        try:
            from ..core.database import db

            user_data = await db.get_user_safe(username)
            if user_data and isinstance(user_data, dict):
                is_admin = user_data.get("is_admin", False)
                is_active = user_data.get("is_active", False)

                return is_admin and is_active

            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error verifying admin status for {username}: {e}"
            )
            return False

    async def log_security_event(
        self,
        *,
        severity: str,
        event_type: str,
        details: dict[str, Any],
    ) -> str | None:
        try:
            username = details.get("username")
            ip_address = details.get("client_ip") or details.get("ip_address")

            from ..infrastructure.logging.audit_logger import audit_logger

            return await audit_logger.log_security_event(
                event_type=event_type,
                username=username,
                ip_address=ip_address,
                details=details,
                severity=severity,
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to log security event: {e}")

    async def _check_emergency_session_from_context(
        self, admin_id: str
    ) -> Optional["EmergencySession"]:
        try:

            from api.security.emergency_access import EmergencyAdminAccess

            emergency_access = EmergencyAdminAccess()

            try:
                status = await emergency_access.get_emergency_access_status(admin_id)

                if status.get("daily_usage", 0) > 0:
                    from api.security.emergency_access import (
                        EmergencyAccessType,
                        EmergencySession,
                    )

                    return EmergencySession(
                        session_id=f"emergency_{admin_id}",
                        admin_id=admin_id,
                        access_type=EmergencyAccessType.ADMIN_LOCKOUT,
                        created_at=datetime.now(UTC),
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                        ip_address="unknown",
                        user_agent="unknown",
                    )
            except Exception as status_err:
                get_module_logger(__name__).warning(
                    f"Could not check emergency session status: {status_err}"
                )

            return None

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking emergency session context: {e}"
            )
            return None

    async def _audit_emergency_rate_limit_usage(
        self, admin_id: str, session_id: str
    ) -> None:
        try:
            await self.log_security_event(
                severity="MEDIUM",
                event_type="emergency_rate_limit_used",
                details={
                    "admin_id": admin_id,
                    "emergency_session_id": session_id,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "action": "elevated_rate_limits_applied",
                },
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error auditing emergency rate limit usage: {e}"
            )

    async def create_emergency_admin_session(
        self,
        admin_id: str,
        access_type: str,
        ip_address: str,
        user_agent: str,
        certificate_fingerprint: str | None = None,
        recovery_code: str | None = None,
    ) -> dict[str, Any] | None:
        try:
            access_type_enum = EmergencyAccessType(access_type)

            if access_type_enum == EmergencyAccessType.CERTIFICATE_BASED:
                if not certificate_fingerprint:
                    return None
                recovery_code = None
            elif access_type_enum == EmergencyAccessType.RECOVERY_CODE:
                if not recovery_code:
                    return None
                certificate_fingerprint = None
            else:
                get_module_logger(__name__).warning(
                    f"Emergency session refused for {admin_id}: access type "
                    f"{access_type} carries no credential"
                )
                return None

            if certificate_fingerprint:
                cert_valid = await emergency_access.validate_certificate_access(
                    admin_id, certificate_fingerprint
                )
                if not cert_valid:
                    get_module_logger(__name__).warning(
                        f"Invalid certificate for emergency access: {admin_id}"
                    )
                    return None

            if recovery_code:
                code_valid = await emergency_access.validate_recovery_code(
                    admin_id, recovery_code
                )
                if not code_valid:
                    get_module_logger(__name__).warning(
                        f"Invalid recovery code for emergency access: {admin_id}"
                    )
                    return None

            session = await emergency_access.create_emergency_session(
                admin_id=admin_id,
                access_type=access_type_enum,
                ip_address=ip_address,
                user_agent=user_agent,
                certificate_fingerprint=certificate_fingerprint,
                recovery_code_used=recovery_code,
            )

            if session:
                return {
                    "session_id": session.session_id,
                    "expires_at": session.expires_at.isoformat(),
                    "access_type": session.access_type.value,
                    "restricted_permissions": session.restricted_permissions,
                }

            return None

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error creating emergency admin session: {e}"
            )
            return None

    async def validate_emergency_admin_session(
        self, session_id: str
    ) -> dict[str, Any] | None:
        try:
            session = await emergency_access.validate_emergency_session(session_id)
            if session:
                return {
                    "session_id": session.session_id,
                    "admin_id": session.admin_id,
                    "access_type": session.access_type.value,
                    "expires_at": session.expires_at.isoformat(),
                    "restricted_permissions": session.restricted_permissions,
                    "time_remaining": int(
                        (session.expires_at - datetime.now(UTC)).total_seconds()
                    ),
                }
            return None

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error validating emergency session: {e}"
            )
            return None

    async def get_admin_emergency_status(self, admin_id: str) -> dict[str, Any]:
        try:
            return await emergency_access.get_emergency_access_status(admin_id)
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting emergency status: {e}")
            return {"admin_id": admin_id, "error": str(e), "emergency_available": False}


security_manager = SecurityManager()

UnifiedSecurityManager = SecurityManager
