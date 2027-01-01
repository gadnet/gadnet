#!/usr/bin/env python3

import hashlib
import json
import secrets
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security.crypto_utils import CryptoUtils

class EmergencyAccessType(Enum):

    CERTIFICATE_BASED = "certificate"
    TIME_WINDOW = "time_window"
    RECOVERY_CODE = "recovery_code"
    CONSOLE_ACCESS = "console"
    CRYPTO_BYPASS = "crypto_bypass"
    ADMIN_LOCKOUT = "admin_lockout"


@dataclass
class EmergencySession:

    session_id: str
    admin_id: str
    access_type: EmergencyAccessType
    created_at: datetime
    expires_at: datetime
    ip_address: str
    user_agent: str
    certificate_fingerprint: str | None = None
    recovery_code_used: str | None = None
    restricted_permissions: list[str] = None
    audit_trail: list[str] = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        data["expires_at"] = self.expires_at.isoformat()
        data["access_type"] = self.access_type.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EmergencySession":
        data["created_at"] = datetime.fromisoformat(data["created_at"])
        data["expires_at"] = datetime.fromisoformat(data["expires_at"])
        data["access_type"] = EmergencyAccessType(data["access_type"])
        return cls(**data)


class EmergencyAdminAccess:

    MAX_DAILY_EMERGENCY_USES = 5
    EMERGENCY_SESSION_DURATION_MINUTES = 15
    TIME_WINDOW_DAILY_LIMIT = 1
    MAX_CONSOLE_SESSIONS_PER_DAY = 3

    EMERGENCY_USAGE_KEY = "emergency_usage:{admin_id}:{date}"
    EMERGENCY_SESSION_KEY = "emergency_session:{session_id}"
    EMERGENCY_CODES_KEY = "emergency_codes:{admin_id}"
    ADMIN_LOCKOUT_STATUS_KEY = "admin_lockout:{admin_id}"

    def __init__(self):
        self.crypto = CryptoUtils()
        self._db = None

    @property
    def db(self):
        if self._db is None:
            from ..core.database import db

            self._db = db
        return self._db

    async def is_admin_locked_out(self, admin_id: str) -> tuple[bool, str | None]:
        try:
            lockout_data = await self.db.get(
                self.ADMIN_LOCKOUT_STATUS_KEY.format(admin_id=admin_id)
            )
            if not lockout_data:
                return False, None

            try:
                lockout_info = (
                    json.loads(lockout_data)
                    if isinstance(lockout_data, str)
                    else lockout_data
                )
            except json.JSONDecodeError as json_err:
                get_module_logger(__name__).error(
                    f"Invalid lockout data format for admin {admin_id}: {json_err!s}"
                )
                get_module_logger(__name__).error(
                    f"Lockout data preview: {str(lockout_data)[:100]}"
                )
                await self.db.delete(
                    self.ADMIN_LOCKOUT_STATUS_KEY.format(admin_id=admin_id)
                )
                return False, None

            if lockout_info.get("expires_at"):
                expires_at = datetime.fromisoformat(lockout_info["expires_at"])
                if datetime.now(UTC) > expires_at:
                    await self.db.delete(
                        self.ADMIN_LOCKOUT_STATUS_KEY.format(admin_id=admin_id)
                    )
                    return False, None

            return True, lockout_info.get("reason", "Unknown lockout reason")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking admin lockout status: {e}"
            )
            return False, None

    async def get_daily_emergency_usage(self, admin_id: str) -> int:
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        usage_key = self.EMERGENCY_USAGE_KEY.format(admin_id=admin_id, date=today)

        try:
            usage = await self.db.get(usage_key)
            return int(usage) if usage else 0
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting emergency usage: {e}")
            return 0

    async def increment_emergency_usage(
        self, admin_id: str, access_type: EmergencyAccessType
    ) -> None:
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        usage_key = self.EMERGENCY_USAGE_KEY.format(admin_id=admin_id, date=today)

        try:
            current_usage = await self.get_daily_emergency_usage(admin_id)
            await self.db.set(usage_key, current_usage + 1, expire=86400)

            get_module_logger(__name__).warning(
                f"Emergency access used by admin {admin_id}, type: {access_type.value}, "
                f"daily usage: {current_usage + 1}/{self.MAX_DAILY_EMERGENCY_USES}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error incrementing emergency usage: {e}"
            )

    async def validate_certificate_access(
        self, admin_id: str, certificate_fingerprint: str
    ) -> bool:
        try:
            from ..certificates import certificate_manager

            admin_certs = await certificate_manager.get_admin_certificates(admin_id)

            if certificate_fingerprint not in admin_certs:
                get_module_logger(__name__).warning(
                    f"Certificate {certificate_fingerprint} not assigned to admin {admin_id}"
                )
                return False

            cert_valid = await certificate_manager.validate_certificate_by_fingerprint(
                certificate_fingerprint
            )
            if not cert_valid:
                get_module_logger(__name__).warning(
                    f"Invalid certificate used for emergency access: {certificate_fingerprint}"
                )
                return False

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Certificate validation error: {e}")
            return False

    async def validate_recovery_code(self, admin_id: str, recovery_code: str) -> bool:
        try:
            codes_key = self.EMERGENCY_CODES_KEY.format(admin_id=admin_id)
            stored_codes = await self.db.get(codes_key)

            if not stored_codes:
                get_module_logger(__name__).warning(
                    f"No recovery codes found for admin {admin_id}"
                )
                return False

            try:
                codes_data = (
                    json.loads(stored_codes)
                    if isinstance(stored_codes, str)
                    else stored_codes
                )
            except json.JSONDecodeError as json_err:
                get_module_logger(__name__).error(
                    f"Invalid recovery codes data format for admin {admin_id}: {json_err!s}"
                )
                get_module_logger(__name__).error(
                    f"Recovery codes data preview: {str(stored_codes)[:100]}"
                )
                await self.db.delete(codes_key)
                return False

            for code_entry in codes_data.get("codes", []):
                code_hash = hashlib.sha256(recovery_code.encode()).hexdigest()
                if secrets.compare_digest(
                    str(code_entry.get("hash", "")), code_hash
                ) and not code_entry.get("used"):
                    if datetime.now(UTC) > datetime.fromisoformat(
                        code_entry["expires_at"]
                    ):
                        get_module_logger(__name__).warning(
                            f"Recovery code expired for admin {admin_id}"
                        )
                        return False

                    code_entry["used"] = True
                    code_entry["used_at"] = datetime.now(UTC).isoformat()
                    await self.db.set(codes_key, json.dumps(codes_data))

                    return True

            get_module_logger(__name__).warning(
                f"Invalid or already used recovery code for admin {admin_id}"
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Recovery code validation error: {e}")
            return False

    async def check_time_window_availability(self, admin_id: str) -> bool:
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        window_key = f"time_window_used:{admin_id}:{today}"

        try:
            used = await self.db.get(window_key)
            return used is None
        except Exception as e:
            get_module_logger(__name__).error(f"Error checking time window: {e}")
            return True

    async def mark_time_window_used(self, admin_id: str) -> None:
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        window_key = f"time_window_used:{admin_id}:{today}"

        try:
            await self.db.set(window_key, "used", expire=86400)
        except Exception as e:
            get_module_logger(__name__).error(f"Error marking time window as used: {e}")

    async def create_emergency_session(
        self,
        admin_id: str,
        access_type: EmergencyAccessType,
        ip_address: str,
        user_agent: str,
        certificate_fingerprint: str | None = None,
        recovery_code_used: str | None = None,
    ) -> EmergencySession | None:
        try:
            is_locked, lock_reason = await self.is_admin_locked_out(admin_id)
            if is_locked:
                get_module_logger(__name__).warning(
                    f"Emergency access denied - admin {admin_id} is locked: {lock_reason}"
                )
                return None

            daily_usage = await self.get_daily_emergency_usage(admin_id)
            if daily_usage >= self.MAX_DAILY_EMERGENCY_USES:
                get_module_logger(__name__).warning(
                    f"Emergency access denied - daily limit exceeded for admin {admin_id}: "
                    f"{daily_usage}/{self.MAX_DAILY_EMERGENCY_USES}"
                )
                return None

            if access_type == EmergencyAccessType.TIME_WINDOW:
                if not await self.check_time_window_availability(admin_id):
                    get_module_logger(__name__).warning(
                        f"Time window emergency access denied - already used today for admin {admin_id}"
                    )
                    return None
                await self.mark_time_window_used(admin_id)

            session_id = secrets.token_urlsafe(32)
            now = datetime.now(UTC)
            expires_at = now + timedelta(
                minutes=self.EMERGENCY_SESSION_DURATION_MINUTES
            )

            restricted_permissions = [
                "emergency_only",
                "no_user_management",
                "no_system_config_changes",
                "read_only_network_config",
                "limited_device_management",
            ]

            session = EmergencySession(
                session_id=session_id,
                admin_id=admin_id,
                access_type=access_type,
                created_at=now,
                expires_at=expires_at,
                ip_address=ip_address,
                user_agent=user_agent,
                certificate_fingerprint=certificate_fingerprint,
                recovery_code_used=recovery_code_used,
                restricted_permissions=restricted_permissions,
                audit_trail=[f"Emergency session created at {now.isoformat()}"],
            )

            session_key = self.EMERGENCY_SESSION_KEY.format(session_id=session_id)
            await self.db.set(
                session_key,
                json.dumps(session.to_dict()),
                expire=self.EMERGENCY_SESSION_DURATION_MINUTES * 60,
            )

            await self.increment_emergency_usage(admin_id, access_type)

            get_module_logger(__name__).critical(
                f"EMERGENCY SESSION CREATED - Admin: {admin_id}, Type: {access_type.value}, "
                f"IP: {ip_address}, Session: {session_id[:8]}..., Expires: {expires_at.isoformat()}"
            )

            return session

        except Exception as e:
            get_module_logger(__name__).error(f"Error creating emergency session: {e}")
            return None

    async def validate_emergency_session(
        self, session_id: str
    ) -> EmergencySession | None:
        try:
            session_key = self.EMERGENCY_SESSION_KEY.format(session_id=session_id)
            session_data = await self.db.get(session_key)

            if not session_data:
                return None

            try:
                session_dict = (
                    json.loads(session_data)
                    if isinstance(session_data, str)
                    else session_data
                )
            except json.JSONDecodeError as json_err:
                get_module_logger(__name__).error(
                    f"Invalid emergency session data format for session {session_id[:8]}...: {json_err!s}"
                )
                get_module_logger(__name__).error(
                    f"Emergency session data preview: {str(session_data)[:100]}"
                )
                await self.db.delete(session_key)
                return None
            session = EmergencySession.from_dict(session_dict)

            if datetime.now(UTC) > session.expires_at:
                await self.db.delete(session_key)
                get_module_logger(__name__).warning(
                    f"Emergency session {session_id[:8]}... expired"
                )
                return None

            return session

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error validating emergency session: {e}"
            )
            return None

    async def extend_emergency_session(
        self, session_id: str, additional_minutes: int = 15
    ) -> bool:
        try:
            session = await self.validate_emergency_session(session_id)
            if not session:
                return False

            extensions = len(
                [audit for audit in session.audit_trail if "extended" in audit.lower()]
            )
            if extensions >= 2:
                get_module_logger(__name__).warning(
                    f"Emergency session {session_id[:8]}... - max extensions reached"
                )
                return False

            new_expires = session.expires_at + timedelta(minutes=additional_minutes)
            session.expires_at = new_expires
            session.audit_trail.append(
                f"Session extended at {datetime.now(UTC).isoformat()}"
            )

            session_key = self.EMERGENCY_SESSION_KEY.format(session_id=session_id)
            ttl = int((new_expires - datetime.now(UTC)).total_seconds())
            await self.db.set(session_key, json.dumps(session.to_dict()), expire=ttl)

            get_module_logger(__name__).warning(
                f"Emergency session {session_id[:8]}... extended until {new_expires.isoformat()}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error extending emergency session: {e}")
            return False

    async def terminate_emergency_session(
        self, session_id: str, reason: str = "manual_termination"
    ) -> bool:
        try:
            session_key = self.EMERGENCY_SESSION_KEY.format(session_id=session_id)
            await self.db.delete(session_key)

            get_module_logger(__name__).warning(
                f"Emergency session {session_id[:8]}... terminated: {reason}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error terminating emergency session: {e}"
            )
            return False

    async def generate_recovery_codes(
        self, admin_id: str, count: int = 10
    ) -> list[str]:
        try:
            codes = []
            codes_data = {
                "admin_id": admin_id,
                "generated_at": datetime.now(UTC).isoformat(),
                "codes": [],
            }

            for _ in range(count):
                code = secrets.token_urlsafe(16)
                code_hash = hashlib.sha256(code.encode()).hexdigest()

                codes.append(code)
                codes_data["codes"].append(
                    {
                        "hash": code_hash,
                        "created_at": datetime.now(UTC).isoformat(),
                        "expires_at": (
                            datetime.now(UTC) + timedelta(days=30)
                        ).isoformat(),
                        "used": False,
                    }
                )

            codes_key = self.EMERGENCY_CODES_KEY.format(admin_id=admin_id)
            await self.db.set(codes_key, json.dumps(codes_data))

            get_module_logger(__name__).info(
                f"Generated {count} recovery codes for admin {admin_id}"
            )
            return codes

        except Exception as e:
            get_module_logger(__name__).error(f"Error generating recovery codes: {e}")
            return []

    async def get_emergency_access_status(self, admin_id: str) -> dict[str, Any]:
        try:
            daily_usage = await self.get_daily_emergency_usage(admin_id)
            time_window_available = await self.check_time_window_availability(admin_id)
            is_locked, lock_reason = await self.is_admin_locked_out(admin_id)

            active_sessions = []
            try:
                from ..auth.session import session_manager

                all_sessions = await session_manager.get_user_sessions(admin_id)

                for session in all_sessions:
                    claims = session.extra_claims or {}
                    if claims.get("emergency_access", False):
                        active_sessions.append(
                            {
                                "session_id": session.session_id[:8]
                                + "...",
                                "created_at": session.created_at,
                                "access_type": claims.get("emergency_type", "unknown"),
                                "expires_at": session.expires_at,
                            }
                        )
            except Exception as session_err:
                get_module_logger(__name__).warning(
                    f"Error enumerating emergency sessions for {admin_id}: {session_err}"
                )

            return {
                "admin_id": admin_id,
                "daily_usage": daily_usage,
                "daily_limit": self.MAX_DAILY_EMERGENCY_USES,
                "remaining_uses": max(0, self.MAX_DAILY_EMERGENCY_USES - daily_usage),
                "time_window_available": time_window_available,
                "is_locked": is_locked,
                "lock_reason": lock_reason,
                "active_sessions": len(active_sessions),
                "last_checked": datetime.now(UTC).isoformat(),
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting emergency access status: {e}"
            )
            return {
                "admin_id": admin_id,
                "error": str(e),
                "last_checked": datetime.now(UTC).isoformat(),
            }


emergency_access = EmergencyAdminAccess()
