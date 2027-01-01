#!/usr/bin/env python3

from datetime import UTC, datetime

from ..core.config import get_config
from ..core.database import db
from ..core.exceptions import AuthenticationError
from ..infrastructure.logging.logger_factory import get_module_logger
from .models import User
from .security_lock import account_lock

_audit_silent_logger = get_module_logger(__name__)


class UserAuthenticator:

    def __init__(self):
        get_module_logger(__name__).debug("Initializing UserAuthenticator")
        self._security_manager = None

    @property
    def security_manager(self):
        if self._security_manager is None:
            from ..security.manager import security_manager

            self._security_manager = security_manager
        return self._security_manager

    async def authenticate_user(self, username: str, password: str) -> User | None:
        if not username or not password:
            get_module_logger(__name__).warning(
                "Authentication attempted with empty credentials"
            )
            return None
        async with account_lock(username):
            try:
                username = username.strip().lower()

                get_module_logger(__name__).debug(f"Authenticating user: {username}")

                is_locked, _ = await self.security_manager.is_account_locked(username)
                if is_locked:
                    get_module_logger(__name__).warning(
                        f"Authentication blocked: account {username} is locked"
                    )
                    raise AuthenticationError(
                        "Account is temporarily locked due to failed attempts"
                    )

                user_data = await db.get_user_safe(username)
                if not user_data:
                    get_module_logger(__name__).warning(
                        f"Authentication failed: user {username} not found"
                    )
                    await self.security_manager.record_failed_attempt(
                        username, "password"
                    )
                    return None

                user = User(**user_data)

                if not user.is_active:
                    get_module_logger(__name__).warning(
                        f"Authentication failed: user {username} is disabled"
                    )
                    raise AuthenticationError("Account is disabled")

                if not await self.security_manager.verify_password_async(
                    password, user.hashed_password
                ):
                    get_module_logger(__name__).warning(
                        f"Authentication failed: invalid password for {username}"
                    )
                    await self.security_manager.record_failed_attempt(
                        username, "password"
                    )
                    return None

                await self.security_manager.reset_failed_attempts(username)

                user.last_login = datetime.now(UTC)
                if hasattr(user, "uuid") and user.uuid:
                    from ..core.database_keys import DatabaseKeys

                    user_key = DatabaseKeys.user_key_by_uuid(user.uuid)
                else:
                    user_key = f"users:{username}"
                await db.set(user_key, user.model_dump())

                get_module_logger(__name__).info(
                    f"Authentication successful for user: {username}"
                )
                return user

            except AuthenticationError:
                raise
            except Exception as e:
                get_module_logger(__name__).error(
                    f"SECURITY CRITICAL: Authentication system error for {username}: {e}"
                )
                await self.security_manager.record_failed_attempt(
                    username, "system_error"
                )
                raise AuthenticationError(
                    "Authentication system unavailable - access denied for security"
                )

    async def verify_password_strength(self, password: str) -> dict:
        result = {"valid": False, "score": 0, "issues": [], "recommendations": []}

        if not password:
            result["issues"].append("Password cannot be empty")
            return result

        config = get_config()
        min_len = config.security.MIN_PASSWORD_LENGTH
        max_len = config.security.MAX_PASSWORD_LENGTH

        password_length = len(password)
        if password_length < min_len:
            result["issues"].append(
                f"Password must be at least {min_len} characters long"
            )
        elif password_length >= min_len + 4:
            result["score"] += 2
        else:
            result["score"] += 1

        if password_length > max_len:
            result["issues"].append(
                f"Password must be at most {max_len} characters long"
            )

        has_lower = any(c.islower() for c in password)
        has_upper = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password)

        complexity_score = sum((has_lower, has_upper, has_digit, has_special))
        result["score"] += complexity_score

        missing = []
        if config.security.PASSWORD_REQUIRE_LOWER and not has_lower:
            missing.append("lowercase letter")
        if config.security.PASSWORD_REQUIRE_UPPER and not has_upper:
            missing.append("uppercase letter")
        if config.security.PASSWORD_REQUIRE_DIGIT and not has_digit:
            missing.append("digit")
        if config.security.PASSWORD_REQUIRE_SPECIAL and not has_special:
            missing.append("special character")
        if missing:
            result["issues"].append(f"Password must contain: {', '.join(missing)}")

        normalized_password = password.lower()
        if normalized_password in {
            "password",
            "123456",
            "admin",
            "qwerty",
            "letmein",
            "welcome",
            "monkey",
            "dragon",
            "master",
            "shadow",
        }:
            result["issues"].append("Password is too common")
            result["score"] = max(0, result["score"] - 3)

        if normalized_password in {"12345678", "abcdefgh", "qwertyui"}:
            result["issues"].append("Password contains predictable patterns")

        result["valid"] = len(result["issues"]) == 0 and result["score"] >= 4

        if not result["valid"]:
            if password_length < min_len:
                result["recommendations"].append(f"Use at least {min_len} characters")
            if not has_special:
                result["recommendations"].append("Add special characters")
            if complexity_score < 4:
                result["recommendations"].append(
                    "Mix uppercase, lowercase, numbers and symbols"
                )

        return result

    async def check_account_lockout_status(self, username: str) -> dict:
        try:
            is_locked, lock_info = await self.security_manager.is_account_locked(
                username
            )

            return {
                "is_locked": is_locked,
                "failed_attempts": lock_info.get("attempts", 0) if lock_info else 0,
                "locked_until": lock_info.get("locked_until") if lock_info else None,
                "lockout_reason": lock_info.get("reason") if lock_info else None,
                "last_attempt": lock_info.get("last_attempt") if lock_info else None,
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error checking lockout status for {username}: {e}"
            )
            return {
                "is_locked": True,
                "failed_attempts": 0,
                "locked_until": None,
                "lockout_reason": "Unable to verify lockout status - access denied for security",
                "last_attempt": None,
            }

    async def unlock_account(self, username: str, admin_user: str) -> bool:
        try:
            await self.security_manager.reset_failed_attempts(username)

            get_module_logger(__name__).info(
                f"Account {username} manually unlocked by admin {admin_user}"
            )

            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="account_unlock",
                username=username,
                details={
                    "admin_user": admin_user,
                    "action": "manual_unlock",
                    "timestamp": datetime.now(UTC).isoformat(),
                },
            )

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error unlocking account {username}: {e}"
            )
            return False

    async def change_password(
        self, username: str, old_password: str, new_password: str
    ) -> dict:
        async with account_lock(username):
            result = {"success": False, "message": "", "password_score": 0}

            try:
                is_locked, _ = await self.security_manager.is_account_locked(username)
                if is_locked:
                    result["message"] = "Account is temporarily locked"
                    return result

                user_data = await db.get_user_safe(username)
                if not user_data:
                    get_module_logger(__name__).warning(
                        f"Password change failed: user {username} not found"
                    )
                    result["message"] = "User not found"
                    return result

                user = User(**user_data)

                if not user.is_active:
                    result["message"] = "Account is disabled"
                    return result

                if not await self.security_manager.verify_password_async(
                    old_password, user.hashed_password
                ):
                    get_module_logger(__name__).warning(
                        f"Password change failed: invalid current password for {username}"
                    )
                    await self._log_password_change_attempt(
                        username,
                        success=False,
                        failure_reason="invalid_current_password",
                    )
                    result["message"] = "Current password is incorrect"
                    return result

                if await self.security_manager.verify_password_async(
                    new_password, user.hashed_password
                ):
                    result["message"] = (
                        "New password must be different from current password"
                    )
                    return result

                strength_check = await self.verify_password_strength(new_password)
                result["password_score"] = strength_check["score"]

                if not strength_check["valid"]:
                    result["message"] = (
                        "New password does not meet security requirements"
                    )
                    result["issues"] = strength_check["issues"]
                    result["recommendations"] = strength_check["recommendations"]
                    return result

                new_hash = await self.security_manager.hash_password_async(new_password)

                if not await self._save_changed_password(username, user, new_hash):
                    result["message"] = "Password change could not be saved"
                    return result

                await self._audit_password_change(username, strength_check["score"])
                await self._log_password_change_attempt(username, success=True)
                result["success"] = True
                result["message"] = "Password changed successfully"
                get_module_logger(__name__).info(
                    f"Password changed successfully for user: {username}"
                )

                return result

            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error changing password for {username}: {e}"
                )
                result["message"] = f"System error: {e!s}"
                return result

    @staticmethod
    async def _save_changed_password(username: str, user: User, new_hash: str) -> bool:
        from ..core.database_keys import DatabaseKeys

        user.hashed_password = new_hash
        user.updated_at = datetime.now(UTC)
        user_key = (
            DatabaseKeys.user_key_by_uuid(user.uuid)
            if user.uuid
            else f"users:{username}"
        )
        return await db.set(user_key, user.model_dump())

    @staticmethod
    async def _audit_password_change(username: str, score: int) -> None:
        from ..infrastructure.logging.audit_logger import audit_logger

        if score <= 1:
            password_bucket = "weak"
        elif score == 2:
            password_bucket = "fair"
        else:
            password_bucket = "strong"
        await audit_logger.log_security_event(
            event_type="password_change",
            username=username,
            details={
                "timestamp": datetime.now(UTC).isoformat(),
                "password_score": password_bucket,
            },
        )

    @staticmethod
    async def _log_password_change_attempt(
        username: str, *, success: bool, failure_reason: str | None = None
    ) -> None:
        try:
            from ..infrastructure.logging.audit_logger import audit_logger
            from ..infrastructure.middleware.correlation import client_ip_var

            fields = {"failure_reason": failure_reason} if failure_reason else {}
            await audit_logger.log_auth_attempt(
                username=username,
                success=success,
                ip_address=client_ip_var.get() or "unknown",
                method="password_change",
                **fields,
            )
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )


user_authenticator = UserAuthenticator()
