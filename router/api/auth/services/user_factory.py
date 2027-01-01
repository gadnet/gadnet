#!/usr/bin/env python3

import logging as _audit_logging
import uuid as uuid_module
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_logger
from ..security_lock import account_lock

_audit_silent_logger = _audit_logging.getLogger(__name__)
AuthMethod = Literal["webauthn", "certificate", "certificate_2fa"]

TwoFAMethodType = Literal["pin", "passkey"] | None


@dataclass
class UserCreationResult:

    success: bool
    is_new_user: bool = False
    error_message: str | None = None
    user_data: dict[str, Any] | None = None

    def created_account(self, user_uuid: str) -> bool:
        return (
            self.success
            and self.is_new_user
            and (self.user_data or {}).get("uuid") == user_uuid
        )


async def rollback_passkey_admin(
    username: str, user_uuid: str, client_ip: str, *, flow: str
) -> None:
    key = DatabaseKeys.user_key_by_uuid(user_uuid)
    try:
        deleted = await db.delete_user_with_indexes(user_uuid)
        if deleted is True and await db.get(key) is None:
            return
        raise RuntimeError("Account removal was not confirmed")
    except Exception as error:
        _audit_silent_logger.error(
            "First-admin passkey account removal failed (%s)", type(error).__name__
        )

    try:
        account = await db.get(key)
        if (
            isinstance(account, dict)
            and account.get("uuid") == user_uuid
            and account.get("username") == username
        ):
            disabled = {
                **account,
                "is_active": False,
                "disabled": True,
                "is_ghost": True,
                "ghost_reason": "webauthn_rollback_failed",
            }
            if not await db.set(key, disabled):
                raise RuntimeError("Account disablement was not confirmed")
    except Exception as error:
        _audit_silent_logger.error(
            "First-admin passkey account disablement failed (%s)", type(error).__name__
        )

    try:
        await audit_logger.log_security_event(
            event_type="webauthn_rollback_failed",
            username=username,
            ip_address=client_ip,
            severity="critical",
            details={"flow": flow, "user_uuid": user_uuid},
        )
    except Exception as error:
        _audit_silent_logger.error(
            "First-admin passkey rollback audit failed (%s)", type(error).__name__
        )


class AdminUserFactory:

    def __init__(self):
        self._logger = get_logger(__name__)

    async def create_admin_user(
        self,
        username: str,
        auth_method: AuthMethod,
        certificate_serial: str | None = None,
        two_fa_method: TwoFAMethodType = None,
        full_name: str | None = None,
        email: str | None = None,
        client_ip: str | None = None,
        user_uuid: str | None = None,
    ) -> UserCreationResult:
        async with account_lock(username):
            user_data = self._build_admin_user_data(
                username,
                auth_method,
                certificate_serial,
                two_fa_method,
                full_name,
                email,
                client_ip,
                user_uuid,
            )
            try:
                success, error = await db.create_user_atomic(
                    user_uuid=user_data["uuid"],
                    username=username,
                    email=user_data["email"],
                    user_data=user_data,
                )
                if success:
                    await self._record_admin_user_creation(
                        username,
                        auth_method,
                        two_fa_method,
                        client_ip,
                        has_certificate=certificate_serial is not None,
                    )
                    return UserCreationResult(
                        success=True, is_new_user=True, user_data=user_data
                    )
                return await self._handle_existing_admin_user(
                    username, user_data["email"], certificate_serial, error
                )
            except Exception as exc:
                self._logger.error(f"USER-FACTORY: User creation error: {exc}")
                return UserCreationResult(success=False, error_message=str(exc))

    @staticmethod
    def _build_admin_user_data(
        username: str,
        auth_method: AuthMethod,
        certificate_serial: str | None,
        two_fa_method: TwoFAMethodType,
        full_name: str | None,
        email: str | None,
        client_ip: str | None,
        user_uuid: str | None,
    ) -> dict[str, Any]:
        from api.auth.constants import (
            CERTIFICATE_ONLY_PASSWORD,
            DEFAULT_ADMIN_EMAIL_TEMPLATE,
            DEFAULT_ADMIN_FULL_NAME,
            DEFAULT_ADMIN_ROLES,
            WEBAUTHN_ONLY_PASSWORD,
        )

        if auth_method == "webauthn":
            hashed_password = WEBAUTHN_ONLY_PASSWORD
        else:
            hashed_password = CERTIFICATE_ONLY_PASSWORD

        final_uuid = user_uuid or str(uuid_module.uuid4())
        user_email = email or DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=username)

        now = datetime.now(UTC).isoformat()
        user_data: dict[str, Any] = {
            "uuid": final_uuid,
            "username": username,
            "full_name": full_name or DEFAULT_ADMIN_FULL_NAME,
            "email": user_email,
            "hashed_password": hashed_password,
            "roles": DEFAULT_ADMIN_ROLES,
            "is_active": True,
            "auth_method": auth_method,
            "two_fa_method": two_fa_method,
            "two_fa_required": True,
            "mobile_devices": [],
            "registered_devices": [],
            "created_at": now,
            "updated_at": now,
        }

        if certificate_serial:
            user_data["certificate_serial"] = str(certificate_serial)

        if client_ip:
            user_data["created_ip"] = client_ip
        return user_data

    async def _record_admin_user_creation(
        self,
        username: str,
        auth_method: AuthMethod,
        two_fa_method: TwoFAMethodType,
        client_ip: str | None,
        *,
        has_certificate: bool,
    ) -> None:
        self._logger.info(
            f"USER-FACTORY: Admin user created atomically: {username} "
            f"(auth: {auth_method}, 2fa: {two_fa_method})"
        )

        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="admin_user_created",
                username=username,
                ip_address=client_ip or "unknown",
                details={
                    "success": True,
                    "method": auth_method,
                    "two_fa_method": two_fa_method,
                    "has_certificate": has_certificate,
                },
                severity="low",
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (audit_logger emit non-fatal)",
                exc_info=_audit_exc,
            )

        try:
            from api.infrastructure.system.lbu_debounce import (
                schedule_lbu_commit_debounced,
            )

            schedule_lbu_commit_debounced("admin user created")
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (lbu debounce schedule non-fatal)",
                exc_info=_audit_exc,
            )

    async def _handle_existing_admin_user(
        self,
        username: str,
        user_email: str,
        certificate_serial: str | None,
        error: str | None,
    ) -> UserCreationResult:
        existing_user = await db.get_user_safe(username)

        if not existing_user:
            if "Email already exists" in (error or ""):
                self._logger.warning(
                    f"USER-FACTORY: Email already in use: {user_email}"
                )
                return UserCreationResult(
                    success=False, error_message="Email already in use"
                )
            self._logger.error(f"USER-FACTORY: User creation failed: {error}")
            return UserCreationResult(
                success=False,
                error_message=error or "User creation failed - please try again",
            )

        existing_roles = existing_user.get("roles", [])
        if "admin" not in existing_roles:
            self._logger.critical(
                f"USER-FACTORY: SECURITY - Existing user '{username}' is NOT an admin! "
                f"Roles: {existing_roles}"
            )
            return UserCreationResult(
                success=False,
                error_message="Security error - contact administrator",
            )

        if certificate_serial and not existing_user.get("certificate_serial"):
            existing_user["certificate_serial"] = str(certificate_serial)
            existing_user["updated_at"] = datetime.now(UTC).isoformat()
            if existing_user.get("uuid"):
                user_key = DatabaseKeys.user_key_by_uuid(existing_user["uuid"])
            else:
                user_key = f"users:{username}"
            await db.set(user_key, existing_user)
            self._logger.info(
                f"USER-FACTORY: Updated existing admin {username} with certificate"
            )

        self._logger.info(f"USER-FACTORY: Admin user already exists: {username}")

        return UserCreationResult(
            success=True, is_new_user=False, user_data=existing_user
        )

    async def get_user(self, username: str) -> dict[str, Any] | None:
        return await db.get_user_safe(username)


admin_user_factory = AdminUserFactory()
