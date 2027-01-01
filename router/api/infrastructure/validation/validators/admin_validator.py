#!/usr/bin/env python3

import re
from datetime import UTC, datetime
from typing import Any

from ..core.base import BaseValidator, ValidationResult
from .security_validator import SecurityValidator


class AdminValidator(BaseValidator):

    def __init__(self):
        super().__init__()
        self.security_validator = SecurityValidator()

    async def validate_admin_credentials(
        self, username: str, provided_data: dict[str, Any]
    ) -> ValidationResult:
        result = self.create_result()

        username_error = self.validate_required_field(username, "username")
        if username_error:
            result.add_error(username_error)
            return result

        try:
            from ....core.database import db

            user_data = await db.get_user_safe(username)
            if not user_data:
                result.add_error("Admin user not found")
                return result

            is_admin = user_data.get("is_admin", False)
            is_active = user_data.get("is_active", False)

            if not is_admin:
                result.add_error("User does not have admin privileges")
                return result

            if not is_active:
                result.add_error("Admin account is inactive")
                return result

            result.data["admin_username"] = username
            result.data["admin_roles"] = user_data.get("roles", [])
            result.data["admin_permissions"] = user_data.get("permissions", [])
            result.data["is_verified_admin"] = True

            await self._validate_admin_session_context(username, provided_data, result)

        except Exception as e:
            self.logger.error(f"Admin credential validation error: {e}")
            result.add_error("Admin validation system error")

        return result

    async def _validate_admin_session_context(
        self, username: str, provided_data: dict[str, Any], result: ValidationResult
    ):
        try:
            device_fingerprint = provided_data.get("device_fingerprint")
            if device_fingerprint:
                device_result = self.security_validator.validate_device_fingerprint(
                    device_fingerprint
                )
                if not device_result.is_valid:
                    result.add_warning("Admin device fingerprint validation failed")

            client_ip = provided_data.get("client_ip")
            if client_ip:
                if self._is_suspicious_admin_ip(client_ip):
                    result.add_warning(
                        f"Admin access from potentially suspicious IP: {client_ip}"
                    )
                    result.data["requires_enhanced_monitoring"] = True

            current_hour = datetime.now(UTC).hour
            if current_hour < 6 or current_hour > 22:
                result.add_warning("Admin access outside normal hours detected")
                result.data["unusual_timing"] = True

        except Exception as e:
            self.logger.error(f"Admin session context validation error: {e}")

    def _is_suspicious_admin_ip(self, ip: str) -> bool:
        try:
            import ipaddress

            ip_obj = ipaddress.ip_address(ip)

            if ip_obj.is_loopback:
                return True

            private_ranges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

            for range_str in private_ranges:
                if ip_obj in ipaddress.ip_network(range_str):
                    return False

            return False

        except ValueError:
            return True

    async def validate_admin_operation(
        self, username: str, operation: str, target_data: dict[str, Any]
    ) -> ValidationResult:
        result = self.create_result()

        admin_result = await self.validate_admin_credentials(username, {})
        if not admin_result.is_valid:
            result.errors.extend(admin_result.errors)
            return result

        allowed_operations = [
            "user_management",
            "device_management",
            "system_configuration",
            "security_monitoring",
            "network_management",
            "certificate_management",
            "emergency_access",
        ]

        if operation not in allowed_operations:
            result.add_error(f"Unknown admin operation: {operation}")
            return result

        if operation == "user_management":
            self._validate_user_management_operation(target_data, result)
        elif operation == "device_management":
            self._validate_device_management_operation(target_data, result)
        elif operation == "emergency_access":
            await self._validate_emergency_access_operation(
                username, target_data, result
            )

        result.data["operation"] = operation
        result.data["validated_admin"] = username

        return result

    def _validate_user_management_operation(
        self, target_data: dict[str, Any], result: ValidationResult
    ):
        target_user = target_data.get("target_username")
        action = target_data.get("action")

        if not target_user:
            result.add_error("Target username required for user management")
            return

        if not re.match(r"^[a-zA-Z0-9_-]{3,32}$", target_user):
            result.add_error("Invalid target username format")

        allowed_actions = [
            "create",
            "modify",
            "delete",
            "activate",
            "deactivate",
            "reset_password",
        ]
        if action not in allowed_actions:
            result.add_error(f"Invalid user management action: {action}")

        if action in ["delete", "deactivate"]:
            reason = target_data.get("reason")
            if not reason or len(reason.strip()) < 10:
                result.add_error(
                    "Detailed reason required for user deletion/deactivation"
                )

    def _validate_device_management_operation(
        self, target_data: dict[str, Any], result: ValidationResult
    ):
        device_fingerprint = target_data.get("device_fingerprint")
        action = target_data.get("action")
        target_user = target_data.get("target_username")

        if not device_fingerprint:
            result.add_error("Device fingerprint required")
            return

        if not target_user:
            result.add_error("Target username required for device management")
            return

        device_result = self.security_validator.validate_device_fingerprint(
            device_fingerprint
        )
        if not device_result.is_valid:
            result.errors.extend(device_result.errors)

        allowed_actions = ["block", "unblock", "approve", "revoke"]
        if action not in allowed_actions:
            result.add_error(f"Invalid device management action: {action}")

        if action in ["block", "revoke"]:
            reason = target_data.get("reason")
            if not reason or len(reason.strip()) < 5:
                result.add_error("Reason required for device blocking/revoking")

    async def _validate_emergency_access_operation(
        self, admin_username: str, target_data: dict[str, Any], result: ValidationResult
    ):
        emergency_type = target_data.get("emergency_type")
        justification = target_data.get("justification")

        if not justification or len(justification.strip()) < 20:
            result.add_error(
                "Detailed justification (min 20 chars) required for emergency access"
            )
            return

        allowed_emergency_types = [
            "account_recovery",
            "security_breach_response",
            "system_maintenance",
            "critical_bug_fix",
        ]

        if emergency_type not in allowed_emergency_types:
            result.add_error(f"Invalid emergency type: {emergency_type}")

        result.data["emergency_access_requested"] = True
        result.data["requires_audit_trail"] = True
        result.data["emergency_type"] = emergency_type
        result.data["justification"] = justification

        if emergency_type in ["security_breach_response", "account_recovery"]:
            result.data["requires_multi_admin_approval"] = True
            result.add_warning(
                "This emergency operation may require multiple admin approval"
            )

    def validate(self, data: Any) -> ValidationResult:
        return self.create_result(
            False,
            [
                "Admin validation requires async operations. "
                "Call validate_admin_credentials() or validate_admin_operation() directly with await."
            ],
        )
