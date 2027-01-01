#!/usr/bin/env python3

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from ..auth.models import DevicePolicy as BaseDevicePolicy
from ..auth.models import User
from ..core.database import db
from ..core.exceptions import DeviceError, ValidationError
from ..infrastructure.logging.logger_factory import get_module_logger

_REDIS_KEY_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9\-_\.]")


def _sanitize_redis_key_component(value: str) -> str:
    if not value:
        raise ValueError("Cannot sanitize empty value for Redis key")

    sanitized = _REDIS_KEY_SANITIZE_RE.sub("_", value)

    if not sanitized or sanitized == "_" * len(sanitized):
        raise ValueError(f"Value '{value}' cannot be safely sanitized for Redis key")

    return sanitized


class UserDeviceBinding(BaseModel):

    binding_id: str
    username: str
    device_mac: str
    device_name: str
    access_level: str = "standard"
    custom_zones: list[str] = Field(default=[])
    session_limits: dict[str, int] = Field(default={})
    is_trusted: bool = False
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_used: datetime | None = None


class PolicyManager:

    def __init__(self):
        self.default_policies = {
            "admin": {
                "allowed_zones": ["admin", "trusted", "guest", "iot", "isolation"],
                "max_session_hours": 24,
                "require_approval": False,
                "can_manage_devices": True,
            },
            "user": {
                "allowed_zones": ["guest"],
                "max_session_hours": 8,
                "require_approval": True,
                "can_manage_devices": False,
            },
            "guest": {
                "allowed_zones": ["guest"],
                "max_session_hours": 4,
                "require_approval": True,
                "can_manage_devices": False,
            },
        }

    async def create_device_policy(
        self,
        username: str,
        device_mac: str,
        device_name: str,
        allowed_zones: list[str],
        created_by: str,
        session_duration_hours: int = 8,
    ) -> BaseDevicePolicy:
        try:
            user_data = await db.get_user_safe(username)
            if not user_data:
                raise ValidationError(f"User {username} not found")

            user = User(**user_data)

            user_policy = await self._get_user_policy(user)
            invalid_zones = [
                zone
                for zone in allowed_zones
                if zone not in user_policy["allowed_zones"]
            ]
            if invalid_zones:
                raise ValidationError(
                    f"User {username} not allowed in zones: {invalid_zones}"
                )

            policy = BaseDevicePolicy(
                device_mac=device_mac,
                device_name=device_name,
                username=username,
                allowed_zones=allowed_zones,
                session_duration_hours=min(
                    session_duration_hours, user_policy["max_session_hours"]
                ),
                auto_approve=not user_policy["require_approval"],
                require_approval=user_policy["require_approval"],
                created_by=created_by,
            )

            user_uuid = user_data.get("uuid") if user_data else None

            safe_username = _sanitize_redis_key_component(username)
            safe_user_id = (
                _sanitize_redis_key_component(user_uuid) if user_uuid else safe_username
            )
            safe_device_mac = _sanitize_redis_key_component(device_mac)

            await db.set(
                f"device_policy:{safe_user_id}:{safe_device_mac}", policy.model_dump()
            )

            if user_uuid:
                await db.set(
                    f"device_policy_index:{safe_username}", user_uuid, expire=None
                )
                legacy_policy = await db.get(
                    f"device_policy:{safe_username}:{safe_device_mac}"
                )
                if legacy_policy:
                    get_module_logger(__name__).info(
                        f"Migrating device policy from username to UUID key for {username}"
                    )
                    await db.delete(f"device_policy:{safe_username}:{safe_device_mac}")

            binding = UserDeviceBinding(
                binding_id=f"{safe_user_id}:{safe_device_mac}",
                username=username,
                device_mac=device_mac,
                device_name=device_name,
                custom_zones=allowed_zones,
                session_limits={"max_duration_hours": session_duration_hours},
            )

            await db.set(
                f"user_device_binding:{safe_user_id}:{safe_device_mac}",
                binding.model_dump(),
            )

            get_module_logger(__name__).info(
                f"Created device policy for {username}:{device_mac}"
            )
            return policy

        except Exception as e:
            get_module_logger(__name__).error(f"Error creating device policy: {e}")
            raise DeviceError(f"Failed to create device policy: {e!s}")

    async def get_user_policies(
        self, username: str, current_user: User
    ) -> list[BaseDevicePolicy]:
        try:
            user_context = {
                "username": current_user.username,
                "roles": current_user.roles,
                "is_super_admin": (
                    current_user.is_super_admin
                    if hasattr(current_user, "is_super_admin")
                    else False
                ),
            }

            user_data = await db.get_user_safe(username)
            user_uuid = user_data.get("uuid") if user_data else None

            safe_username = _sanitize_redis_key_component(username)
            policies = []

            if user_uuid:
                safe_user_uuid = _sanitize_redis_key_component(user_uuid)
                policy_keys = await db.keys(
                    f"device_policy:{safe_user_uuid}:*", user_context=user_context
                )

                for key in policy_keys:
                    policy_data = await db.get(key)
                    if policy_data:
                        try:
                            policy = BaseDevicePolicy(**policy_data)
                            policies.append(policy)
                        except Exception as e:
                            get_module_logger(__name__).warning(
                                f"Invalid policy data in {key}: {e}"
                            )

            legacy_keys = await db.keys(
                f"device_policy:{safe_username}:*", user_context=user_context
            )
            for key in legacy_keys:
                policy_data = await db.get(key)
                if policy_data:
                    try:
                        policy = BaseDevicePolicy(**policy_data)
                        if not any(p.device_mac == policy.device_mac for p in policies):
                            policies.append(policy)
                    except Exception as e:
                        get_module_logger(__name__).warning(
                            f"Invalid policy data in {key}: {e}"
                        )

            return policies

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting user policies: {e}")
            return []

    async def delete_device_policy(self, username: str, device_mac: str) -> bool:
        try:
            user_data = await db.get_user_safe(username)
            user_uuid = user_data.get("uuid") if user_data else None

            safe_username = _sanitize_redis_key_component(username)
            safe_device_mac = _sanitize_redis_key_component(device_mac)

            if user_uuid:
                safe_user_uuid = _sanitize_redis_key_component(user_uuid)
                await db.delete(f"device_policy:{safe_user_uuid}:{safe_device_mac}")

            await db.delete(f"device_policy:{safe_username}:{safe_device_mac}")

            if user_uuid:
                safe_user_uuid = _sanitize_redis_key_component(user_uuid)
                await db.delete(
                    f"user_device_binding:{safe_user_uuid}:{safe_device_mac}"
                )
            await db.delete(f"user_device_binding:{safe_username}:{safe_device_mac}")

            get_module_logger(__name__).info(
                f"Deleted device policy for {username}:{device_mac}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error deleting device policy: {e}")
            return False

    async def _get_user_policy(self, user: User) -> dict[str, Any]:
        if "admin" in user.roles:
            return self.default_policies["admin"]
        if "user" in user.roles:
            return self.default_policies["user"]
        return self.default_policies["guest"]

    async def cleanup_expired_policies(
        self, inactive_days: int = 90, grace_period_days: int = 7, dry_run: bool = False
    ) -> dict:
        logger = get_module_logger(__name__)
        try:
            logger.info(
                f"Starting policy cleanup (inactive_days={inactive_days}, dry_run={dry_run})"
            )
            policy_keys = await db.keys("device_policy:*", user_context=None)
            if not policy_keys:
                logger.debug("No device policies found for cleanup")
                return {
                    "success": True,
                    "total_checked": 0,
                    "cleaned": 0,
                    "skipped": 0,
                    "errors": [],
                }

            now = datetime.now(UTC)
            inactive_cutoff = now - timedelta(days=inactive_days)
            grace_cutoff = inactive_cutoff - timedelta(days=grace_period_days)
            cleaned: list[dict[str, Any]] = []
            errors: list[str] = []
            logger.info(f"Checking {len(policy_keys)} device policies...")
            for key in policy_keys:
                try:
                    candidate = await self._policy_cleanup_candidate(
                        key, inactive_cutoff, grace_cutoff
                    )
                    if candidate is None:
                        continue
                    username = candidate["username"]
                    device_mac = candidate["device_mac"]
                    reason = candidate["reason"]

                    if dry_run:
                        logger.info(
                            f"[DRY RUN] Would clean up policy: {username}:{device_mac} ({reason})"
                        )
                    elif await self.delete_device_policy(username, device_mac):
                        logger.info(
                            f"Cleaned up policy: {username}:{device_mac} ({reason})"
                        )
                    else:
                        error = f"Failed to delete policy: {username}:{device_mac}"
                        logger.error(error)
                        errors.append(error)
                        continue

                    cleaned.append(candidate)
                except Exception as exc:
                    error = f"Error processing policy {key}: {exc}"
                    logger.error(error)
                    errors.append(error)

            stats = {
                "total_checked": len(policy_keys),
                "cleaned": len(cleaned),
                "skipped": len(policy_keys) - len(cleaned),
                "errors": errors,
                "cleaned_policies": cleaned,
            }
            logger.info(
                "Policy cleanup completed (checked=%d, cleaned=%d, skipped=%d, errors=%d, dry_run=%s)",
                stats["total_checked"],
                stats["cleaned"],
                stats["skipped"],
                len(errors),
                dry_run,
            )
            await db.set(
                f"policy_cleanup:stats:{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}",
                stats,
                expire=2592000,
            )
            return {"success": True, **stats}

        except Exception as exc:
            error = f"Policy cleanup failed: {exc}"
            logger.error(error)
            return {
                "success": False,
                "error": error,
                "total_checked": 0,
                "cleaned": 0,
                "skipped": 0,
            }

    @staticmethod
    async def _policy_cleanup_candidate(
        key: str, inactive_cutoff: datetime, grace_cutoff: datetime
    ) -> dict[str, Any] | None:
        logger = get_module_logger(__name__)
        policy_data = await db.get(key)
        if not policy_data:
            return None
        try:
            policy = BaseDevicePolicy(**policy_data)
        except Exception as exc:
            logger.warning(f"Failed to parse policy {key}: {exc}")
            return None

        key_parts = key.split(":", 2)
        if len(key_parts) != 3:
            logger.warning(f"Invalid policy key format: {key}")
            return None
        _, username, device_mac = key_parts
        if policy.last_modified >= inactive_cutoff:
            return None

        safe_username = _sanitize_redis_key_component(username)
        safe_device_mac = _sanitize_redis_key_component(device_mac)
        binding_data = await db.get(
            f"user_device_binding:{safe_username}:{safe_device_mac}"
        )
        reason = "orphaned_policy"
        if binding_data:
            try:
                binding = UserDeviceBinding(**binding_data)
                if binding.last_used:
                    if binding.last_used >= grace_cutoff:
                        return None
                    reason = f"inactive_since_{binding.last_used.strftime('%Y-%m-%d')}"
                elif binding.created_at < grace_cutoff:
                    reason = "never_used"
                else:
                    return None
            except Exception as exc:
                logger.warning(
                    f"Failed to parse binding for {username}:{device_mac}: {exc}"
                )
                return None

        return {
            "username": username,
            "device_mac": device_mac,
            "last_modified": (
                policy.last_modified.isoformat() if policy.last_modified else None
            ),
            "reason": reason,
        }


policy_manager = PolicyManager()
