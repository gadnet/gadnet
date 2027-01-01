#!/usr/bin/env python3

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from ..auth.models import User
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..core.db_utils.constants import TTL_AUDIT_LOG, TTL_DEVICE_BINDING
from ..core.exceptions import HTTPAuthorizationError, StorageError
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger


class DeviceOwnershipManager:

    def __init__(self):
        self.ownership_key_prefix = "device_ownership:"
        self.audit_key_prefix = "device_access_audit:"

    async def assign_ownership(
        self, mac_address: str, owner_username: str, assigned_by: str
    ) -> bool:
        try:
            mac_norm = DatabaseKeys.normalize_mac_for_key(mac_address)
            ownership_key = f"{self.ownership_key_prefix}{mac_norm}"

            from ..network.wireguard.service import protect_new_device

            await protect_new_device(owner_username, mac_norm)
            user_data = await db.get_user_safe(owner_username)
            owner_uuid = user_data.get("uuid") if user_data else None

            ownership_data = {
                "owner": owner_username,
                "owner_uuid": owner_uuid,
                "mac_address": mac_norm,
                "assigned_by": assigned_by,
                "assigned_at": datetime.now(UTC).isoformat(),
                "updated_at": datetime.now(UTC).isoformat(),
            }

            if not await db.set(ownership_key, ownership_data):
                raise StorageError("Device ownership write was not confirmed")

            if owner_uuid:
                owner_devices_key = f"user_devices:{owner_uuid}"
                user_devices = await db.get(owner_devices_key) or []
                if mac_norm not in user_devices:
                    user_devices.append(mac_norm)
                    await db.set(
                        owner_devices_key, user_devices, expire=TTL_DEVICE_BINDING
                    )
                await db.set(
                    f"user_devices_index:{owner_username}", owner_uuid, expire=None
                )
                legacy_key = f"user_devices:{owner_username}"
                legacy_devices = await db.get(legacy_key)
                if legacy_devices:
                    get_module_logger(__name__).info(
                        f"Migrating user_devices from username to UUID key for {owner_username}"
                    )
                    for device in legacy_devices:
                        if device not in user_devices:
                            user_devices.append(device)
                    await db.set(
                        owner_devices_key, user_devices, expire=TTL_DEVICE_BINDING
                    )
                    await db.delete(legacy_key)
            else:
                owner_devices_key = f"user_devices:{owner_username}"
                user_devices = await db.get(owner_devices_key) or []
                if mac_norm not in user_devices:
                    user_devices.append(mac_norm)
                    await db.set(
                        owner_devices_key, user_devices, expire=TTL_DEVICE_BINDING
                    )

            get_module_logger(__name__).info(
                f"Device ownership assigned: {mac_norm} -> {owner_username} (by {assigned_by})"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error assigning device ownership: {e}")
            return False

    async def get_device_owner(
        self, mac_address: str, *, require_confirmed: bool = False
    ) -> tuple[str | None, str | None]:
        try:
            mac_norm = DatabaseKeys.normalize_mac_for_key(mac_address)
            ownership_key = f"{self.ownership_key_prefix}{mac_norm}"
            if require_confirmed:
                (ownership_data,) = await db.mget_confirmed_records([ownership_key])
                if ownership_data is not None and not isinstance(ownership_data, dict):
                    raise StorageError("Invalid device ownership record")
            else:
                ownership_data = await db.get(ownership_key)

            if require_confirmed and ownership_data is not None:
                identifiers = (
                    ownership_data.get("owner"),
                    ownership_data.get("owner_uuid"),
                )
                if not any(identifiers) or any(
                    value is not None and not isinstance(value, str)
                    for value in identifiers
                ):
                    raise StorageError("Invalid device owner identifiers")
            if ownership_data:
                return ownership_data.get("owner"), ownership_data.get("owner_uuid")
            return None, None
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting device owner: {e}")
            if require_confirmed:
                raise
            return None, None

    async def get_device_owner_usernames(
        self, mac_addresses: list[str], *, require_complete: bool
    ) -> dict[str, str]:
        keys: dict[str, list[str]] = {}
        for mac in dict.fromkeys(mac_addresses):
            try:
                normalised = DatabaseKeys.normalize_mac_for_key(mac)
            except (TypeError, ValueError):
                continue
            keys.setdefault(f"{self.ownership_key_prefix}{normalised}", []).append(mac)
        rows = await self._read_dns_owner_records(
            keys, require_complete=require_complete
        )
        assignments: dict[str, dict[str, Any]] = {}
        for key, row in rows.items():
            if row is None:
                continue
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("owner"), str)
                or not row["owner"]
                or (
                    row.get("owner_uuid") is not None
                    and not isinstance(row["owner_uuid"], str)
                )
            ):
                if require_complete:
                    raise ValueError("Device ownership record is invalid")
                continue
            assignments[key] = row
        names = await self._dns_owner_accounts(
            assignments, require_complete=require_complete
        )
        return {
            mac: current_name
            for key, current_name in names.items()
            for mac in keys[key]
        }

    @staticmethod
    async def _read_dns_owner_records(
        keys: Iterable[str], *, require_complete: bool
    ) -> dict[str, Any]:
        from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

        ordered = list(dict.fromkeys(keys))
        if not ordered:
            return {}
        if IS_DEVELOPMENT or IS_WINDOWS:
            read = db.mget_confirmed_records if require_complete else db.mget
        else:
            read = db.mget_primary
        records: dict[str, Any] = {}
        for offset in range(0, len(ordered), 100):
            batch = ordered[offset : offset + 100]
            records.update(zip(batch, await read(batch), strict=require_complete))
        return records

    async def _dns_owner_accounts(
        self, assignments: dict[str, dict[str, Any]], *, require_complete: bool
    ) -> dict[str, str]:
        first_keys = {
            key: (
                DatabaseKeys.user_key_by_uuid(row["owner_uuid"])
                if row.get("owner_uuid")
                else DatabaseKeys.username_index_key(row["owner"])
            )
            for key, row in assignments.items()
        }
        initial = await self._read_dns_owner_records(
            first_keys.values(), require_complete=require_complete
        )
        checks: dict[str, str] = {}
        for key, row in assignments.items():
            value = initial.get(first_keys[key])
            if row.get("owner_uuid"):
                name = value.get("username") if isinstance(value, dict) else None
                if isinstance(name, str) and name:
                    checks[key] = DatabaseKeys.username_index_key(name)
            elif isinstance(value, str) and value:
                checks[key] = DatabaseKeys.user_key_by_uuid(value)
            elif value is None:
                checks[key] = DatabaseKeys.user_key_by_uuid(row["owner"])
        confirmed = await self._read_dns_owner_records(
            checks.values(), require_complete=require_complete
        )
        names: dict[str, str] = {}
        for key, check in checks.items():
            row = assignments[key]
            first = initial.get(first_keys[key])
            second = confirmed.get(check)
            account = first if row.get("owner_uuid") else second
            if not isinstance(account, dict) or not account.get("is_active", True):
                continue
            name = account.get("username")
            if not isinstance(name, str) or not name:
                continue
            if row.get("owner_uuid"):
                if (
                    account.get("uuid") != row["owner_uuid"]
                    or second != row["owner_uuid"]
                ):
                    continue
            elif (
                name.casefold() != row["owner"].casefold()
                or (first is not None and account.get("uuid") != first)
                or not self._account_existed_when_assigned(row, account)
            ):
                continue
            names[key] = name
        return names

    @staticmethod
    def _account_existed_when_assigned(
        assignment: dict[str, Any], account: dict[str, Any]
    ) -> bool:
        try:
            assigned = datetime.fromisoformat(str(assignment.get("assigned_at")))
            created = datetime.fromisoformat(str(account.get("created_at")))
        except ValueError:
            return False
        if assigned.tzinfo is None:
            assigned = assigned.replace(tzinfo=UTC)
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        return created <= assigned

    async def get_user_devices(
        self, username: str, *, raise_on_error: bool = False
    ) -> list[str]:
        try:
            user_data = await db.get_user_safe(username)
            user_uuid = user_data.get("uuid") if user_data else None

            user_devices = None
            if user_uuid:
                user_devices = await db.get(f"user_devices:{user_uuid}")

            if not user_devices:
                user_devices = await db.get(f"user_devices:{username}")

            return user_devices or []

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting user devices: {e}")
            if raise_on_error:
                raise
            return []

    async def validate_device_access(
        self, mac_address: str, current_user: User, operation: str
    ) -> bool:
        try:
            if current_user.is_admin():
                await self._log_device_access(
                    mac_address, current_user.username, operation, "allowed_admin"
                )
                return True

            owner_username, owner_uuid = await self.get_device_owner(mac_address)

            if not owner_username and not owner_uuid:
                await self._log_device_access(
                    mac_address, current_user.username, operation, "denied_no_owner"
                )
                get_module_logger(__name__).warning(
                    f"IDOR attempt: {current_user.username} tried to {operation} unowned device {mac_address}"
                )
                raise HTTPAuthorizationError(
                    f"Access denied: Device {mac_address} has no assigned owner"
                )

            is_owner = False
            match_method = None

            if owner_username and owner_username == current_user.username:
                is_owner = True
                match_method = "username"

            if not is_owner and owner_uuid:
                user_uuid = getattr(current_user, "uuid", None)
                if user_uuid and owner_uuid == user_uuid:
                    is_owner = True
                    match_method = "uuid"
                    get_module_logger(__name__).info(
                        f"MIGRATION: Device {mac_address} access granted via UUID match "
                        f"(username changed from {owner_username} to {current_user.username})"
                    )

            if not is_owner:
                await self._log_device_access(
                    mac_address, current_user.username, operation, "denied_not_owner"
                )
                get_module_logger(__name__).warning(
                    f"IDOR attempt: {current_user.username} tried to {operation} device {mac_address} "
                    f"owned by {owner_username}"
                )
                raise HTTPAuthorizationError(
                    f"Access denied: You do not own this device (owned by {owner_username})"
                )

            await self._log_device_access(
                mac_address,
                current_user.username,
                operation,
                f"allowed_owner_{match_method}",
            )
            get_module_logger(__name__).debug(
                f"Device access granted: {current_user.username} can {operation} device {mac_address} (matched by {match_method})"
            )
            return True

        except HTTPAuthorizationError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(f"Error validating device access: {e}")
            raise HTTPAuthorizationError(
                "Device access validation error - access denied"
            )

    async def transfer_ownership(
        self, mac_address: str, new_owner: str, transferred_by: str
    ) -> bool:
        try:
            mac_norm = DatabaseKeys.normalize_mac_for_key(mac_address)

            current_owner, current_owner_uuid = await self.get_device_owner(
                mac_norm, require_confirmed=True
            )

            if not current_owner and not current_owner_uuid:
                get_module_logger(__name__).warning(
                    f"Cannot transfer ownership - device {mac_norm} has no owner"
                )
                return False

            old_owner_uuid = current_owner_uuid
            if not old_owner_uuid and current_owner:
                old_user_data = await db.get_user_safe(current_owner)
                old_owner_uuid = old_user_data.get("uuid") if old_user_data else None

            if old_owner_uuid:
                old_owner_devices_key = f"user_devices:{old_owner_uuid}"
            else:
                old_owner_devices_key = f"user_devices:{current_owner}"

            success = await self.assign_ownership(mac_norm, new_owner, transferred_by)

            if success:
                stored_owner, stored_uuid = await self.get_device_owner(
                    mac_norm, require_confirmed=True
                )
                if stored_owner != new_owner:
                    raise StorageError("Device ownership transfer was not confirmed")
                if (
                    old_owner_devices_key
                    != f"user_devices:{stored_uuid or stored_owner}"
                ):
                    await self._remove_from_device_index(
                        old_owner_devices_key, mac_norm
                    )
                transfer_log = {
                    "mac_address": mac_norm,
                    "old_owner": current_owner,
                    "old_owner_uuid": current_owner_uuid,
                    "new_owner": new_owner,
                    "transferred_by": transferred_by,
                    "timestamp": datetime.now(UTC).isoformat(),
                }

                transfer_key = f"device_transfer:{int(datetime.now(UTC).timestamp())}"
                await db.set(transfer_key, transfer_log, expire=TTL_AUDIT_LOG)

                try:
                    await audit_logger.log_security_event(
                        event_type="device_ownership_transferred",
                        username=transferred_by,
                        details={
                            "mac_address": mac_norm,
                            "old_owner": current_owner,
                            "old_owner_uuid": current_owner_uuid,
                            "new_owner": new_owner,
                        },
                        severity="high",
                    )
                except Exception as audit_err:
                    get_module_logger(__name__).error(
                        f"Canonical audit mirror failed for "
                        f"device_ownership_transferred: {audit_err}"
                    )

                get_module_logger(__name__).info(
                    f"Device ownership transferred: {mac_norm} "
                    f"from {current_owner} to {new_owner} (by {transferred_by})"
                )

            return success

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error transferring device ownership: {e}"
            )
            return False

    async def remove_ownership(self, mac_address: str, removed_by: str) -> bool:
        try:
            mac_norm = DatabaseKeys.normalize_mac_for_key(mac_address)

            owner_username, owner_uuid = await self.get_device_owner(
                mac_norm, require_confirmed=True
            )
            if not owner_username and not owner_uuid:
                return True

            if not owner_uuid and owner_username:
                user_data = await db.get_user_safe(owner_username)
                owner_uuid = user_data.get("uuid") if user_data else None
            ownership_key = f"{self.ownership_key_prefix}{mac_norm}"
            await db.delete(ownership_key)
            (remaining,) = await db.mget_confirmed_records([ownership_key])
            if remaining is not None:
                raise StorageError("Device ownership removal was not confirmed")

            await self._remove_from_device_index(
                f"user_devices:{owner_uuid or owner_username}", mac_norm
            )

            removal_log = {
                "mac_address": mac_norm,
                "previous_owner": owner_username,
                "previous_owner_uuid": owner_uuid,
                "removed_by": removed_by,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            removal_key = (
                f"device_ownership_removal:{int(datetime.now(UTC).timestamp())}"
            )
            await db.set(removal_key, removal_log, expire=TTL_AUDIT_LOG)

            try:
                await audit_logger.log_security_event(
                    event_type="device_ownership_removed",
                    username=removed_by,
                    details={
                        "mac_address": mac_norm,
                        "previous_owner": owner_username,
                        "previous_owner_uuid": owner_uuid,
                    },
                    severity="high",
                )
            except Exception as audit_err:
                get_module_logger(__name__).error(
                    f"Canonical audit mirror failed for "
                    f"device_ownership_removed: {audit_err}"
                )

            get_module_logger(__name__).info(
                f"Device ownership removed: {mac_norm} (by {removed_by})"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error removing device ownership: {e}")
            return False

    @staticmethod
    async def _remove_from_device_index(key: str, mac: str) -> None:
        devices = await db.get(key) or []
        if mac in devices:
            remaining = [entry for entry in devices if entry != mac]
            if not await db.set(key, remaining, expire=TTL_DEVICE_BINDING):
                get_module_logger(__name__).warning(
                    "Device ownership saved but device index cleanup was not confirmed"
                )

    async def owners_for(self, mac_addresses: list[str]) -> dict[str, str]:
        macs: list[str] = []
        keys: list[str] = []
        for mac in mac_addresses:
            try:
                norm = DatabaseKeys.normalize_mac_for_key(mac)
            except (ValueError, TypeError, AttributeError):
                continue
            macs.append(mac)
            keys.append(f"{self.ownership_key_prefix}{norm}")
        if not keys:
            return {}
        rows = await db.mget(keys)
        return {
            mac: row["owner"]
            for mac, row in zip(macs, rows, strict=False)
            if isinstance(row, dict) and row.get("owner")
        }

    async def release_all_for_user(self, username: str, removed_by: str) -> int:
        macs: set[str] = set(await self.get_user_devices(username))
        async for key in db.scan_iter(match=f"{self.ownership_key_prefix}*"):
            row = await db.get(key)
            if isinstance(row, dict) and row.get("owner") == username:
                macs.add(key[len(self.ownership_key_prefix) :])
        released = 0
        for mac in macs:
            owner, _uuid = await self.get_device_owner(mac)
            if owner == username and await self.remove_ownership(mac, removed_by):
                released += 1
        return released

    async def _log_device_access(
        self, mac_address: str, username: str, operation: str, result: str
    ):
        try:
            try:
                mac_norm = DatabaseKeys.normalize_mac_for_key(mac_address)
            except ValueError:
                mac_norm = mac_address

            audit_log = {
                "mac_address": mac_norm,
                "username": username,
                "operation": operation,
                "result": result,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            audit_key = f"{self.audit_key_prefix}{int(datetime.now(UTC).timestamp())}:{username}:{mac_norm}"
            await db.set(audit_key, audit_log, expire=86400 * 30)

            if result.startswith("allowed_"):
                await audit_logger.log_security_event(
                    event_type="device_access_granted",
                    username=username,
                    details={
                        "mac_address": mac_norm,
                        "operation": operation,
                        "match_method": result.removeprefix("allowed_"),
                    },
                    severity="low",
                )

            if "denied" in result:
                await audit_logger.log_security_event(
                    event_type="idor_attempt_blocked",
                    username=username,
                    details={
                        "mac_address": mac_norm,
                        "operation": operation,
                        "result": result,
                    },
                    severity="medium",
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging device access: {e}")


device_ownership_manager = DeviceOwnershipManager()
