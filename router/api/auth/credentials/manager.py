import json
from datetime import UTC, datetime

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import WebAuthnError
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.crypto_utils import CryptoUtils

from ..models import User, WebAuthnCredential
from ..security_lock import account_lock, webauthn_storage_lock
from ..webauthn.atomic import AtomicKeyMissing, atomic_update_with_retry


def _passkey_list_keys(username: str, user_uuid: str) -> list[str]:
    return [
        f"user_webauthn_creds:{account}"
        for account in dict.fromkeys((user_uuid, username))
        if account
    ]


def _passkey_list_flags(records: list) -> dict[str, bool]:
    stored = next((record for record in records if record is not None), None)
    if stored is None:
        return {}
    rows = stored.get("credentials") if isinstance(stored, dict) else stored
    if not isinstance(rows, list):
        raise WebAuthnError("Stored passkey list is invalid")
    flags: dict[str, bool] = {}
    for row in rows:
        credential_id = row.get("credential_id") if isinstance(row, dict) else None
        active = row.get("is_active", True) if isinstance(row, dict) else None
        if (
            not isinstance(credential_id, str)
            or not credential_id
            or type(active) is not bool
        ):
            raise WebAuthnError("Stored passkey metadata is invalid")
        if credential_id in flags and flags[credential_id] != active:
            raise WebAuthnError("Stored passkey records conflict")
        flags[credential_id] = active
    return flags


def _passkey_time(value: object) -> datetime:
    if not isinstance(value, str):
        raise WebAuthnError("Stored passkey timestamp is invalid")
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)
    return stamp.astimezone(UTC)


class CredentialManager:

    MAX_CREDENTIALS_PER_USER = 10

    def __init__(self):
        self._initialized = False

    async def initialize(self):
        if self._initialized:
            return

        get_module_logger(__name__).info("Initializing Credential Manager")
        self._initialized = True

    async def sync_registered_credential(
        self,
        username: str,
        credential: WebAuthnCredential,
    ) -> None:
        get_module_logger(__name__).info(
            f"Synced registered credential for {username}: "
            f"{credential.device_name} ({credential.device_type})"
        )

    async def remove_credential(
        self, username: str, credential_id: str, require_min_credentials: bool = True
    ) -> bool:
        async with account_lock(username):
            return await self._remove_credential_locked(
                username, credential_id, require_min_credentials
            )

    async def _remove_credential_locked(
        self, username: str, credential_id: str, require_min_credentials: bool
    ) -> bool:
        from ..webauthn import webauthn_manager

        credentials = await self.list_credentials(username)

        if require_min_credentials and len(credentials) <= 1:
            raise ValueError(
                "Cannot remove last credential. User must have at least one credential."
            )

        credential_found = next(
            (cred for cred in credentials if cred.credential_id == credential_id), None
        )

        if not credential_found:
            get_module_logger(__name__).warning(
                f"Credential not found for removal: {credential_id[:16]}..."
            )
            return False

        if credential_found.is_primary and len(credentials) > 1:
            raise ValueError(
                "Cannot remove primary credential. Set another credential as primary first."
            )

        user_data = await db.get_user_safe(username)
        if not isinstance(user_data, dict) or not (
            await webauthn_manager.revoke_credential_locked(
                User(**user_data), credential_id
            )
        ):
            raise WebAuthnError("Passkey removal was not confirmed")

        await audit_logger.log_event(
            event_type="credential_removed",
            username=username,
            details={
                "credential_id": credential_id[:16] + "...",
                "device_name": credential_found.device_name,
                "device_type": credential_found.device_type,
                "remaining_credentials": len(credentials) - 1,
            },
            severity="MEDIUM",
        )

        get_module_logger(__name__).info(
            f"Removed credential for {username}: {credential_found.device_name}"
        )

        return True

    async def count_registered_passkeys(
        self, username: str, user_uuid: str
    ) -> tuple[int, int]:
        records = await db.mget_confirmed_records(
            _passkey_list_keys(username, user_uuid)
        )
        flags = _passkey_list_flags(records)
        return len(flags), sum(flags.values())

    async def latest_registered_passkey_use(
        self, username: str, user_uuid: str
    ) -> datetime | None:
        keys = _passkey_list_keys(username, user_uuid)
        read = db.mget_confirmed_records
        flags = _passkey_list_flags(await read(keys))
        if not flags:
            return None
        if len(flags) > self.MAX_CREDENTIALS_PER_USER:
            raise WebAuthnError("Stored passkey list exceeds the read limit")

        records = await read([*keys, *map(DatabaseKeys.webauthn_credential_key, flags)])
        if _passkey_list_flags(records[: len(keys)]) != flags:
            raise WebAuthnError("Stored passkey list changed during the read")
        now = datetime.now(UTC)
        last_use = None
        for credential_id, row in zip(flags, records[len(keys) :], strict=True):
            if (
                not isinstance(row, dict)
                or row.get("credential_id") != credential_id
                or row.get("user_id") != username
                or row.get("account_uuid") not in (None, user_uuid)
            ):
                raise WebAuthnError("Stored passkey ownership is unconfirmed")
            value = row.get("last_used")
            if value is None:
                continue
            stamp = _passkey_time(value)
            created = _passkey_time(row.get("created_at"))
            if not created <= stamp <= now:
                raise WebAuthnError("Stored passkey usage time is invalid")
            if stamp > created and (last_use is None or stamp > last_use):
                last_use = stamp
        return last_use

    async def list_credentials(self, username: str) -> list[WebAuthnCredential]:
        user_data = await db.get_user_safe(username)
        user_uuid = user_data.get("uuid") if user_data else None

        credentials_data = None
        if user_uuid:
            credentials_data = await db.get(f"user_webauthn_creds:{user_uuid}")

        if not credentials_data:
            credentials_data = await db.get(f"user_webauthn_creds:{username}")
            if credentials_data and user_uuid:
                get_module_logger(__name__).info(
                    f"Migrating WebAuthn credentials from username to UUID key for {username}"
                )
                await db.set(
                    f"user_webauthn_creds:{user_uuid}", credentials_data, expire=None
                )
                await db.delete(f"user_webauthn_creds:{username}")

        if not credentials_data:
            return []

        if isinstance(credentials_data, dict) and "credentials" in credentials_data:
            cred_list = credentials_data.get("credentials", [])
        elif isinstance(credentials_data, list):
            cred_list = credentials_data
        else:
            get_module_logger(__name__).warning(
                f"Unexpected credentials format for {username}"
            )
            return []

        credentials = []
        for cred_data in cred_list:
            try:
                from ..webauthn.utils import apply_backward_compatibility

                cred_data = apply_backward_compatibility(cred_data)
                credentials.append(WebAuthnCredential.from_dict(cred_data))
            except Exception as e:
                raw_keys = (
                    list(cred_data.keys())
                    if isinstance(cred_data, dict)
                    else type(cred_data).__name__
                )
                get_module_logger(__name__).warning(
                    f"Invalid credential data for {username}: {e} | raw_keys={raw_keys} | raw_data={str(cred_data)[:200]}"
                )

        credentials.sort(key=lambda c: (not c.is_primary, c.created_at))

        return credentials

    async def get_credential(
        self, username: str, credential_id: str
    ) -> WebAuthnCredential | None:
        credentials = await self.list_credentials(username)

        for cred in credentials:
            if cred.credential_id == credential_id:
                return cred

        return None

    async def set_primary(self, username: str, credential_id: str) -> bool:
        credentials = await self.list_credentials(username)

        logger = get_module_logger(__name__)
        logger.debug(
            f"set_primary called - username: {username}, found {len(credentials)} credentials"
        )

        target_cred = None
        for cred in credentials:
            if cred.credential_id == credential_id:
                target_cred = cred
                break

        if not target_cred:
            logger.warning(
                f"set_primary - credential not found! Searched for: {credential_id[:16] if len(credential_id) > 16 else credential_id}..."
            )
            raise ValueError("Credential not found")

        if not target_cred.is_active:
            raise ValueError("Cannot set inactive credential as primary")

        for cred in credentials:
            cred.is_primary = cred.credential_id == credential_id

        await self._save_all_credentials(username, credentials)

        await audit_logger.log_event(
            event_type="credential_set_primary",
            username=username,
            details={
                "credential_id": credential_id[:16] + "...",
                "device_name": target_cred.device_name,
            },
            severity="INFO",
        )

        get_module_logger(__name__).info(
            f"Set primary credential for {username}: {target_cred.device_name}"
        )

        return True

    async def update_credential(
        self, username: str, credential_id: str, device_name: str
    ) -> bool:
        credentials = await self.list_credentials(username)

        target_cred = None
        for cred in credentials:
            if cred.credential_id == credential_id:
                target_cred = cred
                break

        if not target_cred:
            raise ValueError("Credential not found")

        target_cred.device_name = device_name
        target_cred.name = device_name

        await self._save_all_credentials(username, credentials)

        await audit_logger.log_event(
            event_type="credential_updated",
            username=username,
            details={
                "credential_id": credential_id[:16] + "...",
                "new_device_name": device_name,
            },
            severity="INFO",
        )

        get_module_logger(__name__).info(
            f"Updated credential for {username}: {device_name}"
        )

        return True

    async def _save_all_credentials(
        self, username: str, credentials: list[WebAuthnCredential]
    ):
        credentials_data = [cred.to_dict() for cred in credentials]

        user_data = await db.get_user_safe(username)
        user_uuid = user_data.get("uuid") if user_data else None

        if user_uuid:
            creds_key = f"user_webauthn_creds:{user_uuid}"
        else:
            creds_key = f"user_webauthn_creds:{username}"

        existing = await db.get(creds_key)
        if existing is not None:
            try:

                def update_func(current_value):
                    return credentials_data

                await atomic_update_with_retry(creds_key, update_func)
            except AtomicKeyMissing as error:
                if not await db.set_nx(creds_key, credentials_data):
                    raise WebAuthnError(
                        "Credential list write was not confirmed"
                    ) from error
        elif not await db.set_nx(creds_key, credentials_data):
            raise WebAuthnError("Credential list write was not confirmed")

        if user_uuid:
            await db.set(f"webauthn_user_index:{username}", user_uuid, expire=None)

    async def wipe_user_credentials(self, username: str) -> int:
        async with account_lock(username):
            user_data = await db.get_user_safe(username)
            if not isinstance(user_data, dict):
                raise WebAuthnError("Could not resolve passkey owner")
            user_uuid = user_data.get("uuid")
            count = await self._wipe_credential_records(username, user_uuid)

            ids = dict.fromkeys((username, user_uuid))
            for identity in ids:
                if not identity:
                    continue
                key = f"user_webauthn_creds:{identity}"
                async with webauthn_storage_lock(key):
                    await self._confirm_wipe(key)
            await self._confirm_wipe(f"webauthn_user_index:{username}")

        await audit_logger.log_event(
            event_type="user_credentials_wiped",
            username=username,
            details={"removed_count": count},
            severity="HIGH",
        )
        return count

    @staticmethod
    async def _confirm_wipe(key: str) -> None:
        if await db.delete_confirmed(key, file_first=True) is not True:
            raise WebAuthnError("Passkey removal was not confirmed")

    @staticmethod
    def _matches_passkey_owner(record, username: str, user_uuid: str | None) -> bool:
        if isinstance(record, str):
            record = json.loads(CryptoUtils.decrypt_data(record))
        if not isinstance(record, dict):
            return False
        if record.get("credential_id"):
            owner, owner_uuid = record.get("user_id"), record.get("account_uuid")
        elif record.get("device_uuid"):
            owner, owner_uuid = record.get("username"), record.get("user_uuid")
        else:
            return False
        return owner == username and (owner_uuid is None or owner_uuid == user_uuid)

    async def _wipe_credential_records(
        self, username: str, user_uuid: str | None
    ) -> int:
        pattern = "webauthn_credential:*"
        file_backend = db.file_backend
        if file_backend is None:
            raise WebAuthnError("Passkey backup is unavailable")
        keys = set(await file_backend.keys(pattern, strict=True))
        cursor = 0
        while True:
            cursor, page = await db.redis_backend.scan(cursor, pattern, count=100)
            keys.update(page)
            if cursor == 0:
                break

        count = 0
        key_list = sorted(keys)
        for offset in range(0, len(key_list), 64):
            batch = key_list[offset : offset + 64]
            primary = await db.mget_primary(batch)
            saved = await file_backend.read_confirmed_values(batch)
            for key, live, backup in zip(batch, primary, saved, strict=True):
                if not any(
                    self._matches_passkey_owner(record, username, user_uuid)
                    for record in (live, backup)
                ):
                    continue
                async with webauthn_storage_lock(key):
                    copies = [
                        *(await db.mget_primary([key])),
                        *(await file_backend.read_confirmed_values([key])),
                    ]
                    owned = [
                        self._matches_passkey_owner(record, username, user_uuid)
                        for record in copies
                        if record is not None
                    ]
                    if any(owned):
                        if not all(owned):
                            raise WebAuthnError("Passkey copies disagree on ownership")
                        await self._confirm_wipe(key)
                        count += 1
        return count


credential_manager = CredentialManager()
