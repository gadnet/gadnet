#!/usr/bin/env python3

import asyncio
import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from mnemonic import Mnemonic
from pydantic import BaseModel, Field

from ...core.database import db
from ...core.db_utils.constants import TTL_AUDIT_LOG
from ...core.exceptions import SecurityError
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.crypto_utils import (
    hash_password_async,
    verify_password_async,
)

_BIP39_MNEMONIC = Mnemonic("english")
BIP39_ENGLISH_WORDS = _BIP39_MNEMONIC.wordlist

SEED_RECORD_FORMAT = 2
_CLIENT_PBKDF2_ITERATIONS = 600000

RECOVERY_CODE_FORMAT = "gadnet-{}-{}"
from api.core.config import _get_system_value

RECOVERY_CODES_COUNT = _get_system_value("RECOVERY_CODES_COUNT", 10, int)
RECOVERY_CODE_LENGTH = 8


def _recovery_cooldown_key(username: str) -> str:
    from ...infrastructure.middleware.correlation import client_ip_var

    ip = client_ip_var.get()
    return f"recovery_process:{username}:{ip}" if ip else f"recovery_process:{username}"


class AdminSeedPhrase(BaseModel):

    username: str = Field(..., min_length=3, max_length=50)
    seed_words: list[str] = Field(..., min_length=12, max_length=12)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    verifier_words: str = Field(...)
    verifier_hash: str = Field(...)


class AdminRecoveryManager:

    def __init__(self):
        self.word_list = BIP39_ENGLISH_WORDS
        self.mnemonic = _BIP39_MNEMONIC

        if len(self.word_list) != 2048:
            raise SecurityError(
                f"Invalid BIP39 wordlist size: {len(self.word_list)}. Expected: 2048"
            )

        get_module_logger(__name__).info(
            f"✅ Initialized with official BIP39 English wordlist ({len(self.word_list)} words)"
        )

    async def generate_admin_seed_phrase(self, username: str) -> tuple[list[str], str]:
        try:
            existing_seed = await self._get_admin_seed(username)
            if existing_seed:
                created_at = datetime.fromisoformat(existing_seed["created_at"])
                age_days = (datetime.now(UTC) - created_at).days
                if age_days < 90:
                    raise SecurityError(
                        "Admin already has recovery seed phrase configured"
                    )
                get_module_logger(__name__).info(
                    f"Replacing old recovery seed for admin: {username} (age: {age_days} days)"
                )
                await audit_logger.log_security_event(
                    event_type="seed_phrase_replaced",
                    username=username,
                    details={"previous_age_days": age_days},
                    severity="critical",
                )

            user_data = await db.get_user_safe(username)
            roles = user_data.get("roles", []) if isinstance(user_data, dict) else []
            if not user_data or "admin" not in roles:
                raise SecurityError("Only administrators can generate recovery seeds")

            last_generation_key = f"admin_seed_generation:{username}"
            last_generation = await db.get(last_generation_key)
            if last_generation:
                last_time = datetime.fromisoformat(last_generation)
                if (datetime.now(UTC) - last_time).total_seconds() < 3600:
                    raise SecurityError(
                        "Recovery seed can only be generated once per hour"
                    )

            seed_words = self._generate_recovery_words(username)

            seed_string = " ".join(seed_words)
            created_at = datetime.now(UTC)
            seed_lifetime = timedelta(days=365)
            expires_at = created_at + seed_lifetime
            record = await self._build_seed_record(
                username, seed_string, created_at, expires_at
            )
            AdminSeedPhrase(
                username=username,
                seed_words=seed_words,
                created_at=created_at,
                verifier_words=record["verifier_words"],
                verifier_hash=record["verifier_hash"],
            )

            await db.set(
                f"admin_recovery:{username}",
                record,
                expire=int(seed_lifetime.total_seconds()),
            )

            await db.set(
                last_generation_key, datetime.now(UTC).isoformat(), expire=3600
            )

            instructions = self._recovery_seed_instructions(seed_words)

            get_module_logger(__name__).info(
                f"Generated recovery seed phrase for admin: {username}"
            )
            await audit_logger.log_security_event(
                event_type="seed_phrase_generated",
                username=username,
                details={"expires_at": expires_at.isoformat()},
                severity="critical",
            )
            return seed_words, instructions

        except SecurityError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error generating admin seed phrase: {e}"
            )
            raise SecurityError("Failed to generate recovery seed")

    def _generate_recovery_words(self, username: str) -> list[str]:
        MAX_ENTROPY_ATTEMPTS = 5
        MIN_UNIQUE_WORDS = 8

        for attempt in range(MAX_ENTROPY_ATTEMPTS):
            seed_words = [
                self.word_list[secrets.randbelow(len(self.word_list))]
                for _ in range(12)
            ]
            unique_words = set(seed_words)
            if len(unique_words) >= MIN_UNIQUE_WORDS:
                return seed_words
            get_module_logger(__name__).warning(
                f"Low entropy in generated seed for {username} (attempt {attempt + 1}/{MAX_ENTROPY_ATTEMPTS}), "
                f"unique words: {len(unique_words)}/{MIN_UNIQUE_WORDS}"
            )
        raise SecurityError(
            "Failed to generate seed phrase with sufficient entropy after multiple attempts"
        )

    @staticmethod
    def _recovery_seed_instructions(seed_words: list[str]) -> str:
        return f"""
═══════════════════════════════════════════════════════════════
🔐 ADMIN ACCOUNT RECOVERY PHRASE - gadnet.pl
═══════════════════════════════════════════════════════════════

IMPORTANT: Save these 12 words in a secure location!

Your recovery phrase:
{' '.join([f'{i+1:2d}. {word}' for i, word in enumerate(seed_words)])}

═══════════════════════════════════════════════════════════════
RECOVERY INSTRUCTIONS:

1. In case of device loss, go to the login page
2. Click "Recover administrator access"
3. Enter all 12 words in the correct order
4. The system will automatically invalidate all previous devices
5. Configure a new device for login

WARNING: This phrase can be used only ONCE!
After use, a new phrase will be generated.

Generation date: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}
═══════════════════════════════════════════════════════════════
"""

    async def validate_recovery_seed(
        self, username: str, provided_words: list[str]
    ) -> bool:
        try:
            if len(provided_words) != 12:
                get_module_logger(__name__).warning(
                    f"Invalid seed length for {username}: {len(provided_words)} words"
                )
                return False

            user_data = await db.get_user_safe(username)
            is_admin_user = (
                user_data
                and user_data.get("is_admin", False)
                and user_data.get("is_active", False)
            )

            validation_key = f"recovery_validation:{username}"
            validation_attempts = await db.get(validation_key) or 0

            if not await self._recovery_word_check_allowed(
                username, bool(is_admin_user), validation_attempts
            ):
                return False

            normalized_words = [word.lower().strip() for word in provided_words]
            if any(word not in self.word_list for word in normalized_words):
                get_module_logger(__name__).warning(
                    "Recovery phrase for %s contains unrecognized words", username
                )
                await self._increment_validation_attempts(username)
                return False

            seed_data = await self._get_admin_seed(username)
            if not seed_data:
                get_module_logger(__name__).error(
                    f"No recovery seed found for admin: {username}"
                )
                await self._increment_validation_attempts(username)
                return False

            if "expires_at" in seed_data:
                expires_at = datetime.fromisoformat(seed_data["expires_at"])
                if datetime.now(UTC) > expires_at:
                    get_module_logger(__name__).error(
                        f"Recovery seed expired for admin: {username}"
                    )
                    await self._increment_validation_attempts(username)
                    return False

            provided_seed = " ".join(normalized_words)
            is_valid = await verify_password_async(
                provided_seed, seed_data["verifier_words"]
            )

            import asyncio

            base_delay = secrets.randbelow(500) + 500
            attempt_penalty = (
                validation_attempts * 1000
            )
            total_delay = (base_delay + attempt_penalty) / 1000.0
            await asyncio.sleep(total_delay)

            if is_valid:
                get_module_logger(__name__).info(
                    f"Valid recovery seed provided for admin: {username}"
                )
                await db.delete(validation_key)
            else:
                get_module_logger(__name__).warning(
                    f"Invalid recovery seed attempt for admin: {username}"
                )
                await self._increment_validation_attempts(username)

            return is_valid

        except Exception as e:
            get_module_logger(__name__).error(f"Error validating recovery seed: {e}")
            await self._increment_validation_attempts(username)
            return False

    async def _recovery_word_check_allowed(
        self, username: str, is_admin_user: bool, validation_attempts: int
    ) -> bool:
        if is_admin_user:
            admin_limit = 10
            if validation_attempts >= admin_limit:
                await self._send_admin_recovery_alert(
                    username,
                    validation_attempts,
                    "recovery_limit_exceeded",
                    "Admin exceeded recovery validation attempts - enhanced monitoring enabled",
                )

                get_module_logger(__name__).warning(
                    f"Admin {username} exceeded recovery limit ({validation_attempts}/{admin_limit}) - notification sent, access maintained"
                )

                await self._log_recovery_event(
                    username,
                    "admin_recovery_limit_exceeded",
                    f"Attempts: {validation_attempts}/{admin_limit}, enhanced monitoring enabled",
                )

        elif validation_attempts >= 3:
            lockout_key = f"recovery_lockout:{username}"
            lockout_start = await db.get(lockout_key)
            if lockout_start:
                lockout_time = datetime.fromisoformat(lockout_start)
                if (
                    datetime.now(UTC) - lockout_time
                ).total_seconds() < 86400:
                    get_module_logger(__name__).error(
                        f"Account in recovery lockout for {username}"
                    )
                    return False
            else:
                await db.set(lockout_key, datetime.now(UTC).isoformat(), expire=86400)
                get_module_logger(__name__).error(
                    f"Recovery validation limit exceeded for {username} - 24h lockout initiated"
                )
                return False
        return True

    async def _increment_validation_attempts(self, username: str):
        validation_key = f"recovery_validation:{username}"
        attempts_data = await db.get(validation_key)

        if isinstance(attempts_data, dict):
            attempts = attempts_data.get("count", 0)
        elif isinstance(attempts_data, int):
            attempts = attempts_data
        else:
            attempts = 0

        await db.set(validation_key, attempts + 1, expire=3600)

    async def process_admin_recovery(
        self, username: str, seed_words: list[str]
    ) -> bool:
        try:
            user_data = await db.get_user_safe(username)
            if not user_data or not user_data.get("is_admin"):
                get_module_logger(__name__).error(
                    f"Recovery attempt for non-admin user: {username}"
                )
                await self._log_recovery_event(
                    username, "admin_recovery_failed", "Not an admin user"
                )
                return False

            recovery_key = _recovery_cooldown_key(username)
            last_recovery = await db.get(recovery_key)
            if last_recovery:
                last_time = datetime.fromisoformat(last_recovery)
                remaining_time = 3600 - (datetime.now(UTC) - last_time).total_seconds()
                if remaining_time > 0:
                    get_module_logger(__name__).error(
                        f"Recovery rate limit exceeded for {username}, {remaining_time/60:.1f} minutes remaining"
                    )
                    await self._log_recovery_event(
                        username,
                        "admin_recovery_failed",
                        f"Rate limit exceeded, {remaining_time/60:.1f} minutes remaining",
                    )
                    return False

            is_valid = await self.validate_recovery_seed(username, seed_words)
            if not is_valid:
                await db.set(recovery_key, datetime.now(UTC).isoformat(), expire=3600)
                await self._log_recovery_event(
                    username, "admin_recovery_failed", "Invalid seed phrase"
                )
                return False

            return await self._run_recovery_transaction(
                username, "admin_recovery_successful", "All admin data cleared"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error processing admin recovery: {e}")
            await self._log_recovery_event(username, "admin_recovery_failed", str(e))
            return False

    async def _run_recovery_transaction(
        self, username: str, success_event: str, success_detail: str
    ) -> bool:
        key = f"recovery_transaction:{username}"
        started_at = datetime.now(UTC).isoformat()
        await db.set(
            key, {"started_at": started_at, "status": "in_progress"}, expire=3600
        )
        try:
            await self._clear_admin_webauthn_credentials(username)
            await self._invalidate_admin_sessions(username)
            await self._clear_admin_device_fingerprints(username)
            await self._clear_admin_trusted_devices(username)
            await self._invalidate_used_seed(username)
            await db.set(
                key,
                {
                    "started_at": started_at,
                    "completed_at": datetime.now(UTC).isoformat(),
                    "status": "completed",
                },
                expire=86400 * 7,
            )
            await self._log_recovery_event(username, success_event, success_detail)
            get_module_logger(__name__).info(
                f"Admin recovery completed successfully for: {username}"
            )
            return True
        except Exception as exc:
            await db.set(
                key,
                {
                    "started_at": started_at,
                    "failed_at": datetime.now(UTC).isoformat(),
                    "status": "failed",
                    "error": str(exc),
                },
                expire=86400 * 7,
            )
            raise

    async def _clear_admin_trusted_devices(self, username: str):
        try:
            trusted_devices_key = f"trusted_devices:{username}"
            await db.delete(trusted_devices_key)

            device_policy_keys = await db.keys(f"device_policy:{username}:*")
            for key in device_policy_keys:
                await db.delete(key)

            get_module_logger(__name__).info(
                f"Cleared trusted devices and policies for admin: {username}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error clearing admin trusted devices: {e}"
            )
            raise

    async def _get_admin_seed(self, username: str) -> dict | None:
        try:
            record = await db.get(f"admin_recovery:{username}")
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting admin seed: {e}")
            return None
        if not record:
            return None
        if record.get("format") == SEED_RECORD_FORMAT:
            return record
        if "encrypted_seed" not in record or "salt" not in record:
            get_module_logger(__name__).error(
                f"Recovery record for {username} has neither verifiers nor a legacy seed"
            )
            return None
        try:
            seed_string = await asyncio.to_thread(
                self._legacy_decrypt_seed,
                username,
                record["encrypted_seed"],
                record["salt"],
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Legacy recovery record for {username} failed to decrypt: {e}"
            )
            return None
        words = seed_string.lower().split()
        if len(words) != 12 or any(w not in self.word_list for w in words):
            get_module_logger(__name__).error(
                f"Legacy recovery record for {username} did not decode to a BIP39 seed"
            )
            return None
        created_at = record.get("created_at") or datetime.now(UTC).isoformat()
        expires_at = (
            record.get("expires_at")
            or (datetime.fromisoformat(created_at) + timedelta(days=365)).isoformat()
        )
        migrated = await self._build_seed_record(
            username,
            " ".join(words),
            datetime.fromisoformat(created_at),
            datetime.fromisoformat(expires_at),
        )
        remaining = int(
            (datetime.fromisoformat(expires_at) - datetime.now(UTC)).total_seconds()
        )
        await db.set(f"admin_recovery:{username}", migrated, expire=max(remaining, 60))
        await audit_logger.log_security_event(
            event_type="recovery_seed_record_migrated",
            username=username,
            details={"from_format": 1, "to_format": SEED_RECORD_FORMAT},
            severity="medium",
        )
        return migrated

    @staticmethod
    def _client_seed_prehash(seed_string: str, username: str) -> str:
        salt = hashlib.sha256(f"gadnet.recovery.{username}".encode()).digest()
        return hashlib.pbkdf2_hmac(
            "sha256",
            seed_string.encode("utf-8"),
            salt,
            _CLIENT_PBKDF2_ITERATIONS,
            dklen=32,
        ).hex()

    async def _build_seed_record(
        self,
        username: str,
        seed_string: str,
        created_at: datetime,
        expires_at: datetime,
    ) -> dict:
        normalized = " ".join(seed_string.lower().split())
        prehash = await asyncio.to_thread(
            self._client_seed_prehash, normalized, username
        )
        return {
            "format": SEED_RECORD_FORMAT,
            "verifier_words": await hash_password_async(normalized),
            "verifier_hash": await hash_password_async(prehash),
            "created_at": created_at.isoformat(),
            "expires_at": expires_at.isoformat(),
        }

    async def _clear_admin_webauthn_credentials(self, username: str):
        try:
            cred_keys = await db.keys("webauthn_credential:*")
            admin_creds = []

            for key in cred_keys:
                cred_data = await db.get(key)
                if cred_data and cred_data.get("username") == username:
                    admin_creds.append(key)

            for cred_key in admin_creds:
                await db.delete(cred_key)

            get_module_logger(__name__).info(
                f"Cleared {len(admin_creds)} WebAuthn credentials for admin: {username}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error clearing admin WebAuthn credentials: {e}"
            )
            raise

    async def _invalidate_admin_sessions(self, username: str):
        try:
            session_keys = await db.keys("session:*")
            admin_sessions = []

            for key in session_keys:
                session_data = await db.get(key)
                if session_data and session_data.get("username") == username:
                    admin_sessions.append(key)

            for session_key in admin_sessions:
                await db.delete(session_key)

            get_module_logger(__name__).info(
                f"Invalidated {len(admin_sessions)} sessions for admin: {username}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error invalidating admin sessions: {e}")
            raise

    async def _clear_admin_device_fingerprints(self, username: str):
        try:
            await db.delete(f"device_fingerprints:{username}")
            get_module_logger(__name__).info(
                f"Cleared device fingerprints for admin: {username}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error clearing admin device fingerprints: {e}"
            )
            raise

    async def _invalidate_used_seed(self, username: str):
        try:
            await db.delete(f"admin_recovery:{username}")
            get_module_logger(__name__).info(
                f"Invalidated used recovery seed for admin: {username}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error invalidating used seed: {e}")
            raise

    async def _log_recovery_event(
        self, username: str, event_type: str, details: str = ""
    ):
        try:
            await audit_logger.log_security_event(
                event_type=event_type,
                username=username,
                ip_address="recovery_system",
                details={"detail": details} if isinstance(details, str) else details,
                severity="critical",
            )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error mirroring recovery event to canonical sink: {e}"
            )

        try:
            audit_data = {
                "event_type": event_type,
                "username": username,
                "timestamp": datetime.now(UTC).isoformat(),
                "ip_address": "recovery_system",
                "details": details,
                "severity": "critical",
            }

            await db.set(
                f"audit_log:{datetime.now(UTC).timestamp()}:{username}",
                audit_data,
                expire=TTL_AUDIT_LOG,
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging recovery event: {e}")

    @staticmethod
    def _legacy_decrypt_seed(username: str, encrypted_seed: str, salt_b64: str) -> str:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=base64.b64decode(salt_b64),
            iterations=600000,
        )
        key = kdf.derive(username.encode())
        encrypted_data = base64.b64decode(encrypted_seed)
        iv, ciphertext = encrypted_data[:16], encrypted_data[16:]
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        pad = padded[-1] if padded else 0
        if not 1 <= pad <= 16 or padded[-pad:] != bytes([pad]) * pad:
            raise ValueError("invalid PKCS#7 padding")
        return padded[:-pad].decode("utf-8")

    async def process_admin_recovery_hash(self, username: str, seed_hash: str) -> bool:
        try:
            user_data = await db.get_user_safe(username)
            if not user_data or not user_data.get("is_admin"):
                get_module_logger(__name__).error(
                    f"Recovery attempt for non-admin user: {username}"
                )
                await self._log_recovery_event(
                    username, "admin_recovery_failed", "Not an admin user"
                )
                return False

            recovery_key = _recovery_cooldown_key(username)
            last_recovery = await db.get(recovery_key)
            if last_recovery:
                last_time = datetime.fromisoformat(last_recovery)
                remaining_time = 3600 - (datetime.now(UTC) - last_time).total_seconds()
                if remaining_time > 0:
                    get_module_logger(__name__).error(
                        f"Recovery rate limit exceeded for {username}, {remaining_time/60:.1f} minutes remaining"
                    )
                    await self._log_recovery_event(
                        username,
                        "admin_recovery_failed",
                        f"Rate limit exceeded, {remaining_time/60:.1f} minutes remaining",
                    )
                    return False

            is_valid = await self.validate_recovery_seed_hash(username, seed_hash)
            if not is_valid:
                await db.set(recovery_key, datetime.now(UTC).isoformat(), expire=3600)
                await self._log_recovery_event(
                    username, "admin_recovery_failed", "Invalid seed hash"
                )
                return False

            from .withdrawal import prepare_withdrawal

            await prepare_withdrawal(username, database=db)

            return await self._run_recovery_transaction(
                username, "admin_recovery_completed", "Account recovery successful"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Admin recovery error for {username}: {e}"
            )
            await self._log_recovery_event(username, "admin_recovery_error", str(e))
            return False

    async def validate_recovery_seed_hash(
        self, username: str, provided_hash: str
    ) -> bool:
        try:
            user_data = await db.get_user_safe(username)
            is_admin_user = (
                user_data
                and user_data.get("is_admin", False)
                and user_data.get("is_active", False)
            )

            validation_key = f"recovery_validation:{username}"
            validation_attempts = await db.get(validation_key) or 0

            if is_admin_user:
                admin_limit = 10
                if validation_attempts >= admin_limit:
                    await self._send_admin_recovery_alert(
                        username,
                        validation_attempts,
                        "recovery_hash_limit_exceeded",
                        "Admin exceeded recovery hash validation attempts - enhanced monitoring enabled",
                    )

                    get_module_logger(__name__).warning(
                        f"Admin {username} exceeded recovery hash limit ({validation_attempts}/{admin_limit}) - notification sent, access maintained"
                    )

                    await self._log_recovery_event(
                        username,
                        "admin_recovery_hash_limit_exceeded",
                        f"Attempts: {validation_attempts}/{admin_limit}, enhanced monitoring enabled",
                    )

            elif validation_attempts >= 3:
                lockout_key = f"recovery_lockout:{username}"
                lockout_start = await db.get(lockout_key)
                if lockout_start:
                    lockout_time = datetime.fromisoformat(lockout_start)
                    if (
                        datetime.now(UTC) - lockout_time
                    ).total_seconds() < 86400:
                        get_module_logger(__name__).error(
                            f"Account in recovery lockout for {username}"
                        )
                        return False
                else:
                    await db.set(
                        lockout_key, datetime.now(UTC).isoformat(), expire=86400
                    )
                    get_module_logger(__name__).error(
                        f"Recovery validation limit exceeded for {username} - 24h lockout initiated"
                    )
                    return False

            seed_data = await self._get_admin_seed(username)
            if not seed_data:
                get_module_logger(__name__).error(
                    f"No recovery seed found for admin: {username}"
                )
                await self._increment_validation_attempts(username)
                return False

            if "expires_at" in seed_data:
                expires_at = datetime.fromisoformat(seed_data["expires_at"])
                if datetime.now(UTC) > expires_at:
                    get_module_logger(__name__).error(
                        f"Recovery seed expired for admin: {username}"
                    )
                    await self._increment_validation_attempts(username)
                    return False

            provided_hash_lower = provided_hash.lower().strip()
            is_valid = bool(provided_hash_lower) and await verify_password_async(
                provided_hash_lower, seed_data["verifier_hash"]
            )

            if not is_valid:
                await self._increment_validation_attempts(username)
                get_module_logger(__name__).warning(
                    f"Invalid seed hash provided for {username}"
                )
                return False

            await db.delete(validation_key)
            get_module_logger(__name__).info(
                f"Seed hash validation successful for admin: {username}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Seed hash validation error for {username}: {e}"
            )
            await self._increment_validation_attempts(username)
            return False

    async def _send_admin_recovery_alert(
        self, username: str, attempts: int, alert_type: str, message: str
    ) -> None:
        try:
            from ...infrastructure.notifications.notification_system import (
                notification_system,
            )

            alert_data = {
                "event_type": f"admin_recovery_alert_{alert_type}",
                "affected_admin": username,
                "attempts_count": attempts,
                "alert_type": alert_type,
                "timestamp": datetime.now(UTC).isoformat(),
                "severity": "high",
            }

            title = f"🚨 ADMIN RECOVERY ALERT - {username}"
            full_message = f"Admin {username} has exceeded recovery validation limits ({attempts} attempts). {message}"

            await notification_system.send_admin_security_alert(
                alert_id="emergency_recovery",
                title=title,
                message=full_message,
                data=alert_data,
                severity="high",
            )

            get_module_logger(__name__).info(
                f"Admin recovery alert sent for {username}: {alert_type}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to send admin recovery alert for {username}: {e}"
            )


admin_recovery_manager = AdminRecoveryManager()
