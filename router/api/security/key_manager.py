#!/usr/bin/env python3

import base64
import contextlib
import hashlib
import hmac
import json
import math
import os
import secrets
import stat
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..core.config import IS_PRODUCTION, _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security import tpm_seal

_KEY_STORE_DIR_MODE = 0o750
_KEY_FILE_MODE = 0o640

_OLD_KEY_SUFFIX = ".old"
_OLD_KEY_RETENTION_SECONDS = 86400


def _wipe_file(path: Path) -> None:
    with open(path, "r+b") as f:
        file_size = f.seek(0, 2)
        f.seek(0)
        f.write(os.urandom(file_size))
        f.flush()
        os.fsync(f.fileno())
    path.unlink()


class KeyNotProvisionedError(RuntimeError):
    pass


class SecureKeyManager:

    def __init__(self, key_store_path: str | None = None):
        if key_store_path is None:
            key_store_path = os.environ.get("ZT_KEY_STORE_PATH", "/etc/zt-keys")
        self.key_store_path = Path(key_store_path)
        self.key_store_path.mkdir(mode=_KEY_STORE_DIR_MODE, parents=True, exist_ok=True)

        self.is_production = IS_PRODUCTION
        _configured_rotation = _get_system_value(
            "PBKDF2_KEY_ROTATION_INTERVAL_DAYS", 0, int
        )
        self.key_rotation_days = (
            _configured_rotation
            if _configured_rotation and _configured_rotation > 0
            else (30 if self.is_production else 90)
        )
        self.max_key_age_hours = 24 * self.key_rotation_days

        self._access_log: list[dict[str, Any]] = []
        self._failed_access_attempts = 0
        self._last_failed_access = 0

        self._ensure_dir_mode()

        self._sealed_master_key: bytes | None = None
        self._master_key_hash: bytes | None = None
        self._initialize_master_key()

    def _ensure_dir_mode(self) -> None:
        logger = get_module_logger(__name__)
        try:
            current_mode = stat.S_IMODE(self.key_store_path.stat().st_mode)
            if current_mode == _KEY_STORE_DIR_MODE:
                return
            os.chmod(self.key_store_path, _KEY_STORE_DIR_MODE)
        except PermissionError as e:
            if os.access(self.key_store_path, os.R_OK | os.X_OK):
                logger.debug(
                    "Key directory %s is not owned by this UID (group access ok): %s",
                    self.key_store_path,
                    e,
                )
            else:
                logger.warning(f"Could not set directory permissions: {e}")
        except Exception as e:
            logger.warning(f"Could not set directory permissions: {e}")

    def _is_key_store_writable(self) -> bool:
        return os.access(self.key_store_path, os.W_OK)

    def _initialize_master_key(self) -> None:
        master_key_file = self.key_store_path / ".master.key"
        salt_file = self.key_store_path / ".salt"
        try:
            salt = self._load_master_salt(salt_file)
            loaded_existing = self._load_or_seal_master_key(master_key_file)
            self._derive_master_wrapping_key(salt, verify_integrity=loaded_existing)
            self._log_access(
                "master_key_init",
                {
                    "environment": (
                        "production" if self.is_production else "development"
                    ),
                    "sealed": True,
                },
            )
        except Exception as exc:
            logger = get_module_logger(__name__)
            logger.critical(f"CRITICAL: Failed to initialize master key: {exc}")
            if self.is_production:
                logger.critical(
                    "PRODUCTION: Key manager initialization failed - startup aborted"
                )
                raise RuntimeError(
                    f"Master key initialization failed in production: {exc}"
                )
            self._initialize_ephemeral_master_key()

    def _load_master_salt(self, path: Path) -> bytes:
        logger = get_module_logger(__name__)
        try:
            salt = path.read_bytes()
        except FileNotFoundError:
            logger.info("Generating new cryptographically secure salt")
        else:
            if len(salt) >= 32:
                logger.debug("Loaded existing key derivation salt")
                return salt
            logger.warning("Salt too short, regenerating for security")
        salt = self._generate_secure_salt()
        path.write_bytes(salt)
        os.chmod(path, _KEY_FILE_MODE)
        return salt

    def _load_or_seal_master_key(self, path: Path) -> bool:
        logger = get_module_logger(__name__)
        try:
            on_disk = path.read_bytes()
        except FileNotFoundError:
            fresh = bytearray(self._generate_secure_master_key())
            try:
                self._save_sealed_master_key(path, fresh)
                self._create_master_key_integrity_from_plaintext(fresh)
                logger.info(
                    "Generated new cryptographically secure master key (sealed under COMM-KEY-02)"
                )
            finally:
                tpm_seal.zeroize(fresh)
            return False

        if tpm_seal.is_sealed_blob(on_disk):
            self._sealed_master_key = on_disk
        else:
            legacy = bytearray(on_disk)
            del on_disk
            try:
                self._save_sealed_master_key(path, legacy)
                logger.warning(
                    "Migrated legacy plaintext master key to sealed blob (COMM-KEY-02)"
                )
            finally:
                tpm_seal.zeroize(legacy)
        return True

    def _save_sealed_master_key(self, path: Path, master_key: bytearray) -> None:
        sealed = tpm_seal.seal(bytes(master_key), self.key_store_path)
        self._atomic_write_master_key_file(path, sealed)
        self._sealed_master_key = sealed

    def _derive_master_wrapping_key(
        self, salt: bytes, *, verify_integrity: bool
    ) -> None:
        with self._master_key_unsealed() as master_key:
            master_hash = hashlib.sha256(master_key).digest()
            if verify_integrity:
                logger = get_module_logger(__name__)
                if not self._verify_master_key_integrity(master_hash=master_hash):
                    logger.critical("Master key integrity verification failed")
                    raise RuntimeError("Master key corruption detected")
                logger.debug("Loaded and verified existing master key")

            kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
            key = base64.urlsafe_b64encode(kdf.derive(bytes(master_key)))
            self._fernet = Fernet(key)
            self._master_key_hash = master_hash

    def _initialize_ephemeral_master_key(self) -> None:
        get_module_logger(__name__).error(
            "Development mode: Using insecure in-memory fallback"
        )
        ephemeral = bytearray(os.urandom(32))
        try:
            self._sealed_master_key = tpm_seal.seal(
                bytes(ephemeral), self.key_store_path
            )
            self._master_key_hash = hashlib.sha256(ephemeral).digest()
        finally:
            tpm_seal.zeroize(ephemeral)
        self._fernet = Fernet(Fernet.generate_key())

    @contextlib.contextmanager
    def _master_key_unsealed(self) -> Iterator[bytearray]:
        if self._sealed_master_key is None:
            raise RuntimeError(
                "Master key not initialised; cannot unseal "
                "(SecureKeyManager not yet constructed?)"
            )
        with tpm_seal.unsealed_context(
            self._sealed_master_key, self.key_store_path
        ) as buf:
            yield buf

    def _atomic_write_master_key_file(self, path: Path, data: bytes) -> None:
        tmp_path = path.with_suffix(path.suffix + ".tmp")
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, _KEY_FILE_MODE)
        os.replace(tmp_path, path)

    def _generate_secure_salt(self) -> bytes:
        system_random = os.urandom(32)
        secrets_random = secrets.token_bytes(32)
        time_entropy = hashlib.sha256(str(time.time_ns()).encode()).digest()

        combined_entropy = system_random + secrets_random + time_entropy
        final_salt = hashlib.sha256(combined_entropy).digest()

        return final_salt

    def _generate_secure_master_key(
        self, retry_count: int = 0, max_retries: int = 10
    ) -> bytes:
        system_random = os.urandom(64)
        secrets_random = secrets.token_bytes(64)

        import platform

        system_info = (
            f"{platform.node()}{platform.system()}{os.getpid()}{time.time_ns()}"
        )
        system_entropy = hashlib.sha256(system_info.encode()).digest()

        combined_entropy = system_random + secrets_random + system_entropy

        master_key = hashlib.sha256(combined_entropy).digest()

        if not self._verify_key_quality(master_key):
            if retry_count >= max_retries:
                get_module_logger(__name__).warning(
                    f"Generated key quality check failed after {max_retries} retries, accepting key"
                )
                return master_key
            get_module_logger(__name__).warning(
                "Generated key failed quality check, regenerating..."
            )
            return self._generate_secure_master_key(
                retry_count + 1, max_retries
            )

        return master_key

    def _verify_key_quality(self, key: bytes) -> bool:
        if len(key) < 32:
            return False

        entropy = self._calculate_entropy(key)
        if entropy < 4.0:
            return False

        hex_key = key.hex()
        for i in range(len(hex_key) - 7):
            pattern = hex_key[i : i + 8]
            if hex_key.count(pattern) > 3:
                return False

        return True

    def _calculate_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0

        byte_counts = {}
        for byte in data:
            byte_counts[byte] = byte_counts.get(byte, 0) + 1

        entropy = 0.0
        data_len = len(data)

        for count in byte_counts.values():
            probability = count / data_len
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _verify_master_key_integrity(self, *, master_hash: bytes | None = None) -> bool:
        integrity_file = self.key_store_path / ".integrity"

        if not integrity_file.exists():
            if master_hash is None:
                self._create_master_key_integrity()
            else:
                self._write_master_key_integrity_hash(master_hash)
            return True

        try:
            with open(integrity_file, "rb") as f:
                stored_hash = f.read()

            if master_hash is None:
                with self._master_key_unsealed() as master_buf:
                    master_hash = hashlib.sha256(master_buf).digest()
            return hmac.compare_digest(stored_hash, master_hash)

        except Exception as e:
            get_module_logger(__name__).error(f"Integrity verification failed: {e}")
            return False

    def _create_master_key_integrity(self):
        with self._master_key_unsealed() as master_buf:
            self._create_master_key_integrity_from_plaintext(master_buf)

    def _create_master_key_integrity_from_plaintext(
        self, plaintext: bytes | bytearray
    ) -> None:
        self._write_master_key_integrity_hash(hashlib.sha256(plaintext).digest())

    def _write_master_key_integrity_hash(self, master_key_hash: bytes) -> None:
        integrity_file = self.key_store_path / ".integrity"
        with open(integrity_file, "wb") as f:
            f.write(master_key_hash)
        os.chmod(integrity_file, _KEY_FILE_MODE)

    def _log_access(self, operation: str, details: dict[str, Any]):
        access_record = {
            "timestamp": time.time(),
            "operation": operation,
            "details": details,
            "pid": os.getpid(),
        }

        self._access_log.append(access_record)

        if len(self._access_log) > 1000:
            self._access_log = self._access_log[-1000:]

        get_module_logger(__name__).info(f"Key manager access: {operation} - {details}")

    def get_or_create_key(self, key_name: str, key_length: int = 32) -> str:
        try:
            self._log_access(
                "get_or_create_key", {"key_name": key_name, "key_length": key_length}
            )

            if self._is_rate_limited():
                get_module_logger(__name__).warning(
                    f"Rate limit exceeded for key access: {key_name}"
                )
                raise RuntimeError("Key access rate limit exceeded")

            key_file = self.key_store_path / f"{key_name}.key"

            if key_file.exists():
                with open(key_file, "rb") as f:
                    encrypted_data = f.read()

                key_data = self._fernet.decrypt(encrypted_data)
                key_info = json.loads(key_data.decode())

                if self._is_key_expired(key_info):
                    if not self._is_key_store_writable():
                        get_module_logger(__name__).warning(
                            "Key %s is expired but key store %s is read-only for this "
                            "process UID; deferring rotation to owner",
                            key_name,
                            self.key_store_path,
                        )
                    else:
                        get_module_logger(__name__).warning(
                            f"Key {key_name} has expired, rotating automatically"
                        )
                        return self._rotate_key_files(key_name, key_length)[0]

                if not self._verify_key_integrity_hash(key_info):
                    get_module_logger(__name__).error(
                        f"Key integrity verification failed for {key_name}"
                    )
                    if self.is_production:
                        raise RuntimeError(f"Key integrity check failed for {key_name}")
                    get_module_logger(__name__).warning(
                        "Development mode: Regenerating corrupted key"
                    )
                    return self._rotate_key_files(key_name, key_length)[0]

                get_module_logger(__name__).debug(
                    f"Loaded and verified existing key: {key_name}"
                )
                return key_info["key"]
            if not self._is_key_store_writable():
                raise KeyNotProvisionedError(
                    f"Key {key_name} is not provisioned yet and "
                    f"{self.key_store_path} is read-only for this process UID"
                )
            new_key = self._generate_secure_key(key_length)

            key_info = {
                "key": new_key,
                "created_at": datetime.now(UTC).isoformat(),
                "expires_at": (
                    datetime.now(UTC) + timedelta(hours=self.max_key_age_hours)
                ).isoformat(),
                "key_length": key_length,
                "algorithm": "enhanced_secure_random",
                "version": "2.0",
                "environment": ("production" if self.is_production else "development"),
                "integrity_hash": self._calculate_key_integrity_hash(new_key),
            }

            encrypted_data = self._fernet.encrypt(json.dumps(key_info).encode())
            with open(key_file, "wb") as f:
                f.write(encrypted_data)

            os.chmod(key_file, _KEY_FILE_MODE)

            get_module_logger(__name__).info(
                f"Generated and stored new secure key: {key_name}"
            )
            return new_key

        except KeyNotProvisionedError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(f"Error managing key {key_name}: {e}")
            self._failed_access_attempts += 1
            self._last_failed_access = time.time()

            if self.is_production and key_name in ["JWT_SECRET_KEY", "ENCRYPTION_KEY"]:
                get_module_logger(__name__).critical(
                    f"PRODUCTION: Critical key {key_name} access failed - startup aborted"
                )
                raise RuntimeError(
                    f"Critical key access failed in production: {key_name}"
                )

            get_module_logger(__name__).warning(
                f"Using runtime-generated key for {key_name} (INSECURE fallback)"
            )
            return base64.urlsafe_b64encode(secrets.token_bytes(key_length)).decode()

    def _generate_secure_key(self, key_length: int) -> str:
        raw_key = self._generate_secure_master_key()[:key_length]

        if len(raw_key) < key_length:
            raw_key += secrets.token_bytes(key_length - len(raw_key))

        if not self._verify_key_quality(raw_key):
            raw_key = secrets.token_bytes(key_length)

        return base64.urlsafe_b64encode(raw_key).decode()

    def _is_key_expired(self, key_info: dict[str, Any]) -> bool:
        if "expires_at" not in key_info:
            if "created_at" in key_info:
                created_at = datetime.fromisoformat(
                    key_info["created_at"].replace("Z", "+00:00")
                )
                age_hours = (datetime.now(UTC) - created_at).total_seconds() / 3600
                return age_hours > self.max_key_age_hours
            return False

        try:
            expires_at = datetime.fromisoformat(
                key_info["expires_at"].replace("Z", "+00:00")
            )
            return datetime.now(UTC) > expires_at
        except Exception:
            return False

    def _verify_key_integrity_hash(self, key_info: dict[str, Any]) -> bool:
        if "integrity_hash" not in key_info:
            return True

        stored_hash = key_info["integrity_hash"]
        current_hash = self._calculate_key_integrity_hash(key_info["key"])

        return hmac.compare_digest(stored_hash, current_hash)

    def _calculate_key_integrity_hash(self, key: str) -> str:
        hmac_key = (
            self._master_key_hash[:16] if self._master_key_hash else b"default_hmac_key"
        )
        key_hash = hmac.new(hmac_key, key.encode(), hashlib.sha256).hexdigest()
        return key_hash

    def _is_rate_limited(self) -> bool:
        current_time = time.time()

        if current_time - self._last_failed_access > 3600:
            self._failed_access_attempts = 0

        return self._failed_access_attempts >= 5

    def delete_key(self, key_name: str) -> bool:
        try:
            key_file = self.key_store_path / f"{key_name}.key"

            if key_file.exists():
                _wipe_file(key_file)
                get_module_logger(__name__).info(f"Securely deleted key: {key_name}")
                return True
            get_module_logger(__name__).warning(
                f"Key not found for deletion: {key_name}"
            )
            return False

        except Exception as e:
            get_module_logger(__name__).error(f"Error deleting key {key_name}: {e}")
            return False

    def key_version(self, key_name: str) -> int | None:
        try:
            return (self.key_store_path / f"{key_name}.key").stat().st_mtime_ns
        except OSError:
            return None

    def list_keys(self) -> dict[str, dict[str, Any]]:
        try:
            keys_info = {}

            for key_file in self.key_store_path.glob("*.key"):
                if key_file.name.startswith("."):
                    continue

                key_name = key_file.stem
                if key_name.endswith(_OLD_KEY_SUFFIX):
                    continue

                try:
                    with open(key_file, "rb") as f:
                        encrypted_data = f.read()

                    key_data = self._fernet.decrypt(encrypted_data)
                    key_info = json.loads(key_data.decode())

                    keys_info[key_name] = {
                        "created_at": key_info.get("created_at"),
                        "key_length": key_info.get("key_length"),
                        "algorithm": key_info.get("algorithm"),
                        "file_size": key_file.stat().st_size,
                    }

                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Could not read key metadata for {key_name}: {e}"
                    )
                    keys_info[key_name] = {"error": "metadata_read_failed"}

            return keys_info

        except Exception as e:
            get_module_logger(__name__).error(f"Error listing keys: {e}")
            return {}

    def verify_key_integrity(self, key_name: str) -> bool:
        try:
            key_file = self.key_store_path / f"{key_name}.key"

            if not key_file.exists():
                return False

            with open(key_file, "rb") as f:
                encrypted_data = f.read()

            key_data = self._fernet.decrypt(encrypted_data)
            key_info = json.loads(key_data.decode())

            required_fields = ["key", "created_at", "key_length"]
            for field in required_fields:
                if field not in key_info:
                    return False

            try:
                base64.urlsafe_b64decode(key_info["key"])
            except Exception:
                return False

            return True

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Key integrity check failed for {key_name}: {e}"
            )
            return False

    def get_security_status(self) -> dict[str, Any]:
        try:
            keys_info = self.list_keys()
            current_time = datetime.now(UTC)

            status: dict[str, Any] = {
                "timestamp": current_time.isoformat(),
                "environment": "production" if self.is_production else "development",
                "total_keys": len(keys_info),
                "expired_keys": 0,
                "expiring_soon": 0,
                "failed_access_attempts": self._failed_access_attempts,
                "rate_limited": self._is_rate_limited(),
                "master_key_healthy": self._sealed_master_key is not None,
                "recent_access_count": len(
                    [
                        a
                        for a in self._access_log
                        if time.time() - a["timestamp"] < 3600
                    ]
                ),
                "key_health": {},
                "security_recommendations": [],
            }

            for key_name, key_info in keys_info.items():
                if "error" in key_info:
                    status["key_health"][key_name] = "error"
                    continue

                if "created_at" in key_info:
                    try:
                        created_at = datetime.fromisoformat(
                            key_info["created_at"].replace("Z", "+00:00")
                        )
                        age_hours = (current_time - created_at).total_seconds() / 3600

                        if age_hours > self.max_key_age_hours:
                            status["expired_keys"] += 1
                            status["key_health"][key_name] = "expired"
                        elif age_hours > (self.max_key_age_hours - 24):
                            status["expiring_soon"] += 1
                            status["key_health"][key_name] = "expiring_soon"
                        else:
                            status["key_health"][key_name] = "healthy"
                    except Exception:
                        status["key_health"][key_name] = "unknown"

            if status["expired_keys"] > 0:
                status["security_recommendations"].append(
                    f"Rotate {status['expired_keys']} expired keys immediately"
                )

            if status["expiring_soon"] > 0:
                status["security_recommendations"].append(
                    f"Schedule rotation for {status['expiring_soon']} keys expiring soon"
                )

            if status["failed_access_attempts"] > 0:
                status["security_recommendations"].append(
                    "Investigate failed key access attempts"
                )

            if not self.is_production and status["total_keys"] > 0:
                status["security_recommendations"].append(
                    "Verify production key rotation schedule"
                )

            return status

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get security status: {e}")
            return {
                "timestamp": datetime.now(UTC).isoformat(),
                "error": str(e),
                "status": "unhealthy",
            }

    def _rotate_key_files(
        self, key_name: str, key_length: int
    ) -> tuple[str, dict[str, Any], dict[str, Any] | None, Path | None]:
        current_key_info = None
        key_file = self.key_store_path / f"{key_name}.key"

        if key_file.exists():
            try:
                with open(key_file, "rb") as f:
                    encrypted_data = f.read()
                key_data = self._fernet.decrypt(encrypted_data)
                current_key_info = json.loads(key_data.decode())
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Could not read existing key {key_name} for rotation: {e}"
                )

        new_key = self._generate_secure_key(key_length)

        new_key_info = {
            "key": new_key,
            "created_at": datetime.now(UTC).isoformat(),
            "expires_at": (
                datetime.now(UTC) + timedelta(hours=self.max_key_age_hours)
            ).isoformat(),
            "key_length": key_length,
            "algorithm": "enhanced_secure_random",
            "version": "2.0",
            "environment": "production" if self.is_production else "development",
            "integrity_hash": self._calculate_key_integrity_hash(new_key),
            "rotation_id": secrets.token_hex(16),
            "previous_key_hash": None,
            "rotation_reason": "manual_rotation",
        }

        backup_file: Path | None = None
        if current_key_info:
            new_key_info["previous_key_hash"] = hashlib.sha256(
                current_key_info["key"].encode()
            ).hexdigest()
            new_key_info["rotation_reason"] = (
                "scheduled_rotation"
                if self._is_key_expired(current_key_info)
                else "manual_rotation"
            )

            old_key_backup = {
                **current_key_info,
                "rotated_at": datetime.now(UTC).isoformat(),
                "rotation_id": new_key_info["rotation_id"],
            }
            backup_file = self.key_store_path / f"{key_name}.old.key"
            encrypted_backup = self._fernet.encrypt(json.dumps(old_key_backup).encode())
            with open(backup_file, "wb") as f:
                f.write(encrypted_backup)
            os.chmod(backup_file, _KEY_FILE_MODE)

        encrypted_data = self._fernet.encrypt(json.dumps(new_key_info).encode())
        with open(key_file, "wb") as f:
            f.write(encrypted_data)
        os.chmod(key_file, _KEY_FILE_MODE)
        return new_key, new_key_info, current_key_info, backup_file

    async def rotate_key(self, key_name: str, key_length: int = 32) -> str:
        try:
            self._log_access(
                "rotate_key", {"key_name": key_name, "key_length": key_length}
            )

            rotation_key = f"key_rotation_limit:{key_name}"
            recent_rotations = await db.get(rotation_key) or 0

            if recent_rotations >= 3:
                get_module_logger(__name__).warning(
                    f"Key rotation rate limit exceeded for {key_name}"
                )
                raise RuntimeError("Key rotation rate limit exceeded")

            new_key, new_key_info, current_key_info, backup_file = (
                self._rotate_key_files(key_name, key_length)
            )

            if backup_file is not None:
                await db.set(
                    f"key_cleanup:{key_name}",
                    {
                        "backup_file": str(backup_file),
                        "rotation_id": new_key_info["rotation_id"],
                    },
                    expire=86400,
                )

            await db.set(rotation_key, recent_rotations + 1, expire=3600)

            await self._log_key_rotation(key_name, new_key_info, current_key_info)

            get_module_logger(__name__).info(f"Successfully rotated key: {key_name}")
            return new_key

        except Exception as e:
            get_module_logger(__name__).error(
                f"Key rotation failed for {key_name}: {e}"
            )
            raise RuntimeError(f"Key rotation failed: {e}")

    async def _log_key_rotation(
        self,
        key_name: str,
        new_key_info: dict[str, Any],
        old_key_info: dict[str, Any] | None,
    ):
        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            rotation_data = {
                "key_name": key_name,
                "rotation_id": new_key_info["rotation_id"],
                "rotation_reason": new_key_info["rotation_reason"],
                "new_key_created": new_key_info["created_at"],
                "old_key_created": old_key_info["created_at"] if old_key_info else None,
                "environment": new_key_info["environment"],
                "timestamp": datetime.now(UTC).isoformat(),
            }

            await audit_logger.log_security_event(
                event_type="key_rotation_completed",
                details=rotation_data,
                severity="medium",
            )

            if key_name in {"master", "master_key", "master.key"}:
                try:
                    import asyncio as _asyncio

                    _proc = await _asyncio.create_subprocess_exec(
                        "doas",
                        "/usr/local/sbin/gadnet-key-escrow.sh",
                        "--invalidate",
                        stdout=_asyncio.subprocess.PIPE,
                        stderr=_asyncio.subprocess.PIPE,
                    )
                    await _proc.communicate()
                    await audit_logger.log_security_event(
                        event_type="escrow_invalidated_by_rotation",
                        details={
                            "rotated_key": key_name,
                            "rotation_id": new_key_info["rotation_id"],
                            "finding": "BACKUP-CRIT-02",
                        },
                        severity="high",
                    )
                except Exception as _escrow_err:
                    get_module_logger(__name__).warning(
                        f"Could not invalidate escrow after rotation: {_escrow_err}"
                    )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to log key rotation: {e}")

    async def auto_rotate_expired_keys(self) -> dict[str, Any]:
        try:
            if not self._is_key_store_writable():
                get_module_logger(__name__).info(
                    "Key store %s is read-only for this process UID; "
                    "skipping scheduled key rotation",
                    self.key_store_path,
                )
                return {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "rotated_keys": [],
                    "failed_rotations": [],
                    "skipped_keys": [],
                    "read_only_uid": True,
                }

            rotation_results = {
                "timestamp": datetime.now(UTC).isoformat(),
                "rotated_keys": [],
                "failed_rotations": [],
                "skipped_keys": [],
            }

            keys_info = self.list_keys()

            for key_name, key_info in keys_info.items():
                if "error" in key_info:
                    rotation_results["skipped_keys"].append(
                        {
                            "key_name": key_name,
                            "reason": f"Key error: {key_info['error']}",
                        }
                    )
                    continue

                try:
                    key_file = self.key_store_path / f"{key_name}.key"
                    if not key_file.exists():
                        continue

                    with open(key_file, "rb") as f:
                        encrypted_data = f.read()
                    key_data = self._fernet.decrypt(encrypted_data)
                    key_info_full = json.loads(key_data.decode())

                    if self._is_key_expired(key_info_full):
                        get_module_logger(__name__).info(
                            f"Auto-rotating expired key: {key_name}"
                        )

                        new_key = await self.rotate_key(
                            key_name, key_info_full.get("key_length", 32)
                        )

                        rotation_results["rotated_keys"].append(
                            {
                                "key_name": key_name,
                                "old_created": key_info_full.get("created_at"),
                                "new_key_length": len(new_key),
                            }
                        )

                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to auto-rotate key {key_name}: {e}"
                    )
                    rotation_results["failed_rotations"].append(
                        {"key_name": key_name, "error": str(e)}
                    )

            if rotation_results["rotated_keys"] or rotation_results["failed_rotations"]:
                get_module_logger(__name__).info(
                    f"Auto-rotation complete: {len(rotation_results['rotated_keys'])} rotated, "
                    f"{len(rotation_results['failed_rotations'])} failed"
                )

            return rotation_results

        except Exception as e:
            get_module_logger(__name__).error(f"Auto-rotation process failed: {e}")
            return {
                "timestamp": datetime.now(UTC).isoformat(),
                "error": str(e),
                "status": "failed",
            }

    async def cleanup_old_keys(self) -> dict[str, Any]:
        try:
            if not self._is_key_store_writable():
                get_module_logger(__name__).debug(
                    "Key store %s is read-only for this process UID; "
                    "skipping old key cleanup",
                    self.key_store_path,
                )
                return {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "cleaned_keys": [],
                    "failed_cleanups": [],
                    "read_only_uid": True,
                }

            cleanup_results = {
                "timestamp": datetime.now(UTC).isoformat(),
                "cleaned_keys": [],
                "failed_cleanups": [],
            }

            cleanup_pattern = "key_cleanup:*"
            cleanup_keys = await db.keys(cleanup_pattern)

            for cleanup_key in cleanup_keys:
                try:
                    cleanup_data = await db.get(cleanup_key)
                    if not cleanup_data:
                        continue

                    backup_file_path = cleanup_data.get("backup_file")
                    rotation_id = cleanup_data.get("rotation_id")

                    if backup_file_path and Path(backup_file_path).exists():
                        backup_file = Path(backup_file_path)

                        _wipe_file(backup_file)

                        cleanup_results["cleaned_keys"].append(
                            {
                                "backup_file": backup_file_path,
                                "rotation_id": rotation_id,
                            }
                        )

                        get_module_logger(__name__).info(
                            f"Cleaned up old key backup: {backup_file_path}"
                        )

                    await db.delete(cleanup_key)

                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to cleanup key {cleanup_key}: {e}"
                    )
                    cleanup_results["failed_cleanups"].append(
                        {"cleanup_key": cleanup_key, "error": str(e)}
                    )

            for backup_file in self.key_store_path.glob(f"*{_OLD_KEY_SUFFIX}.key"):
                try:
                    age = time.time() - backup_file.stat().st_mtime
                    if age < _OLD_KEY_RETENTION_SECONDS:
                        continue
                    _wipe_file(backup_file)
                    cleanup_results["cleaned_keys"].append(
                        {"backup_file": str(backup_file), "rotation_id": None}
                    )
                    get_module_logger(__name__).info(
                        f"Cleaned up old key backup: {backup_file}"
                    )
                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to cleanup key backup {backup_file}: {e}"
                    )
                    cleanup_results["failed_cleanups"].append(
                        {"cleanup_key": str(backup_file), "error": str(e)}
                    )

            return cleanup_results

        except Exception as e:
            get_module_logger(__name__).error(f"Key cleanup process failed: {e}")
            return {
                "timestamp": datetime.now(UTC).isoformat(),
                "error": str(e),
                "status": "failed",
            }


key_manager = SecureKeyManager()
