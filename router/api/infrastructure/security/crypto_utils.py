#!/usr/bin/env python3

import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import string
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from api.core.exceptions import SecurityError
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.security import hkdf as _hkdf

try:
    from passlib.context import CryptContext

    _PASSLIB_AVAILABLE = True
except ImportError:
    _PASSLIB_AVAILABLE = False

try:
    _ARGON2_POOL_SIZE = max(1, int(os.environ.get("GADNET_ARGON2_POOL", "2")))
except ValueError:
    _ARGON2_POOL_SIZE = 2
_argon2_pool = ThreadPoolExecutor(
    max_workers=_ARGON2_POOL_SIZE, thread_name_prefix="argon2"
)

if _PASSLIB_AVAILABLE:
    _PWD_CONTEXT_HASH = CryptContext(
        schemes=["argon2"],
        deprecated="auto",
        argon2__memory_cost=65536,
        argon2__time_cost=3,
        argon2__parallelism=4,
    )
    _PWD_CONTEXT_VERIFY = CryptContext(
        schemes=["argon2", "bcrypt"],
        deprecated=["bcrypt"],
        argon2__memory_cost=65536,
        argon2__time_cost=3,
        argon2__parallelism=4,
    )
else:  # pragma: no cover
    _PWD_CONTEXT_HASH = None
    _PWD_CONTEXT_VERIFY = None


def shutdown_argon2_pool() -> None:
    _argon2_pool.shutdown(wait=False)


_config = None

MIN_ENTROPY_BITS = 3.5
MIN_KEY_BYTES = 32
MIN_PREKEY_DATA_LEN = 28
MIN_SALT_DATA_LEN = 44
CSRF_TOKEN_PARTS = 4

_LEGACY_FALLBACK_REASONS_LOGGED: set[str] = set()


def _legacy_plaintext_fallback(
    raw_value: str | bytes,
    *,
    reason: str,
    meta_out: dict[str, Any] | None = None,
) -> str:
    if meta_out is not None:
        meta_out["legacy_plaintext"] = reason
    elif reason not in _LEGACY_FALLBACK_REASONS_LOGGED:
        _LEGACY_FALLBACK_REASONS_LOGGED.add(reason)
        get_module_logger(__name__).warning(
            "legacy_plaintext_decrypt_fallback reason=%s — entry was "
            "stored before its prefix joined SENSITIVE_KEY_PREFIXES; "
            "next write will re-encrypt",
            reason,
        )
    if isinstance(raw_value, bytes):
        try:
            return raw_value.decode("utf-8")
        except UnicodeDecodeError:
            return raw_value.decode("utf-8", errors="replace")
    return raw_value


_LEGACY_KDF_ENVELOPE_LOGGED = False


def _derive_at_rest_key(encryption_key: str, salt: bytes) -> bytes:
    return _hkdf.derive(
        encryption_key.encode("utf-8"),
        info=_hkdf.HkdfInfo.AT_REST_REDIS,
        salt=salt,
    )


def _aes_gcm_open(key_bytes: bytes, iv: bytes, tag: bytes, ciphertext: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key_bytes), modes.GCM(iv, tag)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def _note_legacy_kdf_envelope() -> None:
    global _LEGACY_KDF_ENVELOPE_LOGGED
    if _LEGACY_KDF_ENVELOPE_LOGGED:
        return
    _LEGACY_KDF_ENVELOPE_LOGGED = True
    get_module_logger(__name__).warning(
        "legacy_kdf_envelope: decrypted a v1 (PBKDF2-600k) at-rest value; "
        "this read paid the full key derivation. Entries re-encrypt to v2 "
        "(HKDF) on their next write."
    )


def set_config(config_instance: Any) -> None:
    global _config
    _config = config_instance


def _get_crypto_config() -> Any:
    if _config is None:
        class DefaultConfig:
            class Security:
                HASH_SALT_ROUNDS = 12
                KEY_ROTATION_DAYS = 90
                PBKDF2_ITERATIONS = 600000

            security = Security()
            is_production = False

        return DefaultConfig()
    return _config


class CryptoUtils:

    @staticmethod
    def calculate_entropy(data: str) -> float:
        if not data:
            return 0.0
        counts = Counter(data)
        entropy = 0.0
        length = len(data)
        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        return entropy

    @staticmethod
    def derive_key(
        password: bytes, salt: bytes, length: int = 32, iterations: int = 600000
    ) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=iterations,
        )
        return kdf.derive(password)

    @staticmethod
    def _derive_encryption_key(key: str, salt: bytes) -> bytes:
        return CryptoUtils.derive_key(key.encode("utf-8"), salt)

    @staticmethod
    def validate_key_strength(key: str, key_type: str = "general") -> dict:
        result = {
            "valid": False,
            "strength": "invalid",
            "entropy": 0.0,
            "issues": [],
            "recommendations": [],
        }

        if not key:
            result["issues"].append("Key is empty or None")
            result["recommendations"].append("Generate a cryptographically secure key")
            return result

        min_length = 12 if key_type == "password" else 32

        if len(key) < min_length:
            result["issues"].append(
                f"Key too short: {len(key)} chars (minimum: {min_length})"
            )
            result["recommendations"].append(f"Use at least {min_length} characters")

        dangerous_chars = {
            "|": "pipe (breaks sed delimiter)",
            "&": "ampersand (shell background operator)",
            "\n": "newline (breaks file structure)",
        }

        for char, description in dangerous_chars.items():
            if char in key:
                result["issues"].append(f"Contains dangerous character: {description}")

        result["entropy"] = round(CryptoUtils.calculate_entropy(key), 2)

        result["valid"] = len(result["issues"]) == 0
        result["strength"] = "valid" if result["valid"] else "invalid"

        return result

    @staticmethod
    def generate_secure_key(length: int = 32, key_type: str = "general") -> str:
        if key_type in ["jwt", "encryption", "api_key", "session"]:
            return secrets.token_urlsafe(length)
        if key_type == "hex":
            return secrets.token_hex(length)
        if key_type == "password":
            alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
            return "".join(secrets.choice(alphabet) for _ in range(length))
        return secrets.token_urlsafe(length)

    @staticmethod
    def validate_production_keys() -> dict:
        results = {
            "overall_valid": True,
            "keys": {},
            "critical_issues": [],
            "warnings": [],
            "recommendations": [],
        }

        keys_to_check = [
            ("JWT_SECRET_KEY", os.getenv("JWT_SECRET_KEY"), "jwt"),
            ("ENCRYPTION_KEY", os.getenv("ENCRYPTION_KEY"), "encryption"),
            ("REDIS_PASSWORD", os.getenv("REDIS_PASSWORD"), "password"),
            ("API_SECRET_KEY", os.getenv("API_SECRET_KEY"), "api_key"),
        ]

        for key_name, key_value, key_type in keys_to_check:
            if key_value:
                validation_result = CryptoUtils.validate_key_strength(
                    key_value, key_type
                )
                results["keys"][key_name] = validation_result

                if not validation_result["valid"]:
                    results["overall_valid"] = False

                if validation_result["strength"] == "weak":
                    results["critical_issues"].append(f"{key_name} has weak strength")

                if validation_result["entropy"] < MIN_ENTROPY_BITS:
                    results["critical_issues"].append(
                        f"{key_name} has dangerously low entropy: {validation_result['entropy']}"
                    )

                for recommendation in validation_result.get("recommendations", []):
                    results["recommendations"].append(f"{key_name}: {recommendation}")

            else:
                results["keys"][key_name] = {
                    "valid": False,
                    "strength": "missing",
                    "entropy": 0.0,
                    "issues": ["Key not set in environment"],
                    "recommendations": ["Set this environment variable"],
                }
                results["critical_issues"].append(f"{key_name} is not set")
                results["overall_valid"] = False

        if results["critical_issues"]:
            results["warnings"].append(
                "Critical security keys need attention before production deployment"
            )

        return results

    @staticmethod
    def encrypt_data(data: str | bytes, key: str | bytes | None = None) -> str:
        config = _get_crypto_config()
        if (
            hasattr(config, "security")
            and not _get_crypto_config().security.ENCRYPT_REDIS_DATA
        ):
            return data if isinstance(data, str) else data.decode()

        from time import perf_counter as _pc

        _aes_start = _pc()
        try:
            config = _get_crypto_config()
            default_key = (
                _get_crypto_config().security.ENCRYPTION_KEY
                if hasattr(config, "security")
                else None
            )
            encryption_key = key or default_key

            if isinstance(encryption_key, bytes):
                if len(encryption_key) < MIN_KEY_BYTES:
                    msg = "Pre-derived key must be at least 32 bytes"
                    raise SecurityError(msg)
                key_bytes = encryption_key
                salt = b""
            else:
                salt = secrets.token_bytes(16)
                key_bytes = _derive_at_rest_key(encryption_key, salt)

            iv = secrets.token_bytes(12)

            cipher = Cipher(algorithms.AES(key_bytes), modes.GCM(iv))
            encryptor = cipher.encryptor()

            plaintext = data if isinstance(data, bytes) else data.encode("utf-8")

            ciphertext = encryptor.update(plaintext) + encryptor.finalize()

            if isinstance(encryption_key, bytes):
                encrypted_data = iv + encryptor.tag + ciphertext
            else:
                encrypted_data = salt + iv + encryptor.tag + ciphertext

        except SecurityError:
            raise
        except (ValueError, TypeError) as e:
            get_module_logger(__name__).critical(f"Encryption failed: {e}")
            msg = f"Failed to encrypt sensitive data: {e!s}"
            raise SecurityError(msg) from e
        finally:
            try:
                from ...monitoring.metrics import aes_gcm_duration_seconds

                aes_gcm_duration_seconds.labels(op="encrypt").observe(
                    _pc() - _aes_start
                )
            except Exception:
                pass

        return base64.b64encode(encrypted_data).decode()

    @staticmethod
    def decrypt_data(
        encrypted_data: str,
        key: str | bytes | None = None,
        *,
        meta_out: dict[str, Any] | None = None,
    ) -> str:
        security = getattr(_get_crypto_config(), "security", None)
        if security is not None and not security.ENCRYPT_REDIS_DATA:
            return encrypted_data

        from time import perf_counter as _pc

        _aes_start = _pc()
        try:
            default_key = security.ENCRYPTION_KEY if security is not None else None
            encryption_key = key or default_key

            try:
                if isinstance(encrypted_data, bytes):
                    data_bytes = base64.b64decode(encrypted_data)
                else:
                    data_bytes = base64.b64decode(encrypted_data.encode())
            except (ValueError, TypeError):
                return _legacy_plaintext_fallback(
                    encrypted_data,
                    reason="base64_decode_failed",
                    meta_out=meta_out,
                )

            if isinstance(encryption_key, bytes):
                if len(data_bytes) < MIN_PREKEY_DATA_LEN:
                    msg = "Invalid encrypted data format"
                    raise SecurityError(msg)

                iv = data_bytes[:12]
                tag = data_bytes[12:28]
                ciphertext = data_bytes[28:]
                plaintext = _aes_gcm_open(encryption_key, iv, tag, ciphertext)
            else:
                if len(data_bytes) < MIN_SALT_DATA_LEN:
                    return _legacy_plaintext_fallback(
                        encrypted_data,
                        reason="envelope_below_min_length",
                        meta_out=meta_out,
                    )

                salt = data_bytes[:16]
                iv = data_bytes[16:28]
                tag = data_bytes[28:44]
                ciphertext = data_bytes[44:]

                try:
                    plaintext = _aes_gcm_open(
                        _derive_at_rest_key(encryption_key, salt), iv, tag, ciphertext
                    )
                except InvalidTag:
                    plaintext = _aes_gcm_open(
                        CryptoUtils._derive_encryption_key(encryption_key, salt),
                        iv,
                        tag,
                        ciphertext,
                    )
                    _note_legacy_kdf_envelope()
                    if meta_out is not None:
                        meta_out["legacy_kdf"] = True

            result = (
                plaintext.decode("utf-8") if isinstance(plaintext, bytes) else plaintext
            )

        except InvalidTag:
            if not isinstance(encryption_key, bytes):
                return _legacy_plaintext_fallback(
                    encrypted_data,
                    reason="aes_gcm_tag_mismatch",
                    meta_out=meta_out,
                )
            get_module_logger(__name__).critical(
                "Decryption failed: authentication tag verification "
                "failed (corrupt data or wrong key)"
            )
            msg = (
                "Failed to decrypt data: authentication tag verification "
                "failed (corrupt data or wrong key)"
            )
            raise SecurityError(msg) from None
        except SecurityError:
            raise
        except (ValueError, TypeError) as e:
            get_module_logger(__name__).critical(f"Decryption failed: {e}")
            msg = f"Failed to decrypt data: {e!s}"
            raise SecurityError(msg) from e
        finally:
            try:
                from ...monitoring.metrics import aes_gcm_duration_seconds

                aes_gcm_duration_seconds.labels(op="decrypt").observe(
                    _pc() - _aes_start
                )
            except Exception:
                pass

        return result

    @staticmethod
    def _decrypt_legacy_format(
        encrypted_data: str, encryption_key: str  # noqa: ARG004
    ) -> str:
        get_module_logger(__name__).critical(
            "SECURITY VIOLATION: Attempted to use removed legacy decryption method"
        )
        get_module_logger(__name__).critical(
            "This indicates a serious security issue - possible attack attempt"
        )
        get_module_logger(__name__).critical(
            f"Stack trace for security audit: {traceback.format_stack()}"
        )

        config = _get_crypto_config()
        if hasattr(config, "security_alert_callback"):
            _get_crypto_config().security_alert_callback(
                "CRITICAL: Legacy decryption attempt detected",
                severity="CRITICAL",
                action="BLOCKED",
            )

        msg = (
            "SECURITY VIOLATION: Legacy decryption is permanently disabled. "
            "This method used insecure key derivation vulnerable to attacks. "
            "Contact security team immediately if you see this error."
        )
        raise SecurityError(msg)

    @staticmethod
    def generate_secure_token(length: int = 32) -> str:
        return secrets.token_urlsafe(length)

    @staticmethod
    def compute_hmac(data: str, key: str) -> str:
        return hmac.new(key.encode(), data.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def compute_hmac_bytes_key(data: str, key: bytes) -> str:
        return hmac.new(key, data.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def derive_purpose_key(info: "_hkdf.HkdfInfo") -> bytes:
        config = _get_crypto_config()
        secret = (
            getattr(config.security, "JWT_SECRET_KEY", None)
            if hasattr(config, "security")
            else None
        )
        if not secret:
            raise SecurityError("JWT_SECRET_KEY is not configured")
        return _hkdf.derive_purpose_key(secret, info)

    @staticmethod
    def _csrf_signing_key() -> bytes:
        return CryptoUtils.derive_purpose_key(_hkdf.HkdfInfo.CSRF_STATELESS_SIGNING)

    @staticmethod
    def create_signature(data: dict, secret_key: str) -> str:
        json_data = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return CryptoUtils.compute_hmac(json_data, secret_key)

    @staticmethod
    def verify_signature(data: dict, signature: str, secret_key: str) -> bool:
        expected = CryptoUtils.create_signature(data, secret_key)
        return hmac.compare_digest(signature, expected)

    @staticmethod
    def generate_csrf_token(user_id: str | None = None) -> str:
        timestamp = str(int(time.time()))
        user_context = user_id or "anonymous"

        random_component = secrets.token_urlsafe(16)

        token_data = f"{timestamp}:{user_context}:{random_component}"

        signature = CryptoUtils.compute_hmac_bytes_key(
            token_data, CryptoUtils._csrf_signing_key()
        )

        full_token = f"{token_data}:{signature}"
        return base64.urlsafe_b64encode(full_token.encode()).decode()

    @staticmethod
    def verify_csrf_token(
        token: str, user_id: str | None = None, max_age: int = 3600
    ) -> bool:
        try:
            decoded_token = base64.urlsafe_b64decode(token.encode()).decode()
            parts = decoded_token.split(":")

            if len(parts) != CSRF_TOKEN_PARTS:
                return False

            timestamp_str, token_user_context, random_component, signature = parts

            timestamp = int(timestamp_str)
            current_time = int(time.time())
            if current_time - timestamp > max_age:
                get_module_logger(__name__).warning("CSRF token expired")
                return False

            expected_user_context = user_id or "anonymous"
            if token_user_context != expected_user_context:
                get_module_logger(__name__).warning("CSRF token user context mismatch")
                return False

            token_data = f"{timestamp_str}:{token_user_context}:{random_component}"
            expected_signature = CryptoUtils.compute_hmac_bytes_key(
                token_data, CryptoUtils._csrf_signing_key()
            )

            if not hmac.compare_digest(signature, expected_signature):
                get_module_logger(__name__).warning(
                    "CSRF token signature verification failed"
                )
                return False

        except (ValueError, TypeError, UnicodeDecodeError) as e:
            get_module_logger(__name__).error(f"CSRF token verification error: {e}")
            return False

        return True

    @staticmethod
    def hash_string(data: str, salt: str | None = None) -> str:
        if salt:
            data = f"{data}{salt}"
        return hashlib.sha256(data.encode()).hexdigest()

    @staticmethod
    def generate_device_fingerprint(device_info: dict) -> str:
        fingerprint_data = {
            "user_agent": device_info.get("user_agent", ""),
            "screen_resolution": device_info.get("screen_resolution", ""),
            "timezone": device_info.get("timezone", ""),
            "language": device_info.get("language", ""),
            "platform": device_info.get("platform", ""),
        }

        fingerprint_string = "|".join(
            f"{k}:{v}" for k, v in sorted(fingerprint_data.items())
        )
        return CryptoUtils.hash_string(fingerprint_string)

    @staticmethod
    def hash_password(password: str) -> str:
        if not _PASSLIB_AVAILABLE:
            get_module_logger(__name__).critical(
                "SECURITY CRITICAL: Argon2 not available for password hashing"
            )
            msg = "Password hashing system unavailable - Argon2 not installed"
            raise SecurityError(msg)

        try:
            hashed = _PWD_CONTEXT_HASH.hash(password)
            get_module_logger(__name__).debug(
                "Password successfully hashed using Argon2id"
            )
        except (ValueError, RuntimeError) as e:
            get_module_logger(__name__).error(f"Password hashing failed: {e}")
            msg = "Failed to hash password securely"
            raise SecurityError(msg) from e

        return hashed

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        if not _PASSLIB_AVAILABLE:
            get_module_logger(__name__).critical(
                "SECURITY CRITICAL: Password verification unavailable - Argon2 not installed"
            )
            return False

        try:
            is_valid = _PWD_CONTEXT_VERIFY.verify(plain_password, hashed_password)

            if is_valid and _PWD_CONTEXT_VERIFY.needs_update(hashed_password):
                get_module_logger(__name__).info(
                    "Password hash needs update - schedule for migration"
                )

        except (ValueError, RuntimeError) as e:
            get_module_logger(__name__).error(f"Password verification failed: {e}")
            return False

        return is_valid

    @staticmethod
    def verify_hmac(data: str, signature: str, secret_key: str) -> bool:
        try:
            expected_hmac = hmac.new(
                secret_key.encode("utf-8"), data.encode("utf-8"), hashlib.sha256
            ).hexdigest()

            is_valid = hmac.compare_digest(signature, expected_hmac)

        except (ValueError, TypeError, AttributeError) as e:
            get_module_logger(__name__).error(f"HMAC verification failed: {e}")
            return False

        return is_valid


async def hash_password_async(password: str) -> str:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(_argon2_pool, CryptoUtils.hash_password, password)


async def verify_password_async(plain_password: str, hashed_password: str) -> bool:
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        _argon2_pool, CryptoUtils.verify_password, plain_password, hashed_password
    )


generate_secure_token = CryptoUtils.generate_secure_token
hash_password = CryptoUtils.hash_password
verify_password = CryptoUtils.verify_password
encrypt_data = CryptoUtils.encrypt_data
decrypt_data = CryptoUtils.decrypt_data
