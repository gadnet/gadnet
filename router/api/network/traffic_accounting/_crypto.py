from __future__ import annotations

import hashlib
import hmac

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_IPHASH_LEN = 16
_HASH_PURPOSE = b"gadnet:traffic:ip-hash:v1"
_ENC_PURPOSE = b"gadnet:traffic:ip-enc:v1"

_hash_key: bytes | None = None
_enc_key: bytes | None = None


def _master_key_bytes() -> bytes:
    from ...core.config import get_config

    key = get_config().security.ENCRYPTION_KEY
    if isinstance(key, bytes):
        return key
    return str(key).encode("utf-8")


def _derive(purpose: bytes) -> bytes:
    return hmac.new(_master_key_bytes(), purpose, hashlib.sha256).digest()


def _get_hash_key() -> bytes:
    global _hash_key
    if _hash_key is None:
        _hash_key = _derive(_HASH_PURPOSE)
    return _hash_key


def _get_enc_key() -> bytes:
    global _enc_key
    if _enc_key is None:
        _enc_key = _derive(_ENC_PURPOSE)
    return _enc_key


def iphash(dst_ip: str) -> str:
    return hmac.new(
        _get_hash_key(), dst_ip.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:_IPHASH_LEN]


def encrypt_ip(dst_ip: str) -> str:
    from ...infrastructure.security.crypto_utils import CryptoUtils

    return CryptoUtils.encrypt_data(dst_ip, _get_enc_key())


def decrypt_ip(token: str) -> str | None:
    if not token:
        return None
    from ...infrastructure.security.crypto_utils import CryptoUtils

    try:
        return CryptoUtils.decrypt_data(token, _get_enc_key())
    except Exception as exc:  # noqa: BLE001
        _logger.debug("traffic ip_enc decrypt failed: %s", exc)
        return None


__all__ = ["decrypt_ip", "encrypt_ip", "iphash"]
