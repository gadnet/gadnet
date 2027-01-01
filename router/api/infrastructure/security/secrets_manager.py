import base64
import hashlib
import json
import re
from typing import Any

from ...core.config import get_config
from ...core.database import db
from .crypto_utils import CryptoUtils

_PREFIX = "api_key:dns_source:"
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


def _key(reference: str) -> str:
    if not isinstance(reference, str) or not _REFERENCE.fullmatch(reference):
        raise ValueError("Invalid DNS source secret reference")
    return _PREFIX + hashlib.sha256(reference.encode()).hexdigest()


def _value(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 8192
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
    ):
        raise ValueError("Invalid DNS source secret value")
    return value


def _authorize(context: dict[str, Any]) -> None:
    if not isinstance(context, dict):
        raise PermissionError("Superadministrator context required")
    roles = context.get("roles")
    if (
        context.get("is_super_admin") is not True
        or not isinstance(roles, (list, tuple, set, frozenset))
        or "admin" not in roles
        or not isinstance(context.get("username"), str)
        or not context["username"]
    ):
        raise PermissionError("Superadministrator context required")


def _require_encryption() -> None:
    if not get_config().security.ENCRYPT_REDIS_DATA:
        raise ValueError("DNS source secret encryption required")


class SecretsManager:
    async def set_secret(
        self, reference: str, value: str, *, user_context: dict[str, Any]
    ) -> bool:
        _authorize(user_context)
        key = _key(reference)
        _value(value)
        _require_encryption()
        try:
            payload = json.dumps(
                {"version": 1, "reference": reference, "secret": value}
            )
            sealed = CryptoUtils.encrypt_data(payload)
            if not isinstance(sealed, str) or sealed == payload:
                raise ValueError("Unsealed credential")
            return bool(await db.set(key, sealed))
        except Exception:
            raise ValueError("DNS source secret could not be stored") from None

    async def get_secret(self, reference: str) -> str | None:
        key = _key(reference)
        _require_encryption()
        try:
            sealed = await db.get(key)
            if sealed is None:
                return None
            if not isinstance(sealed, str) or len(sealed) > 65536:
                raise ValueError("Invalid credential envelope")
            if len(base64.b64decode(sealed, validate=True)) < 44:
                raise ValueError("Invalid credential envelope")
            meta: dict[str, Any] = {}
            raw = CryptoUtils.decrypt_data(sealed, meta_out=meta)
            if meta.get("legacy_plaintext"):
                raise ValueError("Unsealed credential")
            payload = json.loads(raw)
            if (
                not isinstance(payload, dict)
                or set(payload) != {"version", "reference", "secret"}
                or type(payload["version"]) is not int
                or payload["version"] != 1
                or payload["reference"] != reference
            ):
                raise ValueError("Invalid credential binding")
            return _value(payload["secret"])
        except Exception:
            raise ValueError("DNS source secret unavailable") from None

    async def delete_secret(
        self, reference: str, *, user_context: dict[str, Any]
    ) -> bool:
        _authorize(user_context)
        key = _key(reference)
        try:
            return bool(await db.delete(key))
        except Exception:
            raise ValueError("DNS source secret could not be deleted") from None


secrets_manager = SecretsManager()
