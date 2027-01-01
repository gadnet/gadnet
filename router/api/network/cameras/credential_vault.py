from __future__ import annotations

import json
from dataclasses import dataclass

from ...core.database import db
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.crypto_utils import CryptoUtils

_logger = get_module_logger(__name__)

CAMERA_CREDENTIAL_PREFIX = "camera_credential:"


@dataclass(slots=True)
class CameraCredential:
    username: str
    password: str


def _key(mac: str) -> str:
    return f"{CAMERA_CREDENTIAL_PREFIX}{mac.lower()}"


async def store(
    mac: str, username: str, password: str, *, actor: str = "unknown"
) -> bool:
    payload = json.dumps({"username": username, "password": password})
    try:
        sealed = CryptoUtils.encrypt_data(payload)
    except Exception as exc:  # noqa: BLE001
        _logger.error(f"camera credential seal failed for {mac}: {exc!r}")
        return False

    ok = await db.set(_key(mac), sealed)
    await audit_logger.log_event(
        "cameras:credential_stored" if ok else "cameras:credential_store_failed",
        details={"device_mac": mac, "username": username, "actor": actor},
        severity="INFO" if ok else "ERROR",
    )
    return bool(ok)


async def get(mac: str, *, primary_only: bool = False) -> CameraCredential | None:
    key = _key(mac)
    if primary_only:
        (sealed,) = await db.mget_primary([key])
        if sealed is None:
            if await db.absence_confirmed_primary(key):
                return None
            raise RuntimeError("Camera credential absence is unconfirmed")
    else:
        sealed = await db.get(key)
    if not sealed:
        if primary_only:
            raise ValueError("Invalid stored camera credential")
        return None
    try:
        raw = CryptoUtils.decrypt_data(sealed)
        data = json.loads(raw)
        if primary_only and (
            not isinstance(data, dict)
            or any(
                not isinstance(data.get(field), str)
                for field in ("username", "password")
            )
        ):
            raise ValueError("Invalid camera credential fields")
        return CameraCredential(
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
        )
    except Exception as exc:  # noqa: BLE001
        if primary_only:
            raise ValueError("Stored camera credential is unreadable") from exc
        _logger.warning(f"camera credential unseal failed for {mac}: {exc!r}")
        return None


async def describe(mac: str) -> dict[str, object]:
    cred = await get(mac)
    if cred is None:
        return {"configured": False, "username": ""}
    return {"configured": True, "username": cred.username}


async def configured_on_primary(mac: str) -> bool:
    return await get(mac, primary_only=True) is not None


async def delete(mac: str, *, actor: str = "unknown") -> bool:
    ok = await db.delete(_key(mac))
    await audit_logger.log_event(
        "cameras:credential_deleted",
        details={"device_mac": mac, "actor": actor, "existed": bool(ok)},
        severity="INFO",
    )
    return bool(ok)


__all__ = [
    "CAMERA_CREDENTIAL_PREFIX",
    "CameraCredential",
    "delete",
    "describe",
    "get",
    "store",
]
