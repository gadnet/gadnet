from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.security import tpm_seal

VAPID_KEYPAIR_KEY = "vapid_keypair:v1"
_VAPID_CURVE = ec.SECP256R1()

_logger = get_module_logger(__name__)


def _key_store_path() -> Path:
    path = Path(os.environ.get("ZT_KEY_STORE_PATH", "/etc/zt-keys"))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def _seal_pem(private_pem: str) -> str:
    sealed = tpm_seal.seal(private_pem.encode("ascii"), _key_store_path())
    return base64.b64encode(sealed).decode("ascii")


def _unseal_pem(sealed_b64: str) -> str:
    blob = base64.b64decode(sealed_b64)
    with tpm_seal.unsealed_context(blob, _key_store_path()) as buf:
        return bytes(buf).decode("ascii")


def _get_db():
    from api.core.database import db

    return db


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


@dataclass(frozen=True, slots=True)
class VapidKeypair:

    private_pem: str
    public_b64url: str


def _generate() -> VapidKeypair:
    private_key = ec.generate_private_key(_VAPID_CURVE)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return VapidKeypair(private_pem=private_pem, public_b64url=_b64url(public_bytes))


def _public_b64url_from_private_pem(private_pem: str) -> str:
    private_key = serialization.load_pem_private_key(
        private_pem.encode(), password=None
    )
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise ValueError("VAPID private key must be EC")
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return _b64url(public_bytes)


async def _persist_keypair(keypair: VapidKeypair) -> None:
    from datetime import UTC, datetime

    db = _get_db()
    await db.set(
        VAPID_KEYPAIR_KEY,
        {
            "private_pem_sealed": _seal_pem(keypair.private_pem),
            "public_b64url": keypair.public_b64url,
            "created_at": datetime.now(UTC).isoformat(),
        },
    )


def _keypair_from_record(record: dict) -> VapidKeypair | None:
    sealed = record.get("private_pem_sealed")
    if sealed:
        private_pem = _unseal_pem(sealed)
    elif "private_pem" in record:
        private_pem = record["private_pem"]
    else:
        return None
    return VapidKeypair(
        private_pem=private_pem,
        public_b64url=record.get(
            "public_b64url", _public_b64url_from_private_pem(private_pem)
        ),
    )


async def get_or_create_keypair() -> VapidKeypair:
    db = _get_db()
    existing = await db.get(VAPID_KEYPAIR_KEY)
    if existing and isinstance(existing, dict):
        keypair = _keypair_from_record(existing)
        if keypair is not None:
            if "private_pem_sealed" not in existing:
                try:
                    await _persist_keypair(keypair)
                except Exception as exc:  # noqa: BLE001
                    _logger.warning("VAPID legacy re-seal skipped: %s", exc)
            return keypair

    keypair = _generate()
    await _persist_keypair(keypair)
    try:
        await audit_logger.log_event(
            event_type="vapid_keypair_generated",
            severity="ERROR",
            details={"curve": "P-256", "key_id": "v1"},
        )
    except Exception:
        pass
    return keypair


async def rotate_keypair() -> VapidKeypair:
    keypair = _generate()
    await _persist_keypair(keypair)
    try:
        await audit_logger.log_event(
            event_type="vapid_keypair_rotation",
            severity="ERROR",
            details={"curve": "P-256", "key_id": "v1"},
        )
    except Exception:
        pass
    return keypair


__all__ = [
    "VAPID_KEYPAIR_KEY",
    "VapidKeypair",
    "get_or_create_keypair",
    "rotate_keypair",
]
