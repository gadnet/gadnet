from __future__ import annotations

import datetime as dt
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ...core.database import db
from .keys import SESSION_ALGORITHMS, parse_public_key

CA_KEY = "ssh:ca"
SERIAL_KEY = "ssh:cert_serial"
VALID_AFTER_SKEW_SECONDS = 60


class SshCaError(RuntimeError):
    pass


@dataclass(frozen=True)
class IssuedCertificate:
    certificate: str
    serial: int
    key_id: str
    valid_after: int
    valid_before: int


async def _load_or_create() -> Ed25519PrivateKey:
    stored = await db.get(CA_KEY)
    if isinstance(stored, dict) and stored.get("private"):
        key = serialization.load_ssh_private_key(
            stored["private"].encode("ascii"), password=None
        )
        if not isinstance(key, Ed25519PrivateKey):
            raise SshCaError("the stored SSH authority is not an Ed25519 key")
        return key
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")
    if not await db.set_nx(CA_KEY, {"private": private, "public": _public_line(key)}):
        return await _load_or_create()
    return key


def _public_line(key: Ed25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode("ascii")
    )


async def public_key() -> str:
    return _public_line(await _load_or_create())


async def next_serial() -> int:
    value = await db.incr(SERIAL_KEY)
    if not value:
        raise SshCaError("cannot allocate a certificate serial")
    return int(time.time() * 1000) * 1000 + int(value) % 1000


async def sign_session(
    public_key_line: str,
    *,
    principal: str,
    source_address: str,
    minutes: int,
    issued_to: str,
    now: dt.datetime | None = None,
) -> IssuedCertificate:
    parsed = parse_public_key(public_key_line, allowed=SESSION_ALGORITHMS)
    subject = serialization.load_ssh_public_key(parsed.line().encode("ascii"))
    if not isinstance(subject, Ed25519PublicKey | EllipticCurvePublicKey):
        raise SshCaError("unsupported session key")
    ca = await _load_or_create()
    serial = await next_serial()
    moment = now or dt.datetime.now(dt.UTC)
    valid_after = int(moment.timestamp()) - VALID_AFTER_SKEW_SECONDS
    valid_before = int(moment.timestamp()) + minutes * 60
    key_id = f"gadnet:{issued_to}:{serial}"
    cert = (
        serialization.SSHCertificateBuilder()
        .public_key(subject)
        .serial(serial)
        .type(serialization.SSHCertificateType.USER)
        .key_id(key_id.encode("utf-8"))
        .valid_principals([principal.encode("ascii")])
        .valid_after(valid_after)
        .valid_before(valid_before)
        .add_critical_option(b"source-address", f"{source_address}/32".encode("ascii"))
        .add_extension(b"permit-pty", b"")
        .sign(ca)
    )
    line = cert.public_bytes().decode("ascii")
    return IssuedCertificate(
        certificate=f"{line} {key_id}",
        serial=serial,
        key_id=key_id,
        valid_after=valid_after,
        valid_before=valid_before,
    )


__all__ = [
    "CA_KEY",
    "IssuedCertificate",
    "SshCaError",
    "next_serial",
    "public_key",
    "sign_session",
]
