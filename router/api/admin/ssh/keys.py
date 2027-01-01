from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass

ED25519 = "ssh-ed25519"
SK_ED25519 = "sk-ssh-ed25519@openssh.com"
ECDSA_P256 = "ecdsa-sha2-nistp256"
SK_ECDSA_P256 = "sk-ecdsa-sha2-nistp256@openssh.com"

ALLOWED_ALGORITHMS = (ED25519, SK_ED25519, ECDSA_P256, SK_ECDSA_P256)
SECURITY_KEY_ALGORITHMS = (SK_ED25519, SK_ECDSA_P256)
SESSION_ALGORITHMS = (ED25519, ECDSA_P256)

MAX_LINE = 4096
MAX_COMMENT = 64
_COMMENT_RE = re.compile(r"[^A-Za-z0-9 ._@:+-]")


class SshKeyError(ValueError):

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class PublicKey:
    algorithm: str
    blob: str
    comment: str
    fingerprint: str

    @property
    def security_key(self) -> bool:
        return self.algorithm in SECURITY_KEY_ALGORITHMS

    def line(self) -> str:
        return f"{self.algorithm} {self.blob}"


def fingerprint(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _read_string(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise SshKeyError("malformed", "The key data is truncated.")
    (length,) = struct.unpack(">I", data[offset : offset + 4])
    start = offset + 4
    end = start + length
    if end > len(data):
        raise SshKeyError("malformed", "The key data is truncated.")
    return data[start:end], end


def _check_wire(algorithm: str, blob: bytes) -> None:
    kind, pos = _read_string(blob, 0)
    if kind.decode("ascii", "replace") != algorithm:
        raise SshKeyError("type_mismatch", "The key type does not match its data.")
    if algorithm in (ED25519, SK_ED25519):
        point, pos = _read_string(blob, pos)
        if len(point) != 32:
            raise SshKeyError("malformed", "An Ed25519 key is 32 bytes.")
    else:
        curve, pos = _read_string(blob, pos)
        if curve != b"nistp256":
            raise SshKeyError("malformed", "Only the P-256 curve is accepted.")
        point, pos = _read_string(blob, pos)
        if len(point) != 65 or point[0] != 4:
            raise SshKeyError("malformed", "The P-256 point is not uncompressed.")
    if algorithm in SECURITY_KEY_ALGORITHMS:
        application, pos = _read_string(blob, pos)
        if not application.startswith(b"ssh:"):
            raise SshKeyError(
                "malformed", "A security key's application must start with ssh:."
            )
    if pos != len(blob):
        raise SshKeyError("malformed", "The key data has trailing bytes.")


def clean_comment(text: str) -> str:
    return _COMMENT_RE.sub("", text or "").strip()[:MAX_COMMENT]


def parse_public_key(
    text: str, *, allowed: tuple[str, ...] = ALLOWED_ALGORITHMS
) -> PublicKey:
    raw = (text or "").strip()
    if not raw:
        raise SshKeyError("empty", "Paste a public key.")
    if len(raw) > MAX_LINE:
        raise SshKeyError("too_long", "The key is too long.")
    if "\n" in raw or "\r" in raw:
        raise SshKeyError("multiple_lines", "Paste exactly one public key.")
    parts = raw.split(None, 2)
    if len(parts) < 2:
        raise SshKeyError("malformed", "A public key has a type and a base64 part.")
    algorithm, b64 = parts[0], parts[1]
    comment = clean_comment(parts[2]) if len(parts) == 3 else ""
    if algorithm.startswith("ssh-rsa") or algorithm.startswith("ssh-dss"):
        raise SshKeyError(
            "algorithm_refused",
            "RSA and DSA keys are not accepted. Use Ed25519 "
            "(ssh-keygen -t ed25519) or a security key (-t ed25519-sk).",
        )
    if algorithm not in allowed:
        raise SshKeyError(
            "algorithm_refused", f"Key type {algorithm[:40]} is not accepted."
        )
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SshKeyError("malformed", "The key's base64 part is not valid.") from exc
    _check_wire(algorithm, blob)
    canonical = base64.b64encode(blob).decode("ascii")
    return PublicKey(
        algorithm=algorithm,
        blob=canonical,
        comment=comment,
        fingerprint=fingerprint(blob),
    )


__all__ = [
    "ALLOWED_ALGORITHMS",
    "ECDSA_P256",
    "ED25519",
    "SECURITY_KEY_ALGORITHMS",
    "SESSION_ALGORITHMS",
    "SK_ECDSA_P256",
    "SK_ED25519",
    "PublicKey",
    "SshKeyError",
    "clean_comment",
    "fingerprint",
    "parse_public_key",
]
