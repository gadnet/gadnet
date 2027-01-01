from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import importlib
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

_mldsa: Any
try:
    _mldsa = importlib.import_module("cryptography.hazmat.primitives.asymmetric.mldsa")
except ImportError:  # pragma: no cover
    _mldsa = None

ED25519 = "ed25519"
MLDSA65 = "mldsa65"
ED25519_PUBLIC_LEN = 32
MLDSA65_PUBLIC_LEN = 1952
ED25519_SIGNATURE_LEN = 64
MLDSA65_SIGNATURE_LEN = 3309
KEY_FINGERPRINT_LABEL = b"gadnet-federation-key/v1"


class FederationCryptoUnavailable(RuntimeError):
    pass


class FederationSignatureError(ValueError):
    pass


@functools.cache
def pq_available() -> bool:
    if _mldsa is None:
        return False
    try:
        _mldsa.MLDSA65PrivateKey.generate()
    except Exception:  # noqa: BLE001
        return False
    return True


def _require_pq() -> Any:
    if _mldsa is None or not pq_available():
        raise FederationCryptoUnavailable(
            "ML-DSA-65 is not available in this cryptography build; "
            "router federation needs cryptography>=47 with OpenSSL>=3.5"
        )
    return _mldsa


def frame(label: bytes, *parts: bytes) -> bytes:
    out = bytearray()
    for item in (label, *parts):
        out += len(item).to_bytes(4, "big") + item
    return bytes(out)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: str, *, expected_len: int | None = None, field: str = "value") -> bytes:
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise FederationSignatureError(f"{field} is not valid base64") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise FederationSignatureError(
            f"{field} has {len(raw)} bytes, expected {expected_len}"
        )
    return raw


@dataclass(frozen=True)
class HybridPublicKey:

    ed25519: bytes
    mldsa65: bytes

    def __post_init__(self) -> None:
        if len(self.ed25519) != ED25519_PUBLIC_LEN:
            raise FederationSignatureError("Ed25519 public key must be 32 bytes")
        if len(self.mldsa65) != MLDSA65_PUBLIC_LEN:
            raise FederationSignatureError("ML-DSA-65 public key must be 1952 bytes")

    @property
    def fingerprint(self) -> str:
        digest = hashlib.sha256(
            frame(KEY_FINGERPRINT_LABEL, self.ed25519, self.mldsa65)
        ).hexdigest()
        return digest

    def to_json(self) -> dict[str, str]:
        return {ED25519: b64e(self.ed25519), MLDSA65: b64e(self.mldsa65)}

    @classmethod
    def from_json(cls, data: Any) -> HybridPublicKey:
        if not isinstance(data, dict):
            raise FederationSignatureError("public key must be an object")
        return cls(
            ed25519=b64d(
                str(data.get(ED25519, "")),
                expected_len=ED25519_PUBLIC_LEN,
                field="ed25519 public key",
            ),
            mldsa65=b64d(
                str(data.get(MLDSA65, "")),
                expected_len=MLDSA65_PUBLIC_LEN,
                field="mldsa65 public key",
            ),
        )

    def verify(self, label: bytes, message: bytes, signature: Any) -> None:
        mldsa = _require_pq()
        if not isinstance(signature, dict):
            raise FederationSignatureError("signature must be an object")
        ed_sig = b64d(
            str(signature.get(ED25519, "")),
            expected_len=ED25519_SIGNATURE_LEN,
            field="ed25519 signature",
        )
        pq_sig = b64d(
            str(signature.get(MLDSA65, "")),
            expected_len=MLDSA65_SIGNATURE_LEN,
            field="mldsa65 signature",
        )
        framed = frame(label, message)
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519).verify(
                ed_sig, framed
            )
            mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa65).verify(
                pq_sig, framed, label
            )
        except (InvalidSignature, ValueError) as exc:
            raise FederationSignatureError("hybrid signature did not verify") from exc


class Signer(Protocol):

    @property
    def public(self) -> HybridPublicKey: ...

    def sign(self, label: bytes, message: bytes) -> dict[str, str]: ...


class HybridPrivateKey:

    def __init__(self, ed_key: ed25519.Ed25519PrivateKey, pq_key: Any) -> None:
        self._ed = ed_key
        self._pq = pq_key

    @classmethod
    def generate(cls) -> HybridPrivateKey:
        mldsa = _require_pq()
        return cls(
            ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
        )

    @property
    def public(self) -> HybridPublicKey:
        raw = serialization.Encoding.Raw
        return HybridPublicKey(
            ed25519=self._ed.public_key().public_bytes(
                raw, serialization.PublicFormat.Raw
            ),
            mldsa65=self._pq.public_key().public_bytes(
                raw, serialization.PublicFormat.Raw
            ),
        )

    def sign(self, label: bytes, message: bytes) -> dict[str, str]:
        _require_pq()
        framed = frame(label, message)
        return {
            ED25519: b64e(self._ed.sign(framed)),
            MLDSA65: b64e(self._pq.sign(framed, label)),
        }

    def to_pem(self, passphrase: bytes | None = None) -> bytes:
        algorithm: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(passphrase)
            if passphrase
            else serialization.NoEncryption()
        )
        fmt = serialization.PrivateFormat.PKCS8
        pem = serialization.Encoding.PEM
        return self._ed.private_bytes(pem, fmt, algorithm) + self._pq.private_bytes(
            pem, fmt, algorithm
        )

    @classmethod
    def from_pem(cls, data: bytes, passphrase: bytes | None = None) -> HybridPrivateKey:
        mldsa = _require_pq()
        marker = b"-----END "
        blocks: list[bytes] = []
        rest = data
        while marker in rest:
            end = rest.index(b"-----", rest.index(marker) + len(marker)) + 5
            blocks.append(rest[:end].strip() + b"\n")
            rest = rest[end:]
        ed_key: ed25519.Ed25519PrivateKey | None = None
        pq_key: Any = None
        for block in blocks:
            key = serialization.load_pem_private_key(block, password=passphrase)
            if isinstance(key, ed25519.Ed25519PrivateKey):
                ed_key = key
            elif isinstance(key, mldsa.MLDSA65PrivateKey):
                pq_key = key
        if ed_key is None or pq_key is None:
            raise FederationSignatureError(
                "key file must hold one Ed25519 and one ML-DSA-65 private key"
            )
        return cls(ed_key, pq_key)
