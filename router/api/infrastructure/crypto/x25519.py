from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from api.infrastructure.security.hkdf import HkdfInfo, derive

_X25519_KEY_SIZE = 32


@dataclass(frozen=True, slots=True)
class X25519Keypair:

    private_bytes: bytes
    public_bytes: bytes

    def __post_init__(self) -> None:
        if len(self.private_bytes) != _X25519_KEY_SIZE:
            raise ValueError(
                f"X25519 private key must be {_X25519_KEY_SIZE} bytes; got "
                f"{len(self.private_bytes)}"
            )
        if len(self.public_bytes) != _X25519_KEY_SIZE:
            raise ValueError(
                f"X25519 public key must be {_X25519_KEY_SIZE} bytes; got "
                f"{len(self.public_bytes)}"
            )


def generate_keypair() -> X25519Keypair:
    private = X25519PrivateKey.generate()
    private_bytes = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return X25519Keypair(private_bytes=private_bytes, public_bytes=public_bytes)


def public_from_private(private_bytes: bytes) -> bytes:
    if len(private_bytes) != _X25519_KEY_SIZE:
        raise ValueError(
            f"X25519 private key must be {_X25519_KEY_SIZE} bytes; got "
            f"{len(private_bytes)}"
        )
    private = X25519PrivateKey.from_private_bytes(private_bytes)
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def diffie_hellman(my_private: bytes, peer_public: bytes) -> bytes:
    if len(my_private) != _X25519_KEY_SIZE:
        raise ValueError(
            f"X25519 private key must be {_X25519_KEY_SIZE} bytes; got "
            f"{len(my_private)}"
        )
    if len(peer_public) != _X25519_KEY_SIZE:
        raise ValueError(
            f"X25519 peer public key must be {_X25519_KEY_SIZE} bytes; got "
            f"{len(peer_public)}"
        )
    private = X25519PrivateKey.from_private_bytes(my_private)
    public = X25519PublicKey.from_public_bytes(peer_public)
    return private.exchange(public)


def derive_session_key_from_dh(
    *,
    shared_secret: bytes,
    info: HkdfInfo,
    salt: bytes | None = None,
    length: int = 32,
) -> bytes:
    return derive(shared_secret, info=info, length=length, salt=salt)


__all__ = [
    "X25519Keypair",
    "generate_keypair",
    "public_from_private",
    "diffie_hellman",
    "derive_session_key_from_dh",
]
