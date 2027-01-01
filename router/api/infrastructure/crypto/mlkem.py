from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from api.certificates.openssl_cli import (
    ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_SHARED_SECRET_LEN,
    decap_mlkem768,
    encap_mlkem768,
    export_mlkem768_public,
    genpkey_mlkem768,
    is_openssl_cli_mlkem_available,
    migrate_pq_key_passphrase_async,
)

__all__ = [
    "ML_KEM_768_CIPHERTEXT_LEN",
    "ML_KEM_768_SHARED_SECRET_LEN",
    "MLKem768Keypair",
    "decapsulate",
    "encapsulate",
    "generate_keypair",
    "is_mlkem_available",
    "public_from_private_file",
]


@dataclass(frozen=True, slots=True)
class MLKem768Keypair:

    private_path: Path
    public_bytes: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.private_path, Path):
            raise TypeError(
                f"private_path must be Path, got {type(self.private_path).__name__}"
            )
        if not self.public_bytes:
            raise ValueError("public_bytes must be non-empty PEM data")
        if b"BEGIN PUBLIC KEY" not in self.public_bytes:
            raise ValueError(
                "public_bytes must be PEM-encoded SubjectPublicKeyInfo "
                "(BEGIN PUBLIC KEY marker not found)"
            )


def is_mlkem_available() -> bool:
    return is_openssl_cli_mlkem_available()


async def generate_keypair(
    *,
    private_path: Path,
    passphrase: bytes,
) -> MLKem768Keypair:
    await genpkey_mlkem768(private_path, passphrase)
    public_bytes = await export_mlkem768_public(
        priv_path=private_path,
        passphrase=passphrase,
    )
    return MLKem768Keypair(private_path=private_path, public_bytes=public_bytes)


async def public_from_private_file(
    *,
    private_path: Path,
    passphrase: bytes,
) -> bytes:
    await migrate_pq_key_passphrase_async(private_path, passphrase)
    return await export_mlkem768_public(
        priv_path=private_path,
        passphrase=passphrase,
    )


async def encapsulate(peer_public_pem: bytes) -> tuple[bytes, bytes]:
    if not peer_public_pem or b"BEGIN PUBLIC KEY" not in peer_public_pem:
        raise ValueError(
            "peer_public_pem must be a PEM-encoded SubjectPublicKeyInfo block "
            "(BEGIN PUBLIC KEY marker not found)"
        )
    return await encap_mlkem768(peer_public_pem)


async def decapsulate(
    *,
    keypair: MLKem768Keypair,
    ciphertext: bytes,
    passphrase: bytes,
) -> bytes:
    if len(ciphertext) != ML_KEM_768_CIPHERTEXT_LEN:
        raise ValueError(
            f"ML-KEM-768 ciphertext must be {ML_KEM_768_CIPHERTEXT_LEN} bytes, "
            f"got {len(ciphertext)}"
        )
    return await decap_mlkem768(
        priv_path=keypair.private_path,
        ciphertext=ciphertext,
        passphrase=passphrase,
    )
