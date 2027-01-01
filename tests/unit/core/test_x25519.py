from __future__ import annotations

import pytest

from api.infrastructure.crypto.x25519 import (
    derive_session_key_from_dh,
    diffie_hellman,
    generate_keypair,
    public_from_private,
)
from api.infrastructure.security.hkdf import HkdfInfo


def test_generate_keypair_returns_32_byte_keys() -> None:
    keypair = generate_keypair()
    assert len(keypair.private_bytes) == 32
    assert len(keypair.public_bytes) == 32


def test_public_from_private_matches_generate() -> None:
    keypair = generate_keypair()
    assert public_from_private(keypair.private_bytes) == keypair.public_bytes


def test_diffie_hellman_symmetric() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    secret_a = diffie_hellman(alice.private_bytes, bob.public_bytes)
    secret_b = diffie_hellman(bob.private_bytes, alice.public_bytes)
    assert secret_a == secret_b
    assert len(secret_a) == 32


def test_rfc_7748_golden_vector() -> None:
    alice_priv = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    )
    bob_pub = bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    )
    expected_secret = bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    )
    assert diffie_hellman(alice_priv, bob_pub) == expected_secret


def test_invalid_private_key_length_raises() -> None:
    with pytest.raises(ValueError, match="X25519 private key must be 32 bytes"):
        diffie_hellman(b"\x00" * 16, b"\x00" * 32)


def test_invalid_peer_public_length_raises() -> None:
    with pytest.raises(ValueError, match="X25519 peer public key must be 32 bytes"):
        diffie_hellman(b"\x00" * 32, b"\x00" * 31)


def test_derive_session_key_refuses_raw_bytes_info() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    shared = diffie_hellman(alice.private_bytes, bob.public_bytes)
    with pytest.raises(TypeError, match="HKDF `info` must be an `HkdfInfo`"):
        derive_session_key_from_dh(shared_secret=shared, info=b"raw-literal")  # type: ignore[arg-type]


def test_derive_session_key_succeeds_with_enum_info() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    shared = diffie_hellman(alice.private_bytes, bob.public_bytes)
    sub_key = derive_session_key_from_dh(
        shared_secret=shared, info=HkdfInfo.X3DH_DH1, length=32
    )
    assert len(sub_key) == 32


def test_derive_session_key_different_info_different_output() -> None:
    alice = generate_keypair()
    bob = generate_keypair()
    shared = diffie_hellman(alice.private_bytes, bob.public_bytes)
    k1 = derive_session_key_from_dh(shared_secret=shared, info=HkdfInfo.X3DH_DH1)
    k2 = derive_session_key_from_dh(shared_secret=shared, info=HkdfInfo.X3DH_DH2)
    assert k1 != k2
