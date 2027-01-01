from __future__ import annotations

from pathlib import Path

import pytest

from api.infrastructure.crypto.mlkem import (
    ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_SHARED_SECRET_LEN,
    MLKem768Keypair,
    decapsulate,
    encapsulate,
    generate_keypair,
    is_mlkem_available,
    public_from_private_file,
)

pytestmark = pytest.mark.skipif(
    not is_mlkem_available(),
    reason="OpenSSL CLI lacks ML-KEM-768 (need openssl@edge-main >= 3.5)",
)


_TEST_PASSPHRASE = b"sweep-m-mlkem-test-passphrase-aaaaaaaa"


@pytest.mark.asyncio
async def test_generate_keypair_writes_encrypted_private_and_returns_public(
    tmp_path: Path,
) -> None:
    priv = tmp_path / "kem.key"
    kp = await generate_keypair(private_path=priv, passphrase=_TEST_PASSPHRASE)

    assert priv.exists()
    assert priv.stat().st_size > 0
    assert isinstance(kp, MLKem768Keypair)
    assert kp.private_path == priv
    assert b"BEGIN PUBLIC KEY" in kp.public_bytes
    assert b"END PUBLIC KEY" in kp.public_bytes


@pytest.mark.asyncio
async def test_keypair_dataclass_rejects_non_pem_public(tmp_path: Path) -> None:
    priv = tmp_path / "kem.key"
    priv.write_bytes(b"placeholder")
    with pytest.raises(ValueError, match="BEGIN PUBLIC KEY"):
        MLKem768Keypair(private_path=priv, public_bytes=b"\x00\x01\x02")


@pytest.mark.asyncio
async def test_public_from_private_file_matches_generate(tmp_path: Path) -> None:
    priv = tmp_path / "kem.key"
    kp = await generate_keypair(private_path=priv, passphrase=_TEST_PASSPHRASE)
    re_extracted = await public_from_private_file(
        private_path=priv, passphrase=_TEST_PASSPHRASE
    )
    assert re_extracted == kp.public_bytes


@pytest.mark.asyncio
async def test_encap_decap_round_trip(tmp_path: Path) -> None:
    priv = tmp_path / "kem.key"
    kp = await generate_keypair(private_path=priv, passphrase=_TEST_PASSPHRASE)

    ciphertext, ss_encap = await encapsulate(kp.public_bytes)
    assert len(ciphertext) == ML_KEM_768_CIPHERTEXT_LEN
    assert len(ss_encap) == ML_KEM_768_SHARED_SECRET_LEN

    ss_decap = await decapsulate(
        keypair=kp, ciphertext=ciphertext, passphrase=_TEST_PASSPHRASE
    )
    assert ss_decap == ss_encap


@pytest.mark.asyncio
async def test_encap_produces_different_ciphertext_per_call(tmp_path: Path) -> None:
    priv = tmp_path / "kem.key"
    kp = await generate_keypair(private_path=priv, passphrase=_TEST_PASSPHRASE)
    ct1, _ss1 = await encapsulate(kp.public_bytes)
    ct2, _ss2 = await encapsulate(kp.public_bytes)
    assert ct1 != ct2


@pytest.mark.asyncio
async def test_decap_of_corrupt_ciphertext_implicit_rejection(tmp_path: Path) -> None:
    priv = tmp_path / "kem.key"
    kp = await generate_keypair(private_path=priv, passphrase=_TEST_PASSPHRASE)
    valid_ct, valid_ss = await encapsulate(kp.public_bytes)

    corrupt = bytearray(valid_ct)
    corrupt[500] ^= 0xFF
    corrupt = bytes(corrupt)

    bogus_ss = await decapsulate(
        keypair=kp, ciphertext=corrupt, passphrase=_TEST_PASSPHRASE
    )
    assert len(bogus_ss) == ML_KEM_768_SHARED_SECRET_LEN
    assert bogus_ss != valid_ss


@pytest.mark.asyncio
async def test_decap_rejects_wrong_length_ciphertext(tmp_path: Path) -> None:
    priv = tmp_path / "kem.key"
    kp = await generate_keypair(private_path=priv, passphrase=_TEST_PASSPHRASE)
    with pytest.raises(ValueError, match="ML-KEM-768 ciphertext must be"):
        await decapsulate(
            keypair=kp, ciphertext=b"\x00" * 1000, passphrase=_TEST_PASSPHRASE
        )


@pytest.mark.asyncio
async def test_encap_rejects_non_pem_public_key() -> None:
    with pytest.raises(ValueError, match="BEGIN PUBLIC KEY"):
        await encapsulate(b"this is not a PEM SubjectPublicKeyInfo")


@pytest.mark.asyncio
async def test_two_independent_keypairs_yield_different_shared_secrets(
    tmp_path: Path,
) -> None:
    priv_alice = tmp_path / "alice.key"
    priv_bob = tmp_path / "bob.key"
    alice = await generate_keypair(private_path=priv_alice, passphrase=_TEST_PASSPHRASE)
    bob = await generate_keypair(private_path=priv_bob, passphrase=_TEST_PASSPHRASE)

    ct, ss_for_alice = await encapsulate(alice.public_bytes)
    ss_at_bob = await decapsulate(
        keypair=bob, ciphertext=ct, passphrase=_TEST_PASSPHRASE
    )
    assert ss_at_bob != ss_for_alice
