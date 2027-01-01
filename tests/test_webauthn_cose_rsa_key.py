#!/usr/bin/env python3

from __future__ import annotations

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from api.auth.webauthn.crypto import convert_cose_to_der
from api.core.exceptions import WebAuthnError

pytestmark = pytest.mark.asyncio

COSE_KTY = 1
COSE_ALG = 3
COSE_RS256 = -257
COSE_ES256 = -7


def _rsa_cose_key(key_size: int = 2048, alg: int = COSE_RS256) -> dict:
    numbers = (
        rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        .public_key()
        .public_numbers()
    )
    n = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    return {COSE_KTY: 3, COSE_ALG: alg, -1: n, -2: e}


async def test_rs256_key_converts_to_der() -> None:
    cose = _rsa_cose_key()
    der_b64, alg = await convert_cose_to_der(cose)

    assert alg == COSE_RS256
    loaded = serialization.load_der_public_key(base64.b64decode(der_b64))
    assert isinstance(loaded, rsa.RSAPublicKey)


async def test_rs256_der_round_trips_the_exact_key() -> None:
    cose = _rsa_cose_key()
    der_b64, _ = await convert_cose_to_der(cose)

    loaded = serialization.load_der_public_key(base64.b64decode(der_b64))
    assert loaded.public_numbers().n == int.from_bytes(cose[-1], "big")
    assert loaded.public_numbers().e == int.from_bytes(cose[-2], "big")


@pytest.mark.parametrize("padded", [False, True])
async def test_rsa_modulus_below_2048_bits_is_refused(padded: bool) -> None:
    cose = _rsa_cose_key(key_size=1024)
    if padded:
        cose[-1] = cose[-1].rjust(256, bytes(1))
    with pytest.raises(WebAuthnError) as excinfo:
        await convert_cose_to_der(cose)
    assert "too small" in str(excinfo.value)


async def test_rsa_missing_modulus_is_refused() -> None:
    cose = _rsa_cose_key()
    del cose[-1]
    with pytest.raises(WebAuthnError) as excinfo:
        await convert_cose_to_der(cose)
    assert "modulus" in str(excinfo.value).lower()


async def test_rsa_missing_exponent_is_refused() -> None:
    cose = _rsa_cose_key()
    del cose[-2]
    with pytest.raises(WebAuthnError):
        await convert_cose_to_der(cose)


async def test_es256_still_converts() -> None:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    cose = {
        COSE_KTY: 2,
        COSE_ALG: COSE_ES256,
        -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }
    der_b64, alg = await convert_cose_to_der(cose)

    assert alg == COSE_ES256
    loaded = serialization.load_der_public_key(base64.b64decode(der_b64))
    assert isinstance(loaded, ec.EllipticCurvePublicKey)


async def test_genuinely_unknown_key_type_still_refused() -> None:
    with pytest.raises(WebAuthnError) as excinfo:
        await convert_cose_to_der({COSE_KTY: 5, COSE_ALG: COSE_ES256})
    assert "key type" in str(excinfo.value).lower()
