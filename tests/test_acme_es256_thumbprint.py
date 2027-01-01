#!/usr/bin/env python3

import hashlib
import json

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from api.certificates.acme_client import ACMEChallengeType, ACMEClient


def _client():
    return ACMEClient.__new__(ACMEClient)


def _thumbprint(client, private_key):
    jwk = client._account_jwk(private_key)
    return hashlib.sha256(
        json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()
    ).digest()


def test_es256_account_key_thumbprint_does_not_raise():
    client = _client()
    ec_key = ec.generate_private_key(ec.SECP256R1())
    tp = _thumbprint(client, ec_key)
    assert isinstance(tp, bytes) and len(tp) == 32

    jwk = client._account_jwk(ec_key)
    assert jwk["kty"] == "EC"
    assert set(jwk) == {"crv", "kty", "x", "y"}


def test_rsa_account_key_still_supported():
    client = _client()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = client._account_jwk(rsa_key)
    assert jwk["kty"] == "RSA"
    assert set(jwk) == {"e", "kty", "n"}
    tp = _thumbprint(client, rsa_key)
    assert len(tp) == 32


def test_dns01_enum_member_removed():
    assert hasattr(ACMEChallengeType, "HTTP_01")
    assert not hasattr(ACMEChallengeType, "DNS_01")
