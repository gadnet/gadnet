from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from api.core.config import get_config
from api.infrastructure.security import hkdf
from api.infrastructure.security.crypto_utils import CryptoUtils
from api.infrastructure.security.hkdf import HkdfInfo

PURPOSES = (
    HkdfInfo.CSRF_STATELESS_SIGNING,
    HkdfInfo.REQUEST_INTEGRITY_SIGNING,
    HkdfInfo.DSAR_EXPORT_INTEGRITY,
    HkdfInfo.DSAR_PSEUDONYM,
)


def test_purpose_keys_are_distinct_deterministic_and_not_the_secret():
    secret = get_config().security.JWT_SECRET_KEY
    keys = {p: CryptoUtils.derive_purpose_key(p) for p in PURPOSES}

    assert len(set(keys.values())) == len(PURPOSES)
    for p, k in keys.items():
        assert len(k) == 32
        assert k != secret.encode()
        assert k != hashlib.sha256(secret.encode()).digest()
        assert CryptoUtils.derive_purpose_key(p) == k
        assert hkdf.derive_purpose_key(secret, p) == k


def test_purpose_key_refuses_empty_secret():
    with pytest.raises(ValueError):
        hkdf.derive_purpose_key("", HkdfInfo.CSRF_STATELESS_SIGNING)


def test_csrf_token_is_not_signed_with_the_raw_jwt_secret():
    import base64

    secret = get_config().security.JWT_SECRET_KEY
    token = CryptoUtils.generate_csrf_token("alice")
    assert CryptoUtils.verify_csrf_token(token, "alice")

    decoded = base64.urlsafe_b64decode(token.encode()).decode()
    ts, user, rnd, sig = decoded.split(":")
    forged_sig = hmac.new(
        secret.encode(), f"{ts}:{user}:{rnd}".encode(), hashlib.sha256
    ).hexdigest()
    assert forged_sig != sig
    forged = base64.urlsafe_b64encode(f"{ts}:{user}:{rnd}:{forged_sig}".encode())
    assert not CryptoUtils.verify_csrf_token(forged.decode(), "alice")


def test_request_signature_uses_the_request_integrity_subkey():
    from api.infrastructure.validation.validation_utils import ValidationUtils

    payload = {"b": 2, "a": [1, 2]}
    sig = ValidationUtils.create_request_signature(payload)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    expected = hmac.new(
        CryptoUtils.derive_purpose_key(HkdfInfo.REQUEST_INTEGRITY_SIGNING),
        canonical.encode(),
        hashlib.sha256,
    ).hexdigest()
    assert sig == expected
    raw = hmac.new(
        get_config().security.JWT_SECRET_KEY.encode(),
        canonical.encode(),
        hashlib.sha256,
    ).hexdigest()
    assert sig != raw
