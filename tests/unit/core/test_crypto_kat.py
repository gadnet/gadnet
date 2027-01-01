from __future__ import annotations

import base64
import hashlib
import time

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from api.infrastructure.security import hkdf
from api.infrastructure.security.hkdf import HkdfInfo

_RFC5869 = [
    (
        "0b" * 22,
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        42,
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    ),
    (
        "".join(f"{i:02x}" for i in range(0x50)),
        "".join(f"{i:02x}" for i in range(0x60, 0xB0)),
        "".join(f"{i:02x}" for i in range(0xB0, 0x100)),
        82,
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87",
    ),
    (
        "0b" * 22,
        "",
        "",
        42,
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    ),
]


class _RawInfo:

    def __init__(self, raw: bytes):
        self.raw = raw


@pytest.fixture
def raw_info(monkeypatch):
    real = hkdf._validate_info

    def _validate(info):
        if isinstance(info, _RawInfo):
            return info.raw
        return real(info)

    monkeypatch.setattr(hkdf, "_validate_info", _validate)
    return _RawInfo


@pytest.mark.parametrize("ikm,salt,info,length,prk,okm", _RFC5869)
def test_hkdf_sha256_matches_rfc5869_vectors(
    raw_info, ikm, salt, info, length, prk, okm
):
    ikm_b, salt_b, info_b = bytes.fromhex(ikm), bytes.fromhex(salt), bytes.fromhex(info)
    assert hkdf.derive_extract_only(ikm_b, salt_b).hex() == prk
    assert (
        hkdf.derive_expand_only(bytes.fromhex(prk), raw_info(info_b), length).hex()
        == okm
    )
    assert (
        hkdf.derive(
            ikm_b, info=raw_info(info_b), length=length, salt=salt_b or None
        ).hex()
        == okm
    )


def test_hkdf_registry_rejects_inline_labels():
    with pytest.raises(TypeError):
        hkdf.derive(b"\x0b" * 22, info="gadnet/rogue/v1")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        hkdf.derive(b"\x0b" * 22, info=b"gadnet/rogue/v1")  # type: ignore[arg-type]


def test_hkdf_at_rest_label_derives_a_distinct_key_per_salt():
    k1 = hkdf.derive(b"k" * 32, info=HkdfInfo.AT_REST_REDIS, salt=b"a" * 16)
    k2 = hkdf.derive(b"k" * 32, info=HkdfInfo.AT_REST_REDIS, salt=b"b" * 16)
    assert k1 != k2 and len(k1) == 32


def test_argon2id_matches_rfc9106_test_vector():
    from _argon2_cffi_bindings import ffi, lib

    out = ffi.new("uint8_t[]", 32)
    pwd = ffi.new("uint8_t[]", bytes([0x01]) * 32)
    salt = ffi.new("uint8_t[]", bytes([0x02]) * 16)
    secret = ffi.new("uint8_t[]", bytes([0x03]) * 8)
    ad = ffi.new("uint8_t[]", bytes([0x04]) * 12)
    ctx = ffi.new("argon2_context *")
    ctx.out, ctx.outlen = out, 32
    ctx.pwd, ctx.pwdlen = pwd, 32
    ctx.salt, ctx.saltlen = salt, 16
    ctx.secret, ctx.secretlen = secret, 8
    ctx.ad, ctx.adlen = ad, 12
    ctx.t_cost, ctx.m_cost, ctx.lanes, ctx.threads = 3, 32, 4, 4
    ctx.version = 0x13
    ctx.allocate_cbk = ctx.free_cbk = ffi.NULL
    ctx.flags = 0

    assert lib.argon2_ctx(ctx, lib.Argon2_id) == 0
    assert (
        bytes(ffi.buffer(out, 32)).hex()
        == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    )


def test_production_argon2_parameters_meet_rfc9106_and_owasp_floors():
    from api.infrastructure.security.crypto_utils import CryptoUtils

    phc = CryptoUtils.hash_password("correct horse battery staple")
    assert phc.startswith("$argon2id$v=19$")
    params = dict(kv.split("=") for kv in phc.split("$")[3].split(","))
    assert int(params["m"]) >= 65536
    assert int(params["t"]) >= 3
    assert int(params["p"]) >= 1
    assert CryptoUtils.verify_password("correct horse battery staple", phc)
    assert not CryptoUtils.verify_password("Correct horse battery staple", phc)


def test_aes_gcm_library_rejects_flipped_tag_and_ciphertext():
    key, nonce, aad = b"\x11" * 32, b"\x22" * 12, b"ctx"
    ct = AESGCM(key).encrypt(nonce, b"plaintext", aad)
    for idx in (0, len(ct) - 1):
        bad = bytearray(ct)
        bad[idx] ^= 0x01
        with pytest.raises(InvalidTag):
            AESGCM(key).decrypt(nonce, bytes(bad), aad)
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(nonce, ct, b"other-ctx")


def test_crypto_utils_bytes_key_envelope_refuses_tampering():
    from api.core.exceptions import SecurityError
    from api.infrastructure.security.crypto_utils import CryptoUtils

    key = hashlib.sha256(b"unit-test-key").digest()
    envelope = CryptoUtils.encrypt_data("secret-value", key)
    assert CryptoUtils.decrypt_data(envelope, key) == "secret-value"

    raw = bytearray(base64.b64decode(envelope))
    for idx in (0, 12, len(raw) - 1):
        bad = bytearray(raw)
        bad[idx] ^= 0x01
        with pytest.raises(SecurityError):
            CryptoUtils.decrypt_data(base64.b64encode(bytes(bad)).decode(), key)
    with pytest.raises(SecurityError):
        CryptoUtils.decrypt_data(envelope, hashlib.sha256(b"other-key").digest())


def _decode_like_gadnet(
    token: str, secret: str, *, aud="gadnet-api", iss="gadnet-router"
):
    import jwt

    return jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience=aud,
        issuer=iss,
        options={"require": ["exp", "iat", "aud", "iss"]},
    )


def _claims(**over):
    now = int(time.time())
    base = {
        "sub": "alice",
        "exp": now + 60,
        "iat": now,
        "aud": "gadnet-api",
        "iss": "gadnet-router",
    }
    base.update(over)
    return base


def test_jwt_valid_token_decodes():
    import jwt

    tok = jwt.encode(_claims(), "s" * 32, algorithm="HS256")
    assert _decode_like_gadnet(tok, "s" * 32)["sub"] == "alice"


def test_jwt_alg_none_is_rejected():
    import jwt

    header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=")
    body = base64.urlsafe_b64encode(jwt.api_jws.json.dumps(_claims()).encode()).rstrip(
        b"="
    )
    unsigned = header + b"." + body + b"."
    with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
        _decode_like_gadnet(unsigned.decode(), "s" * 32)


@pytest.mark.parametrize(
    "over,exc",
    [
        ({"exp": int(time.time()) - 10}, "ExpiredSignatureError"),
        ({"aud": "other-api"}, "InvalidAudienceError"),
        ({"iss": "other-router"}, "InvalidIssuerError"),
    ],
)
def test_jwt_claim_violations_are_rejected(over, exc):
    import jwt

    tok = jwt.encode(_claims(**over), "s" * 32, algorithm="HS256")
    with pytest.raises(getattr(jwt.exceptions, exc)):
        _decode_like_gadnet(tok, "s" * 32)


def test_jwt_missing_required_claim_and_wrong_key_are_rejected():
    import jwt

    claims = _claims()
    del claims["iat"]
    tok = jwt.encode(claims, "s" * 32, algorithm="HS256")
    with pytest.raises(jwt.exceptions.MissingRequiredClaimError):
        _decode_like_gadnet(tok, "s" * 32)

    tok = jwt.encode(_claims(), "s" * 32, algorithm="HS256")
    with pytest.raises(jwt.exceptions.InvalidSignatureError):
        _decode_like_gadnet(tok, "t" * 32)
