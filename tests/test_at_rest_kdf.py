import base64
import secrets
import time
import types

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from api.infrastructure.security import crypto_utils as cu

_KEY = "Tk9Qw3zR7pL2vX8mN" + "b4Hj6Yc1Ds5Ft0Gu2Iv"


@pytest.fixture(autouse=True)
def _crypto_config():
    previous = cu._config
    cu.set_config(
        types.SimpleNamespace(
            security=types.SimpleNamespace(ENCRYPT_REDIS_DATA=True, ENCRYPTION_KEY=_KEY)
        )
    )
    yield
    cu._config = previous


def _v1_envelope(plaintext: bytes, key: str = _KEY) -> str:
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    encryptor = Cipher(
        algorithms.AES(cu.CryptoUtils._derive_encryption_key(key, salt)),
        modes.GCM(iv),
    ).encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return base64.b64encode(salt + iv + encryptor.tag + ciphertext).decode()


class TestV2RoundTrip:
    def test_encrypt_decrypt_round_trip(self):
        assert cu.CryptoUtils.decrypt_data(cu.CryptoUtils.encrypt_data('{"a":1}')) == (
            '{"a":1}'
        )

    def test_envelope_layout_is_unchanged(self):
        raw = base64.b64decode(cu.CryptoUtils.encrypt_data("x"))
        assert len(raw) == cu.MIN_SALT_DATA_LEN + 1

    def test_salt_stays_random_per_value(self):
        salts = {
            base64.b64decode(cu.CryptoUtils.encrypt_data("x"))[:16] for _ in range(8)
        }
        assert len(salts) == 8

    def test_pre_derived_bytes_key_path_still_works(self):
        key_bytes = secrets.token_bytes(32)
        blob = cu.CryptoUtils.encrypt_data("bytes-key", key_bytes)
        assert cu.CryptoUtils.decrypt_data(blob, key_bytes) == "bytes-key"


class TestV1Compatibility:
    def test_legacy_pbkdf2_envelope_still_decrypts(self):
        assert cu.CryptoUtils.decrypt_data(_v1_envelope(b'{"legacy":true}')) == (
            '{"legacy":true}'
        )

    def test_legacy_read_is_reported_once(self, caplog):
        cu._LEGACY_KDF_ENVELOPE_LOGGED = False
        with caplog.at_level("WARNING"):
            cu.CryptoUtils.decrypt_data(_v1_envelope(b"a"))
            cu.CryptoUtils.decrypt_data(_v1_envelope(b"b"))
        assert sum("legacy_kdf_envelope" in r.message for r in caplog.records) == 1

    def test_undecryptable_value_falls_through_to_plaintext_fallback(self):
        junk = base64.b64encode(secrets.token_bytes(80)).decode()
        assert cu.CryptoUtils.decrypt_data(junk) == junk


class TestDerivationCost:

    def test_v2_derivation_is_sub_millisecond(self):
        salt = secrets.token_bytes(16)
        cu._derive_at_rest_key(_KEY, salt)
        started = time.perf_counter()
        for _ in range(50):
            cu._derive_at_rest_key(_KEY, salt)
        per_call_ms = (time.perf_counter() - started) / 50 * 1000
        assert per_call_ms < 1.0, f"v2 derivation regressed to {per_call_ms:.3f} ms"

    def test_v2_is_far_cheaper_than_v1(self):
        salt = secrets.token_bytes(16)
        started = time.perf_counter()
        cu.CryptoUtils._derive_encryption_key(_KEY, salt)
        v1_ms = (time.perf_counter() - started) * 1000

        cu._derive_at_rest_key(_KEY, salt)
        started = time.perf_counter()
        for _ in range(50):
            cu._derive_at_rest_key(_KEY, salt)
        v2_ms = (time.perf_counter() - started) / 50 * 1000

        assert v2_ms * 100 < v1_ms, f"v1={v1_ms:.3f} ms vs v2={v2_ms:.3f} ms"


class TestLegacySignalling:

    def test_meta_out_flags_a_v1_envelope(self):
        meta: dict = {}
        cu.CryptoUtils.decrypt_data(_v1_envelope(b'{"x":1}'), meta_out=meta)
        assert meta.get("legacy_kdf") is True

    def test_meta_out_is_untouched_for_a_v2_envelope(self):
        meta: dict = {}
        cu.CryptoUtils.decrypt_data(
            cu.CryptoUtils.encrypt_data('{"x":1}'), meta_out=meta
        )
        assert "legacy_kdf" not in meta

    def test_meta_out_is_optional(self):
        assert cu.CryptoUtils.decrypt_data(_v1_envelope(b"plain")) == "plain"

    def test_mutation_survives_a_worker_thread(self):
        import asyncio

        meta: dict = {}
        blob = _v1_envelope(b'{"big":"' + b"x" * 1024 + b'"}')

        async def _run():
            return await asyncio.to_thread(
                lambda: cu.CryptoUtils.decrypt_data(blob, meta_out=meta)
            )

        asyncio.run(_run())
        assert meta.get("legacy_kdf") is True
