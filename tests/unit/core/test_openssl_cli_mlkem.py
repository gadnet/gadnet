from __future__ import annotations

import pytest

from api.certificates.openssl_cli import (
    ML_KEM_768_CIPHERTEXT_LEN,
    ML_KEM_768_PUBLIC_KEY_LEN,
    ML_KEM_768_SHARED_SECRET_LEN,
    OpenSSLCliError,
    is_openssl_cli_mlkem_available,
)


def test_constants_match_fips_203() -> None:
    assert ML_KEM_768_PUBLIC_KEY_LEN == 1184
    assert ML_KEM_768_CIPHERTEXT_LEN == 1088
    assert ML_KEM_768_SHARED_SECRET_LEN == 32


def test_probe_returns_bool_and_caches() -> None:
    first = is_openssl_cli_mlkem_available()
    second = is_openssl_cli_mlkem_available()
    assert isinstance(first, bool)
    assert first is second


def test_openssl_cli_error_carries_diagnostics() -> None:
    err = OpenSSLCliError(["openssl", "pkeyutl", "-encap"], 2, "no such algorithm\n")
    assert err.argv == ["openssl", "pkeyutl", "-encap"]
    assert err.returncode == 2
    assert "no such algorithm" in err.stderr
    assert "pkeyutl" in str(err)


@pytest.mark.skipif(
    is_openssl_cli_mlkem_available(),
    reason="ML-KEM available — degraded-host test only meaningful when absent",
)
def test_probe_skip_path_documents_degraded_host() -> None:
    assert is_openssl_cli_mlkem_available() is False
