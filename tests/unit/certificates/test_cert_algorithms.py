from __future__ import annotations

from unittest.mock import patch

import pytest

from api.certificates import algorithms as mod


def test_parse_signature_algorithm_canonical_values():
    assert (
        mod.parse_signature_algorithm("classical") is mod.SignatureAlgorithm.CLASSICAL
    )
    assert mod.parse_signature_algorithm("pq") is mod.SignatureAlgorithm.PQ
    assert mod.parse_signature_algorithm("dual") is mod.SignatureAlgorithm.DUAL


def test_parse_signature_algorithm_none_and_empty_default_classical():
    assert mod.parse_signature_algorithm(None) is mod.SignatureAlgorithm.CLASSICAL
    assert mod.parse_signature_algorithm("") is mod.SignatureAlgorithm.CLASSICAL


def test_parse_signature_algorithm_case_insensitive():
    assert (
        mod.parse_signature_algorithm("  Classical  ")
        is mod.SignatureAlgorithm.CLASSICAL
    )
    assert mod.parse_signature_algorithm("PQ") is mod.SignatureAlgorithm.PQ


def test_parse_signature_algorithm_invalid_raises():
    with pytest.raises(ValueError):
        mod.parse_signature_algorithm("rsa-only")


def test_parse_classical_key_algo_canonical_values():
    for raw, expected in (
        ("ec-p256", mod.ClassicalKeyAlgo.EC_P256),
        ("ec-p384", mod.ClassicalKeyAlgo.EC_P384),
        ("rsa-2048", mod.ClassicalKeyAlgo.RSA_2048),
        ("rsa-4096", mod.ClassicalKeyAlgo.RSA_4096),
    ):
        assert mod.parse_classical_key_algo(raw) is expected


def test_parse_classical_key_algo_invalid_raises():
    with pytest.raises(ValueError):
        mod.parse_classical_key_algo("ed25519")


def test_parse_classical_key_algo_none_uses_config_default():
    with patch("api.certificates.algorithms.get_config") as gc:
        gc.return_value.security.SERVER_KEY_ALGO = "EC-P384"
        assert mod.parse_classical_key_algo(None) is mod.ClassicalKeyAlgo.EC_P384


def test_parse_classical_key_algo_unknown_config_falls_back_to_ec_p384():
    with patch("api.certificates.algorithms.get_config") as gc:
        gc.return_value.security.SERVER_KEY_ALGO = "totally-bogus"
        assert mod.parse_classical_key_algo(None) is mod.ClassicalKeyAlgo.EC_P384


def test_pq_supported_returns_false_when_ca_pq_disabled():
    with patch("api.certificates.algorithms.get_config") as gc:
        gc.return_value.security.CA_PQ_ENABLED = False
        assert mod.pq_supported() is False
        assert mod.pq_supported_reason() == "ca_pq_disabled"


def test_pq_supported_returns_false_when_openssl_cli_lacks_mldsa65():
    with patch("api.certificates.algorithms.get_config") as gc, patch(
        "api.certificates.openssl_cli.is_openssl_cli_pqc_available",
        return_value=False,
    ):
        gc.return_value.security.CA_PQ_ENABLED = True
        gc.return_value.security.CA_PQ_INTERMEDIATE_CERT_PATH = "/tmp/intermediate.crt"
        assert mod.pq_supported() is False
        assert mod.pq_supported_reason() == "openssl_cli_lacks_mldsa65"


def test_pq_supported_returns_false_when_pq_intermediate_missing(tmp_path):
    missing_path = tmp_path / "does_not_exist.crt"
    with patch("api.certificates.algorithms.get_config") as gc, patch(
        "api.certificates.openssl_cli.is_openssl_cli_pqc_available",
        return_value=True,
    ):
        gc.return_value.security.CA_PQ_ENABLED = True
        gc.return_value.security.CA_PQ_INTERMEDIATE_CERT_PATH = str(missing_path)
        assert mod.pq_supported() is False
        assert mod.pq_supported_reason() == "pq_intermediate_not_provisioned"


def test_pq_supported_returns_true_when_all_signals_green(tmp_path):
    pq_cert = tmp_path / "intermediate.crt"
    pq_cert.write_text("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
    with patch("api.certificates.algorithms.get_config") as gc, patch(
        "api.certificates.openssl_cli.is_openssl_cli_pqc_available",
        return_value=True,
    ):
        gc.return_value.security.CA_PQ_ENABLED = True
        gc.return_value.security.CA_PQ_INTERMEDIATE_CERT_PATH = str(pq_cert)
        assert mod.pq_supported() is True
        assert mod.pq_supported_reason() is None


def test_default_classical_key_algo_reads_config():
    with patch("api.certificates.algorithms.get_config") as gc:
        gc.return_value.security.SERVER_KEY_ALGO = "rsa-2048"
        assert mod.default_classical_key_algo() is mod.ClassicalKeyAlgo.RSA_2048
