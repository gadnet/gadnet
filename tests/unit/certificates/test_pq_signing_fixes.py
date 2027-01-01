from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

def _ca_manager():
    from api.certificates.internal_ca import InternalCAManager

    return InternalCAManager


def test_validate_subscriber_key_strength_accepts_rsa_2048():
    cls = _ca_manager()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert cls._validate_subscriber_key_strength(key.public_key()) is None


def test_validate_subscriber_key_strength_rejects_rsa_1024():
    cls = _ca_manager()
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    errors = cls._validate_subscriber_key_strength(key.public_key())
    assert errors is not None
    assert any("RSA-1024" in e for e in errors)


def test_validate_subscriber_key_strength_accepts_ec_p256():
    cls = _ca_manager()
    key = ec.generate_private_key(ec.SECP256R1())
    assert cls._validate_subscriber_key_strength(key.public_key()) is None


def test_validate_subscriber_key_strength_rejects_ec_p192():
    cls = _ca_manager()
    key = ec.generate_private_key(ec.SECP192R1())
    errors = cls._validate_subscriber_key_strength(key.public_key())
    assert errors is not None
    assert any("EC-192" in e for e in errors)


def test_validate_subscriber_key_strength_rejects_unknown_type():
    cls = _ca_manager()
    errors = cls._validate_subscriber_key_strength(object())
    assert errors is not None
    assert any("Unsupported public key type" in e for e in errors)


def test_pq_intermediate_ext_conf_without_urls_is_minimal():
    cls = _ca_manager()
    block = cls._pq_intermediate_ext_conf()
    assert "basicConstraints = critical, CA:TRUE, pathlen:0" in block
    assert "keyUsage = critical, keyCertSign, cRLSign" in block
    assert "crlDistributionPoints" not in block
    assert "authorityInfoAccess" not in block


def test_pq_intermediate_ext_conf_with_urls_embeds_cdp_and_aia():
    cls = _ca_manager()
    block = cls._pq_intermediate_ext_conf(
        crl_url="http://gadnet.local:8080/crl/root-pq.crl",
        ca_issuers_url="http://gadnet.local:8080/pki/pq/root_ca.crt",
    )
    assert (
        "crlDistributionPoints = URI:http://gadnet.local:8080/crl/root-pq.crl" in block
    )
    assert (
        "authorityInfoAccess = caIssuers;URI:http://gadnet.local:8080/pki/pq/root_ca.crt"
        in block
    )


def test_pq_leaf_ext_conf_includes_server_and_client_auth():
    cls = _ca_manager()
    block = cls._pq_leaf_ext_conf(
        crl_url="http://x/crl/intermediate-pq.crl",
        ocsp_url="http://x/pq-ocsp",
        ca_issuers_url="http://x/pki/pq/intermediate_ca.crt",
        sans=["DNS:admin-pq.gadnet", "IP:192.168.1.1"],
    )
    assert "extendedKeyUsage = serverAuth, clientAuth" in block
    assert "subjectAltName = DNS:admin-pq.gadnet, IP:192.168.1.1" in block


def test_pq_leaf_ext_conf_includes_aia_caissuers():
    cls = _ca_manager()
    block = cls._pq_leaf_ext_conf(
        crl_url="http://x/crl/intermediate-pq.crl",
        ocsp_url="http://x/pq-ocsp",
        ca_issuers_url="http://x/pki/pq/intermediate_ca.crt",
        sans=["DNS:admin-pq.gadnet", "IP:192.168.1.1"],
    )
    assert "OCSP;URI:http://x/pq-ocsp" in block
    assert "caIssuers;URI:http://x/pki/pq/intermediate_ca.crt" in block


def test_pq_leaf_ext_conf_includes_cdp():
    cls = _ca_manager()
    block = cls._pq_leaf_ext_conf(
        crl_url="http://x/crl/intermediate-pq.crl",
        ocsp_url="http://x/pq-ocsp",
        ca_issuers_url="http://x/pki/pq/intermediate_ca.crt",
        sans=["DNS:admin-pq.gadnet", "IP:192.168.1.1"],
    )
    assert "crlDistributionPoints = URI:http://x/crl/intermediate-pq.crl" in block


def _write_cert_db(path: Path, certificates: dict) -> None:
    path.write_text(json.dumps({"certificates": certificates, "last_updated": ""}))


def _build_manager_with_cert_db(tmp_path: Path):
    from api.certificates.internal_ca import InternalCAManager

    mgr = InternalCAManager.__new__(InternalCAManager)
    mgr.cert_db = tmp_path / "certificates.json"
    return mgr


def test_collect_pq_revocations_returns_empty_when_db_missing(tmp_path: Path):
    mgr = _build_manager_with_cert_db(tmp_path)
    assert mgr._collect_pq_revocations() == []


def test_collect_pq_revocations_filters_by_issuer_and_status(tmp_path: Path):
    mgr = _build_manager_with_cert_db(tmp_path)
    _write_cert_db(
        mgr.cert_db,
        {
            "100": {
                "issuer": "pq_intermediate",
                "status": "revoked",
                "revocation_date": "2026-05-18T10:00:00+00:00",
                "revocation_reason": "key_compromise",
            },
            "200": {
                "issuer": "intermediate",
                "status": "revoked",
            },
            "300": {
                "issuer": "pq_intermediate",
                "status": "active",
            },
            "400": {
                "issuer": "pq_intermediate",
                "status": "REVOKED",
            },
        },
    )

    revocations = mgr._collect_pq_revocations()
    serials = sorted(r["serial"] for r in revocations)
    assert serials == [100, 400]
    rev_100 = next(r for r in revocations if r["serial"] == 100)
    assert rev_100["reason"] == "key_compromise"


def test_collect_pq_revocations_handles_malformed_serial(tmp_path: Path):
    mgr = _build_manager_with_cert_db(tmp_path)
    _write_cert_db(
        mgr.cert_db,
        {
            "not-a-number": {"issuer": "pq_intermediate", "status": "revoked"},
            "500": {"issuer": "pq_intermediate", "status": "revoked"},
        },
    )
    revocations = mgr._collect_pq_revocations()
    assert [r["serial"] for r in revocations] == [500]


def test_collect_pq_revocations_handles_unreadable_db(tmp_path: Path):
    mgr = _build_manager_with_cert_db(tmp_path)
    from api.certificates.internal_ca import CertificateLedgerError

    mgr.cert_db.write_text("not valid json {")
    with pytest.raises(CertificateLedgerError):
        mgr._collect_pq_revocations()


def test_build_pq_crl_index_line_encodes_serial_hex_uppercase():
    from api.certificates.openssl_cli import _build_pq_crl_index_line

    line = _build_pq_crl_index_line(0xDEADBEEF, "2026-05-18T10:00:00+00:00")
    assert "\tDEADBEEF\t" in line
    assert line.startswith("R\t")
    assert line.endswith("\n")


def test_build_pq_crl_index_line_falls_back_when_timestamp_unparseable():
    from api.certificates.openssl_cli import _build_pq_crl_index_line

    line = _build_pq_crl_index_line(123, "not-iso-8601")
    assert line.startswith("R\t")
    assert "\t7B\t" in line


def test_security_config_exposes_ocsp_validity_days(monkeypatch):
    from api.core.config import SecurityConfig

    monkeypatch.delenv("CA_PQ_OCSP_VALIDITY_DAYS", raising=False)
    sec = SecurityConfig()
    assert hasattr(sec, "CA_PQ_OCSP_VALIDITY_DAYS")
    assert isinstance(sec.CA_PQ_OCSP_VALIDITY_DAYS, int)
    assert sec.CA_PQ_OCSP_VALIDITY_DAYS >= 1
