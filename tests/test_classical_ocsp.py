from __future__ import annotations

import inspect
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

GOOD_SERIAL = 0x1A2B3C4D5E6F
REVOKED_SERIAL = 0x7788990011
UNKNOWN_SERIAL = 0xDEADBEEF


def _build_ca(tmp_path: Path):
    int_key = ec.generate_private_key(ec.SECP384R1())
    int_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "GADNET Test Intermediate CA")]
    )
    now = datetime.now(UTC)
    int_cert = (
        x509.CertificateBuilder()
        .subject_name(int_name)
        .issuer_name(int_name)
        .public_key(int_key.public_key())
        .serial_number(2)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(int_key, hashes.SHA256())
    )
    (tmp_path / "intermediate_ca.crt").write_bytes(
        int_cert.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.key").write_bytes(
        int_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nas.lan")]))
        .issuer_name(int_name)
        .public_key(leaf_key.public_key())
        .serial_number(GOOD_SERIAL)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=47))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(int_key, hashes.SHA256())
    )

    expiry = (now + timedelta(days=47)).isoformat()
    ledger = {
        "version": "1.0",
        "created": now.isoformat(),
        "last_updated": now.isoformat(),
        "certificates": {
            str(GOOD_SERIAL): {
                "common_name": "nas.lan",
                "san_domains": [],
                "san_ips": [],
                "issued_date": now.isoformat(),
                "expiry_date": expiry,
                "certificate_type": "local_server",
                "status": "active",
                "issuer": "intermediate",
            },
            str(REVOKED_SERIAL): {
                "common_name": "old.lan",
                "san_domains": [],
                "san_ips": [],
                "issued_date": now.isoformat(),
                "expiry_date": expiry,
                "certificate_type": "local_server",
                "status": "revoked",
                "issuer": "intermediate",
                "revocation_date": (now - timedelta(hours=2)).isoformat(),
                "revocation_reason": "key_compromise",
            },
        },
    }
    (tmp_path / "certificates.json").write_text(json.dumps(ledger), encoding="utf-8")
    return int_cert, leaf_cert


def _ocsp_request(serial: int, issuer: x509.Certificate, leaf: x509.Certificate):
    builder = ocsp.OCSPRequestBuilder()
    if serial == leaf.serial_number:
        builder = builder.add_certificate(leaf, issuer, hashes.SHA256())
    else:
        probe = (
            ocsp.OCSPRequestBuilder()
            .add_certificate(issuer, issuer, hashes.SHA256())
            .build()
        )
        builder = builder.add_certificate_by_hash(
            issuer_name_hash=probe.issuer_name_hash,
            issuer_key_hash=probe.issuer_key_hash,
            serial_number=serial,
            algorithm=hashes.SHA256(),
        )
    builder = builder.add_extension(x509.OCSPNonce(b"\x01\x02\x03\x04"), critical=False)
    return builder.build().public_bytes(serialization.Encoding.DER)


@pytest.fixture
def ocsp_client(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    import api.routes.pki as pki_mod
    from api.certificates.internal_ca import InternalCAManager

    int_cert, leaf_cert = _build_ca(tmp_path)
    monkeypatch.setattr(
        pki_mod.get_config().security,
        "REVOCATION_LIST_FILE",
        str(tmp_path / "revoked.txt"),
    )

    manager = InternalCAManager()
    manager.ca_dir = tmp_path
    manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
    manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
    manager.cert_db = tmp_path / "certificates.json"
    manager._load_private_key_with_migration = (
        lambda path: serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None
        )
    )

    app = FastAPI()
    app.include_router(pki_mod.pki_router)

    pki_mod.clear_intermediate_key_cache()
    with (
        patch.object(pki_mod, "_ca_dir", return_value=tmp_path),
        patch.object(pki_mod, "InternalCAManager", return_value=manager),
        patch.object(
            pki_mod.redis_rate_limiter,
            "check_rate_limit",
            AsyncMock(return_value=(RateLimitStatus.ALLOWED, {})),
        ),
        patch.object(pki_mod, "_", side_effect=lambda s: s),
    ):
        yield TestClient(app), int_cert, leaf_cert
    pki_mod.clear_intermediate_key_cache()


def _post(client: TestClient, der: bytes):
    resp = client.post(
        "/ocsp", content=der, headers={"Content-Type": "application/ocsp-request"}
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/ocsp-response")
    return resp, ocsp.load_der_ocsp_response(resp.content)


def test_ledgered_active_serial_answers_good(ocsp_client):
    client, int_cert, leaf = ocsp_client
    resp, parsed = _post(client, _ocsp_request(GOOD_SERIAL, int_cert, leaf))

    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert parsed.serial_number == GOOD_SERIAL
    assert resp.headers["cache-control"] == "no-store"
    nonce = parsed.extensions.get_extension_for_class(x509.OCSPNonce).value
    assert nonce.nonce == b"\x01\x02\x03\x04"
    int_cert.public_key().verify(
        parsed.signature, parsed.tbs_response_bytes, ec.ECDSA(hashes.SHA256())
    )


def test_ledgered_revoked_serial_answers_revoked_with_reason(ocsp_client):
    client, int_cert, leaf = ocsp_client
    _, parsed = _post(client, _ocsp_request(REVOKED_SERIAL, int_cert, leaf))

    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert parsed.serial_number == REVOKED_SERIAL
    assert parsed.revocation_reason == x509.ReasonFlags.key_compromise
    assert parsed.revocation_time_utc is not None


def test_unknown_serial_answers_unknown_and_is_not_cacheable(ocsp_client):
    client, int_cert, leaf = ocsp_client
    resp, parsed = _post(client, _ocsp_request(UNKNOWN_SERIAL, int_cert, leaf))

    assert parsed.certificate_status == ocsp.OCSPCertStatus.UNKNOWN
    assert parsed.serial_number == UNKNOWN_SERIAL
    assert resp.headers["cache-control"] == "no-store"


def test_get_base64_path_answers_good(ocsp_client):
    import base64

    client, int_cert, leaf = ocsp_client
    der = _ocsp_request(GOOD_SERIAL, int_cert, leaf)
    encoded = base64.b64encode(der).decode()
    resp = client.get(f"/ocsp/{encoded}")
    assert resp.status_code == 200, resp.text
    parsed = ocsp.load_der_ocsp_response(resp.content)
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD


def test_responder_uses_the_public_ledger_lookup():
    import api.routes.pki as pki_mod
    from api.certificates.internal_ca import InternalCAManager

    assert "ca_manager._get_certificate_by_serial(" not in inspect.getsource(
        pki_mod.ocsp_responder
    )
    assert inspect.iscoroutinefunction(InternalCAManager.get_certificate_by_serial)


@pytest.mark.parametrize("payload", [b"{}", b'{"certificates":[]}', b"\xff"])
def test_corrupt_ledger_answers_try_later(ocsp_client, tmp_path, payload):
    client, int_cert, leaf = ocsp_client
    ledger = tmp_path / "certificates.json"
    ledger.write_bytes(payload)
    response, parsed = _post(client, _ocsp_request(GOOD_SERIAL, int_cert, leaf))
    assert parsed.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    assert response.headers["cache-control"] == "no-store"
    assert ledger.read_bytes() == payload
