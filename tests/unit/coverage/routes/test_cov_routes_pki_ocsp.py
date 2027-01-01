from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.routes.pki as pki_mod
from api.infrastructure.middleware import security
from api.infrastructure.middleware.body_size import BodySizeLimitMiddleware
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

if TYPE_CHECKING:
    from _cov_routes_helpers import TestPKI

UNKNOWN_SERIAL = 0xDEADBEEF


@pytest.fixture
def ocsp_env(env, monkeypatch):
    calls: list[str] = []

    async def allow(identifier, max_requests, window_seconds):
        calls.append(identifier)
        return RateLimitStatus.ALLOWED, {}

    monkeypatch.setattr(pki_mod.redis_rate_limiter, "check_rate_limit", allow)
    env.rate_calls = calls
    return env


def _issuer_hashes(issuer: x509.Certificate, algorithm) -> tuple[bytes, bytes]:
    name = hashes.Hash(algorithm)
    name.update(issuer.subject.public_bytes())
    key = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(issuer, issuer, algorithm)
        .build()
        .issuer_key_hash
    )
    return name.finalize(), key


def _req(pki: TestPKI, serial: int | None = None, nonce: bytes | None = b"\x01\x02"):
    b = ocsp.OCSPRequestBuilder()
    if serial is None:
        b = b.add_certificate(pki.leaf_cert, pki.int_cert, hashes.SHA256())
    else:
        name_hash, key_hash = _issuer_hashes(pki.int_cert, hashes.SHA256())
        b = b.add_certificate_by_hash(
            issuer_name_hash=name_hash,
            issuer_key_hash=key_hash,
            serial_number=serial,
            algorithm=hashes.SHA256(),
        )
    if nonce is not None:
        b = b.add_extension(x509.OCSPNonce(nonce), critical=False)
    return b.build().public_bytes(serialization.Encoding.DER)


def _post(client, der: bytes):
    resp = client.post(
        "/ocsp", content=der, headers={"Content-Type": "application/ocsp-request"}
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/ocsp-response"
    return resp, ocsp.load_der_ocsp_response(resp.content)


def _ledger_row(pki: TestPKI, **extra) -> dict:
    row = {
        "certificate_type": "local_server",
        "status": "active",
        "certificate_pem": pki.pem(pki.leaf_cert).decode(),
    }
    row.update(extra)
    return row


def test_good_serial_signed_with_nonce_and_cacheable(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)
    resp, parsed = _post(e.client, _req(e.pki))
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert parsed.serial_number == e.pki.leaf_cert.serial_number
    nonce = parsed.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
    assert nonce == b"\x01\x02"
    e.pki.int_cert.public_key().verify(
        parsed.signature, parsed.tbs_response_bytes, ec.ECDSA(hashes.SHA256())
    )
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["etag"].startswith('"')
    assert resp.headers["last-modified"].endswith("GMT")
    assert resp.headers["expires"] == format_datetime(
        parsed.next_update_utc, usegmt=True
    )
    assert e.rate_calls == ["ocsp:testclient"]


def test_ocsp_der_post_passes_strict_request_screening(ocsp_env, monkeypatch):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)
    monkeypatch.setattr(
        security,
        "get_config",
        lambda: SimpleNamespace(
            debug_mode=False, security=SimpleNamespace(STRICT_VALIDATION_ENABLED=True)
        ),
    )
    screening = security.SecurityMiddleware()
    screening.security_monitor = None
    app = FastAPI()
    app.include_router(pki_mod.pki_router, prefix="/pki")
    app.middleware("http")(screening)
    app.add_middleware(BodySizeLimitMiddleware)

    resp = TestClient(app).post(
        "/pki/ocsp",
        content=_req(e.pki),
        headers={"content-type": "application/ocsp-request"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"] == "application/ocsp-response"
    parsed = ocsp.load_der_ocsp_response(resp.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    e.pki.int_cert.public_key().verify(
        parsed.signature, parsed.tbs_response_bytes, ec.ECDSA(hashes.SHA256())
    )


def test_admin_cert_gets_short_max_age_and_no_nonce_is_fine(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(
        e.pki, certificate_type="admin"
    )
    resp, parsed = _post(e.client, _req(e.pki, nonce=None))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert resp.headers["cache-control"] == "public, max-age=300"
    with pytest.raises(x509.ExtensionNotFound):
        parsed.extensions.get_extension_for_class(x509.OCSPNonce)


def test_ledger_row_without_pem_answers_by_hash_with_queried_serial(ocsp_env):
    e = ocsp_env
    e.manager.ledger[777] = {"certificate_type": "csr_signed", "status": "active"}
    _, parsed = _post(e.client, _req(e.pki, serial=777))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert parsed.serial_number == 777


def test_unknown_serial_is_unknown_and_not_cacheable(ocsp_env):
    e = ocsp_env
    resp, parsed = _post(e.client, _req(e.pki, serial=UNKNOWN_SERIAL))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.UNKNOWN
    assert parsed.serial_number == UNKNOWN_SERIAL
    assert resp.headers["cache-control"] == "no-store"


def test_ledger_lookup_failure_answers_try_later(ocsp_env):
    e = ocsp_env
    e.manager.lookup_error = RuntimeError("ledger corrupt")
    resp, parsed = _post(e.client, _req(e.pki))
    assert parsed.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    assert resp.headers["cache-control"] == "no-store"


def test_revoked_from_ledger_row_with_reason_and_extended_next_update(ocsp_env):
    e = ocsp_env
    when = datetime.now(UTC) - timedelta(hours=3)
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(
        e.pki,
        status="revoked",
        revocation_date=when.isoformat().replace("+00:00", "Z"),
        revocation_reason="key_compromise",
    )
    resp, parsed = _post(e.client, _req(e.pki, nonce=None))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert parsed.revocation_reason == x509.ReasonFlags.key_compromise
    assert abs((parsed.revocation_time_utc - when).total_seconds()) < 1
    assert parsed.next_update_utc - parsed.this_update_utc > timedelta(days=29)
    assert resp.headers["cache-control"] == "public, max-age=3600"


def test_revoked_row_without_date_or_pem(ocsp_env):
    e = ocsp_env
    e.manager.ledger[555] = {"status": "revoked", "revocation_date": None}
    _, parsed = _post(e.client, _req(e.pki, serial=555))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert parsed.revocation_reason == x509.ReasonFlags.unspecified


def test_revoked_via_root_partition_scan(ocsp_env):
    e = ocsp_env
    serial = e.pki.leaf_cert.serial_number
    e.manager.ledger[serial] = _ledger_row(e.pki, status=None)
    e.manager.revoked["root"] = [
        {"serial_number": 1},
        {
            "serial_number": serial,
            "revocation_date": "2026-01-02T03:04:05+00:00",
            "revocation_reason": "superseded",
        },
    ]
    _, parsed = _post(e.client, _req(e.pki))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert parsed.revocation_reason == x509.ReasonFlags.superseded
    assert parsed.revocation_time_utc == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_revoked_via_plain_text_fallback_file(ocsp_env):
    e = ocsp_env
    serial = e.pki.leaf_cert.serial_number
    e.manager.ledger[serial] = _ledger_row(e.pki)
    Path(e.sec.REVOCATION_LIST_FILE).write_text(
        f"# comment\n\nnot-a-number\n12 other\n{serial} compromised\n",
        encoding="utf-8",
    )
    _, parsed = _post(e.client, _req(e.pki))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED
    assert parsed.revocation_reason == x509.ReasonFlags.unspecified


def test_fallback_file_without_match_is_good(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)
    Path(e.sec.REVOCATION_LIST_FILE).write_text("1\n2\n", encoding="utf-8")
    _, parsed = _post(e.client, _req(e.pki))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD


async def test_revocation_check_error_propagates(ocsp_env, monkeypatch):
    e = ocsp_env

    async def boom(ca_type, *, strict=False):
        assert strict is True
        raise RuntimeError("db")

    monkeypatch.setattr(e.manager, "_get_revoked_certificates_for_crl", boom)
    with pytest.raises(RuntimeError):
        await pki_mod._check_certificate_revocation_status(e.manager, 5, None)


def test_revocation_source_failure_answers_try_later_not_good(ocsp_env, monkeypatch):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)

    async def boom(ca_type, *, strict=False):
        raise OSError("ledger unreadable")

    monkeypatch.setattr(e.manager, "_get_revoked_certificates_for_crl", boom)
    resp, parsed = _post(e.client, _req(e.pki))
    assert parsed.response_status == ocsp.OCSPResponseStatus.TRY_LATER
    assert resp.headers["cache-control"] == "no-store"


def test_revoked_row_with_damaged_date_stays_revoked(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(
        e.pki, status="revoked", revocation_date="not-a-date"
    )
    _, parsed = _post(e.client, _req(e.pki))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.REVOKED


@pytest.mark.parametrize("urlsafe", [False, True])
def test_get_with_base64_and_missing_padding(ocsp_env, urlsafe):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)
    nonce = _nonce_with_urlsafe_count(e.pki, _standard_decode_raises)
    der = _req(e.pki, nonce=nonce)
    enc = (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(der)
    enc = enc.decode().rstrip("=")
    resp = e.client.get(f"/ocsp/{enc}")
    assert resp.status_code == 200
    parsed = ocsp.load_der_ocsp_response(resp.content)
    assert parsed.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL


def _standard_decode_raises(urlsafe_enc: str) -> bool:
    import binascii

    padded = urlsafe_enc + "=" * (-len(urlsafe_enc) % 4)
    try:
        base64.b64decode(padded, validate=False)
    except binascii.Error:
        return True
    return False


def _nonce_with_urlsafe_count(pki: TestPKI, accept) -> bytes:
    for i in range(1, 50000):
        nonce = hashlib.sha256(i.to_bytes(4, "big")).digest()[:16]
        enc = base64.urlsafe_b64encode(_req(pki, nonce=nonce)).decode().rstrip("=")
        if accept(enc):
            return nonce
    raise AssertionError("no nonce found")


def test_urlsafe_get_with_aligned_alphabet_chars_is_answered(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)
    nonce = _nonce_with_urlsafe_count(
        e.pki,
        lambda enc: ("-" in enc or "_" in enc) and not _standard_decode_raises(enc),
    )
    der = _req(e.pki, nonce=nonce)
    enc = base64.urlsafe_b64encode(der).decode().rstrip("=")
    resp = e.client.get(f"/ocsp/{enc}")
    assert resp.status_code == 200


def _malformed(resp) -> bool:
    return (
        resp.status_code == 200
        and resp.headers["content-type"] == "application/ocsp-response"
        and _status_of(resp) == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    )


def test_get_rejects_overlong_and_undecodable(ocsp_env):
    e = ocsp_env
    assert _malformed(e.client.get("/ocsp/" + "A" * 300))
    assert _malformed(e.client.get("/ocsp/A"))


def test_post_rejects_empty_and_garbage(ocsp_env):
    e = ocsp_env
    assert _malformed(e.client.post("/ocsp", content=b""))
    assert _malformed(e.client.post("/ocsp", content=b"\x30\x03junk"))


def test_rate_limited_caller_gets_429(env, monkeypatch):
    async def deny(identifier, max_requests, window_seconds):
        assert max_requests == 120 and window_seconds == 60
        return RateLimitStatus.LIMITED, {}

    monkeypatch.setattr(pki_mod.redis_rate_limiter, "check_rate_limit", deny)
    assert env.client.post("/ocsp", content=b"x").status_code == 429


def _status_of(resp) -> ocsp.OCSPResponseStatus:
    return ocsp.load_der_ocsp_response(resp.content).response_status


def test_missing_intermediate_key_answers_internal_error(ocsp_env):
    e = ocsp_env
    (e.pki.ca_dir / "intermediate_ca.key").unlink()
    resp = e.client.post("/ocsp", content=_req(e.pki))
    assert resp.status_code == 200
    assert _status_of(resp) == ocsp.OCSPResponseStatus.INTERNAL_ERROR


def test_unexpected_failure_answers_internal_error(ocsp_env):
    e = ocsp_env
    (e.pki.ca_dir / "intermediate_ca.crt").write_bytes(b"not pem")
    resp = e.client.post("/ocsp", content=_req(e.pki))
    assert resp.status_code == 200
    assert _status_of(resp) == ocsp.OCSPResponseStatus.INTERNAL_ERROR


@pytest.fixture
def pq_env(ocsp_env, tmp_path, monkeypatch):
    import api.certificates.internal_ca as ica
    import api.certificates.openssl_cli as cli

    e = ocsp_env
    e.sec.PQ_LISTENER_ENABLED = True
    e.sec.CA_PQ_OCSP_VALIDITY_DAYS = 3
    pq = tmp_path / "pq"
    pq.mkdir(exist_ok=True)
    for name in ("int.crt", "int.key"):
        (pq / name).write_bytes(b"x")
    (pq / "leaf.crt").write_bytes(e.pki.pem(e.pki.leaf_cert))

    class FakeICA:
        def _get_or_create_key_passphrase(self):
            return b"pass"

        def _collect_pq_revocations(self):
            return [(9, "2026-01-01")]

    seen: dict = {}

    async def respond(**kw):
        seen.update(kw)
        if seen.get("raise") == "cli":
            raise cli.OpenSSLCliError("openssl died")
        return b"PQ-OCSP-DER"

    monkeypatch.setattr(ica, "InternalCAManager", FakeICA)
    monkeypatch.setattr(cli, "ocsp_respond_with_pq_intermediate", respond)
    e.pq_seen = seen
    e.cli = cli
    return e


def test_pq_ocsp_disabled_and_incomplete_chain_are_404(ocsp_env, tmp_path):
    e = ocsp_env
    assert e.client.post("/pq-ocsp", content=b"x").status_code == 404
    e.sec.PQ_LISTENER_ENABLED = True
    assert e.client.post("/pq-ocsp", content=b"x").status_code == 404


def test_pq_ocsp_post_delegates_to_openssl(pq_env):
    e = pq_env
    req = _req(e.pki, nonce=None)
    resp = e.client.post("/pq-ocsp", content=req)
    assert resp.status_code == 200
    assert resp.content == b"PQ-OCSP-DER"
    assert resp.headers["cache-control"] == "public, max-age=3600"
    assert e.pq_seen["req_der"] == req
    assert e.pq_seen["validity_days"] == 3
    assert e.pq_seen["passphrase"] == b"pass"
    assert e.pq_seen["revoked"] == [(9, "2026-01-01")]
    assert "pq-ocsp:testclient" in e.rate_calls


def test_pq_ocsp_get_and_legacy_hours_knob(pq_env):
    e = pq_env
    e.sec.CA_PQ_OCSP_VALIDITY_DAYS = None
    e.sec.CA_PQ_OCSP_VALIDITY_HOURS = 72
    req = _req(e.pki, nonce=None)
    enc = base64.b64encode(req).decode()
    resp = e.client.get(f"/pq-ocsp/{enc}")
    assert resp.status_code == 200
    assert e.pq_seen["req_der"] == req
    assert e.pq_seen["validity_days"] == 3


def test_pq_ocsp_bad_input(pq_env):
    e = pq_env
    for resp in (
        e.client.post("/pq-ocsp", content=b""),
        e.client.post("/pq-ocsp", content=b"REQ"),
        e.client.get("/pq-ocsp/A"),
        e.client.get("/pq-ocsp/" + "A" * 300),
    ):
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/ocsp-response"
        assert resp.headers["cache-control"] == "no-store"
        assert _status_of(resp) == ocsp.OCSPResponseStatus.MALFORMED_REQUEST
    assert "req_der" not in e.pq_seen


def test_pq_ocsp_nonce_or_other_serial_is_not_cached(pq_env):
    e = pq_env
    resp = e.client.post("/pq-ocsp", content=_req(e.pki))
    assert resp.headers["cache-control"] == "no-store"
    resp = e.client.post("/pq-ocsp", content=_req(e.pki, serial=424242, nonce=None))
    assert resp.headers["cache-control"] == "no-store"


def test_pq_ocsp_cli_failure_and_unexpected_error(pq_env, monkeypatch):
    e = pq_env

    async def cli_fail(**kw):
        raise e.cli.OpenSSLCliError("openssl died")

    monkeypatch.setattr(e.cli, "ocsp_respond_with_pq_intermediate", cli_fail)
    resp = e.client.post("/pq-ocsp", content=_req(e.pki))
    assert _status_of(resp) == ocsp.OCSPResponseStatus.INTERNAL_ERROR

    async def other_fail(**kw):
        raise KeyError("x")

    monkeypatch.setattr(e.cli, "ocsp_respond_with_pq_intermediate", other_fail)
    resp = e.client.post("/pq-ocsp", content=_req(e.pki))
    assert _status_of(resp) == ocsp.OCSPResponseStatus.INTERNAL_ERROR


def test_pq_ocsp_rate_limited(pq_env, monkeypatch):
    async def deny(**kw):
        return RateLimitStatus.LIMITED, {}

    monkeypatch.setattr(pki_mod.redis_rate_limiter, "check_rate_limit", deny)
    assert pq_env.client.post("/pq-ocsp", content=b"REQ").status_code == 429


def _req_alg(issuer: x509.Certificate, algorithm, serial: int):
    name_hash, key_hash = _issuer_hashes(issuer, algorithm)
    return (
        ocsp.OCSPRequestBuilder()
        .add_certificate_by_hash(
            issuer_name_hash=name_hash,
            issuer_key_hash=key_hash,
            serial_number=serial,
            algorithm=algorithm,
        )
        .build()
    )


@pytest.mark.parametrize("algorithm", [hashes.SHA1(), hashes.SHA256()])
def test_certid_echoes_request_hash_algorithm_and_issuer_hashes(ocsp_env, algorithm):
    e = ocsp_env
    serial = e.pki.leaf_cert.serial_number
    e.manager.ledger[serial] = _ledger_row(e.pki)
    req = _req_alg(e.pki.int_cert, algorithm, serial)
    resp, parsed = _post(e.client, req.public_bytes(serialization.Encoding.DER))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert parsed.hash_algorithm.name == algorithm.name
    assert parsed.issuer_name_hash == req.issuer_name_hash
    assert parsed.issuer_key_hash == req.issuer_key_hash
    assert parsed.serial_number == serial
    assert resp.headers["cache-control"].startswith("public, max-age=")


def test_openssl_style_sha1_request_from_the_leaf(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(e.pki)
    req = (
        ocsp.OCSPRequestBuilder()
        .add_certificate(e.pki.leaf_cert, e.pki.int_cert, hashes.SHA1())
        .build()
    )
    _, parsed = _post(e.client, req.public_bytes(serialization.Encoding.DER))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert isinstance(parsed.hash_algorithm, hashes.SHA1)
    assert parsed.issuer_key_hash == req.issuer_key_hash


@pytest.mark.parametrize("algorithm", [hashes.SHA1(), hashes.SHA256()])
def test_request_naming_the_root_is_unauthorized(ocsp_env, algorithm):
    e = ocsp_env
    req = _req_alg(e.pki.root_cert, algorithm, e.pki.int_cert.serial_number)
    resp = e.client.post("/ocsp", content=req.public_bytes(serialization.Encoding.DER))
    assert resp.status_code == 200
    assert _status_of(resp) == ocsp.OCSPResponseStatus.UNAUTHORIZED
    assert resp.headers["cache-control"] == "no-store"


def test_root_issued_ledger_row_is_unknown_under_the_intermediate(ocsp_env):
    e = ocsp_env
    e.manager.ledger[4242] = {"status": "active", "issuer": "root"}
    _, parsed = _post(e.client, _req(e.pki, serial=4242))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.UNKNOWN


def test_row_whose_pem_names_another_issuer_is_unknown(ocsp_env):
    e = ocsp_env
    e.manager.ledger[e.pki.leaf_cert.serial_number] = _ledger_row(
        e.pki, certificate_pem=e.pki.pem(e.pki.int_cert).decode()
    )
    _, parsed = _post(e.client, _req(e.pki))
    assert parsed.certificate_status == ocsp.OCSPCertStatus.UNKNOWN
