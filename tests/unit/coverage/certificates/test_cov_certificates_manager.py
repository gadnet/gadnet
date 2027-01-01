from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    FakeDb,
    cov_audit,
    cov_ca,
    cov_ready_ca,
    csr_pem,
    make_ca,
    make_ec_key,
    make_leaf,
    now,
    pem,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from api.certificates import manager as cm


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(cm, "db", db)
    return db


@pytest.fixture
def mgr(cov_ca, fdb):
    m = cm.CertificateManager()
    return m


async def _client_cert(ca, cn="admin.lan"):
    res = await ca.sign_csr(csr_pem(cn), client_only=True)
    assert res["success"] is True
    return res


def _first_pem(chain: str) -> str:
    return (
        chain.split("-----END CERTIFICATE-----", maxsplit=1)[0]
        + "-----END CERTIFICATE-----\n"
    )


def test_san_helpers():
    req = cm.required_server_sans()
    assert req[1].startswith("admin.") and req[2].startswith("setup.")
    domains = cm.router_server_san_domains()
    assert any(d.endswith(".local") for d in domains)
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key, san=req)
    assert cm.missing_required_sans(leaf) == []
    bare, _ = make_leaf(ca_cert, ca_key)
    assert cm.missing_required_sans(bare) == req


def test_verify_cert_signature_variants():
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key)
    assert cm._verify_cert_signature(leaf, ca_cert) is True
    other, _ = make_ca()
    assert cm._verify_cert_signature(leaf, other) is False
    rkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rca, _ = make_ca(key=rkey)
    rleaf, _ = make_leaf(rca, rkey)
    assert cm._verify_cert_signature(rleaf, rca) is True
    ed = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed")])
    ed_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ed.public_key())
        .serial_number(1)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .sign(ed, None)
    )
    assert cm._verify_cert_signature(ed_cert, ca_cert) is False
    assert cm._verify_cert_signature(leaf, ed_cert) is False


async def test_chain_matches_current_ca(cov_ready_ca, tmp_path):
    ca = cov_ready_ca
    res = await ca.generate_server_certificate(common_name="router.lan")
    served = tmp_path / "server.pem"
    served.write_text(res["certificate"])
    assert cm.chain_matches_current_ca(served) == (True, "")

    assert cm.chain_matches_current_ca(tmp_path / "missing.pem")[0] is False
    empty = tmp_path / "empty.pem"
    empty.write_text("")
    ok, reason = cm.chain_matches_current_ca(empty)
    assert ok is False

    foreign_ca, foreign_key = make_ca()
    foreign, _ = make_leaf(foreign_ca, foreign_key)
    stale = tmp_path / "stale.pem"
    stale.write_bytes(pem(foreign))
    ok, reason = cm.chain_matches_current_ca(stale)
    assert ok is False and "stale certificate" in reason

    bundled = tmp_path / "bundled.pem"
    bundled.write_text(_first_pem(res["certificate"]) + pem(foreign_ca).decode())
    ok, reason = cm.chain_matches_current_ca(bundled)
    assert "different Intermediate" in reason

    ca.root_ca_cert.write_bytes(pem(foreign_ca))
    ok, reason = cm.chain_matches_current_ca(served)
    assert "does not verify under the current Root" in reason
    ca.root_ca_cert.write_text("junk")
    ok, reason = cm.chain_matches_current_ca(served)
    assert "cannot read the CA" in reason


async def test_fallback_generates_then_validates(cov_ready_ca, mgr, fdb):
    assert await mgr.handle_certificate_fallback() is True
    assert os.path.exists(mgr.cert_path) and os.path.exists(mgr.key_path)
    assert await mgr.handle_certificate_fallback() is True
    info = await mgr.get_certificate_info()
    assert info["is_self_signed"] is False and info["chains_to_current_ca"] is True
    assert await mgr.is_signed_by_internal_ca() is True


async def test_fallback_renews_self_signed(cov_ready_ca, mgr, fdb):
    ca_cert, ca_key = make_ca(cn="selfie")
    Path(mgr.cert_path).parent.mkdir(parents=True, exist_ok=True)
    Path(mgr.cert_path).write_bytes(pem(ca_cert))
    Path(mgr.key_path).write_text("k")
    v = await mgr._validate_existing_certificate()
    assert v["needs_ca_signing"] is True
    assert await mgr.is_signed_by_internal_ca() is False
    assert await mgr.handle_certificate_fallback() is True
    assert await mgr.is_signed_by_internal_ca() is True


async def test_validate_reports_problems(cov_ready_ca, mgr, fdb, monkeypatch):
    ca = cov_ready_ca
    Path(mgr.cert_path).parent.mkdir(parents=True, exist_ok=True)
    key = make_ec_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old")])
    expired = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now() - dt.timedelta(days=10))
        .not_valid_after(now() - dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    Path(mgr.cert_path).write_bytes(pem(expired))
    v = await mgr._validate_existing_certificate()
    assert "expired" in v["error"] and "Self-signed" in v["error"]

    foreign_ca, foreign_key = make_ca()
    foreign, _ = make_leaf(foreign_ca, foreign_key)
    Path(mgr.cert_path).write_bytes(pem(foreign))
    v = await mgr._validate_existing_certificate()
    assert "does not chain" in v["error"]

    res = await ca.generate_server_certificate(
        common_name="nas.lan", include_default_sans=False
    )
    Path(mgr.cert_path).write_text(res["certificate"])
    v = await mgr._validate_existing_certificate()
    assert "lacks SAN" in v["error"]

    Path(mgr.cert_path).write_text("garbage")
    v = await mgr._validate_existing_certificate()
    assert v["valid"] is False


async def test_validate_short_lived_and_expiring(cov_ready_ca, mgr, fdb, cov_audit):
    ca = cov_ready_ca
    Path(mgr.cert_path).parent.mkdir(parents=True, exist_ok=True)
    res = await ca.generate_server_certificate(
        common_name="gadnet.lan", validity_days=20
    )
    Path(mgr.cert_path).write_text(res["certificate"])
    v = await mgr._validate_existing_certificate()
    assert v == {"valid": True, "error": None}
    assert fdb.store["certificate_monitoring"]["monitoring_enabled"] is True

    res = await ca.generate_server_certificate(
        common_name="gadnet.lan", validity_days=3
    )
    Path(mgr.cert_path).write_text(res["certificate"])
    v = await mgr._validate_existing_certificate()
    assert v == {"valid": True, "renewed": True}
    assert cov_audit.await_args.kwargs["event_type"] == (
        "certificate_auto_renewal_triggered"
    )


async def test_expiring_renewal_failure(mgr, monkeypatch, cov_audit):
    monkeypatch.setattr(
        mgr, "_generate_ca_signed_server_certificate", AsyncMock(return_value=False)
    )
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key, days=2)
    assert await mgr._handle_expiring_certificate(leaf) == {
        "valid": False,
        "error": "Certificate renewal failed",
    }


async def test_generate_signed_cert_failure_paths(cov_ca, mgr, monkeypatch):
    monkeypatch.setattr(
        cov_ca,
        "generate_server_certificate",
        AsyncMock(return_value={"success": False, "errors": ["x"]}),
    )
    assert await mgr._generate_ca_signed_server_certificate() is False
    monkeypatch.setattr(
        cov_ca,
        "generate_server_certificate",
        AsyncMock(side_effect=OSError("disk")),
    )
    assert await mgr._generate_ca_signed_server_certificate() is False


async def test_fallback_error_returns_false(mgr, monkeypatch):
    monkeypatch.setattr(cm.os.path, "exists", lambda p: True)
    monkeypatch.setattr(
        mgr, "_validate_existing_certificate", AsyncMock(side_effect=OSError("x"))
    )
    assert await mgr.handle_certificate_fallback() is False


def test_check_certificate_security():
    m = cm.CertificateManager.__new__(cm.CertificateManager)
    ca_cert, ca_key = make_ca()
    future, _ = make_leaf(ca_cert, ca_key, not_before_days=2)
    assert "not yet valid" in m._check_certificate_security(future)[0]
    weak_ec = ec.generate_private_key(ec.SECP192R1())
    weak, _ = make_leaf(ca_cert, ca_key, key=weak_ec)
    assert any("weak EC" in e for e in m._check_certificate_security(weak))
    rkey = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    weak_rsa, _ = make_leaf(ca_cert, ca_key, key=rkey)
    assert any("weak RSA" in e for e in m._check_certificate_security(weak_rsa))
    ed = ed25519.Ed25519PrivateKey.generate()
    ed_leaf, _ = make_leaf(ca_cert, ca_key, key=ed)
    assert any("Unsupported" in e for e in m._check_certificate_security(ed_leaf))


async def test_backup_and_misc_lookups(mgr, fdb, tmp_path, monkeypatch):
    assert await mgr._backup_existing_certificates() is True
    Path(mgr.cert_path).parent.mkdir(parents=True, exist_ok=True)
    Path(mgr.cert_path).write_text("c")
    Path(mgr.key_path).write_text("k")
    assert await mgr._backup_existing_certificates() is True
    backups = list(Path(mgr.cert_path).parent.glob("server.pem.backup_*"))
    assert len(backups) == 1
    os.remove(mgr.key_path)
    assert await mgr._backup_existing_certificates() is False

    fdb.store["admin_certificates:a1"] = {"fingerprints": ["f1"]}
    fdb.store["trusted_certificate_fingerprints"] = {"fingerprints": ["t1"]}
    assert await mgr.get_admin_certificates("a1") == ["f1"]
    assert await mgr.get_admin_certificates("none") == []
    assert await mgr.validate_certificate_by_fingerprint("t1") is True
    assert await mgr.validate_certificate_by_fingerprint("f1") is True
    assert await mgr.validate_certificate_by_fingerprint("zz") is False

    async def down(*a, **k):
        raise ConnectionError("redis")

    monkeypatch.setattr(fdb, "get", down)
    monkeypatch.setattr(fdb, "set", down)
    assert await mgr.get_admin_certificates("a1") == []
    assert await mgr.validate_certificate_by_fingerprint("t1") is False
    assert await mgr._schedule_certificate_monitoring(now()) is False


async def test_certificate_info_absent_and_broken(mgr):
    assert await mgr.get_certificate_info() is None
    Path(mgr.cert_path).parent.mkdir(parents=True, exist_ok=True)
    Path(mgr.cert_path).write_text("bad")
    assert await mgr.get_certificate_info() is None
    assert await mgr.is_signed_by_internal_ca() is False
    assert await mgr.is_signed_by_internal_ca(Path("nope.pem")) is False


async def test_is_signed_by_internal_ca_branches(cov_ready_ca, mgr, tmp_path):
    ca = cov_ready_ca
    inter = x509.load_pem_x509_certificate(ca.intermediate_ca_cert.read_bytes())
    foreign_ca, foreign_key = make_ca()
    foreign, _ = make_leaf(foreign_ca, foreign_key)
    p = tmp_path / "f.pem"
    p.write_bytes(pem(foreign))
    assert await mgr.is_signed_by_internal_ca(p) is False
    impostor_key = make_ec_key()
    impostor = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .issuer_name(inter.subject)
        .public_key(impostor_key.public_key())
        .serial_number(4)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .sign(impostor_key, hashes.SHA256())
    )
    p.write_bytes(pem(impostor))
    assert await mgr.is_signed_by_internal_ca(p) is False
    ca.intermediate_ca_cert.unlink()
    assert await mgr.is_signed_by_internal_ca(p) is False


async def test_verify_certificate_real_chain(cov_ready_ca, mgr, fdb):
    ca = cov_ready_ca
    res = await _client_cert(ca, "admin.lan")
    leaf_pem = _first_pem(res["certificate"])
    assert await mgr.verify_certificate(leaf_pem, "admin.lan") is True
    assert await mgr.verify_certificate(leaf_pem, "other.lan") is False
    fdb.store.clear()
    fdb.store[f"cert_revoked:{res['serial_number']}"] = {"serial": "x"}
    assert await mgr.verify_certificate(leaf_pem, "admin.lan") is False


async def test_issuer_revocation_status(cov_ready_ca, mgr, fdb, monkeypatch):
    ca = cov_ready_ca
    res = await _client_cert(ca, "a.lan")
    serial = str(res["serial_number"])
    assert await mgr._issuer_revocation_status(serial) is True
    assert await mgr._issuer_revocation_status("12345") is None
    assert await mgr._issuer_revocation_status("not-int") is None
    assert ca._revoke_certificate_in_ledger(int(serial), "unspecified") is not None
    assert await mgr._issuer_revocation_status(serial) is False
    fdb.fail_get = True
    assert await mgr._issuer_revocation_status(serial) is False


async def test_verify_rejects_foreign_and_bad_leaves(cov_ready_ca, mgr, fdb):
    foreign_ca, foreign_key = make_ca()
    leaf, _ = make_leaf(foreign_ca, foreign_key, cn="admin.lan", san=["admin.lan"])
    assert await mgr.verify_certificate(pem(leaf).decode(), "admin.lan") is False
    assert await mgr.verify_certificate("", "x") is False
    assert await mgr.verify_certificate("junk", "x") is False


def test_parse_and_validate_basics():
    m = cm.CertificateManager.__new__(cm.CertificateManager)
    ca_cert, ca_key = make_ca()
    f = m._parse_and_validate_cert_basics
    future, _ = make_leaf(ca_cert, ca_key, cn="u", not_before_days=2)
    assert f(pem(future).decode(), "u") == (None, None)
    old, _ = make_leaf(ca_cert, ca_key, cn="u", days=-1, not_before_days=-5)
    assert f(pem(old).decode(), "u") == (None, None)
    assert f(pem(ca_cert).decode(), "Test Root CA") == (None, None)
    no_ku, _ = make_leaf(ca_cert, ca_key, cn="u")
    assert f(pem(no_ku).decode(), "u") == (None, None)
    key = make_ec_key()
    nocn = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "o")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(8)
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    assert f(pem(nocn).decode(), "u") == (None, None)

    def ku_leaf(eku_client=True):
        k = make_ec_key()
        b = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "u")]))
            .issuer_name(ca_cert.subject)
            .public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now() - dt.timedelta(days=1))
            .not_valid_after(now() + dt.timedelta(days=1))
            .add_extension(
                x509.KeyUsage(
                    True, False, False, False, False, False, False, False, False
                ),
                True,
            )
        )
        if not eku_client:
            b = b.add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False
            )
        return b.sign(ca_key, hashes.SHA256())

    cert, cn = f(pem(ku_leaf()).decode(), "u")
    assert cn == "u"
    assert f(pem(ku_leaf(False)).decode(), "u") == (None, None)


def test_policybuilder_rejects_root_signed_leaf_without_required_profile(monkeypatch):
    m = cm.CertificateManager.__new__(cm.CertificateManager)
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key)
    assert m._verify_chain_with_policybuilder(leaf, ca_cert, None, "u") is False
    other_ca, other_key = make_ca(cn="Other")
    foreign, _ = make_leaf(other_ca, other_key)
    assert m._verify_chain_with_policybuilder(foreign, ca_cert, None, "u") is False

    def boom(store):
        raise ValueError("policy")

    monkeypatch.setattr(cm, "client_chain_policy", boom)
    assert m._verify_chain_with_policybuilder(leaf, ca_cert, None, "u") is False


@pytest.mark.parametrize("ca_available", ["absent", "invalid", "unconfigured"])
async def test_verify_chain_without_readable_ca_is_rejected(tmp_path, ca_available):
    m = cm.CertificateManager.__new__(cm.CertificateManager)
    root_path = tmp_path / "root_ca.crt"
    if ca_available == "invalid":
        root_path.write_bytes(b"not a PEM certificate")
    m.ca_cert_path = None if ca_available == "unconfigured" else str(root_path)
    m._revocation_checker = SimpleNamespace(
        check_certificate_revocation=AsyncMock(return_value=True)
    )
    m.intermediate_ca_cert_path = str(tmp_path / "missing.crt")
    m._ca_cert_cache = {}
    ca_cert, ca_key = make_ca()
    k = make_ec_key()
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "u")]))
        .issuer_name(ca_cert.subject)
        .public_key(k.public_key())
        .serial_number(11)
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=1))
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, False, False, False, False),
            True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    assert await m.verify_certificate(pem(leaf).decode(), "u") is False
    m._revocation_checker.check_certificate_revocation.assert_not_awaited()
    assert m.load_intermediate_ca_certificate() is None


def test_ca_cert_cache_reloads_on_mtime(tmp_path):
    m = cm.CertificateManager.__new__(cm.CertificateManager)
    m._ca_cert_cache = {}
    ca1, _ = make_ca(cn="one")
    ca2, _ = make_ca(cn="two")
    p = tmp_path / "ca.crt"
    p.write_bytes(pem(ca1))
    m.ca_cert_path = str(p)
    first = m.load_ca_certificate()
    assert m.load_ca_certificate() is first
    p.write_bytes(pem(ca2))
    os.utime(p, (1, 1))
    assert m.load_ca_certificate().subject == ca2.subject
    p.write_text("bad")
    os.utime(p, (2, 2))
    assert m.load_ca_certificate() is None
    assert m._load_pem_cert_cached(None) is None


def test_pem_info_and_uuid_extraction():
    m = cm.CertificateManager.__new__(cm.CertificateManager)
    ca_cert, ca_key = make_ca()
    k = make_ec_key()
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "u")]))
        .issuer_name(ca_cert.subject)
        .public_key(k.public_key())
        .serial_number(12)
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("u.lan"),
                    x509.UniformResourceIdentifier("urn:gadnet:user:abc-123"),
                ]
            ),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    info = m.get_certificate_info_from_pem(pem(leaf).decode())
    assert info["serial_number"] == "12" and info["version"] == "v3"
    assert m.get_certificate_info_from_pem("") is None
    assert m.get_certificate_info_from_pem("junk") is None
    assert m.extract_user_uuid_from_cert(pem(leaf).decode()) == "abc-123"
    plain, _ = make_leaf(ca_cert, ca_key)
    assert m.extract_user_uuid_from_cert(pem(plain).decode()) is None
    nosan, _ = make_leaf(ca_cert, ca_key, san=["x.lan"])
    assert m.extract_user_uuid_from_cert(pem(nosan).decode()) is None
    assert m.extract_user_uuid_from_cert(None) is None
    assert m.extract_user_uuid_from_cert("junk") is None


async def test_log_certificate_event_tolerates_errors(mgr, cov_audit):
    cov_audit.side_effect = RuntimeError("down")
    await mgr._log_certificate_event("e", {"a": 1})
    assert cov_audit.await_args.kwargs == {
        "event_type": "e",
        "details": {"a": 1},
        "severity": "low",
    }


def test_singletons(cov_ca, monkeypatch, fdb):
    monkeypatch.setattr(cm, "_certificate_manager_instance", None)
    first = cm.get_certificate_manager()
    assert cm.get_certificate_manager() is first
    monkeypatch.setattr(cm._CertificateManagerProxy, "_instance", None)
    proxy = cm._CertificateManagerProxy()
    assert proxy.cert_path.endswith("server.pem")
    assert "CertificateManagerProxy" in repr(proxy)


def test_production_paths(monkeypatch, tmp_path):
    from types import SimpleNamespace

    monkeypatch.setattr(cm, "IS_WINDOWS", False)
    monkeypatch.setattr(cm, "IS_DEVELOPMENT", False)
    sec = SimpleNamespace(
        SERVER_CERT_PATH="/x/server.pem",
        SERVER_KEY_PATH="/x/server.key",
        CA_CERT_PATH=str(tmp_path / "ca" / "root_ca.crt"),
        CRL_URL="http://crl",
        OCSP_URL=None,
        REVOCATION_LIST_FILE="/x/revoked.txt",
    )
    monkeypatch.setattr(cm, "get_config", lambda: SimpleNamespace(security=sec))
    m = cm.CertificateManager()
    assert m.intermediate_ca_cert_path == str(tmp_path / "ca" / "intermediate_ca.crt")
    assert m.revocation_list_file == "/x/revoked.txt"
    assert m._revocation_checker.crl_url == "http://crl"
    sec.CA_CERT_PATH = None
    assert cm.CertificateManager().intermediate_ca_cert_path is None


def test_require_client_auth():
    ext = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])
    with pytest.raises(ValueError):
        cm._require_client_auth(None, None, ext)
    ok = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])
    assert cm._require_client_auth(None, None, ok) is None
