from __future__ import annotations

import ssl
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    cov_audit,
    cov_ca,
    cov_ready_ca,
    key_pem,
    make_ca,
    make_ec_key,
    make_leaf,
    pem,
)
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import ocsp

from api.certificates import ocsp_staple
from api.certificates import ssl_manager as sm


def _write_server(ca_result, cert_path: Path, key_path: Path):
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_text(ca_result["certificate"])
    key_path.write_text(ca_result["private_key"])


def test_apply_strict_tls_options_sets_flags():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    out = sm.apply_strict_tls_options(ctx)
    assert out is ctx
    assert ctx.options & ssl.OP_NO_TICKET
    assert ctx.options & ssl.OP_NO_COMPRESSION


def test_apply_strict_tls_options_tolerates_refusals():
    fake = MagicMock()
    fake.options = 0
    fake.set_ciphersuites.side_effect = ssl.SSLError("no")
    fake.set_groups.side_effect = ssl.SSLError("no")
    sm.apply_strict_tls_options(fake)
    assert fake.options & ssl.OP_NO_TICKET
    bare = SimpleNamespace(options=0)
    sm.apply_strict_tls_options(bare)
    assert bare.options & ssl.OP_NO_COMPRESSION


def test_strict_groups_composition(monkeypatch):
    monkeypatch.setattr(sm, "HAS_SECP384R1_MLKEM1024", True)
    assert "SecP384r1MLKEM1024" in sm._compute_strict_tls_groups()
    monkeypatch.setattr(sm, "HAS_SECP384R1_MLKEM1024", False)
    groups = sm._compute_strict_tls_groups().split(":")
    assert groups[0] == "X25519MLKEM768" and "SecP384r1MLKEM1024" not in groups


def test_probe_secp384r1(monkeypatch):
    class Ctx:
        def set_groups(self, g):
            raise ssl.SSLError("unknown group")

    monkeypatch.setattr(sm.ssl, "create_default_context", lambda: Ctx())
    assert sm._probe_secp384r1_mlkem1024() is False
    monkeypatch.setattr(sm.ssl, "create_default_context", lambda: SimpleNamespace())
    assert sm._probe_secp384r1_mlkem1024() is False
    monkeypatch.setattr(
        sm.ssl,
        "create_default_context",
        lambda: SimpleNamespace(set_groups=lambda g: None),
    )
    assert sm._probe_secp384r1_mlkem1024() is True


def test_parse_declared_and_drift_check(tmp_path, caplog):
    conf = tmp_path / "tls.conf"
    conf.write_text(
        'tls_1_3_ciphers = [\n "TLS_AES_256_GCM_SHA384"\n]\n'
        'ecdh_curves = [\n "X25519"\n]\n'
    )
    assert sm._parse_declared_tls13_ciphers(conf) == ["TLS_AES_256_GCM_SHA384"]
    assert sm._parse_declared_groups(conf) == ["X25519"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with caplog.at_level("WARNING"):
        sm.validate_tls_posture_against_declared(ctx, conf)
    text = caplog.text
    assert "cipher posture drift" in text
    assert "named-group posture drift" in text
    assert "TLS hardening drift" in text

    matching = tmp_path / "match.conf"
    ciphers = ", ".join(f'"{c}"' for c in sm.STRICT_TLS13_CIPHERSUITES.split(":"))
    groups = ", ".join(f'"{g}"' for g in sm.STRICT_TLS_GROUPS.split(":"))
    matching.write_text(f"tls_1_3_ciphers = [{ciphers}]\necdh_curves = [{groups}]\n")
    caplog.clear()
    hardened = sm.apply_strict_tls_options(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    with caplog.at_level("INFO"):
        sm.validate_tls_posture_against_declared(hardened, matching)
    assert "match declared" in caplog.text and "drift" not in caplog.text

    assert sm._parse_declared_tls13_ciphers(tmp_path / "none") is None
    assert sm._parse_declared_groups(tmp_path / "none") is None
    empty = tmp_path / "empty.conf"
    empty.write_text("nothing here")
    assert sm._parse_declared_tls13_ciphers(empty) is None
    assert sm._parse_declared_groups(empty) is None
    sm.validate_tls_posture_against_declared(ctx, empty)


def test_drift_check_default_path_and_unreadable(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sm.validate_tls_posture_against_declared(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    d = tmp_path / "dir.conf"
    d.mkdir()
    assert sm._parse_declared_tls13_ciphers(d) is None
    assert sm._parse_declared_groups(d) is None


@pytest.fixture
def pq_globals(monkeypatch):
    monkeypatch.setattr(sm, "_PQ_SSL_CONTEXT", None)
    monkeypatch.setattr(sm, "_PQ_SSL_BUILD_ERROR", None)
    monkeypatch.setattr(sm, "_PQ_CONTEXT_REGISTRY", {})
    from api.certificates import openssl_cli

    calls = []
    monkeypatch.setattr(
        openssl_cli,
        "migrate_pq_key_passphrase",
        lambda path, pw: calls.append(path),
    )
    return calls


def _pq_leaf_files(tmp_path, passphrase: bytes):
    from api.certificates.openssl_cli import cli_passphrase

    ca_cert, ca_key = make_ca()
    leaf, key = make_leaf(ca_cert, ca_key, san=["admin-pq.gadnet.lan"], client=False)
    cert_path = tmp_path / "pq.crt"
    key_path = tmp_path / "pq.key"
    cert_path.write_bytes(pem(leaf) + pem(ca_cert))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(cli_passphrase(passphrase)),
        )
    )
    return cert_path, key_path


def test_build_pq_context_success_and_failure(tmp_path, pq_globals):
    pw = b"\x01" * 32
    cert, key = _pq_leaf_files(tmp_path, pw)
    ctx = sm.build_pq_ssl_context(str(cert), str(key), pw)
    assert isinstance(ctx, ssl.SSLContext)
    assert sm.get_pq_ssl_context() is ctx and sm.get_pq_ssl_build_error() is None
    assert pq_globals == [key]
    assert sm.probe_pq_ssl_context(str(cert), str(key), pw) is None

    wrong = sm.build_pq_ssl_context(str(cert), str(key), b"\x02" * 32)
    assert wrong is None
    assert "could not be loaded" in sm.get_pq_ssl_build_error()
    missing = sm.probe_pq_ssl_context(str(tmp_path / "x"), str(key), pw)
    assert "not found" in missing


def test_migrate_pq_leaf_key_swallows_errors(monkeypatch, tmp_path):
    from api.certificates import openssl_cli

    def boom(path, pw):
        raise RuntimeError("no cli")

    monkeypatch.setattr(openssl_cli, "migrate_pq_key_passphrase", boom)
    sm._migrate_pq_leaf_key(tmp_path / "k", b"x")
    with pytest.raises(sm.PQContextBuildError):
        sm._build_pq_context_or_raise(str(tmp_path / "c"), str(tmp_path / "k"), b"x")


def test_probe_configured_pq_listener(tmp_path, monkeypatch, pq_globals, cov_ca):
    pw = cov_ca._get_or_create_key_passphrase()
    cert, key = _pq_leaf_files(tmp_path, pw)
    sec = SimpleNamespace(
        CA_PQ_SERVER_CERT_PATH=str(cert), CA_PQ_SERVER_KEY_PATH=str(key)
    )
    monkeypatch.setattr(
        "api.core.config.get_config", lambda: SimpleNamespace(security=sec)
    )
    from api.certificates import internal_ca

    monkeypatch.setattr(internal_ca, "InternalCAManager", lambda: cov_ca)
    assert sm.probe_configured_pq_listener() is None
    monkeypatch.setattr(
        cov_ca,
        "_get_or_create_key_passphrase",
        MagicMock(side_effect=RuntimeError("no keypass")),
    )
    assert "passphrase unavailable" in sm.probe_configured_pq_listener()


def test_sni_callback_switches_context(pq_globals):
    classical = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    pq_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sm.install_pq_sni_callback(classical, pq_ctx, frozenset({"Admin-PQ.gadnet.lan"}))
    assert {"admin-pq.gadnet.lan": pq_ctx} == sm._PQ_CONTEXT_REGISTRY
    cb = classical.sni_callback
    obj = SimpleNamespace(context=classical)
    assert cb(obj, "ADMIN-PQ.gadnet.lan", classical) is None
    assert obj.context is pq_ctx
    other = SimpleNamespace(context=classical)
    cb(other, "admin.gadnet.lan", classical)
    assert other.context is classical
    cb(other, None, classical)

    class Exploding:
        @property
        def context(self):
            return None

        @context.setter
        def context(self, value):
            raise RuntimeError("bad")

    assert cb(Exploding(), "admin-pq.gadnet.lan", classical) is None
    sm.register_pq_context_for_host("", pq_ctx)
    assert "" not in sm._PQ_CONTEXT_REGISTRY

    class NoSni:
        @property
        def sni_callback(self):
            return None

        @sni_callback.setter
        def sni_callback(self, value):
            raise NotImplementedError("no")

    sm.install_pq_sni_callback(NoSni(), pq_ctx, frozenset())


def test_apply_ocsp_stapling(monkeypatch):
    monkeypatch.setattr(sm, "_OCSP_STAPLE_UNAVAILABLE_LOGGED", False)
    monkeypatch.setattr(sm, "_OCSP_STAPLE_CACHE", {})
    assert sm.apply_ocsp_stapling(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), "x") is (
        False
    )
    assert sm._OCSP_STAPLE_UNAVAILABLE_LOGGED is True
    registered = {}
    fake = SimpleNamespace(
        set_ocsp_response_callback=lambda cb: registered.setdefault("cb", cb)
    )
    assert sm.apply_ocsp_stapling(fake, Path("server.pem")) is True
    cb = registered["cb"]
    assert cb(None) == b""
    sm._OCSP_STAPLE_CACHE["server.pem"] = sm._StapledOCSP(b"DER", 1.0)
    assert cb(None) == b"DER"


async def test_refresh_ocsp_staple(monkeypatch):
    monkeypatch.setattr(sm, "_OCSP_STAPLE_CACHE", {})
    monkeypatch.setattr(ocsp_staple, "build_self_ocsp_response", lambda p: b"")
    assert await sm.refresh_ocsp_staple("s.pem") is False
    monkeypatch.setattr(ocsp_staple, "build_self_ocsp_response", lambda p: b"RESP")
    assert await sm.refresh_ocsp_staple("s.pem") is True
    assert sm._OCSP_STAPLE_CACHE["s.pem"].response == b"RESP"

    def boom(p):
        raise RuntimeError("x")

    monkeypatch.setattr(ocsp_staple, "build_self_ocsp_response", boom)
    assert await sm.refresh_ocsp_staple("s.pem") is False
    assert sm._OCSP_STAPLE_CACHE["s.pem"].response == b"RESP"


async def test_build_self_ocsp_response_real(cov_ready_ca, tmp_path, monkeypatch):
    ca = cov_ready_ca
    monkeypatch.setattr(ocsp_staple, "CA_DIR", ca.ca_dir)
    res = await ca.generate_server_certificate(common_name="router.lan")
    server = tmp_path / "server.pem"
    server.write_text(res["certificate"])
    der = ocsp_staple.build_self_ocsp_response(server)
    resp = ocsp.load_der_ocsp_response(der)
    assert resp.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL
    assert resp.certificate_status == ocsp.OCSPCertStatus.GOOD
    assert resp.serial_number == res["serial_number"]
    inter = x509.load_pem_x509_certificate(ca.intermediate_ca_cert.read_bytes())
    inter.public_key().verify(
        resp.signature,
        resp.tbs_response_bytes,
        __import__(
            "cryptography.hazmat.primitives.asymmetric.ec", fromlist=["ECDSA"]
        ).ECDSA(resp.signature_hash_algorithm),
    )

    assert ocsp_staple.build_self_ocsp_response(tmp_path / "missing.pem") == b""
    server.write_text("junk")
    assert ocsp_staple.build_self_ocsp_response(server) == b""
    server.write_text(res["certificate"])
    (ca.ca_dir / ".keypass").write_bytes(b"wrong" * 7)
    assert ocsp_staple.build_self_ocsp_response(server) == b""
    monkeypatch.setattr(ocsp_staple, "CA_DIR", tmp_path / "nowhere")
    assert ocsp_staple.build_self_ocsp_response(server) == b""


@pytest.fixture
def dyn(cov_ready_ca):
    return sm.DynamicSSLManager(ca_manager=cov_ready_ca)


async def test_dynamic_generates_and_validates(dyn, cov_ready_ca):
    assert (await dyn._check_current_cert())["reason"] == "not_found"
    out = await dyn.get_active_certificate()
    assert out["valid"] is True and out["renewed"] is True
    assert dyn.current_cert_hash and len(dyn.current_cert_hash) == 64
    again = await dyn.get_active_certificate()
    assert again["valid"] is True and "renewed" not in again
    ctx = dyn.get_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_OPTIONAL
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2

    served = x509.load_pem_x509_certificate(dyn.cert_path.read_bytes())
    assert (
        cov_ready_ca._revoke_certificate_in_ledger(served.serial_number, "unspecified")
        is not None
    )
    assert (await dyn._check_current_cert())["reason"] == "revoked"


async def test_dynamic_check_reasons(dyn, cov_ready_ca):
    ca = cov_ready_ca
    dyn.cert_path.parent.mkdir(parents=True, exist_ok=True)
    dyn.cert_path.write_text("x")
    assert (await dyn._check_current_cert())["reason"] == "key_not_found"
    dyn.key_path.write_text("k")
    assert (await dyn._check_current_cert())["reason"].startswith("error:")

    ca_cert, ca_key = make_ca()
    expired, _ = make_leaf(ca_cert, ca_key, days=-1, not_before_days=-3)
    dyn.cert_path.write_bytes(pem(expired))
    assert (await dyn._check_current_cert())["reason"] == "expired"
    future, _ = make_leaf(ca_cert, ca_key, not_before_days=3)
    dyn.cert_path.write_bytes(pem(future))
    assert (await dyn._check_current_cert())["reason"] == "not_yet_valid"
    dyn.cert_path.write_bytes(pem(ca_cert))
    assert (await dyn._check_current_cert())["reason"] == (
        "self_signed_needs_ca_signature"
    )
    foreign, _ = make_leaf(ca_cert, ca_key)
    dyn.cert_path.write_bytes(pem(foreign))
    assert (await dyn._check_current_cert())["reason"] == "not_signed_by_ca"
    res = await ca.generate_server_certificate(
        common_name="nas.lan", include_default_sans=False
    )
    _write_server(res, dyn.cert_path, dyn.key_path)
    out = await dyn._check_current_cert()
    assert out["reason"] == "missing_san" and out["missing"]


async def test_dynamic_self_signed_without_ca(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    d = sm.DynamicSSLManager()
    d.cert_path.parent.mkdir(parents=True, exist_ok=True)
    ca_cert, ca_key = make_ca()
    d.cert_path.write_bytes(pem(ca_cert))
    d.key_path.write_bytes(key_pem(ca_key))
    out = await d._check_current_cert()
    assert out["reason"] == "not_signed_by_ca"
    assert (await d._generate_new_certificate())["reason"] == "ca_manager_unavailable"


async def test_dynamic_generation_failures(dyn, monkeypatch):
    monkeypatch.setattr(
        dyn.ca_manager,
        "generate_server_certificate",
        AsyncMock(return_value={"success": False, "errors": ["e"]}),
    )
    out = await dyn._generate_new_certificate()
    assert out == {"valid": False, "reason": "generation_failed", "errors": ["e"]}
    monkeypatch.setattr(
        dyn.ca_manager,
        "generate_server_certificate",
        AsyncMock(side_effect=RuntimeError("cpu")),
    )
    assert (await dyn._generate_new_certificate())["reason"] == "error: cpu"


async def test_dynamic_revocation_lookup_error(dyn, monkeypatch):
    monkeypatch.setattr(
        dyn.ca_manager,
        "get_certificate_by_serial",
        AsyncMock(side_effect=RuntimeError("io")),
    )
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key)
    out = await dyn._check_revocation_status(leaf)
    assert out == {"revoked": True, "error": "io"}
    dyn.ca_manager = SimpleNamespace()
    assert await dyn._check_revocation_status(leaf) == {"revoked": False}


async def test_dynamic_is_signed_error(dyn):
    dyn.cert_path.parent.mkdir(parents=True, exist_ok=True)
    dyn.cert_path.write_text("junk")
    assert await dyn.is_signed_by_internal_ca() is False
    assert dyn._compute_cert_hash() is not None
    dyn.cert_path.unlink()
    assert dyn._compute_cert_hash() is None


async def test_ssl_context_without_ca(tmp_path, monkeypatch, cov_ready_ca):
    d = sm.DynamicSSLManager(ca_manager=cov_ready_ca)
    assert d.get_ssl_context() is None
    await d._generate_new_certificate()
    d.ca_cert_path = tmp_path / "none" / "root_ca.crt"
    monkeypatch.delenv("GADNET_ALLOW_NO_MTLS", raising=False)
    assert d.get_ssl_context() is None
    monkeypatch.setenv("GADNET_ALLOW_NO_MTLS", "1")
    ctx = d.get_ssl_context()
    assert ctx.verify_mode == ssl.CERT_NONE


async def test_ssl_context_skips_small_and_bad_ca(tmp_path, monkeypatch, cov_ready_ca):
    d = sm.DynamicSSLManager(ca_manager=cov_ready_ca)
    await d._generate_new_certificate()
    ca_dir = tmp_path / "cadir"
    ca_dir.mkdir()
    (ca_dir / "ca-bundle.crt").write_text("tiny")
    (ca_dir / "root_ca.crt").write_text("x" * 200)
    d.ca_cert_path = ca_dir / "root_ca.crt"
    monkeypatch.setenv("GADNET_ALLOW_NO_MTLS", "true")
    ctx = d.get_ssl_context()
    assert ctx.verify_mode == ssl.CERT_NONE


def test_singletons(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sm, "_ssl_manager", None)
    first = sm.get_ssl_manager()
    assert sm.get_ssl_manager() is first
    second = sm.init_ssl_manager(ca_manager="ca")
    assert sm.get_ssl_manager() is second and second.ca_manager == "ca"


def test_production_paths(monkeypatch):
    monkeypatch.setattr(sm, "IS_WINDOWS", False)
    monkeypatch.setattr(sm, "IS_DEVELOPMENT", False)
    d = sm.DynamicSSLManager()
    assert d.cert_path == Path("/etc/gadnet/certs/server.pem")
    assert d.intermediate_ca_path == Path("/etc/gadnet/ca/intermediate_ca.crt")
