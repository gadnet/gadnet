from __future__ import annotations

import os
import ssl
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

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
    pem,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import api.certificates as certs_pkg
from api.certificates import (
    algorithms,
    ca_bundle,
    client_ca_names,
    issuer,
    mtls_mode,
    provisioning,
    tls_peer,
    utils,
)

@pytest.fixture
def prod_utils(monkeypatch):
    monkeypatch.setattr(utils, "IS_WINDOWS", False)
    monkeypatch.setattr(utils, "IS_DEVELOPMENT", False)
    calls = []
    monkeypatch.setattr(utils, "priv_chown", lambda o, p: calls.append(("chown", o, p)))
    monkeypatch.setattr(utils, "priv_chmod", lambda m, p: calls.append(("chmod", m, p)))
    return calls


def _fake_stat(mode, uid=0):
    return SimpleNamespace(st_mode=mode, st_uid=uid)


def test_validate_key_permissions(monkeypatch, tmp_path):
    monkeypatch.setattr(utils.os, "stat", lambda p: _fake_stat(0o100640))
    assert utils._validate_key_permissions("k") is True
    monkeypatch.setattr(utils.os, "stat", lambda p: _fake_stat(0o100640, uid=1000))
    assert utils._validate_key_permissions("k") is True
    monkeypatch.setattr(utils.os, "stat", lambda p: _fake_stat(0o100644))
    with pytest.raises(ValueError, match="world-readable"):
        utils._validate_key_permissions("k")
    monkeypatch.setattr(utils.os, "stat", lambda p: _fake_stat(0o100642))
    with pytest.raises(ValueError, match="world-writable"):
        utils._validate_key_permissions("k")

    def missing(p):
        raise FileNotFoundError(p)

    monkeypatch.setattr(utils.os, "stat", missing)
    assert utils._validate_key_permissions("k") is False

    def denied(p):
        raise PermissionError(p)

    monkeypatch.setattr(utils.os, "stat", denied)
    assert utils._validate_key_permissions("k") is False


def test_fix_cert_permissions_production(prod_utils, monkeypatch):
    monkeypatch.setattr(utils, "_validate_key_permissions", lambda p: True)
    utils._fix_cert_permissions("/etc/gadnet/certs/k", "/etc/gadnet/certs/c")
    assert prod_utils == [
        ("chown", "root:gadnet", "/etc/gadnet/certs/k"),
        ("chown", "root:gadnet", "/etc/gadnet/certs/c"),
        ("chmod", "640", "/etc/gadnet/certs/k"),
        ("chmod", "644", "/etc/gadnet/certs/c"),
    ]

    def bad(p):
        raise ValueError("world readable")

    monkeypatch.setattr(utils, "_validate_key_permissions", bad)
    with pytest.raises(ValueError):
        utils._fix_cert_permissions("k", "c")

    def denied(owner, path):
        raise utils.PrivilegedOperationError("op", 1, "denied")

    monkeypatch.setattr(utils, "priv_chown", denied)
    utils._fix_cert_permissions("k", "c")


def test_fix_cert_dir_permissions(prod_utils, monkeypatch, tmp_path):
    utils._fix_cert_dir_permissions("/etc/gadnet/certs")
    assert prod_utils[-1] == ("chmod", "750", "/etc/gadnet/certs")

    def denied(owner, path):
        raise utils.PrivilegedOperationError("op", 1, "denied")

    monkeypatch.setattr(utils, "priv_chown", denied)
    chmods = []
    monkeypatch.setattr(utils.os, "chmod", lambda p, m: chmods.append((p, m)))
    utils._fix_cert_dir_permissions(str(tmp_path))
    assert chmods == [(str(tmp_path), 0o750)]


def test_dev_mode_permission_helpers_are_noops(monkeypatch):
    called = MagicMock()
    monkeypatch.setattr(utils, "priv_chown", called)
    utils._fix_cert_permissions("k", "c")
    utils._fix_cert_dir_permissions("d")
    called.assert_not_called()


def test_privileged_path_and_io_production(prod_utils, monkeypatch):
    with pytest.raises(ValueError, match="Path traversal"):
        utils._validate_privileged_path("/tmp/evil")
    with pytest.raises(ValueError, match="Path traversal"):
        utils._validate_privileged_path("/etc/gadnet/ca-other/root_ca.crt")
    utils._validate_privileged_path("/etc/gadnet/ca/root_ca.crt")
    written = {}
    monkeypatch.setattr(
        utils,
        "priv_write",
        lambda p, d, mode, owner: written.update(
            path=p, data=d, mode=mode, owner=owner
        ),
    )
    utils._write_file_privileged("/etc/gadnet/ca/x.crt", b"data", mode="640")
    assert written == {
        "path": "/etc/gadnet/ca/x.crt",
        "data": b"data",
        "mode": "640",
        "owner": "root:gadnet",
    }
    monkeypatch.setattr(utils, "priv_read", lambda p: b"content")
    assert utils._read_file_privileged("/etc/gadnet/ca/x.crt") == b"content"

    def boom(p):
        raise OSError("io")

    monkeypatch.setattr(utils, "priv_read", boom)
    with pytest.raises(OSError):
        utils._read_file_privileged("/etc/gadnet/ca/x.crt")


def test_write_file_size_limit_and_dev_io(tmp_path):
    with pytest.raises(ValueError, match="exceeds maximum"):
        utils._write_file_privileged(str(tmp_path / "x"), b"x" * 10, max_size=5)
    target = tmp_path / "nested" / "f.bin"
    utils._write_file_privileged(str(target), b"abc")
    assert utils._read_file_privileged(str(target)) == b"abc"
    with pytest.raises(FileNotFoundError):
        utils._read_file_privileged(str(tmp_path / "missing"))
    (tmp_path / "dir").mkdir()
    with pytest.raises(OSError):
        utils._write_file_privileged(str(tmp_path / "dir"), b"x")


def _leaf_with(ku=None, eku=None, bc=None):
    ca_cert, ca_key = make_ca()
    k = make_ec_key()
    import datetime as dt

    from _cov_certificates_helpers import now

    b = (
        x509.CertificateBuilder()
        .subject_name(ca_cert.subject)
        .issuer_name(ca_cert.subject)
        .public_key(k.public_key())
        .serial_number(1)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
    )
    if ku is not None:
        b = b.add_extension(ku, True)
    if eku is not None:
        b = b.add_extension(eku, False)
    if bc is not None:
        b = b.add_extension(bc, True)
    return b.sign(ca_key, hashes.SHA256())


def _ku(ds=True, cert_sign=False):
    return x509.KeyUsage(ds, False, False, False, False, cert_sign, False, False, False)


def test_certificate_validator():
    v = utils.CertificateValidator
    assert v.is_ca_certificate(_leaf_with()) is False
    assert v.is_ca_certificate(_leaf_with(bc=x509.BasicConstraints(True, None)))
    assert v.validate_key_usage(_leaf_with()) is False
    assert v.validate_key_usage(_leaf_with(ku=_ku())) is True
    assert v.validate_key_usage(_leaf_with(ku=_ku(ds=False))) is False
    assert v.validate_key_usage(_leaf_with(ku=_ku(cert_sign=True))) is False
    assert v.validate_extended_key_usage(_leaf_with()) is True
    server_only = x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])
    assert v.validate_extended_key_usage(_leaf_with(eku=server_only)) is False
    assert v.validate_certificate_policies(_leaf_with()) is True


class _Transport:
    def __init__(self, peercert=True, ssl_object=None):
        self._peer = peercert
        self._obj = ssl_object

    def get_extra_info(self, name):
        return {"peercert": self._peer, "ssl_object": self._obj}[name]


def test_get_tls_peer_cert_pem():
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key)
    der = leaf.public_bytes(serialization.Encoding.DER)
    obj = SimpleNamespace(getpeercert=lambda binary_form: der)
    req = SimpleNamespace(scope={"transport": _Transport(True, obj)})
    assert tls_peer.get_tls_peer_cert_pem(req) == pem(leaf).decode()
    assert tls_peer.get_tls_peer_cert_pem(SimpleNamespace(scope={})) is None
    no_peer = SimpleNamespace(scope={"transport": _Transport(None, obj)})
    assert tls_peer.get_tls_peer_cert_pem(no_peer) is None
    no_obj = SimpleNamespace(scope={"transport": _Transport(True, None)})
    assert tls_peer.get_tls_peer_cert_pem(no_obj) is None
    empty = SimpleNamespace(getpeercert=lambda binary_form: b"")
    req_empty = SimpleNamespace(scope={"transport": _Transport(True, empty)})
    assert tls_peer.get_tls_peer_cert_pem(req_empty) is None
    junk = SimpleNamespace(getpeercert=lambda binary_form: b"junk")
    assert (
        tls_peer.get_tls_peer_cert_pem(
            SimpleNamespace(scope={"transport": _Transport(True, junk)})
        )
        is None
    )


async def test_verify_peer_cert_for(monkeypatch):
    ca_cert, ca_key = make_ca()
    leaf, _ = make_leaf(ca_cert, ca_key, serial=55)
    p = pem(leaf).decode()
    f = tls_peer.verify_peer_cert_for
    assert await f("junk", "55", None) == (False, "certificate_unparsable")
    assert await f(p, "56", None) == (False, "certificate_serial_mismatch")
    assert await f(p, "55", None) == (False, "certificate_identity_missing")
    old, _ = make_leaf(ca_cert, ca_key, serial=57, days=-1, not_before_days=-3)
    assert await f(pem(old).decode(), "57", None) == (False, "certificate_expired")
    future, _ = make_leaf(ca_cert, ca_key, serial=58, not_before_days=2)
    assert await f(pem(future).decode(), "58", None) == (
        False,
        "certificate_not_yet_valid",
    )
    fake_mgr = SimpleNamespace(verify_certificate=AsyncMock(return_value=False))
    monkeypatch.setattr("api.certificates.manager.certificate_manager", fake_mgr)
    assert await f(p, "55", "alice") == (False, "certificate_chain_verification_failed")
    fake_mgr.verify_certificate = AsyncMock(return_value=True)
    assert await f(p, "55", "alice") == (True, None)
    fake_mgr.verify_certificate = AsyncMock(side_effect=RuntimeError("x"))
    assert await f(p, "55", "alice") == (False, "certificate_verification_error")


async def test_verify_peer_cert_against_real_manager(cov_ready_ca, monkeypatch):
    from api.certificates import manager as cm

    monkeypatch.setattr(cm, "db", FakeDb())
    real = cm.CertificateManager()
    monkeypatch.setattr("api.certificates.manager.certificate_manager", real)
    res = await cov_ready_ca.sign_csr(csr_pem("admin.lan"), client_only=True)
    leaf_pem = res["certificate"].split("-----END CERTIFICATE-----")[0] + (
        "-----END CERTIFICATE-----\n"
    )
    serial = str(res["serial_number"])
    assert await tls_peer.verify_peer_cert_for(leaf_pem, serial, "admin.lan") == (
        True,
        None,
    )
    assert (await tls_peer.verify_peer_cert_for(leaf_pem, serial, "eve.lan"))[0] is (
        False
    )


class _FakeFn:
    def __init__(self, ret):
        self.ret = ret
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        return self.ret(*args) if callable(self.ret) else self.ret


def _fake_lib(ctx, names=1234):
    lib = SimpleNamespace()
    lib.SSL_CTX_get_verify_mode = _FakeFn(int(ctx.verify_mode))
    lib.SSL_CTX_get_options = _FakeFn(int(ctx.options))
    lib.SSL_load_client_CA_file = _FakeFn(names)
    lib.SSL_CTX_set_client_CA_list = _FakeFn(None)
    return lib


def test_advertise_client_ca_names(monkeypatch, tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(pem(make_ca()[0]))
    monkeypatch.setattr(client_ca_names, "_ssl_ctx_pointer", lambda c: 0xABC)
    lib = _fake_lib(ctx)
    monkeypatch.setattr(client_ca_names, "_libssl", lambda: lib)
    assert client_ca_names.advertise_client_ca_names(ctx, str(ca_file)) is True
    assert lib.SSL_CTX_set_client_CA_list.calls == [(0xABC, 1234)]
    assert lib.SSL_load_client_CA_file.calls == [(os.fsencode(str(ca_file)),)]

    lib.SSL_load_client_CA_file = _FakeFn(0)
    assert client_ca_names.advertise_client_ca_names(ctx, str(ca_file)) is False
    lib = _fake_lib(ctx)
    lib.SSL_CTX_get_options = _FakeFn(12345)
    monkeypatch.setattr(client_ca_names, "_libssl", lambda: lib)
    assert client_ca_names.advertise_client_ca_names(ctx, str(ca_file)) is False
    lib.SSL_CTX_get_verify_mode = _FakeFn(99)
    assert client_ca_names.advertise_client_ca_names(ctx, str(ca_file)) is False
    assert client_ca_names.advertise_client_ca_names(ctx, str(tmp_path / "x")) is False

    def boom():
        raise RuntimeError("ctypes")

    monkeypatch.setattr(client_ca_names, "_libssl", boom)
    assert client_ca_names.advertise_client_ca_names(ctx, str(ca_file)) is False


def test_libssl_and_pointer(monkeypatch):
    monkeypatch.setattr(client_ca_names.os, "name", "nt")
    assert client_ca_names._libssl() is None
    monkeypatch.setattr(client_ca_names.os, "name", "posix")
    loaded = []

    def cdll(name):
        loaded.append(name)
        if name.endswith(".3"):
            raise OSError("nope")
        return "LIB"

    monkeypatch.setattr(client_ca_names.ctypes, "CDLL", cdll)
    monkeypatch.setattr(
        client_ca_names.ctypes.util, "find_library", lambda n: "libssl.so"
    )
    monkeypatch.setattr(client_ca_names.ssl, "OPENSSL_VERSION_INFO", (3, 0, 0, 0, 0))
    assert client_ca_names._libssl() == "LIB"
    assert loaded == ["libssl.so.3", "libssl.so"]
    monkeypatch.setattr(client_ca_names.ctypes.util, "find_library", lambda n: None)
    assert client_ca_names._libssl() is None

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    assert client_ca_names._ssl_ctx_pointer(ctx)
    monkeypatch.setattr(
        client_ca_names.sys, "implementation", SimpleNamespace(name="pypy")
    )
    assert client_ca_names._ssl_ctx_pointer(ctx) is None


def test_override_reading(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert mtls_mode.read_override(True) is None
    (tmp_path / "config").mkdir()
    f = tmp_path / "config" / "mtls_enabled"
    f.write_text("1\n")
    assert mtls_mode.read_override(True) is True
    f.write_text("0")
    assert mtls_mode.read_override(True) is False
    f.write_text("maybe")
    assert mtls_mode.read_override(True) is None
    f.unlink()
    f.mkdir()
    assert mtls_mode.read_override(True) is None
    assert mtls_mode.override_path(False) == Path("/etc/gadnet/config/mtls_enabled")


async def test_resolve_mtls_mode_branches(monkeypatch, tmp_path):
    state = tmp_path / "kind"
    monkeypatch.setattr(mtls_mode, "admin_kind_state_path", lambda: state)
    monkeypatch.setattr(mtls_mode, "read_override", lambda debug: None)
    for kind, expected in (
        ("none", (False, "auto:no-admin")),
        ("certificate", (True, "auto:certificate-admin")),
        ("passkey", (False, "auto:passkey-admin")),
        ("unusable", (False, "auto:admin-without-authenticator")),
    ):
        monkeypatch.setattr(
            mtls_mode, "_resolve_admin_kind", AsyncMock(return_value=kind)
        )
        d = await mtls_mode.resolve_mtls_mode(None, debug_mode=False)
        assert (d.enabled, d.reason) == expected
        assert state.read_text() == kind + "\n"
    monkeypatch.setattr(
        mtls_mode, "_resolve_admin_kind", AsyncMock(side_effect=RuntimeError("redis"))
    )
    d = await mtls_mode.resolve_mtls_mode(None, debug_mode=True)
    assert d.reason == "auto:error"
    monkeypatch.setattr(mtls_mode, "read_override", lambda debug: True)
    assert (await mtls_mode.resolve_mtls_mode(None, True)).reason == "override:on"
    monkeypatch.setattr(mtls_mode, "read_override", lambda debug: False)
    assert (await mtls_mode.resolve_mtls_mode(None, True)).reason == "override:off"


def test_record_admin_kind_tolerates_errors(monkeypatch, tmp_path):
    monkeypatch.setattr(
        mtls_mode, "admin_kind_state_path", lambda: tmp_path / "nodir" / "kind"
    )
    mtls_mode._record_admin_kind("passkey", debug_mode=False)
    assert not (tmp_path / "nodir").exists()


async def test_resolve_admin_kind(monkeypatch):
    from api.auth.services import admin_authenticator

    db = MagicMock()
    db.get = AsyncMock(return_value=None)
    assert await mtls_mode._resolve_admin_kind(db) == "none"
    db.get = AsyncMock(return_value={"username": "root"})
    db.get_user_safe = AsyncMock(return_value={"username": "root"})
    monkeypatch.setattr(
        admin_authenticator,
        "admin_authenticator_kind",
        AsyncMock(return_value="passkey"),
    )
    assert await mtls_mode._resolve_admin_kind(db) == "passkey"
    monkeypatch.setattr(
        admin_authenticator, "admin_authenticator_kind", AsyncMock(return_value=None)
    )
    assert await mtls_mode._resolve_admin_kind(db) == "unusable"


def test_decision_state(monkeypatch):
    monkeypatch.setattr(mtls_mode, "_DECISION", None)
    assert mtls_mode.mtls_active() is False and mtls_mode.decision() is None
    mtls_mode.set_decision(mtls_mode.MtlsDecision(True, "override:on"))
    assert mtls_mode.mtls_active() is True
    assert mtls_mode.decision().reason == "override:on"


def test_admin_kind_state_path_from_config(monkeypatch):
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None: "/x/kind"
    )
    assert mtls_mode.admin_kind_state_path() == Path("/x/kind")


def test_ensure_ca_bundle_sync(tmp_path, monkeypatch):
    from api.infrastructure.system import privileged

    ca_dir = tmp_path / "ca"
    ca_dir.mkdir()
    bundle = tmp_path / "bundle.crt"
    sec = SimpleNamespace(CA_DIR=str(ca_dir), CA_BUNDLE_PATH=str(bundle))
    monkeypatch.setattr(ca_bundle, "get_config", lambda: SimpleNamespace(security=sec))
    assert ca_bundle.ensure_ca_bundle_sync() is False
    (ca_dir / "root_ca.crt").write_text("ROOT")
    (ca_dir / "intermediate_ca.crt").write_text("INTER")
    writes = []
    monkeypatch.setattr(
        privileged,
        "priv_write",
        lambda p, c, mode, owner: writes.append((Path(p), c, mode, owner)),
    )
    assert ca_bundle.ensure_ca_bundle_sync() is True
    assert writes == [(bundle, "ROOT\nINTER", "644", "root:gadnet")]

    def denied(*a, **k):
        raise privileged.PrivilegedOperationError("op", 1, "denied")

    monkeypatch.setattr(privileged, "priv_write", denied)
    assert ca_bundle.ensure_ca_bundle_sync() is True
    assert bundle.read_text() == "ROOT\nINTER"
    monkeypatch.setattr(ca_bundle, "get_config", MagicMock(side_effect=RuntimeError()))
    assert ca_bundle.ensure_ca_bundle_sync() is False


async def test_provisioning_requires_csr(monkeypatch):
    monkeypatch.setattr(provisioning, "db", FakeDb())
    out = await provisioning.ProvisioningManager().issue_device_certificate(
        "alice", "AA:BB:CC:DD:EE:FF"
    )
    assert out["success"] is False and "CSR is required" in out["error"]


async def test_provisioning_issues_certificate(cov_ready_ca, monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(provisioning, "db", db)
    monkeypatch.setattr(provisioning, "get_internal_ca_manager", lambda: cov_ready_ca)
    out = await provisioning.ProvisioningManager().issue_device_certificate(
        "alice", "AA:BB:CC:DD:EE:FF", csr_pem=csr_pem("ignored.lan"), fingerprint="fp"
    )
    assert out["success"] is True
    assert out["common_name"] == "alice@aabbccddeeff"


def test_algorithm_parsing(monkeypatch):
    A = algorithms
    assert A.parse_signature_algorithm(None) is A.SignatureAlgorithm.CLASSICAL
    assert A.parse_signature_algorithm(" DUAL ") is A.SignatureAlgorithm.DUAL
    with pytest.raises(ValueError):
        A.parse_signature_algorithm("rsa")
    with pytest.raises(ValueError):
        A.parse_classical_key_algo("dsa")
    assert A.parse_classical_key_algo("RSA-2048") is A.ClassicalKeyAlgo.RSA_2048
    sec = SimpleNamespace(SERVER_KEY_ALGO="weird")
    monkeypatch.setattr(A, "get_config", lambda: SimpleNamespace(security=sec))
    assert A.default_classical_key_algo() is A.ClassicalKeyAlgo.EC_P384
    sec.SERVER_KEY_ALGO = "EC-P256"
    assert A.default_classical_key_algo() is A.ClassicalKeyAlgo.EC_P256


def test_pq_supported_layers(monkeypatch, tmp_path):
    from api.certificates import openssl_cli

    A = algorithms
    sec = SimpleNamespace(CA_PQ_ENABLED=False, CA_PQ_INTERMEDIATE_CERT_PATH=None)
    monkeypatch.setattr(A, "get_config", lambda: SimpleNamespace(security=sec))
    assert A.pq_supported() is False and A.pq_supported_reason() == "ca_pq_disabled"
    sec.CA_PQ_ENABLED = True
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: False)
    assert A.pq_supported() is False
    assert A.pq_supported_reason() == "openssl_cli_lacks_mldsa65"
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    assert A.pq_supported() is False
    assert A.pq_supported_reason() == "pq_intermediate_not_provisioned"
    inter = tmp_path / "i.crt"
    inter.write_text("x")
    sec.CA_PQ_INTERMEDIATE_CERT_PATH = str(inter)
    assert A.pq_supported() is True and A.pq_supported_reason() is None


async def test_issue_leaf_dispatch(cov_ready_ca, monkeypatch):
    monkeypatch.setattr(issuer, "pq_supported", lambda: False)
    monkeypatch.setattr(issuer, "pq_supported_reason", lambda: None)
    res = await issuer.issue_leaf(
        issuer.IssueLeafRequest(common_name="nas.lan", signature_algorithm="pq")
    )
    assert res.success is False and "pq_unavailable" in res.errors[0]

    res = await issuer.issue_leaf(
        issuer.IssueLeafRequest(
            common_name="nas.lan",
            san_domains=["files.lan"],
            classical_key_algo="ec-p256",
        )
    )
    assert res.success is True and res.classical_common_name == "nas.lan"
    leaf = x509.load_pem_x509_certificate(res.classical_cert_pem.encode())
    assert leaf.public_key().curve.name == "secp256r1"

    reserved = await issuer.issue_leaf(
        issuer.IssueLeafRequest(common_name="admin.gadnet.lan")
    )
    assert reserved.success is False and "reserved" in reserved.errors[0]

    outside = await issuer.issue_leaf(issuer.IssueLeafRequest(common_name="paypal.com"))
    assert outside.success is False

    from api.certificates import openssl_cli

    monkeypatch.setattr(issuer, "pq_supported", lambda: True)
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    cov_ready_ca.pq_intermediate_ca_cert.write_text("PQ-INTER")
    cov_ready_ca.pq_intermediate_ca_key.write_text("k")
    monkeypatch.setattr(
        openssl_cli, "genpkey_mldsa65", AsyncMock(side_effect=RuntimeError("cli"))
    )
    dual = await issuer.issue_leaf(
        issuer.IssueLeafRequest(
            common_name="nas.lan",
            signature_algorithm=algorithms.SignatureAlgorithm.DUAL,
        )
    )
    assert dual.success is False and dual.errors[0].startswith("Dual issuance")

    async def run_openssl(args, passphrase=None, **kw):
        Path(args[args.index("-out") + 1]).write_text("PQ-KEY")
        return SimpleNamespace(stdout=b"")

    monkeypatch.setattr(openssl_cli, "genpkey_mldsa65", AsyncMock())
    monkeypatch.setattr(openssl_cli, "gen_csr_mldsa65", AsyncMock(return_value=b"CSR"))
    monkeypatch.setattr(
        openssl_cli, "sign_csr_with_pq_intermediate", AsyncMock(return_value=b"PQ;")
    )
    monkeypatch.setattr(openssl_cli, "_run_openssl_async", run_openssl)
    pq = await issuer.issue_leaf(
        issuer.IssueLeafRequest(
            common_name="nas.lan", signature_algorithm=algorithms.SignatureAlgorithm.PQ
        )
    )
    assert pq.success and pq.pq_cert_pem == "PQ;PQ-INTER"
    assert pq.pq_key_pem == "PQ-KEY" and pq.classical_cert_pem is None


@pytest.mark.parametrize(
    "name",
    [
        "CertificateManager",
        "get_certificate_manager",
        "InternalCAManager",
        "get_internal_ca_manager",
        "internal_ca_manager",
        "CertificateRotationManager",
        "certificate_rotation_manager",
        "CertificateExpirationMonitor",
        "RevocationChecker",
        "DynamicSSLManager",
        "get_ssl_manager",
        "init_ssl_manager",
        "ACMEClient",
        "ACMEChallengeType",
        "ACMEOrderStatus",
        "ACMEAccount",
        "ACMEOrder",
        "_validate_key_permissions",
        "_fix_cert_permissions",
        "_fix_cert_dir_permissions",
        "_write_file_privileged",
        "_read_file_privileged",
        "CertificateValidator",
        "CertTool",
        "cert_tool",
        "CertIPBindingManager",
        "cert_ip_binding_manager",
    ],
)
def test_lazy_namespace_resolves(name):
    obj = certs_pkg.__getattr__(name)
    assert obj is not None
    assert name in certs_pkg.__all__


def test_lazy_namespace_certificate_manager_and_unknown():
    from api.certificates import manager

    assert certs_pkg.__getattr__("certificate_manager") is manager.certificate_manager
    with pytest.raises(AttributeError):
        certs_pkg.__getattr__("nope")
