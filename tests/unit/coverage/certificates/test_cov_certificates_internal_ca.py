from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_certificates_helpers import FakeDb, make_ec_key, now
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from api.certificates import internal_ca as ic

@pytest.fixture
def audit(monkeypatch):
    from api.infrastructure.logging import audit_logger as al

    mock = AsyncMock()
    monkeypatch.setattr(al.audit_logger, "log_security_event", mock)
    return mock


@pytest.fixture
def ca(tmp_path, monkeypatch, audit):
    monkeypatch.chdir(tmp_path)
    from api.certificates import device_identity

    monkeypatch.setattr(
        device_identity,
        "ensure_device_identity",
        AsyncMock(return_value={"action": "skipped", "warnings": []}),
    )
    mgr = ic.InternalCAManager()
    monkeypatch.setattr(mgr, "_ensure_pq_ca_chain", AsyncMock())
    return mgr


@pytest.fixture
async def ready_ca(ca):
    result = await ca.ensure_ca_infrastructure()
    assert result["success"] is True
    return ca


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(ic, "db", db)
    return db


def _csr(cn="nas.lan", sans=None, ips=None, key=None):
    key = key or make_ec_key()
    builder = x509.CertificateSigningRequestBuilder()
    if cn:
        builder = builder.subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        )
    else:
        builder = builder.subject_name(x509.Name([]))
    names = [x509.DNSName(s) for s in (sans or [])]
    import ipaddress

    names += [x509.IPAddress(ipaddress.ip_address(i)) for i in (ips or [])]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    csr = builder.sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM).decode()


def _self_signed(
    cn="nas.lan",
    sans=None,
    key=None,
    ca=False,
    nb=-1,
    na=30,
    issuer_cn=None,
):
    key = key or make_ec_key()
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    issuer = (
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
        if issuer_cn
        else subj
    )
    b = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() + dt.timedelta(days=nb))
        .not_valid_after(now() + dt.timedelta(days=na))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    )
    if sans:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False
        )
    cert = b.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_leaf_key_usage_by_key_type():
    ku_ec = ic._leaf_key_usage(make_ec_key().public_key())
    assert ku_ec.key_agreement is True and ku_ec.key_encipherment is False
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    ku_rsa = ic._leaf_key_usage(rsa_key.public_key())
    assert ku_rsa.key_encipherment is True and ku_rsa.key_agreement is False


def test_map_revocation_reason():
    assert ic.map_revocation_reason(None) == x509.ReasonFlags.unspecified
    assert ic.map_revocation_reason("superseded") == x509.ReasonFlags.superseded
    assert ic.map_revocation_reason("bogus") == x509.ReasonFlags.unspecified


def test_internal_cert_policies_oid():
    pol = ic._build_internal_cert_policies()
    assert pol[0].policy_identifier == ic.GADNET_CERT_POLICY_OID


def test_derive_permitted_networks_with_ula(monkeypatch):
    real = ic._get_system_value

    def fake(key, default=None, *a):
        if key == "IPV6_ULA_PREFIX":
            return "fd00:1::/48"
        return real(key, default, *a)

    monkeypatch.setattr(ic, "_get_system_value", fake)
    nets = ic._derive_permitted_ip_networks()
    assert "fd00:1::/48" in nets and nets[-1] == "::1/128"
    assert "127.0.0.0/8" in nets


def test_derive_permitted_dns_suffixes_includes_short_label(monkeypatch):
    monkeypatch.setattr(
        ic,
        "_get_system_value",
        lambda k, d=None, *a: "router.home" if k == "GADNET_HOSTNAME" else d,
    )
    sfx = ic._derive_permitted_dns_suffixes()
    assert sfx[:3] == ("router.home", "router", "local")


def test_generate_ca_private_key_algorithms(monkeypatch):
    k = ic._generate_ca_private_key("ec-p384")
    assert isinstance(k, ec.EllipticCurvePrivateKey) and k.curve.name == "secp384r1"
    seen = {}

    def fake_rsa(public_exponent, key_size):
        seen["size"] = key_size
        return "rsa-key"

    monkeypatch.setattr(ic.rsa, "generate_private_key", fake_rsa)
    assert ic._generate_ca_private_key("RSA-4096") == "rsa-key"
    assert seen["size"] == 4096


def test_generate_classical_leaf_key_variants(monkeypatch):
    from api.certificates.algorithms import ClassicalKeyAlgo

    sizes = []
    monkeypatch.setattr(
        ic.rsa,
        "generate_private_key",
        lambda public_exponent, key_size: sizes.append(key_size) or key_size,
    )
    assert ic._generate_classical_leaf_key(ClassicalKeyAlgo.EC_P256).curve.name == (
        "secp256r1"
    )
    assert ic._generate_classical_leaf_key("ec-p384").curve.name == "secp384r1"
    assert ic._generate_classical_leaf_key(ClassicalKeyAlgo.RSA_2048) == 2048
    assert ic._generate_classical_leaf_key(ClassicalKeyAlgo.RSA_4096) == 4096
    assert isinstance(ic._generate_classical_leaf_key(None), ec.EllipticCurvePrivateKey)


def test_passphrase_generated_then_reused(ca):
    first = ca._get_or_create_key_passphrase()
    assert len(first) == 32
    assert ca._get_or_create_key_passphrase() == first


def test_passphrase_missing_with_encrypted_key_refuses(ca):
    key = make_ec_key()
    ca.root_ca_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"x" * 32),
        )
    )
    assert ca._encrypted_ca_key_exists() is True
    with pytest.raises(ic.CAPassphraseMissingError):
        ca._get_or_create_key_passphrase()


def test_load_private_key_migrates_plain_key(ca):
    key = make_ec_key()
    path = ca.ca_dir / "legacy.key"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    loaded = ca._load_private_key_with_migration(path)
    assert loaded.private_numbers() == key.private_numbers()
    assert b"ENCRYPTED PRIVATE KEY" in path.read_bytes()
    again = ca._load_private_key_with_migration(path)
    assert again.private_numbers() == key.private_numbers()


def test_name_constraints_overrides_and_invalid(ca, monkeypatch):
    cfg = SimpleNamespace(
        security=SimpleNamespace(
            INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES=[".corp.lan", " "],
            INTERMEDIATE_CA_PERMITTED_IP_NETWORKS=["10.0.0.0/8", "not-a-net"],
        )
    )
    monkeypatch.setattr(ic, "get_config", lambda: cfg)
    nc = ca._build_intermediate_name_constraints()
    values = [str(g.value) for g in nc.permitted_subtrees]
    assert values == ["corp.lan", "10.0.0.0/8"]
    spec = ca._name_constraints_openssl_spec()
    assert spec == "permitted;DNS:corp.lan,permitted;IP:10.0.0.0/255.0.0.0"


def test_aia_without_ocsp(ca):
    aia = ca._get_aia_extension("root_ca.crt", include_ocsp=False)
    assert len(aia) == 1


async def test_ensure_infrastructure_creates_chain(ready_ca):
    root = x509.load_pem_x509_certificate(ready_ca.root_ca_cert.read_bytes())
    inter = x509.load_pem_x509_certificate(ready_ca.intermediate_ca_cert.read_bytes())
    assert inter.issuer == root.subject
    inter.verify_directly_issued_by(root)
    assert ready_ca.cert_db.exists()
    again = await ready_ca.ensure_ca_infrastructure()
    assert again["actions_taken"] == [] and again["success"] is True


async def test_ensure_infrastructure_reports_issued_identity(ca, monkeypatch):
    from api.certificates import device_identity

    monkeypatch.setattr(
        device_identity,
        "ensure_device_identity",
        AsyncMock(return_value={"action": "issued", "warnings": ["w1"]}),
    )
    res = await ca.ensure_ca_infrastructure()
    assert "Issued device identity certificate" in res["actions_taken"]
    assert "w1" in res["warnings"]


async def test_ensure_infrastructure_identity_failure_is_warning(ca, monkeypatch):
    from api.certificates import device_identity

    monkeypatch.setattr(
        device_identity,
        "ensure_device_identity",
        AsyncMock(side_effect=RuntimeError("no key")),
    )
    res = await ca.ensure_ca_infrastructure()
    assert res["success"] is True
    assert any("device identity unavailable" in w for w in res["warnings"])


async def test_ensure_infrastructure_root_failure(ca, monkeypatch):
    monkeypatch.setattr(
        ca,
        "_create_root_ca",
        AsyncMock(return_value={"success": False, "errors": ["e1"]}),
    )
    res = await ca.ensure_ca_infrastructure()
    assert res == {**res, "success": False, "errors": ["e1"]}


async def test_ensure_infrastructure_intermediate_failure(ca, monkeypatch):
    monkeypatch.setattr(
        ca,
        "_create_intermediate_ca",
        AsyncMock(return_value={"success": False, "errors": ["e2"]}),
    )
    res = await ca.ensure_ca_infrastructure()
    assert res["root_ca_exists"] is True and res["errors"] == ["e2"]


async def test_ensure_infrastructure_exception(ca, monkeypatch):
    monkeypatch.setattr(ca, "_root_ca_exists", AsyncMock(side_effect=OSError("io")))
    res = await ca.ensure_ca_infrastructure()
    assert res["success"] is False and "io" in res["errors"][0]


async def test_create_root_ca_failure(ca, monkeypatch):
    monkeypatch.setattr(
        ic, "_generate_ca_private_key", MagicMock(side_effect=ValueError("bad"))
    )
    res = await ca._create_root_ca()
    assert res["success"] is False and "bad" in res["errors"][0]


async def test_create_intermediate_without_root(ca):
    res = await ca._create_intermediate_ca()
    assert res["success"] is False


async def test_ensure_ca_bundle(ca, monkeypatch):
    assert await ca.ensure_ca_bundle() is False
    await ca.ensure_ca_infrastructure()
    assert await ca.ensure_ca_bundle() is True
    bundle = (ca.ca_dir / "ca-bundle.crt").read_text()
    assert bundle.count("BEGIN CERTIFICATE") == 2

    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(ic, "_write_file_privileged", boom)
    (ca.ca_dir / "ca-bundle.crt").unlink()
    assert await ca.ensure_ca_bundle() is True
    assert (ca.ca_dir / "ca-bundle.crt").exists()
    ca.intermediate_ca_cert.unlink()
    assert await ca.ensure_ca_bundle() is False


async def test_generate_server_certificate_validation(ca):
    assert (await ca.generate_server_certificate(common_name=""))["success"] is False
    bad = await ca.generate_server_certificate(common_name="bad name")
    assert "invalid characters" in bad["errors"][0]
    wc = await ca.generate_server_certificate(common_name="*.lan")
    assert "Wildcard" in wc["errors"][0]


async def test_generate_server_certificate_with_defaults(ready_ca):
    res = await ready_ca.generate_server_certificate(
        common_name="*.home.lan", san_domains=["x.lan"], san_ips=["192.168.1.1", "bad"]
    )
    assert res["success"] is True
    leaf = x509.load_pem_x509_certificate(res["certificate"].encode())
    inter = x509.load_pem_x509_certificate(ready_ca.intermediate_ca_cert.read_bytes())
    leaf.verify_directly_issued_by(inter)
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "x.lan" in sans.get_values_for_type(x509.DNSName)
    row = await ready_ca.get_certificate_by_serial(res["serial_number"])
    assert row["common_name"] == "*.home.lan" and row["status"] == "active"


async def test_generate_server_certificate_drops_out_of_constraint_sans(ready_ca):
    res = await ready_ca.generate_server_certificate(
        common_name="router.lan", san_domains=["paypal.com"]
    )
    assert res["success"] is True
    leaf = x509.load_pem_x509_certificate(res["certificate"].encode())
    names = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)
    assert "paypal.com" not in names


async def test_generate_server_certificate_refuses_outside_constraints(ready_ca):
    res = await ready_ca.generate_server_certificate(
        common_name="paypal.com", include_default_sans=False
    )
    assert res["success"] is False and res["error_kind"] == "name_constraints"


async def test_generate_server_certificate_ca_failure(ca, monkeypatch):
    monkeypatch.setattr(
        ca,
        "ensure_ca_infrastructure",
        AsyncMock(return_value={"success": False, "errors": ["x"]}),
    )
    res = await ca.generate_server_certificate(common_name="a.lan")
    assert res == {"success": False, "errors": ["x"]}


def test_name_constraint_violations_excluded_and_ip():
    import ipaddress

    key = make_ec_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "I")])
    nc = x509.NameConstraints(
        permitted_subtrees=[
            x509.DNSName("lan"),
            x509.IPAddress(ipaddress.ip_network("10.0.0.0/8")),
        ],
        excluded_subtrees=[
            x509.DNSName("bad.lan"),
            x509.IPAddress(ipaddress.ip_network("10.9.0.0/16")),
        ],
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .add_extension(nc, True)
        .sign(key, hashes.SHA256())
    )
    sans = [
        x509.DNSName("ok.lan"),
        x509.DNSName("*.bad.lan"),
        x509.DNSName("evil.com"),
        x509.IPAddress(ipaddress.ip_address("10.1.1.1")),
        x509.IPAddress(ipaddress.ip_address("10.9.1.1")),
        x509.IPAddress(ipaddress.ip_address("192.168.1.1")),
        x509.IPAddress(ipaddress.ip_address("::1")),
    ]
    v = ic.InternalCAManager._name_constraint_violations(cert, sans)
    assert len(v) == 5
    assert any("excluded" in s and "bad.lan" in s for s in v)
    kept = ic.InternalCAManager._san_entries_within_constraints(cert, sans)
    assert [str(e.value) for e in kept] == ["ok.lan", "10.1.1.1"]


def test_validate_subscriber_key_strength():
    f = ic.InternalCAManager._validate_subscriber_key_strength
    assert f(make_ec_key().public_key()) is None
    weak_ec = ec.generate_private_key(ec.SECP192R1()).public_key()
    assert "EC-192" in f(weak_ec)[0]
    weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    assert "RSA-1024" in f(weak_rsa.public_key())[0]
    ok_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert f(ok_rsa.public_key()) is None
    assert "Unsupported" in f(ed25519.Ed25519PrivateKey.generate().public_key())[0]


async def test_sign_csr_happy_path_and_ledger(ready_ca):
    res = await ready_ca.sign_csr(
        _csr("nas.lan", sans=["nas.lan", "files.lan"], ips=["192.168.1.50"])
    )
    assert res["success"] is True
    leaf = x509.load_pem_x509_certificate(res["certificate"].encode())
    assert leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
        "nas.lan"
    )
    listing = await ready_ca.list_certificates()
    assert str(res["serial_number"]) in listing["certificates"]


async def test_sign_csr_rejections(ready_ca):
    assert "Malformed CSR" in (await ready_ca.sign_csr("garbage"))["errors"][0]
    no_names = await ready_ca.sign_csr(_csr(cn=None))
    assert "neither Common Name" in no_names["errors"][0]
    reserved = await ready_ca.sign_csr(_csr("admin.gadnet.lan"))
    assert "reserved" in reserved["errors"][0]
    long_cn = await ready_ca.sign_csr(_csr("x.lan"), override_common_name="a" * 70)
    assert "64" in long_cn["errors"][0]
    outside = await ready_ca.sign_csr(_csr("paypal.com"))
    assert outside["error_kind"] == "name_constraints"
    weak = await ready_ca.sign_csr(
        _csr(
            "w.lan", key=rsa.generate_private_key(public_exponent=65537, key_size=1024)
        )
    )
    assert "too weak" in weak["errors"][0]


async def test_sign_csr_cn_from_san_and_override(ready_ca):
    res = await ready_ca.sign_csr(_csr(cn=None, sans=["printer.lan"]))
    assert res["common_name"] == "printer.lan"
    res = await ready_ca.sign_csr(
        _csr("x.lan"), override_common_name="override.lan", validity_days=500
    )
    assert res["common_name"] == "override.lan"
    leaf = x509.load_pem_x509_certificate(res["certificate"].encode())
    life = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert life.days <= 101


async def test_sign_csr_client_only(ready_ca):
    res = await ready_ca.sign_csr(
        _csr("phone.lan", sans=["router.lan"], ips=["192.168.1.1"]), client_only=True
    )
    assert res["success"] is True
    leaf = x509.load_pem_x509_certificate(res["certificate"].encode())
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert list(eku.value) == [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]
    assert eku.critical is False
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert sans.get_values_for_type(x509.DNSName) == ["phone.lan"]
    assert sans.get_values_for_type(x509.IPAddress) == []
    from api.certificates.algorithms import SignatureAlgorithm

    pq = await ready_ca.sign_csr(
        _csr("phone"), client_only=True, signature_algorithm=SignatureAlgorithm.PQ
    )
    assert pq["success"] is False and "classical" in pq["errors"][0]


async def test_sign_csr_pq_routes_to_pq_signer(ready_ca, monkeypatch):
    called = {}

    async def fake_pq(**kw):
        called.update(kw)
        return {"success": True, "signature_algorithm": "ml-dsa-65"}

    monkeypatch.setattr(ready_ca, "_sign_csr_with_pq", fake_pq)
    res = await ready_ca.sign_csr(_csr("pq.lan"), signature_algorithm="pq")
    assert res["signature_algorithm"] == "ml-dsa-65"
    assert called["common_name"] == "pq.lan"


async def test_sign_csr_unexpected_error(ready_ca, monkeypatch):
    monkeypatch.setattr(
        ready_ca,
        "_sign_external_public_key",
        AsyncMock(side_effect=OSError("disk")),
    )
    res = await ready_ca.sign_csr(_csr("x.lan"))
    assert res["success"] is False and "disk" in res["errors"][0]


async def test_resign_local_server_key_records_previous(ready_ca):
    key = make_ec_key()
    res = await ready_ca.resign_local_server_key(
        public_key=key.public_key(),
        common_name="nas.lan",
        san_domains=[],
        san_ips=[],
        validity_days=47,
        previous_serial=123,
    )
    row = await ready_ca.get_certificate_by_serial(res["serial_number"])
    assert row["renewed_from"] == "123" and row["certificate_type"] == "local_server"


async def test_sign_external_ca_failure(ca, monkeypatch):
    monkeypatch.setattr(
        ca,
        "ensure_ca_infrastructure",
        AsyncMock(return_value={"success": False, "errors": ["down"]}),
    )
    res = await ca._sign_external_public_key(
        public_key=make_ec_key().public_key(),
        common_name="a.lan",
        san_domains=[],
        san_ips=["bad-ip"],
        validity_days=0,
        certificate_type="t",
    )
    assert res == {"success": False, "errors": ["down"]}


async def test_client_only_certificate_with_identity_cn(ready_ca):
    res = await ready_ca.sign_csr(
        _csr("ignored.lan"), override_common_name="alice@aabbccddeeff", client_only=True
    )
    assert res["success"] is True


@pytest.fixture
def pq_files(ready_ca):
    ready_ca.pq_intermediate_ca_cert.write_bytes(
        ready_ca.intermediate_ca_cert.read_bytes()
    )
    ready_ca.pq_intermediate_ca_key.write_text("key")
    return ready_ca


async def test_sign_csr_with_pq_preconditions(ready_ca, monkeypatch):
    from api.certificates import openssl_cli

    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: False)
    r = await ready_ca._sign_csr_with_pq(
        csr_pem=_csr(), common_name="x", validity_days=10, certificate_type="t"
    )
    assert "lacks ML-DSA-65" in r["errors"][0]
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    r = await ready_ca._sign_csr_with_pq(
        csr_pem=_csr(), common_name="x", validity_days=10, certificate_type="t"
    )
    assert "not provisioned" in r["errors"][0]


async def test_sign_csr_with_pq_success_records_ledger(pq_files, monkeypatch):
    from api.certificates import openssl_cli

    ca = pq_files
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    key = make_ec_key()
    with monkeypatch.context() as fixture_patch:
        fixture_patch.setattr(ca, "_record_issued_certificate", MagicMock())
        real = await ca._sign_external_public_key(
            public_key=key.public_key(),
            common_name="pq.lan",
            san_domains=["pq.lan"],
            san_ips=["192.168.1.2"],
            validity_days=47,
            certificate_type="fixture",
        )
    assert await ca.get_certificate_by_serial(real["serial_number"]) is None
    leaf_pem = real["certificate"].split("-----END CERTIFICATE-----")[0] + (
        "-----END CERTIFICATE-----\n"
    )
    captured = {}

    async def fake_sign(**kw):
        captured.update(kw)
        return leaf_pem.encode()

    monkeypatch.setattr(openssl_cli, "sign_csr_with_pq_intermediate", fake_sign)
    res = await ca._sign_csr_with_pq(
        csr_pem=_csr("pq.lan", sans=["pq.lan"], ips=["192.168.1.2"], key=key),
        common_name="pq.lan",
        validity_days=1000,
        certificate_type="csr_signed",
    )
    assert res["success"] is True and res["signature_algorithm"] == "ml-dsa-65"
    assert res["certificate"].endswith(ca.pq_intermediate_ca_cert.read_text())
    assert captured["validity_days"] == 100
    assert "subjectAltName = DNS:pq.lan, IP:192.168.1.2" in captured["ext_conf"]
    row = await ca.get_certificate_by_serial(res["serial_number"])
    assert row["issuer"] == "pq_intermediate"
    leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert row["san_domains"] == names.get_values_for_type(x509.DNSName)
    assert row["san_ips"] == [
        str(ip) for ip in names.get_values_for_type(x509.IPAddress)
    ]


async def test_sign_csr_with_pq_weak_key_and_failure(pq_files, monkeypatch):
    from api.certificates import openssl_cli

    ca = pq_files
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    r = await ca._sign_csr_with_pq(
        csr_pem=_csr("w.lan", key=weak),
        common_name="w",
        validity_days=10,
        certificate_type="t",
    )
    assert "too weak" in r["errors"][0]
    r = await ca._sign_csr_with_pq(
        csr_pem="junk", common_name="w", validity_days=10, certificate_type="t"
    )
    assert "Malformed CSR" in r["errors"][0]
    monkeypatch.setattr(
        openssl_cli,
        "sign_csr_with_pq_intermediate",
        AsyncMock(side_effect=RuntimeError("cli")),
    )
    r = await ca._sign_csr_with_pq(
        csr_pem=_csr("w.lan"), common_name="w", validity_days=10, certificate_type="t"
    )
    assert "PQ CSR sign failed" in r["errors"][0]
    monkeypatch.setattr(
        openssl_cli,
        "sign_csr_with_pq_intermediate",
        AsyncMock(return_value=b"not a cert"),
    )
    r = await ca._sign_csr_with_pq(
        csr_pem=_csr("w.lan"), common_name="w", validity_days=10, certificate_type="t"
    )
    assert r["success"] is False
    assert "certificate" not in r and "serial_number" not in r


async def test_sign_self_signed_success_ec_and_rsa(ready_ca):
    res = await ready_ca.sign_self_signed_cert(_self_signed("nas.lan", ["nas.lan"]))
    assert res["success"] is True
    rkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    res = await ready_ca.sign_self_signed_cert(_self_signed("r.lan", key=rkey))
    assert res["success"] is True
    res = await ready_ca.sign_self_signed_cert(_self_signed(None, ["only.lan"]))
    assert res["common_name"] == "only.lan"


async def test_sign_self_signed_rejections(ready_ca):
    s = ready_ca.sign_self_signed_cert
    assert "Malformed" in (await s("nope"))["errors"][0]
    assert "not self-signed" in (await s(_self_signed(issuer_cn="Other")))["errors"][0]
    assert "CA certificate" in (await s(_self_signed(ca=True)))["errors"][0]
    assert "expired" in (await s(_self_signed(nb=-10, na=-1)))["errors"][0]
    assert "not yet valid" in (await s(_self_signed(nb=5, na=30)))["errors"][0]
    assert "neither Common Name" in (await s(_self_signed(None)))["errors"][0]
    ed = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed.lan")])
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
    r = await s(ed_cert.public_bytes(serialization.Encoding.PEM).decode())
    assert "without a hash" in r["errors"][0]
    k1, k2 = make_ec_key(), make_ec_key()
    forged = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(k1.public_key())
        .serial_number(2)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .sign(k2, hashes.SHA256())
    )
    r = await s(forged.public_bytes(serialization.Encoding.PEM).decode())
    assert "verification failed" in r["errors"][0]


async def test_sign_self_signed_unexpected_error(ready_ca, monkeypatch):
    monkeypatch.setattr(
        ready_ca, "_sign_external_public_key", AsyncMock(side_effect=OSError("x"))
    )
    r = await ready_ca.sign_self_signed_cert(_self_signed("a.lan"))
    assert "Failed to sign self-signed cert" in r["errors"][0]


async def test_ledger_prune_and_lookup(ready_ca):
    old = (now() - dt.timedelta(days=400)).isoformat()
    ready_ca._record_issued_certificate(
        1, {"common_name": "old", "expiry_date": old, "status": "expired"}
    )
    ready_ca._record_issued_certificate(
        2, {"common_name": "naive", "expiry_date": "2020-01-01T00:00:00"}
    )
    ready_ca._record_issued_certificate(3, {"common_name": "noexp"})
    ready_ca._record_issued_certificate(4, {"expiry_date": "garbage"})
    listing = await ready_ca.list_certificates()
    assert "1" not in listing["certificates"] and "2" not in listing["certificates"]
    assert {"3", "4"} <= set(listing["certificates"])
    assert await ready_ca.get_certificate_by_serial(99) is None
    assert await ready_ca._get_issued_certificates_count() == listing["count"]


async def test_ledger_missing_and_unreadable(ca):
    assert await ca.list_certificates() == {"certificates": {}, "count": 0}
    assert await ca._load_cert_db() == {"certificates": {}}
    ca.cert_db.write_text("{broken")
    assert await ca.get_certificate_by_serial(1) is None
    assert await ca._get_issued_certificates_count() == 0
    assert "error" in await ca.list_certificates()
    with pytest.raises(ic.CertificateLedgerError):
        ca._record_issued_certificate(1, {})


def test_write_cert_db_failure_raises_ledger_error(ca, monkeypatch):
    def boom(*a, **k):
        raise ValueError("too big")

    monkeypatch.setattr(ic, "_write_file_privileged", boom)
    with pytest.raises(ic.CertificateLedgerError):
        ca._write_cert_db({"certificates": {}})


def test_record_initialises_missing_db(ca):
    ca._record_issued_certificate(7, {"common_name": "x"})
    data = json.loads(ca.cert_db.read_text())
    assert data["certificates"]["7"]["common_name"] == "x"
    assert data["version"] == "1.0"


def test_crl_number_is_monotonic_and_tolerant(ca, monkeypatch):
    ca.crlnumber_file.write_text("99999999999999999999\n")
    n = ca._allocate_crl_number()
    assert n == 100000000000000000000
    assert ca._read_persisted_crlnumber() == n
    ca.crlnumber_file.write_text("garbage")
    assert ca._read_persisted_crlnumber() == 0
    ca.crlnumber_file.write_text("")
    assert ca._read_persisted_crlnumber() == 0

    def boom(*a, **k):
        raise OSError("ro")

    monkeypatch.setattr(ic, "_write_file_privileged", boom)
    ca._persist_crlnumber(5)
    assert ca._read_persisted_crlnumber() == 0


def test_cleanup_legacy_serial_file(ca, monkeypatch):
    ca._initialize_serial_counter(5)
    ca._cleanup_legacy_serial_file()
    ca.serial_number_file.write_text("12")
    ca._cleanup_legacy_serial_file()
    assert not ca.serial_number_file.exists()
    monkeypatch.setattr(ic, "IS_WINDOWS", False)
    monkeypatch.setattr(ic, "IS_DEVELOPMENT", False)
    ca.serial_number_file.write_text("12")
    calls = []
    monkeypatch.setattr(ic.subprocess, "run", lambda argv, **kw: calls.append(argv))
    ca._cleanup_legacy_serial_file()
    assert calls == [["doas", "/bin/rm", "-f", str(ca.serial_number_file)]]

    def raising(argv, **kw):
        raise OSError("no doas")

    monkeypatch.setattr(ic.subprocess, "run", raising)
    ca._cleanup_legacy_serial_file()
    assert ca.serial_number_file.exists()


async def test_revoke_certificate_full_path(ready_ca, fdb, audit, monkeypatch):
    from api.certificates.network import ip_binding

    unbind = AsyncMock(return_value=True)
    monkeypatch.setattr(ip_binding.cert_ip_binding_manager, "unbind", unbind)
    res = await ready_ca.sign_csr(_csr("rev.lan"))
    serial = res["serial_number"]
    out = await ready_ca.revoke_certificate(serial, "key_compromise", actor="root")
    assert out["success"] is True
    row = await ready_ca.get_certificate_by_serial(serial)
    assert row["status"] == "revoked" and row["revocation_reason"] == "key_compromise"
    marker = fdb.store[f"cert_revoked:{serial}"]
    assert marker["actor"] == "root" and fdb.expires[f"cert_revoked:{serial}"] > 0
    unbind.assert_awaited_once_with(str(serial))
    audit.assert_awaited_once()
    assert audit.await_args.kwargs["event_type"] == "certificate_revoked"

    missing = await ready_ca.revoke_certificate(12345)
    assert missing == {"success": False, "error": "Certificate not found"}


async def test_revoke_keeps_retry_when_firewall_binding_remains(
    ready_ca, fdb, audit, monkeypatch
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager,
        "get_binding",
        AsyncMock(return_value=object()),
    )
    res = await ready_ca.sign_csr(_csr("rev-network.lan"))
    serial = res["serial_number"]
    out = await ready_ca.revoke_certificate(serial, "key_compromise", actor="root")
    assert out["success"] is True
    assert out["enforcement_pending"] is True
    assert out["enforcement_retry_scheduled"] is True
    assert f"cert_revocation_pending:{serial}" in fdb.store
    assert (await ready_ca.get_certificate_by_serial(serial))["status"] == "revoked"


async def test_revoke_tolerates_enforcement_and_audit_errors(
    ready_ca, fdb, audit, monkeypatch
):
    ready_ca._record_issued_certificate(
        5, {"common_name": "x", "expiry_date": "not-a-date"}
    )

    async def broken_set(*a, **k):
        raise RuntimeError("redis down")

    monkeypatch.setattr(fdb, "set", broken_set)
    audit.side_effect = RuntimeError("audit down")
    out = await ready_ca.revoke_certificate(5)
    assert out["success"] is True
    assert (await ready_ca.get_certificate_by_serial(5))["status"] == "revoked"


async def test_revoke_without_db(ca):
    out = await ca.revoke_certificate(1)
    assert out["success"] is False and "Failed to revoke" in out["error"]


async def test_generate_crl_lists_revoked(ready_ca, fdb, audit, monkeypatch):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=False)
    )
    ready_ca._record_issued_certificate(
        11,
        {
            "status": "revoked",
            "revocation_date": now().isoformat(),
            "revocation_reason": "superseded",
            "expiry_date": (now() + dt.timedelta(days=5)).isoformat(),
        },
    )
    ready_ca._record_issued_certificate(
        12, {"status": "revoked", "revocation_reason": "unspecified"}
    )
    ready_ca._record_issued_certificate(
        13,
        {
            "status": "revoked",
            "expiry_date": (now() - dt.timedelta(days=10)).isoformat(),
        },
    )
    ready_ca._record_issued_certificate(
        14, {"status": "revoked", "issuer": "root", "revocation_date": "bad-date"}
    )
    res = await ready_ca.generate_crl("intermediate")
    assert res["success"] is True and res["revoked_count"] == 2
    crl = x509.load_der_x509_crl(Path(res["crl_path"]).read_bytes())
    serials = sorted(r.serial_number for r in crl)
    assert serials == [11, 12]
    entry = crl.get_revoked_certificate_by_serial_number(11)
    assert entry.extensions.get_extension_for_class(x509.CRLReason).value.reason == (
        x509.ReasonFlags.superseded
    )
    inter = x509.load_pem_x509_certificate(ready_ca.intermediate_ca_cert.read_bytes())
    assert crl.is_signature_valid(inter.public_key())

    root_res = await ready_ca.generate_crl("root")
    assert root_res["success"] is True and root_res["revoked_count"] == 1
    root_crl = x509.load_der_x509_crl(Path(root_res["crl_path"]).read_bytes())
    assert len(root_crl) == 0


async def test_generate_crl_missing_ca_and_failure(ca, monkeypatch):
    res = await ca.generate_crl("root")
    assert res == {"success": False, "error": "Root CA not found"}
    await ca.ensure_ca_infrastructure()
    monkeypatch.setattr(
        ca, "_load_private_key_with_migration", MagicMock(side_effect=OSError("k"))
    )
    res = await ca.generate_crl()
    assert res["success"] is False and "k" in res["error"]


def test_ledger_row_expired(monkeypatch):
    f = ic.InternalCAManager._ledger_row_expired
    t = now()
    assert f({}, t) is False
    assert f({"expiry_date": "bad"}, t) is False
    assert f({"expiry_date": "2000-01-01T00:00:00"}, t) is True
    assert f({"expiry_date": (t + dt.timedelta(days=1)).isoformat()}, t) is False
    monkeypatch.setattr(
        ic,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(CRL_VALIDITY_DAYS="x", CRL_REFRESH_HOURS=1)
        ),
    )
    assert f({"expiry_date": (t - dt.timedelta(hours=10)).isoformat()}, t) is False


async def test_revoked_for_crl_unreadable(ca):
    ca.cert_db.write_text("{bad")
    assert await ca._get_revoked_certificates_for_crl() == []


async def test_generate_all_crls_with_pq(ready_ca, monkeypatch):
    ready_ca.pq_intermediate_ca_cert.write_text("c")
    ready_ca.pq_intermediate_ca_key.write_text("k")
    monkeypatch.setattr(ready_ca, "generate_pq_crl", AsyncMock(return_value=False))
    monkeypatch.setattr(ready_ca, "generate_pq_root_crl", AsyncMock(return_value=False))
    monkeypatch.setattr(
        ready_ca, "_ensure_pq_leaf_cert", AsyncMock(side_effect=RuntimeError("x"))
    )
    res = await ready_ca.generate_all_crls()
    assert res["success"] is True
    assert res["pq_intermediate_crl"] == {"success": False}
    assert res["pq_root_crl"] == {"success": False}


async def test_generate_all_crls_failure(ca):
    res = await ca.generate_all_crls()
    assert res["success"] is False and len(res["errors"]) == 2


async def test_backup_list_restore_roundtrip(ready_ca, audit):
    backup = await ready_ca.backup_ca_keys()
    assert backup["success"] is True
    assert set(backup["included"]) >= {
        "root_ca.crt",
        "root_ca.key",
        "intermediate_ca.crt",
        "intermediate_ca.key",
        "certificates.json",
    }
    assert backup["excluded"] == [".keypass"]
    listed = await ready_ca.list_ca_backups()
    assert listed[0]["id"] == backup["timestamp"]
    assert listed[0]["file_count"] == len(backup["included"])

    original = ready_ca.root_ca_cert.read_bytes()
    ready_ca.root_ca_cert.write_bytes(b"tampered")
    restored = await ready_ca.restore_ca_keys(backup["timestamp"])
    assert restored["success"] is True
    assert ready_ca.root_ca_cert.read_bytes() == original
    assert "warning" not in restored
    assert audit.await_args.kwargs["event_type"] == "ca_keys_restored"

    (ready_ca.ca_dir / ".keypass").unlink()
    audit.side_effect = RuntimeError("audit down")
    again = await ready_ca.restore_ca_keys(backup["timestamp"])
    assert again["requires_passphrase_reentry"] is True


async def test_restore_rejections(ca):
    assert (await ca.restore_ca_keys("../etc"))["error"] == "Invalid backup ID format"
    assert "not found" in (await ca.restore_ca_keys("20260101_000000"))["error"]
    assert await ca.list_ca_backups() == []


async def test_backup_production_branch(ready_ca, monkeypatch):
    from api.infrastructure.system import privileged, subprocess_manager

    monkeypatch.setattr(ic, "IS_WINDOWS", False)
    monkeypatch.setattr(ic, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(
        subprocess_manager,
        "run_command_with_timeout",
        AsyncMock(return_value=(1, b"", b"denied")),
    )
    res = await ready_ca.backup_ca_keys(include_root=False)
    assert res["success"] is False and "mkdir failed" in res["error"]

    async def mkdir_ok(argv, timeout):
        Path(argv[-1]).mkdir(parents=True, exist_ok=True)
        return 0, b"", b""

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", mkdir_ok)
    monkeypatch.setattr(
        privileged, "priv_chmod_async", AsyncMock(side_effect=RuntimeError("no"))
    )
    res = await ready_ca.backup_ca_keys()
    assert res["success"] is False and "chmod" in res["error"]


@pytest.fixture
def fake_cli(monkeypatch):
    from api.certificates import openssl_cli

    calls: dict[str, list] = {}

    def rec(name, writer=None, ret=None):
        async def fn(*a, **kw):
            calls.setdefault(name, []).append((a, kw))
            if writer:
                writer(*a, **kw)
            return ret

        monkeypatch.setattr(openssl_cli, name, fn)

    def write_first(path_arg_index=0, kw=None):
        def w(*a, **k):
            p = k[kw] if kw else a[path_arg_index]
            Path(p).write_text("pem")

        return w

    rec("genpkey_mldsa65", write_first(0))
    rec("req_selfsign_root", lambda *a, **k: Path(a[1]).write_text("root"))
    rec("req_sign_intermediate", write_first(kw="out_cert"))
    rec("gen_empty_crl", write_first(kw="out_crl"))
    rec("gen_crl_with_revocations", write_first(kw="out_crl"))
    rec("gen_csr_mldsa65", ret=b"CSR")
    rec("sign_csr_with_pq_intermediate", ret=b"LEAF\n")
    rec(
        "migrate_pq_key_passphrase_async",
        ret=openssl_cli.PQ_KEY_PASSPHRASE_CURRENT,
    )
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    return calls


async def test_ensure_pq_ca_chain_brings_up_everything(
    tmp_path, monkeypatch, audit, fake_cli
):
    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    from api.infrastructure.system import privileged

    monkeypatch.setattr(privileged, "priv_chmod_async", AsyncMock())
    monkeypatch.setattr(privileged, "priv_chown_async", AsyncMock())
    result = {"actions_taken": [], "warnings": []}
    await mgr._ensure_pq_ca_chain(result)
    assert result["warnings"] == []
    assert "Created PQ Root CA (ML-DSA-65)" in result["actions_taken"]
    assert "Created PQ Intermediate CA (ML-DSA-65)" in result["actions_taken"]
    assert "Issued PQ server leaf (ML-DSA-65)" in result["actions_taken"]
    assert mgr.pq_server_cert.read_text() == "LEAF\npem"
    assert audit.await_args.kwargs["event_type"] == "pqc_ca_init_ok"
    inter_conf = fake_cli["req_sign_intermediate"][0][1]["ext_conf"]
    assert "nameConstraints = critical, permitted;DNS:" in inter_conf
    assert "crlDistributionPoints = URI:http://" in inter_conf


async def test_ensure_pq_ca_chain_skips_and_fails(
    tmp_path, monkeypatch, audit, fake_cli
):
    from api.certificates import openssl_cli

    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    result = {"actions_taken": [], "warnings": []}

    monkeypatch.setattr(
        ic,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(CA_PQ_ENABLED=False)),
    )
    await mgr._ensure_pq_ca_chain(result)
    assert result == {"actions_taken": [], "warnings": []}
    monkeypatch.undo()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: False)
    await mgr._ensure_pq_ca_chain(result)
    assert result["actions_taken"] == []

    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    from api.infrastructure.logging import audit_logger as al

    failing_audit = AsyncMock(side_effect=RuntimeError("audit"))
    monkeypatch.setattr(al.audit_logger, "log_security_event", failing_audit)
    monkeypatch.setattr(
        mgr, "_ensure_pq_key_permissions", AsyncMock(side_effect=RuntimeError("perm"))
    )
    await mgr._ensure_pq_ca_chain(result)
    assert any("perm" in w for w in result["warnings"])
    assert failing_audit.await_args.kwargs["event_type"] == "pqc_ca_init_failed"


async def test_pq_key_permissions_and_migration(tmp_path, monkeypatch, fake_cli):
    from api.certificates import openssl_cli
    from api.infrastructure.system import privileged

    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    mgr.pq_root_ca_key.write_text("k")
    mgr.pq_server_key.write_text("k")
    chmod = AsyncMock(side_effect=[None, RuntimeError("x")])
    monkeypatch.setattr(privileged, "priv_chmod_async", chmod)
    monkeypatch.setattr(privileged, "priv_chown_async", AsyncMock())
    await mgr._ensure_pq_key_permissions()
    assert [c.args[1] for c in chmod.await_args_list] == [
        str(mgr.pq_root_ca_key),
        str(mgr.pq_server_key),
    ]

    outcomes = iter(
        [openssl_cli.PQ_KEY_PASSPHRASE_UNREADABLE, RuntimeError("boom"), "current"]
    )

    async def migrate(path, pw):
        v = next(outcomes)
        if isinstance(v, Exception):
            raise v
        return v

    monkeypatch.setattr(openssl_cli, "migrate_pq_key_passphrase_async", migrate)
    result = {"warnings": []}
    await mgr._migrate_pq_key_passphrases(result)
    assert len(result["warnings"]) == 2
    assert "neither passphrase form" in result["warnings"][0]
    assert "boom" in result["warnings"][1]


async def test_pq_leaf_near_expiry(tmp_path, monkeypatch):
    from api.certificates import openssl_cli

    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    assert await mgr._pq_leaf_near_expiry() is True
    mgr.pq_server_cert.write_text("x")
    far = (now() + dt.timedelta(days=300)).strftime("%b %d %H:%M:%S %Y GMT")
    monkeypatch.setattr(
        openssl_cli,
        "_run_openssl_async",
        AsyncMock(return_value=SimpleNamespace(stdout=f"notAfter={far}\n".encode())),
    )
    assert await mgr._pq_leaf_near_expiry() is False
    soon = (now() + dt.timedelta(days=3)).strftime("%b %d %H:%M:%S %Y GMT")
    monkeypatch.setattr(
        openssl_cli,
        "_run_openssl_async",
        AsyncMock(return_value=SimpleNamespace(stdout=f"notAfter={soon}".encode())),
    )
    assert await mgr._pq_leaf_near_expiry() is True
    monkeypatch.setattr(
        openssl_cli, "_run_openssl_async", AsyncMock(side_effect=RuntimeError())
    )
    assert await mgr._pq_leaf_near_expiry() is True


async def test_create_pq_leaf_skips_fresh_and_handles_missing_intermediate(
    tmp_path, monkeypatch, fake_cli
):
    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    mgr.pq_server_cert.write_text("c")
    mgr.pq_server_key.write_text("k")
    monkeypatch.setattr(mgr, "_pq_leaf_near_expiry", AsyncMock(return_value=False))
    await mgr._create_pq_leaf_cert()
    assert "gen_csr_mldsa65" not in fake_cli
    await mgr._create_pq_leaf_cert(force=True)
    assert mgr.pq_server_cert.read_bytes() == b"LEAF\n"
    sans = fake_cli["gen_csr_mldsa65"][0][1]["sans"]
    assert sans[0].startswith("DNS:")


async def test_ensure_pq_leaf_failure_audited(tmp_path, monkeypatch, audit):
    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    result: dict = {}
    await mgr._ensure_pq_leaf_cert(result)
    assert result == {}
    mgr.pq_intermediate_ca_cert.write_text("c")
    mgr.pq_intermediate_ca_key.write_text("k")
    monkeypatch.setattr(
        mgr, "_create_pq_leaf_cert", AsyncMock(side_effect=RuntimeError("cli"))
    )
    await mgr._ensure_pq_leaf_cert(result)
    assert "cli" in result["warnings"][0]
    assert audit.await_args.kwargs["event_type"] == "pqc_leaf_init_failed"
    audit.side_effect = RuntimeError("x")
    await mgr._ensure_pq_leaf_cert(result)
    assert len(result["warnings"]) == 2


async def test_issue_pq_leaf_for_domain(tmp_path, monkeypatch, fake_cli):
    from api.certificates import openssl_cli

    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    r = await mgr.issue_pq_leaf_for_domain(common_name="x.lan")
    assert "not provisioned" in r["errors"][0]
    mgr.pq_intermediate_ca_cert.write_text("INTER")
    mgr.pq_intermediate_ca_key.write_text("k")
    r = await mgr.issue_pq_leaf_for_domain(common_name="a" * 70)
    assert "64" in r["errors"][0]
    r = await mgr.issue_pq_leaf_for_domain(common_name="bad name")
    assert "invalid characters" in r["errors"][0]

    async def fake_run(args, passphrase=None, **kw):
        Path(args[args.index("-out") + 1]).write_text("UNENC-KEY")
        return SimpleNamespace(stdout=b"")

    monkeypatch.setattr(openssl_cli, "_run_openssl_async", fake_run)
    r = await mgr.issue_pq_leaf_for_domain(
        common_name="x.lan",
        san_domains=["x.lan", "y.lan"],
        san_ips=["192.168.1.9", "bad", "192.168.1.9"],
        validity_days=500,
    )
    assert r["success"] is True
    assert not fake_cli.get("genpkey_mldsa65")
    assert r["private_key"] == "UNENC-KEY"
    assert r["certificate"] == "LEAF\nINTER"
    sans = fake_cli["gen_csr_mldsa65"][-1][1]["sans"]
    assert sans == ["DNS:x.lan", "DNS:y.lan", "IP:192.168.1.9"]
    assert fake_cli["sign_csr_with_pq_intermediate"][-1][1]["validity_days"] == 100

    monkeypatch.setattr(
        openssl_cli,
        "generate_temporary_mldsa65_key",
        AsyncMock(side_effect=RuntimeError("no")),
    )
    r = await mgr.issue_pq_leaf_for_domain(common_name="x.lan")
    assert "PQ leaf issuance failed" in r["errors"][0]
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: False)
    r = await mgr.issue_pq_leaf_for_domain(common_name="x.lan")
    assert "lacks ML-DSA-65" in r["errors"][0]


async def test_pq_crls(tmp_path, monkeypatch, fake_cli):
    from api.certificates import openssl_cli

    monkeypatch.chdir(tmp_path)
    mgr = ic.InternalCAManager()
    assert await mgr.generate_pq_crl() is False
    assert await mgr.generate_pq_root_crl() is False
    for p in (
        mgr.pq_intermediate_ca_cert,
        mgr.pq_intermediate_ca_key,
        mgr.pq_root_ca_cert,
        mgr.pq_root_ca_key,
    ):
        p.write_text("x")
    assert await mgr.generate_pq_crl() is True
    assert "gen_empty_crl" in fake_cli and "gen_crl_with_revocations" not in fake_cli
    mgr._record_issued_certificate(
        77,
        {
            "issuer": "pq_intermediate",
            "status": "Revoked",
            "revocation_date": "2026-01-01",
            "revocation_reason": "superseded",
        },
    )
    mgr._record_issued_certificate(
        78, {"issuer": "pq_intermediate", "status": "active"}
    )
    mgr._record_issued_certificate(79, {"issuer": "intermediate", "status": "revoked"})
    data = json.loads(mgr.cert_db.read_text())
    data["certificates"]["notint"] = {"issuer": "pq_intermediate", "status": "revoked"}
    data["certificates"]["str"] = "bad-row"
    mgr.cert_db.write_text(json.dumps(data))
    with pytest.raises(ic.CertificateLedgerError):
        mgr._collect_pq_revocations()
    del data["certificates"]["str"]
    mgr.cert_db.write_text(json.dumps(data))
    revs = mgr._collect_pq_revocations()
    assert revs == [{"serial": 77, "revoked_at": "2026-01-01", "reason": "superseded"}]
    assert await mgr.generate_pq_crl() is True
    assert fake_cli["gen_crl_with_revocations"][0][1]["revocations"] == revs
    assert await mgr.generate_pq_root_crl() is True
    monkeypatch.setattr(
        openssl_cli, "gen_empty_crl", AsyncMock(side_effect=RuntimeError())
    )
    assert await mgr.generate_pq_root_crl() is False
    monkeypatch.setattr(
        openssl_cli, "gen_crl_with_revocations", AsyncMock(side_effect=RuntimeError())
    )
    assert await mgr.generate_pq_crl() is False
    mgr.cert_db.write_text("{bad")
    with pytest.raises(ic.CertificateLedgerError):
        mgr._collect_pq_revocations()


def test_pq_ext_conf_helpers():
    assert "pathlen:1" in ic.InternalCAManager._pq_root_ext_conf()
    plain = ic.InternalCAManager._pq_intermediate_ext_conf()
    assert "crlDistributionPoints" not in plain and "pathlen:0" in plain
    leaf = ic.InternalCAManager._pq_leaf_ext_conf("c", "o", "i", [])
    assert "subjectAltName" not in leaf and "OCSP;URI:o" in leaf


def test_manager_accessors(ca, monkeypatch):
    monkeypatch.setattr(ic, "_internal_ca_manager_instance", None)
    first = ic.get_internal_ca_manager()
    assert ic.get_internal_ca_manager() is first
    monkeypatch.setattr(ic._InternalCAManagerProxy, "_instance", None)
    proxy = ic._InternalCAManagerProxy()
    assert proxy.cert_db.name == "certificates.json"
    assert "InternalCAManagerProxy" in repr(proxy)


def test_production_init_requires_dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(ic, "IS_WINDOWS", False)
    monkeypatch.setattr(ic, "IS_DEVELOPMENT", False)
    sec = SimpleNamespace(
        CA_DIR=str(tmp_path / "ca"),
        SSL_DIR=str(tmp_path / "ssl"),
        CA_PQ_DIR=str(tmp_path / "pq"),
        CA_PQ_ROOT_CERT_PATH="r.crt",
        CA_PQ_ROOT_KEY_PATH="r.key",
        CA_PQ_INTERMEDIATE_CERT_PATH="i.crt",
        CA_PQ_INTERMEDIATE_KEY_PATH="i.key",
        CA_PQ_INTERMEDIATE_CRL_PATH="i.crl",
        CA_PQ_SERVER_CERT_PATH="s.crt",
        CA_PQ_SERVER_KEY_PATH="s.key",
    )
    monkeypatch.setattr(ic, "get_config", lambda: SimpleNamespace(security=sec))
    with pytest.raises(RuntimeError, match="CA directory missing"):
        ic.InternalCAManager()
    (tmp_path / "ca").mkdir()
    with pytest.raises(RuntimeError, match="SSL directory missing"):
        ic.InternalCAManager()
    (tmp_path / "ssl").mkdir()
    mgr = ic.InternalCAManager()
    assert mgr.pq_root_crl == tmp_path / "pq" / "root_ca_pq.crl"
    assert mgr.cert_path == tmp_path / "ssl" / "server.crt"


@pytest.mark.parametrize("algorithm", ["ec-p256", "rsa-2048"])
async def test_server_leaf_profile_chain_and_private_key(ready_ca, algorithm):
    result = await ready_ca.generate_server_certificate(
        common_name="nas.lan",
        san_domains=["nas.lan", "files.lan", "files.lan"],
        san_ips=["192.168.1.5", "192.168.1.5"],
        include_default_sans=False,
        certificate_type="local_server",
        classical_key_algo=algorithm,
    )
    assert result["success"] is True
    leaf = x509.load_pem_x509_certificate(result["certificate"].encode())
    intermediate = x509.load_pem_x509_certificate(
        ready_ca.intermediate_ca_cert.read_bytes()
    )
    leaf.verify_directly_issued_by(intermediate)
    assert result["certificate"].count("-----BEGIN CERTIFICATE-----") == 2
    assert result["certificate"].endswith(
        intermediate.public_bytes(serialization.Encoding.PEM).decode()
    )
    key = serialization.load_pem_private_key(
        result["private_key"].encode(), password=None
    )
    assert key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
    assert constraints.critical and constraints.value.ca is False
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.critical
    assert san.value.get_values_for_type(x509.DNSName) == ["nas.lan", "files.lan"]
    assert list(map(str, san.value.get_values_for_type(x509.IPAddress))) == [
        "192.168.1.5"
    ]
    usage = leaf.extensions.get_extension_for_class(x509.KeyUsage)
    assert usage.critical and usage.value.digital_signature
    assert usage.value.key_encipherment is (algorithm == "rsa-2048")
    assert usage.value.key_agreement is (algorithm == "ec-p256")
    ski = leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    assert (
        ski.value.digest
        == x509.SubjectKeyIdentifier.from_public_key(key.public_key()).digest
    )
    aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert (
        aki.value.key_identifier
        == x509.AuthorityKeyIdentifier.from_issuer_public_key(
            intermediate.public_key()
        ).key_identifier
    )
    for extension_type in (
        x509.CRLDistributionPoints,
        x509.AuthorityInformationAccess,
        x509.CertificatePolicies,
    ):
        extension = leaf.extensions.get_extension_for_class(extension_type)
        assert extension.critical is False and len(extension.value) > 0
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert eku.critical
    assert list(eku.value) == [
        x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
    ]
    row = await ready_ca.get_certificate_by_serial(result["serial_number"])
    assert row["certificate_type"] == "local_server"
    assert row["issuer"] == "intermediate" and row["status"] == "active"
    assert row["expiry_date"] == result["expiry_date"]


@pytest.mark.parametrize(
    ("common_name", "domains", "ips", "defaults"),
    [
        ("router.lan", None, None, True),
        (
            "router.lan",
            ["paypal.com", "files.lan", "files.lan"],
            ["192.168.1.5", "192.168.1.5", "bad"],
            True,
        ),
        (
            "nas.lan",
            ["files.lan", "files.lan"],
            ["192.168.1.5", "192.168.1.5", "bad"],
            False,
        ),
    ],
)
async def test_server_ledger_sans_match_the_signed_leaf(
    ready_ca, common_name, domains, ips, defaults
):
    result = await ready_ca.generate_server_certificate(
        common_name=common_name,
        san_domains=domains,
        san_ips=ips,
        include_default_sans=defaults,
        certificate_type="server" if defaults else "local_server",
    )
    assert result["success"] is True
    leaf = x509.load_pem_x509_certificate(result["certificate"].encode())
    actual = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    row = await ready_ca.get_certificate_by_serial(result["serial_number"])
    assert row["san_domains"] == actual.get_values_for_type(x509.DNSName)
    assert row["san_ips"] == [
        str(ip) for ip in actual.get_values_for_type(x509.IPAddress)
    ]
    assert "paypal.com" not in row["san_domains"]
    assert "bad" not in row["san_ips"]
    if not defaults:
        assert row["san_domains"] == ["nas.lan", "files.lan"]
        assert row["san_ips"] == ["192.168.1.5"]


@pytest.mark.parametrize("san_state", ["missing", "empty"])
async def test_server_issuance_refuses_signed_leaf_missing_san(
    ready_ca, monkeypatch, san_state
):
    def extensions(builder, *_):
        if san_state == "empty":
            return builder.add_extension(x509.SubjectAlternativeName([]), critical=True)
        return builder

    monkeypatch.setattr(ready_ca, "_server_leaf_extensions", extensions)
    ledger = MagicMock(wraps=ready_ca._record_issued_certificate)
    monkeypatch.setattr(ready_ca, "_record_issued_certificate", ledger)
    result = await ready_ca.generate_server_certificate(
        common_name="nas.lan", include_default_sans=False
    )
    assert result["success"] is False
    assert "SubjectAlternativeName" in result["errors"][0]
    assert "certificate" not in result and "private_key" not in result
    ledger.assert_not_called()


@pytest.mark.parametrize(
    ("common_name", "cn_in_san", "domains", "ips"),
    [
        (
            "nas.lan",
            True,
            ["files.lan", "files.lan"],
            ["192.168.1.5", "192.168.1.5", "bad"],
        ),
        ("alice@aabbccddeeff", False, ["phone.lan", "phone.lan"], []),
        ("alice@aabbccddeeff", False, [], []),
    ],
)
async def test_external_ledger_sans_match_signed_identity(
    ready_ca, common_name, cn_in_san, domains, ips
):
    result = await ready_ca._sign_external_public_key(
        public_key=make_ec_key().public_key(),
        common_name=common_name,
        san_domains=domains,
        san_ips=ips,
        validity_days=47,
        certificate_type="external_test",
        cn_in_san=cn_in_san,
        ledger_extra={"san_domains": ["spoof.lan"], "san_ips": ["bad"]},
    )
    assert result["success"] is True and "private_key" not in result
    leaf = x509.load_pem_x509_certificate(result["certificate"].encode())
    try:
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        names = x509.SubjectAlternativeName([])
    row = await ready_ca.get_certificate_by_serial(result["serial_number"])
    assert row["san_domains"] == names.get_values_for_type(x509.DNSName)
    assert row["san_ips"] == [
        str(ip) for ip in names.get_values_for_type(x509.IPAddress)
    ]
    if not cn_in_san:
        assert common_name not in row["san_domains"]


@pytest.mark.parametrize("chain_state", ["missing", "empty", "malformed"])
async def test_pq_csr_refuses_unusable_intermediate_before_ledger(
    pq_files, monkeypatch, chain_state
):
    from api.certificates import openssl_cli

    ca = pq_files
    real = await ca.generate_server_certificate(
        common_name="pq.lan", include_default_sans=False
    )
    leaf = x509.load_pem_x509_certificate(real["certificate"].encode())

    async def fake_sign(**_):
        if chain_state == "missing":
            ca.pq_intermediate_ca_cert.unlink()
        else:
            ca.pq_intermediate_ca_cert.write_text(
                "" if chain_state == "empty" else "junk"
            )
        return leaf.public_bytes(serialization.Encoding.PEM)

    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    monkeypatch.setattr(openssl_cli, "sign_csr_with_pq_intermediate", fake_sign)
    ledger = MagicMock(wraps=ca._record_issued_certificate)
    monkeypatch.setattr(ca, "_record_issued_certificate", ledger)
    result = await ca._sign_csr_with_pq(
        csr_pem=_csr("pq.lan"),
        common_name="pq.lan",
        validity_days=47,
        certificate_type="csr_signed",
    )
    assert result["success"] is False
    assert "certificate" not in result and "serial_number" not in result
    ledger.assert_not_called()


@pytest.mark.parametrize(
    ("csr_cn", "override", "expected_cn"),
    [
        ("pq.lan", None, "pq.lan"),
        ("old.lan", "override.lan", "override.lan"),
        (None, None, "pq.lan"),
        ("old.lan", "a/b+ąć.lan", "a/b+ąć.lan"),
    ],
)
async def test_pq_csr_real_chain_and_ledger(ready_ca, csr_cn, override, expected_cn):
    import asyncio
    import subprocess

    from api.certificates.algorithms import SignatureAlgorithm
    from api.certificates.openssl_cli import is_openssl_cli_pqc_available

    if not is_openssl_cli_pqc_available():
        pytest.skip("openssl CLI lacks ML-DSA support")
    await ready_ca._create_pq_root_ca()
    await ready_ca._create_pq_intermediate_ca()
    key = make_ec_key()
    result = await ready_ca.sign_csr(
        _csr(csr_cn, sans=["pq.lan", "files.lan"], ips=["192.168.1.5"], key=key),
        signature_algorithm=SignatureAlgorithm.PQ,
        override_common_name=override,
    )
    assert result["success"] is True, result
    assert result["certificate"].count("BEGIN CERTIFICATE") == 2
    leaf = x509.load_pem_x509_certificate(result["certificate"].encode())
    assert leaf.public_key().public_numbers() == key.public_key().public_numbers()
    row = await ready_ca.get_certificate_by_serial(leaf.serial_number)
    assert row["issuer"] == "pq_intermediate"
    assert [
        n.value for n in leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ] == [expected_cn]
    assert row["common_name"] == result["common_name"] == expected_cn
    assert row["san_domains"] == ["pq.lan", "files.lan"]
    assert row["san_ips"] == ["192.168.1.5"]
    assert row["issued_date"] == leaf.not_valid_before_utc.isoformat()
    assert (
        row["expiry_date"]
        == result["expiry_date"]
        == leaf.not_valid_after_utc.isoformat()
    )
    leaf_path = ready_ca.pq_intermediate_ca_cert.parent / "test-pq-csr-leaf.crt"
    leaf_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    verified = await asyncio.to_thread(
        subprocess.run,
        [
            "openssl",
            "verify",
            "-CAfile",
            str(ready_ca.pq_root_ca_cert),
            "-untrusted",
            str(ready_ca.pq_intermediate_ca_cert),
            str(leaf_path),
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert verified.returncode == 0, verified.stderr


async def test_pq_csr_ledger_failure_does_not_return_certificate(pq_files, monkeypatch):
    from api.certificates import openssl_cli

    ca = pq_files
    key = make_ec_key()
    real = await ca._sign_external_public_key(
        public_key=key.public_key(),
        common_name="pq.lan",
        san_domains=["pq.lan"],
        san_ips=[],
        validity_days=47,
        certificate_type="fixture",
    )
    leaf = x509.load_pem_x509_certificate(real["certificate"].encode())
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    monkeypatch.setattr(
        openssl_cli,
        "sign_csr_with_pq_intermediate",
        AsyncMock(return_value=leaf.public_bytes(serialization.Encoding.PEM)),
    )
    ledger = MagicMock(side_effect=ic.CertificateLedgerError("ledger full"))
    monkeypatch.setattr(ca, "_record_issued_certificate", ledger)
    result = await ca._sign_csr_with_pq(
        csr_pem=_csr("pq.lan", sans=["pq.lan"], key=key),
        common_name="pq.lan",
        validity_days=47,
        certificate_type="csr_signed",
    )
    assert result["success"] is False
    assert "ledger full" in result["errors"][0]
    assert "certificate" not in result and "serial_number" not in result
    ledger.assert_called_once()


@pytest.mark.parametrize(
    "mismatch",
    [
        "key",
        "cn",
        "san",
        "signature",
        "issuer",
        "ca_leaf",
        "non_ca_issuer",
        "constraints",
        "duplicate_cn",
        "unsupported_san",
    ],
)
async def test_pq_csr_refuses_mismatched_signed_leaf(pq_files, monkeypatch, mismatch):
    from api.certificates import openssl_cli

    ca = pq_files
    key = make_ec_key()
    inter = x509.load_pem_x509_certificate(ca.pq_intermediate_ca_cert.read_bytes())
    issuer_key = ca._load_private_key_with_migration(ca.intermediate_ca_key)
    if mismatch == "non_ca_issuer":
        inter = (
            x509.CertificateBuilder()
            .subject_name(inter.subject)
            .issuer_name(inter.issuer)
            .public_key(issuer_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now())
            .not_valid_after(now() + dt.timedelta(days=7))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .sign(issuer_key, hashes.SHA256())
        )
        ca.pq_intermediate_ca_cert.write_bytes(
            inter.public_bytes(serialization.Encoding.PEM)
        )
    names = ["paypal.com"] if mismatch == "constraints" else ["pq.lan"]
    leaf = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(
                        NameOID.COMMON_NAME,
                        "other.lan" if mismatch == "cn" else "pq.lan",
                    )
                ]
                * (2 if mismatch == "duplicate_cn" else 1)
            )
        )
        .issuer_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong issuer")])
            if mismatch == "issuer"
            else inter.subject
        )
        .public_key(
            make_ec_key().public_key() if mismatch == "key" else key.public_key()
        )
        .serial_number(x509.random_serial_number())
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=7))
        .add_extension(
            x509.BasicConstraints(ca=mismatch == "ca_leaf", path_length=None),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("other.lan" if mismatch == "san" else names[0])]
                + (
                    [x509.UniformResourceIdentifier("https://other.lan")]
                    if mismatch == "unsupported_san"
                    else []
                )
            ),
            critical=False,
        )
        .sign(make_ec_key() if mismatch == "signature" else issuer_key, hashes.SHA256())
    )
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: True)
    monkeypatch.setattr(
        openssl_cli,
        "sign_csr_with_pq_intermediate",
        AsyncMock(return_value=leaf.public_bytes(serialization.Encoding.PEM)),
    )
    ledger = MagicMock(wraps=ca._record_issued_certificate)
    monkeypatch.setattr(ca, "_record_issued_certificate", ledger)
    result = await ca._sign_csr_with_pq(
        csr_pem=_csr("pq.lan", sans=names, key=key),
        common_name="pq.lan",
        validity_days=7,
        certificate_type="csr_signed",
    )
    assert result["success"] is False
    expected_error = {
        "key": "public key",
        "cn": "Common Name",
        "san": "SAN",
        "signature": "signature verification",
        "issuer": "signature verification",
        "ca_leaf": "is a CA certificate",
        "non_ca_issuer": "is not a CA certificate",
        "constraints": "NameConstraints",
        "duplicate_cn": "Common Name",
        "unsupported_san": "unsupported name type",
    }
    assert expected_error[mismatch] in result["errors"][0]
    assert "certificate" not in result
    ledger.assert_not_called()


@pytest.mark.parametrize(
    ("cn", "domains", "extras"),
    [
        ("admin.gadnet.lan", [], None),
        ("nas.lan", ["admin.gadnet.lan"], None),
        ("nas.lan", ["*.gadnet.lan"], None),
        ("nas.lan", [], ["admin.gadnet.lan"]),
    ],
)
async def test_self_signed_import_refuses_router_identity(
    ready_ca, monkeypatch, cn, domains, extras
):
    signer = AsyncMock(wraps=ready_ca._sign_external_public_key)
    monkeypatch.setattr(ready_ca, "_sign_external_public_key", signer)
    result = await ready_ca.sign_self_signed_cert(
        _self_signed(cn, domains), extra_sans=extras
    )
    assert result["success"] is False
    assert "reserved" in result["errors"][0]
    signer.assert_not_awaited()


@pytest.mark.parametrize(
    ("salt_length", "mgf_hash"), [(0, "sha256"), (32, "sha256"), (20, "sha384")]
)
@pytest.mark.parametrize("forged", [False, True])
async def test_self_signed_import_uses_encoded_rsa_pss_parameters(
    ready_ca, monkeypatch, salt_length, mgf_hash, forged
):
    from cryptography.hazmat.primitives.asymmetric import padding

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pss.lan")])
    algorithm = hashes.SHA256() if mgf_hash == "sha256" else hashes.SHA384()
    source = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(
            rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
            if forged
            else key.public_key()
        )
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(
            key,
            hashes.SHA256(),
            rsa_padding=padding.PSS(
                mgf=padding.MGF1(algorithm), salt_length=salt_length
            ),
        )
    )
    signer = AsyncMock(wraps=ready_ca._sign_external_public_key)
    monkeypatch.setattr(ready_ca, "_sign_external_public_key", signer)
    result = await ready_ca.sign_self_signed_cert(
        source.public_bytes(serialization.Encoding.PEM).decode()
    )
    if forged:
        assert result["success"] is False
        assert "verification failed" in result["errors"][0]
        signer.assert_not_awaited()
    else:
        assert result["success"] is True, result
        signer.assert_awaited_once()
        issued = x509.load_pem_x509_certificate(result["certificate"].encode())
        assert issued.public_key().public_numbers() == key.public_key().public_numbers()
        intermediate = x509.load_pem_x509_certificate(
            ready_ca.intermediate_ca_cert.read_bytes()
        )
        issued.verify_directly_issued_by(intermediate)


@pytest.mark.parametrize(
    "payload",
    [
        b"[]",
        b"null",
        b"{}",
        b'{"certificates":[]}',
        b'{"certificates":null}',
        b'{"certificates":{"42":null}}',
        b'{"certificates":{"42":"private-record-marker"}}',
        b"\xff",
    ],
)
@pytest.mark.parametrize(
    "operation", ["record", "load", "lookup", "initialize", "pq_collect"]
)
async def test_invalid_ledger_is_not_absence_or_writable_state(
    ca, monkeypatch, payload, operation
):
    ca.cert_db.write_bytes(payload)
    write = MagicMock()
    monkeypatch.setattr(ca, "_write_cert_db", write)
    with pytest.raises(ic.CertificateLedgerError):
        if operation == "record":
            ca._record_issued_certificate(99, {"common_name": "new-leaf"})
        elif operation == "load":
            await ca._load_cert_db()
        elif operation == "lookup":
            await ca.get_certificate_by_serial(42, strict=True)
        elif operation == "pq_collect":
            ca._collect_pq_revocations()
        else:
            ca._initialize_cert_database()
    assert write.call_count == 0
    assert ca.cert_db.read_bytes() == payload


@pytest.mark.parametrize("payload", [b"[]", b'{"certificates":{"42":null}}', b"\xff"])
async def test_revoke_rejects_corrupt_ledger_before_mutation(ca, monkeypatch, payload):
    ca.cert_db.write_bytes(payload)
    write = MagicMock()
    markers = AsyncMock()
    monkeypatch.setattr(ca, "_write_cert_db", write)
    monkeypatch.setattr(ic, "db", SimpleNamespace(set=markers))
    result = await ca.revoke_certificate(42)
    assert result["success"] is False
    assert "Invalid certificate ledger" in result["error"]
    assert write.call_count == markers.call_count == 0
    assert ca.cert_db.read_bytes() == payload


async def test_ledger_validation_preserves_legacy_rows_and_unknown_metadata(ca):
    row = {"status": "revoked", "issuer": "intermediate", "future": {"field": 1}}
    ca.cert_db.write_text(
        json.dumps(
            {"certificates": {"42": row}, "version": "legacy", "future": {"field": 2}}
        )
    )
    ca._initialize_cert_database()
    ca._record_issued_certificate(99, {"common_name": "new-leaf"})
    loaded = await ca._load_cert_db()
    assert loaded["certificates"]["42"] == row
    assert loaded["certificates"]["99"] == {"common_name": "new-leaf"}
    assert loaded["version"] == "legacy"
    assert loaded["future"] == {"field": 2}
    assert await ca.get_certificate_by_serial(42, strict=True) == {
        **row,
        "serial_number": 42,
    }


@pytest.mark.parametrize(
    "payload", [b"{broken", b"{}", b'{"certificates":{"42":null}}']
)
async def test_corrupt_ledger_cannot_publish_empty_pq_crl(
    ca, monkeypatch, tmp_path, payload
):
    from api.certificates import openssl_cli

    ca.cert_db.write_bytes(payload)
    ca.pq_intermediate_crl = tmp_path / "published.crl"
    ca.pq_intermediate_crl.write_bytes(b"existing-published-crl")
    monkeypatch.setattr(ca, "_pq_intermediate_exists", AsyncMock(return_value=True))
    passphrase = MagicMock(return_value=b"test-passphrase")
    monkeypatch.setattr(ca, "_get_or_create_key_passphrase", passphrase)
    allocate = MagicMock(return_value=1)
    monkeypatch.setattr(ca, "_allocate_crl_number", allocate)

    def publish(**kwargs):
        kwargs["out_crl"].write_bytes(b"replacement-crl")

    signer = AsyncMock(side_effect=publish)
    monkeypatch.setattr(openssl_cli, "gen_empty_crl", signer)
    monkeypatch.setattr(openssl_cli, "gen_crl_with_revocations", signer)
    assert await ca.generate_pq_crl() is False
    assert signer.await_count == allocate.call_count == passphrase.call_count == 0
    assert ca.pq_intermediate_crl.read_bytes() == b"existing-published-crl"
    assert ca.cert_db.read_bytes() == payload


@pytest.mark.parametrize("shared_manager", [True, False])
def test_concurrent_ledger_issuance_preserves_both_rows(
    ca, monkeypatch, shared_manager
):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    ca._record_issued_certificate(1, {"common_name": "existing"})
    other = ca if shared_manager else object.__new__(ic.InternalCAManager)
    other.cert_db = ca.cert_db
    read_file = ic._read_file_privileged
    both_read = threading.Barrier(2)

    def competing_read(path):
        payload = read_file(path)
        if str(path) == str(ca.cert_db):
            try:
                both_read.wait(timeout=1)
            except threading.BrokenBarrierError:
                pass
        return payload

    monkeypatch.setattr(ic, "_read_file_privileged", competing_read)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(ca._record_issued_certificate, 2, {"common_name": "first"})
        second = pool.submit(
            other._record_issued_certificate, 3, {"common_name": "second"}
        )
        first.result(timeout=10)
        second.result(timeout=10)
    assert set(json.loads(ca.cert_db.read_text())["certificates"]) == {"1", "2", "3"}


async def test_concurrent_revocations_do_not_restore_an_active_row(
    ca, fdb, monkeypatch
):
    import asyncio

    from api.certificates.network import ip_binding

    for serial in (11, 12):
        ca._record_issued_certificate(
            serial, {"common_name": "test", "status": "active"}
        )
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=True)
    )
    original_open = ic.aiofiles.open
    both_read = asyncio.Event()
    snapshots = []

    class Reader:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def read(self):
            payload = ca.cert_db.read_bytes()
            snapshots.append(payload)
            if len(snapshots) == 2:
                both_read.set()
            await both_read.wait()
            return payload

    def open_ledger(path, *args, **kwargs):
        if str(path) == str(ca.cert_db):
            return Reader()
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(ic.aiofiles, "open", open_ledger)
    results = await asyncio.wait_for(
        asyncio.gather(ca.revoke_certificate(11), ca.revoke_certificate(12)), timeout=10
    )
    assert all(result["success"] is True for result in results)
    rows = json.loads(ca.cert_db.read_text())["certificates"]
    assert rows["11"]["status"] == rows["12"]["status"] == "revoked"


async def test_issuance_and_revocation_share_one_ledger_transaction(
    ca, fdb, monkeypatch
):
    import asyncio
    import threading

    from api.certificates.network import ip_binding

    ca._record_issued_certificate(11, {"common_name": "old", "status": "active"})
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=True)
    )
    read_file = ic._read_file_privileged
    readers = threading.Barrier(2)

    def competing_read(path):
        payload = read_file(path)
        if str(path) == str(ca.cert_db):
            try:
                readers.wait(timeout=1)
            except threading.BrokenBarrierError:
                pass
        return payload

    monkeypatch.setattr(ic, "_read_file_privileged", competing_read)
    _, result = await asyncio.wait_for(
        asyncio.gather(
            asyncio.to_thread(
                ca._record_issued_certificate,
                22,
                {"common_name": "new", "status": "active"},
            ),
            ca.revoke_certificate(11),
        ),
        timeout=10,
    )
    assert result["success"] is True
    rows = json.loads(ca.cert_db.read_text())["certificates"]
    assert set(rows) == {"11", "22"}
    assert rows["11"]["status"] == "revoked"
    assert rows["22"]["status"] == "active"


async def test_cancelled_revocation_drains_thread_commit_and_enforcement(
    ca, fdb, monkeypatch
):
    import asyncio
    import threading

    from api.certificates.network import ip_binding

    ca._record_issued_certificate(11, {"common_name": "test", "status": "active"})
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=True)
    )
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    release = threading.Event()
    write = ca._write_cert_db

    def delayed_write(*args, **kwargs):
        loop.call_soon_threadsafe(entered.set)
        if not release.wait(timeout=5):
            raise TimeoutError("test did not release the ledger writer")
        return write(*args, **kwargs)

    monkeypatch.setattr(ca, "_write_cert_db", delayed_write)
    operation = asyncio.create_task(ca.revoke_certificate(11))
    try:
        await asyncio.wait_for(entered.wait(), timeout=5)
        operation.cancel()
        await asyncio.sleep(0)
        operation.cancel()
        await asyncio.sleep(0)
        assert not operation.done()
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(operation, timeout=10)
    row = json.loads(ca.cert_db.read_text())["certificates"]["11"]
    assert row["status"] == "revoked"
    assert fdb.store["cert_revoked:11"]["serial"] == "11"
    assert "cert_revocation_pending:11" not in fdb.store


@pytest.mark.parametrize("status", [None, "active", "revoked", "expired"])
@pytest.mark.parametrize("same_metadata", [False, True])
def test_record_rejects_existing_serial_without_touching_ledger(
    ca, monkeypatch, status, same_metadata
):
    row = (
        {}
        if status is None
        else {
            "status": status,
            "common_name": "original",
            "revocation_reason": "key_compromise",
        }
    )
    ca._record_issued_certificate(42, row)
    before = ca.cert_db.read_bytes()
    write = MagicMock()
    monkeypatch.setattr(ca, "_write_cert_db", write)
    proposed = (
        row.copy()
        if same_metadata
        else {"status": "active", "common_name": "replacement"}
    )
    with pytest.raises(ic.CertificateLedgerError, match="already registered"):
        ca._record_issued_certificate(42, proposed)
    assert write.call_count == 0
    assert ca.cert_db.read_bytes() == before


def test_duplicate_issuance_cannot_restore_revoked_certificate(ca):
    original = {
        "status": "revoked",
        "revocation_date": "2026-01-01T00:00:00+00:00",
        "revocation_reason": "key_compromise",
    }
    ca._record_issued_certificate(42, original)
    before = ca.cert_db.read_bytes()
    try:
        ca._record_issued_certificate(
            42, {"status": "active", "common_name": "replacement"}
        )
    except ic.CertificateLedgerError:
        pass
    assert json.loads(ca.cert_db.read_text())["certificates"]["42"] == original
    assert ca.cert_db.read_bytes() == before


async def test_server_issuance_collision_returns_no_certificate_or_key(
    ready_ca, monkeypatch
):
    ready_ca._record_issued_certificate(
        42, {"status": "revoked", "common_name": "original"}
    )
    before = ready_ca.cert_db.read_bytes()
    monkeypatch.setattr(ready_ca, "_get_next_serial_number", AsyncMock(return_value=42))
    export = MagicMock(return_value=("unexpected-certificate", "unexpected-key"))
    monkeypatch.setattr(ready_ca, "_server_pem_material", export)
    result = await ready_ca.generate_server_certificate(
        common_name="collision.lan",
        san_domains=["collision.lan"],
        include_default_sans=False,
    )
    assert result["success"] is False
    assert "already registered" in " ".join(result["errors"])
    assert "certificate" not in result and "private_key" not in result
    assert export.call_count == 0
    assert ready_ca.cert_db.read_bytes() == before


def test_concurrent_duplicate_serial_has_only_one_winner(ca, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    ca._record_issued_certificate(1, {"common_name": "existing"})
    read_file = ic._read_file_privileged
    readers = threading.Barrier(2)

    def competing_read(path):
        payload = read_file(path)
        if str(path) == str(ca.cert_db):
            try:
                readers.wait(timeout=1)
            except threading.BrokenBarrierError:
                pass
        return payload

    monkeypatch.setattr(ic, "_read_file_privileged", competing_read)
    successes, failures = [], []
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(ca._record_issued_certificate, 42, {"common_name": name})
            for name in ("first", "second")
        ]
        for future in futures:
            try:
                successes.append(future.result(timeout=10))
            except ic.CertificateLedgerError as error:
                failures.append(str(error))
    assert len(successes) == len(failures) == 1
    assert "already registered" in failures[0]
    rows = json.loads(ca.cert_db.read_text())["certificates"]
    assert set(rows) == {"1", "42"}
    assert rows["1"] == {"common_name": "existing"}
    assert rows["42"]["common_name"] in {"first", "second"}


@pytest.mark.parametrize(
    "stage", ["retry", "marker", "binding", "assignment", "delete"]
)
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_revocation_rejects_unconfirmed_enforcement_ack(
    ca, fdb, monkeypatch, stage, ack
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active", "common_name": "test"})
    set_value, delete = fdb.set, fdb.delete
    targets = {
        "retry": "cert_revocation_pending:42",
        "marker": "cert_revoked:42",
        "assignment": "zone_assignment:cert:42",
    }
    if stage == "assignment":
        fdb.store[targets[stage]] = {"is_active": True}

    async def checked_set(key, value, **kwargs):
        if key == targets.get(stage):
            return ack
        return await set_value(key, value, **kwargs)

    async def checked_delete(key):
        if stage == "delete" and key == "cert_revocation_pending:42":
            return ack
        return await delete(key)

    async def confirmed_delete(key):
        if stage == "delete":
            return ack
        await delete(key)
        return key not in fdb.store

    monkeypatch.setattr(fdb, "set", checked_set)
    monkeypatch.setattr(fdb, "delete", checked_delete)
    monkeypatch.setattr(fdb, "delete_durable", confirmed_delete, raising=False)
    unbound = ack if stage == "binding" else stage != "retry"
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=unbound)
    )
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager,
        "get_binding",
        AsyncMock(return_value=object()),
    )
    result = await ca.revoke_certificate(42)
    assert result["success"] is True
    assert result["enforcement_pending"] is True
    assert result["enforcement_retry_scheduled"] is (stage != "retry")
    assert (
        json.loads(ca.cert_db.read_text())["certificates"]["42"]["status"] == "revoked"
    )
    assert ("cert_revocation_pending:42" in fdb.store) is (stage != "retry")


async def test_partial_retry_delete_and_failed_restore_does_not_claim_scheduling(
    ca, fdb, monkeypatch
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active"})
    set_value = fdb.set
    attempts = []

    async def checked_set(key, value, **kwargs):
        if key == "cert_revocation_pending:42":
            attempts.append(1)
            if len(attempts) > 1:
                raise RuntimeError("retry write unavailable")
        return await set_value(key, value, **kwargs)

    async def partial_delete(key):
        fdb.store.pop(key, None)
        return False

    monkeypatch.setattr(fdb, "set", checked_set)
    monkeypatch.setattr(fdb, "delete_durable", partial_delete)
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=True)
    )
    result = await ca.revoke_certificate(42)
    assert result["success"] is True
    assert result["enforcement_pending"] is True
    assert result["enforcement_retry_scheduled"] is False
    assert "cert_revocation_pending:42" not in fdb.store


@pytest.mark.parametrize(
    "record",
    [
        {},
        {"ip_address": "malformed"},
        {"certificate_serial": "42", "ip_address": "malformed"},
        False,
        [],
        None,
    ],
)
async def test_corrupt_binding_does_not_complete_revocation(
    ca, fdb, monkeypatch, record
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active"})
    fdb.store["cert_ip_binding:42"] = record
    monkeypatch.setattr(ip_binding, "_get_db", lambda: fdb)
    monkeypatch.setattr(
        ip_binding, "cert_ip_binding_manager", ip_binding.CertificateIPBindingManager()
    )
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is True
    assert result["enforcement_retry_scheduled"] is True
    assert "cert_revocation_pending:42" in fdb.store
    assert fdb.store["cert_ip_binding:42"] == record


async def test_partial_uuid_cleanup_does_not_hide_remaining_primary(
    ca, fdb, monkeypatch
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active"})
    monkeypatch.setattr(ip_binding, "_get_db", lambda: fdb)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    device_uuid = "11111111-2222-3333-4444-555555555555"
    await manager.bind(
        "42", "192.168.1.2", device_uuid=device_uuid, create_firewall_rule=False
    )
    primary = f"cert_ip_binding:device:{device_uuid}"
    delete = fdb.delete_durable

    async def deny_primary(key):
        return None if key == primary else await delete(key)

    monkeypatch.setattr(fdb, "delete_durable", deny_primary)
    result = await ca.revoke_certificate(42)
    assert primary in fdb.store
    assert result["enforcement_pending"] is True
    assert "cert_revocation_pending:42" in fdb.store
    monkeypatch.setattr(fdb, "delete_durable", delete)
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is False
    assert primary not in fdb.store


@pytest.mark.parametrize("ack", [None, False, 1])
async def test_unknown_binding_absence_keeps_revocation_pending(
    ca, fdb, monkeypatch, ack
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active"})
    monkeypatch.setattr(ip_binding, "_get_db", lambda: fdb)
    monkeypatch.setattr(
        ip_binding, "cert_ip_binding_manager", ip_binding.CertificateIPBindingManager()
    )
    monkeypatch.setattr(fdb, "confirm_durable_value", AsyncMock(return_value=ack))
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is True
    assert "cert_revocation_pending:42" in fdb.store


async def test_incomplete_binding_inventory_cannot_finish_revocation(
    ca, fdb, monkeypatch
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active"})
    monkeypatch.setattr(ip_binding, "_get_db", lambda: fdb)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    device_uuid = "11111111-2222-3333-4444-555555555555"
    await manager.bind(
        "42", "192.168.1.2", device_uuid=device_uuid, create_firewall_rule=False
    )
    fdb.store.pop("cert_ip_binding:42")
    primary = f"cert_ip_binding:device:{device_uuid}"
    scan = fdb.scan
    monkeypatch.setattr(fdb, "scan", AsyncMock(return_value=(0, [])))
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is True
    assert primary in fdb.store and "cert_revocation_pending:42" in fdb.store
    monkeypatch.setattr(fdb, "scan", scan)
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is False
    assert primary not in fdb.store


async def test_changed_binding_inventory_keeps_retry_until_all_receipts_retire(
    ca, fdb, monkeypatch
):
    from api.certificates.network import ip_binding

    ca._record_issued_certificate(42, {"status": "active"})
    monkeypatch.setattr(ip_binding, "_get_db", lambda: fdb)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    first_uuid = "11111111-2222-3333-4444-555555555555"
    second_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    await manager.bind(
        "42", "192.168.1.2", device_uuid=first_uuid, create_firewall_rule=False
    )
    fdb.store.pop("cert_ip_binding:42")
    confirm = fdb.confirm_durable_keyset
    observations = []

    async def changed_keyset(pattern, keys):
        observations.append(1)
        if len(observations) == 2:
            await manager.bind(
                "42", "192.168.1.3", device_uuid=second_uuid, create_firewall_rule=False
            )
        return await confirm(pattern, keys)

    monkeypatch.setattr(fdb, "confirm_durable_keyset", changed_keyset)
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is True
    assert f"cert_ip_binding:device:{first_uuid}" in fdb.store
    assert f"cert_ip_binding:device:{second_uuid}" in fdb.store
    monkeypatch.setattr(fdb, "confirm_durable_keyset", confirm)
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is True
    result = await ca.revoke_certificate(42)
    assert result["enforcement_pending"] is False
    assert f"cert_ip_binding:device:{first_uuid}" not in fdb.store
    assert f"cert_ip_binding:device:{second_uuid}" not in fdb.store
    assert "cert_revocation_pending:42" not in fdb.store
