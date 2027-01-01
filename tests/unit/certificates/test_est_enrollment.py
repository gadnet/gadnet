from __future__ import annotations

import base64
from fnmatch import fnmatch
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from api.certificates import est_enrollment as mod
from api.certificates.internal_ca import InternalCAManager
from api.certificates.manager import CertificateManager
from api.core.config import ESTConfig


class _FakeDB:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, key: str):
        return self.store.get(key)

    async def set(self, key: str, value, expire: int | None = None) -> bool:
        self.store[key] = value if isinstance(value, str) else str(value)
        return True

    async def set_nx(self, key: str, value, expire: int | None = None) -> bool:
        if key in self.store:
            return False
        self.store[key] = value if isinstance(value, str) else str(value)
        return True

    async def delete(self, key: str) -> bool:
        return self.store.pop(key, None) is not None

    async def keys(self, pattern: str = "*") -> list[str]:
        return [k for k in list(self.store) if fnmatch(k, pattern)]


def _make_csr_b64(
    cn: str = "nas.gadnet.lan",
    *,
    dns_sans: list[str] | None = None,
    ip_sans: list[str] | None = None,
) -> tuple[bytes, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    )
    san_items: list[x509.GeneralName] = [x509.DNSName(d) for d in (dns_sans or [])]
    if ip_sans:
        import ipaddress

        san_items.extend(x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_sans)
    if san_items:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_items), critical=False
        )
    csr = builder.sign(key, hashes.SHA256())
    return base64.encodebytes(csr.public_bytes(serialization.Encoding.DER)), key


def _basic(user: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()


@pytest.fixture
def est_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca = InternalCAManager()
    ca.ca_dir = ca_dir
    ca.root_ca_cert = ca_dir / "root_ca.crt"
    ca.root_ca_key = ca_dir / "root_ca.key"
    ca.intermediate_ca_cert = ca_dir / "intermediate_ca.crt"
    ca.intermediate_ca_key = ca_dir / "intermediate_ca.key"
    ca.root_crl_file = ca_dir / "root_ca.crl"
    ca.intermediate_crl_file = ca_dir / "intermediate_ca.crl"
    ca.crl_dir = ca_dir / "crl"
    ca.serial_file = ca_dir / "serial.txt"
    ca.crl_number_file = ca_dir / "crlnumber.txt"
    ca.certs_db_file = ca_dir / "certificates.json"
    ca.pq_dir = ca_dir / "pq"
    ca.pq_root_ca_cert = ca.pq_dir / "root_ca_pq.crt"
    ca.pq_root_ca_key = ca.pq_dir / "root_ca_pq.key"
    ca.pq_intermediate_ca_cert = ca.pq_dir / "intermediate_ca_pq.crt"
    ca.pq_intermediate_ca_key = ca.pq_dir / "intermediate_ca_pq.key"

    fake_db = _FakeDB()
    monkeypatch.setattr(mod, "db", fake_db)
    monkeypatch.setattr(
        mod,
        "audit_logger",
        SimpleNamespace(log_security_event=AsyncMock()),
    )
    monkeypatch.setattr(
        mod,
        "get_mac_from_ip",
        AsyncMock(return_value="aa:bb:cc:dd:ee:ff"),
    )

    cfg = ESTConfig(
        EST_ENABLED=True,
        EST_PQC_TRANSPORT_MODE="hybrid",
        EST_PQ_ISSUANCE_ENABLED=False,
        EST_REENROLL_ENABLED=True,
        EST_BIND_SOURCE_MAC=True,
    )
    monkeypatch.setattr(mod, "resolve_effective_est_config", lambda: (cfg, "default"))

    cm = CertificateManager()
    cm.ca_cert_path = str(ca.root_ca_cert)
    cm.intermediate_ca_cert_path = str(ca.intermediate_ca_cert)
    cm.revocation_list_file = str(tmp_path / "revoked.txt")
    monkeypatch.setattr(
        cm,
        "_issuer_revocation_status",
        AsyncMock(return_value=True),
    )

    monkeypatch.setattr("api.certificates.manager.certificate_manager", cm)
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager", lambda: ca
    )
    monkeypatch.setattr(mod, "get_internal_ca_manager", lambda: ca)
    return SimpleNamespace(ca=ca, db=fake_db, cfg=cfg, cm=cm)


@pytest.mark.asyncio
async def test_token_validation_guards(est_env) -> None:
    await est_env.ca.ensure_ca_infrastructure()

    with pytest.raises(mod.ESTValidationError, match="MAC"):
        await mod.create_enrollment_token(
            common_name="dev.gadnet.lan",
            created_by="admin",
            device_mac=None,
            bind_source_mac=True,
        )

    with pytest.raises(mod.ESTValidationError, match="reserved"):
        await mod.create_enrollment_token(
            common_name="admin.gadnet.lan",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
            profile="server",
        )

    with pytest.raises(mod.ESTValidationError, match="reserved by the router"):
        await mod.create_enrollment_token(
            common_name="nas.gadnet.lan",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
            profile="server",
            san_ips=["127.0.0.1"],
        )

    with pytest.raises(mod.ESTValidationError, match="ML-DSA-65"):
        await mod.create_enrollment_token(
            common_name="pqdev.gadnet.lan",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
            signature_algorithm="pq",
        )


@pytest.mark.asyncio
async def test_enroll_and_reenroll_end_to_end_with_pqc_tls(
    est_env, monkeypatch
) -> None:
    await est_env.ca.ensure_ca_infrastructure()

    ca_b64 = await mod.get_ca_certs()
    ca_certs = pkcs7.load_der_pkcs7_certificates(base64.b64decode(ca_b64))
    assert len(ca_certs) == 2

    rec, secret = await mod.create_enrollment_token(
        common_name="nas.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server_client",
        san_domains=["nas.gadnet.lan"],
        san_ips=["192.168.10.20"],
        ca_manager=est_env.ca,
    )
    assert rec.token_hash not in secret
    assert len(await mod.list_active_tokens()) == 1

    csr_b64, _ = _make_csr_b64("nas.gadnet.lan")
    ssl_obj = SimpleNamespace(
        group=lambda: "X25519MLKEM768",
        version=lambda: "TLSv1.3",
    )

    with pytest.raises(mod.ESTForbiddenError):
        await mod.simple_enroll(
            csr_b64,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.20",
            ssl_object=ssl_obj,
            label="client",
        )

    monkeypatch.setattr(
        mod, "get_mac_from_ip", AsyncMock(return_value="11:22:33:44:55:66")
    )
    with pytest.raises(mod.ESTForbiddenError, match="MAC"):
        await mod.simple_enroll(
            csr_b64,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.20",
            ssl_object=ssl_obj,
            label="mtls",
        )
    monkeypatch.setattr(
        mod, "get_mac_from_ip", AsyncMock(return_value="aa:bb:cc:dd:ee:ff")
    )

    cert_p7b = await mod.simple_enroll(
        csr_b64,
        auth_header=_basic(rec.token_id, secret),
        client_ip="192.168.10.20",
        ssl_object=ssl_obj,
        label="mtls",
    )
    issued = pkcs7.load_der_pkcs7_certificates(base64.b64decode(cert_p7b))
    assert len(issued) == 1
    leaf = issued[0]
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku

    with pytest.raises(mod.ESTAuthError):
        await mod.simple_enroll(
            csr_b64,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.20",
            ssl_object=ssl_obj,
            label="mtls",
        )

    certs = await mod.list_est_certificates()
    assert len(certs) == 1
    assert certs[0].hybrid_pqc is True
    assert certs[0].negotiated_tls_group == "X25519MLKEM768"

    leaf_pem = leaf.public_bytes(serialization.Encoding.PEM).decode()
    bad_csr, _ = _make_csr_b64("other.gadnet.lan")
    with pytest.raises(mod.ESTForbiddenError, match="Common Name"):
        await mod.simple_reenroll(
            bad_csr,
            peer_cert_pem=leaf_pem,
            client_ip="192.168.10.20",
            ssl_object=ssl_obj,
            label="mtls",
        )

    est_env.db.store["device_block:aa:bb:cc:dd:ee:ff"] = '{"blocked":true}'
    new_csr, _ = _make_csr_b64("nas.gadnet.lan")
    with pytest.raises(mod.ESTForbiddenError, match="blocked"):
        await mod.simple_reenroll(
            new_csr,
            peer_cert_pem=leaf_pem,
            client_ip="192.168.10.20",
            ssl_object=ssl_obj,
        )
    est_env.db.store.pop("device_block:aa:bb:cc:dd:ee:ff")

    renewed_p7b = await mod.simple_reenroll(
        new_csr,
        peer_cert_pem=leaf_pem,
        client_ip="192.168.10.20",
        ssl_object=ssl_obj,
        label="mtls",
    )
    renewed_leaf = pkcs7.load_der_pkcs7_certificates(base64.b64decode(renewed_p7b))[0]
    assert renewed_leaf.serial_number != leaf.serial_number

    all_certs = await mod.list_est_certificates()
    assert len(all_certs) == 2
    assert any(c.renewed_from == str(leaf.serial_number) for c in all_certs)

    revoked = await mod.revoke_est_certificate(str(leaf.serial_number), actor="admin")
    assert revoked.revoked is True
    with pytest.raises(mod.ESTForbiddenError):
        await mod.simple_reenroll(
            new_csr,
            peer_cert_pem=leaf_pem,
            client_ip="192.168.10.20",
            ssl_object=ssl_obj,
        )


@pytest.mark.asyncio
async def test_pq_enrollment_and_token_revocation(est_env, monkeypatch) -> None:
    await est_env.ca.ensure_ca_infrastructure()
    est_env.cfg.EST_PQ_ISSUANCE_ENABLED = True
    monkeypatch.setattr(mod, "pq_supported", lambda: True)

    rec, secret = await mod.create_enrollment_token(
        common_name="pqnode.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server_client",
        signature_algorithm="pq",
        san_domains=["pqnode.gadnet.lan"],
    )

    voided = await mod.revoke_tokens_for_device("aa:bb:cc:dd:ee:ff", actor="admin")
    assert voided == 1
    assert await mod.list_active_tokens() == []

    rec2, secret2 = await mod.create_enrollment_token(
        common_name="pqnode.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server_client",
        signature_algorithm="pq",
        san_domains=["pqnode.gadnet.lan"],
    )

    rogue_csr, _ = _make_csr_b64("pqnode.gadnet.lan", dns_sans=["rogue.gadnet.lan"])
    with pytest.raises(mod.ESTValidationError, match="outside authorized policy"):
        await mod.simple_enroll(
            rogue_csr,
            auth_header=_basic(rec2.token_id, secret2),
            client_ip="192.168.10.20",
            label="pq",
        )

    rec3, secret3 = await mod.create_enrollment_token(
        common_name="pqnode.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server_client",
        signature_algorithm="pq",
        san_domains=["pqnode.gadnet.lan"],
    )
    ok_csr, _ = _make_csr_b64("pqnode.gadnet.lan", dns_sans=["pqnode.gadnet.lan"])
    fake_leaf_pem = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pqnode.gadnet.lan")])
        )
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq-int")]))
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(99887766)
        .not_valid_before(
            est_env.ca.root_ca_cert
            and __import__("datetime").datetime.now(__import__("datetime").UTC)
        )
        .not_valid_after(
            __import__("datetime").datetime.now(__import__("datetime").UTC)
            + __import__("datetime").timedelta(days=47)
        )
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    monkeypatch.setattr(
        est_env.ca,
        "sign_csr",
        AsyncMock(
            return_value={
                "success": True,
                "certificate": fake_leaf_pem,
                "serial_number": 99887766,
            }
        ),
    )
    out = await mod.simple_enroll(
        ok_csr,
        auth_header=_basic(rec3.token_id, secret3),
        client_ip="192.168.10.20",
        label="pq",
    )
    assert len(pkcs7.load_der_pkcs7_certificates(base64.b64decode(out))) == 1


@pytest.mark.asyncio
async def test_est_enrollment_edge_paths_and_error_branches(
    est_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    await est_env.ca.ensure_ca_infrastructure()

    with pytest.raises(mod.ESTValidationError, match="MAC"):
        await mod.create_enrollment_token(
            common_name="dev.gadnet.lan",
            created_by="admin",
            device_mac="not-a-mac",
        )
    with pytest.raises(mod.ESTValidationError, match="Wildcard"):
        await mod.create_enrollment_token(
            common_name="dev.gadnet.lan",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
            profile="server",
            san_domains=["*.gadnet.lan"],
        )
    with pytest.raises(mod.ESTValidationError, match="Invalid IP SAN"):
        await mod.create_enrollment_token(
            common_name="dev.gadnet.lan",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
            profile="server",
            san_domains=["dev.gadnet.lan"],
            san_ips=["999.999.999.999"],
        )
    with pytest.raises(mod.ESTValidationError, match="Server EST profile requires"):
        await mod.create_enrollment_token(
            common_name="My Client Sensor",
            created_by="admin",
            device_mac="aa:bb:cc:dd:ee:ff",
            profile="server",
        )

    csrattrs_classic = await mod.get_csr_attrs()
    assert len(base64.b64decode(csrattrs_classic)) > 0
    with pytest.raises(mod.ESTForbiddenError):
        await mod.get_csr_attrs(label="pq")
    with pytest.raises(mod.ESTForbiddenError):
        await mod.get_ca_certs(label="pq")

    est_env.cfg.EST_PQ_ISSUANCE_ENABLED = True
    monkeypatch.setattr(mod, "pq_supported", lambda: True)
    csrattrs_pq = await mod.get_csr_attrs(label="pq")
    assert len(base64.b64decode(csrattrs_pq)) > 0

    monkeypatch.setattr(
        est_env.ca, "_pq_intermediate_exists", AsyncMock(return_value=False)
    )
    with pytest.raises(mod.ESTUnavailableError):
        await mod.get_ca_certs(label="pq", ca_manager=est_env.ca)

    from datetime import UTC, datetime, timedelta

    rec, secret = await mod.create_enrollment_token(
        common_name="exp.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="client",
    )
    expired_json = rec.model_copy(
        update={"expires_at": (datetime.now(UTC) - timedelta(seconds=10)).isoformat()}
    ).model_dump_json()
    est_env.db.store[f"{mod._TOKEN_KEY_PREFIX}{rec.token_id}"] = expired_json

    csr_b64, _ = _make_csr_b64("exp.gadnet.lan")
    with pytest.raises(mod.ESTAuthError, match="expired"):
        await mod.simple_enroll(
            csr_b64,
            auth_header=_basic(rec.token_id, secret),
            client_ip="192.168.10.20",
        )
    assert await mod.list_active_tokens() == []

    for bad_auth in (
        None,
        "Bearer abc",
        "Basic !!!notb64!!!",
        _basic("onlyuser", "")[:-1],
    ):
        with pytest.raises(mod.ESTAuthError):
            await mod.simple_enroll(
                csr_b64, auth_header=bad_auth, client_ip="192.168.10.20"
            )

    rec2, _ = await mod.create_enrollment_token(
        common_name="revtok.gadnet.lan",
        created_by="admin",
        device_mac="aa:bb:cc:dd:ee:ff",
    )
    assert await mod.revoke_enrollment_token(rec2.token_id, actor="admin") is True
    with pytest.raises(mod.ESTNotFoundError):
        await mod.revoke_enrollment_token("est-missing", actor="admin")

    est_env.cfg.EST_REENROLL_ENABLED = False
    with pytest.raises(mod.ESTForbiddenError, match="disabled"):
        await mod.simple_reenroll(
            csr_b64, peer_cert_pem=None, client_ip="192.168.10.20"
        )
    est_env.cfg.EST_REENROLL_ENABLED = True

    with pytest.raises(mod.ESTAuthError, match="required"):
        await mod.simple_reenroll(
            csr_b64, peer_cert_pem=None, client_ip="192.168.10.20"
        )
    with pytest.raises(mod.ESTAuthError, match="Unparsable"):
        await mod.simple_reenroll(
            csr_b64, peer_cert_pem="BAD PEM", client_ip="192.168.10.20"
        )

    root_pem = est_env.ca.root_ca_cert.read_text(encoding="utf-8")
    root_cert = x509.load_pem_x509_certificate(root_pem.encode())
    est_env.db.store[f"{mod._CERT_KEY_PREFIX}{root_cert.serial_number}"] = (
        mod.ESTCertRecord(
            serial_number=str(root_cert.serial_number),
            common_name="Root CA",
            device_mac="aa:bb:cc:dd:ee:ff",
            profile="client",
            signature_algorithm="classical",
            issued_at=datetime.now(UTC).isoformat(),
            expires_at=(datetime.now(UTC) + timedelta(days=30)).isoformat(),
        ).model_dump_json()
    )
    with pytest.raises(mod.ESTForbiddenError, match="CA certificates"):
        await mod.simple_reenroll(
            csr_b64, peer_cert_pem=root_pem, client_ip="192.168.10.20"
        )

    with pytest.raises(mod.ESTNotFoundError):
        await mod.revoke_est_certificate("999999999", actor="admin")
