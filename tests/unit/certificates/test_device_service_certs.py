from __future__ import annotations

import base64
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import PolicyBuilder, Store
from pydantic import ValidationError

from api.certificates import device_service as ds

NAS_MAC = "aa:bb:cc:00:00:01"
LAPTOP_MAC = "aa:bb:cc:00:00:02"
ISOLATED_MAC = "aa:bb:cc:00:00:03"
DOMAIN = "gadnet"


class _FakeDB:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}

    async def get(self, key: str, *a, **k):
        return self.store.get(key)

    async def set(self, key: str, value: Any, *a, **k) -> bool:
        self.store[key] = value
        return True

    async def delete(self, key: str, *a, **k) -> bool:
        return self.store.pop(key, None) is not None


@pytest.fixture
def fake_db() -> _FakeDB:
    db = _FakeDB()
    db.store[f"device_info:{NAS_MAC}"] = {
        "mac_address": NAS_MAC,
        "hostname": "NAS Box",
        "ip_address": "192.168.1.20",
        "zone": "trusted",
    }
    db.store[f"device_info:{LAPTOP_MAC}"] = {
        "mac_address": LAPTOP_MAC,
        "hostname": "laptop",
        "ip_address": "192.168.1.30",
        "zone": "trusted",
    }
    db.store[f"device_info:{ISOLATED_MAC}"] = {
        "mac_address": ISOLATED_MAC,
        "hostname": "cam",
        "ip_address": "192.168.1.40",
        "zone": "isolation",
    }
    return db


@pytest.fixture
async def ca(tmp_path: Path, fake_db: _FakeDB):
    ca_path = tmp_path / "ca"
    ca_path.mkdir()
    ssl_path = tmp_path / "ssl"
    ssl_path.mkdir()
    audit = MagicMock()
    audit.log_security_event = AsyncMock()
    with (
        patch("api.certificates.internal_ca.IS_WINDOWS", True),
        patch("api.certificates.internal_ca.IS_DEVELOPMENT", True),
        patch("api.certificates.internal_ca.get_config") as cfg,
        patch("api.certificates.internal_ca.db", fake_db),
        patch.object(ds, "db", fake_db),
        patch.object(ds, "audit_logger", audit),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager.unbind",
            AsyncMock(),
        ),
        patch.object(ds, "_local_domain", lambda: DOMAIN),
        patch.object(ds, "device_service_certs_enabled", lambda: True),
    ):
        sec = cfg.return_value.security
        sec.CA_DIR = str(ca_path)
        sec.SSL_DIR = str(ssl_path)
        sec.PKI_BASE_URL = "http://pki.gadnet/pki"
        sec.CRL_VALIDITY_DAYS = 1
        sec.OCSP_ENABLED = True
        sec.LETSENCRYPT_ENABLED = False
        sec.SERVER_KEY_ALGO = "EC-P256"
        sec.CERT_CLOCK_SKEW_HOURS = 24
        sec.INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES = None
        sec.INTERMEDIATE_CA_PERMITTED_IP_NETWORKS = ["192.168.1.0/24", "127.0.0.0/8"]
        cfg.return_value.network.ROUTER_IP = "192.168.1.1"
        cfg.return_value.network.SETUP_AP_IP = "10.0.0.1"

        from api.certificates.internal_ca import InternalCAManager

        manager = InternalCAManager()
        manager.ca_dir = ca_path
        manager.root_ca_cert = ca_path / "root_ca.crt"
        manager.root_ca_key = ca_path / "root_ca.key"
        manager.intermediate_ca_cert = ca_path / "intermediate_ca.crt"
        manager.intermediate_ca_key = ca_path / "intermediate_ca.key"
        manager.cert_db = ca_path / "certificates.json"
        manager.serial_number_file = ca_path / "serial.txt"
        manager.cert_path = ssl_path / "server.crt"
        manager.key_path = ssl_path / "server.key"
        assert (await manager.ensure_ca_infrastructure())["success"] is True
        yield manager


@pytest.fixture
def issuer(ca) -> ds.DeviceServiceCertIssuer:
    return ds.DeviceServiceCertIssuer(ca_manager=ca)


def _root(ca) -> x509.Certificate:
    return x509.load_pem_x509_certificate(ca.root_ca_cert.read_bytes())


def _intermediate(ca) -> x509.Certificate:
    return x509.load_pem_x509_certificate(ca.intermediate_ca_cert.read_bytes())


def _req(**kw) -> ds.DeviceServiceCertRequest:
    return ds.DeviceServiceCertRequest(**kw)


@pytest.mark.asyncio
async def test_server_profile_validates_by_name_and_ip(ca, issuer) -> None:
    issued = await issuer.issue(_req(device_mac=NAS_MAC, profile="server"), actor="a")
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())

    assert issued.common_name == "nas-box.gadnet"
    assert issued.san_ips == ["192.168.1.20"]
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert list(eku.value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    assert eku.critical is False

    import ipaddress

    store = Store([_root(ca)])
    for subject in (
        x509.DNSName("nas-box.gadnet"),
        x509.IPAddress(ipaddress.ip_address("192.168.1.20")),
    ):
        PolicyBuilder().store(store).build_server_verifier(subject).verify(
            leaf, [_intermediate(ca)]
        )


@pytest.mark.asyncio
async def test_client_profile_is_a_client_cert_and_not_a_server_cert(
    ca, issuer
) -> None:
    issued = await issuer.issue(
        _req(device_mac=LAPTOP_MAC, profile="client"), actor="a"
    )
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
    store = Store([_root(ca)])

    PolicyBuilder().store(store).build_client_verifier().verify(
        leaf, [_intermediate(ca)]
    )
    with pytest.raises(x509.verification.VerificationError):
        PolicyBuilder().store(store).build_server_verifier(
            x509.DNSName("laptop.gadnet")
        ).verify(leaf, [_intermediate(ca)])


@pytest.mark.asyncio
async def test_device_cert_cannot_pose_as_the_admin(ca, issuer) -> None:
    from api.certificates.manager import CertificateManager

    issued = await issuer.issue(
        _req(device_mac=LAPTOP_MAC, profile="client"), actor="a"
    )
    manager = CertificateManager.__new__(CertificateManager)
    assert manager._parse_and_validate_cert_basics(issued.cert_pem, "admin") == (
        None,
        None,
    )


@pytest.mark.asyncio
async def test_default_signer_profile_is_unchanged(ca) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    result = await ca._sign_external_public_key(
        public_key=key.public_key(),
        common_name="box.lan",
        san_domains=[],
        san_ips=[],
        validity_days=10,
        certificate_type="csr_signed",
    )
    leaf = x509.load_pem_x509_certificates(result["certificate"].encode())[0]
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert set(eku.value) == {
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    }
    assert eku.critical is True


def _write(tmp: Path, name: str, data: str) -> str:
    path = tmp / name
    path.write_text(data)
    return str(path)


def _handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext, sni: str):
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=sni)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    done = {"c": False, "s": False}
    for _ in range(50):
        for side, obj, out, peer_in in (
            ("c", client, c_out, s_in),
            ("s", server, s_out, c_in),
        ):
            if not done[side]:
                try:
                    obj.do_handshake()
                    done[side] = True
                except ssl.SSLWantReadError:
                    pass
            data = out.read()
            if data:
                peer_in.write(data)
        if all(done.values()):
            client.write(b"ping")
            s_in.write(c_out.read())
            assert server.read(4) == b"ping"
            return server
    raise AssertionError("handshake did not complete")


def _contexts(tmp: Path, ca, nas, laptop, crl_pem: str | None = None):
    root_file = _write(tmp, "root.pem", ca.root_ca_cert.read_text())

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(
        _write(tmp, "nas.pem", nas.cert_pem + nas.ca_chain_pem),
        _write(tmp, "nas.key", nas.key_pem),
    )
    server_ctx.verify_mode = ssl.CERT_REQUIRED
    server_ctx.load_verify_locations(root_file)
    if crl_pem is not None:
        server_ctx.load_verify_locations(_write(tmp, "crl.pem", crl_pem))
        server_ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.load_verify_locations(root_file)
    client_ctx.load_cert_chain(
        _write(tmp, "laptop.pem", laptop.cert_pem + laptop.ca_chain_pem),
        _write(tmp, "laptop.key", laptop.key_pem),
    )
    return server_ctx, client_ctx


def _published_crl_pem(ca) -> str:
    der = (ca.ca_dir / "intermediate_ca.crl").read_bytes()
    return x509.load_der_x509_crl(der).public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.asyncio
async def test_two_devices_complete_mutual_tls(tmp_path, ca, issuer) -> None:
    nas = await issuer.issue(_req(device_mac=NAS_MAC, profile="server"), actor="a")
    laptop = await issuer.issue(
        _req(device_mac=LAPTOP_MAC, profile="client"), actor="a"
    )
    server_ctx, client_ctx = _contexts(tmp_path, ca, nas, laptop)

    server = _handshake(server_ctx, client_ctx, "nas-box.gadnet")
    peer = x509.load_der_x509_certificate(server.getpeercert(binary_form=True))
    assert peer.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
        "laptop.gadnet"
    )


@pytest.mark.asyncio
async def test_a_stranger_without_a_gadnet_cert_is_refused(
    tmp_path, ca, issuer
) -> None:
    nas = await issuer.issue(_req(device_mac=NAS_MAC, profile="server"), actor="a")
    laptop = await issuer.issue(
        _req(device_mac=LAPTOP_MAC, profile="client"), actor="a"
    )
    server_ctx, _ = _contexts(tmp_path, ca, nas, laptop)
    stranger = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    stranger.load_verify_locations(str(tmp_path / "root.pem"))
    with pytest.raises(ssl.SSLError):
        _handshake(server_ctx, stranger, "nas-box.gadnet")


@pytest.mark.asyncio
async def test_revocation_reaches_the_peer_through_the_published_crl(
    tmp_path, ca, issuer, fake_db
) -> None:
    nas = await issuer.issue(_req(device_mac=NAS_MAC, profile="server"), actor="a")
    laptop = await issuer.issue(
        _req(device_mac=LAPTOP_MAC, profile="client"), actor="a"
    )
    await ca.generate_all_crls()
    server_ctx, client_ctx = _contexts(
        tmp_path, ca, nas, laptop, crl_pem=_published_crl_pem(ca)
    )
    _handshake(server_ctx, client_ctx, "nas-box.gadnet")

    await issuer.revoke(laptop.serial_number, reason="key_compromise", actor="admin")

    row = await ca.get_certificate_by_serial(laptop.serial_number)
    assert row["status"] == "revoked"
    assert f"cert_revoked:{laptop.serial_number}" in fake_db.store
    assert f"cert:device_service:{laptop.serial_number}" not in fake_db.store
    listed = {r["serial_number"]: r for r in await issuer.list_certs()}
    assert listed[str(laptop.serial_number)]["status"] == "revoked"

    server_ctx, client_ctx = _contexts(
        tmp_path, ca, nas, laptop, crl_pem=_published_crl_pem(ca)
    )
    with pytest.raises(ssl.SSLError):
        _handshake(server_ctx, client_ctx, "nas-box.gadnet")


@pytest.mark.asyncio
async def test_revoke_refuses_a_serial_that_is_not_a_device_cert(ca, issuer) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    other = await ca._sign_external_public_key(
        public_key=key.public_key(),
        common_name="box.lan",
        san_domains=[],
        san_ips=[],
        validity_days=10,
        certificate_type="csr_signed",
    )
    with pytest.raises(ds.DeviceServiceCertNotFoundError):
        await issuer.revoke(other["serial_number"], reason="superseded", actor="a")


@pytest.mark.asyncio
async def test_p12_carries_key_leaf_and_chain_under_the_passphrase(ca, issuer) -> None:
    issued = await issuer.issue(
        _req(
            device_mac=LAPTOP_MAC,
            profile="server_client",
            key_format="p12",
            p12_passphrase="correct horse battery",
        ),
        actor="a",
    )
    assert issued.key_pem is None and issued.p12_b64
    blob = base64.b64decode(issued.p12_b64)
    key, leaf, extra = pkcs12.load_key_and_certificates(blob, b"correct horse battery")
    assert leaf is not None and key is not None
    assert leaf.public_key().public_numbers() == key.public_key().public_numbers()
    assert {c.subject for c in extra} == {_root(ca).subject, _intermediate(ca).subject}
    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(blob, b"wrong passphrase!!")


@pytest.mark.asyncio
async def test_csr_mode_keeps_the_key_and_ignores_the_csr_names(ca, issuer) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin.gadnet")])
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("admin.gadnet")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    issued = await issuer.issue(
        _req(
            device_mac=NAS_MAC,
            csr_pem=csr.public_bytes(serialization.Encoding.PEM).decode(),
        ),
        actor="a",
    )
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
    assert issued.key_pem is None and issued.p12_b64 is None
    assert leaf.public_key().public_numbers() == key.public_key().public_numbers()
    names = leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)
    assert names == ["nas-box.gadnet"]


@pytest.mark.asyncio
async def test_member_provisioning_csr_cannot_become_a_server_cert(ca) -> None:
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("router.example"),
                    x509.IPAddress(ipaddress.ip_address("192.168.1.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    with patch.object(
        type(ca), "_name_constraint_violations", staticmethod(lambda *_: [])
    ):
        result = await ca.sign_csr(
            csr.public_bytes(serialization.Encoding.PEM).decode(),
            certificate_type="client_auth",
            override_common_name="kid-aa-bb-cc-00-00-01",
            client_only=True,
        )
    assert result["success"] is True, result
    leaf = x509.load_pem_x509_certificate(result["certificate"].encode())
    eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.IPAddress) == []
    assert san.get_values_for_type(x509.DNSName) == ["kid-aa-bb-cc-00-00-01"]


@pytest.mark.asyncio
async def test_scep_account_identity_is_not_a_dns_san(ca, tmp_path):
    import shutil
    import subprocess

    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "alice")]))
        .sign(key, hashes.SHA256())
    )
    result = await ca.sign_csr(
        csr.public_bytes(serialization.Encoding.PEM).decode(),
        override_common_name="alice",
        client_only=True,
        include_cn_san=False,
        certificate_type="scep_client",
    )
    assert result["success"], result
    leaf = x509.load_pem_x509_certificate(result["certificate"].encode())
    with pytest.raises(x509.ExtensionNotFound):
        leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert list(
        leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    ) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert leaf.public_key().public_numbers() == key.public_key().public_numbers()
    if shutil.which("openssl"):
        path = tmp_path / "scep-client.pem"
        path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        check = subprocess.run(
            [
                "openssl",
                "verify",
                "-purpose",
                "sslclient",
                "-CAfile",
                str(ca.root_ca_cert),
                "-untrusted",
                str(ca.intermediate_ca_cert),
                str(path),
            ],
            capture_output=True,
        )
        assert check.returncode == 0, check.stderr.decode()


@pytest.mark.asyncio
async def test_scep_ra_identity_persists_encrypted_transport_key(ca, monkeypatch):
    from api.certificates import scep_enrollment

    monkeypatch.setattr(scep_enrollment, "get_internal_ca_manager", lambda: ca)
    cert, key, issuer = await scep_enrollment.identity()
    assert b"ENCRYPTED PRIVATE KEY" in (ca.ca_dir / "scep_ra.key").read_bytes()
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature and usage.key_encipherment
    cert.verify_directly_issued_by(issuer)
    again, reloaded, _ = await scep_enrollment.identity()
    assert again.fingerprint(hashes.SHA256()) == cert.fingerprint(hashes.SHA256())
    assert reloaded.public_key().public_numbers() == key.public_key().public_numbers()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"device_mac": "not-a-mac"},
        {"device_mac": NAS_MAC, "hostname": "two.labels"},
        {"device_mac": NAS_MAC, "hostname": "bad_label"},
        {"device_mac": NAS_MAC, "extra_dns_names": ["*.nas.gadnet"]},
        {"device_mac": NAS_MAC, "extra_dns_names": ["x" * 70 + ".gadnet"]},
        {"device_mac": NAS_MAC, "extra_dns_names": [f"n{i}.gadnet" for i in range(9)]},
        {"device_mac": NAS_MAC, "validity_days": 101},
        {"device_mac": NAS_MAC, "key_format": "p12"},
        {"device_mac": NAS_MAC, "key_format": "p12", "p12_passphrase": "short"},
        {"device_mac": NAS_MAC, "p12_passphrase": "long enough passphrase"},
        {"device_mac": NAS_MAC, "csr_pem": "x", "key_format": "p12"},
        {"device_mac": NAS_MAC, "unexpected": True},
    ],
)
def test_request_validation_rejects(kwargs) -> None:
    with pytest.raises(ValidationError):
        ds.DeviceServiceCertRequest(**kwargs)


def test_request_normalises_mac_and_names() -> None:
    req = ds.DeviceServiceCertRequest(
        device_mac="AA-BB-CC-00-00-01",
        hostname="NAS",
        extra_dns_names=["Files.Gadnet.", "files.gadnet"],
    )
    assert req.device_mac == NAS_MAC
    assert req.hostname == "nas"
    assert req.extra_dns_names == ["files.gadnet"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"device_mac": "aa:bb:cc:99:99:99"}, ds.DeviceServiceCertNotFoundError),
        (
            {"device_mac": NAS_MAC, "hostname": "admin"},
            ds.DeviceServiceCertValidationError,
        ),
        (
            {"device_mac": NAS_MAC, "extra_dns_names": ["setup.gadnet"]},
            ds.DeviceServiceCertValidationError,
        ),
        (
            {"device_mac": NAS_MAC, "extra_dns_names": ["nas.example.com"]},
            ds.DeviceServiceCertValidationError,
        ),
        (
            {"device_mac": NAS_MAC, "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----"},
            ds.DeviceServiceCertValidationError,
        ),
    ],
)
async def test_issue_refuses(issuer, kwargs, error) -> None:
    with pytest.raises(error):
        await issuer.issue(_req(**kwargs), actor="a")


@pytest.mark.asyncio
async def test_isolation_zone_device_gets_a_warning(issuer) -> None:
    issued = await issuer.issue(_req(device_mac=ISOLATED_MAC), actor="a")
    assert any("isolation" in w for w in issued.warnings)


@pytest.mark.asyncio
async def test_switch_off_refuses_issuance_but_not_revocation(ca, issuer) -> None:
    issued = await issuer.issue(_req(device_mac=NAS_MAC), actor="a")
    with patch.object(ds, "device_service_certs_enabled", lambda: False):
        with pytest.raises(ds.DeviceServiceCertDisabledError):
            await issuer.issue(_req(device_mac=NAS_MAC), actor="a")
        await issuer.revoke(issued.serial_number, reason="superseded", actor="a")


def test_switch_is_declared_in_system_conf() -> None:
    conf = (Path(__file__).resolve().parents[3] / "config/system.conf").read_text(
        encoding="utf-8"
    )
    assert 'export DEVICE_SERVICE_CERTS_ENABLED="true"' in conf


def test_normalize_label() -> None:
    assert ds.normalize_label("NAS Box") == "nas-box"
    assert ds.normalize_label("  --  ") == ""
    assert ds.normalize_label("a" * 80) == "a" * 63


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("exc", "status"),
    [
        (ds.DeviceServiceCertDisabledError("off"), 403),
        (ds.DeviceServiceCertNotFoundError("gone"), 404),
        (ds.DeviceServiceCertValidationError("bad"), 422),
        (ds.DeviceServiceCertError("boom"), 500),
    ],
)
async def test_issue_route_maps_errors(exc, status) -> None:
    from fastapi import HTTPException, Response

    from api.admin.routes import certificates as routes

    fake_issuer = MagicMock()
    fake_issuer.issue = AsyncMock(side_effect=exc)
    user = MagicMock(username="admin")
    with (
        patch.object(routes, "_enforce_local_cert_rate_limit", AsyncMock()),
        patch.object(ds, "get_device_service_cert_issuer", lambda: fake_issuer),
    ):
        with pytest.raises(HTTPException) as caught:
            await routes.issue_device_service_certificate(
                request=_req(device_mac=NAS_MAC),
                response=Response(),
                current_user=user,
            )
    assert caught.value.status_code == status


@pytest.mark.asyncio
async def test_issue_route_marks_the_key_response_no_store() -> None:
    from fastapi import Response

    from api.admin.routes import certificates as routes

    issued = ds.IssuedDeviceServiceCert(
        serial_number=7,
        common_name="nas.gadnet",
        device_mac=NAS_MAC,
        profile="server",
        san_dns=["nas.gadnet"],
        san_ips=[],
        expiry_date=(datetime.now(UTC) + timedelta(days=47)).isoformat(),
        fingerprint_sha256="00",
        cert_pem="c",
        ca_chain_pem="ca",
        key_pem="k",
    )
    fake_issuer = MagicMock()
    fake_issuer.issue = AsyncMock(return_value=issued)
    response = Response()
    with (
        patch.object(routes, "_enforce_local_cert_rate_limit", AsyncMock()),
        patch.object(ds, "get_device_service_cert_issuer", lambda: fake_issuer),
    ):
        body = await routes.issue_device_service_certificate(
            request=_req(device_mac=NAS_MAC),
            response=response,
            current_user=MagicMock(username="admin"),
        )
    assert response.headers["Cache-Control"] == "no-store"
    assert body.key_pem == "k"
    assert body.crl_url.endswith("/intermediate_ca.crl")


ROUTER_LOOKALIKES = [
    "admin.gadnet.local",
    "setup.gadnet.local",
    "pki.gadnet.local",
    "www.gadnet",
    "admin-pq.gadnet",
]


@pytest.mark.parametrize("name", ROUTER_LOOKALIKES)
def test_central_check_reserves_router_lookalikes(name) -> None:
    from api.network.dns_filter.local_records_models import (
        is_reserved_router_hostname,
    )

    assert is_reserved_router_hostname(name)
    assert is_reserved_router_hostname(name.upper() + ".")


@pytest.mark.parametrize("name", ["nas.gadnet", "nas.lan", "sub.gadnet.local"])
def test_central_check_leaves_device_names_alone(name) -> None:
    from api.network.dns_filter.local_records_models import (
        is_reserved_router_hostname,
    )

    assert not is_reserved_router_hostname(name)


def test_central_check_follows_system_conf(monkeypatch) -> None:
    from api.core import config as cfg
    from api.network.dns_filter import local_records_models as m

    values = {
        "GADNET_HOSTNAME": "home.box",
        "CA_PQ_SERVER_HOSTNAME": "pq-admin.home.box",
        "PKI_FQDN": "certs.home.box",
    }
    real = cfg._get_system_value
    monkeypatch.setattr(
        cfg, "_get_system_value", lambda k, d=None, t=str: values.get(k, real(k, d, t))
    )
    monkeypatch.delenv("ZT_PKI_FQDN", raising=False)
    for name in (
        "home.box",
        "admin.home.box",
        "setup.home.box.local",
        "home.box.local",
        "pq-admin.home.box",
        "certs.home.box",
        "admin.home",
    ):
        assert m.is_reserved_router_hostname(name), name


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ROUTER_LOOKALIKES)
async def test_device_issue_refuses_router_lookalikes(issuer, name) -> None:
    with pytest.raises(ds.DeviceServiceCertValidationError, match="reserved"):
        await issuer.issue(_req(device_mac=NAS_MAC, extra_dns_names=[name]), actor="a")


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ROUTER_LOOKALIKES)
async def test_sign_csr_refuses_router_lookalikes(ca, name) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())
    )
    result = await ca.sign_csr(
        csr.public_bytes(serialization.Encoding.PEM).decode(), validity_days=10
    )
    assert result["success"] is False
    assert "reserved" in result["errors"][0]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ROUTER_LOOKALIKES)
async def test_custom_issue_leaf_refuses_router_lookalikes(ca, name) -> None:
    from api.certificates.issuer import IssueLeafRequest, issue_leaf

    with patch("api.certificates.internal_ca.get_internal_ca_manager", lambda: ca):
        result = await issue_leaf(
            IssueLeafRequest(common_name="nas.lan", san_domains=[name])
        )
    assert result.success is False
    assert "reserved" in result.errors[0]


@pytest.mark.parametrize("name", ROUTER_LOOKALIKES)
def test_local_domain_validator_refuses_router_lookalikes(name) -> None:
    from api.network.dns_filter.local_records_models import _validate_local_domain

    with pytest.raises(ValueError):
        _validate_local_domain(name)


@pytest.mark.asyncio
@pytest.mark.parametrize("ip", ["192.168.1.1", "192.168.100.1", "192.168.20.1"])
async def test_router_address_is_never_a_device_ip_san(issuer, fake_db, ip) -> None:
    fake_db.store[f"device_info:{NAS_MAC}"]["ip_address"] = ip
    with pytest.raises(ds.DeviceServiceCertValidationError, match="router"):
        await issuer.issue(_req(device_mac=NAS_MAC), actor="a")
    issued = await issuer.issue(
        _req(device_mac=NAS_MAC, include_device_ip=False), actor="a"
    )
    assert issued.san_ips == []


def test_loopback_is_router_owned() -> None:
    assert ds.router_owned_ip("127.0.0.1")
    assert ds.router_owned_ip("::1")
    assert not ds.router_owned_ip("192.168.1.20")
