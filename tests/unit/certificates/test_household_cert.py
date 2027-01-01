from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtensionOID
from cryptography.x509.verification import (
    Criticality,
    ExtensionPolicy,
    PolicyBuilder,
    Store,
)

from api.certificates import household_cert as hc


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


def _write(path: str, data: bytes, mode: str = "644", **_k) -> None:
    Path(path).write_bytes(data)


@pytest.fixture
async def env(tmp_path: Path):
    ca_path = tmp_path / "ca"
    ca_path.mkdir()
    ssl_path = tmp_path / "ssl"
    ssl_path.mkdir()
    certs = tmp_path / "certs"
    paths = (str(certs / "household-server.pem"), str(certs / "household-server.key"))
    with (
        patch("api.certificates.internal_ca.IS_WINDOWS", True),
        patch("api.certificates.internal_ca.IS_DEVELOPMENT", True),
        patch("api.certificates.internal_ca.get_config") as cfg,
        patch("api.certificates.internal_ca.db", _FakeDB()),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
        patch.object(hc, "household_cert_paths", lambda: paths),
        patch.object(hc, "_write_file_privileged", _write),
        patch.object(hc, "_fix_cert_permissions", MagicMock()),
        patch.object(hc, "_fix_cert_dir_permissions", MagicMock()),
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
        with (
            patch.object(hc, "get_internal_ca_manager", lambda: manager),
            patch("api.certificates.manager.get_internal_ca_manager", lambda: manager),
        ):
            yield manager, paths


def _leaf(path: str) -> x509.Certificate:
    return x509.load_pem_x509_certificates(Path(path).read_bytes())[0]


async def test_issued_certificate_has_no_ip_and_validates_under_the_real_constraints(
    env,
):
    manager, (cert_path, key_path) = env

    assert await hc.ensure_household_server_certificate() == "issued"

    leaf = _leaf(cert_path)
    san = leaf.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ).value
    assert san.get_values_for_type(x509.IPAddress) == []
    from api.core.config import router_hostname

    assert router_hostname() in san.get_values_for_type(x509.DNSName)

    inter = x509.load_pem_x509_certificate(manager.intermediate_ca_cert.read_bytes())
    nc = inter.extensions.get_extension_for_class(x509.NameConstraints).value
    assert any(isinstance(n, x509.IPAddress) for n in nc.permitted_subtrees or [])

    root = x509.load_pem_x509_certificate(manager.root_ca_cert.read_bytes())
    verifier = (
        PolicyBuilder()
        .store(Store([root]))
        .extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.permit_all().require_present(
                x509.SubjectAlternativeName, Criticality.AGNOSTIC, None
            ),
        )
        .build_server_verifier(x509.DNSName(router_hostname()))
    )
    verifier.verify(leaf, [inter])

    assert hc.reissue_reason(cert_path, key_path) is None
    assert await hc.ensure_household_server_certificate() == "ok"


async def test_a_certificate_with_an_ip_san_is_replaced(env):
    manager, (cert_path, key_path) = env
    server = await manager.generate_server_certificate(
        common_name="gadnet.lan", san_ips=["192.168.1.1"]
    )
    Path(cert_path).parent.mkdir(parents=True, exist_ok=True)
    Path(cert_path).write_text(server["certificate"])
    Path(key_path).write_text(server["private_key"])

    assert "IP SAN" in (hc.reissue_reason(cert_path, key_path) or "")
    assert await hc.ensure_household_server_certificate() == "issued"
    ext = _leaf(cert_path).extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    )
    assert ext.value.get_values_for_type(x509.IPAddress) == []


async def test_a_key_that_does_not_match_is_replaced(env):
    _manager, (cert_path, key_path) = env
    assert await hc.ensure_household_server_certificate() == "issued"
    first_cert = Path(cert_path).read_bytes()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    other = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    Path(key_path).write_bytes(other)
    assert (
        hc.reissue_reason(cert_path, key_path) == "key does not match the certificate"
    )
    assert await hc.ensure_household_server_certificate() == "issued"
    assert Path(cert_path).read_bytes() != first_cert


def test_listeners_fall_back_to_server_pem_until_the_pair_exists(tmp_path: Path):
    paths = (str(tmp_path / "h.pem"), str(tmp_path / "h.key"))
    with patch.object(hc, "household_cert_paths", lambda: paths):
        cert, key = hc.household_tls_files()
        assert (cert, key) == (
            hc.certificate_manager.cert_path,
            hc.certificate_manager.key_path,
        )
        Path(paths[0]).write_text("c")
        Path(paths[1]).write_text("k")
        assert hc.household_tls_files() == paths
