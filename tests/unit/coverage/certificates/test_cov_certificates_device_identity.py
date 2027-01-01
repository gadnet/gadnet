from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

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
from cryptography.hazmat.primitives.asymmetric import ed25519

from api.certificates import device_identity as di

ENSURE = di.ensure_device_identity


@pytest.fixture
def paths(tmp_path, monkeypatch):
    cert, key, fleet = (
        tmp_path / "dev.crt",
        tmp_path / "dev.key",
        tmp_path / "fleet.key",
    )
    monkeypatch.setattr(di, "_config_paths", lambda: (cert, key, fleet))
    updates = SimpleNamespace(
        FLEET_ID="fleet-1", PRODUCT_CODE="gadnet-router", DEVICE_CERT_VALIDITY_DAYS=365
    )
    monkeypatch.setattr(di, "get_config", lambda: SimpleNamespace(updates=updates))
    monkeypatch.setattr(di, "read_hardware_serial", lambda: "SER123")
    return SimpleNamespace(cert=cert, key=key, fleet=fleet)


def _write_fleet(path: Path) -> ed25519.Ed25519PrivateKey:
    fk = ed25519.Ed25519PrivateKey.generate()
    path.write_bytes(
        fk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return fk


async def test_issue_then_unchanged_then_forced(cov_ready_ca, paths):
    fleet = _write_fleet(paths.fleet)
    res = await ENSURE(cov_ready_ca)
    assert res["success"] is True and res["action"] == "issued"
    cert = x509.load_pem_x509_certificate(paths.cert.read_bytes())
    inter = x509.load_pem_x509_certificate(
        cov_ready_ca.intermediate_ca_cert.read_bytes()
    )
    cert.verify_directly_issued_by(inter)
    att = di.load_attestation(cert)
    assert att["fleet"] == "fleet-1" and att["serial"] == "SER123"
    sig = base64.urlsafe_b64decode(att["sig"] + "=" * (-len(att["sig"]) % 4))
    fleet.public_key().verify(
        sig,
        di.attestation_message(
            fleet_id="fleet-1",
            product="gadnet-router",
            hw_serial="SER123",
            spki_sha256=di.spki_digest(cert.public_key()),
            issued_at=att["issued"],
        ),
    )
    again = await ENSURE(cov_ready_ca)
    assert again["action"] == "unchanged"
    forced = await ENSURE(cov_ready_ca, force=True)
    assert forced["action"] == "issued"


async def test_skipped_without_fleet_key(cov_ready_ca, paths):
    res = await ENSURE(cov_ready_ca)
    assert res["action"] == "skipped" and "unavailable" in res["warnings"][0]
    paths.fleet.write_text("not a key")
    assert (await ENSURE(cov_ready_ca))["action"] == "skipped"
    paths.fleet.write_bytes(key_pem(make_ec_key()))
    assert (await ENSURE(cov_ready_ca))["action"] == "skipped"


async def test_unreadable_intermediate_and_write_failure(cov_ca, paths, monkeypatch):
    _write_fleet(paths.fleet)
    res = await ENSURE(cov_ca)
    assert (
        res["success"] is False and "intermediate CA unreadable" in res["warnings"][0]
    )
    await cov_ca.ensure_ca_infrastructure()

    def boom(*a, **k):
        raise OSError("ro")

    monkeypatch.setattr(di, "_write_file_privileged", boom)
    res = await ENSURE(cov_ca)
    assert "could not persist" in res["warnings"][0]


async def test_production_permission_fix(cov_ready_ca, paths, monkeypatch):
    _write_fleet(paths.fleet)
    calls = []
    monkeypatch.setattr(di, "IS_WINDOWS", False)
    monkeypatch.setattr(di, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(di, "_fix_cert_permissions", lambda k, c: calls.append((k, c)))
    res = await ENSURE(cov_ready_ca)
    assert res["action"] == "issued"
    assert calls == [(str(paths.key), str(paths.cert))]


def test_needs_reissue_reasons(tmp_path):
    cert_p, key_p = tmp_path / "c.pem", tmp_path / "k.pem"
    assert di._needs_reissue(cert_p, key_p) is True
    cert_p.write_text("junk")
    assert di._needs_reissue(cert_p, key_p) is True
    ca_cert, ca_key = make_ca()
    leaf, leaf_key = make_leaf(ca_cert, ca_key)
    cert_p.write_bytes(pem(leaf))
    assert di._needs_reissue(cert_p, key_p) is True
    key_p.write_text("garbage")
    assert di._needs_reissue(cert_p, key_p) is True
    key_p.write_bytes(key_pem(make_ec_key()))
    assert di._needs_reissue(cert_p, key_p) is True
    key_p.write_bytes(key_pem(leaf_key))
    assert di._needs_reissue(cert_p, key_p) is True


def test_load_attestation_variants():
    ca_cert, ca_key = make_ca()
    plain, _ = make_leaf(ca_cert, ca_key)
    assert di.load_attestation(plain) is None

    def with_ext(payload: bytes):
        from cryptography.hazmat.primitives import hashes

        k = make_ec_key()
        import datetime as dt

        from _cov_certificates_helpers import now

        return (
            x509.CertificateBuilder()
            .subject_name(ca_cert.subject)
            .issuer_name(ca_cert.subject)
            .public_key(k.public_key())
            .serial_number(1)
            .not_valid_before(now())
            .not_valid_after(now() + dt.timedelta(days=1))
            .add_extension(
                x509.UnrecognizedExtension(di.GADNET_DEVICE_ATTESTATION_OID, payload),
                False,
            )
            .sign(ca_key, hashes.SHA256())
        )

    assert di.load_attestation(with_ext(b"\xff\xfe")) is None
    assert di.load_attestation(with_ext(b"[1,2]")) is None
    assert di.load_attestation(with_ext(json.dumps({"v": 1}).encode())) == {"v": 1}


def test_attestation_message_is_length_framed():
    a = di.attestation_message(
        fleet_id="ab", product="c", hw_serial="s", spki_sha256=b"x", issued_at="t"
    )
    b = di.attestation_message(
        fleet_id="a", product="bc", hw_serial="s", spki_sha256=b"x", issued_at="t"
    )
    assert a != b and a.startswith(di.ATTESTATION_LABEL)


def test_read_hardware_serial_sources(monkeypatch, tmp_path):
    files = {
        "/proc/device-tree/serial-number": b"10000000abcd\x00",
        "/proc/cpuinfo": "processor: 0\nSerial\t\t: 0000cafe\n",
    }
    real_path = Path

    class FakePath(type(real_path())):
        def read_bytes(self):
            key = str(self).replace("\\", "/")
            if key in files and isinstance(files[key], bytes):
                return files[key]
            raise OSError("missing")

        def read_text(self, encoding=None):
            key = str(self).replace("\\", "/")
            if key in files and isinstance(files[key], str):
                return files[key]
            raise OSError("missing")

    monkeypatch.setattr(di, "Path", FakePath)
    assert di.read_hardware_serial() == "10000000abcd"
    files["/proc/device-tree/serial-number"] = b"\x00"
    assert di.read_hardware_serial() == "0000cafe"
    files.pop("/proc/cpuinfo")
    assert di.read_hardware_serial() == "unknown"


def test_config_paths_reads_update_config(monkeypatch):
    updates = SimpleNamespace(
        DEVICE_CERT_PATH="/a/c.pem", DEVICE_KEY_PATH="/a/k.pem", FLEET_KEY_PATH="/a/f"
    )
    monkeypatch.setattr(di, "get_config", lambda: SimpleNamespace(updates=updates))
    assert di._config_paths() == (Path("/a/c.pem"), Path("/a/k.pem"), Path("/a/f"))


async def test_server_enrollment_needs_no_fleet_secret_and_renewal_keeps_key(
    cov_ready_ca, paths, monkeypatch
):
    def forbidden_fleet_read(path):
        raise AssertionError("Enrollment must not read the image fleet private key")

    monkeypatch.setattr(di, "_load_fleet_key", forbidden_fleet_read)
    first = await ENSURE(cov_ready_ca, server_enrollment=True)
    assert first["success"] and first["action"] == "issued"
    key = paths.key.read_bytes()
    cert = x509.load_pem_x509_certificate(paths.cert.read_bytes())
    assert di.load_attestation(cert) == {"v": 2, "mode": "server-enrollment"}
    cert.verify_directly_issued_by(
        x509.load_pem_x509_certificate(cov_ready_ca.intermediate_ca_cert.read_bytes())
    )
    renewed = await ENSURE(cov_ready_ca, force=True, server_enrollment=True)
    assert renewed["success"] and renewed["action"] == "issued"
    assert paths.key.read_bytes() == key
    assert not paths.fleet.exists()
