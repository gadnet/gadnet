from __future__ import annotations

import base64
import datetime as dt
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    FakeDb,
    cov_audit,
    cov_ca,
    cov_ready_ca,
    csr_pem,
    make_ec_key,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from api.certificates import device_service as ds
from api.core.database_keys import DatabaseKeys

MAC = "a2:00:00:00:00:01"


@pytest.fixture
def env(cov_ready_ca, monkeypatch, cov_audit):
    db = FakeDb()
    monkeypatch.setattr(ds, "db", db)
    monkeypatch.setattr("api.certificates.internal_ca.db", db)
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding.cert_ip_binding_manager, "unbind", AsyncMock())
    db.store[DatabaseKeys.device_info_key(MAC)] = {
        "name": "Living Room NAS",
        "ip_address": "192.168.1.77",
        "zone": "isolation",
    }
    issuer = ds.DeviceServiceCertIssuer(ca_manager=cov_ready_ca)
    return SimpleNamespace(db=db, issuer=issuer, ca=cov_ready_ca, audit=cov_audit)


def _req(**kw):
    base = {"device_mac": MAC}
    base.update(kw)
    return ds.DeviceServiceCertRequest(**base)


def test_request_validation():
    with pytest.raises(ValueError):
        _req(device_mac="nope")
    with pytest.raises(ValueError):
        _req(hostname="Not Valid!")
    assert _req(hostname="  ").hostname is None
    with pytest.raises(ValueError, match="Wildcard"):
        _req(extra_dns_names=["*.lan"])
    with pytest.raises(ValueError, match="Invalid DNS name"):
        _req(extra_dns_names=["bad_name"])
    assert _req(extra_dns_names=["A.lan.", "a.lan"]).extra_dns_names == ["a.lan"]
    with pytest.raises(ValueError, match="PKCS#12"):
        _req(csr_pem="x", key_format="p12")
    with pytest.raises(ValueError, match="12-128"):
        _req(key_format="p12", p12_passphrase="short")
    with pytest.raises(ValueError, match="only used with"):
        _req(p12_passphrase="long-enough-passphrase")
    assert _req(device_mac="A2-00-00-00-00-01").device_mac == MAC


def test_label_and_router_ip(monkeypatch):
    assert ds.normalize_label("  Living  Room NAS ") == "living-room-nas"
    assert ds.normalize_label("!!!") == ""
    monkeypatch.setattr(
        ds,
        "_get_system_value",
        lambda k, d=None, *a: "192.168.1.1" if "ROUTER" in k else "x",
    )
    assert ds.router_owned_ip("192.168.1.1") is True
    assert ds.router_owned_ip("127.0.0.1") is True
    assert ds.router_owned_ip("192.168.1.77") is False


async def test_issue_generated_pem_and_p12(env):
    out = await env.issuer.issue(_req(), actor="root")
    assert out.common_name.startswith("living-room-nas.")
    assert out.san_ips == ["192.168.1.77"] and out.key_pem
    assert any("isolation" in w for w in out.warnings)
    leaf = x509.load_pem_x509_certificate(out.cert_pem.encode())
    inter = x509.load_pem_x509_certificate(env.ca.intermediate_ca_cert.read_bytes())
    leaf.verify_directly_issued_by(inter)
    assert out.ca_chain_pem.count("BEGIN CERTIFICATE") == 2
    row = json.loads(env.db.store[ds._registry_key(out.serial_number)])
    assert row["device_mac"] == MAC and row["san_ips"] == ["192.168.1.77"]

    p12 = await env.issuer.issue(
        _req(hostname="nas2", key_format="p12", p12_passphrase="correct horse battery"),
        actor="root",
    )
    key, cert, cas = pkcs12.load_key_and_certificates(
        base64.b64decode(p12.p12_b64), b"correct horse battery"
    )
    assert cert.serial_number == p12.serial_number and len(cas) == 2


async def test_issue_with_csr_and_rejections(env):
    out = await env.issuer.issue(
        _req(hostname="nas3", csr_pem=csr_pem("ignored"), include_device_ip=False),
        actor="root",
    )
    assert out.key_pem is None and out.san_ips == []

    key = make_ec_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-5] ^= 0x01
    bad_pem = (
        "-----BEGIN CERTIFICATE REQUEST-----\n"
        + base64.encodebytes(bytes(der)).decode()
        + "-----END CERTIFICATE REQUEST-----\n"
    )
    with pytest.raises(ds.DeviceServiceCertValidationError):
        await env.issuer.issue(_req(hostname="nas4", csr_pem=bad_pem), actor="r")
    with pytest.raises(ds.DeviceServiceCertValidationError, match="Malformed"):
        await env.issuer.issue(_req(hostname="nas4", csr_pem="junk"), actor="r")

    with pytest.raises(ds.DeviceServiceCertNotFoundError):
        await env.issuer.issue(_req(device_mac="a2:00:00:00:00:99"), actor="r")
    env.db.store[DatabaseKeys.device_info_key("a2:00:00:00:00:02")] = {
        "name": "unknown"
    }
    with pytest.raises(ds.DeviceServiceCertValidationError, match="no usable name"):
        await env.issuer.issue(_req(device_mac="a2:00:00:00:00:02"), actor="r")
    with pytest.raises(ds.DeviceServiceCertValidationError, match="64 characters"):
        await env.issuer.issue(_req(hostname="a" * 60), actor="r")
    with pytest.raises(ds.DeviceServiceCertValidationError, match="reserved"):
        await env.issuer.issue(_req(hostname="admin"), actor="r")
    with pytest.raises(ds.DeviceServiceCertValidationError):
        await env.issuer.issue(
            _req(hostname="nas5", extra_dns_names=["paypal.com"]), actor="r"
        )


async def test_issue_ip_handling(env, monkeypatch):
    env.db.store[DatabaseKeys.device_info_key(MAC)]["ip_address"] = "not-an-ip"
    out = await env.issuer.issue(_req(hostname="noip"), actor="r")
    assert out.san_ips == [] and any("no current IP" in w for w in out.warnings)
    env.db.store[DatabaseKeys.device_info_key(MAC)]["ip_address"] = "127.0.0.1"
    with pytest.raises(ds.DeviceServiceCertValidationError, match="router itself"):
        await env.issuer.issue(_req(hostname="lo"), actor="r")


async def test_issue_disabled_and_ca_errors(env, monkeypatch):
    monkeypatch.setattr(ds, "device_service_certs_enabled", lambda: False)
    with pytest.raises(ds.DeviceServiceCertDisabledError):
        await env.issuer.issue(_req(), actor="r")
    monkeypatch.setattr(ds, "device_service_certs_enabled", lambda: True)

    monkeypatch.setattr(
        env.ca,
        "_record_issued_certificate",
        lambda *a, **k: (_ for _ in ()).throw(ds.CertificateLedgerError("full")),
    )
    with pytest.raises(ds.DeviceServiceCertError, match="ledger"):
        await env.issuer.issue(_req(hostname="l1"), actor="r")


async def test_registry_failure_revokes(env, monkeypatch):
    async def broken_set(*a, **k):
        raise RuntimeError("redis")

    monkeypatch.setattr(env.db, "set", broken_set)
    with pytest.raises(ds.DeviceServiceCertError, match="was revoked"):
        await env.issuer.issue(_req(hostname="r1"), actor="r")
    monkeypatch.setattr(
        env.ca, "revoke_certificate", AsyncMock(side_effect=RuntimeError("x"))
    )
    with pytest.raises(ds.DeviceServiceCertError, match="could not be revoked"):
        await env.issuer.issue(_req(hostname="r2"), actor="r")


async def test_root_unreadable(env):
    env.ca.root_ca_cert.rename(env.ca.root_ca_cert.with_suffix(".bak"))
    with pytest.raises(ds.DeviceServiceCertError, match="Root CA"):
        await env.issuer._read_root_pem()


async def test_list_get_and_revoke(env, monkeypatch):
    a = await env.issuer.issue(_req(hostname="list1"), actor="r")
    env.ca._record_issued_certificate(
        1,
        {
            "certificate_type": "device_service",
            "device_mac": MAC,
            "status": "active",
            "expiry_date": (dt.datetime.now(dt.UTC) - dt.timedelta(days=1)).isoformat(),
        },
    )
    env.ca._record_issued_certificate(
        2,
        {"certificate_type": "device_service", "device_mac": MAC, "expiry_date": "bad"},
    )
    env.ca._record_issued_certificate(3, {"certificate_type": "server"})
    rows = await env.issuer.list_certs(MAC.upper().replace(":", "-"))
    by_serial = {r["serial_number"]: r for r in rows}
    assert by_serial["1"]["status"] == "expired"
    assert by_serial["2"]["status"] == "active"
    assert "3" not in by_serial and str(a.serial_number) in by_serial
    assert await env.issuer.list_certs("a2:00:00:00:00:55") == []

    chain = await env.issuer.get_chain_pem(a.serial_number)
    assert "BEGIN CERTIFICATE" in chain
    with pytest.raises(ds.DeviceServiceCertNotFoundError):
        await env.issuer.get_chain_pem(999)
    env.db.store[ds._registry_key(998)] = {"no": "pem"}
    with pytest.raises(ds.DeviceServiceCertNotFoundError):
        await env.issuer.get_chain_pem(998)

    with pytest.raises(ds.DeviceServiceCertNotFoundError):
        await env.issuer.revoke(3, reason="x", actor="r")
    out = await env.issuer.revoke(a.serial_number, reason="superseded", actor="r")
    assert out["serial_number"] == str(a.serial_number)
    assert ds._registry_key(a.serial_number) not in env.db.store
    assert env.audit.await_args.kwargs["event_type"] == "device_service_cert_revoked"

    b = await env.issuer.issue(_req(hostname="list2"), actor="r")
    monkeypatch.setattr(
        env.ca, "revoke_certificate", AsyncMock(return_value={"success": False})
    )
    with pytest.raises(ds.DeviceServiceCertError, match="Revocation failed"):
        await env.issuer.revoke(b.serial_number, reason="x", actor="r")
    monkeypatch.setattr(
        env.ca, "revoke_certificate", AsyncMock(return_value={"success": True})
    )
    monkeypatch.setattr(
        env.ca, "generate_all_crls", AsyncMock(side_effect=RuntimeError("crl"))
    )
    with pytest.raises(ds.DeviceServiceCRLPublishError):
        await env.issuer.revoke(b.serial_number, reason="x", actor="r")
    monkeypatch.setattr(env.ca, "generate_all_crls", AsyncMock())

    async def broken_delete(*a):
        raise RuntimeError("redis")

    monkeypatch.setattr(env.db, "delete", broken_delete)
    out = await env.issuer.revoke(b.serial_number, reason="x", actor="r")
    assert out["serial_number"] == str(b.serial_number)


def test_factory():
    assert isinstance(ds.get_device_service_cert_issuer(), ds.DeviceServiceCertIssuer)


@pytest.mark.parametrize(
    "domains",
    [["files.lan"], ["nas.lan", "files.lan"], ["nas.lan", "files.lan", "files.lan"]],
)
async def test_list_dns_names_accepts_legacy_and_complete_ledger(env, domains):
    env.ca._record_issued_certificate(
        123,
        {
            "certificate_type": "device_service",
            "common_name": "nas.lan",
            "san_domains": domains,
            "device_mac": MAC,
        },
    )
    rows = await env.issuer.list_certs(MAC)
    assert rows[0]["san_dns"] == ["nas.lan", "files.lan"]


async def test_device_list_and_ledger_match_signed_dns_names(env):
    out = await env.issuer.issue(_req(extra_dns_names=["files.lan"]), actor="r")
    leaf = x509.load_pem_x509_certificate(out.cert_pem.encode())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    expected = names.get_values_for_type(x509.DNSName)
    row = await env.ca.get_certificate_by_serial(out.serial_number)
    assert row["san_domains"] == expected
    rows = await env.issuer.list_certs(MAC)
    assert rows[0]["san_dns"] == expected == out.san_dns
