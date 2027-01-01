from __future__ import annotations

import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    cov_audit,
    cov_ca,
    cov_ready_ca,
    make_ca,
    make_leaf,
    pem,
)
from cryptography import x509
from cryptography.x509.oid import NameOID

from api.certificates.admin import tools


@pytest.fixture
def tool(tmp_path, monkeypatch, cov_ca):
    sec = SimpleNamespace(CA_CERT_PATH=str(tmp_path / "pki" / "root_ca.crt"))
    monkeypatch.setattr(tools, "get_config", lambda: SimpleNamespace(security=sec))
    t = tools.AdminCertTool()
    monkeypatch.setattr(t, "_get_ca_manager", lambda: cov_ca)
    return t


async def test_generate_admin_certificate_with_real_manager(
    tool, cov_ready_ca, tmp_path
):
    assert tool.generate_admin_certificate("root", str(tmp_path / "out")) is True


async def test_generate_admin_certificate_chains_and_records(
    tool, cov_ready_ca, tmp_path, monkeypatch
):
    monkeypatch.setattr(cov_ready_ca, "_get_next_serial_number", lambda: 4242)
    out = tmp_path / "out"
    assert tool.generate_admin_certificate("root", str(out), user_uuid="u-1") is True
    cert = x509.load_pem_x509_certificate((out / "root_admin.crt").read_bytes())
    inter = x509.load_pem_x509_certificate(
        cov_ready_ca.intermediate_ca_cert.read_bytes()
    )
    cert.verify_directly_issued_by(inter)
    assert cert.serial_number == 4242
    assert (
        cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).critical is False
    )
    uris = cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.UniformResourceIdentifier)
    assert uris == ["urn:gadnet:user:u-1"]
    row = await cov_ready_ca.get_certificate_by_serial(4242)
    assert row["certificate_type"] == "admin" and row["user_uuid"] == "u-1"
    assert row["certificate_pem"] == (out / "root_admin.crt").read_text()
    assert row["expiry_date"] == cert.not_valid_after_utc.isoformat()
    assert stat.S_IMODE((out / "root_admin.key").stat().st_mode) == 0o600
    instructions = (out / "root_admin_instructions.txt").read_text(encoding="utf-8")
    assert "User UUID: u-1" in instructions and "BEGIN CERTIFICATE" in instructions


async def test_generate_admin_falls_back_on_serial_error(
    tool, cov_ready_ca, tmp_path, monkeypatch
):
    def boom():
        raise RuntimeError("no serial")

    monkeypatch.setattr(cov_ready_ca, "_get_next_serial_number", boom)

    monkeypatch.chdir(tmp_path)
    assert tool.generate_admin_certificate("ops") is True
    cert = x509.load_pem_x509_certificate((tmp_path / "ops_admin.crt").read_bytes())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "ops"


async def test_ledger_failure_never_publishes_certificate_or_key(
    tool, cov_ready_ca, tmp_path, monkeypatch
):
    out = tmp_path / "out"
    before_publication = []

    def fail_ledger(_serial, _record):
        [staged_key] = out.glob(".admin-cert-*/ops_admin.key")
        before_publication.append(
            (stat.S_IMODE(staged_key.stat().st_mode), (out / "ops_admin.key").exists())
        )
        raise OSError("ledger unavailable")

    monkeypatch.setattr(cov_ready_ca, "_record_issued_certificate", fail_ledger)
    assert tool.generate_admin_certificate("ops", str(out)) is False
    assert before_publication == [(0o600, False)]
    assert list(out.iterdir()) == []


def test_admin_output_rejects_invalid_names_and_existing_links(tool, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    destination = out / "ops_admin.key"
    destination.symlink_to(tmp_path / "outside")
    assert tool.generate_admin_certificate("../outside", str(out)) is False
    assert tool.generate_admin_certificate("ops", str(out)) is False
    assert destination.is_symlink()
    assert not (tmp_path / "outside").exists()
    assert list(out.iterdir()) == [destination]


async def test_publication_collision_keeps_competing_file(
    tool, cov_ready_ca, tmp_path, monkeypatch
):
    out = tmp_path / "out"
    link = tools.os.link

    def link_with_collision(source, target):
        if target.name == "ops_admin_instructions.txt":
            target.write_text("competing output")
        link(source, target)

    monkeypatch.setattr(tools.os, "link", link_with_collision)
    assert tool.generate_admin_certificate("ops", str(out)) is False
    [retained] = out.iterdir()
    assert retained.name == "ops_admin_instructions.txt"
    assert retained.read_text() == "competing output"


def test_generate_admin_without_ca(tool):
    assert not tool.cert_dir.exists()
    assert tool.generate_admin_certificate("ops") is False


def test_generate_ca_certificate(tool, cov_ca, monkeypatch):
    tool.generate_ca_certificate()
    assert cov_ca.intermediate_ca_cert.exists() and cov_ca.root_ca_cert.exists()
    before = cov_ca.intermediate_ca_cert.read_bytes()
    tool.generate_ca_certificate()
    assert cov_ca.intermediate_ca_cert.read_bytes() == before


def test_generate_ca_certificate_failures(tool, cov_ca, monkeypatch):
    monkeypatch.setattr(
        cov_ca,
        "ensure_ca_infrastructure",
        AsyncMock(return_value={"success": False, "errors": ["e"]}),
    )
    tool.generate_ca_certificate()
    assert not cov_ca.intermediate_ca_cert.exists()
    monkeypatch.setattr(
        cov_ca, "ensure_ca_infrastructure", AsyncMock(side_effect=RuntimeError("x"))
    )
    tool.generate_ca_certificate()
    assert not cov_ca.intermediate_ca_cert.exists()


async def test_list_certificates(tool, cov_ready_ca, tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    ca_cert, ca_key = make_ca()
    k1 = make_leaf(ca_cert, ca_key, cn="alice")[0]
    (tmp_path / "alice_admin.crt").write_bytes(pem(k1))
    (tmp_path / "broken_admin.crt").write_text("junk")
    import datetime as dt

    from _cov_certificates_helpers import make_ec_key, now
    from cryptography.hazmat.primitives import hashes

    key = make_ec_key()
    with_uuid = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bob")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(77)
        .not_valid_before(now())
        .not_valid_after(now() + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("bob.lan"),
                    x509.UniformResourceIdentifier("urn:gadnet:user:bob-uuid"),
                ]
            ),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    (tmp_path / "bob_admin.crt").write_bytes(pem(with_uuid))
    with caplog.at_level("INFO"):
        tool.list_certificates()
    text = caplog.text
    assert "Root CA:" in text and "Intermediate CA:" in text
    assert "Admin: alice" in text and "User UUID: bob-uuid" in text
    assert "Error reading" in text


def test_list_certificates_tolerates_bad_ca(
    tool, cov_ca, tmp_path, monkeypatch, caplog
):
    monkeypatch.chdir(tmp_path)
    cov_ca.root_ca_cert.write_text("junk")
    with caplog.at_level("WARNING"):
        tool.list_certificates()
    assert "Could not read main PKI CAs" in caplog.text


def test_main_cli(tool, monkeypatch, capsys):
    calls = []

    class FakeTool:
        def generate_ca_certificate(self):
            calls.append("ca")

        def generate_admin_certificate(self, user, out, uid):
            calls.append(("admin", user, out, uid))
            return user != "bad"

        def list_certificates(self):
            calls.append("list")

    monkeypatch.setattr(tools, "AdminCertTool", FakeTool)
    monkeypatch.setattr(sys, "argv", ["tools"])
    tools.main()
    assert "Admin Certificate Management Tool" in capsys.readouterr().out
    monkeypatch.setattr(
        sys,
        "argv",
        ["tools", "--generate-ca", "--generate-admin", "root", "--uuid", "u", "--list"],
    )
    tools.main()
    assert calls == ["ca", ("admin", "root", None, "u"), "list"]
    monkeypatch.setattr(sys, "argv", ["tools", "--generate-admin", "bad"])
    with pytest.raises(SystemExit) as exc:
        tools.main()
    assert exc.value.code == 1


def test_package_aliases():
    from api.certificates import admin

    assert admin.CertTool is tools.AdminCertTool
    assert isinstance(admin.cert_tool, tools.AdminCertTool)
    assert Path(admin.cert_tool.cert_dir).name
