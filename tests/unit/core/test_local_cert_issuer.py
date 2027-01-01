#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509

from api.certificates import local_issuer as li
from api.certificates.local_issuer import (
    LOCAL_CERT_DEFAULT_VALIDITY_DAYS,
    LOCAL_CERT_MAX_VALIDITY_DAYS,
    LocalCertConflictError,
    LocalCertIPOutOfRangeError,
    LocalCertIssuer,
    LocalCertIssuerError,
)
from api.network.dns_filter.local_records_models import LocalDnsRecord


def _make_test_pem() -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=10))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


_TEST_PEM = _make_test_pem()
_TEST_KEY_PEM = "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n"


@pytest.fixture
def dns_manager_mock():
    m = MagicMock()
    m.records = {}
    m.reload_calls = 0

    async def add_record(record: LocalDnsRecord):
        if record.domain in {r.domain for r in m.records.values()}:
            raise ValueError("duplicate")
        m.records[record.record_id] = record

    async def update_record(record: LocalDnsRecord):
        m.records[record.record_id] = record

    async def delete_record(record_id):
        return m.records.pop(record_id, None) is not None

    async def get_record(record_id):
        return m.records.get(record_id)

    async def get_by_domain(domain):
        for r in m.records.values():
            if r.domain == domain:
                return r
        return None

    async def get_by_ip(ip):
        for r in m.records.values():
            if r.ip == ip:
                return r
        return None

    async def get_by_serial(serial):
        for r in m.records.values():
            if r.cert_serial == serial:
                return r
        return None

    async def list_records():
        return list(m.records.values())

    async def reload():
        m.reload_calls += 1
        return True

    async def regenerate_zone_file():
        return None

    m.add_record = AsyncMock(side_effect=add_record)
    m.update_record = AsyncMock(side_effect=update_record)
    m.delete_record = AsyncMock(side_effect=delete_record)
    m.get_record = AsyncMock(side_effect=get_record)
    m.get_by_domain = AsyncMock(side_effect=get_by_domain)
    m.get_by_ip = AsyncMock(side_effect=get_by_ip)
    m.get_by_serial = AsyncMock(side_effect=get_by_serial)
    m.list_records = AsyncMock(side_effect=list_records)
    m.reload = AsyncMock(side_effect=reload)
    m.regenerate_unbound_zone_file = AsyncMock(side_effect=regenerate_zone_file)
    return m


@pytest.fixture
def ca_manager_mock():
    m = MagicMock()
    m.next_serial = 1000

    async def gen_server(
        common_name,
        san_domains=None,
        san_ips=None,
        validity_days=365,
        include_default_sans=True,
        certificate_type="server",
    ):
        m.next_serial += 1
        m.last_call = {
            "common_name": common_name,
            "san_domains": san_domains,
            "san_ips": san_ips,
            "validity_days": validity_days,
            "include_default_sans": include_default_sans,
            "certificate_type": certificate_type,
        }
        return {
            "success": True,
            "certificate": _TEST_PEM,
            "private_key": _TEST_KEY_PEM,
            "serial_number": m.next_serial,
            "common_name": common_name,
            "expiry_date": (
                datetime.now(UTC) + timedelta(days=validity_days)
            ).isoformat(),
        }

    async def revoke(serial_number, reason="unspecified", actor=None):
        return {
            "success": True,
            "serial_number": serial_number,
            "enforcement_pending": False,
        }

    async def gen_crls():
        return {"success": True}

    async def resign(
        *,
        public_key,
        common_name,
        san_domains,
        san_ips,
        validity_days,
        previous_serial=None,
    ):
        m.next_serial += 1
        m.last_resign = {
            "public_key": public_key,
            "common_name": common_name,
            "san_ips": san_ips,
            "previous_serial": previous_serial,
        }
        return {
            "success": True,
            "certificate": _TEST_PEM,
            "serial_number": m.next_serial,
            "common_name": common_name,
            "expiry_date": (
                datetime.now(UTC) + timedelta(days=validity_days)
            ).isoformat(),
        }

    m.generate_server_certificate = AsyncMock(side_effect=gen_server)
    m.resign_local_server_key = AsyncMock(side_effect=resign)
    m.revoke_certificate = AsyncMock(side_effect=revoke)
    m.generate_all_crls = AsyncMock(side_effect=gen_crls)
    m.generate_crl = AsyncMock(return_value={"success": True})
    m.generate_pq_crl = AsyncMock(return_value=True)
    m.get_certificate_by_serial = AsyncMock(return_value={"status": "revoked"})
    return m


@pytest.fixture
def issuer(dns_manager_mock, ca_manager_mock, monkeypatch):
    monkeypatch.setattr(li.audit_logger, "log_security_event", AsyncMock())
    fake_zone = MagicMock()
    fake_zone.zone_id = "trusted"
    monkeypatch.setattr(
        li,
        "is_ip_in_any_zone",
        AsyncMock(return_value=fake_zone),
    )
    return LocalCertIssuer(dns_manager=dns_manager_mock, ca_manager=ca_manager_mock)


@pytest.mark.asyncio
async def test_issue_happy_path(issuer, dns_manager_mock, ca_manager_mock):
    result = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    assert result.common_name == "nas.lan"
    assert result.serial_number > 0
    assert result.cert_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert result.key_pem == _TEST_KEY_PEM
    assert len(result.fingerprint_sha256) == 64

    call = ca_manager_mock.last_call
    assert call["include_default_sans"] is False
    assert "192.168.1.20" in call["san_ips"]
    assert call["certificate_type"] == "local_server"

    assert dns_manager_mock.reload_calls == 1


@pytest.mark.asyncio
async def test_domain_only_issue_skips_dns(issuer, dns_manager_mock, ca_manager_mock):
    result = await issuer.issue(
        domain="nas.lan",
        ip=None,
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    assert ca_manager_mock.last_call["san_ips"] == []
    record = await dns_manager_mock.get_record(result.record_id)
    assert record.ip is None and record.auto_renew
    assert dns_manager_mock.reload_calls == 0


@pytest.mark.asyncio
async def test_issue_persists_cert_pem_on_record(issuer, dns_manager_mock):
    result = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    record = await dns_manager_mock.get_by_serial(result.serial_number)
    assert record is not None
    assert record.cert_pem is not None
    assert record.cert_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert record.cert_pem == result.cert_pem


@pytest.mark.asyncio
async def test_issue_clamps_validity(issuer, ca_manager_mock):
    await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=9999,
        extra_sans=[],
        auto_renew=False,
        actor="admin",
    )
    assert ca_manager_mock.last_call["validity_days"] == LOCAL_CERT_MAX_VALIDITY_DAYS


@pytest.mark.asyncio
async def test_issue_default_validity_when_none(issuer, ca_manager_mock):
    await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=None,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    assert (
        ca_manager_mock.last_call["validity_days"] == LOCAL_CERT_DEFAULT_VALIDITY_DAYS
    )


@pytest.mark.asyncio
async def test_issue_rejects_duplicate_domain(issuer):
    await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    with pytest.raises(LocalCertConflictError):
        await issuer.issue(
            domain="nas.lan",
            ip=IPv4Address("192.168.1.21"),
            validity_days=47,
            extra_sans=[],
            auto_renew=True,
            actor="admin",
        )


@pytest.mark.asyncio
async def test_issue_rejects_ip_out_of_range(issuer, monkeypatch):
    monkeypatch.setattr(li, "is_ip_in_any_zone", AsyncMock(return_value=None))
    with pytest.raises(LocalCertIPOutOfRangeError):
        await issuer.issue(
            domain="nas.lan",
            ip=IPv4Address("8.8.8.8"),
            validity_days=47,
            extra_sans=[],
            auto_renew=True,
            actor="admin",
        )


@pytest.mark.asyncio
async def test_issue_rolls_back_dns_on_ca_failure(
    issuer, dns_manager_mock, ca_manager_mock
):
    ca_manager_mock.generate_server_certificate.side_effect = AsyncMock(
        return_value={"success": False, "errors": ["boom"]}
    )
    with pytest.raises(LocalCertIssuerError, match="boom"):
        await issuer.issue(
            domain="nas.lan",
            ip=IPv4Address("192.168.1.20"),
            validity_days=47,
            extra_sans=[],
            auto_renew=True,
            actor="admin",
        )
    assert len(dns_manager_mock.records) == 0


@pytest.mark.asyncio
async def test_renew_supersedes_old_serial(issuer, dns_manager_mock, ca_manager_mock):
    issued = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    old_serial = issued.serial_number

    renewed = await issuer.renew(
        record_id=issued.record_id, revoke_old=True, actor="admin"
    )
    assert renewed.previous_serial == old_serial
    assert renewed.serial_number != old_serial
    ca_manager_mock.revoke_certificate.assert_awaited_with(
        old_serial, reason="superseded", actor="admin"
    )
    ca_manager_mock.generate_crl.assert_awaited_with("intermediate")


@pytest.mark.asyncio
async def test_issue_persists_algorithm_choice_and_renew_replays_it(
    issuer, dns_manager_mock, ca_manager_mock, monkeypatch
):
    seen_key_algos: list = []

    async def gen_server(**kwargs):
        seen_key_algos.append(kwargs.get("classical_key_algo"))
        ca_manager_mock.next_serial += 1
        return {
            "success": True,
            "certificate": _TEST_PEM,
            "private_key": _TEST_KEY_PEM,
            "serial_number": ca_manager_mock.next_serial,
            "common_name": kwargs["common_name"],
            "expiry_date": (datetime.now(UTC) + timedelta(days=47)).isoformat(),
        }

    ca_manager_mock.generate_server_certificate = AsyncMock(side_effect=gen_server)

    issued = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
        classical_key_algo="rsa-4096",
    )
    record = dns_manager_mock.records[issued.record_id]
    assert record.signature_algorithm == "classical"
    assert record.classical_key_algo == "rsa-4096"

    await issuer.renew(record_id=issued.record_id, revoke_old=False, actor="admin")
    assert len(seen_key_algos) == 2
    assert seen_key_algos[0] == seen_key_algos[1]
    assert getattr(seen_key_algos[1], "value", seen_key_algos[1]) == "rsa-4096"


@pytest.mark.asyncio
async def test_renew_dual_reissues_pq_leg_and_returns_pq_key(
    issuer, dns_manager_mock, ca_manager_mock, monkeypatch
):
    monkeypatch.setattr(li, "pq_supported", lambda: True, raising=False)
    from api.certificates import algorithms

    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)

    pq_calls = 0

    async def issue_pq(**kwargs):
        nonlocal pq_calls
        pq_calls += 1
        return {
            "success": True,
            "certificate": _TEST_PEM,
            "private_key": f"PQ-KEY-{pq_calls}",
            "expiry_date": (datetime.now(UTC) + timedelta(days=47)).isoformat(),
        }

    ca_manager_mock.issue_pq_leaf_for_domain = AsyncMock(side_effect=issue_pq)

    issued = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
        signature_algorithm="dual",
    )
    assert issued.pq_key_pem == "PQ-KEY-1"
    record = dns_manager_mock.records[issued.record_id]
    assert record.signature_algorithm == "dual"
    assert record.pq_cert_pem == _TEST_PEM

    renewed = await issuer.renew(
        record_id=issued.record_id, revoke_old=True, actor="admin"
    )
    assert pq_calls == 2
    assert renewed.signature_algorithm == "dual"
    assert renewed.pq_key_pem == "PQ-KEY-2"
    assert renewed.pq_cert_pem == _TEST_PEM
    assert renewed.key_pem == _TEST_KEY_PEM
    assert dns_manager_mock.records[issued.record_id].pq_cert_expiry is not None


@pytest.mark.asyncio
async def test_revoke_removes_dns_record_by_default(issuer, dns_manager_mock):
    issued = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    result = await issuer.revoke_and_cleanup(
        serial=issued.serial_number,
        also_remove_dns_record=True,
        reason="superseded",
        actor="admin",
    )
    assert result["dns_record_removed"] is True
    assert len(dns_manager_mock.records) == 0


@pytest.mark.asyncio
async def test_revoke_keeps_dns_when_requested(issuer, dns_manager_mock):
    issued = await issuer.issue(
        domain="nas.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    result = await issuer.revoke_and_cleanup(
        serial=issued.serial_number,
        also_remove_dns_record=False,
        reason="superseded",
        actor="admin",
    )
    assert result["dns_record_removed"] is False
    persisted = list(dns_manager_mock.records.values())
    assert len(persisted) == 1
    assert persisted[0].status == "revoked"


@pytest.mark.asyncio
async def test_auto_renew_due_renews_or_flags(
    issuer, dns_manager_mock, ca_manager_mock
):
    auto = await issuer.issue(
        domain="auto.lan",
        ip=IPv4Address("192.168.1.20"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    manual = await issuer.issue(
        domain="manual.lan",
        ip=IPv4Address("192.168.1.21"),
        validity_days=47,
        extra_sans=[],
        auto_renew=False,
        actor="admin",
    )
    near = datetime.now(UTC) + timedelta(days=10)
    dns_manager_mock.records[auto.record_id].cert_expiry = near
    dns_manager_mock.records[manual.record_id].cert_expiry = near

    old_serial = auto.serial_number
    old_public = x509.load_pem_x509_certificate(_TEST_PEM.encode()).public_key()
    mints_before = ca_manager_mock.generate_server_certificate.await_count

    outcome = await issuer.auto_renew_due(actor="scheduler")
    assert "auto.lan" in outcome["renewed"]
    assert "manual.lan" in outcome["flagged_needs_renew"]
    assert dns_manager_mock.records[manual.record_id].status == "needs_renew"

    resign = ca_manager_mock.last_resign
    assert resign["public_key"] == old_public
    assert resign["previous_serial"] == old_serial
    assert resign["san_ips"] == ["192.168.1.20"]
    assert ca_manager_mock.generate_server_certificate.await_count == mints_before
    ca_manager_mock.revoke_certificate.assert_not_awaited()
    record = dns_manager_mock.records[auto.record_id]
    assert record.cert_serial != old_serial
    assert record.status == "active"


@pytest.mark.asyncio
async def test_auto_renew_due_flags_records_it_cannot_resign(
    issuer, dns_manager_mock, ca_manager_mock
):
    issued = await issuer.issue(
        domain="pq.lan",
        ip=IPv4Address("192.168.1.22"),
        validity_days=47,
        extra_sans=[],
        auto_renew=True,
        actor="admin",
    )
    record = dns_manager_mock.records[issued.record_id]
    record.signature_algorithm = "dual"
    record.cert_expiry = datetime.now(UTC) + timedelta(days=5)

    outcome = await issuer.auto_renew_due(actor="scheduler")
    assert outcome["flagged_needs_renew"] == ["pq.lan"]
    assert record.status == "needs_renew"
    ca_manager_mock.resign_local_server_key.assert_not_awaited()
    ca_manager_mock.revoke_certificate.assert_not_awaited()


def _make_self_signed_pem(
    *,
    common_name: str,
    san_domains: list[str] | None = None,
    days_valid: int = 30,
) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days_valid))
    )
    if san_domains:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in san_domains]),
            critical=False,
        )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture
def issuer_with_self_signed_capable_ca(dns_manager_mock, ca_manager_mock, monkeypatch):
    monkeypatch.setattr(li.audit_logger, "log_security_event", AsyncMock())
    fake_zone = MagicMock()
    fake_zone.zone_id = "trusted"
    monkeypatch.setattr(li, "is_ip_in_any_zone", AsyncMock(return_value=fake_zone))

    async def sign_self_signed(
        cert_pem, validity_days=47, certificate_type="local_imported", extra_sans=None
    ):
        ca_manager_mock.next_serial += 1
        ca_manager_mock.last_self_signed_call = {
            "validity_days": validity_days,
            "certificate_type": certificate_type,
            "len_pem": len(cert_pem),
            "extra_sans": list(extra_sans or []),
        }
        return {
            "success": True,
            "certificate": _TEST_PEM,
            "serial_number": ca_manager_mock.next_serial,
            "common_name": "ignored-orchestrator-uses-its-own-cn",
            "expiry_date": (
                datetime.now(UTC) + timedelta(days=validity_days)
            ).isoformat(),
        }

    ca_manager_mock.sign_self_signed_cert = AsyncMock(side_effect=sign_self_signed)
    return LocalCertIssuer(dns_manager=dns_manager_mock, ca_manager=ca_manager_mock)


@pytest.mark.asyncio
async def test_import_and_sign_happy_path(
    issuer_with_self_signed_capable_ca, dns_manager_mock, ca_manager_mock
):
    pem = _make_self_signed_pem(
        common_name="nas.lan", san_domains=["nas.lan", "old.lan"]
    )
    result = await issuer_with_self_signed_capable_ca.import_and_sign(
        cert_pem=pem,
        ip=IPv4Address("192.168.1.42"),
        validity_days=47,
        extra_sans=["ALT.lan."],
        actor="admin",
    )
    assert result.common_name == "nas.lan"
    assert result.serial_number > 0
    assert result.cert_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert len(result.fingerprint_sha256) == 64

    [record] = list(dns_manager_mock.records.values())
    assert record.domain == "nas.lan"
    assert str(record.ip) == "192.168.1.42"
    assert record.imported is True
    assert record.auto_renew is False

    assert ca_manager_mock.sign_self_signed_cert.await_count == 1

    assert record.extra_sans == ["old.lan", "alt.lan"]
    assert ca_manager_mock.last_self_signed_call["extra_sans"] == record.extra_sans


@pytest.mark.asyncio
async def test_import_and_sign_rejects_non_local_tld(
    issuer_with_self_signed_capable_ca,
):
    pem = _make_self_signed_pem(common_name="nas.example.com")
    with pytest.raises(LocalCertIssuerError, match="local TLD whitelist"):
        await issuer_with_self_signed_capable_ca.import_and_sign(
            cert_pem=pem,
            ip=IPv4Address("192.168.1.42"),
            validity_days=47,
            extra_sans=[],
            actor="admin",
        )


@pytest.mark.asyncio
async def test_import_and_sign_rejects_malformed_pem(
    issuer_with_self_signed_capable_ca,
):
    with pytest.raises(LocalCertIssuerError, match="Malformed"):
        await issuer_with_self_signed_capable_ca.import_and_sign(
            cert_pem="not a certificate",
            ip=IPv4Address("192.168.1.42"),
            validity_days=47,
            extra_sans=[],
            actor="admin",
        )


@pytest.mark.asyncio
async def test_import_and_sign_rejects_no_cn(issuer_with_self_signed_capable_ca):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    empty_name = x509.Name([])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(empty_name)
        .issuer_name(empty_name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=10))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("nas.lan")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()

    with pytest.raises(LocalCertIssuerError, match="no Common Name"):
        await issuer_with_self_signed_capable_ca.import_and_sign(
            cert_pem=pem,
            ip=IPv4Address("192.168.1.42"),
            validity_days=47,
            extra_sans=[],
            actor="admin",
        )


@pytest.mark.asyncio
async def test_import_and_sign_rejects_duplicate_domain(
    issuer_with_self_signed_capable_ca, dns_manager_mock
):
    pem = _make_self_signed_pem(common_name="nas.lan")
    await issuer_with_self_signed_capable_ca.import_and_sign(
        cert_pem=pem,
        ip=IPv4Address("192.168.1.42"),
        validity_days=47,
        extra_sans=[],
        actor="admin",
    )
    pem2 = _make_self_signed_pem(common_name="nas.lan")
    with pytest.raises(LocalCertConflictError):
        await issuer_with_self_signed_capable_ca.import_and_sign(
            cert_pem=pem2,
            ip=IPv4Address("192.168.1.43"),
            validity_days=47,
            extra_sans=[],
            actor="admin",
        )


@pytest.mark.asyncio
async def test_import_and_sign_rejects_ip_out_of_range(
    issuer_with_self_signed_capable_ca, monkeypatch
):
    monkeypatch.setattr(li, "is_ip_in_any_zone", AsyncMock(return_value=None))
    pem = _make_self_signed_pem(common_name="nas.lan")
    with pytest.raises(LocalCertIPOutOfRangeError):
        await issuer_with_self_signed_capable_ca.import_and_sign(
            cert_pem=pem,
            ip=IPv4Address("8.8.8.8"),
            validity_days=47,
            extra_sans=[],
            actor="admin",
        )


@pytest.mark.asyncio
async def test_import_and_sign_rolls_back_dns_on_ca_failure(
    issuer_with_self_signed_capable_ca, dns_manager_mock, ca_manager_mock
):
    pem = _make_self_signed_pem(common_name="nas.lan")
    ca_manager_mock.sign_self_signed_cert.side_effect = AsyncMock(
        return_value={"success": False, "errors": ["expired"]}
    )
    with pytest.raises(LocalCertIssuerError, match="expired"):
        await issuer_with_self_signed_capable_ca.import_and_sign(
            cert_pem=pem,
            ip=IPv4Address("192.168.1.42"),
            validity_days=47,
            extra_sans=[],
            actor="admin",
        )
    assert len(dns_manager_mock.records) == 0
