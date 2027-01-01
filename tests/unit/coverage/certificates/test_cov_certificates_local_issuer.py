from __future__ import annotations

import datetime as dt
from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_certificates_helpers import (  # noqa: F401
    FakeDb,
    cov_audit,
    cov_ca,
    cov_ready_ca,
    make_ec_key,
    now,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from api.certificates import local_issuer as li
from api.network.dns_filter.local_records_models import LocalDnsRecord


class FakeDns:
    def __init__(self):
        self.records: dict[str, LocalDnsRecord] = {}
        self.reload_ok = True
        self.reloads = 0
        self.regenerated = 0

    async def add_record(self, r):
        self.records[r.record_id] = r

    async def update_record(self, r):
        self.records[r.record_id] = r

    async def restore_record(self, previous, attempted):
        if self.records.get(previous.record_id) not in (previous, attempted):
            raise RuntimeError("Restoration conflict")
        self.records[previous.record_id] = previous.model_copy(deep=True)

    async def delete_record(self, rid):
        return self.records.pop(rid, None) is not None

    async def get_record(self, rid):
        return self.records.get(rid)

    async def get_by_domain(self, d):
        return next((r for r in self.records.values() if r.domain == d), None)

    async def get_by_ip(self, ip):
        return next((r for r in self.records.values() if r.ip == ip), None)

    async def get_by_serial(self, s):
        return next(
            (
                r
                for r in self.records.values()
                if r.cert_serial == s or li.local_record_certificate_serial(r) == s
            ),
            None,
        )

    async def list_records(self):
        return list(self.records.values())

    async def reload(self):
        self.reloads += 1
        return self.reload_ok

    async def regenerate_unbound_zone_file(self):
        self.regenerated += 1


@pytest.fixture
def env(cov_ready_ca, monkeypatch, cov_audit):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "unbind", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        li, "is_ip_in_any_zone", AsyncMock(return_value=SimpleNamespace(name="trusted"))
    )
    monkeypatch.setattr("api.certificates.internal_ca.db", FakeDb())
    dns = FakeDns()
    issuer = li.LocalCertIssuer(dns_manager=dns, ca_manager=cov_ready_ca)
    return SimpleNamespace(dns=dns, issuer=issuer, ca=cov_ready_ca, audit=cov_audit)


async def _issue(env, domain="nas.lan", ip="192.168.1.50", **kw):
    params = {
        "validity_days": 30,
        "extra_sans": [],
        "auto_renew": True,
        "actor": "admin",
    }
    params.update(kw)
    return await env.issuer.issue(domain=domain, ip=IPv4Address(ip), **params)


def test_clamp_and_fingerprint():
    assert li._clamp_validity(None) == li.LOCAL_CERT_DEFAULT_VALIDITY_DAYS
    assert li._clamp_validity(0) == 1
    assert li._clamp_validity(10_000) == li.LOCAL_CERT_MAX_VALIDITY_DAYS
    assert li._clamp_validity(20) == 20


async def test_issue_and_failures(env, monkeypatch):
    out = await _issue(env)
    assert out.common_name == "nas.lan" and out.key_pem
    rec = await env.dns.get_by_domain("nas.lan")
    assert rec.cert_serial == out.serial_number

    with pytest.raises(li.LocalCertConflictError):
        await _issue(env)
    with pytest.raises(li.LocalCertConflictError):
        await _issue(env, domain="other.lan")

    monkeypatch.setattr(li, "is_ip_in_any_zone", AsyncMock(return_value=None))
    with pytest.raises(li.LocalCertIPOutOfRangeError):
        await _issue(env, domain="x.lan", ip="192.168.1.51")

    monkeypatch.setattr(
        li, "is_ip_in_any_zone", AsyncMock(return_value=SimpleNamespace(name="z"))
    )
    env.dns.reload_ok = False
    with pytest.raises(li.LocalCertIssuerError, match="Unbound rejected"):
        await _issue(env, domain="y.lan", ip="192.168.1.52")
    assert await env.dns.get_by_domain("y.lan") is None


async def test_issue_pq_requires_chain(env, monkeypatch):
    from api.certificates import algorithms

    monkeypatch.setattr(algorithms, "pq_supported", lambda: False)
    with pytest.raises(li.LocalCertIssuerError, match="PQ chain unavailable"):
        await _issue(env, signature_algorithm="pq")


async def test_issue_ca_failures_roll_back(env, monkeypatch):
    monkeypatch.setattr(
        env.ca,
        "generate_server_certificate",
        AsyncMock(
            return_value={
                "success": False,
                "errors": ["outside"],
                "error_kind": "name_constraints",
            }
        ),
    )
    with pytest.raises(li.LocalCertValidationError):
        await _issue(env)
    assert env.dns.records == {}


async def test_issue_dual_pq_leg_failure(env, monkeypatch):
    from api.certificates import algorithms, openssl_cli

    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)
    monkeypatch.setattr(openssl_cli, "is_openssl_cli_pqc_available", lambda: False)
    with pytest.raises(li.LocalCertIssuerError, match="PQ CA failed to"):
        await _issue(env, signature_algorithm="dual")
    assert env.dns.records == {}


async def test_renew_paths(env, monkeypatch):
    with pytest.raises(li.LocalCertNotFoundError):
        await env.issuer.renew(record_id="nope", revoke_old=False, actor="a")
    first = await _issue(env)
    renewed = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="a"
    )
    assert renewed.serial_number != first.serial_number
    assert renewed.previous_serial_revocation == "confirmed"
    old_row = await env.ca.get_certificate_by_serial(first.serial_number)
    assert old_row["status"] == "revoked"

    monkeypatch.setattr(
        env.ca, "revoke_certificate", AsyncMock(return_value={"success": False})
    )
    again = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="a"
    )
    assert again.serial_number != renewed.serial_number
    assert again.previous_serial_revocation == "pending"

    monkeypatch.setattr(
        env.ca, "revoke_certificate", AsyncMock(return_value={"success": True})
    )
    monkeypatch.setattr(
        env.ca, "generate_crl", AsyncMock(side_effect=RuntimeError("crl"))
    )
    pending = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="a"
    )
    assert pending.key_pem and pending.previous_serial_revocation == "pending"


async def test_revoke_and_cleanup(env, monkeypatch):
    original_revoke = env.ca.revoke_certificate
    with pytest.raises(li.LocalCertNotFoundError):
        await env.issuer.revoke_and_cleanup(
            serial=1, also_remove_dns_record=True, reason="x", actor="a"
        )
    a = await _issue(env)
    out = await env.issuer.revoke_and_cleanup(
        serial=a.serial_number,
        also_remove_dns_record=False,
        reason="superseded",
        actor="a",
    )
    assert out["dns_record_removed"] is False
    rec = await env.dns.get_by_domain("nas.lan")
    assert rec.status == "revoked" and rec.cert_serial == a.serial_number

    b = await _issue(env, domain="b.lan", ip="192.168.1.60")
    out = await env.issuer.revoke_and_cleanup(
        serial=b.serial_number, also_remove_dns_record=True, reason="x", actor="a"
    )
    assert out["dns_record_removed"] is True
    events = [c.kwargs["event_type"] for c in env.audit.await_args_list]
    assert "local_cert_dns_record_removed" in events

    c = await _issue(env, domain="c.lan", ip="192.168.1.61")
    monkeypatch.setattr(
        env.ca,
        "revoke_certificate",
        AsyncMock(return_value={"success": False, "error": "e"}),
    )
    with pytest.raises(li.LocalCertIssuerError, match="Revocation failed"):
        await env.issuer.revoke_and_cleanup(
            serial=c.serial_number, also_remove_dns_record=True, reason="x", actor="a"
        )
    monkeypatch.setattr(env.ca, "revoke_certificate", original_revoke)
    monkeypatch.setattr(
        env.ca, "generate_crl", AsyncMock(side_effect=RuntimeError("crl"))
    )
    with pytest.raises(li.LocalCertCRLPublishError):
        await env.issuer.revoke_and_cleanup(
            serial=c.serial_number, also_remove_dns_record=True, reason="x", actor="a"
        )
    assert env.audit.await_args.kwargs["event_type"] == (
        "local_cert_revoke_crl_publish_failed"
    )


def _self_signed(cn, sans=()):
    key = make_ec_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    b = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - dt.timedelta(days=1))
        .not_valid_after(now() + dt.timedelta(days=30))
    )
    if sans:
        b = b.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False
        )
    return (
        b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
    )


async def _import(env, pem_text, ip="192.168.1.70", extras=None):
    return await env.issuer.import_and_sign(
        cert_pem=pem_text,
        ip=IPv4Address(ip),
        validity_days=30,
        extra_sans=extras,
        actor="admin",
    )


async def test_import_and_sign(env, monkeypatch):
    original = _self_signed("cam.lan", ["cam.lan", "cam2.lan"])
    out = await _import(env, original, extras=["CAM3.lan."])
    assert out.common_name == "cam.lan"
    rec = await env.dns.get_record(out.record_id)
    assert rec.imported is True and rec.auto_renew is False
    assert rec.extra_sans == ["cam2.lan", "cam3.lan"]
    leaf = x509.load_pem_x509_certificate(out.cert_pem.encode())
    source = x509.load_pem_x509_certificate(original.encode())
    assert leaf.public_key().public_numbers() == source.public_key().public_numbers()
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["cam.lan", *rec.extra_sans]
    ledger = await env.ca.get_certificate_by_serial(out.serial_number)
    assert ledger["san_domains"] == names.get_values_for_type(x509.DNSName)

    with pytest.raises(li.LocalCertIssuerError, match="Malformed"):
        await _import(env, "junk")
    with pytest.raises(li.LocalCertIssuerError, match="no Common Name"):
        await _import(env, _self_signed(None, ["x.lan"]))
    with pytest.raises(li.LocalCertIssuerError, match="local TLD whitelist"):
        await _import(env, _self_signed("bank.com"))
    with pytest.raises(li.LocalCertIssuerError, match=r"SAN 'evil.com'"):
        await _import(env, _self_signed("ok.lan", ["evil.com"]))
    with pytest.raises(li.LocalCertIssuerError, match="Extra SAN"):
        await _import(
            env, _self_signed("ok2.lan"), ip="192.168.1.71", extras=["evil.com"]
        )

    env.dns.reload_ok = False
    with pytest.raises(li.LocalCertIssuerError, match="Unbound rejected"):
        await _import(env, _self_signed("ok3.lan"), ip="192.168.1.72")
    env.dns.reload_ok = True

    monkeypatch.setattr(
        env.ca,
        "sign_self_signed_cert",
        AsyncMock(
            return_value={
                "success": False,
                "errors": ["e"],
                "error_kind": "name_constraints",
            }
        ),
    )
    with pytest.raises(li.LocalCertValidationError):
        await _import(env, _self_signed("ok4.lan"), ip="192.168.1.73")
    monkeypatch.setattr(
        env.ca,
        "sign_self_signed_cert",
        AsyncMock(return_value={"success": False, "error": "x"}),
    )
    with pytest.raises(li.LocalCertIssuerError, match="CA rejected"):
        await _import(env, _self_signed("ok5.lan"), ip="192.168.1.74")
    assert await env.dns.get_by_domain("ok5.lan") is None


async def test_auto_renew_due(env, monkeypatch):
    due = await _issue(env, domain="due.lan", ip="192.168.1.80", validity_days=5)
    manual = await _issue(
        env, domain="manual.lan", ip="192.168.1.81", validity_days=5, auto_renew=False
    )
    await _issue(env, domain="later.lan", ip="192.168.1.82", validity_days=90)
    result = await env.issuer.auto_renew_due()
    assert result["renewed"] == ["due.lan"]
    assert result["flagged_needs_renew"] == ["manual.lan"]
    due_rec = await env.dns.get_record(due.record_id)
    assert due_rec.cert_serial != due.serial_number
    old = x509.load_pem_x509_certificate(due.cert_pem.encode())
    new = x509.load_pem_x509_certificates(due_rec.cert_pem.encode())[0]
    assert old.public_key().public_numbers() == new.public_key().public_numbers()
    assert (await env.dns.get_record(manual.record_id)).status == "needs_renew"

    due_rec.cert_expiry = now() + dt.timedelta(days=1)
    monkeypatch.setattr(
        env.ca,
        "resign_local_server_key",
        AsyncMock(return_value={"success": False, "errors": ["no"]}),
    )
    result = await env.issuer.auto_renew_due()
    assert result["failed"] == ["due.lan"]
    assert env.audit.await_args.kwargs["event_type"] == "local_cert_auto_renew_failed"


async def test_resign_same_key_without_classical_leaf(env):
    rec = LocalDnsRecord(
        domain="pq.lan",
        ip=IPv4Address("192.168.1.90"),
        created_by="a",
        signature_algorithm="pq",
    )
    assert li._resignable_leaf(rec) is None
    with pytest.raises(li.LocalCertIssuerError, match="no classical certificate"):
        await env.issuer._resign_same_key(rec, actor="a")
    rec2 = LocalDnsRecord(
        domain="x.lan", ip=IPv4Address("192.168.1.91"), created_by="a", cert_pem="junk"
    )
    assert li._resignable_leaf(rec2) is None


def test_singleton(monkeypatch):
    monkeypatch.setattr(li, "_local_cert_issuer", None)
    monkeypatch.setattr(li, "get_local_dns_manager", lambda: "dns")
    monkeypatch.setattr(li, "get_internal_ca_manager", lambda: "ca")
    first = li.get_local_cert_issuer()
    assert li.get_local_cert_issuer() is first
    assert first._dns == "dns" and first._ca == "ca"


@pytest.mark.parametrize("phase", ["add", "reload", "ca_error", "ca_cancel"])
async def test_import_removes_dns_on_interrupted_preissuance(env, monkeypatch, phase):
    import asyncio

    if phase == "add":
        original = env.dns.add_record

        async def partial_add(record):
            await original(record)
            raise OSError("partial add")

        monkeypatch.setattr(env.dns, "add_record", partial_add)
    elif phase == "reload":
        monkeypatch.setattr(
            env.dns, "reload", AsyncMock(side_effect=[OSError("reload"), True])
        )
    else:
        error = (
            asyncio.CancelledError("CA cancelled")
            if phase == "ca_cancel"
            else OSError("CA unavailable")
        )
        monkeypatch.setattr(
            env.ca, "sign_self_signed_cert", AsyncMock(side_effect=error)
        )
    expected = asyncio.CancelledError if phase == "ca_cancel" else OSError
    with pytest.raises(expected):
        await _import(env, _self_signed("interrupted.lan"))
    assert await env.dns.get_by_domain("interrupted.lan") is None
    assert not env.dns.records


@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_import_requires_explicit_dns_reload_ack(env, monkeypatch, ack):
    monkeypatch.setattr(env.dns, "reload", AsyncMock(side_effect=[ack, True]))
    signer = AsyncMock(wraps=env.ca.sign_self_signed_cert)
    monkeypatch.setattr(env.ca, "sign_self_signed_cert", signer)
    with pytest.raises(li.LocalCertIssuerError, match="Unbound rejected"):
        await _import(env, _self_signed("reload-ack.lan"))
    assert not env.dns.records
    signer.assert_not_awaited()


@pytest.mark.parametrize("ack", [None, 1, "ok"])
async def test_import_requires_explicit_ca_success(env, monkeypatch, ack):
    monkeypatch.setattr(
        env.ca, "sign_self_signed_cert", AsyncMock(return_value={"success": ack})
    )
    with pytest.raises(li.LocalCertIssuerError, match="CA rejected"):
        await _import(env, _self_signed("ca-ack.lan"))
    assert not env.dns.records


@pytest.mark.parametrize("operation", ["import", "issue"])
@pytest.mark.parametrize("initial_failure", ["cancel", "error"])
async def test_activation_drains_rollback_before_unlock_after_cancel(
    env, monkeypatch, initial_failure, operation
):
    import asyncio

    started, release = asyncio.Event(), asyncio.Event()
    original = env.dns.delete_record
    finished = False

    async def blocked_delete(record_id):
        nonlocal finished
        started.set()
        await release.wait()
        result = await original(record_id)
        finished = True
        return result

    monkeypatch.setattr(env.dns, "delete_record", blocked_delete)
    error = (
        asyncio.CancelledError("CA cancelled")
        if initial_failure == "cancel"
        else OSError("CA unavailable")
    )
    signer = (
        "sign_self_signed_cert"
        if operation == "import"
        else "generate_server_certificate"
    )
    monkeypatch.setattr(env.ca, signer, AsyncMock(side_effect=error))
    request = (
        _import(env, _self_signed("drain.lan"))
        if operation == "import"
        else _issue(env)
    )
    task = asyncio.create_task(request)
    try:
        await asyncio.wait_for(started.wait(), 2)
        assert li._issue_lock.locked()
        task.cancel("again")
        await asyncio.sleep(0)
        assert not task.done() and not finished
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert finished and not env.dns.records
        assert not li._issue_lock.locked()
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize(
    "step", ["delete_record", "regenerate_unbound_zone_file", "reload"]
)
async def test_import_rollback_failure_keeps_primary_error_and_logs(
    env, monkeypatch, caplog, step
):
    monkeypatch.setattr(
        env.ca,
        "sign_self_signed_cert",
        AsyncMock(side_effect=OSError("primary CA failure")),
    )
    failure = AsyncMock(side_effect=RuntimeError("cleanup failure"))
    if step == "reload":
        failure.side_effect = [True, RuntimeError("cleanup failure")]
    monkeypatch.setattr(env.dns, step, failure)
    with pytest.raises(OSError, match="primary CA failure"):
        await _import(env, _self_signed("rollback-error.lan"))
    assert "Local certificate DNS rollback failed" in caplog.text
    assert not li._issue_lock.locked()
    if step == "delete_record":
        assert env.dns.regenerated > 0 and env.dns.reloads > 1
    else:
        assert not env.dns.records


@pytest.mark.parametrize(
    "failure", ["update_error", "update_cancel", "fingerprint", "unconfirmed_write"]
)
async def test_import_finalization_failure_revokes_new_leaf(env, monkeypatch, failure):
    import asyncio

    if failure == "fingerprint":
        monkeypatch.setattr(
            li,
            "_fingerprint_sha256",
            lambda _: (_ for _ in ()).throw(ValueError("fingerprint")),
        )
        expected = ValueError
    elif failure == "unconfirmed_write":
        from types import SimpleNamespace

        from api.network.dns_filter import _storage

        monkeypatch.setitem(
            _storage.save_model.__globals__,
            "db",
            SimpleNamespace(set=AsyncMock(return_value=False)),
        )

        async def rejected_write(record):
            await _storage.save_model("test:import:rejected-write", record)

        monkeypatch.setattr(env.dns, "update_record", rejected_write)
        expected = RuntimeError
    else:
        error = (
            asyncio.CancelledError("update cancelled")
            if failure == "update_cancel"
            else OSError("update failed")
        )
        monkeypatch.setattr(env.dns, "update_record", AsyncMock(side_effect=error))
        expected = asyncio.CancelledError if failure == "update_cancel" else OSError
    source = _self_signed("finalize.lan")
    with pytest.raises(expected):
        await _import(env, source)
    rows = (await env.ca.list_certificates())["certificates"]
    issued = [
        (serial, r)
        for serial, r in rows.items()
        if r.get("common_name") == "finalize.lan"
    ]
    assert len(issued) == 1 and issued[0][1]["status"] == "revoked"
    crl = x509.load_der_x509_crl((env.ca.ca_dir / "intermediate_ca.crl").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(int(issued[0][0])) is not None
    assert not env.dns.records


@pytest.mark.parametrize("cancel", [False, True])
async def test_import_audit_after_commit_preserves_completed_record(
    env, monkeypatch, cancel
):
    import asyncio

    error = (
        asyncio.CancelledError("audit cancelled") if cancel else OSError("audit down")
    )
    env.audit.side_effect = error
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            await _import(env, _self_signed("audit-commit.lan"))
    else:
        result = await _import(env, _self_signed("audit-commit.lan"))
        assert result.common_name == "audit-commit.lan"
    record = await env.dns.get_by_domain("audit-commit.lan")
    row = await env.ca.get_certificate_by_serial(record.cert_serial)
    assert row["status"] == "active" and record.cert_pem


@pytest.mark.parametrize("operation", ["import", "issue"])
@pytest.mark.parametrize("blocked_step", ["revoke_certificate", "generate_crl"])
async def test_finalization_cancel_drains_revocation(
    env, monkeypatch, blocked_step, operation
):
    import asyncio

    started, release = asyncio.Event(), asyncio.Event()
    original = getattr(env.ca, blocked_step)

    async def blocked(*args, **kwargs):
        started.set()
        await release.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(env.ca, blocked_step, blocked)
    monkeypatch.setattr(
        env.dns,
        "update_record",
        AsyncMock(side_effect=asyncio.CancelledError("update cancelled")),
    )
    request = (
        _import(env, _self_signed("drain-revoke.lan"))
        if operation == "import"
        else _issue(env, domain="drain-revoke.lan")
    )
    task = asyncio.create_task(request)
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel("again")
        await asyncio.sleep(0)
        assert li._issue_lock.locked() and not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not li._issue_lock.locked() and not env.dns.records
        rows = (await env.ca.list_certificates())["certificates"]
        row = next(
            r for r in rows.values() if r.get("common_name") == "drain-revoke.lan"
        )
        assert row["status"] == "revoked"
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize(
    "failure",
    [
        "refuse",
        "raise",
        "pending",
        "pending_none",
        "pending_number",
        "pending_missing",
        "ledger",
        "crls",
    ],
)
async def test_import_revocation_failure_keeps_primary_error_visible(
    env, monkeypatch, caplog, failure
):
    monkeypatch.setattr(
        env.dns,
        "update_record",
        AsyncMock(side_effect=OSError("primary update failure")),
    )
    if failure == "refuse":
        monkeypatch.setattr(
            env.ca, "revoke_certificate", AsyncMock(return_value={"success": False})
        )
    elif failure == "raise":
        monkeypatch.setattr(
            env.ca,
            "revoke_certificate",
            AsyncMock(side_effect=RuntimeError("revoke down")),
        )
    elif failure.startswith("pending"):
        original = env.ca.revoke_certificate

        async def pending(*args, **kwargs):
            result = await original(*args, **kwargs)
            if failure == "pending_missing":
                result.pop("enforcement_pending", None)
            else:
                result["enforcement_pending"] = {
                    "pending": True,
                    "pending_none": None,
                    "pending_number": 1,
                }[failure]
            return result

        monkeypatch.setattr(env.ca, "revoke_certificate", pending)
    elif failure == "ledger":
        monkeypatch.setattr(
            env.ca,
            "get_certificate_by_serial",
            AsyncMock(return_value={"status": "active"}),
        )
    else:
        monkeypatch.setattr(
            env.ca, "generate_crl", AsyncMock(return_value={"success": False})
        )
    with pytest.raises(OSError, match="primary update failure"):
        await _import(env, _self_signed("revoke-error.lan"))
    assert not env.dns.records and not li._issue_lock.locked()
    message = (
        "Local certificate CRL publication failed"
        if failure == "crls"
        else "Local certificate revocation failed"
    )
    assert message in caplog.text


@pytest.mark.parametrize("ack", [None, 1, "ok"])
async def test_issue_requires_explicit_reload_ack(env, monkeypatch, ack):
    monkeypatch.setattr(env.dns, "reload", AsyncMock(side_effect=[ack, True]))
    signer = AsyncMock(wraps=env.ca.generate_server_certificate)
    monkeypatch.setattr(env.ca, "generate_server_certificate", signer)
    with pytest.raises(li.LocalCertIssuerError, match="Unbound rejected"):
        await _issue(env)
    assert not env.dns.records
    signer.assert_not_awaited()


@pytest.mark.parametrize(
    "step", ["add_record", "reload", "generate_server_certificate"]
)
@pytest.mark.parametrize("cancelled", [False, True])
async def test_issue_restores_dns_on_unexpected_failure(
    env, monkeypatch, step, cancelled
):
    import asyncio

    error = (
        asyncio.CancelledError("primary failure")
        if cancelled
        else OSError("primary failure")
    )
    if step == "add_record":
        original = env.dns.add_record

        async def partial_add(record):
            await original(record)
            raise error

        monkeypatch.setattr(env.dns, step, partial_add)
    elif step == "reload":
        monkeypatch.setattr(env.dns, step, AsyncMock(side_effect=[error, True]))
    else:
        monkeypatch.setattr(env.ca, step, AsyncMock(side_effect=error))
    with pytest.raises(type(error), match="primary failure"):
        await _issue(env)
    assert not env.dns.records
    assert env.dns.regenerated > 0
    assert env.dns.reloads > 0 or step == "reload"
    assert not li._issue_lock.locked()


async def test_issue_cleanup_failure_preserves_primary_error(env, monkeypatch, caplog):
    monkeypatch.setattr(
        env.ca,
        "generate_server_certificate",
        AsyncMock(side_effect=OSError("primary failure")),
    )
    monkeypatch.setattr(
        env.dns, "delete_record", AsyncMock(side_effect=RuntimeError("cleanup failure"))
    )
    with pytest.raises(OSError, match="primary failure"):
        await _issue(env)
    assert env.dns.records
    assert env.dns.regenerated > 0
    assert env.dns.reloads == 2
    assert "Local certificate DNS rollback failed" in caplog.text
    assert not li._issue_lock.locked()


@pytest.mark.parametrize("cancel", [False, True])
async def test_issue_finalization_failure_revokes_new_leaf(env, monkeypatch, cancel):
    import asyncio

    error = (
        asyncio.CancelledError("update cancelled")
        if cancel
        else OSError("update failed")
    )
    monkeypatch.setattr(env.dns, "update_record", AsyncMock(side_effect=error))
    with pytest.raises(type(error)):
        await _issue(env)
    rows = (await env.ca.list_certificates())["certificates"]
    issued = [
        (serial, row)
        for serial, row in rows.items()
        if row.get("common_name") == "nas.lan"
    ]
    assert len(issued) == 1 and issued[0][1]["status"] == "revoked"
    crl = x509.load_der_x509_crl((env.ca.ca_dir / "intermediate_ca.crl").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(int(issued[0][0])) is not None
    assert not env.dns.records


@pytest.mark.parametrize("cancel", [False, True])
async def test_issue_audit_failure_preserves_committed_pair(env, cancel):
    import asyncio

    env.audit.side_effect = (
        asyncio.CancelledError("audit cancelled") if cancel else OSError("audit down")
    )
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            await _issue(env)
    else:
        result = await _issue(env)
        assert result.serial_number
    record = await env.dns.get_by_domain("nas.lan")
    assert record.cert_serial and record.cert_pem
    row = await env.ca.get_certificate_by_serial(record.cert_serial)
    assert row["status"] == "active"


@pytest.mark.parametrize("pq_crl_ack", [True, False, None, 1])
@pytest.mark.parametrize("algorithm", ["pq", "dual"])
async def test_issue_finalization_revokes_each_ledger_leg(
    env, monkeypatch, caplog, algorithm, pq_crl_ack
):
    from api.certificates import algorithms

    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)
    original = env.ca.generate_server_certificate
    record = env.ca._record_issued_certificate

    async def ledger_pq_double(**kwargs):
        with monkeypatch.context() as mint:
            mint.setattr(
                env.ca,
                "_record_issued_certificate",
                lambda serial, row: record(
                    serial, {**row, "issuer": "pq_intermediate"}
                ),
            )
            return await original(**kwargs)

    monkeypatch.setattr(env.ca, "issue_pq_leaf_for_domain", ledger_pq_double)
    pq_crl = AsyncMock(return_value=pq_crl_ack)
    monkeypatch.setattr(env.ca, "generate_pq_crl", pq_crl)
    monkeypatch.setattr(
        env.dns, "update_record", AsyncMock(side_effect=OSError("update failed"))
    )
    with pytest.raises(OSError, match="update failed"):
        await _issue(env, signature_algorithm=algorithm)
    rows = (await env.ca.list_certificates())["certificates"]
    issued = [r for r in rows.values() if r.get("common_name") == "nas.lan"]
    assert len(issued) == (2 if algorithm == "dual" else 1)
    assert all(r["status"] == "revoked" for r in issued)
    pq_crl.assert_awaited_once()
    if pq_crl_ack is not True:
        assert "Local certificate CRL publication failed" in caplog.text
    assert not env.dns.records


@pytest.mark.parametrize("failure", ["expiry", "certificate"])
async def test_issue_response_preparation_failure_revokes_leaf(
    env, monkeypatch, failure
):
    original = env.ca.generate_server_certificate

    async def malformed_result(**kwargs):
        result = await original(**kwargs)
        result["expiry_date" if failure == "expiry" else "certificate"] = "invalid"
        return result

    monkeypatch.setattr(env.ca, "generate_server_certificate", malformed_result)
    update = AsyncMock(wraps=env.dns.update_record)
    monkeypatch.setattr(env.dns, "update_record", update)
    with pytest.raises(ValueError):
        await _issue(env)
    rows = (await env.ca.list_certificates())["certificates"]
    issued = [r for r in rows.values() if r.get("common_name") == "nas.lan"]
    assert len(issued) == 1 and issued[0]["status"] == "revoked"
    update.assert_not_awaited()
    assert not env.dns.records


@pytest.mark.parametrize("operation", ["issue", "renew"])
@pytest.mark.parametrize("failure", ["reject", "error", "cancel"])
async def test_partial_dual_mint_revokes_only_new_classical_leg(
    env, monkeypatch, operation, failure
):
    import asyncio

    from api.certificates import algorithms

    previous = await _issue(env) if operation == "renew" else None
    if previous:
        env.dns.records[previous.record_id].signature_algorithm = "dual"
    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)
    if failure == "reject":
        pq = AsyncMock(return_value={"success": False, "errors": ["PQ refused"]})
        expected = li.LocalCertIssuerError
    else:
        expected = asyncio.CancelledError if failure == "cancel" else OSError
        pq = AsyncMock(side_effect=expected("PQ unavailable"))
    monkeypatch.setattr(env.ca, "issue_pq_leaf_for_domain", pq)
    with pytest.raises(expected):
        if previous:
            await env.issuer.renew(
                record_id=previous.record_id, revoke_old=True, actor="admin"
            )
        else:
            await _issue(env, signature_algorithm="dual")
    rows = (await env.ca.list_certificates())["certificates"]
    new_rows = [
        (serial, row)
        for serial, row in rows.items()
        if row.get("common_name") == "nas.lan"
        and (not previous or int(serial) != previous.serial_number)
    ]
    assert len(new_rows) == 1 and new_rows[0][1]["status"] == "revoked"
    crl = x509.load_der_x509_crl((env.ca.ca_dir / "intermediate_ca.crl").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(int(new_rows[0][0])) is not None
    if previous:
        record = env.dns.records[previous.record_id]
        assert record.cert_serial == previous.serial_number
        assert (await env.ca.get_certificate_by_serial(previous.serial_number))[
            "status"
        ] == "active"
    else:
        assert not env.dns.records


@pytest.mark.parametrize("ack", [None, 1, "ok"])
async def test_mint_requires_explicit_ca_ack_and_revokes_returned_leaf(
    env, monkeypatch, ack
):
    original = env.ca.generate_server_certificate

    async def unconfirmed(**kwargs):
        result = await original(**kwargs)
        result["success"] = ack
        return result

    monkeypatch.setattr(env.ca, "generate_server_certificate", unconfirmed)
    with pytest.raises(li.LocalCertIssuerError, match="CA failed"):
        await _issue(env)
    rows = (await env.ca.list_certificates())["certificates"]
    issued = [r for r in rows.values() if r.get("common_name") == "nas.lan"]
    assert len(issued) == 1 and issued[0]["status"] == "revoked"
    assert not env.dns.records


@pytest.mark.parametrize("operation", ["issue", "renew"])
async def test_partial_mint_cancel_waits_for_revocation(env, monkeypatch, operation):
    import asyncio

    from api.certificates import algorithms

    previous = await _issue(env) if operation == "renew" else None
    if previous:
        env.dns.records[previous.record_id].signature_algorithm = "dual"
    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)
    monkeypatch.setattr(
        env.ca, "issue_pq_leaf_for_domain", AsyncMock(side_effect=OSError("PQ failed"))
    )
    started, release = asyncio.Event(), asyncio.Event()
    original = env.ca.revoke_certificate

    async def blocked_revoke(*args, **kwargs):
        started.set()
        await release.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(env.ca, "revoke_certificate", blocked_revoke)
    request = (
        env.issuer.renew(record_id=previous.record_id, revoke_old=True, actor="admin")
        if previous
        else _issue(env, signature_algorithm="dual")
    )
    task = asyncio.create_task(request)
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel("again")
        await asyncio.sleep(0)
        assert li._issue_lock.locked() and not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not li._issue_lock.locked()
        rows = (await env.ca.list_certificates())["certificates"]
        issued = [
            (serial, row)
            for serial, row in rows.items()
            if row.get("common_name") == "nas.lan"
        ]
        for serial, row in issued:
            assert row["status"] == (
                "active"
                if previous and int(serial) == previous.serial_number
                else "revoked"
            )
        assert len(env.dns.records) == (1 if previous else 0)
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("partial_write", [False, True])
@pytest.mark.parametrize("cancel", [False, True])
async def test_renew_finalization_failure_restores_previous_pair(
    env, monkeypatch, partial_write, cancel
):
    import asyncio

    first = await _issue(env)
    before = env.dns.records[first.record_id].model_copy(deep=True)
    error = (
        asyncio.CancelledError("update cancelled")
        if cancel
        else OSError("update failed")
    )

    async def failed_update(record):
        if partial_write:
            env.dns.records[record.record_id] = record.model_copy(deep=True)
        raise error

    monkeypatch.setattr(env.dns, "update_record", failed_update)
    with pytest.raises(type(error)):
        await env.issuer.renew(
            record_id=first.record_id, revoke_old=True, actor="admin"
        )
    assert env.dns.records[first.record_id] == before
    rows = (await env.ca.list_certificates())["certificates"]
    issued = [
        (serial, row)
        for serial, row in rows.items()
        if row.get("common_name") == "nas.lan"
    ]
    assert len(issued) == 2
    for serial, row in issued:
        assert row["status"] == (
            "active" if int(serial) == first.serial_number else "revoked"
        )
    crl = x509.load_der_x509_crl((env.ca.ca_dir / "intermediate_ca.crl").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(first.serial_number) is None
    assert not li._issue_lock.locked()


async def test_renewal_restoration_error_still_revokes_new_leaf(
    env, monkeypatch, caplog
):
    first = await _issue(env)
    monkeypatch.setattr(
        env.dns,
        "update_record",
        AsyncMock(side_effect=OSError("primary update failure")),
    )
    monkeypatch.setattr(
        env.dns,
        "restore_record",
        AsyncMock(side_effect=RuntimeError("restoration failure")),
    )
    with pytest.raises(OSError, match="primary update failure"):
        await env.issuer.renew(
            record_id=first.record_id, revoke_old=True, actor="admin"
        )
    assert env.dns.records[first.record_id].cert_serial == first.serial_number
    rows = (await env.ca.list_certificates())["certificates"]
    for serial, row in rows.items():
        if row.get("common_name") == "nas.lan":
            assert row["status"] == (
                "active" if int(serial) == first.serial_number else "revoked"
            )
    assert "Renewal record restoration failed" in caplog.text


@pytest.mark.parametrize("cancel", [False, True])
async def test_renewal_audit_failure_preserves_committed_pair(env, cancel):
    import asyncio

    first = await _issue(env)
    env.audit.side_effect = (
        asyncio.CancelledError("audit cancelled") if cancel else OSError("audit failed")
    )
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            await env.issuer.renew(
                record_id=first.record_id, revoke_old=False, actor="admin"
            )
    else:
        result = await env.issuer.renew(
            record_id=first.record_id, revoke_old=False, actor="admin"
        )
        assert result.previous_serial == first.serial_number
    record = env.dns.records[first.record_id]
    assert record.cert_serial != first.serial_number
    assert (await env.ca.get_certificate_by_serial(record.cert_serial))[
        "status"
    ] == "active"


async def test_renewal_response_error_does_not_write_record(env, monkeypatch):
    first = await _issue(env)
    before = env.dns.records[first.record_id].model_copy(deep=True)
    original = env.ca.generate_server_certificate

    async def invalid_expiry(**kwargs):
        result = await original(**kwargs)
        result["expiry_date"] = "invalid"
        return result

    monkeypatch.setattr(env.ca, "generate_server_certificate", invalid_expiry)
    update = AsyncMock(wraps=env.dns.update_record)
    restore = AsyncMock(wraps=env.dns.restore_record)
    monkeypatch.setattr(env.dns, "update_record", update)
    monkeypatch.setattr(env.dns, "restore_record", restore)
    with pytest.raises(ValueError):
        await env.issuer.renew(
            record_id=first.record_id, revoke_old=True, actor="admin"
        )
    update.assert_not_awaited()
    restore.assert_not_awaited()
    assert env.dns.records[first.record_id] == before
    rows = (await env.ca.list_certificates())["certificates"]
    assert all(
        row["status"] == ("active" if int(serial) == first.serial_number else "revoked")
        for serial, row in rows.items()
        if row.get("common_name") == "nas.lan"
    )


async def test_renewal_cancel_drains_record_restoration(env, monkeypatch):
    import asyncio

    first = await _issue(env)
    started, release = asyncio.Event(), asyncio.Event()
    original = env.dns.restore_record

    async def blocked_restore(*args):
        started.set()
        await release.wait()
        return await original(*args)

    monkeypatch.setattr(env.dns, "restore_record", blocked_restore)
    monkeypatch.setattr(
        env.dns,
        "update_record",
        AsyncMock(side_effect=asyncio.CancelledError("update cancelled")),
    )
    task = asyncio.create_task(
        env.issuer.renew(record_id=first.record_id, revoke_old=True, actor="admin")
    )
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel("again")
        await asyncio.sleep(0)
        assert li._issue_lock.locked() and not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not li._issue_lock.locked()
        assert env.dns.records[first.record_id].cert_serial == first.serial_number
        rows = (await env.ca.list_certificates())["certificates"]
        assert all(
            row["status"]
            == ("active" if int(serial) == first.serial_number else "revoked")
            for serial, row in rows.items()
            if row.get("common_name") == "nas.lan"
        )
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize(
    "failure",
    [
        "revoke",
        "revoke_none",
        "revoke_number",
        "enforcement",
        "crl_ack",
        "crl_none",
        "crl_number",
        "crl_error",
    ],
)
async def test_renewal_returns_key_and_pending_old_revocation(
    env, monkeypatch, failure
):
    first = await _issue(env)
    if failure.startswith("revoke"):
        ack = {"revoke": False, "revoke_none": None, "revoke_number": 1}[failure]
        monkeypatch.setattr(
            env.ca, "revoke_certificate", AsyncMock(return_value={"success": ack})
        )
    elif failure == "enforcement":
        original = env.ca.revoke_certificate

        async def pending_enforcement(*args, **kwargs):
            result = await original(*args, **kwargs)
            result["enforcement_pending"] = True
            return result

        monkeypatch.setattr(env.ca, "revoke_certificate", pending_enforcement)
    else:
        ack = {"crl_ack": False, "crl_none": None, "crl_number": 1}.get(failure)
        crls = (
            AsyncMock(side_effect=OSError("CRL unavailable"))
            if failure == "crl_error"
            else AsyncMock(return_value={"success": ack})
        )
        monkeypatch.setattr(env.ca, "generate_all_crls", crls)
        monkeypatch.setattr(env.ca, "generate_crl", crls)
    result = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="admin"
    )
    assert result.key_pem
    assert result.previous_serial_revocation == "pending"
    assert env.audit.await_args.kwargs["severity"] == "high"
    assert (
        env.audit.await_args.kwargs["details"]["previous_serial_revocation"]
        == "pending"
    )
    assert env.dns.records[first.record_id].cert_serial == result.serial_number
    assert (await env.ca.get_certificate_by_serial(result.serial_number))[
        "status"
    ] == "active"


@pytest.mark.parametrize("legacy", [False, True])
async def test_pq_issue_and_renew_use_real_ca_serials(env, monkeypatch, legacy):
    from api.certificates import algorithms
    from api.certificates.openssl_cli import is_openssl_cli_pqc_available

    if not is_openssl_cli_pqc_available():
        pytest.skip("openssl CLI lacks ML-DSA support")
    await env.ca._create_pq_root_ca()
    await env.ca._create_pq_intermediate_ca()
    from api.certificates import openssl_cli

    serials = iter([0x1234 if legacy else 0x123, 0x456])
    monkeypatch.setattr(openssl_cli.secrets, "randbits", lambda bits: next(serials))
    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)
    first = await _issue(env, signature_algorithm="pq")
    leaf = x509.load_pem_x509_certificate(first.cert_pem.encode())
    if not legacy:
        assert first.serial_number == leaf.serial_number
    record = env.dns.records[first.record_id]
    if legacy:
        record.cert_serial = int(first.fingerprint_sha256[:15], 16)
    renewed = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="admin"
    )
    renewed_leaf = x509.load_pem_x509_certificate(renewed.cert_pem.encode())
    assert renewed.serial_number == renewed_leaf.serial_number
    assert renewed.previous_serial == leaf.serial_number
    assert renewed.previous_serial_revocation == "confirmed"
    assert env.dns.records[first.record_id].cert_serial == renewed_leaf.serial_number
    assert (await env.ca.get_certificate_by_serial(leaf.serial_number))[
        "status"
    ] == "revoked"
    assert (await env.ca.get_certificate_by_serial(renewed_leaf.serial_number))[
        "status"
    ] == "active"
    crl = x509.load_pem_x509_crl(env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None

    import asyncio
    import subprocess

    leaf_path = env.ca.pq_dir / "test-renewed-leaf.pem"
    leaf_path.write_text(renewed.cert_pem)
    verified = await asyncio.to_thread(
        subprocess.run,
        [
            "openssl",
            "verify",
            "-CAfile",
            str(env.ca.pq_root_ca_cert),
            "-untrusted",
            str(env.ca.pq_intermediate_ca_cert),
            str(leaf_path),
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert verified.returncode == 0, verified.stderr


async def test_renew_rejects_inconsistent_pq_record_before_mint(env, monkeypatch):
    first = await _issue(env)
    record = env.dns.records[first.record_id]
    record.signature_algorithm = "pq"
    actual = x509.load_pem_x509_certificate(record.cert_pem.encode()).serial_number
    record.cert_serial = max(actual, int(first.fingerprint_sha256[:15], 16)) + 1
    before = record.model_copy(deep=True)
    signer = AsyncMock(wraps=env.ca.generate_server_certificate)
    pq = AsyncMock()
    monkeypatch.setattr(env.ca, "generate_server_certificate", signer)
    monkeypatch.setattr(env.ca, "issue_pq_leaf_for_domain", pq)
    with pytest.raises(li.LocalCertIssuerError, match="identity is inconsistent"):
        await env.issuer.renew(
            record_id=first.record_id, revoke_old=True, actor="admin"
        )
    signer.assert_not_awaited()
    pq.assert_not_awaited()
    assert env.dns.records[first.record_id] == before
    assert (await env.ca.get_certificate_by_serial(first.serial_number))[
        "status"
    ] == "active"


@pytest.fixture
async def real_pq_env(env, monkeypatch):
    import itertools

    from api.certificates import algorithms, openssl_cli

    if not openssl_cli.is_openssl_cli_pqc_available():
        pytest.skip("openssl CLI lacks ML-DSA support")
    await env.ca._create_pq_root_ca()
    await env.ca._create_pq_intermediate_ca()
    serials = itertools.count(0x123)
    monkeypatch.setattr(openssl_cli.secrets, "randbits", lambda bits: next(serials))
    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)
    return env


async def test_dual_renewal_retires_both_previous_certificates(real_pq_env):
    env = real_pq_env
    first = await _issue(env, signature_algorithm="dual")
    old_pq = x509.load_pem_x509_certificate(first.pq_cert_pem.encode()).serial_number
    renewed = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="admin"
    )
    assert renewed.previous_serial_revocation == "confirmed"
    assert renewed.key_pem and renewed.pq_key_pem
    assert (await env.ca.get_certificate_by_serial(first.serial_number))[
        "status"
    ] == "revoked"
    assert (await env.ca.get_certificate_by_serial(old_pq))["status"] == "revoked"
    new_pq = x509.load_pem_x509_certificate(renewed.pq_cert_pem.encode()).serial_number
    assert (await env.ca.get_certificate_by_serial(renewed.serial_number))[
        "status"
    ] == "active"
    assert (await env.ca.get_certificate_by_serial(new_pq))["status"] == "active"
    classical_crl = x509.load_der_x509_crl(
        (env.ca.ca_dir / "intermediate_ca.crl").read_bytes()
    )
    pq_crl = x509.load_pem_x509_crl(env.ca.pq_intermediate_crl.read_bytes())
    assert (
        classical_crl.get_revoked_certificate_by_serial_number(first.serial_number)
        is not None
    )
    assert pq_crl.get_revoked_certificate_by_serial_number(old_pq) is not None


@pytest.mark.parametrize("failure", ["classical", "pq", "pq_crl"])
async def test_dual_withdrawal_failure_keeps_new_keys_and_attempts_both(
    real_pq_env, monkeypatch, failure
):
    env = real_pq_env
    first = await _issue(env, signature_algorithm="dual")
    old_pq = x509.load_pem_x509_certificate(first.pq_cert_pem.encode()).serial_number
    original = env.ca.revoke_certificate
    attempted = []

    async def revoke(serial, **kwargs):
        attempted.append(serial)
        if (failure == "classical" and serial == first.serial_number) or (
            failure == "pq" and serial == old_pq
        ):
            return {"success": False}
        return await original(serial, **kwargs)

    monkeypatch.setattr(env.ca, "revoke_certificate", revoke)
    if failure == "pq_crl":
        monkeypatch.setattr(env.ca, "generate_pq_crl", AsyncMock(return_value=False))
    renewed = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="admin"
    )
    assert attempted == [first.serial_number, old_pq]
    assert renewed.previous_serial_revocation == "pending"
    assert renewed.key_pem and renewed.pq_key_pem
    assert env.audit.await_args.kwargs["severity"] == "high"
    for serial, refused in [
        (first.serial_number, failure == "classical"),
        (old_pq, failure == "pq"),
    ]:
        assert (await env.ca.get_certificate_by_serial(serial))["status"] == (
            "active" if refused else "revoked"
        )
    new_pq = x509.load_pem_x509_certificate(renewed.pq_cert_pem.encode()).serial_number
    for serial in [renewed.serial_number, new_pq]:
        assert (await env.ca.get_certificate_by_serial(serial))["status"] == "active"


@pytest.mark.parametrize("bad_pem", [None, "not a certificate"])
async def test_dual_missing_old_pq_identity_reports_pending(real_pq_env, bad_pem):
    env = real_pq_env
    first = await _issue(env, signature_algorithm="dual")
    old_pq = x509.load_pem_x509_certificate(first.pq_cert_pem.encode()).serial_number
    env.dns.records[first.record_id].pq_cert_pem = bad_pem
    renewed = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="admin"
    )
    assert renewed.previous_serial_revocation == "pending"
    assert renewed.key_pem and renewed.pq_key_pem
    assert (await env.ca.get_certificate_by_serial(first.serial_number))[
        "status"
    ] == "revoked"
    assert (await env.ca.get_certificate_by_serial(old_pq))["status"] == "active"
    assert env.dns.records[first.record_id].pq_cert_pem == renewed.pq_cert_pem


async def test_dual_withdrawal_cancel_drains_second_revocation(
    real_pq_env, monkeypatch
):
    import asyncio

    env = real_pq_env
    first = await _issue(env, signature_algorithm="dual")
    old_pq = x509.load_pem_x509_certificate(first.pq_cert_pem.encode()).serial_number
    started, release = asyncio.Event(), asyncio.Event()
    original = env.ca.revoke_certificate

    async def blocked(serial, **kwargs):
        if serial == old_pq:
            started.set()
            await release.wait()
        return await original(serial, **kwargs)

    monkeypatch.setattr(env.ca, "revoke_certificate", blocked)
    task = asyncio.create_task(
        env.issuer.renew(record_id=first.record_id, revoke_old=True, actor="admin")
    )
    try:
        await asyncio.wait_for(started.wait(), 2)
        assert (await env.ca.get_certificate_by_serial(first.serial_number))[
            "status"
        ] == "revoked"
        task.cancel("during PQ withdrawal")
        await asyncio.sleep(0)
        assert li._issue_lock.locked() and not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not li._issue_lock.locked()
        for serial in [first.serial_number, old_pq]:
            assert (await env.ca.get_certificate_by_serial(serial))[
                "status"
            ] == "revoked"
        record = env.dns.records[first.record_id]
        new_pq = x509.load_pem_x509_certificate(
            record.pq_cert_pem.encode()
        ).serial_number
        for serial in [record.cert_serial, new_pq]:
            assert (await env.ca.get_certificate_by_serial(serial))[
                "status"
            ] == "active"
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("algorithm", ["pq", "dual"])
async def test_cleanup_revokes_real_serials_and_both_legs(real_pq_env, algorithm):
    env = real_pq_env
    first = await _issue(env, signature_algorithm=algorithm)
    record = env.dns.records[first.record_id]
    primary = x509.load_pem_x509_certificate(first.cert_pem.encode()).serial_number
    targets = [primary]
    if algorithm == "pq":
        record.cert_serial = int(first.fingerprint_sha256[:15], 16)
    else:
        targets.append(
            x509.load_pem_x509_certificate(first.pq_cert_pem.encode()).serial_number
        )
    out = await env.issuer.revoke_and_cleanup(
        serial=record.cert_serial,
        also_remove_dns_record=True,
        reason="key_compromise",
        actor="admin",
    )
    assert out["serial_number"] == primary
    assert out["dns_record_removed"] is True and not env.dns.records
    for serial in targets:
        assert (await env.ca.get_certificate_by_serial(serial))["status"] == "revoked"
    pq_crl = x509.load_pem_x509_crl(env.ca.pq_intermediate_crl.read_bytes())
    assert pq_crl.get_revoked_certificate_by_serial_number(targets[-1]) is not None


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_cleanup_keeps_record_when_crl_unconfirmed(env, monkeypatch, ack):
    first = await _issue(env)
    before = env.dns.records[first.record_id].model_copy(deep=True)
    monkeypatch.setattr(
        env.ca, "generate_crl", AsyncMock(return_value={"success": ack})
    )
    monkeypatch.setattr(
        env.ca, "generate_all_crls", AsyncMock(return_value={"success": ack})
    )
    with pytest.raises(li.LocalCertCRLPublishError):
        await env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=True,
            reason="superseded",
            actor="admin",
        )
    assert env.dns.records[first.record_id] == before


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_cleanup_retains_retry_metadata_without_dns_ack(env, monkeypatch, ack):
    first = await _issue(env)
    deletion = AsyncMock(wraps=env.dns.delete_record)
    monkeypatch.setattr(env.dns, "delete_record", deletion)
    monkeypatch.setattr(env.dns, "reload", AsyncMock(return_value=ack))
    with pytest.raises(li.LocalCertIssuerError, match="DNS reload was not confirmed"):
        await env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=True,
            reason="superseded",
            actor="admin",
        )
    deletion.assert_not_awaited()
    record = env.dns.records[first.record_id]
    assert record.status == "revoked" and record.cert_serial == first.serial_number
    assert record.cert_pem == first.cert_pem
    assert (await env.ca.get_certificate_by_serial(first.serial_number))[
        "status"
    ] == "revoked"


async def test_cleanup_retries_deletion_without_rewriting_revoked_metadata(
    env, monkeypatch
):
    first = await _issue(env)
    original = env.dns.delete_record
    calls = 0

    async def failed_once(record_id):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("partial index deletion")
        return await original(record_id)

    update = AsyncMock(wraps=env.dns.update_record)
    monkeypatch.setattr(env.dns, "update_record", update)
    monkeypatch.setattr(env.dns, "delete_record", failed_once)
    with pytest.raises(OSError, match="partial index deletion"):
        await env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=True,
            reason="superseded",
            actor="admin",
        )
    assert env.dns.records[first.record_id].cert_serial == first.serial_number
    result = await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=True,
        reason="superseded",
        actor="admin",
    )
    assert result["dns_record_removed"] is True and not env.dns.records
    assert update.await_count == 1 and calls == 2


async def test_kept_revoked_record_can_be_renewed_and_reactivated(env):
    first = await _issue(env)
    await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=False,
        reason="superseded",
        actor="admin",
    )
    record = await env.dns.get_by_serial(first.serial_number)
    assert record is not None and record.status == "revoked"
    reloads = env.dns.reloads
    renewed = await env.issuer.renew(
        record_id=record.record_id, revoke_old=False, actor="admin"
    )
    assert renewed.key_pem and renewed.serial_number != first.serial_number
    assert env.dns.records[first.record_id].status == "active"
    assert env.dns.reloads == reloads + 1


async def test_reactivation_failure_restores_revoked_record_and_reloads(
    env, monkeypatch
):
    first = await _issue(env)
    await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=False,
        reason="superseded",
        actor="admin",
    )
    before = env.dns.records[first.record_id].model_copy(deep=True)
    reload = AsyncMock(side_effect=[False, True])
    monkeypatch.setattr(env.dns, "reload", reload)
    with pytest.raises(li.LocalCertIssuerError, match="reactivation"):
        await env.issuer.renew(
            record_id=first.record_id, revoke_old=False, actor="admin"
        )
    assert env.dns.records[first.record_id] == before
    assert reload.await_count == 2
    rows = (await env.ca.list_certificates())["certificates"]
    assert all(
        row["status"] == "revoked"
        for row in rows.values()
        if row.get("common_name") == "nas.lan"
    )


async def test_cleanup_cancel_drains_dns_reload_and_final_delete(env, monkeypatch):
    import asyncio

    first = await _issue(env)
    started, release = asyncio.Event(), asyncio.Event()

    async def blocked_reload():
        assert env.dns.records[first.record_id].status == "revoked"
        started.set()
        await release.wait()
        return True

    monkeypatch.setattr(env.dns, "reload", blocked_reload)
    task = asyncio.create_task(
        env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=True,
            reason="superseded",
            actor="admin",
        )
    )
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel("during DNS reload")
        await asyncio.sleep(0)
        assert li._issue_lock.locked() and not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not env.dns.records and not li._issue_lock.locked()
        assert (await env.ca.get_certificate_by_serial(first.serial_number))[
            "status"
        ] == "revoked"
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


async def test_cleanup_postcommit_audit_error_preserves_success(env, caplog):
    first = await _issue(env)

    def fail_local_event(**kwargs):
        if kwargs["event_type"] == "local_cert_revoked":
            raise OSError("audit down")

    env.audit.side_effect = fail_local_event
    result = await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=True,
        reason="superseded",
        actor="admin",
    )
    assert result["success"] is True and not env.dns.records
    assert "Committed local revocation audit failed" in caplog.text


async def test_cleanup_crl_audit_error_preserves_publication_error(env, monkeypatch):
    first = await _issue(env)

    def fail_local_event(**kwargs):
        if kwargs["event_type"] == "local_cert_revoke_crl_publish_failed":
            raise OSError("audit down")

    env.audit.side_effect = fail_local_event
    monkeypatch.setattr(
        env.ca, "generate_crl", AsyncMock(return_value={"success": False})
    )
    with pytest.raises(li.LocalCertCRLPublishError):
        await env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=True,
            reason="superseded",
            actor="admin",
        )
    assert first.record_id in env.dns.records


async def test_cleanup_attempts_pq_even_when_classical_revocation_refused(
    real_pq_env, monkeypatch
):
    env = real_pq_env
    first = await _issue(env, signature_algorithm="dual")
    old_pq = x509.load_pem_x509_certificate(first.pq_cert_pem.encode()).serial_number
    original = env.ca.revoke_certificate
    attempted = []

    async def refuse_primary(serial, **kwargs):
        attempted.append(serial)
        if serial == first.serial_number:
            return {"success": False}
        return await original(serial, **kwargs)

    monkeypatch.setattr(env.ca, "revoke_certificate", refuse_primary)
    with pytest.raises(li.LocalCertIssuerError, match="Revocation failed"):
        await env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=True,
            reason="superseded",
            actor="admin",
        )
    assert attempted == [first.serial_number, old_pq]
    assert first.record_id in env.dns.records
    assert (await env.ca.get_certificate_by_serial(old_pq))["status"] == "revoked"


async def test_cleanup_retry_preserves_original_revocation_history(env, monkeypatch):
    from api.certificates import internal_ca

    first = await _issue(env)
    await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=False,
        reason="key_compromise",
        actor="admin",
    )
    original = await env.ca.get_certificate_by_serial(first.serial_number)
    later = dt.datetime.fromisoformat(original["revocation_date"]) + dt.timedelta(
        minutes=2
    )

    class LaterClock(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return later if tz is not None else later.replace(tzinfo=None)

    monkeypatch.setattr(internal_ca, "datetime", LaterClock)
    result = await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=True,
        reason="superseded",
        actor="admin",
    )
    assert result["dns_record_removed"] is True
    row = await env.ca.get_certificate_by_serial(first.serial_number)
    assert row["revocation_date"] == original["revocation_date"]
    assert row["revocation_reason"] == "key_compromise"
    events = [
        call.kwargs
        for call in env.audit.await_args_list
        if call.kwargs["event_type"] == "certificate_revoked"
    ]
    assert events[-1]["details"]["revocation_reason"] == "key_compromise"
    assert events[-1]["details"]["requested_revocation_reason"] == "superseded"


@pytest.mark.parametrize("algorithm", ["classical", "pq"])
async def test_renew_recovers_legacy_revoked_record_without_serial(
    real_pq_env, algorithm
):
    env = real_pq_env
    first = await _issue(env, signature_algorithm=algorithm)
    await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=False,
        reason="key_compromise",
        actor="admin",
    )
    env.dns.records[first.record_id].cert_serial = None
    renewed = await env.issuer.renew(
        record_id=first.record_id, revoke_old=True, actor="admin"
    )
    assert renewed.previous_serial == first.serial_number
    assert renewed.previous_serial_revocation == "confirmed"
    assert renewed.key_pem
    record = env.dns.records[first.record_id]
    assert record.status == "active" and record.cert_serial == renewed.serial_number


@pytest.mark.parametrize("remove", [False, True])
async def test_cleanup_recovers_missing_serial_without_eager_rewrite(env, remove):
    first = await _issue(env)
    await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=False,
        reason="key_compromise",
        actor="admin",
    )
    env.dns.records[first.record_id].cert_serial = None
    result = await env.issuer.revoke_and_cleanup(
        serial=first.serial_number,
        also_remove_dns_record=remove,
        reason="superseded",
        actor="admin",
    )
    assert result["success"] is True and result["serial_number"] == first.serial_number
    if remove:
        assert first.record_id not in env.dns.records
    else:
        assert env.dns.records[first.record_id].cert_serial == first.serial_number
        assert env.dns.records[first.record_id].status == "revoked"


@pytest.mark.parametrize("operation", ["renew", "cleanup"])
@pytest.mark.parametrize(
    "failure",
    ["active_ledger", "unknown_ledger", "wrong_name", "wrong_issuer", "forged_leaf"],
)
async def test_legacy_reference_requires_revoked_matching_ca_and_signature(
    env, monkeypatch, operation, failure
):
    first = await _issue(env)
    if failure != "active_ledger":
        await env.issuer.revoke_and_cleanup(
            serial=first.serial_number,
            also_remove_dns_record=False,
            reason="key_compromise",
            actor="admin",
        )
    record = env.dns.records[first.record_id]
    record.status = "revoked"
    record.cert_serial = None
    if failure == "forged_leaf":
        original = x509.load_pem_x509_certificate(record.cert_pem.encode())
        key = make_ec_key()
        forged = (
            x509.CertificateBuilder()
            .subject_name(original.subject)
            .issuer_name(original.issuer)
            .public_key(key.public_key())
            .serial_number(original.serial_number)
            .not_valid_before(original.not_valid_before_utc)
            .not_valid_after(original.not_valid_after_utc)
            .sign(key, hashes.SHA256())
        )
        record.cert_pem = forged.public_bytes(serialization.Encoding.PEM).decode()
    elif failure in ("unknown_ledger", "wrong_name", "wrong_issuer"):
        row = await env.ca.get_certificate_by_serial(first.serial_number)
        row = (
            None
            if failure == "unknown_ledger"
            else {
                **row,
                **(
                    {"common_name": "other.lan"}
                    if failure == "wrong_name"
                    else {"issuer": "pq_intermediate"}
                ),
            }
        )
        monkeypatch.setattr(
            env.ca, "get_certificate_by_serial", AsyncMock(return_value=row)
        )
    before = record.model_copy(deep=True)
    signer = AsyncMock(wraps=env.ca.generate_server_certificate)
    revoker = AsyncMock(wraps=env.ca.revoke_certificate)
    update = AsyncMock(wraps=env.dns.update_record)
    deletion = AsyncMock(wraps=env.dns.delete_record)
    monkeypatch.setattr(env.ca, "generate_server_certificate", signer)
    monkeypatch.setattr(env.ca, "revoke_certificate", revoker)
    monkeypatch.setattr(env.dns, "update_record", update)
    monkeypatch.setattr(env.dns, "delete_record", deletion)
    with pytest.raises(li.LocalCertIssuerError, match="did not confirm the recovered"):
        if operation == "renew":
            await env.issuer.renew(
                record_id=first.record_id, revoke_old=True, actor="admin"
            )
        else:
            await env.issuer.revoke_and_cleanup(
                serial=first.serial_number,
                also_remove_dns_record=True,
                reason="superseded",
                actor="admin",
            )
    signer.assert_not_awaited()
    revoker.assert_not_awaited()
    update.assert_not_awaited()
    deletion.assert_not_awaited()
    assert env.dns.records[first.record_id] == before


async def test_queued_renewals_of_same_serial_mint_only_one_replacement(
    env, monkeypatch
):
    import asyncio

    first = await _issue(env)
    signer = AsyncMock(wraps=env.ca.generate_server_certificate)
    monkeypatch.setattr(env.ca, "generate_server_certificate", signer)
    async with li._issue_lock:
        tasks = [
            asyncio.create_task(
                env.issuer.renew(
                    record_id=first.record_id,
                    expected_serial=first.serial_number,
                    revoke_old=True,
                    actor="admin",
                )
            )
            for _ in range(2)
        ]
        await asyncio.sleep(0)
        assert all(not task.done() for task in tasks)
    results = await asyncio.gather(*tasks, return_exceptions=True)
    successes = [r for r in results if isinstance(r, li.IssuedLocalCert)]
    failures = [r for r in results if isinstance(r, li.LocalCertNotFoundError)]
    assert len(successes) == 1 and len(failures) == 1
    signer.assert_awaited_once()
    assert env.dns.records[first.record_id].cert_serial == successes[0].serial_number
    assert successes[0].key_pem
    assert successes[0].previous_serial == first.serial_number


@pytest.mark.parametrize("lookup", ["stored", "actual"])
async def test_expected_serial_accepts_legacy_pq_alias(real_pq_env, lookup):
    env = real_pq_env
    first = await _issue(env, signature_algorithm="pq")
    record = env.dns.records[first.record_id]
    leaf = x509.load_pem_x509_certificate(record.cert_pem.encode())
    historical = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    record.cert_serial = historical
    expected = historical if lookup == "stored" else first.serial_number
    renewed = await env.issuer.renew(
        record_id=first.record_id,
        expected_serial=expected,
        revoke_old=True,
        actor="admin",
    )
    assert renewed.previous_serial == first.serial_number
    assert renewed.previous_serial_revocation == "confirmed"
    assert renewed.pq_key_pem or renewed.key_pem


async def test_custom_route_retains_registry_until_real_issuer_dns_retry(
    env, monkeypatch
):
    from unittest.mock import MagicMock

    from api.admin.routes import certificates as routes
    from api.core.exceptions import HTTPInternalError

    first = await _issue(env)
    registry = {"common_name": first.common_name, "cert_pem": first.cert_pem}
    load = AsyncMock(return_value=registry)
    database = MagicMock()
    database.delete_durable = AsyncMock(return_value=True)
    monkeypatch.setattr(routes, "_load_custom_cert_record", load)
    monkeypatch.setattr(routes, "db", database)
    monkeypatch.setattr(routes, "get_local_cert_issuer", lambda: env.issuer)
    monkeypatch.setattr(routes, "get_local_dns_manager", lambda: env.dns)
    monkeypatch.setattr(routes, "get_internal_ca_manager", lambda: env.ca)
    monkeypatch.setattr(routes, "_enforce_local_cert_rate_limit", AsyncMock())
    user = SimpleNamespace(username="admin")
    kwargs = {
        "serial_number": first.serial_number,
        "also_remove_dns_record": True,
        "reason": "superseded",
        "confirm_ca_compromise": False,
        "current_user": user,
    }
    env.dns.reload_ok = False
    with pytest.raises(HTTPInternalError):
        await routes.revoke_custom_certificate(**kwargs)
    database.delete_durable.assert_not_awaited()
    assert env.dns.records[first.record_id].status == "revoked"
    row = await env.ca.get_certificate_by_serial(first.serial_number)
    assert row["status"] == "revoked"
    env.dns.reload_ok = True
    result = await routes.revoke_custom_certificate(**kwargs)
    assert result["data"]["dns_record_removed"] is True
    assert first.record_id not in env.dns.records
    database.delete_durable.assert_awaited_once_with(
        f"cert:custom:{first.serial_number}"
    )


@pytest.fixture
async def custom_pq_routes(real_pq_env, monkeypatch):
    from api.admin.routes import certificates as routes
    from api.certificates import issuer

    env = real_pq_env
    from api.core.config import get_config

    monkeypatch.setattr(
        get_config().security,
        "INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES",
        ["lan", "example.com"],
    )
    await env.ca._create_intermediate_ca()
    await env.ca._create_pq_intermediate_ca()

    class RegistryDb(FakeDb):
        async def set_durable(self, key, value, expire=None):
            if await self.set(key, value, expire=expire) is not True:
                return False
            return await self.get(key) == value

        async def delete_durable(self, key):
            await self.delete(key)
            return key not in self.store

    registry = RegistryDb()
    monkeypatch.setattr(routes, "db", registry)
    monkeypatch.setattr(routes, "get_local_cert_issuer", lambda: env.issuer)
    monkeypatch.setattr(routes, "get_internal_ca_manager", lambda: env.ca)
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager", lambda: env.ca
    )
    monkeypatch.setattr(routes, "get_local_dns_manager", lambda: env.dns)
    monkeypatch.setattr(routes, "_enforce_local_cert_rate_limit", AsyncMock())
    monkeypatch.setattr(issuer, "pq_supported", lambda: True)
    return SimpleNamespace(
        routes=routes,
        env=env,
        registry=registry,
        user=SimpleNamespace(username="admin"),
    )


@pytest.mark.parametrize("algorithm", ["pq", "dual"])
async def test_custom_issue_uses_leaf_serial_and_dns_algorithm(
    custom_pq_routes, algorithm
):
    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    result = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm=algorithm,
            register_dns=True,
            register_dns_ip="192.168.1.50",
            classical_key_algo="ec-p256" if algorithm == "dual" else None,
        ),
        current_user=ctx.user,
    )
    leaf = x509.load_pem_x509_certificate(result.cert_pem.encode())
    assert int(result.serial_number) == leaf.serial_number
    row = await ctx.env.ca.get_certificate_by_serial(leaf.serial_number)
    assert row["status"] == "active"
    assert f"cert:custom:{leaf.serial_number}" in ctx.registry.store
    record = await ctx.env.dns.get_by_domain("app.example.com")
    assert record.signature_algorithm == algorithm
    assert record.cert_serial == leaf.serial_number
    await ctx.routes.revoke_custom_certificate(
        serial_number=leaf.serial_number,
        also_remove_dns_record=True,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ctx.user,
    )
    assert await ctx.env.dns.get_by_domain("app.example.com") is None
    assert f"cert:custom:{leaf.serial_number}" not in ctx.registry.store
    assert (await ctx.env.ca.get_certificate_by_serial(leaf.serial_number))[
        "status"
    ] == "revoked"
    pq_serial = (
        x509.load_pem_x509_certificate(result.pq_cert_pem.encode()).serial_number
        if result.pq_cert_pem
        else leaf.serial_number
    )
    pq_crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert pq_crl.get_revoked_certificate_by_serial_number(pq_serial) is not None


async def test_custom_pq_csr_uses_signed_leaf_serial(custom_pq_routes):
    from io import BytesIO

    from starlette.datastructures import UploadFile

    ctx = custom_pq_routes
    key = make_ec_key()
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.com")])
        )
        .sign(key, hashes.SHA256())
    )
    result = await ctx.routes.sign_custom_csr(
        csr_file=UploadFile(
            BytesIO(csr.public_bytes(serialization.Encoding.PEM)), filename="app.csr"
        ),
        validity_days=30,
        signature_algorithm="pq",
        current_user=ctx.user,
    )
    leaf = x509.load_pem_x509_certificate(result.cert_pem.encode())
    assert int(result.serial_number) == leaf.serial_number
    assert f"cert:custom:{leaf.serial_number}" in ctx.registry.store
    assert (await ctx.env.ca.get_certificate_by_serial(leaf.serial_number))[
        "status"
    ] == "active"

    await ctx.routes.revoke_custom_certificate(
        serial_number=leaf.serial_number,
        also_remove_dns_record=True,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ctx.user,
    )
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None
    assert f"cert:custom:{leaf.serial_number}" not in ctx.registry.store


async def test_custom_pq_registry_false_ack_revokes_actual_leaf(custom_pq_routes):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    ctx.registry.set = AsyncMock(return_value=False)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(domain="app.example.com", signature_algorithm="pq"),
            current_user=ctx.user,
        )
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == 1 and leaves[0][1]["status"] == "revoked"
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(leaves[0][0]) is not None


@pytest.mark.parametrize("primary_fails", [False, True])
async def test_custom_dual_registry_failure_attempts_both_withdrawals(
    custom_pq_routes, monkeypatch, primary_fails
):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    ctx.registry.set = AsyncMock(return_value=False)
    original = ctx.env.ca.revoke_certificate

    async def revoke(serial, **kwargs):
        row = await ctx.env.ca.get_certificate_by_serial(serial)
        if primary_fails and row.get("issuer", "intermediate") == "intermediate":
            return {"success": False}
        return await original(serial, **kwargs)

    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoke)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(
                domain="app.example.com",
                signature_algorithm="dual",
                classical_key_algo="ec-p256",
            ),
            current_user=ctx.user,
        )
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = {
        row["issuer"]: (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    }
    assert len(leaves) == 2
    assert leaves["pq_intermediate"][1]["status"] == "revoked"
    assert leaves["intermediate"][1]["status"] == (
        "active" if primary_fails else "revoked"
    )
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert (
        crl.get_revoked_certificate_by_serial_number(leaves["pq_intermediate"][0])
        is not None
    )
    events = [
        call.kwargs
        for call in ctx.env.audit.await_args_list
        if call.kwargs.get("event_type") == "custom_cert_registry_write_failed"
    ]
    assert len(events) == 1
    assert events[0]["details"]["rolled_back"] is (not primary_fails)
    assert events[0]["details"]["pq_serial_number"] == str(leaves["pq_intermediate"][0])


@pytest.mark.parametrize("failure", ["refused", "exception", "cancelled"])
async def test_custom_partial_dual_mint_withdraws_classical_before_exit(
    custom_pq_routes, monkeypatch, failure
):
    import asyncio

    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPValidationError

    ctx = custom_pq_routes
    if failure == "refused":
        pq = AsyncMock(return_value={"success": False, "errors": ["PQ refused"]})
        expected = HTTPValidationError
    else:
        error = (
            OSError("PQ failed") if failure == "exception" else asyncio.CancelledError()
        )
        pq = AsyncMock(side_effect=error)
        expected = type(error)
    monkeypatch.setattr(ctx.env.ca, "issue_pq_leaf_for_domain", pq)
    with pytest.raises(expected):
        await ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(
                domain="app.example.com",
                signature_algorithm="dual",
                classical_key_algo="ec-p256",
            ),
            current_user=ctx.user,
        )
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == 1 and leaves[0][1]["status"] == "revoked"
    crl = x509.load_der_x509_crl(
        (ctx.env.ca.ca_dir / "intermediate_ca.crl").read_bytes()
    )
    assert crl.get_revoked_certificate_by_serial_number(leaves[0][0]) is not None
    assert not ctx.registry.store


async def test_partial_dispatch_owns_rollback_through_repeated_cancellation(
    custom_pq_routes, monkeypatch
):
    import asyncio

    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    pq_started, rollback_started, release = (
        asyncio.Event(),
        asyncio.Event(),
        asyncio.Event(),
    )
    original = ctx.env.ca.revoke_certificate

    async def pq(**kwargs):
        pq_started.set()
        await asyncio.Event().wait()

    async def revoke(*args, **kwargs):
        rollback_started.set()
        await release.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(ctx.env.ca, "issue_pq_leaf_for_domain", pq)
    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoke)
    task = asyncio.create_task(
        ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(
                domain="app.example.com",
                signature_algorithm="dual",
                classical_key_algo="ec-p256",
            ),
            current_user=ctx.user,
        )
    )
    try:
        await asyncio.wait_for(pq_started.wait(), 30)
        task.cancel()
        await asyncio.wait_for(rollback_started.wait(), 30)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 30)
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == 1 and leaves[0][1]["status"] == "revoked"
    crl = x509.load_der_x509_crl(
        (ctx.env.ca.ca_dir / "intermediate_ca.crl").read_bytes()
    )
    assert crl.get_revoked_certificate_by_serial_number(leaves[0][0]) is not None


@pytest.mark.parametrize(
    "algorithm,recancel",
    [("classical", False), ("pq", False), ("dual", False), ("dual", True)],
)
async def test_custom_registry_cancel_drains_all_known_legs(
    custom_pq_routes, monkeypatch, algorithm, recancel
):
    import asyncio

    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    writing, withdrawing, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original = ctx.env.ca.revoke_certificate

    async def store(*args, **kwargs):
        writing.set()
        await asyncio.Event().wait()

    async def revoke(*args, **kwargs):
        withdrawing.set()
        if recancel:
            await release.wait()
        return await original(*args, **kwargs)

    monkeypatch.setattr(ctx.registry, "set", store)
    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoke)
    task = asyncio.create_task(
        ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(
                domain="app.example.com",
                signature_algorithm=algorithm,
                classical_key_algo=None if algorithm == "pq" else "ec-p256",
            ),
            current_user=ctx.user,
        )
    )
    try:
        await asyncio.wait_for(writing.wait(), 30)
        task.cancel()
        if recancel:
            await asyncio.wait_for(withdrawing.wait(), 30)
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 30)
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == (2 if algorithm == "dual" else 1)
    assert all(row["status"] == "revoked" for _, row in leaves)
    for serial, row in leaves:
        crl = (
            x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
            if row["issuer"] == "pq_intermediate"
            else x509.load_der_x509_crl(
                (ctx.env.ca.ca_dir / "intermediate_ca.crl").read_bytes()
            )
        )
        assert crl.get_revoked_certificate_by_serial_number(serial) is not None


@pytest.mark.parametrize(
    "algorithm,cancel_audit",
    [
        ("classical", False),
        ("pq", False),
        ("dual", False),
        ("csr", False),
        ("dual", True),
    ],
)
async def test_custom_committed_audit_failure_preserves_result(
    custom_pq_routes, algorithm, cancel_audit
):
    import asyncio
    from io import BytesIO

    from starlette.datastructures import UploadFile

    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    event = "custom_csr_signed" if algorithm == "csr" else "custom_domain_cert_issued"

    async def audit(**kwargs):
        if kwargs.get("event_type") == event:
            if cancel_audit:
                raise asyncio.CancelledError()
            raise OSError("audit unavailable")
        return "event"

    ctx.env.audit.side_effect = audit
    if algorithm == "csr":
        key = make_ec_key()
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.com")])
            )
            .sign(key, hashes.SHA256())
        )
        request = ctx.routes.sign_custom_csr(
            csr_file=UploadFile(
                BytesIO(csr.public_bytes(serialization.Encoding.PEM)),
                filename="app.csr",
            ),
            validity_days=30,
            signature_algorithm="pq",
            current_user=ctx.user,
        )
    else:
        request = ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(
                domain="app.example.com",
                signature_algorithm=algorithm,
                classical_key_algo=None if algorithm == "pq" else "ec-p256",
            ),
            current_user=ctx.user,
        )
    if cancel_audit:
        with pytest.raises(asyncio.CancelledError):
            await request
    else:
        result = await request
        assert result.cert_pem and result.serial_number
        if algorithm != "csr":
            assert result.key_pem
        if algorithm == "dual":
            assert result.pq_key_pem
        assert f"cert:custom:{result.serial_number}" in ctx.registry.store
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == (2 if algorithm == "dual" else 1)
    assert all(row["status"] == "active" for _, row in leaves)
    assert ctx.registry.store


@pytest.mark.parametrize("algorithm", ["classical", "pq", "dual"])
@pytest.mark.parametrize("failure", ["add_error", "reload_error"])
async def test_optional_custom_dns_failure_preserves_key_and_registry(
    custom_pq_routes, monkeypatch, algorithm, failure
):
    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    method = "add_record" if failure == "add_error" else "reload"
    monkeypatch.setattr(
        ctx.env.dns, method, AsyncMock(side_effect=OSError("DNS unavailable"))
    )
    revoker = AsyncMock(wraps=ctx.env.ca.revoke_certificate)
    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoker)
    result = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm=algorithm,
            register_dns=True,
            register_dns_ip="192.168.1.50",
            classical_key_algo=None if algorithm == "pq" else "ec-p256",
        ),
        current_user=ctx.user,
    )
    assert result.key_pem and result.cert_pem and result.dns_warning
    assert result.dns_record_registered is False
    if algorithm == "dual":
        assert result.pq_key_pem
    assert f"cert:custom:{result.serial_number}" in ctx.registry.store
    assert (await ctx.env.ca.get_certificate_by_serial(int(result.serial_number)))[
        "status"
    ] == "active"
    revoker.assert_not_awaited()
    if failure == "reload_error":
        record = await ctx.env.dns.get_by_domain("app.example.com")
        assert (
            record.cert_serial == int(result.serial_number)
            and record.status == "active"
        )


@pytest.mark.parametrize(
    "paired,collision,crl_failure",
    [
        (False, False, False),
        (True, False, False),
        (False, True, False),
        (True, False, True),
    ],
)
async def test_legacy_custom_pq_reference_revokes_only_signed_leaf(
    custom_pq_routes, monkeypatch, paired, collision, crl_failure
):
    import json

    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="pq",
            register_dns=paired,
            register_dns_ip="192.168.1.50" if paired else None,
        ),
        current_user=ctx.user,
    )
    actual = int(issued.serial_number)
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
    alias = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    registry = ctx.registry.store.pop(f"cert:custom:{actual}")
    registry["serial_number"] = str(alias)
    ctx.registry.store[f"cert:custom:{alias}"] = json.dumps(registry).encode()
    if paired:
        record = await ctx.env.dns.get_by_domain("app.example.com")
        record.cert_serial = alias
        record.signature_algorithm = "classical"
    if collision:
        with monkeypatch.context() as patcher:
            patcher.setattr(x509, "random_serial_number", lambda: alias)
            other = await ctx.env.ca.generate_server_certificate(
                common_name="other.example.com",
                include_default_sans=False,
                classical_key_algo="ec-p256",
            )
        assert other["success"] and int(other["serial_number"]) == alias
    if crl_failure:
        from api.core.exceptions import HTTPInternalError

        generate = ctx.env.ca.generate_all_crls
        monkeypatch.setattr(
            ctx.env.ca, "generate_all_crls", AsyncMock(return_value={"success": False})
        )
        with pytest.raises(HTTPInternalError):
            await ctx.routes.revoke_custom_certificate(
                serial_number=alias,
                also_remove_dns_record=True,
                reason="superseded",
                confirm_ca_compromise=False,
                current_user=ctx.user,
            )
        assert f"cert:custom:{alias}" in ctx.registry.store
        assert (await ctx.env.dns.get_by_domain("app.example.com")).cert_serial == alias
        monkeypatch.setattr(ctx.env.ca, "generate_all_crls", generate)
    result = await ctx.routes.revoke_custom_certificate(
        serial_number=alias,
        also_remove_dns_record=True,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ctx.user,
    )
    assert result["data"]["dns_record_removed"] is paired
    assert (await ctx.env.ca.get_certificate_by_serial(actual))["status"] == "revoked"
    assert f"cert:custom:{alias}" not in ctx.registry.store
    assert await ctx.env.dns.get_by_domain("app.example.com") is None
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(actual) is not None
    if collision:
        assert (await ctx.env.ca.get_certificate_by_serial(alias))["status"] == "active"


@pytest.mark.parametrize(
    "failure",
    ["bad_alias", "wrong_name", "unknown_ledger", "forged_leaf", "malformed_pem"],
)
async def test_legacy_custom_pq_reference_refuses_unconfirmed_identity(
    custom_pq_routes, monkeypatch, failure
):
    import json

    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(domain="app.example.com", signature_algorithm="pq"),
        current_user=ctx.user,
    )
    actual = int(issued.serial_number)
    registry = ctx.registry.store.pop(f"cert:custom:{actual}")
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
    if failure == "forged_leaf":
        key = make_ec_key()
        leaf = (
            x509.CertificateBuilder()
            .subject_name(leaf.subject)
            .issuer_name(leaf.issuer)
            .public_key(key.public_key())
            .serial_number(actual)
            .not_valid_before(leaf.not_valid_before_utc)
            .not_valid_after(leaf.not_valid_after_utc)
            .sign(key, hashes.SHA256())
        )
        registry["cert_pem"] = leaf.public_bytes(serialization.Encoding.PEM).decode()
    alias = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    if failure == "bad_alias":
        alias += 1
    elif failure == "wrong_name":
        registry["common_name"] = "other.example.com"
    get = ctx.env.ca.get_certificate_by_serial
    if failure == "unknown_ledger":
        monkeypatch.setattr(
            ctx.env.ca, "get_certificate_by_serial", AsyncMock(return_value=None)
        )
    if failure == "malformed_pem":
        registry["cert_pem"] = "malformed certificate"
    ctx.registry.store[f"cert:custom:{alias}"] = json.dumps(registry).encode()
    revoker = AsyncMock(wraps=ctx.env.ca.revoke_certificate)
    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoker)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.revoke_custom_certificate(
            serial_number=alias,
            also_remove_dns_record=True,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ctx.user,
        )
    revoker.assert_not_awaited()
    assert (await get(actual))["status"] == "active"
    assert f"cert:custom:{alias}" in ctx.registry.store


async def test_legacy_custom_pq_keeps_changed_dns_metadata(
    custom_pq_routes, monkeypatch
):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="pq",
            register_dns=True,
            register_dns_ip="192.168.1.50",
        ),
        current_user=ctx.user,
    )
    actual = int(issued.serial_number)
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
    alias = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    registry = ctx.registry.store.pop(f"cert:custom:{actual}")
    ctx.registry.store[f"cert:custom:{alias}"] = registry
    record = await ctx.env.dns.get_by_domain("app.example.com")
    record.cert_serial, record.signature_algorithm, record.cert_pem = (
        alias,
        "classical",
        "changed PEM",
    )
    before = record.model_copy(deep=True)
    update, delete = AsyncMock(wraps=ctx.env.dns.update_record), AsyncMock(
        wraps=ctx.env.dns.delete_record
    )
    monkeypatch.setattr(ctx.env.dns, "update_record", update)
    monkeypatch.setattr(ctx.env.dns, "delete_record", delete)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.revoke_custom_certificate(
            serial_number=alias,
            also_remove_dns_record=True,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ctx.user,
        )
    update.assert_not_awaited()
    delete.assert_not_awaited()
    assert record == before and f"cert:custom:{alias}" in ctx.registry.store
    assert (await ctx.env.ca.get_certificate_by_serial(actual))["status"] == "revoked"


async def test_legacy_custom_pq_csr_alias_reaches_actual_ca_serial(custom_pq_routes):
    import json
    from io import BytesIO

    from starlette.datastructures import UploadFile

    ctx = custom_pq_routes
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.com")])
        )
        .sign(make_ec_key(), hashes.SHA256())
    )
    issued = await ctx.routes.sign_custom_csr(
        csr_file=UploadFile(
            BytesIO(csr.public_bytes(serialization.Encoding.PEM)), filename="app.csr"
        ),
        validity_days=30,
        signature_algorithm="pq",
        current_user=ctx.user,
    )
    actual = int(issued.serial_number)
    leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
    alias = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    registry = ctx.registry.store.pop(f"cert:custom:{actual}")
    registry["serial_number"] = str(alias)
    ctx.registry.store[f"cert:custom:{alias}"] = json.dumps(registry).encode()
    await ctx.routes.revoke_custom_certificate(
        serial_number=alias,
        also_remove_dns_record=True,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ctx.user,
    )
    assert (await ctx.env.ca.get_certificate_by_serial(actual))["status"] == "revoked"
    assert f"cert:custom:{alias}" not in ctx.registry.store
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(actual) is not None


@pytest.mark.parametrize("mode", ["ordinary", "pq_crl_retry", "missing_primary"])
async def test_legacy_custom_dual_tag_withdraws_both_signed_legs(
    custom_pq_routes, monkeypatch, mode
):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
            register_dns=True,
            register_dns_ip="192.168.1.50",
        ),
        current_user=ctx.user,
    )
    primary = int(issued.serial_number)
    secondary = x509.load_pem_x509_certificate(
        issued.pq_cert_pem.encode()
    ).serial_number
    record = await ctx.env.dns.get_by_domain("app.example.com")
    record.signature_algorithm = "classical"
    if mode == "missing_primary":
        await ctx.env.ca.revoke_certificate(primary, reason="superseded", actor="admin")
        record.status, record.cert_serial = "revoked", None
    generate = ctx.env.ca.generate_pq_crl
    if mode == "pq_crl_retry":
        calls = 0

        async def crl():
            nonlocal calls
            calls += 1
            return await generate() if calls == 1 else False

        monkeypatch.setattr(ctx.env.ca, "generate_pq_crl", crl)
        with pytest.raises(HTTPInternalError):
            await ctx.routes.revoke_custom_certificate(
                serial_number=primary,
                also_remove_dns_record=True,
                reason="superseded",
                confirm_ca_compromise=False,
                current_user=ctx.user,
            )
        assert f"cert:custom:{primary}" in ctx.registry.store
        assert await ctx.env.dns.get_by_domain("app.example.com") is not None
        monkeypatch.setattr(ctx.env.ca, "generate_pq_crl", generate)
    await ctx.routes.revoke_custom_certificate(
        serial_number=primary,
        also_remove_dns_record=True,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ctx.user,
    )
    assert (await ctx.env.ca.get_certificate_by_serial(primary))["status"] == "revoked"
    assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
        "status"
    ] == "revoked"
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(secondary) is not None
    assert (
        not ctx.env.dns.records and f"cert:custom:{primary}" not in ctx.registry.store
    )


@pytest.mark.parametrize(
    "failure", ["foreign_pq", "forged_pq", "missing_pq", "wrong_primary"]
)
async def test_custom_dual_cleanup_rejects_changed_pair(
    custom_pq_routes, monkeypatch, failure
):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
            register_dns=True,
            register_dns_ip="192.168.1.50",
        ),
        current_user=ctx.user,
    )
    primary = int(issued.serial_number)
    secondary = x509.load_pem_x509_certificate(
        issued.pq_cert_pem.encode()
    ).serial_number
    record = await ctx.env.dns.get_by_domain("app.example.com")
    record.signature_algorithm = "classical"
    foreign_serial = None
    if failure == "foreign_pq":
        foreign = await ctx.env.ca.issue_pq_leaf_for_domain(
            common_name="other.example.com", validity_days=30
        )
        record.pq_cert_pem = foreign["certificate"]
        foreign_serial = x509.load_pem_x509_certificate(
            record.pq_cert_pem.encode()
        ).serial_number
    elif failure == "forged_pq":
        leaf = x509.load_pem_x509_certificate(record.pq_cert_pem.encode())
        key = make_ec_key()
        forged = (
            x509.CertificateBuilder()
            .subject_name(leaf.subject)
            .issuer_name(leaf.issuer)
            .public_key(key.public_key())
            .serial_number(secondary)
            .not_valid_before(leaf.not_valid_before_utc)
            .not_valid_after(leaf.not_valid_after_utc)
            .sign(key, hashes.SHA256())
        )
        record.pq_cert_pem = forged.public_bytes(serialization.Encoding.PEM).decode()
    elif failure == "missing_pq":
        record.signature_algorithm, record.pq_cert_pem = "dual", None
    else:
        foreign = await ctx.env.ca.generate_server_certificate(
            common_name="app.example.com",
            include_default_sans=False,
            classical_key_algo="ec-p256",
        )
        record.cert_pem, foreign_serial = foreign["certificate"], int(
            foreign["serial_number"]
        )
    before = record.model_copy(deep=True)
    update, delete = AsyncMock(wraps=ctx.env.dns.update_record), AsyncMock(
        wraps=ctx.env.dns.delete_record
    )
    monkeypatch.setattr(ctx.env.dns, "update_record", update)
    monkeypatch.setattr(ctx.env.dns, "delete_record", delete)
    if failure == "foreign_pq":
        with pytest.raises(li.LocalCertIssuerError):
            await ctx.env.issuer.revoke_and_cleanup(
                serial=primary,
                also_remove_dns_record=True,
                reason="superseded",
                actor="admin",
            )
        assert (await ctx.env.ca.get_certificate_by_serial(primary))[
            "status"
        ] == "active"
    else:
        with pytest.raises(HTTPInternalError):
            await ctx.routes.revoke_custom_certificate(
                serial_number=primary,
                also_remove_dns_record=True,
                reason="superseded",
                confirm_ca_compromise=False,
                current_user=ctx.user,
            )
        assert (await ctx.env.ca.get_certificate_by_serial(primary))[
            "status"
        ] == "revoked"
    update.assert_not_awaited()
    delete.assert_not_awaited()
    assert record == before and f"cert:custom:{primary}" in ctx.registry.store
    expected_secondary = "active" if failure == "foreign_pq" else "revoked"
    assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
        "status"
    ] == expected_secondary
    if foreign_serial is not None:
        assert (await ctx.env.ca.get_certificate_by_serial(foreign_serial))[
            "status"
        ] == "active"


@pytest.mark.parametrize(
    "algorithm,legacy,retry",
    [
        ("classical", False, False),
        ("pq", True, False),
        ("dual", True, False),
        ("pq", True, True),
    ],
)
async def test_custom_revoke_keeps_dns_but_withdraws_all_known_legs(
    custom_pq_routes, algorithm, legacy, retry
):
    import json

    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm=algorithm,
            classical_key_algo=None if algorithm == "pq" else "ec-p256",
            register_dns=True,
            register_dns_ip="192.168.1.50",
        ),
        current_user=ctx.user,
    )
    actual, reference = int(issued.serial_number), int(issued.serial_number)
    record = await ctx.env.dns.get_by_domain("app.example.com")
    if legacy:
        record.signature_algorithm = "classical"
        if algorithm == "pq":
            leaf = x509.load_pem_x509_certificate(issued.cert_pem.encode())
            reference = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
            raw = ctx.registry.store.pop(f"cert:custom:{actual}")
            raw["serial_number"] = str(reference)
            ctx.registry.store[f"cert:custom:{reference}"] = json.dumps(raw).encode()
            record.cert_serial = reference
    kwargs = {
        "serial_number": reference,
        "also_remove_dns_record": False,
        "reason": "superseded",
        "confirm_ca_compromise": False,
        "current_user": ctx.user,
    }
    if retry:
        ctx.env.dns.reload_ok = False
        with pytest.raises(HTTPInternalError):
            await ctx.routes.revoke_custom_certificate(**kwargs)
        assert f"cert:custom:{reference}" in ctx.registry.store
        ctx.env.dns.reload_ok = True
    result = await ctx.routes.revoke_custom_certificate(**kwargs)
    assert result["data"]["dns_record_removed"] is False
    assert (await ctx.env.ca.get_certificate_by_serial(actual))["status"] == "revoked"
    if algorithm == "dual":
        secondary = x509.load_pem_x509_certificate(
            issued.pq_cert_pem.encode()
        ).serial_number
        assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
            "status"
        ] == "revoked"
    retained = await ctx.env.dns.get_by_domain("app.example.com")
    assert retained.status == "revoked" and retained.cert_serial == actual
    assert retained.signature_algorithm == algorithm
    assert retained.retain_dns_on_revocation is True
    assert f"cert:custom:{reference}" not in ctx.registry.store
    if algorithm == "classical":
        await _assert_retained_custom_dns_can_be_removed(ctx, actual)
    elif algorithm == "dual":
        renewed = await ctx.env.issuer.renew(
            record_id=retained.record_id, revoke_old=False, actor="admin"
        )
        active = await ctx.env.dns.get_by_domain("app.example.com")
        assert renewed.key_pem and renewed.pq_key_pem
        assert active.status == "active" and active.retain_dns_on_revocation is False


async def _assert_retained_custom_dns_can_be_removed(ctx, actual):
    async def reload():
        persisted = await ctx.env.dns.get_by_domain("app.example.com")
        assert persisted.status == "revoked"
        assert persisted.retain_dns_on_revocation is False
        return True

    ctx.env.dns.reload = reload
    result = await ctx.env.issuer.revoke_and_cleanup(
        serial=actual,
        also_remove_dns_record=True,
        reason="superseded",
        actor="admin",
    )
    assert result["dns_record_removed"] is True
    assert await ctx.env.dns.get_by_domain("app.example.com") is None


@pytest.mark.parametrize(
    "mode", ["ordinary", "primary_refused", "secondary_refused", "crl_retry"]
)
async def test_unpaired_custom_dual_registry_drives_both_revocations(
    custom_pq_routes, monkeypatch, mode
):
    import json

    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
        ),
        current_user=ctx.user,
    )
    primary = int(issued.serial_number)
    secondary = x509.load_pem_x509_certificate(
        issued.pq_cert_pem.encode()
    ).serial_number
    saved = ctx.registry.store[f"cert:custom:{primary}"]
    original, generate = ctx.env.ca.revoke_certificate, ctx.env.ca.generate_all_crls
    if mode.endswith("refused"):
        refused = primary if mode == "primary_refused" else secondary

        async def revoke(serial_number, **kwargs):
            return (
                {"success": False}
                if serial_number == refused
                else await original(serial_number, **kwargs)
            )

        monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoke)
    elif mode == "crl_retry":
        monkeypatch.setattr(
            ctx.env.ca, "generate_all_crls", AsyncMock(return_value={"success": False})
        )
    if mode != "ordinary":
        with pytest.raises(HTTPInternalError):
            await ctx.routes.revoke_custom_certificate(
                serial_number=primary,
                also_remove_dns_record=False,
                reason="superseded",
                confirm_ca_compromise=False,
                current_user=ctx.user,
            )
        assert f"cert:custom:{primary}" in ctx.registry.store
        if mode.endswith("refused"):
            other = secondary if refused == primary else primary
            assert (await ctx.env.ca.get_certificate_by_serial(other))[
                "status"
            ] == "revoked"
        else:
            assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
                "status"
            ] == "revoked"
        monkeypatch.setattr(ctx.env.ca, "revoke_certificate", original)
        monkeypatch.setattr(ctx.env.ca, "generate_all_crls", generate)
    await ctx.routes.revoke_custom_certificate(
        serial_number=primary,
        also_remove_dns_record=False,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ctx.user,
    )
    assert (await ctx.env.ca.get_certificate_by_serial(primary))["status"] == "revoked"
    assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
        "status"
    ] == "revoked"
    assert (
        saved["pq_cert_pem"] == issued.pq_cert_pem
        and saved["signature_algorithm"] == "dual"
    )
    assert all(
        "PRIVATE KEY" not in value for value in saved.values() if isinstance(value, str)
    )
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(secondary) is not None
    assert (
        f"cert:custom:{primary}" not in ctx.registry.store and not ctx.env.dns.records
    )


@pytest.mark.parametrize("failure", ["missing", "foreign", "forged", "same_serial"])
async def test_unpaired_dual_receipt_rejects_corrupt_secondary_before_ca(
    custom_pq_routes, monkeypatch, failure
):
    import json

    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
        ),
        current_user=ctx.user,
    )
    primary = int(issued.serial_number)
    secondary = x509.load_pem_x509_certificate(
        issued.pq_cert_pem.encode()
    ).serial_number
    record = ctx.registry.store[f"cert:custom:{primary}"]
    foreign_serial = None
    if failure == "missing":
        record.pop("pq_cert_pem")
    elif failure == "foreign":
        other = await ctx.env.ca.issue_pq_leaf_for_domain(
            common_name="other.example.com", validity_days=30
        )
        record["pq_cert_pem"] = other["certificate"]
        foreign_serial = x509.load_pem_x509_certificate(
            other["certificate"].encode()
        ).serial_number
    elif failure == "same_serial":
        record["pq_cert_pem"] = issued.cert_pem
    else:
        leaf = x509.load_pem_x509_certificate(issued.pq_cert_pem.encode())
        key = make_ec_key()
        fake = (
            x509.CertificateBuilder()
            .subject_name(leaf.subject)
            .issuer_name(leaf.issuer)
            .public_key(key.public_key())
            .serial_number(secondary)
            .not_valid_before(leaf.not_valid_before_utc)
            .not_valid_after(leaf.not_valid_after_utc)
            .sign(key, hashes.SHA256())
        )
        record["pq_cert_pem"] = fake.public_bytes(serialization.Encoding.PEM).decode()
    ctx.registry.store[f"cert:custom:{primary}"] = json.dumps(record).encode()
    revoker = AsyncMock(wraps=ctx.env.ca.revoke_certificate)
    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoker)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.revoke_custom_certificate(
            serial_number=primary,
            also_remove_dns_record=False,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ctx.user,
        )
    revoker.assert_not_awaited()
    assert f"cert:custom:{primary}" in ctx.registry.store
    for target in [
        primary,
        secondary,
        *([foreign_serial] if foreign_serial is not None else []),
    ]:
        assert (await ctx.env.ca.get_certificate_by_serial(target))[
            "status"
        ] == "active"


async def test_receipt_secondary_binding_prevents_withdrawing_changed_dns_pair(
    custom_pq_routes,
):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
            register_dns=True,
            register_dns_ip="192.168.1.50",
        ),
        current_user=ctx.user,
    )
    primary = int(issued.serial_number)
    secondary = x509.load_pem_x509_certificate(
        issued.pq_cert_pem.encode()
    ).serial_number
    other = await ctx.env.ca.issue_pq_leaf_for_domain(
        common_name="app.example.com", validity_days=30
    )
    other_serial = x509.load_pem_x509_certificate(
        other["certificate"].encode()
    ).serial_number
    record = await ctx.env.dns.get_by_domain("app.example.com")
    record.pq_cert_pem = other["certificate"]
    before = record.model_copy(deep=True)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.revoke_custom_certificate(
            serial_number=primary,
            also_remove_dns_record=True,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ctx.user,
        )
    assert (await ctx.env.ca.get_certificate_by_serial(other_serial))[
        "status"
    ] == "active"
    assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
        "status"
    ] == "revoked"
    assert record == before and f"cert:custom:{primary}" in ctx.registry.store


async def test_unpaired_dual_revocation_drains_ca_worker_on_parent_cancel(
    custom_pq_routes, monkeypatch
):
    import asyncio

    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
        ),
        current_user=ctx.user,
    )
    primary = int(issued.serial_number)
    secondary = x509.load_pem_x509_certificate(
        issued.pq_cert_pem.encode()
    ).serial_number
    started, release = asyncio.Event(), asyncio.Event()
    original = ctx.env.ca.revoke_certificate

    async def revoke(serial_number, **kwargs):
        if serial_number == primary:
            started.set()
            await release.wait()
        return await original(serial_number, **kwargs)

    monkeypatch.setattr(ctx.env.ca, "revoke_certificate", revoke)
    task = asyncio.create_task(
        ctx.routes.revoke_custom_certificate(
            serial_number=primary,
            also_remove_dns_record=False,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ctx.user,
        )
    )
    try:
        await asyncio.wait_for(started.wait(), 30)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 30)
    assert (await ctx.env.ca.get_certificate_by_serial(primary))["status"] == "revoked"
    assert (await ctx.env.ca.get_certificate_by_serial(secondary))[
        "status"
    ] == "revoked"
    assert f"cert:custom:{primary}" in ctx.registry.store
    crl = x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(secondary) is not None


@pytest.mark.parametrize("algorithm", ["pq", "dual"])
async def test_custom_unconfirmed_durable_registry_withdraws_all_known_leaves(
    custom_pq_routes, algorithm
):
    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.exceptions import HTTPInternalError

    ctx = custom_pq_routes
    ctx.registry.set_durable = AsyncMock(return_value=False)
    with pytest.raises(HTTPInternalError):
        await ctx.routes.issue_custom_certificate(
            IssueCustomCertRequest(
                domain="app.example.com",
                signature_algorithm=algorithm,
                classical_key_algo="ec-p256",
            ),
            current_user=ctx.user,
        )
    ctx.registry.set_durable.assert_awaited_once()
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        (int(serial), row)
        for serial, row in rows.items()
        if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == (2 if algorithm == "dual" else 1)
    for serial, row in leaves:
        assert row["status"] == "revoked"
        crl = (
            x509.load_pem_x509_crl(ctx.env.ca.pq_intermediate_crl.read_bytes())
            if row["issuer"] == "pq_intermediate"
            else x509.load_der_x509_crl(
                (ctx.env.ca.ca_dir / "intermediate_ca.crl").read_bytes()
            )
        )
        assert crl.get_revoked_certificate_by_serial_number(serial) is not None


@pytest.mark.parametrize("algorithm", ["pq", "dual"])
@pytest.mark.parametrize("endpoint", ["local", "custom"])
async def test_download_fullchain_uses_the_actual_leaf_issuer(
    custom_pq_routes, algorithm, endpoint
):
    from fastapi import Response

    from api.admin.models.responses import IssueCustomCertRequest

    ctx = custom_pq_routes
    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm=algorithm,
            classical_key_algo="ec-p256",
            register_dns=True,
            register_dns_ip="192.168.1.50",
        ),
        current_user=ctx.user,
    )
    serial = int(issued.serial_number)
    download = getattr(ctx.routes, f"download_{endpoint}_certificate")
    response = await download(
        Response(),
        serial_number=serial,
        fmt="pem",
        bundle="fullchain",
        current_user=ctx.user,
    )
    chain = x509.load_pem_x509_certificates(response.body)
    assert len(chain) == 3
    chain[0].verify_directly_issued_by(chain[1])
    chain[1].verify_directly_issued_by(chain[2])
    root_path = (
        ctx.env.ca.pq_root_ca_cert if algorithm == "pq" else ctx.env.ca.root_ca_cert
    )
    root = x509.load_pem_x509_certificate(root_path.read_bytes())
    assert chain[2] == root
    assert response.headers["Content-Disposition"] == (
        f'attachment; filename="{endpoint}-{serial}.fullchain.pem"'
    )

    if algorithm == "pq":
        await ctx.env.ca._create_pq_intermediate_ca()
    else:
        await ctx.env.ca._create_intermediate_ca()
    retained = await download(
        Response(),
        serial_number=serial,
        fmt="pem",
        bundle="fullchain",
        current_user=ctx.user,
    )
    assert retained.body == response.body


async def test_custom_dual_retry_after_real_encrypted_registry_delete_failure(
    custom_pq_routes, tmp_path, monkeypatch
):
    from types import SimpleNamespace

    from tests.fingerprint_storage import fingerprint_db

    from api.admin.models.responses import IssueCustomCertRequest
    from api.core.database import UnifiedDatabase
    from api.core.exceptions import HTTPInternalError
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    ctx = custom_pq_routes
    database = object.__new__(UnifiedDatabase)
    database._get_operation_lock = lambda: None
    database._should_attempt_redis = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database._record_redis_failure = AsyncMock()
    database._ephemeral_cache = SimpleNamespace(
        get=lambda key: None, delete=lambda key: True
    )
    database.redis_backend = fingerprint_db()
    database.redis_backend.delete_confirmed = database.redis_backend.delete
    database.file_backend = EncryptedFileBackend(data_dir=tmp_path / "registry")
    monkeypatch.setattr(ctx.routes, "db", database)

    issued = await ctx.routes.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            signature_algorithm="dual",
            classical_key_algo="ec-p256",
        ),
        current_user=ctx.user,
    )
    serial = int(issued.serial_number)
    key = ctx.routes._custom_cert_key(serial)
    receipt = await database.get(key)
    assert "PRIVATE KEY" not in str(receipt)
    delete = database.file_backend.delete_confirmed
    monkeypatch.setattr(
        database.file_backend, "delete_confirmed", AsyncMock(return_value=False)
    )
    kwargs = {
        "serial_number": serial,
        "also_remove_dns_record": True,
        "reason": "superseded",
        "confirm_ca_compromise": False,
        "current_user": ctx.user,
    }
    with pytest.raises(HTTPInternalError):
        await ctx.routes.revoke_custom_certificate(**kwargs)
    assert await database.redis_backend.get(key) is None
    assert await database.file_backend.get(key) == receipt
    assert await database.get(key) == receipt
    rows = (await ctx.env.ca._load_cert_db())["certificates"]
    leaves = [
        row for row in rows.values() if row.get("common_name") == "app.example.com"
    ]
    assert len(leaves) == 2 and all(row["status"] == "revoked" for row in leaves)

    monkeypatch.setattr(database.file_backend, "delete_confirmed", delete)
    await ctx.routes.revoke_custom_certificate(**kwargs)
    assert await database.redis_backend.get(key) is None
    assert await database.file_backend.absence_confirmed(key) is True
    assert await database.get(key) is None
