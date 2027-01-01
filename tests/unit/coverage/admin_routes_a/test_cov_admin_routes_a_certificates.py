from __future__ import annotations

import io
import json
import ssl
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_ca import build_real_ca, make_csr, make_self_signed
from _cov_admin_routes_a_helpers import FakeDb, audit_mock, event_types, make_user
from cryptography import x509
from starlette.datastructures import UploadFile
from starlette.requests import Request

from api.admin.models.responses import (
    IssueCustomCertRequest,
    IssueLocalCertRequest,
    RenewLocalCertRequest,
)
from api.admin.routes import certificates as certs
from api.certificates.local_issuer import (
    ImportedLocalCert,
    IssuedLocalCert,
    LocalCertConflictError,
    LocalCertIPOutOfRangeError,
    LocalCertIssuerError,
    LocalCertNotFoundError,
    LocalCertValidationError,
)
from api.core.exceptions import (
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.dns_filter.local_records_models import LocalDnsRecord

ADMIN = make_user("admin1")


@pytest.fixture
def ca(tmp_path):
    manager = build_real_ca(tmp_path)
    manager.revoke_certificate = AsyncMock(
        return_value={"success": True, "enforcement_pending": False}
    )
    manager.generate_all_crls = AsyncMock(return_value={"success": True, "crls": []})
    manager.list_certificates = AsyncMock(return_value={"count": 0, "certificates": {}})
    return manager


@pytest.fixture
def env(ca):
    class CertificateDb(FakeDb):
        async def set_durable(self, key, value, expire=None):
            if await self.set(key, value, expire=expire) is not True:
                return False
            return await self.get(key) == value

        async def delete_durable(self, key):
            await self.delete(key)
            return key not in self.store

    db = CertificateDb()
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    audit = audit_mock()
    issuer = MagicMock()
    for name in ("issue", "renew", "revoke_and_cleanup", "import_and_sign"):
        setattr(issuer, name, AsyncMock())
    dns = MagicMock()
    for name in (
        "get_by_serial",
        "list_records",
        "add_record",
        "reload",
        "delete_record",
        "regenerate_unbound_zone_file",
    ):
        setattr(dns, name, AsyncMock())
    dns.get_by_serial.return_value = None
    with (
        patch.object(certs, "db", db),
        patch.object(certs, "redis_rate_limiter", limiter),
        patch.object(certs, "audit_logger", audit),
        patch.object(certs, "get_internal_ca_manager", return_value=ca),
        patch("api.certificates.internal_ca.get_internal_ca_manager", return_value=ca),
        patch.object(certs, "get_local_cert_issuer", return_value=issuer),
        patch.object(certs, "get_local_dns_manager", return_value=dns),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
    ):
        yield SimpleNamespace(
            db=db, limiter=limiter, audit=audit, issuer=issuer, dns=dns, ca=ca
        )


async def _real_leaf(ca, cn="nas.lan"):
    result = await ca.generate_server_certificate(
        common_name=cn,
        include_default_sans=False,
        certificate_type="local_server",
        classical_key_algo="ec-p256",
    )
    assert result["success"], result
    return result


def _limited(env):
    env.limiter.check_rate_limit.return_value = (
        RateLimitStatus.LIMITED,
        {"reset_at": 0},
    )


async def test_ca_status_reads_real_ca_files(env):
    env.ca.list_certificates.return_value = {"count": 4, "certificates": {}}
    result = await certs.get_ca_status(current_user=ADMIN)
    assert result["infrastructure_ready"] is True
    assert result["certificates_issued"] == 4
    assert result["root_ca"]["status"] == "healthy"
    assert result["root_ca"]["subject"] == "CN=Cov Test Root CA"
    assert result["intermediate_ca"]["key_size"] == 256


async def test_ca_status_missing_and_corrupt_files(env, tmp_path):
    env.ca.root_ca_cert.unlink()
    env.ca.intermediate_ca_cert.write_text("garbage")
    env.ca.list_certificates.side_effect = RuntimeError("ledger")
    result = await certs.get_ca_status(current_user=ADMIN)
    assert result["root_ca"] == {"exists": False}
    assert result["intermediate_ca"]["exists"] is True
    assert "error" in result["intermediate_ca"]
    assert result["infrastructure_ready"] is False
    assert result["certificates_issued"] == 0


async def test_ca_status_expiring_intermediate_is_warning(tmp_path):
    manager = build_real_ca(tmp_path, int_days=10)
    status_row = await certs._read_ca_cert_status(manager.intermediate_ca_cert, 60)
    assert status_row["status"] == "warning"


def _ledger():
    now = datetime.now(UTC)
    return {
        "count": 4,
        "database_created": "d",
        "last_updated": "u",
        "certificates": {
            "10": {
                "status": "active",
                "certificate_type": "server",
                "expiry_date": (now - timedelta(days=1)).isoformat(),
            },
            "11": {
                "status": "active",
                "certificate_type": "client",
                "expiry_date": (now + timedelta(days=30))
                .isoformat()
                .replace("+00:00", "Z"),
            },
            "12": {"status": "revoked", "certificate_type": "server"},
            "9": {
                "status": "active",
                "certificate_type": "server",
                "expiry_date": "not-a-date",
            },
        },
    }


async def test_list_certificates_filters_and_orders(env):
    env.ca.list_certificates.return_value = _ledger()
    everything = await certs.list_certificates(
        status_filter=None, cert_type=None, limit=50, offset=0, current_user=ADMIN
    )
    assert [c["serial_number"] for c in everything["certificates"]] == [
        "12",
        "11",
        "10",
        "9",
    ]
    assert everything["certificates"][2]["status"] == "expired"
    expired = await certs.list_certificates(
        status_filter="expired", cert_type=None, limit=50, offset=0, current_user=ADMIN
    )
    assert expired["total"] == 1
    servers = await certs.list_certificates(
        status_filter=None, cert_type="server", limit=1, offset=1, current_user=ADMIN
    )
    assert servers["total"] == 3
    assert [c["serial_number"] for c in servers["certificates"]] == ["10"]


async def test_pending_network_cleanup_is_visible_on_certificate_page(env):
    env.ca.list_certificates.return_value = _ledger()
    env.db.store["cert_revocation_pending:12"] = {"serial": "12", "attempts": 2}
    result = await certs.list_certificates(
        status_filter=None, cert_type=None, limit=50, offset=0, current_user=ADMIN
    )
    row = next(c for c in result["certificates"] if c["serial_number"] == "12")
    assert row["status"] == "revoked"
    assert row["network_cleanup_pending"] is True
    assert row["network_cleanup_attempts"] == 2


async def test_certificate_details(env):
    env.ca.list_certificates.return_value = _ledger()
    expired = await certs.get_certificate_details(serial_number=10, current_user=ADMIN)
    assert expired["status"] == "expired"
    assert expired["days_remaining"] < 0
    bad_date = await certs.get_certificate_details(serial_number=9, current_user=ADMIN)
    assert "days_remaining" not in bad_date
    with pytest.raises(HTTPNotFoundError):
        await certs.get_certificate_details(serial_number=77, current_user=ADMIN)


async def test_expiration_status_adds_both_ca_rows(env):
    monitor = MagicMock()
    monitor.get_certificate_status = AsyncMock(return_value=[{"name": "server"}])
    with patch("api.certificates.expiration_monitor.cert_expiration_monitor", monitor):
        result = await certs.get_expiration_status(current_user=ADMIN)
    names = [r["name"] for r in result["certificates"]]
    assert names == ["server", "Root CA", "Intermediate CA"]
    assert result["certificates"][1]["severity"] == "low"
    assert result["certificates"][1]["status"] == "valid"


async def test_expiration_status_unreadable_ca(env):
    env.ca.root_ca_cert.write_text("not pem")
    env.ca.intermediate_ca_cert.unlink()
    monitor = MagicMock()
    monitor.get_certificate_status = AsyncMock(return_value=[])
    with patch("api.certificates.expiration_monitor.cert_expiration_monitor", monitor):
        result = await certs.get_expiration_status(current_user=ADMIN)
    assert result["certificates"] == [
        {
            "name": "Root CA",
            "status": "error",
            "error": "Failed to read certificate details",
            "type": "root_ca",
        }
    ]


@pytest.mark.parametrize(("days", "severity"), [(20, "high"), (60, "medium")])
async def test_expiration_severity_bands(env, tmp_path, days, severity):
    short = build_real_ca(tmp_path / "short", root_days=days, int_days=days)
    monitor = MagicMock()
    monitor.get_certificate_status = AsyncMock(return_value=[])
    with (
        patch.object(certs, "get_internal_ca_manager", return_value=short),
        patch("api.certificates.expiration_monitor.cert_expiration_monitor", monitor),
    ):
        result = await certs.get_expiration_status(current_user=ADMIN)
    assert {r["severity"] for r in result["certificates"]} == {severity}


async def test_revoke_certificate_success(env):
    req = certs.RevokeCertificateRequest(serial_number=42, reason="key_compromise")
    result = await certs.revoke_certificate(req, current_user=ADMIN)
    assert result["success"] is True
    env.ca.revoke_certificate.assert_awaited_once_with(
        serial_number=42, reason="key_compromise"
    )
    env.ca.generate_all_crls.assert_awaited_once()
    assert event_types(env.audit) == ["certificate_revoked"]


async def test_pending_enforcement_is_not_reported_as_complete_revocation(env):
    env.ca.revoke_certificate.return_value = {
        "success": True,
        "enforcement_pending": True,
        "enforcement_retry_scheduled": True,
    }
    with pytest.raises(HTTPInternalError):
        await certs.revoke_certificate(
            certs.RevokeCertificateRequest(serial_number=42), current_user=ADMIN
        )
    env.ca.generate_all_crls.assert_awaited_once()
    assert event_types(env.audit) == ["certificate_revocation_enforcement_pending"]


async def test_revoke_certificate_ca_compromise_needs_confirmation(env):
    req = certs.RevokeCertificateRequest(serial_number=42, reason="ca_compromise")
    with pytest.raises(HTTPValidationError):
        await certs.revoke_certificate(req, current_user=ADMIN)
    confirmed = certs.RevokeCertificateRequest(
        serial_number=42, reason="ca_compromise", confirm_ca_compromise=True
    )
    result = await certs.revoke_certificate(confirmed, current_user=ADMIN)
    assert result["success"] is True


async def test_revoke_certificate_failures(env):
    req = certs.RevokeCertificateRequest(serial_number=42)
    env.ca.generate_all_crls.side_effect = RuntimeError("disk full")
    with pytest.raises(HTTPInternalError):
        await certs.revoke_certificate(req, current_user=ADMIN)
    assert event_types(env.audit) == ["certificate_revoke_crl_publish_failed"]
    env.ca.revoke_certificate.return_value = {"success": False}
    with pytest.raises(HTTPValidationError):
        await certs.revoke_certificate(req, current_user=ADMIN)
    _limited(env)
    with pytest.raises(HTTPRateLimitError):
        await certs.revoke_certificate(req, current_user=ADMIN)


async def test_regenerate_crls(env):
    env.ca.generate_all_crls.return_value = {"success": True, "crls": ["root"]}
    result = await certs.regenerate_crls(current_user=ADMIN)
    assert result["data"]["crls"] == ["root"]
    env.ca.generate_all_crls.return_value = {"success": False, "errors": ["x"]}
    with pytest.raises(HTTPInternalError):
        await certs.regenerate_crls(current_user=ADMIN)
    _limited(env)
    with pytest.raises(HTTPRateLimitError):
        await certs.regenerate_crls(current_user=ADMIN)


async def test_backup_ca_keys(env):
    env.ca.backup_ca_keys = AsyncMock(
        return_value={
            "success": True,
            "backup_path": "/backups/b1",
            "timestamp": "t",
            "included": ["root"],
        }
    )
    response = MagicMock()
    response.headers = {}
    result = await certs.backup_ca_keys(
        certs.BackupCARequest(include_intermediate=False),
        response,
        current_user=ADMIN,
    )
    assert result["data"]["backup_path"] == "/backups/b1"
    assert response.headers["Pragma"] == "no-cache"
    env.ca.backup_ca_keys.assert_awaited_once_with(
        include_root=True, include_intermediate=False
    )
    env.ca.backup_ca_keys.return_value = {"success": False}
    with pytest.raises(HTTPInternalError):
        await certs.backup_ca_keys(
            certs.BackupCARequest(), response, current_user=ADMIN
        )
    _limited(env)
    with pytest.raises(HTTPRateLimitError):
        await certs.backup_ca_keys(
            certs.BackupCARequest(), response, current_user=ADMIN
        )


async def test_list_and_restore_backups(env):
    env.ca.list_ca_backups = AsyncMock(return_value=[{"id": "b1"}])
    assert await certs.list_ca_backups(current_user=ADMIN) == {
        "backups": [{"id": "b1"}],
        "count": 1,
    }
    env.ca.restore_ca_keys = AsyncMock(
        return_value={"success": True, "restored": ["root"]}
    )
    with patch("api.routes.pki.clear_intermediate_key_cache") as clear:
        result = await certs.restore_ca_backup(backup_id="b1.tar", current_user=ADMIN)
    clear.assert_called_once()
    assert result["data"]["restored"] == ["root"]
    with pytest.raises(HTTPValidationError):
        await certs.restore_ca_backup(backup_id="../etc", current_user=ADMIN)
    env.ca.restore_ca_keys.return_value = {"success": False}
    with pytest.raises(HTTPInternalError):
        await certs.restore_ca_backup(backup_id="b1", current_user=ADMIN)
    _limited(env)
    with pytest.raises(HTTPRateLimitError):
        await certs.restore_ca_backup(backup_id="b1", current_user=ADMIN)


def test_mtls_config_path_and_read(tmp_path):
    with patch(
        "api.core.config.get_config", return_value=SimpleNamespace(debug_mode=True)
    ):
        assert certs._get_mtls_config_path().as_posix() == "config/mtls_enabled"
    with patch(
        "api.core.config.get_config", return_value=SimpleNamespace(debug_mode=False)
    ):
        assert (
            certs._get_mtls_config_path()
            .as_posix()
            .endswith("/etc/gadnet/config/mtls_enabled")
        )
    flag = tmp_path / "mtls_enabled"
    assert certs._read_mtls_override_text(flag) is None
    flag.write_text("1\n")
    assert certs._read_mtls_override_text(flag) == "1\n"
    flag.write_text("0")
    assert certs._read_mtls_override_text(flag) == "0"
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(IsADirectoryError):
        certs._read_mtls_override_text(directory)


async def test_mtls_status_from_decision_and_override(env):
    from api.certificates import mtls_mode

    transport_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    transport_context.verify_mode = ssl.CERT_NONE
    request = Request(
        {
            "type": "http",
            "transport": SimpleNamespace(
                get_extra_info=lambda key: (
                    SimpleNamespace(context=transport_context)
                    if key == "ssl_object"
                    else None
                )
            ),
        }
    )
    with (
        patch.object(
            mtls_mode, "decision", return_value=mtls_mode.MtlsDecision(True, "admin")
        ),
        patch.object(mtls_mode, "read_override", return_value=None),
    ):
        decided = await certs.get_mtls_status(request, current_user=ADMIN)
    assert decided == {
        "mtls_enabled": True,
        "mode": "CERT_OPTIONAL",
        "override": None,
        "reason": "admin",
        "configured_mtls_enabled": True,
        "live_mode": "CERT_NONE",
    }
    with (
        patch.object(mtls_mode, "decision", return_value=None),
        patch.object(mtls_mode, "read_override", return_value=False),
    ):
        undecided = await certs.get_mtls_status(
            Request({"type": "http"}), current_user=ADMIN
        )
    assert undecided["mode"] == "CERT_NONE"
    assert undecided["reason"] == "undecided:off"
    assert undecided["live_mode"] is None
    assert undecided["configured_mtls_enabled"] is False


def _cfg(bundle):
    return SimpleNamespace(
        debug_mode=True, security=SimpleNamespace(CA_BUNDLE_PATH=str(bundle))
    )


async def test_toggle_mtls_enable_on_windows_writes_flag(env, tmp_path):
    flag = tmp_path / "cfg" / "mtls_enabled"
    bundle = tmp_path / "bundle.pem"
    bundle.write_text("x")
    with (
        patch.object(certs, "_get_mtls_config_path", return_value=flag),
        patch("api.core.config.get_config", return_value=_cfg(bundle)),
        patch.object(certs, "sys", SimpleNamespace(platform="win32")),
    ):
        result = await certs.toggle_mtls(current_user=ADMIN)
    assert flag.read_text() == "1"
    assert result["data"]["mtls_enabled"] is True
    assert result["data"]["restart_scheduled"] is False
    assert result["data"]["restart_status_url"] is None


async def test_toggle_mtls_enable_without_bundle_refused(env, tmp_path):
    flag = tmp_path / "mtls_enabled"
    with (
        patch.object(certs, "_get_mtls_config_path", return_value=flag),
        patch("api.core.config.get_config", return_value=_cfg(tmp_path / "none")),
    ):
        with pytest.raises(HTTPValidationError):
            await certs.toggle_mtls(current_user=ADMIN)
    assert not flag.exists()


async def test_toggle_mtls_disable_schedules_restart(env, tmp_path):
    flag = tmp_path / "mtls_enabled"
    flag.write_text("1")
    with (
        patch.object(certs, "_get_mtls_config_path", return_value=flag),
        patch("api.core.config.get_config", return_value=_cfg(tmp_path)),
        patch.object(certs, "sys", SimpleNamespace(platform="linux")),
        patch(
            "api.admin.routes.system_control.schedule_detached_app_restart",
            AsyncMock(return_value=None),
        ) as restart,
    ):
        result = await certs.toggle_mtls(current_user=ADMIN)
    restart.assert_awaited_once_with("mtls_toggle")
    assert flag.read_text() == "0"
    assert result["data"]["restart_scheduled"] is True
    assert result["data"]["restart_status_url"]


@pytest.mark.parametrize("old_override", [None, "0"])
async def test_mtls_explicit_disable_never_reverses_the_confirmed_target(
    env, tmp_path, old_override
):
    from api.certificates import mtls_mode

    flag = tmp_path / "mtls_enabled"
    if old_override is not None:
        flag.write_text(old_override)
    with (
        patch.object(certs, "_get_mtls_config_path", return_value=flag),
        patch.object(
            mtls_mode,
            "decision",
            return_value=mtls_mode.MtlsDecision(True, "auto:certificate-admin"),
        ),
        patch.object(certs, "sys", SimpleNamespace(platform="linux")),
        patch(
            "api.admin.routes.system_control.schedule_detached_app_restart",
            AsyncMock(return_value=None),
        ) as restart,
    ):
        reply = await certs.toggle_mtls(
            current_user=ADMIN, preference=certs.ToggleMTLSRequest(enabled=False)
        )
    assert flag.read_text() == "0"
    assert reply["data"]["mtls_enabled"] is False
    assert restart.await_count == (1 if old_override is None else 0)


@pytest.mark.parametrize("old_override", ["1\r\n", None])
async def test_toggle_mtls_restart_failure_rolls_back(env, tmp_path, old_override):
    flag = tmp_path / "mtls_enabled"
    if old_override is not None:
        flag.write_bytes(old_override.encode())
    with (
        patch.object(certs, "_get_mtls_config_path", return_value=flag),
        patch("api.core.config.get_config", return_value=_cfg(tmp_path)),
        patch.object(certs, "sys", SimpleNamespace(platform="linux")),
        patch(
            "api.admin.routes.system_control.schedule_detached_app_restart",
            AsyncMock(return_value="spawn failed"),
        ),
    ):
        with pytest.raises(HTTPInternalError):
            await certs.toggle_mtls(
                current_user=ADMIN, preference=certs.ToggleMTLSRequest(enabled=False)
            )
    assert (flag.read_bytes().decode() if flag.exists() else None) == old_override
    assert event_types(env.audit) == ["mtls_toggled", "mtls_toggle_rollback"]


async def test_toggle_mtls_write_failure_and_rate_limit(env, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with (
        patch.object(
            certs, "_get_mtls_config_path", return_value=blocker / "mtls_enabled"
        ),
        patch("api.core.config.get_config", return_value=_cfg(tmp_path)),
    ):
        with pytest.raises(HTTPInternalError):
            await certs.toggle_mtls(current_user=ADMIN)
    _limited(env)
    with pytest.raises(HTTPRateLimitError):
        await certs.toggle_mtls(current_user=ADMIN)


async def test_rollback_mtls_override_failure_is_audited(env, tmp_path):
    directory = tmp_path / "flag"
    directory.mkdir()
    await certs._rollback_mtls_override(
        directory,
        current_state=False,
        previous_override="0",
        new_state=True,
        username="admin1",
        restart_error="boom",
    )
    assert event_types(env.audit) == ["mtls_toggle_rollback_failed"]


def _local_req():
    return IssueLocalCertRequest(domain="nas.lan", ip="192.168.1.50")


async def _issued(env, cn="nas.lan", previous=None):
    leaf = await _real_leaf(env.ca, cn)
    return IssuedLocalCert(
        record_id="r1",
        serial_number=leaf["serial_number"],
        fingerprint_sha256=certs._leaf_certificate_identity(leaf["certificate"])[1],
        expiry_date=datetime.fromisoformat(leaf["expiry_date"]),
        cert_pem=leaf["certificate"],
        key_pem=leaf["private_key"],
        common_name=cn,
        previous_serial=previous,
    )


async def test_issue_local_certificate_success(env):
    issued = await _issued(env)
    env.issuer.issue.return_value = issued
    result = await certs.issue_local_certificate(_local_req(), current_user=ADMIN)
    assert result.serial_number == str(issued.serial_number)
    assert result.download_url.endswith(f"/local/{issued.serial_number}/download")
    assert env.issuer.issue.call_args.kwargs["ip"] == IPv4Address("192.168.1.50")


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (LocalCertConflictError("dup"), HTTPConflictError),
        (LocalCertIPOutOfRangeError("range"), HTTPValidationError),
        (LocalCertValidationError("bad"), HTTPValidationError),
        (LocalCertIssuerError("ca"), HTTPInternalError),
    ],
)
async def test_issue_local_certificate_errors(env, exc, expected):
    env.issuer.issue.side_effect = exc
    with pytest.raises(expected):
        await certs.issue_local_certificate(_local_req(), current_user=ADMIN)


async def test_issue_local_certificate_rate_limited(env):
    _limited(env)
    with pytest.raises(HTTPRateLimitError):
        await certs.issue_local_certificate(_local_req(), current_user=ADMIN)
    env.issuer.issue.assert_not_awaited()


async def test_renew_local_certificate(env):
    env.dns.get_by_serial.return_value = SimpleNamespace(record_id="r1")
    env.issuer.renew.return_value = await _issued(env, previous=4000)
    result = await certs.renew_local_certificate(
        RenewLocalCertRequest(), serial_number=4000, current_user=ADMIN
    )
    assert result.previous_serial == "4000"
    assert env.issuer.renew.call_args.kwargs["record_id"] == "r1"
    assert env.issuer.renew.call_args.kwargs["expected_serial"] == 4000
    env.issuer.renew.side_effect = LocalCertNotFoundError("gone")
    with pytest.raises(HTTPNotFoundError):
        await certs.renew_local_certificate(
            RenewLocalCertRequest(), serial_number=4000, current_user=ADMIN
        )
    env.issuer.renew.side_effect = LocalCertIssuerError("ca")
    with pytest.raises(HTTPInternalError):
        await certs.renew_local_certificate(
            RenewLocalCertRequest(), serial_number=4000, current_user=ADMIN
        )
    env.dns.get_by_serial.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await certs.renew_local_certificate(
            RenewLocalCertRequest(), serial_number=4000, current_user=ADMIN
        )


async def test_list_local_certificates_newest_first_and_expired(env):
    now = datetime.now(UTC)
    old = LocalDnsRecord(
        domain="old.lan",
        ip="192.168.1.20",
        cert_serial=7,
        cert_expiry=now - timedelta(days=1),
        created_by="admin1",
        created_at=now - timedelta(days=10),
    )
    new = LocalDnsRecord(
        domain="new.lan",
        ip="192.168.1.21",
        created_by="admin1",
        created_at=now,
    )
    env.dns.list_records.return_value = [old, new]
    result = await certs.list_local_certificates(current_user=ADMIN)
    assert result["total"] == 2
    assert [r.domain for r in result["records"]] == ["new.lan", "old.lan"]
    assert result["records"][1].status == "expired"
    assert result["records"][1].cert_serial == "7"
    assert result["records"][0].cert_serial is None


async def test_revoke_local_certificate(env):
    env.issuer.revoke_and_cleanup.return_value = {"revoked": True}
    result = await certs.revoke_local_certificate(
        serial_number=5,
        also_remove_dns_record=False,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ADMIN,
    )
    assert result["data"] == {"revoked": True}
    kwargs = env.issuer.revoke_and_cleanup.call_args.kwargs
    assert kwargs["also_remove_dns_record"] is False
    for exc, expected in (
        (LocalCertNotFoundError("x"), HTTPNotFoundError),
        (LocalCertIssuerError("x"), HTTPInternalError),
    ):
        env.issuer.revoke_and_cleanup.side_effect = exc
        with pytest.raises(expected):
            await certs.revoke_local_certificate(
                serial_number=5,
                also_remove_dns_record=True,
                reason="superseded",
                confirm_ca_compromise=False,
                current_user=ADMIN,
            )


def _upload(data: bytes, name="cert.pem"):
    return UploadFile(file=io.BytesIO(data), filename=name)


async def test_import_local_certificate_success(env):
    pem, _key = make_self_signed("printer.lan")
    leaf = await _real_leaf(env.ca, "printer.lan")
    env.issuer.import_and_sign.return_value = ImportedLocalCert(
        record_id="r2",
        serial_number=leaf["serial_number"],
        fingerprint_sha256="ab",
        expiry_date=datetime.fromisoformat(leaf["expiry_date"]),
        cert_pem=leaf["certificate"],
        common_name="printer.lan",
    )
    result = await certs.import_local_certificate(
        cert_file=_upload(pem.encode()),
        ip=" 192.168.1.30 ",
        validity_days=30,
        extra_sans="a.lan, b.lan,",
        current_user=ADMIN,
    )
    assert result.common_name == "printer.lan"
    kwargs = env.issuer.import_and_sign.call_args.kwargs
    assert kwargs["extra_sans"] == ["a.lan", "b.lan"]
    assert kwargs["ip"] == IPv4Address("192.168.1.30")
    assert kwargs["cert_pem"] == pem


@pytest.mark.parametrize(
    ("data", "ip", "extras"),
    [
        (b"x" * (16 * 1024 + 1), "192.168.1.30", ""),
        (b"", "192.168.1.30", ""),
        (b"\xff\xfe\x00", "192.168.1.30", ""),
        (b"pem", "not-an-ip", ""),
        (b"pem", "192.168.1.30", ",".join(f"h{i}.lan" for i in range(11))),
    ],
)
async def test_import_local_certificate_input_validation(env, data, ip, extras):
    with pytest.raises(HTTPValidationError):
        await certs.import_local_certificate(
            cert_file=_upload(data),
            ip=ip,
            validity_days=30,
            extra_sans=extras,
            current_user=ADMIN,
        )
    env.issuer.import_and_sign.assert_not_awaited()


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (LocalCertConflictError("dup"), HTTPConflictError),
        (LocalCertIPOutOfRangeError("range"), HTTPValidationError),
        (LocalCertIssuerError("bad pem"), HTTPValidationError),
    ],
)
async def test_import_local_certificate_issuer_errors(env, exc, expected):
    env.issuer.import_and_sign.side_effect = exc
    with pytest.raises(expected):
        await certs.import_local_certificate(
            cert_file=_upload(b"pem"),
            ip="192.168.1.30",
            validity_days=30,
            extra_sans="",
            current_user=ADMIN,
        )


async def test_download_local_certificate_pem_bundles_and_der(env):
    leaf = await _real_leaf(env.ca)
    env.dns.get_by_serial.return_value = SimpleNamespace(
        record_id="r1", domain="nas.lan", cert_pem=leaf["certificate"]
    )
    response = MagicMock()
    response.headers = {}
    full = await certs.download_local_certificate(
        response, serial_number=5, fmt="pem", bundle="fullchain", current_user=ADMIN
    )
    assert full.body.decode().count("BEGIN CERTIFICATE") == 3
    assert full.headers["Content-Disposition"].endswith('fullchain.pem"')
    chain = await certs.download_local_certificate(
        response, serial_number=5, fmt="pem", bundle="chain", current_user=ADMIN
    )
    assert chain.body.decode().count("BEGIN CERTIFICATE") == 2
    assert (
        chain.headers["Content-Disposition"]
        == 'attachment; filename="local-5.chain.pem"'
    )
    der = await certs.download_local_certificate(
        response, serial_number=5, fmt="der", bundle="leaf", current_user=ADMIN
    )
    parsed = x509.load_der_x509_certificate(der.body)
    assert parsed.serial_number == leaf["serial_number"]
    assert der.media_type == "application/pkix-cert"
    assert der.headers["Content-Disposition"] == 'attachment; filename="local-5.der"'


async def test_download_local_certificate_missing(env):
    response = MagicMock()
    response.headers = {}
    env.dns.get_by_serial.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await certs.download_local_certificate(
            response, serial_number=5, fmt="pem", bundle="leaf", current_user=ADMIN
        )
    env.dns.get_by_serial.return_value = SimpleNamespace(cert_pem=None)
    with pytest.raises(HTTPNotFoundError):
        await certs.download_local_certificate(
            response, serial_number=5, fmt="pem", bundle="leaf", current_user=ADMIN
        )


def test_pem_bundle_helpers(tmp_path):
    assert certs._split_leaf_pem("no pem here") == "no pem here"
    with pytest.raises(HTTPInternalError):
        certs._build_pem_bundle(
            "-----BEGIN CERTIFICATE-----a", "fullchain", tmp_path / "missing.pem"
        )


async def test_issue_custom_certificate_real_signer_and_download(env):
    req = IssueCustomCertRequest(
        domain="app.example.com",
        san_domains=["www.app.example.com"],
        classical_key_algo="ec-p256",
    )
    result = await certs.issue_custom_certificate(req, current_user=ADMIN)
    serial = int(result.serial_number)
    leaf = x509.load_pem_x509_certificate(
        certs._split_leaf_pem(result.cert_pem).encode()
    )
    assert leaf.serial_number == serial
    issuer_cn = leaf.issuer.rfc4514_string()
    assert issuer_cn == "CN=Cov Test Intermediate CA"
    record = env.db.store[f"cert:custom:{serial}"]
    assert record["common_name"] == "app.example.com"
    assert result.dns_record_registered is False
    assert result.dns_warning is None
    assert env.ca.issued[serial]["certificate_type"] == "server_custom"

    response = MagicMock()
    response.headers = {}
    pem = await certs.download_custom_certificate(
        response, serial_number=serial, fmt="pem", bundle="leaf", current_user=ADMIN
    )
    assert pem.body.decode().count("BEGIN CERTIFICATE") == 1
    assert (
        pem.headers["Content-Disposition"]
        == f'attachment; filename="custom-{serial}.pem"'
    )
    der = await certs.download_custom_certificate(
        response, serial_number=serial, fmt="der", bundle="leaf", current_user=ADMIN
    )
    assert x509.load_der_x509_certificate(der.body).serial_number == serial
    assert (
        der.headers["Content-Disposition"]
        == f'attachment; filename="custom-{serial}.der"'
    )
    assert "custom_cert_download" in event_types(env.audit)


async def test_issue_custom_certificate_reserved_name_refused(env):
    from api.network.dns_filter.local_records_models import router_reserved_hostnames

    reserved = sorted(n for n in router_reserved_hostnames() if "." in n)[0]
    req = IssueCustomCertRequest(domain=reserved, classical_key_algo="ec-p256")
    with pytest.raises(HTTPValidationError):
        await certs.issue_custom_certificate(req, current_user=ADMIN)


async def test_issue_custom_certificate_pq_unavailable(env):
    req = IssueCustomCertRequest(domain="app.example.com", signature_algorithm="pq")
    with (
        patch("api.certificates.issuer.pq_supported", return_value=False),
        patch(
            "api.certificates.issuer.pq_supported_reason",
            return_value="pq_intermediate_not_provisioned",
        ),
        pytest.raises(HTTPValidationError, match="pq_intermediate_not_provisioned"),
    ):
        await certs.issue_custom_certificate(req, current_user=ADMIN)


async def test_issue_custom_certificate_dns_optin_collision_warns(env):
    req = IssueCustomCertRequest(
        domain="mynas.example.com",
        register_dns=True,
        register_dns_ip="192.168.1.60",
        classical_key_algo="ec-p256",
    )
    env.dns.add_record.side_effect = ValueError(
        "Local domain 'mynas.example.com' is already in use"
    )
    result = await certs.issue_custom_certificate(req, current_user=ADMIN)
    assert "mynas.example.com" in result.dns_warning
    assert result.dns_record_registered is False
    env.dns.reload.assert_not_awaited()
    assert result.cert_pem


async def test_issue_custom_certificate_dns_optin_registers_record(env):
    req = IssueCustomCertRequest(
        domain="mynas.example.com",
        register_dns=True,
        register_dns_ip="192.168.1.60",
        classical_key_algo="ec-p256",
    )
    env.dns.reload.return_value = True
    result = await certs.issue_custom_certificate(req, current_user=ADMIN)
    assert result.dns_record_registered is True
    env.dns.add_record.assert_awaited_once()


async def test_custom_registry_write_failure_revokes_minted_leaf(env):
    req = IssueCustomCertRequest(domain="app.example.com", classical_key_algo="ec-p256")
    env.db.set = AsyncMock(side_effect=RuntimeError("redis down"))
    with pytest.raises(HTTPInternalError):
        await certs.issue_custom_certificate(req, current_user=ADMIN)
    env.ca.revoke_certificate.assert_awaited_once()
    assert env.ca.revoke_certificate.call_args.kwargs["reason"] == (
        "cessation_of_operation"
    )
    env.ca.generate_all_crls.assert_awaited_once()
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["rolled_back"] is True


async def test_custom_registry_write_failure_revoke_also_fails(env):
    env.db.set = AsyncMock(side_effect=RuntimeError("redis down"))
    env.ca.revoke_certificate.side_effect = RuntimeError("ledger")
    with pytest.raises(HTTPInternalError):
        await certs._store_custom_cert_record_or_revoke(
            serial_number=99,
            cert_pem="pem",
            common_name="cn",
            cert_type="csr_signed",
            issued_by="admin1",
            expiry_iso="2027-01-01T00:00:00+00:00",
            is_pq=False,
        )
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["rolled_back"] is False


async def test_load_custom_cert_record_variants(env):
    assert await certs._load_custom_cert_record(1) is None
    env.db.store["cert:custom:2"] = json.dumps({"cert_pem": "x"})
    assert await certs._load_custom_cert_record(2) == {"cert_pem": "x"}
    env.db.store["cert:custom:3"] = b"\xff\xfe"
    with pytest.raises(HTTPInternalError):
        await certs._load_custom_cert_record(3)


async def test_sign_custom_csr_real_signer(env):
    csr = make_csr("svc.example.com", ["svc.example.com"])
    result = await certs.sign_custom_csr(
        csr_file=_upload(csr, "req.csr"),
        validity_days=30,
        signature_algorithm="classical",
        current_user=ADMIN,
    )
    leaf = x509.load_pem_x509_certificate(
        certs._split_leaf_pem(result.cert_pem).encode()
    )
    assert leaf.serial_number == int(result.serial_number)
    assert result.common_name == "svc.example.com"
    record = env.db.store[f"cert:custom:{result.serial_number}"]
    assert record["cert_type"] == "csr_signed"
    assert event_types(env.audit) == ["custom_csr_signed"]


@pytest.mark.parametrize(
    ("data", "algo"),
    [
        (b"x" * (16 * 1024 + 1), "classical"),
        (b"", "classical"),
        (b"\xff\xfe", "classical"),
        (b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n", "classical"),
        (b"csr", "pq"),
    ],
)
async def test_sign_custom_csr_rejections(env, data, algo):
    with patch("api.certificates.algorithms.pq_supported", return_value=False):
        with pytest.raises(HTTPValidationError):
            await certs.sign_custom_csr(
                csr_file=_upload(data),
                validity_days=30,
                signature_algorithm=algo,
                current_user=ADMIN,
            )


async def test_download_custom_certificate_missing(env):
    response = MagicMock()
    response.headers = {}
    with pytest.raises(HTTPNotFoundError):
        await certs.download_custom_certificate(
            response, serial_number=1, fmt="pem", bundle="leaf", current_user=ADMIN
        )


async def _store_record(env, serial=77):
    with patch.object(
        env.ca, "_get_next_serial_number", AsyncMock(return_value=serial)
    ):
        issued = await _real_leaf(env.ca, "app.example.com")
    env.ca.get_certificate_by_serial = AsyncMock(
        return_value={
            "status": "active",
            "issuer": "intermediate",
            "common_name": "app.example.com",
        }
    )
    env.db.store[f"cert:custom:{serial}"] = json.dumps(
        {
            "cert_pem": issued["certificate"],
            "common_name": "app.example.com",
            "cert_type": "x",
        }
    ).encode()


async def test_revoke_custom_certificate_drops_registry_and_dns(env):
    await _store_record(env)
    env.dns.get_by_serial.return_value = SimpleNamespace(record_id="r9")
    env.issuer.revoke_and_cleanup.return_value = {
        "success": True,
        "dns_record_removed": True,
    }
    result = await certs.revoke_custom_certificate(
        serial_number=77,
        also_remove_dns_record=True,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ADMIN,
    )
    assert result["data"]["dns_record_removed"] is True
    assert "cert:custom:77" not in env.db.store
    env.issuer.revoke_and_cleanup.assert_awaited_once_with(
        serial=77,
        also_remove_dns_record=True,
        reason="superseded",
        actor=ADMIN.username,
        recovered_pq_serial=None,
        expected_secondary_serial=None,
    )
    assert event_types(env.audit) == ["custom_cert_revoked"]


async def test_revoke_custom_certificate_retains_registry_on_lookup_failure(env):
    await _store_record(env)
    env.dns.get_by_serial.side_effect = RuntimeError("unbound")
    with pytest.raises(HTTPInternalError):
        await certs.revoke_custom_certificate(
            serial_number=77,
            also_remove_dns_record=True,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ADMIN,
        )
    assert "cert:custom:77" in env.db.store
    env.issuer.revoke_and_cleanup.assert_not_awaited()


async def test_revoke_custom_certificate_errors(env):
    kwargs = {
        "serial_number": 77,
        "also_remove_dns_record": False,
        "reason": "superseded",
        "confirm_ca_compromise": False,
        "current_user": ADMIN,
    }
    with pytest.raises(HTTPNotFoundError):
        await certs.revoke_custom_certificate(**kwargs)
    await _store_record(env)
    env.ca.generate_all_crls.side_effect = RuntimeError("disk")
    with pytest.raises(HTTPInternalError):
        await certs.revoke_custom_certificate(**kwargs)
    assert "custom_cert_revoke_crl_publish_failed" in event_types(env.audit)
    env.ca.revoke_certificate.return_value = {"success": False}
    with pytest.raises(HTTPValidationError):
        await certs.revoke_custom_certificate(**kwargs)


@pytest.fixture
def device_issuer():
    issuer = MagicMock()
    for name in ("issue", "list_certs", "get_chain_pem", "revoke"):
        setattr(issuer, name, AsyncMock())
    with patch(
        "api.certificates.device_service.get_device_service_cert_issuer",
        return_value=issuer,
    ):
        yield issuer


def _device_req():
    from api.certificates.device_service import DeviceServiceCertRequest

    return DeviceServiceCertRequest(device_mac="aa:bb:cc:dd:ee:ff")


async def test_issue_device_service_certificate(env, device_issuer):
    leaf = await _real_leaf(env.ca, "cam.lan")
    device_issuer.issue.return_value = SimpleNamespace(
        serial_number=leaf["serial_number"],
        common_name="cam.lan",
        device_mac="aa:bb:cc:dd:ee:ff",
        profile="server",
        san_dns=["cam.lan"],
        san_ips=[],
        expiry_date=leaf["expiry_date"],
        fingerprint_sha256="ab",
        cert_pem=leaf["certificate"],
        ca_chain_pem="",
        key_pem=leaf["private_key"],
        p12_b64=None,
        warnings=[],
    )
    response = MagicMock()
    response.headers = {}
    sec = SimpleNamespace(PKI_BASE_URL="http://pki.test/", OCSP_ENABLED=False)
    with patch(
        "api.core.config.get_config", return_value=SimpleNamespace(security=sec)
    ):
        result = await certs.issue_device_service_certificate(
            _device_req(), response, current_user=ADMIN
        )
    assert response.headers["Cache-Control"] == "no-store"
    assert result.crl_url == "http://pki.test/intermediate_ca.crl"
    assert result.ocsp_url is None
    assert result.serial_number == str(leaf["serial_number"])


async def test_issue_device_service_certificate_errors(env, device_issuer):
    from api.certificates.device_service import (
        DeviceServiceCertDisabledError,
        DeviceServiceCertError,
        DeviceServiceCertNotFoundError,
        DeviceServiceCertValidationError,
    )
    from api.core.exceptions import HTTPAuthorizationError

    response = MagicMock()
    response.headers = {}
    for exc, expected in (
        (DeviceServiceCertDisabledError("off"), HTTPAuthorizationError),
        (DeviceServiceCertNotFoundError("mac"), HTTPNotFoundError),
        (DeviceServiceCertValidationError("csr"), HTTPValidationError),
        (DeviceServiceCertError("ca"), HTTPInternalError),
    ):
        device_issuer.issue.side_effect = exc
        with pytest.raises(expected):
            await certs.issue_device_service_certificate(
                _device_req(), response, current_user=ADMIN
            )


async def test_list_download_revoke_device_service(env, device_issuer):
    from api.certificates.device_service import (
        DeviceServiceCertError,
        DeviceServiceCertNotFoundError,
        DeviceServiceCRLPublishError,
    )

    device_issuer.list_certs.return_value = [{"serial_number": "1", "status": "active"}]
    with patch(
        "api.certificates.device_service.device_service_certs_enabled",
        return_value=True,
    ):
        listed = await certs.list_device_service_certificates(
            device_mac=None, current_user=ADMIN
        )
    assert listed.count == 1
    assert listed.enabled is True

    leaf = await _real_leaf(env.ca, "cam.lan")
    device_issuer.get_chain_pem.return_value = leaf["certificate"]
    resp = await certs.download_device_service_certificate(
        serial_number=1, bundle="chain", current_user=ADMIN
    )
    assert resp.body.decode().count("BEGIN CERTIFICATE") == 2
    assert 'device-1.chain.pem"' in resp.headers["content-disposition"]
    device_issuer.get_chain_pem.side_effect = DeviceServiceCertNotFoundError("x")
    with pytest.raises(HTTPNotFoundError):
        await certs.download_device_service_certificate(
            serial_number=1, bundle="leaf", current_user=ADMIN
        )

    device_issuer.revoke.return_value = {"serial_number": "1"}
    revoked = await certs.revoke_device_service_certificate(
        serial_number=1, reason="superseded", current_user=ADMIN
    )
    assert revoked["data"] == {"serial_number": "1"}
    for exc, expected in (
        (DeviceServiceCertNotFoundError("x"), HTTPNotFoundError),
        (DeviceServiceCRLPublishError("x"), HTTPInternalError),
        (DeviceServiceCertError("x"), HTTPValidationError),
    ):
        device_issuer.revoke.side_effect = exc
        with pytest.raises(expected):
            await certs.revoke_device_service_certificate(
                serial_number=1, reason="superseded", current_user=ADMIN
            )


@pytest.mark.parametrize("withdrawal", ["not_requested", "confirmed", "pending"])
async def test_renew_route_preserves_withdrawal_status_and_key(env, withdrawal):
    env.dns.get_by_serial.return_value = SimpleNamespace(record_id="r1")
    issued = await _issued(env, previous=4000)
    issued.previous_serial_revocation = withdrawal
    env.issuer.renew.return_value = issued
    response = await certs.renew_local_certificate(
        RenewLocalCertRequest(), serial_number=4000, current_user=ADMIN
    )
    payload = response.model_dump(mode="json")
    assert payload["previous_serial_revocation"] == withdrawal
    assert payload["previous_serial"] == "4000"
    assert payload["key_pem"] == issued.key_pem


async def test_local_list_projects_lost_serial_without_mutating_record(env):
    issued = await _issued(env)
    record = LocalDnsRecord(
        domain=issued.common_name,
        ip=IPv4Address("192.168.1.50"),
        created_by="admin",
        status="revoked",
        cert_serial=None,
        cert_pem=issued.cert_pem,
    )
    before = record.model_copy(deep=True)
    env.dns.list_records.return_value = [record]
    result = await certs.list_local_certificates(current_user=ADMIN)
    serial = x509.load_pem_x509_certificate(issued.cert_pem.encode()).serial_number
    assert result["records"][0].cert_serial == str(serial)
    assert record == before and record.cert_serial is None


@pytest.mark.parametrize(
    "failure",
    ["paired_cleanup", "crl_ack", "pq_crl_ack", "enforcement", "registry_ack"],
)
async def test_custom_revoke_requires_confirmed_cleanup(env, failure):
    await _store_record(env)
    env.dns.get_by_serial.return_value = None
    if failure == "paired_cleanup":
        env.dns.get_by_serial.return_value = SimpleNamespace(record_id="r9")
        env.issuer.revoke_and_cleanup.side_effect = LocalCertIssuerError(
            "reload unconfirmed"
        )
    elif failure == "crl_ack":
        env.ca.generate_all_crls.return_value = {"success": False}
    elif failure == "pq_crl_ack":
        env.ca.generate_all_crls.return_value = {
            "success": True,
            "pq_intermediate_crl": {"success": False},
        }
    elif failure == "enforcement":
        env.ca.revoke_certificate.return_value = {
            "success": True,
            "enforcement_pending": True,
        }
    else:
        env.db.delete_durable = AsyncMock(return_value=False)
    with pytest.raises(HTTPInternalError):
        await certs.revoke_custom_certificate(
            serial_number=77,
            also_remove_dns_record=True,
            reason="superseded",
            confirm_ca_compromise=False,
            current_user=ADMIN,
        )
    assert "cert:custom:77" in env.db.store


@pytest.mark.parametrize("pq", [False, True])
@pytest.mark.parametrize("failure", ["enforcement", "crl"])
async def test_custom_rollback_does_not_confirm_incomplete_withdrawal(env, pq, failure):
    env.ca.generate_pq_crl = AsyncMock(return_value=True)
    if failure == "enforcement":
        env.ca.revoke_certificate.return_value = {
            "success": True,
            "enforcement_pending": True,
        }
    elif pq:
        env.ca.generate_pq_crl.return_value = False
    else:
        env.ca.generate_all_crls.return_value = {"success": False}
    assert await certs._rollback_custom_leaf(77, "admin", pq=pq) is False
    if failure == "enforcement":
        env.ca.generate_all_crls.assert_not_awaited()
        env.ca.generate_pq_crl.assert_not_awaited()


@pytest.mark.parametrize("failure", ["malformed_secondary", "audit"])
async def test_custom_registry_rollback_preserves_failure_result(env, failure):
    env.db.set = AsyncMock(return_value=False)
    env.ca.generate_pq_crl = AsyncMock(return_value=True)
    if failure == "audit":
        env.audit.log_security_event.side_effect = OSError("audit unavailable")
    with pytest.raises(HTTPInternalError):
        await certs._store_custom_cert_record_or_revoke(
            serial_number=77,
            cert_pem="primary",
            common_name="app.example.com",
            cert_type="server_custom",
            issued_by="admin",
            expiry_iso="2027-01-01T00:00:00+00:00",
            is_pq=False,
            pq_cert_pem=(
                "invalid secondary" if failure == "malformed_secondary" else None
            ),
        )
    env.ca.revoke_certificate.assert_awaited_once()
    env.ca.generate_pq_crl.assert_not_awaited()
    if failure == "malformed_secondary":
        assert (
            env.audit.log_security_event.call_args.kwargs["details"]["rolled_back"]
            is False
        )


async def test_custom_committed_audit_failure_preserves_revoke_result(env):
    await _store_record(env)
    env.audit.log_security_event.side_effect = OSError("audit unavailable")
    result = await certs.revoke_custom_certificate(
        serial_number=77,
        also_remove_dns_record=False,
        reason="superseded",
        confirm_ca_compromise=False,
        current_user=ADMIN,
    )
    assert result["data"]["serial_number"] == "77"
    assert "cert:custom:77" not in env.db.store


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_optional_custom_dns_requires_true_reload_and_retains_pair(env, ack):
    env.dns.reload.return_value = ack
    result = await certs.issue_custom_certificate(
        IssueCustomCertRequest(
            domain="app.example.com",
            register_dns=True,
            register_dns_ip="192.168.1.50",
            classical_key_algo="ec-p256",
        ),
        current_user=ADMIN,
    )
    assert result.key_pem and result.dns_warning
    assert result.dns_record_registered is False
    env.dns.delete_record.assert_not_awaited()
    env.dns.regenerate_unbound_zone_file.assert_not_awaited()


@pytest.mark.parametrize(
    "case",
    ["root_missing", "wrong_root", "malformed", "leaf_only", "intermediate_missing"],
)
async def test_download_chain_uses_configured_trust_and_retained_intermediate(
    env, tmp_path, case
):
    issued = await certs.issue_custom_certificate(
        IssueCustomCertRequest(domain="app.example.com", classical_key_algo="ec-p256"),
        current_user=ADMIN,
    )
    chain = issued.cert_pem
    if case == "root_missing":
        env.ca.root_ca_cert.unlink()
    elif case == "wrong_root":
        foreign = build_real_ca(tmp_path / "foreign")
        env.ca.root_ca_cert.write_bytes(foreign.root_ca_cert.read_bytes())
    elif case == "malformed":
        chain = "invalid certificate"
    elif case == "leaf_only":
        chain = certs._split_leaf_pem(chain)
    else:
        env.ca.intermediate_ca_cert.unlink()

    if case in {"root_missing", "wrong_root", "malformed"}:
        with pytest.raises(HTTPInternalError):
            certs._build_download_bundle(chain, "fullchain", env.ca)
        return

    result = certs._build_download_bundle(chain, "fullchain", env.ca)
    certificates = x509.load_pem_x509_certificates(result.encode())
    assert len(certificates) == 3
    certificates[0].verify_directly_issued_by(certificates[1])
    certificates[1].verify_directly_issued_by(certificates[2])


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b"null",
        b"42",
        b'"text"',
        b"{}",
        b'{"cert_pem":null}',
        b'{"cert_pem":42}',
        b'{"cert_pem":""}',
        b"\xff",
        {"cert_pem": []},
    ],
)
async def test_custom_registry_corruption_is_an_explicit_storage_failure(env, raw):
    env.db.store["cert:custom:42"] = raw
    with pytest.raises(HTTPInternalError):
        await certs._load_custom_cert_record(42)
    assert env.db.store["cert:custom:42"] == raw
    env.ca.revoke_certificate.assert_not_awaited()
