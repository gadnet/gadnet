from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.certificates import device_service, internal_ca
from api.core import database
from api.network.dns_filter import local_records


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Pokaż rejestr certyfikatów CA", "get_issued_certificate_inventory"),
        ("Show the CA certificate ledger", "get_issued_certificate_inventory"),
        ("Pokaż certyfikaty domen lokalnych", "get_local_certificate_inventory"),
        ("Show local domain certificates", "get_local_certificate_inventory"),
        (
            "Pokaż certyfikaty usług urządzeń",
            "get_device_service_certificate_inventory",
        ),
        (
            "Show device service certificates",
            "get_device_service_certificate_inventory",
        ),
        ("Czy mam kopie CA?", "get_ca_backup_inventory"),
        ("Show CA backups", "get_ca_backup_inventory"),
    ],
)
def test_certificate_inventory_intents(question, expected):
    command = quick_plan_request(question, "admin")
    assert command is not None and command.operation == expected


@pytest.mark.parametrize(
    "question",
    ["Pokaż certyfikat o numerze seryjnym 123", "Show certificate serial 123"],
)
def test_certificate_detail_uses_explicit_serial(question):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.target) == (
        "get_issued_certificate_detail",
        "123",
    )


async def test_certificate_detail_reports_status_and_storage_outcomes(monkeypatch):
    expired = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    lookup = AsyncMock(
        side_effect=[
            {"status": "active", "expiry_date": expired, "cn": "private name"},
            {
                "status": "revoked",
                "expiry_date": expired,
                "private_key": "private material",
            },
            {"status": "revoked"},
            None,
            OSError("private filename"),
        ]
    )
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(get_certificate_by_serial=lookup),
    )
    primary = SimpleNamespace(
        mget_primary=AsyncMock(
            side_effect=[
                [None],
                [{"attempts": 2}],
                ConnectionError("private connection"),
            ]
        ),
        absence_confirmed_primary=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(database, "get_db", lambda: primary)
    operation = "get_issued_certificate_detail"

    expired_response = await read_status(operation, "en", target="000123")
    assert expired_response.success and expired_response.details == {
        "serial_number": "123",
        "recorded_status": "expired",
        "expiry_date": expired[:10],
        "network_cleanup_pending": False,
    }
    assert "private" not in expired_response.model_dump_json()
    lookup.assert_awaited_once_with(123, strict=True)
    primary.absence_confirmed_primary.assert_awaited_once_with(
        "cert_revocation_pending:123"
    )
    revoked = await read_status(operation, "pl", target="123")
    assert revoked.success and revoked.details["recorded_status"] == "revoked"
    assert revoked.details["network_cleanup_pending"] is True
    assert "private" not in revoked.model_dump_json()
    partial = await read_status(operation, "en", target="123")
    assert partial.success and partial.details["network_cleanup_pending"] is None
    assert "cleanup status is unavailable" in partial.message
    missing = await read_status(operation, "en", target="123")
    failed = await read_status(operation, "en", target="123")
    assert not missing.success and "was not found" in missing.message
    assert (
        not failed.success
        and "unavailable" in failed.message
        and "private" not in failed.message
    )


async def test_certificate_sources_and_status_counts(monkeypatch):
    now = datetime.now(UTC)
    active = (now + timedelta(days=1)).isoformat()
    expired = (now - timedelta(days=1)).isoformat()
    list_issued = AsyncMock(
        return_value={
            "certificates": {
                "111": {"status": "active", "expiry_date": active},
                "222": {
                    "status": "active",
                    "expiry_date": expired,
                    "common_name": "secret.example",
                },
                "333": {"status": "revoked"},
                "444": {"status": "active", "expiry_date": "bad"},
            }
        }
    )
    list_local = AsyncMock(
        return_value=[
            SimpleNamespace(status="needs_renew", cert_expiry=None),
            SimpleNamespace(status="active", cert_expiry=now - timedelta(days=1)),
        ]
    )
    list_device = AsyncMock(
        return_value=[
            {"status": "expired", "device_mac": "secret"},
            {"status": "active", "expiry_date": active},
        ]
    )
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(list_certificates=list_issued),
    )
    monkeypatch.setattr(
        local_records,
        "get_local_dns_manager",
        lambda: SimpleNamespace(list_records=list_local),
    )
    monkeypatch.setattr(
        device_service,
        "get_device_service_cert_issuer",
        lambda: SimpleNamespace(list_certs=list_device),
    )
    monkeypatch.setattr(device_service, "device_service_certs_enabled", lambda: False)

    issued = await read_status("get_issued_certificate_inventory", "en")
    local = await read_status("get_local_certificate_inventory", "pl")
    device = await read_status("get_device_service_certificate_inventory", "en")
    assert issued.details == {
        "certificate_records": 4,
        "status_counts": {
            "active": 1,
            "expired": 1,
            "revoked": 1,
            "unknown": 1,
        },
    }
    assert local.details == {
        "certificate_records": 2,
        "status_counts": {"needs_renew": 1, "expired": 1},
    }
    assert device.details == {
        "certificate_records": 2,
        "status_counts": {"expired": 1, "active": 1},
        "issuance_enabled": False,
    }
    for reply in (issued, local, device):
        assert reply.success and "secret" not in reply.model_dump_json()
    list_issued.assert_awaited_once_with(strict=True)
    list_local.assert_awaited_once_with(primary_only=True)
    list_device.assert_awaited_once_with(strict=True)
    list_local.side_effect = OSError("private failure")
    assert not (await read_status("get_local_certificate_inventory", "en")).success


async def test_ca_backup_directory_dates_and_unavailability(monkeypatch):
    list_backups = AsyncMock(
        return_value=[
            {"timestamp": "private-unrecognized", "included": ["private"]},
            {"timestamp": "20261107_144502", "included": ["private"]},
        ]
    )
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(list_ca_backups=list_backups),
    )
    result = await read_status("get_ca_backup_inventory", "en")
    assert result.success and result.details == {
        "latest_directory_at": "2026-11-07T14:45:02+00:00",
        "directory_count": 2,
    }
    assert "private" not in result.model_dump_json()
    list_backups.assert_awaited_once_with(strict=True)
    list_backups.return_value = []
    empty = await read_status("get_ca_backup_inventory", "pl")
    assert empty.success and empty.details == {"directory_count": 0}
    list_backups.side_effect = PermissionError("private")
    unavailable = await read_status("get_ca_backup_inventory", "pl")
    assert not unavailable.success and not unavailable.details
