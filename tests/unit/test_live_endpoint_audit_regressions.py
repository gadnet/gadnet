from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from api.auth.models import User


@pytest.fixture
def admin():
    return User(
        username="audit_admin",
        full_name="Test Admin",
        email="admin@example.test",
        hashed_password="not-a-credential",
        roles=["admin"],
    )


async def test_backup_health_uses_configured_directory_not_cwd(monkeypatch, tmp_path):
    from api.monitoring import health_check

    backup = tmp_path / "configured" / "backups"
    backup.mkdir(parents=True)
    (backup / "latest.enc").write_bytes(b"test-backup")
    unrelated = tmp_path / "working-directory"
    unrelated.mkdir()
    monkeypatch.chdir(unrelated)
    monkeypatch.setattr(health_check.get_config().database, "BACKUP_DIR", str(backup))
    data = {"services": {}}
    await health_check._check_backup_integrity(data)
    assert data["services"]["backups"]["status"] == "readable"
    assert data["services"]["backups"]["readable"] == 1
    assert data["services"]["backups"]["verified"] == 0


@pytest.mark.parametrize(
    "jobs", [{}, {"refresh-a": {"id": "refresh-a", "name": "Test job"}}]
)
def test_dns_scheduler_response_is_validated_by_fastapi(monkeypatch, admin, jobs):
    from api.admin.routes import dns_filter
    from api.auth.dependencies import get_current_user_from_request

    monkeypatch.setattr(dns_filter, "get_scheduled_jobs", AsyncMock(return_value=jobs))
    app = FastAPI()
    app.include_router(dns_filter.dns_filter_router, prefix="/admin/api")
    app.dependency_overrides[get_current_user_from_request] = lambda: admin
    with TestClient(app) as client:
        response = client.get("/admin/api/dns-filter/scheduler/jobs")
    assert response.status_code == 200
    assert response.json() == {
        "success": True,
        "jobs": list(jobs.values()),
        "total": len(jobs),
    }


async def test_emergency_status_refuses_other_admin_without_attribute_error(
    monkeypatch, admin
):
    from api.auth.emergency import endpoints
    from api.core.exceptions import HTTPAuthorizationError

    lookup = AsyncMock()
    monkeypatch.setattr(
        endpoints.security_manager, "get_admin_emergency_status", lookup
    )
    request = Request({"type": "http", "headers": [], "client": ("127.0.0.1", 1)})
    with pytest.raises(HTTPAuthorizationError):
        await endpoints.get_emergency_status("other_admin", request, admin)
    lookup.assert_not_awaited()


async def test_emergency_recovery_accepts_real_super_admin_role(monkeypatch, admin):
    from api.auth.emergency import endpoints

    super_admin = admin.model_copy(update={"roles": ["admin", "super_admin"]})
    monkeypatch.setattr(
        endpoints.security_manager, "_verify_admin_status", AsyncMock(return_value=True)
    )
    codes = AsyncMock(return_value=["test-recovery-code"])
    monkeypatch.setattr(endpoints.emergency_access, "generate_recovery_codes", codes)
    monkeypatch.setattr(endpoints.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        endpoints, "get_client_info", AsyncMock(return_value=("127.0.0.1", "test"))
    )
    request = Request({"type": "http", "headers": []})
    result = await endpoints.generate_recovery_codes(
        "other_admin", request, super_admin
    )
    assert result["success"] is True
    codes.assert_awaited_once_with("other_admin", 10)


@pytest.mark.parametrize("first_boot", [False, True])
async def test_real_portal_template_renders_privacy_context(monkeypatch, first_boot):
    from api.network.captive_portal import portal

    monkeypatch.setattr(portal, "is_first_boot", lambda: first_boot)

    def fallback(*_args, **_kwargs):
        raise AssertionError("The normal portal template must render")

    monkeypatch.setattr(
        portal.captive_portal_manager, "_get_fallback_portal_html", fallback
    )
    html = await portal.captive_portal_manager.serve_portal_page()
    assert "<!DOCTYPE html>" in html
    assert "Fallback template is being used" not in html


@pytest.mark.parametrize("redis_keys", [[], ["security_event:live"]])
async def test_primary_keys_do_not_read_or_resurrect_disk_backups(redis_keys):
    from api.core.database import UnifiedDatabase

    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database.redis_backend = SimpleNamespace(keys=AsyncMock(return_value=redis_keys))
    database.file_backend = SimpleNamespace(
        keys=AsyncMock(side_effect=AssertionError("disk backup read"))
    )
    database._try_redis_operation = AsyncMock(return_value=(True, redis_keys))
    keys = await database.keys("security_event:*", primary_only=True)
    assert set(keys) == set(redis_keys)
    database.file_backend.keys.assert_not_awaited()


async def test_primary_keys_keep_authorization_and_file_failover(admin):
    from api.core.database import UnifiedDatabase

    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database.redis_backend = SimpleNamespace(keys=AsyncMock())
    database.file_backend = SimpleNamespace(
        keys=AsyncMock(return_value=["users:saved"])
    )
    database._try_redis_operation = AsyncMock(return_value=(False, None))
    assert await database.keys("users:*", primary_only=True) == ["users:saved"]
    database.file_backend.keys.reset_mock()
    with pytest.raises(PermissionError):
        await database.keys(
            "users:*",
            primary_only=True,
            user_context={"username": "viewer", "roles": ["viewer"]},
        )
    database.file_backend.keys.assert_not_awaited()


async def test_integrity_never_decrypts_unrelated_history():
    from api.core.database import UnifiedDatabase

    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database._should_attempt_redis = AsyncMock(return_value=True)

    async def keys(pattern, **kwargs):
        assert pattern != "*", "Integrity must not decrypt all audit history"
        return ["users:a"] if pattern == "users:*" else []

    database.redis_backend = SimpleNamespace(
        client=SimpleNamespace(dbsize=AsyncMock(return_value=100_001)),
        keys=AsyncMock(side_effect=keys),
    )
    database.file_backend = SimpleNamespace(keys=AsyncMock(side_effect=keys))
    result = await database.data_integrity_check()
    assert result["status"] == "healthy"
    assert result["categories"]["users"]["in_sync"] is True
    assert result["file_key_count"] == 1
    assert result["file_key_count_scope"] == "critical_categories"
    assert database.file_backend.keys.await_count == 4


async def test_integrity_does_not_report_failed_redis_counts_as_healthy():
    from api.core.database import UnifiedDatabase

    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database._should_attempt_redis = AsyncMock(return_value=True)
    database.redis_backend = SimpleNamespace(
        client=SimpleNamespace(dbsize=AsyncMock(return_value=1)),
        keys=AsyncMock(side_effect=RuntimeError("unavailable")),
    )
    database.file_backend = SimpleNamespace(keys=AsyncMock(return_value=[]))
    result = await database.data_integrity_check()
    assert result["status"] == "error"
    assert "Redis key listing failed" in result["discrepancies"][0]


@pytest.mark.parametrize("connected", [False, True])
async def test_real_redis_enumeration_failure_uses_file_failover(connected):
    from api.core.database import RedisBackend, UnifiedDatabase

    backend = RedisBackend.__new__(RedisBackend)
    backend.client = (
        SimpleNamespace(
            scan=AsyncMock(side_effect=ConnectionError("offline")),
            keys=AsyncMock(side_effect=ConnectionError("offline")),
        )
        if connected
        else None
    )
    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database.redis_backend = backend
    database.file_backend = SimpleNamespace(
        keys=AsyncMock(return_value=["security_event:saved"])
    )

    async def try_operation(_name, operation):
        try:
            return True, await operation()
        except ConnectionError:
            return False, None

    database._try_redis_operation = try_operation
    assert await database.keys("security_event:*", primary_only=True) == [
        "security_event:saved"
    ]
    database.file_backend.keys.assert_awaited_once()
    assert await backend.keys("security_event:*") == []


async def test_integrity_real_backend_cannot_hide_failed_enumeration():
    from api.core.database import RedisBackend, UnifiedDatabase

    backend = RedisBackend.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        dbsize=AsyncMock(return_value=1),
        scan=AsyncMock(side_effect=ConnectionError("offline")),
        keys=AsyncMock(side_effect=ConnectionError("offline")),
    )
    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database.redis_backend = backend
    database.file_backend = SimpleNamespace(keys=AsyncMock(return_value=[]))
    database._should_attempt_redis = AsyncMock(return_value=True)
    result = await database.data_integrity_check()
    assert result["status"] == "error"
    assert "Redis key listing failed" in result["discrepancies"][0]


async def test_primary_and_combined_counts_never_share_cached_results():
    from api.core.database import UnifiedDatabase

    database = UnifiedDatabase.__new__(UnifiedDatabase)

    async def keys(_pattern, **kwargs):
        return (
            ["users:live"]
            if kwargs.get("primary_only")
            else ["users:live", "users:backup"]
        )

    database.keys = AsyncMock(side_effect=keys)
    assert await database.count_keys("users:*", primary_only=True) == 1
    assert await database.count_keys("users:*") == 2
    assert await database.count_keys("users:*", primary_only=True) == 1
    assert database.keys.await_count == 2


async def test_compliance_uses_primary_and_bounded_value_reads(monkeypatch):
    from api.admin.dashboards import compliance

    records = [f"security_event:{index}" for index in range(1201)]

    async def values(batch):
        assert len(batch) <= 500
        return [{"severity": "low"} for _ in batch]

    database = SimpleNamespace(
        keys=AsyncMock(return_value=records), mget=AsyncMock(side_effect=values)
    )
    monkeypatch.setattr(compliance, "db", database)
    result = await compliance.ComplianceDashboardManager()._fetch_prefix_values(
        "security_event:*"
    )
    assert len(result) == 1201
    database.keys.assert_awaited_once_with(
        "security_event:*", primary_only=True, scan_count=500
    )
    assert database.mget.await_count == 3


async def test_inventory_batches_records_without_per_record_reads(monkeypatch, admin):
    import importlib

    from api.infrastructure.persistence import retention_manager as module

    module = importlib.import_module("api.infrastructure.persistence.retention_manager")
    category = list(module.DataCategory)[0]
    records = [f"fixture:{index}" for index in range(1201)]

    async def keys(pattern, **kwargs):
        assert kwargs["primary_only"] is True
        assert kwargs["user_context"]["roles"] == ["admin"]
        return records if pattern == "fixture:*" else []

    async def mget(batch):
        assert len(batch) <= 500
        return [{"created_at": datetime.now(UTC).isoformat()} for _ in batch]

    database = SimpleNamespace(
        keys=AsyncMock(side_effect=keys),
        mget=AsyncMock(side_effect=mget),
        get=AsyncMock(side_effect=AssertionError("per-record read")),
    )
    monkeypatch.setattr(module, "db", database)
    manager = module.DataRetentionManager()
    monkeypatch.setattr(
        manager,
        "_get_key_patterns",
        lambda item: ["fixture:*" if item == category else "empty:*"],
    )
    inventory = await manager.get_data_inventory(admin)
    assert inventory[category.value]["total_items"] == 1201
    assert inventory[category.value]["age_distribution"]["0-7_days"] == 1201
    assert database.mget.await_count == 3
    database.get.assert_not_awaited()


def test_persistence_finds_the_actual_boot_archive(monkeypatch, tmp_path):
    from api.admin.routes import maintenance

    boot = tmp_path / "boot"
    boot.mkdir()
    (boot / "gadnet.apkovl.tar.gz").write_bytes(b"test-only-archive")
    monkeypatch.setattr(maintenance, "_MEDIA_ROOT", str(tmp_path / "media"))
    monkeypatch.setattr(maintenance, "_BOOT_ROOT", str(boot))
    monkeypatch.setattr(maintenance.socket, "gethostname", lambda: "gadnet.lan")
    monkeypatch.setattr(
        maintenance,
        "_get_system_value",
        lambda key, default, *_: (
            str(tmp_path / "configured") if key == "BOOT_MEDIA_PATH" else default
        ),
    )
    assert maintenance._persistence()["available"] is True


def test_documented_errors_accept_the_existing_runtime_shapes():
    from pydantic import TypeAdapter

    from api.infrastructure.errors.envelope import (
        NotFoundEnvelope,
        SetupExpiredEnvelope,
        SetupPinUnavailableEnvelope,
        ValidationEnvelope,
    )

    TypeAdapter(NotFoundEnvelope).validate_python(
        {"error": "NOT_FOUND", "message": "Resource not found"}
    )
    TypeAdapter(NotFoundEnvelope).validate_python(
        {"detail": {"message": "Resource not found", "error_reference": "GAD-404-TEST"}}
    )
    SetupPinUnavailableEnvelope.model_validate(
        {"expires_at": None, "remaining_seconds": 0, "message": "No active PIN"}
    )
    SetupExpiredEnvelope.model_validate(
        {"completed": False, "is_expired": True, "message": "Expired"}
    )
    ValidationEnvelope.model_validate(
        {"detail": {"message": "Mode is off", "error_reference": "VAL-001-TEST"}}
    )
    ValidationEnvelope.model_validate(
        {"detail": [{"loc": ["path", "id"], "msg": "Invalid", "type": "value_error"}]}
    )


def test_openapi_covers_all_eight_reported_error_contracts():
    import json

    from api.app_factory import create_app

    schema = create_app().openapi()
    cases = [
        ("/admin/api/pin-status/{setup_id}", "404", "SetupPinUnavailableEnvelope"),
        ("/admin/api/setup/status/{setup_id}", "404", "SetupExpiredEnvelope"),
        ("/admin/api/devices/scan/{scan_id}", "404", "PublicNotFoundEnvelope"),
        (
            "/admin/api/dns-filter/category-sources/{source_id}",
            "404",
            "PublicNotFoundEnvelope",
        ),
        (
            "/admin/api/tls-fingerprint/entries/{entry_id}",
            "404",
            "PublicNotFoundEnvelope",
        ),
        (
            "/admin/api/network-map/connection-rules/{rule_id}/audit",
            "404",
            "PublicNotFoundEnvelope",
        ),
        ("/admin/api/sni-mode/observations", "422", "ValidationEnvelope"),
        ("/api/compliance/dashboard/metrics/{category}", "422", "ValidationEnvelope"),
    ]
    for path, code, model in cases:
        response = schema["paths"][path]["get"]["responses"][code]
        assert model in json.dumps(response), (path, code, response)
