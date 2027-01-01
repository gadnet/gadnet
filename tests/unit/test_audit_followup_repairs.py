from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from api.auth.models import User
from api.core.database import UnifiedDatabase


def user():
    return User(
        username="audit-admin",
        full_name="Audit",
        email="audit@example.test",
        hashed_password="test-only",
        roles=["admin"],
    )


async def test_cached_counts_keep_permissions_and_recheck_revoked_roles():
    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database._collect_keys_from_backends = AsyncMock(
        return_value={"users:a", "users:b"}
    )
    assert await database.count_keys("users:*") == 2
    context = {"username": "audit-admin", "roles": ["admin"], "is_super_admin": False}
    assert await database.count_keys("users:*", user_context=context) == 0
    context["is_super_admin"] = True
    assert await database.count_keys("users:*", user_context=context) == 2
    context["roles"] = []
    with pytest.raises(PermissionError):
        await database.count_keys("users:*", user_context=context)
    assert database._collect_keys_from_backends.await_count == 3


async def test_count_cache_reuses_an_initialized_empty_dictionary():
    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database._count_keys_cache = {}
    database.keys = AsyncMock(return_value=["audit_log:1"])
    assert await database.count_keys("audit_log:*") == 1
    assert await database.count_keys("audit_log:*") == 1
    database.keys.assert_awaited_once()
    database.keys.side_effect = PermissionError("revoked")
    with pytest.raises(PermissionError):
        await database.count_keys("audit_log:*", ttl_seconds=0)


async def test_integrity_reports_real_corrupt_file_instead_of_healthy_empty(tmp_path):
    from api.core.exceptions import SecurityError
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set("users:broken", {"username": "broken"})
    backend._get_file_path("users:broken").write_bytes(b"not-encrypted-data")
    with pytest.raises(SecurityError):
        await backend.keys("users:*", strict=True)
    assert backend._get_file_path("users:broken").read_bytes() == b"not-encrypted-data"
    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database.file_backend = backend
    database.redis_backend = SimpleNamespace(
        client=SimpleNamespace(dbsize=AsyncMock(return_value=0)),
        keys=AsyncMock(return_value=[]),
    )
    database._should_attempt_redis = AsyncMock(return_value=True)
    result = await database.data_integrity_check()
    assert result["status"] == "error"
    assert "File key listing failed" in result["discrepancies"][0]
    assert backend._get_file_path("users:broken").read_bytes() == b"not-encrypted-data"


async def test_strict_file_keys_do_not_hide_unreadable_category(monkeypatch, tmp_path):
    from api.infrastructure.persistence import encrypted_file_backend as mod

    directory = tmp_path / "users"
    directory.mkdir()
    backend = mod.EncryptedFileBackend.__new__(mod.EncryptedFileBackend)
    backend.data_dir = tmp_path
    original = mod.os.scandir

    def unreadable(path):
        if str(path) == str(directory):
            raise PermissionError("unreadable test category")
        return original(path)

    monkeypatch.setattr(mod.os, "scandir", unreadable)
    assert await backend.keys("users:*") == []
    with pytest.raises(PermissionError):
        await backend.keys("users:*", strict=True)


async def test_integrity_does_not_claim_health_without_redis():
    database = UnifiedDatabase.__new__(UnifiedDatabase)
    database.redis_backend = None
    database.file_backend = SimpleNamespace(keys=AsyncMock(return_value=[]))
    database._should_attempt_redis = AsyncMock(return_value=False)
    result = await database.data_integrity_check()
    assert result["status"] == "degraded"
    assert not any(category["in_sync"] for category in result["categories"].values())


async def test_super_admin_emergency_counts_use_requested_account(monkeypatch):
    from api.auth.emergency import endpoints

    actor = user().model_copy(update={"roles": ["admin", "super_admin"]})
    lookup = AsyncMock(
        return_value={
            "recovery_codes": [{"used": False}, {"used": True}],
            "certificate_serials": ["test-serial"],
        }
    )
    monkeypatch.setattr(endpoints, "db", SimpleNamespace(get_user_safe=lookup))
    monkeypatch.setattr(
        endpoints.security_manager,
        "get_admin_emergency_status",
        AsyncMock(
            return_value={
                "admin_id": "other-admin",
                "daily_usage": 0,
                "daily_limit": 3,
                "remaining_uses": 3,
                "time_window_available": True,
                "is_locked": False,
            }
        ),
    )
    result = await endpoints.get_emergency_status(
        "other-admin", Request({"type": "http", "headers": []}), actor
    )
    lookup.assert_awaited_once_with("other-admin")
    assert result.recovery_codes_available == 1 and result.certificates_available == 1


def test_response_validation_is_server_failure_without_returning_private_values():
    from api.infrastructure.middleware.error import ErrorHandlingMiddleware

    middleware = ErrorHandlingMiddleware()
    middleware.error_handler = None
    app = FastAPI()
    app.middleware("http")(middleware)

    @app.get("/broken", response_model=dict[str, int])
    async def broken():
        return {"authentication": "private-value-do-not-return"}

    @app.get("/input")
    async def valid_input(value: int):
        return {"value": value}

    with TestClient(app) as client:
        response = client.get("/broken")
        assert response.status_code == 500
        assert response.json()["error"] == "Internal server error"
        assert "private-value" not in response.text
        assert client.get("/input?value=bad").status_code == 422


@pytest.mark.parametrize("super_admin", [False, True])
async def test_inventory_deduplicates_overlapping_patterns_and_scan_repeats(
    monkeypatch, super_admin
):
    from api.infrastructure.persistence import retention_manager as mod

    category = mod.DataCategory.DEVICE_DATA
    manager = mod.DataRetentionManager()
    monkeypatch.setattr(mod, "DataCategory", [category])
    monkeypatch.setattr(
        manager,
        "_get_key_patterns",
        lambda _: ["device_session:*", "device_session:device:*"],
    )
    database = SimpleNamespace(
        keys=AsyncMock(
            return_value=["device_session:device:a", "device_session:device:a"]
        ),
        mget=AsyncMock(return_value=[{"timestamp": "2026-10-01T00:00:00+00:00"}]),
    )
    monkeypatch.setattr(mod, "db", database)
    actor = user().model_copy(
        update={"roles": ["admin", "super_admin"] if super_admin else ["admin"]}
    )
    result = await manager.get_data_inventory(actor)
    assert result[category.value]["total_items"] == 1
    database.mget.assert_awaited_once_with(["device_session:device:a"])
    assert (
        database.keys.await_args.kwargs["user_context"]["is_super_admin"] is super_admin
    )


@pytest.mark.parametrize("failed", [False, True])
async def test_dashboard_reads_inventory_once_even_when_empty_or_unavailable(
    monkeypatch, failed
):
    from api.admin.dashboards import compliance

    inventory = AsyncMock(return_value={})
    if failed:
        inventory.side_effect = RuntimeError("inventory unavailable")
    monkeypatch.setattr(
        compliance,
        "retention_manager",
        SimpleNamespace(
            get_data_inventory=inventory,
            get_retention_status=AsyncMock(return_value={"policies": {}}),
        ),
    )
    manager = compliance.ComplianceDashboardManager()
    monkeypatch.setattr(manager, "_fetch_prefix_values", AsyncMock(return_value=[]))
    for name in [
        "_get_gdpr_metrics",
        "_get_security_compliance",
        "_get_audit_summary",
        "_get_recent_activities",
        "_get_compliance_trends",
        "_get_action_items",
    ]:
        monkeypatch.setattr(manager, name, AsyncMock(return_value={}))
    for name in [
        "_calculate_gdpr_score",
        "_calculate_security_score",
        "_calculate_audit_score",
    ]:
        monkeypatch.setattr(manager, name, AsyncMock(return_value=100))
    result = await manager.get_dashboard_data(user())
    inventory.assert_awaited_once()
    if failed:
        assert result["overview"] == result["retention_status"] == {}
    else:
        assert result["overview"]["retention_score"] == 100
        assert result["retention_status"]["total_data_items"] == 0


async def test_retention_statistics_use_one_batch_with_stable_day_order(monkeypatch):
    from api.infrastructure.persistence import retention_manager as mod

    category = mod.DataCategory.DEVICE_DATA
    manager = mod.DataRetentionManager()
    monkeypatch.setattr(mod, "DataCategory", [category])
    values = [{"deleted": 1}, None, {"deleted": 2}, None, None, None, None]
    database = SimpleNamespace(
        mget=AsyncMock(return_value=values),
        keys=AsyncMock(return_value=[]),
        get=AsyncMock(),
    )
    monkeypatch.setattr(mod, "db", database)
    result = await manager.get_retention_status(user())
    assert result["statistics"][category.value] == [{"deleted": 1}, {"deleted": 2}]
    assert len(database.mget.await_args.args[0]) == 7
    database.mget.assert_awaited_once()
    database.get.assert_not_awaited()


async def test_missing_historical_measurements_are_not_replaced_with_sample_data():
    from api.admin.dashboards.compliance import ComplianceDashboardManager

    manager = ComplianceDashboardManager()
    trends = await manager._get_compliance_trends(user())
    assert trends["available"] is False
    assert len(trends["dates"]) == 30
    for name in ["compliance_scores", "gdpr_requests", "security_events", "data_items"]:
        assert trends[name] == []
    assert "<svg" not in manager._generate_trend_svg(trends)
