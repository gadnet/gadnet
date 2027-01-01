from __future__ import annotations

import pytest


@pytest.fixture
def expected_patterns():
    return {
        "DEVICE_DATA": {
            "device_info:*",
            "device_session:*",
            "device_session:device:*",
            "device_session:cert:*",
            "device_auth_log:*",
            "nmap_scan:*",
            "nmap_scan_status:*",
            "cert_ip_binding:device:*",
            "cert_pin:device:*",
            "zone_assignment:device:*",
            "zone_transition:device:*",
        },
        "SESSION_DATA": {"session:*", "refresh_token:*"},
        "AUDIT_LOGS": {"audit_log:*", "gdpr_audit:*"},
        "SECURITY_EVENTS": {"security_event:*", "security_threat:*"},
        "GDPR_REQUESTS": {"gdpr_request:*", "gdpr_backup:*"},
        "CONSENT_RECORDS": {"user_consent:*"},
        "AUTHENTICATION": {
            "auth_attempt:*",
            "failed_attempts_user:*",
            "failed_attempts_ip:*",
            "failed_attempts_method:*",
        },
        "USER_PROFILE": {"users:*"},
    }


def _load_retention_manager_patterns():
    from api.infrastructure.persistence.retention_manager import (
        DataCategory,
        DataRetentionManager,
    )

    class _Stub:
        pass

    stub = _Stub()
    return DataCategory, lambda cat: DataRetentionManager._get_key_patterns(stub, cat)


def test_retention_patterns_match_databasekeys(expected_patterns):
    DataCategory, get_patterns = _load_retention_manager_patterns()

    for cat_name, must_contain in expected_patterns.items():
        cat = DataCategory[cat_name]
        actual = set(get_patterns(cat))
        missing = must_contain - actual
        assert not missing, (
            f"{cat_name}: retention sweeper missing patterns {missing}. "
            "Add them to _get_key_patterns or update DatabaseKeys.Patterns."
        )


def test_legacy_wrong_patterns_are_gone():
    DataCategory, get_patterns = _load_retention_manager_patterns()

    device = set(get_patterns(DataCategory.DEVICE_DATA))
    session = set(get_patterns(DataCategory.SESSION_DATA))

    assert "devices:*" not in device, (
        "Legacy prefix `devices:*` is back in DEVICE_DATA — this pattern "
        "doesn't exist in DatabaseKeys.Patterns and will silently match zero keys."
    )
    assert "sessions:*" not in session, (
        "Legacy prefix `sessions:*` is back in SESSION_DATA — the real prefix "
        "is `session:*` (singular) per DatabaseKeys.SESSION_PREFIX."
    )


def _bare_manager():
    from api.infrastructure.persistence.retention_manager import DataRetentionManager

    mgr = DataRetentionManager.__new__(DataRetentionManager)
    mgr._running = False
    mgr.cleanup_tasks = {}
    mgr.policies = {}
    mgr._scheduler_task = None
    return mgr


@pytest.mark.asyncio
async def test_retention_start_stop_lifecycle():
    import asyncio

    mgr = _bare_manager()

    async def _quick_scheduler():
        await asyncio.sleep(3600)

    mgr._main_cleanup_scheduler = _quick_scheduler

    await mgr.start()
    assert mgr._running is True
    assert mgr._scheduler_task is not None
    assert not mgr._scheduler_task.done()

    await mgr.stop()
    assert mgr._running is False
    assert mgr._scheduler_task is None
    assert mgr.cleanup_tasks == {}


@pytest.mark.asyncio
async def test_retention_start_is_idempotent():
    mgr = _bare_manager()

    async def _quick_scheduler():
        import asyncio

        await asyncio.sleep(3600)

    mgr._main_cleanup_scheduler = _quick_scheduler

    await mgr.start()
    first_task = mgr._scheduler_task
    await mgr.start()
    assert mgr._scheduler_task is first_task

    await mgr.stop()


def _validate_keys_access(user_context):
    from api.core.database import UnifiedDatabase

    class _Stub:
        pass

    return UnifiedDatabase._validate_keys_access(
        _Stub(), "auth_attempt:*", user_context
    )


def test_automated_cleanup_context_passes_key_enumeration_guard():
    automated_ctx = {
        "username": "system_retention_cleanup",
        "roles": ["admin", "system"],
        "is_super_admin": True,
        "automated_task": True,
        "task_type": "retention_cleanup",
    }

    assert _validate_keys_access(automated_ctx) is automated_ctx


def test_system_only_role_is_rejected_by_guard():
    with pytest.raises(PermissionError, match="Admin role required"):
        _validate_keys_access(
            {"username": "system_retention_cleanup", "roles": ["system"]}
        )
