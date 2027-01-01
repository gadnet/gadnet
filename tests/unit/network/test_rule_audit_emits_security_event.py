from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkMapService,
    Protocol,
    TrafficDirection,
)


def _sample_rule(rule_type=ConnectionType.BLOCK_COMMUNICATION) -> ConnectionRule:
    return ConnectionRule(
        rule_id=str(uuid4())[:8],
        rule_type=rule_type,
        from_device="AA:BB:CC:DD:EE:01",
        to_device="AA:BB:CC:DD:EE:02",
        ports=[443],
        protocols=[Protocol.TCP],
        direction=TrafficDirection.FROM_TO,
        created_by="admin",
        created_at=datetime.now(UTC),
    )


@pytest.mark.asyncio
async def test_log_rule_creation_emits_canonical_security_event():
    service = NetworkMapService()
    rule = _sample_rule()

    with patch.object(
        service, "_log_rule_audit", new=AsyncMock(return_value="audit-id-1")
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new_callable=AsyncMock,
    ) as audit_mock:
        await service._log_rule_creation(rule, admin_user="admin1")

    audit_mock.assert_awaited_once()
    kwargs = audit_mock.call_args.kwargs
    assert kwargs["event_type"] == "device_connection_rule_created"
    assert kwargs["username"] == "admin1"
    assert kwargs["severity"] == "medium"
    assert kwargs["details"]["rule_id"] == rule.rule_id
    assert kwargs["details"]["from_device"] == rule.from_device
    assert kwargs["details"]["to_device"] == rule.to_device


@pytest.mark.asyncio
async def test_cross_zone_allow_emits_high_severity():
    service = NetworkMapService()
    rule = _sample_rule(rule_type=ConnectionType.ALLOW_COMMUNICATION)

    with patch.object(
        service, "_log_rule_audit", new=AsyncMock(return_value="audit-id-2")
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new_callable=AsyncMock,
    ) as audit_mock:
        await service._log_rule_creation(rule, admin_user="admin1")

    kwargs = audit_mock.call_args.kwargs
    assert kwargs["severity"] == "high"


@pytest.mark.asyncio
async def test_log_rule_deletion_emits_canonical_security_event():
    service = NetworkMapService()
    rule = _sample_rule()

    with patch.object(
        service, "_log_rule_audit", new=AsyncMock(return_value="audit-id-3")
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new_callable=AsyncMock,
    ) as audit_mock:
        await service._log_rule_deletion(rule, admin_user="admin1")

    audit_mock.assert_awaited_once()
    kwargs = audit_mock.call_args.kwargs
    assert kwargs["event_type"] == "device_connection_rule_deleted"
    assert kwargs["username"] == "admin1"
    assert kwargs["severity"] == "medium"


@pytest.mark.asyncio
async def test_event_type_uses_device_prefix_for_sse_routing():
    service = NetworkMapService()
    rule = _sample_rule()

    with patch.object(
        service, "_log_rule_audit", new=AsyncMock(return_value="x")
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new_callable=AsyncMock,
    ) as audit_mock:
        await service._log_rule_creation(rule, admin_user="admin1")
        await service._log_rule_deletion(rule, admin_user="admin1")

    types = [c.kwargs["event_type"] for c in audit_mock.call_args_list]
    assert all(t.startswith("device_") for t in types)


@pytest.mark.asyncio
async def test_audit_failure_does_not_break_rule_logging():
    service = NetworkMapService()
    rule = _sample_rule()
    rule_audit_mock = AsyncMock(return_value="audit-id-4")

    with patch.object(service, "_log_rule_audit", new=rule_audit_mock), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        await service._log_rule_creation(rule, admin_user="admin1")

    rule_audit_mock.assert_awaited_once()


@pytest.mark.asyncio
async def test_reorder_records_the_priority_swap(monkeypatch):
    import contextlib

    from api.network.ui import network_map as module
    from api.network.ui.network_map import RuleAuditAction

    first, second = _sample_rule(), _sample_rule()
    first.priority, second.priority = 10, 20
    store = {
        f"connection_rule:{r.rule_id}": r.model_dump(mode="json")
        for r in (first, second)
    }

    class _Db:
        async def get(self, key):
            return store.get(key)

        async def set(self, key, value, *a, **k):
            store[key] = value
            return True

    monkeypatch.setattr(module, "db", _Db())
    service = NetworkMapService()
    monkeypatch.setattr(
        service, "_fetch_all_connection_rules", AsyncMock(return_value=[first, second])
    )
    monkeypatch.setattr(service, "_get_scope_lock", lambda: contextlib.nullcontext())
    monkeypatch.setattr(service, "_invalidate_network_map_cache", AsyncMock())

    with patch.object(
        service, "_log_rule_audit", new=AsyncMock(return_value="audit-id-3")
    ) as rule_audit, patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new_callable=AsyncMock,
    ) as audit_mock:
        await service.reorder_connection_rule(second.rule_id, "up", "admin1")

    assert rule_audit.await_args.args[1] == RuleAuditAction.UPDATE
    kwargs = audit_mock.call_args.kwargs
    assert kwargs["event_type"] == "device_connection_rule_reordered"
    assert kwargs["username"] == "admin1"
    assert kwargs["details"]["rule_id"] == second.rule_id
    assert kwargs["details"]["swapped_with"] == first.rule_id
    assert kwargs["details"]["priority"] == 10
