from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core.database_keys import DatabaseKeys
from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkMapService,
    NetworkSecurityValidator,
    network_map_service,
    rebuild_rule_by_device_index,
)

class TestWrapInternalErrorMigration:

    def _is_wrapped(self, fn) -> bool:
        return hasattr(fn, "__wrapped__")

    def test_get_network_map_decorated(self):
        assert self._is_wrapped(NetworkMapService.get_network_map), (
            "Iter 5 D-DRY-1: NetworkMapService.get_network_map must be "
            "@wrap_internal_error-decorated (drop the manual try/except)."
        )

    def test_update_device_decorated(self):
        assert self._is_wrapped(
            NetworkMapService.update_device
        ), "Iter 5 D-DRY-1: NetworkMapService.update_device must be decorated."

    def test_update_device_position_decorated(self):
        assert self._is_wrapped(
            NetworkMapService.update_device_position
        ), "Iter 5 D-DRY-1: update_device_position must be decorated."

    def test_bulk_update_positions_decorated(self):
        assert self._is_wrapped(NetworkMapService.bulk_update_positions), (
            "Iter 5 D-DRY-1: bulk_update_positions must be decorated. "
            "The async-with-lock body lives inside the wrapped function "
            "so the decorator and the lock compose cleanly."
        )

    def test_delete_connection_rule_decorated(self):
        assert self._is_wrapped(
            NetworkMapService.delete_connection_rule
        ), "Iter 5 D-DRY-1: delete_connection_rule must be decorated."

    def test_get_device_route_decorated(self):
        from api.network.ui.network_map import get_device

        assert self._is_wrapped(
            get_device
        ), "Iter 5 D-DRY-1: route-level get_device must be decorated."

    @pytest.mark.asyncio
    async def test_bulk_update_positions_lock_still_acquired(self):
        service = NetworkMapService()
        db_mock = MagicMock()
        db_mock.mget = AsyncMock(return_value=[])
        db_mock.pipeline = MagicMock(
            return_value=MagicMock(
                set=MagicMock(),
                execute=AsyncMock(return_value=[]),
            )
        )
        with (
            patch("api.network.ui.network_map.db", db_mock),
            patch.object(service, "_invalidate_network_map_cache", new=AsyncMock()),
        ):
            result = await service.bulk_update_positions([], "admin")

        assert result.updated_count == 0
        assert (
            not service._bulk_update_lock.locked()
        ), "Lock must be released after the wrapped method returns."


class TestRuleByDeviceIndex:

    @pytest.mark.asyncio
    async def test_create_rule_adds_to_both_endpoint_sets(self):
        service = NetworkMapService()
        from_mac = "aa:bb:cc:dd:ee:01"
        to_mac = "aa:bb:cc:dd:ee:02"

        db_mock = MagicMock()
        db_mock.get = AsyncMock(return_value=None)
        db_mock.set = AsyncMock(return_value=True)
        db_mock.sadd = AsyncMock(return_value=1)

        from api.network.ui.network_map import ConnectionRuleRequest

        request = ConnectionRuleRequest(
            from_device=from_mac,
            to_device=to_mac,
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[443],
        )

        validation_mock = AsyncMock(
            return_value=type(
                "V", (), {"is_valid": True, "warnings": [], "errors": []}
            )()
        )

        with (
            patch("api.network.ui.network_map.db", db_mock),
            patch.object(
                service.security_validator,
                "validate_connection_rule",
                new=validation_mock,
            ),
            patch.object(
                service,
                "_apply_connection_firewall_rules",
                new=AsyncMock(return_value=[]),
            ),
            patch.object(service, "_log_rule_creation", new=AsyncMock()),
            patch.object(service, "_invalidate_network_map_cache", new=AsyncMock()),
        ):
            await service.create_connection_rule(request, "admin")

        sadd_calls = [c.args for c in db_mock.sadd.await_args_list]
        sadd_keys = [c[0] for c in sadd_calls]
        assert (
            DatabaseKeys.connection_rule_by_device_key(from_mac) in sadd_keys
        ), f"Iter 5 D-PERF-1: from_device set missing from sadd. Calls={sadd_calls}"
        assert (
            DatabaseKeys.connection_rule_by_device_key(to_mac) in sadd_keys
        ), f"Iter 5 D-PERF-1: to_device set missing from sadd. Calls={sadd_calls}"

    @pytest.mark.asyncio
    async def test_delete_rule_removes_from_both_endpoint_sets(self):
        service = NetworkMapService()
        from_mac = "aa:bb:cc:dd:ee:11"
        to_mac = "aa:bb:cc:dd:ee:12"

        rule = ConnectionRule(
            rule_id="conn_del",
            from_device=from_mac,
            to_device=to_mac,
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[80],
            created_by="admin",
        )

        db_mock = MagicMock()
        db_mock.get = AsyncMock(return_value=rule.model_dump())
        db_mock.delete = AsyncMock(return_value=1)
        db_mock.srem = AsyncMock(return_value=1)

        with (
            patch("api.network.ui.network_map.db", db_mock),
            patch.object(
                service, "_cleanup_connection_firewall_rules", new=AsyncMock()
            ),
            patch.object(service, "_log_rule_deletion", new=AsyncMock()),
            patch.object(service, "_invalidate_network_map_cache", new=AsyncMock()),
        ):
            await service.delete_connection_rule("conn_del", "admin")

        srem_keys = [c.args[0] for c in db_mock.srem.await_args_list]
        assert (
            DatabaseKeys.connection_rule_by_device_key(from_mac) in srem_keys
        ), f"D-PERF-1: srem missed from_device set. Calls={srem_keys}"
        assert (
            DatabaseKeys.connection_rule_by_device_key(to_mac) in srem_keys
        ), f"D-PERF-1: srem missed to_device set. Calls={srem_keys}"

    @pytest.mark.asyncio
    async def test_check_rule_conflicts_uses_smembers_not_keys(self):
        validator = NetworkSecurityValidator()
        new_rule = ConnectionRule(
            rule_id="conn_new",
            from_device="aa:bb:cc:dd:ee:21",
            to_device="aa:bb:cc:dd:ee:22",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[443],
            created_by="admin",
        )

        db_mock = MagicMock()
        db_mock.smembers = AsyncMock(return_value={"conn_existing"})
        existing = ConnectionRule(
            rule_id="conn_existing",
            from_device="aa:bb:cc:dd:ee:21",
            to_device="aa:bb:cc:dd:ee:22",
            rule_type=ConnectionType.BLOCK_COMMUNICATION,
            ports=[443],
            created_by="admin",
        )
        db_mock.mget = AsyncMock(return_value=[existing.model_dump()])
        db_mock.keys = AsyncMock(return_value=[])

        with patch("api.network.ui.network_map.db", db_mock):
            result = await validator._check_rule_conflicts(new_rule)

        assert db_mock.keys.await_count == 0, (
            "Iter 5 D-PERF-1: _check_rule_conflicts must NOT scan "
            "connection_rule:* anymore — it uses the reverse index."
        )
        assert (
            db_mock.smembers.await_count == 2
        ), "smembers should be called once per endpoint."
        assert db_mock.mget.await_count == 1
        assert not result.is_valid

    @pytest.mark.asyncio
    async def test_check_rule_conflicts_empty_index_means_no_conflict(self):
        validator = NetworkSecurityValidator()
        rule = ConnectionRule(
            rule_id="conn_first",
            from_device="aa:bb:cc:dd:ee:31",
            to_device="aa:bb:cc:dd:ee:32",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[80],
            created_by="admin",
        )

        db_mock = MagicMock()
        db_mock.smembers = AsyncMock(return_value=set())
        db_mock.mget = AsyncMock(return_value=[])
        db_mock.keys = AsyncMock(return_value=[])

        with patch("api.network.ui.network_map.db", db_mock):
            result = await validator._check_rule_conflicts(rule)

        assert (
            result.is_valid
        ), "Empty index = no candidate rules = trivially no conflict."
        assert (
            db_mock.mget.await_count == 0
        ), "mget should be skipped when both sets are empty."


class TestPruneExpiredRules:

    @pytest.mark.asyncio
    async def test_prune_delegates_to_get_active_rules(self):
        service = NetworkMapService()
        get_active_mock = AsyncMock(return_value=[])
        with patch.object(service, "_get_active_connection_rules", new=get_active_mock):
            count = await service.prune_expired_rules()
        assert count == 0
        get_active_mock.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_prune_returns_active_count(self):
        service = NetworkMapService()
        active = [
            ConnectionRule(
                rule_id="r1",
                from_device="aa:bb:cc:dd:ee:01",
                to_device="aa:bb:cc:dd:ee:02",
                rule_type=ConnectionType.ALLOW_COMMUNICATION,
                ports=[80],
                created_by="admin",
            )
        ]
        with patch.object(
            service,
            "_get_active_connection_rules",
            new=AsyncMock(return_value=active),
        ):
            count = await service.prune_expired_rules()
        assert count == 1

    @pytest.mark.asyncio
    async def test_rebuild_index_is_idempotent(self):
        db_mock = MagicMock()
        db_mock.exists = AsyncMock(return_value=True)
        db_mock.keys = AsyncMock(return_value=["should_not_be_read"])
        db_mock.get = AsyncMock(return_value=None)
        db_mock.sadd = AsyncMock(return_value=0)
        db_mock.set = AsyncMock(return_value=True)

        with patch("api.network.ui.network_map.db", db_mock):
            count = await rebuild_rule_by_device_index()

        assert count == 0
        db_mock.exists.assert_awaited_once_with("connection_rule_index_rebuilt")
        assert db_mock.keys.await_count == 0
        assert db_mock.sadd.await_count == 0

    @pytest.mark.asyncio
    async def test_rebuild_index_first_run_populates_sets(self):
        db_mock = MagicMock()
        db_mock.exists = AsyncMock(return_value=False)
        db_mock.keys = AsyncMock(return_value=["connection_rule:r1"])

        rule = ConnectionRule(
            rule_id="r1",
            from_device="aa:bb:cc:dd:ee:01",
            to_device="aa:bb:cc:dd:ee:02",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[80],
            created_by="admin",
        )
        db_mock.get = AsyncMock(return_value=rule.model_dump())
        db_mock.sadd = AsyncMock(return_value=1)
        db_mock.set = AsyncMock(return_value=True)

        with patch("api.network.ui.network_map.db", db_mock):
            count = await rebuild_rule_by_device_index()

        assert count == 1, "Exactly one rule was indexed."
        assert db_mock.sadd.await_count == 2
        db_mock.set.assert_awaited()
        sentinel_call = db_mock.set.await_args_list[-1]
        assert sentinel_call.args[0] == "connection_rule_index_rebuilt"


class TestLifespanContextField:

    def test_field_exists(self):
        from api.core.lifespan_context import LifespanContext

        ctx = LifespanContext()
        assert hasattr(ctx, "connection_rule_cleanup_task")
        assert ctx.connection_rule_cleanup_task is None

    @pytest.mark.asyncio
    async def test_cleanup_cancels_connection_rule_task(self):
        import asyncio

        from api.core.lifespan_context import LifespanContext

        ctx = LifespanContext()

        async def never_finishes():
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                raise

        ctx.connection_rule_cleanup_task = asyncio.create_task(never_finishes())

        await asyncio.sleep(0)

        await ctx._cancel_task(
            ctx.connection_rule_cleanup_task, "connection rule cleanup"
        )
        assert (
            ctx.connection_rule_cleanup_task.cancelled()
            or ctx.connection_rule_cleanup_task.done()
        )


def test_module_singleton_has_prune_method():
    assert hasattr(network_map_service, "prune_expired_rules")
    assert callable(network_map_service.prune_expired_rules)
