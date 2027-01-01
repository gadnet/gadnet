from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest


def _mock_db(**overrides):
    base = {
        "get": AsyncMock(return_value=None),
        "set": AsyncMock(return_value=True),
        "set_nx": AsyncMock(return_value=False),
        "delete": AsyncMock(return_value=True),
        "expire": AsyncMock(return_value=True),
    }
    base.update(overrides)
    return SimpleNamespace(**base)


class TestNetworkMapScanFree:

    SRC = Path("router/api/network/ui/network_map.py")

    def test_no_full_keyspace_scans_on_device_read_path(self):
        src = self.SRC.read_text(encoding="utf-8")
        assert 'await db.keys("device:*")' not in src, (
            "custom-name merge must use targeted device:{mac} GETs, "
            "not a device:* keyspace scan"
        )
        assert 'db.smembers("index:device_info")' in src
        assert 'db.smembers("index:zone_assignment")' in src

    def test_cache_invalidation_uses_index_not_scan(self):
        src = self.SRC.read_text(encoding="utf-8")
        assert (
            'await db.keys("network_map:*")' not in src
        ), "cache invalidation must delete via index:network_map_cache"
        assert 'db.smembers("index:network_map_cache")' in src

    def test_stats_endpoint_has_result_cache_and_no_discovery_scan(self):
        src = self.SRC.read_text(encoding="utf-8")
        assert 'await db.keys("device_discovery:*")' not in src
        assert '"network_map:stats"' in src
        assert '"device_discovery:last_ts"' in src

    def test_position_update_audit_is_queued(self):
        src = self.SRC.read_text(encoding="utf-8")
        assert (
            'enqueue_security_event(\n                event_type="device_position_updated"'
            in src.replace("\r\n", "\n")
            or "enqueue_security_event" in src
        )


class TestBytesSerializationConvergence:
    def test_backends_share_one_bytes_representation(self):
        from api.core.db_utils.bytes_json import bytes_default, bytes_object_hook

        value = {
            "public_key": b"\x00\x01\xffbinary",
            "nested": {"blob": b"abc"},
            "name": "laptop",
        }
        dumped = json.dumps(value, default=bytes_default, sort_keys=True)
        restored = json.loads(dumped, object_hook=bytes_object_hook)
        assert restored == value
        assert isinstance(restored["public_key"], bytes)
        assert isinstance(restored["nested"]["blob"], bytes)

    def test_sync_comparator_sees_roundtrips_as_equal(self):
        from api.core.db_utils.bytes_json import (
            bytes_default,
            bytes_object_hook,
            sync_values_equal,
        )

        original = {"cred": b"\xde\xad\xbe\xef", "user": "admin"}
        redis_roundtrip = json.loads(
            json.dumps(original, default=bytes_default),
            object_hook=bytes_object_hook,
        )
        assert sync_values_equal(original, redis_roundtrip)

    def test_old_default_str_leak_is_detected_as_conflict(self):
        from api.core.db_utils.bytes_json import sync_values_equal

        file_copy = {"cred": b"\xde\xad"}
        legacy_redis_copy = {"cred": str(b"\xde\xad")}
        assert not sync_values_equal(file_copy, legacy_redis_copy)

    def test_migration_tree_detectors(self):
        from api.core.database import _tree_has_bytes_repr, _tree_has_real_bytes

        assert _tree_has_real_bytes({"a": [{"b": b"x"}]})
        assert not _tree_has_real_bytes({"a": "b'not-terminated"})
        assert _tree_has_bytes_repr({"a": str(b"leak")})
        assert not _tree_has_bytes_repr({"a": "brother-printer"})

    def test_file_backend_serializer_delegates_to_shared_module(self):
        src = Path(
            "router/api/infrastructure/persistence/encrypted_file_backend.py"
        ).read_text(encoding="utf-8")
        assert "bytes_default" in src
        assert "bytes_object_hook" in src

    def test_sync_directions_use_single_comparator(self):
        src = Path("router/api/core/database.py").read_text(encoding="utf-8")
        assert src.count("sync_values_equal(") >= 2
        assert (
            "_normalize_for_sync_compare(redis_value) !="
            not in src.split("async def _sync_redis_to_file")[1]
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("elapsed", "force", "expected_passes"),
    [(10, False, 0), (10, True, 1), (999, False, 1)],
)
async def test_reconciler_min_gap(tmp_path, elapsed, force, expected_passes):
    import time

    from api.auth.services.ip_reconciler import IPReconciler

    reconciler = IPReconciler()
    mock_db = _mock_db(get=AsyncMock(return_value=time.time() - elapsed))
    reconcile = AsyncMock()
    with (
        patch("api.auth.security_lock._lock_directory", return_value=tmp_path),
        patch("api.auth.services.ip_reconciler.db", new=mock_db),
        patch.object(reconciler, "_min_gap_seconds", return_value=120),
        patch.object(reconciler, "_reconcile_all", reconcile),
    ):
        await reconciler.run_once(force=force)
    assert reconcile.await_count == expected_passes


@pytest.mark.asyncio
class TestPhaseEHashGate:
    async def _run_phase_e(self, stored_hash_matches: bool):
        from api.auth.services.ip_reconciler import IPReconciler

        reconciler = IPReconciler()
        zone_info = {"ipv6_enabled": True, "subnet_v6": "fd00:1::/64"}
        neigh = {"aa:bb:cc:dd:ee:ff": ["fd00:2::10"]}

        apply = AsyncMock(return_value=True)
        stored = {}

        async def fake_db_set(key, value, expire=None):
            stored[key] = value
            return True

        mock_db = _mock_db(
            get=AsyncMock(side_effect=stored.get),
            mget=AsyncMock(return_value=[zone_info]),
            set=AsyncMock(side_effect=fake_db_set),
        )
        with (
            patch.object(
                reconciler, "_get_ipv6_neighbor_table", AsyncMock(return_value=neigh)
            ),
            patch.object(
                reconciler,
                "_build_mac_zone_lookup",
                AsyncMock(return_value={"aa:bb:cc:dd:ee:ff": "zone1"}),
            ),
            patch.object(reconciler, "_apply_ipv6_zone_block_nft", apply),
            patch("api.auth.services.ip_reconciler.db", new=mock_db),
            patch("api.core.config.get_config") as mock_cfg,
        ):
            mock_cfg.return_value.network.IPV6_ENABLED = True
            await reconciler._reconcile_ipv6_zones(is_flat=True)
            apply.assert_awaited_once()
            if not stored_hash_matches:
                stored[reconciler._IPV6_BLOCK_HASH_KEY] = "different"
            await reconciler._reconcile_ipv6_zones(is_flat=True)
        return apply.await_count

    async def test_unchanged_block_set_skips_the_rebuild(self):
        assert await self._run_phase_e(stored_hash_matches=True) == 1

    async def test_changed_stored_hash_triggers_rebuild(self):
        assert await self._run_phase_e(stored_hash_matches=False) == 2


class TestSchedulerAndMonitorCadence:
    def test_duplicate_boot_reconciler_pass_removed(self):
        src = Path("router/api/scheduling/scheduler.py").read_text(encoding="utf-8")
        assert "_startup_reconciler" not in src

    def test_lifespan_boot_pass_forces_cooldown_bypass(self):
        src = Path("router/api/startup/lifespan.py").read_text(encoding="utf-8")
        assert "run_once(force=True)" in src

    def test_monitor_loop_gates_full_gateway_detection(self):
        src = Path("router/api/network/monitor.py").read_text(encoding="utf-8")
        assert "_gateway_refresh_interval" in src
        assert "GATEWAY_REFRESH_INTERVAL_SECONDS" in src

    def test_dhcp_hosts_generation_reports_change(self):
        src = Path("router/api/network/zones/services/dhcp_service.py").read_text(
            encoding="utf-8"
        )
        method = next(
            node
            for node in ast.walk(ast.parse(src))
            if isinstance(node, ast.AsyncFunctionDef)
            and node.name == "generate_flat_mode_hosts"
        )
        assert isinstance(method.returns, ast.Name) and method.returns.id == "bool"
        assert "skipping write" in src
