from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_zones_helpers import FakeCmd, ScanDb, make_zone

from api.core.exceptions import StorageError
from api.network.zones.services import firewall_service as fs_mod

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"


@pytest.fixture
def env(monkeypatch):
    cmd = FakeCmd()
    db = ScanDb()
    cfg = SimpleNamespace(
        network=SimpleNamespace(
            ROUTER_INTERFACE="br-lan",
            WAN_INTERFACE="eth0",
            ISOLATION_DROP_LOG_LIMIT="5/min",
        )
    )
    monkeypatch.setattr(fs_mod, "_execute_validated_command", cmd)

    monkeypatch.setattr(fs_mod, "get_config", lambda: cfg)
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        "api.network.smart_home.knobs.mdns_filter_drop_log_limit", lambda: "3/min"
    )
    zones = {"trusted": make_zone("trusted"), "iot": make_zone("iot", bridge_name="")}
    svc = fs_mod.FirewallService(zones)
    restored: list[tuple[str, str, list]] = []

    async def restore(family, table, chain, rules):
        restored.append((family, chain, rules))

    svc._apply_chain_rules_via_restore = restore
    return SimpleNamespace(svc=svc, cmd=cmd, db=db, restored=restored)


@pytest.mark.parametrize("failure", ["scan", "missing", "short"])
async def test_isolation_reconcile_keeps_active_rules_on_incomplete_read(env, failure):
    real_scan = env.db.scan

    async def scan(cursor=0, match="*", count=100):
        if failure == "scan" and match.startswith("device_isolation_fp_mac"):
            raise RuntimeError("redis")
        return await real_scan(cursor, match, count)

    async def batch(keys):
        if keys == ["device_isolation_fp_mac:fp1"]:
            return [None] if failure == "missing" else []
        return await env.db.mget(keys)

    env.db.scan_primary = scan
    env.db.mget_primary = batch
    env.db.store["zone_assignment:a"] = {"zone_id": "isolation", "device_mac": MAC_A}
    env.db.store["device_isolation_fp_mac:fp1"] = {"mac": MAC_B}
    with pytest.raises((RuntimeError, StorageError)):
        await env.svc.reconcile_isolation_rules()
    assert env.restored == []
    assert env.cmd.calls == []


async def test_isolation_reads_oversized_scan_page_with_bounded_batches(env):
    keys = [f"zone_assignment:{index}" for index in range(201)]
    env.db.scan_primary = AsyncMock(
        side_effect=[(2, []), (0, keys + ["zone_assignment:device:alias"]), (0, [])]
    )
    env.db.mget_primary = AsyncMock(
        side_effect=lambda batch: [
            {"zone_id": "isolation", "device_mac": MAC_A} for _ in batch
        ]
    )
    assert await env.svc.collect_isolation_macs() == {MAC_A}
    assert [len(call.args[0]) for call in env.db.mget_primary.await_args_list] == [
        100,
        100,
        1,
    ]
    assert env.db.mget_primary.await_args.args[0] == keys[-1:]
