from __future__ import annotations

import asyncio
from functools import partial
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.zones.services.firewall_service import FirewallService


def _service() -> FirewallService:
    return FirewallService(zones_dict={"isolation": MagicMock(bridge_name="br-lan")})


@pytest.fixture(autouse=True)
def isolation_lock_path(monkeypatch, tmp_path):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)


@pytest.mark.asyncio
async def test_apply_noops_in_stage_one():
    svc = _service()
    collect = AsyncMock()
    with (
        patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
        ),
        patch.object(svc, "collect_isolation_macs", collect),
    ):
        ok, msg = await svc.apply_isolation_firewall_rules(["AA:BB:CC:DD:EE:01"])
        assert await svc.reconcile_isolation_rules() == (True, "stage-1 noop")
    assert ok is True
    assert msg == "stage-1 noop"
    collect.assert_not_awaited()


@pytest.mark.asyncio
async def test_reconcile_unions_assignment_and_fingerprint_macs():
    svc = _service()

    async def fake_scan(cursor, match="", count=100):
        if match == "zone_assignment:*":
            return (0, ["zone_assignment:aaa_isolation", "zone_assignment:bbb_trusted"])
        if match == "device_isolation_fp_mac:*":
            return (0, ["device_isolation_fp_mac:deadbeef"])
        return (0, [])

    async def fake_get(key):
        return {
            "zone_assignment:aaa_isolation": {
                "zone_id": "isolation",
                "is_active": True,
                "device_mac": "AA:BB:CC:DD:EE:01",
            },
            "zone_assignment:bbb_trusted": {
                "zone_id": "trusted",
                "is_active": True,
                "device_mac": "11:22:33:44:55:66",
            },
            "device_isolation_fp_mac:deadbeef": {"mac": "F6:4D:59:11:22:33"},
        }.get(key)

    captured = {}

    async def fake_apply(macs):
        captured["macs"] = list(macs)
        return (True, "ok")

    from api.core import database

    fake_db = MagicMock()

    async def fake_mget(keys):
        return [await fake_get(key) for key in keys]

    fake_db.scan_primary = AsyncMock(side_effect=fake_scan)
    fake_db.mget_primary = AsyncMock(side_effect=fake_mget)
    prev = database._db_instance
    database.set_db(fake_db)
    try:
        with (
            patch(
                "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
            ),
            patch.object(
                svc, "_write_isolation_rules", AsyncMock(side_effect=fake_apply)
            ),
        ):
            await svc.reconcile_isolation_rules()
    finally:
        database._db_instance = prev

    assert "AA:BB:CC:DD:EE:01" in captured["macs"]
    assert "F6:4D:59:11:22:33" in captured["macs"]
    assert "11:22:33:44:55:66" not in captured["macs"]


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel_first", [False, True])
@pytest.mark.parametrize("direct_apply", [False, True])
async def test_isolation_serializes_collection_and_writes(cancel_first, direct_apply):
    svc = _service()
    other_svc = _service()
    old_mac = "AA:BB:CC:DD:EE:01"
    new_mac = "AA:BB:CC:DD:EE:02"
    live = {old_mac}
    reads: list[set[str]] = []
    writes: list[list[str]] = []
    writing_old = asyncio.Event()
    release_old = asyncio.Event()
    second_started = asyncio.Event()

    async def collect():
        snapshot = live.copy()
        reads.append(snapshot)
        return snapshot

    async def write(macs):
        if macs == [old_mac]:
            writing_old.set()
            await release_old.wait()
        writes.append(macs)
        return (True, "ok")

    async def reconcile_next():
        second_started.set()
        return await other_svc.reconcile_isolation_rules()

    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch.object(svc, "collect_isolation_macs", collect),
        patch.object(svc, "_write_isolation_rules", write),
        patch.object(other_svc, "collect_isolation_macs", collect),
        patch.object(other_svc, "_write_isolation_rules", write),
    ):
        first = asyncio.create_task(
            svc.apply_isolation_firewall_rules([old_mac])
            if direct_apply
            else svc.reconcile_isolation_rules()
        )
        tasks = [first]
        try:
            await asyncio.wait_for(writing_old.wait(), timeout=5)
            live.clear()
            live.add(new_mac)
            tasks.append(asyncio.create_task(reconcile_next()))
            await asyncio.wait_for(second_started.wait(), timeout=5)
            if cancel_first:
                first.cancel()
                await asyncio.sleep(0)
                first.cancel()
                await asyncio.sleep(0)
            assert reads == ([] if direct_apply else [{old_mac}])
            assert writes == []
            assert not first.done()
        finally:
            release_old.set()
            outcomes = await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True), timeout=5
            )

    if cancel_first:
        assert isinstance(outcomes[0], asyncio.CancelledError)
    else:
        assert outcomes[0] == (True, "ok")
    assert outcomes[1] == (True, "ok")
    assert writes == [[old_mac], [new_mac]]
    assert reads[-1] == {new_mac}


@pytest.mark.asyncio
async def test_isolation_does_not_write_when_system_lock_is_unavailable(monkeypatch):
    svc = _service()

    def unavailable():
        raise PermissionError("isolation lock directory unavailable")

    monkeypatch.setattr("api.auth.security_lock._lock_directory", unavailable)
    with (
        patch.object(svc, "collect_isolation_macs", AsyncMock()) as collect,
        patch.object(svc, "_write_isolation_rules", AsyncMock()) as write,
        pytest.raises(PermissionError),
    ):
        await svc.reconcile_isolation_rules()
    collect.assert_not_awaited()
    write.assert_not_awaited()


@pytest.mark.asyncio
async def test_pending_isolation_retries_failed_write_with_fresh_snapshot():
    first, retry = _service(), _service()
    failed = AsyncMock(return_value=(False, "write refused"))
    confirmed = AsyncMock(return_value=(True, "written"))
    fresh_macs = {"AA:BB:CC:DD:EE:03"}
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch.object(first, "collect_isolation_macs", AsyncMock(return_value=set())),
        patch.object(first, "_write_isolation_rules", failed),
        patch.object(
            retry, "collect_isolation_macs", AsyncMock(return_value=fresh_macs)
        ) as collect,
        patch.object(retry, "_write_isolation_rules", confirmed),
    ):
        assert await retry.reconcile_isolation_rules(pending_only=True) == (
            True,
            "no pending rebuild",
        )
        collect.assert_not_awaited()
        assert await first.reconcile_isolation_rules() == (False, "write refused")
        assert await retry.reconcile_isolation_rules(pending_only=True) == (
            True,
            "written",
        )
        assert await retry.reconcile_isolation_rules(pending_only=True) == (
            True,
            "no pending rebuild",
        )
    failed.assert_awaited_once_with([])
    collect.assert_awaited_once()
    confirmed.assert_awaited_once_with(sorted(fresh_macs))


@pytest.mark.asyncio
async def test_concurrent_isolation_request_survives_earlier_acknowledgement():
    from api.auth.security_lock import security_lock

    first, retry = _service(), _service()
    writing = asyncio.Event()
    release = asyncio.Event()

    async def first_write(_macs):
        writing.set()
        await release.wait()
        return (True, "first written")

    confirmed = AsyncMock(return_value=(True, "newer written"))
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch(
            "api.network.zones.services.firewall_service.security_lock",
            partial(security_lock, timeout=0),
        ),
        patch.object(first, "collect_isolation_macs", AsyncMock(return_value=set())),
        patch.object(first, "_write_isolation_rules", first_write),
        patch.object(
            retry,
            "collect_isolation_macs",
            AsyncMock(return_value={"AA:BB:CC:DD:EE:02"}),
        ),
        patch.object(retry, "_write_isolation_rules", confirmed),
    ):
        owner = asyncio.create_task(first.reconcile_isolation_rules())
        try:
            await asyncio.wait_for(writing.wait(), timeout=5)
            with pytest.raises(TimeoutError):
                await retry.reconcile_isolation_rules()
            confirmed.assert_not_awaited()
        finally:
            release.set()
            assert await asyncio.wait_for(owner, timeout=5) == (True, "first written")
        assert await retry.reconcile_isolation_rules(pending_only=True) == (
            True,
            "newer written",
        )
    confirmed.assert_awaited_once_with(["AA:BB:CC:DD:EE:02"])
