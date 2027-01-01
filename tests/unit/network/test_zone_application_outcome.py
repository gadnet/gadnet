from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.zones.services import device_service as mod

MAC = "aa:bb:cc:dd:ee:ff"


@pytest.fixture
def service(monkeypatch):
    store = {f"device_info:{MAC}": {"zone": "iot", "device_type": "printer"}}

    async def get(key):
        return store.get(key)

    async def set_value(key, value, **kwargs):
        store[key] = value

    monkeypatch.setattr(mod, "db", SimpleNamespace(get=get, set=set_value))
    svc = mod.DeviceService({})
    monkeypatch.setattr(svc, "_invalidate_network_map_cache", AsyncMock())
    return svc, store


@pytest.mark.asyncio
async def test_appliance_without_certificate_retains_failed_application(service):
    svc, store = service
    store[f"device_info:{MAC}"]["zone"] = "trusted"
    await svc._record_zone_application(MAC, "trusted", "configured")
    store[f"device_info:{MAC}"]["zone"] = "iot"
    svc._apply_zone_network_effects = AsyncMock(
        side_effect=RuntimeError("firewall rejected")
    )
    with pytest.raises(RuntimeError, match="firewall rejected"):
        await svc.apply_zone_network_effects(MAC, "Printer", "iot", "admin")
    state = store[f"device_info:{MAC}"]["zone_application"]
    assert state["desired_zone"] == "iot"
    assert state["configured_zone"] == "trusted"
    assert state["state"] == "failed"
    assert state["error"] == "firewall rejected"


@pytest.mark.asyncio
async def test_retry_updates_configuration_without_claiming_connectivity(service):
    svc, store = service
    svc._apply_zone_network_effects = AsyncMock()
    await svc.apply_zone_network_effects(MAC, "Offline sensor", "iot", "admin")
    state = store[f"device_info:{MAC}"]["zone_application"]
    assert state["state"] == "configured"
    assert state["configured_zone"] == "iot"
    assert "online" not in state


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure", [(False, "kernel rejected"), RuntimeError("offline")]
)
async def test_firewall_failure_is_not_successful_assignment(service, failure):
    svc, _ = service
    reconcile = AsyncMock()
    if isinstance(failure, Exception):
        reconcile.side_effect = failure
    else:
        reconcile.return_value = failure
    svc._firewall_svc = SimpleNamespace(reconcile_isolation_rules=reconcile)
    with pytest.raises(Exception):
        await svc._apply_isolation_side_effects(MAC, "Sensor", "isolation", evict=False)


@pytest.mark.asyncio
async def test_dhcp_reload_failure_is_retried(monkeypatch):
    from api.network.zones.services.dhcp_service import DHCPService

    monkeypatch.setattr(DHCPService, "_last_reload_time", 0.0)
    svc = DHCPService()
    svc.reload_dnsmasq = AsyncMock(side_effect=[False, True])
    assert await svc.reload_dnsmasq_debounced() is False
    assert await svc.reload_dnsmasq_debounced() is True
    assert svc.reload_dnsmasq.await_count == 2


@pytest.mark.asyncio
async def test_flat_zone_change_confirms_dhcp_reload_when_preserving_lease(
    service, monkeypatch
):
    svc, store = service
    store["system:network_topology"] = {"mode": "flat"}
    dhcp = SimpleNamespace(
        generate_flat_mode_hosts=AsyncMock(side_effect=[True, True, False, False]),
        reload_dnsmasq_debounced=AsyncMock(side_effect=[False, True]),
        release_and_remove_lease=AsyncMock(),
    )
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService", lambda: dhcp
    )
    monkeypatch.setattr(svc, "_apply_isolation_side_effects", AsyncMock())
    monkeypatch.setattr(mod.audit_logger, "log_security_event", AsyncMock())
    reporter = AsyncMock()
    args = (MAC, "Printer", "iot", "admin")
    kwargs = {
        "old_zone_ids": ["trusted"],
        "skip_lease_release": True,
        "status_reporter": reporter,
    }
    with pytest.raises(mod.NetworkError, match="DHCP configuration reload failed"):
        await svc.apply_zone_network_effects(*args, **kwargs)
    assert store[f"device_info:{MAC}"]["zone_application"]["state"] == "failed"
    assert "configuration_complete" not in [
        call.args[0] for call in reporter.await_args_list
    ]

    await svc.apply_zone_network_effects(*args, **kwargs)
    assert store[f"device_info:{MAC}"]["zone_application"]["state"] == "configured"
    assert [call.args[0] for call in dhcp.generate_flat_mode_hosts.await_args_list] == [
        "trusted",
        "iot",
        "trusted",
        "iot",
    ]
    assert dhcp.reload_dnsmasq_debounced.await_count == 2
    dhcp.release_and_remove_lease.assert_not_awaited()
    reporter.assert_awaited_with("configuration_complete")


@pytest.mark.asyncio
async def test_static_sensor_firewall_failure_stops_before_dhcp(service):
    svc, store = service
    store[f"device_info:{MAC}"]["zone"] = "isolation"
    svc._firewall_svc = SimpleNamespace(
        reconcile_isolation_rules=AsyncMock(return_value=(False, "kernel rejected"))
    )
    svc._update_flat_mode_dhcp_hosts = AsyncMock()
    with pytest.raises(Exception, match="kernel rejected"):
        await svc.apply_zone_network_effects(MAC, "Static sensor", "isolation", "admin")
    svc._update_flat_mode_dhcp_hosts.assert_not_awaited()
    assert store[f"device_info:{MAC}"]["zone_application"]["state"] == "failed"


def _seed_revision(store, revision, actor="admin", stamp="2026-11-16T10:00:00+00:00"):
    from api.network.zones.services.application_recovery import current_key, job_key

    assignment_key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    assignment = {
        "device_mac": MAC,
        "zone_id": "iot",
        "assigned_by": actor,
        "assigned_at": stamp,
        "is_active": True,
    }
    store[assignment_key] = assignment
    store[current_key(MAC)] = revision
    store[job_key(MAC, revision)] = {
        "id": revision,
        "device_name": "Printer",
        "mac": MAC,
        "zone_id": "iot",
        "assigned_by": actor,
        "assigned_at": stamp,
        "assignment_key": assignment_key,
        "attempts": 1,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["applying", "configured", "failed"])
async def test_late_old_outcome_cannot_replace_newer_same_zone_result(service, state):
    import copy

    svc, store = service
    _seed_revision(store, "old")
    _seed_revision(store, "new", stamp="2026-11-16T10:01:00+00:00")
    await svc._record_zone_application(MAC, "iot", "pending", operation_id="new")
    before = copy.deepcopy(store[f"device_info:{MAC}"])
    await svc._record_zone_application(
        MAC, "iot", state, "old error", operation_id="old"
    )
    assert store[f"device_info:{MAC}"] == before


@pytest.mark.asyncio
async def test_current_outcome_persists_assignment_generation(service):
    svc, store = service
    _seed_revision(store, "current")
    await svc._record_zone_application(MAC, "iot", "configured", operation_id="current")
    outcome = store[f"device_info:{MAC}"]["zone_application"]
    assert outcome["operation_id"] == "current"
    assert outcome["assigned_by"] == "admin"
    assert outcome["assigned_at"] == "2026-11-16T10:00:00+00:00"
    assert outcome["assignment_key"] == f"zone_assignment:{MAC.replace(':', '')}_iot"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["actor", "stamp", "inactive", "missing", "job"])
async def test_outcome_requires_matching_canonical_generation(service, change):
    import copy

    svc, store = service
    _seed_revision(store, "current")
    key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    if change == "actor":
        store[key]["assigned_by"] = "other-admin"
    elif change == "stamp":
        store[key]["assigned_at"] = "2026-11-16T11:00:00+00:00"
    elif change == "inactive":
        store[key]["is_active"] = False
    elif change == "missing":
        del store[key]
    else:
        del store[f"zone_application_pending:{MAC}:current"]
    before = copy.deepcopy(store[f"device_info:{MAC}"])
    await svc._record_zone_application(MAC, "iot", "configured", operation_id="current")
    assert store[f"device_info:{MAC}"] == before


@pytest.mark.asyncio
async def test_missing_current_pointer_cannot_erase_versioned_outcome(service):
    import copy

    svc, store = service
    _seed_revision(store, "current")
    await svc._record_zone_application(MAC, "iot", "pending", operation_id="current")
    del store[f"zone_application_current:{MAC}"]
    before = copy.deepcopy(store[f"device_info:{MAC}"])
    await svc._record_zone_application(MAC, "iot", "configured")
    assert store[f"device_info:{MAC}"] == before


@pytest.mark.asyncio
async def test_canonical_assignment_waits_for_outcome_mutation(service, monkeypatch):
    import asyncio
    from contextlib import asynccontextmanager

    svc, _ = service
    entered, release, waiting = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_get, original_lock = mod.db.get, mod.security_lock
    calls = 0

    async def get(key):
        if key == f"device_info:{MAC}":
            entered.set()
            await release.wait()
        return await original_get(key)

    @asynccontextmanager
    async def observed_lock(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            waiting.set()
        async with original_lock(*args, **kwargs):
            yield

    monkeypatch.setattr(mod.db, "get", get)
    monkeypatch.setattr(mod, "security_lock", observed_lock)
    begin = AsyncMock(return_value=("assignment", []))
    monkeypatch.setattr(svc, "_begin_zone_change_locked", begin)
    first = asyncio.create_task(svc._record_zone_application(MAC, "iot", "pending"))
    second = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        second = asyncio.create_task(
            svc.begin_zone_change(MAC, "Printer", "iot", "admin")
        )
        await asyncio.wait_for(waiting.wait(), 2)
        begin.assert_not_awaited()
        release.set()
        await asyncio.wait_for(first, 2)
        assert await asyncio.wait_for(second, 2) == ("assignment", [])
    finally:
        release.set()
        for task in (first, second):
            if task is not None:
                task.cancel()
        await asyncio.gather(
            *(task for task in (first, second) if task is not None),
            return_exceptions=True,
        )


@pytest.mark.asyncio
async def test_uncommitted_new_intent_keeps_current_canonical_outcome_writable(service):
    import copy

    svc, store = service
    _seed_revision(store, "old")
    canonical_key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    canonical = copy.deepcopy(store[canonical_key])
    _seed_revision(store, "new", stamp="2026-11-16T11:00:00+00:00")
    store[canonical_key] = canonical
    await svc._record_zone_application(MAC, "iot", "configured", operation_id="old")
    assert store[f"device_info:{MAC}"]["zone_application"]["operation_id"] == "old"
