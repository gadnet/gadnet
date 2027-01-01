import asyncio
import copy
import fnmatch
import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.zones import bridge_zone
from api.network.zones.services import application_recovery as queue
from api.network.zones.services import device_service
from api.network.zones.services.application_recovery import _notify as notify_real

MAC = "aa:bb:cc:dd:ee:10"


class MemoryDB:
    def __init__(self):
        self.store = {}

    async def get(self, key):
        return copy.deepcopy(self.store.get(key))

    async def set(self, key, value, **kwargs):
        self.store[key] = copy.deepcopy(value)
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def set_nx(self, key, value, **kwargs):
        if key in self.store:
            return False
        return await self.set(key, value)

    async def execute_lua(self, script, keys, args):
        from api.network.zones.operation_ownership import _OWNED_ACTION, _READ_OPERATION

        if script == _READ_OPERATION:
            return [json.dumps(self.store.get(key)) for key in keys]
        assert script == _OWNED_ACTION
        claim = self.store.get(keys[0])
        if not isinstance(claim, dict) or claim.get("operation_id") != args[0]:
            return 0
        if args[1] == "delete":
            self.store.pop(keys[0], None)
        else:
            self.store[keys[1]] = json.loads(args[2])
        return 1

    async def scan(self, cursor, match, count):
        return 0, [key for key in self.store if fnmatch.fnmatch(key, match)]


@pytest.fixture
def env(monkeypatch):
    database = MemoryDB()
    clock = [1000.0]
    monkeypatch.setattr(queue, "db", database)
    monkeypatch.setattr(device_service, "db", database)
    monkeypatch.setattr(queue, "_notify", AsyncMock())
    monkeypatch.setattr(queue.time, "time", lambda: clock[0])
    monkeypatch.setattr(bridge_zone, "check_zone_allowed", AsyncMock())
    service = device_service.DeviceService({})
    service._invalidate_network_map_cache = AsyncMock()
    service._apply_zone_network_effects = AsyncMock()
    database.store[f"device_info:{MAC}"] = {"zone": "iot", "device_type": "printer"}
    assignment = SimpleNamespace(
        device_mac=MAC,
        device_name="Printer",
        zone_id="iot",
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
        assignment_id=MAC.replace(":", "") + "_iot",
    )
    return SimpleNamespace(
        db=database, clock=clock, service=service, assignment=assignment
    )


async def prepare(env):
    await queue.enqueue(env.assignment, ["trusted"])
    env.db.store["zone_assignment:" + env.assignment.assignment_id] = {
        **vars(env.assignment),
        "assigned_at": env.assignment.assigned_at.isoformat(),
        "is_active": True,
    }
    operation_id = await env.db.get(queue.current_key(MAC))
    return queue.job_key(MAC, operation_id)


@pytest.mark.asyncio
async def test_restart_recovers_static_printer_without_dhcp_eviction(env):
    key = await prepare(env)
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    args = env.service._apply_zone_network_effects.await_args.args
    assert args[4] == ["trusted"]
    assert args[5] is True
    assert key not in env.db.store
    assert "zone_change_inflight:" + MAC not in env.db.store
    assert (
        env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "configured"
    )


@pytest.mark.asyncio
async def test_zone_ownership_and_recovery_accept_redis_datetime_separator(env):
    from api.network.zones.operation_ownership import require_assignment

    key = await prepare(env)
    assignment = env.assignment
    canonical_key = "zone_assignment:" + assignment.assignment_id
    canonical = env.db.store[canonical_key]
    canonical["assigned_at"] = str(assignment.assigned_at)
    await require_assignment(
        env.db,
        MAC,
        assignment.zone_id,
        assignment.assigned_by,
        assignment.assigned_at.isoformat(),
    )
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_awaited_once()
    assert key not in env.db.store


@pytest.mark.asyncio
async def test_active_dhcp_client_retains_renewal_path(env):
    await prepare(env)
    env.db.store[f"dhcp_lease:{MAC}"] = {"ip_address": "192.168.1.5"}
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    assert env.service._apply_zone_network_effects.await_args.args[5] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change", ["missing", "revoked", "new_stamp", "new_zone", "expired"]
)
async def test_obsolete_or_revoked_job_never_grants_access(env, change):
    key = await prepare(env)
    canonical_key = "zone_assignment:" + env.assignment.assignment_id
    if change == "missing":
        del env.db.store[canonical_key]
    elif change == "revoked":
        env.db.store[canonical_key]["is_active"] = False
    elif change == "new_stamp":
        env.db.store[canonical_key]["assigned_at"] = "2000-01-01T00:00:00+00:00"
    elif change == "new_zone":
        env.db.store[canonical_key]["zone_id"] = "admin"
    else:
        env.db.store[canonical_key]["expires_at"] = "2000-01-01T00:00:00+00:00"
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert key not in env.db.store


@pytest.mark.asyncio
async def test_failed_attempt_backs_off_and_stops_after_limit(env):
    key = await prepare(env)
    env.service._apply_zone_network_effects.side_effect = RuntimeError(
        "firewall rejected"
    )
    for attempt in range(queue.MAX_ATTEMPTS):
        env.clock[0] = env.db.store[key]["next_attempt_at"] + 1
        await queue.recover(env.service)
        assert env.service._apply_zone_network_effects.await_count == attempt + 1
        await queue.recover(env.service)
        assert env.service._apply_zone_network_effects.await_count == attempt + 1
    env.clock[0] += 7200
    await queue.recover(env.service)
    assert env.service._apply_zone_network_effects.await_count == queue.MAX_ATTEMPTS
    assert (
        env.db.store[f"device_info:{MAC}"]["zone_application"]["retry_exhausted"]
        is True
    )


@pytest.mark.asyncio
async def test_admin_operation_is_not_overlapped(env):
    await prepare(env)
    env.db.store["zone_change_inflight:" + MAC] = {"admin": "owns guard"}
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert env.db.store["zone_change_inflight:" + MAC] == {"admin": "owns guard"}


@pytest.mark.asyncio
async def test_old_completion_cannot_delete_new_request(env):
    old_key = await prepare(env)
    old_id = env.db.store[old_key]["id"]
    new_key = await prepare(env)
    await queue.complete(MAC, old_id)
    assert old_key not in env.db.store
    assert new_key in env.db.store


@pytest.mark.asyncio
async def test_uncommitted_new_intent_does_not_cancel_committed_request(env):
    old_key = await prepare(env)
    newer = SimpleNamespace(**vars(env.assignment))
    newer.zone_id = "guest"
    newer.assignment_id = MAC.replace(":", "") + "_guest"
    await queue.enqueue(newer, ["iot"])
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    assert env.service._apply_zone_network_effects.await_count == 1
    assert env.service._apply_zone_network_effects.await_args.args[2] == "iot"
    assert old_key not in env.db.store


@pytest.mark.asyncio
async def test_interrupted_worker_can_retry_after_restart(env):
    key = await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    env.service._apply_zone_network_effects.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await queue.recover(env.service)
    assert key in env.db.store
    assert "zone_change_inflight:" + MAC not in env.db.store
    assert env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "failed"
    env.clock[0] = env.db.store[key]["next_attempt_at"] + 1
    env.service._apply_zone_network_effects.side_effect = None
    await queue.recover(env.service)
    assert key not in env.db.store


@pytest.mark.asyncio
async def test_changed_port_zone_prevents_recovery(env, monkeypatch):
    key = await prepare(env)
    monkeypatch.setattr(
        bridge_zone,
        "check_zone_allowed",
        AsyncMock(side_effect=RuntimeError("port fixed to guest")),
    )
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert env.db.store[key]["attempts"] == 1
    assert env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "failed"


@pytest.mark.asyncio
async def test_failed_intent_persistence_aborts_before_assignment(env):
    from api.core.exceptions import NetworkError

    env.db.set = AsyncMock(return_value=False)
    with pytest.raises(NetworkError, match="persist zone application intent"):
        await queue.enqueue(env.assignment, [])
    assert "zone_assignment:" + env.assignment.assignment_id not in env.db.store


@pytest.mark.asyncio
async def test_recovery_holds_shared_ips_lock_during_network_effects(env, monkeypatch):
    from api.detection import enforcement_gate as gate

    await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    entered, finish, waiting = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_lock = gate.security_lock
    competitor = None

    @asynccontextmanager
    async def observed_lock(key):
        if asyncio.current_task() is competitor:
            waiting.set()
        async with original_lock(key):
            yield

    async def apply(*args):
        entered.set()
        await finish.wait()

    env.service._apply_zone_network_effects.side_effect = apply
    monkeypatch.setattr(gate, "security_lock", observed_lock)
    sweep = AsyncMock(return_value={"expired": 0, "orphans_released": 0, "failures": 0})
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", sweep)
    task = asyncio.create_task(queue.recover(env.service))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        competitor = asyncio.create_task(gate.reconcile_ips_enforcement())
        await asyncio.wait_for(waiting.wait(), 2)
        sweep.assert_not_awaited()
        finish.set()
        await asyncio.wait_for(asyncio.gather(task, competitor), 2)
    finally:
        finish.set()
        await asyncio.gather(
            task, *([competitor] if competitor else []), return_exceptions=True
        )
    sweep.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [PermissionError("denied"), TimeoutError("busy")])
async def test_recovery_does_not_mutate_when_shared_lock_unavailable(
    env, monkeypatch, error
):
    key = await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    original = copy.deepcopy(env.db.store)

    @asynccontextmanager
    async def unavailable(name):
        raise error
        yield

    monkeypatch.setattr(queue, "security_lock", unavailable)
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert env.db.store == original
    assert key in env.db.store


@pytest.mark.asyncio
async def test_newer_committed_intent_prevents_recovery_of_surviving_old_row(env):
    old_key = await prepare(env)
    newer = SimpleNamespace(**vars(env.assignment))
    newer.zone_id = "guest"
    newer.assigned_at += timedelta(seconds=1)
    newer.assignment_id = MAC.replace(":", "") + "_guest"
    await queue.enqueue(newer, ["iot"])
    env.db.store["zone_assignment:" + newer.assignment_id] = {
        **vars(newer),
        "assigned_at": newer.assigned_at.isoformat(),
        "is_active": True,
    }
    env.db.store[f"device_info:{MAC}"]["zone"] = "guest"
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    assert env.service._apply_zone_network_effects.await_count == 1
    assert env.service._apply_zone_network_effects.await_args.args[2] == "guest"
    assert old_key not in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [None, "claimed"])
async def test_recovery_requires_explicit_claim_confirmation(env, result):
    key = await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    env.db.set_nx = AsyncMock(return_value=result)
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert key in env.db.store


@pytest.mark.asyncio
async def test_recovery_cleanup_preserves_claim_replaced_after_read(env, monkeypatch):
    await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    finished = False
    guard = "zone_change_inflight:" + MAC
    successor = {"operation_id": "successor", "zone_id": "guest"}
    original_get = env.db.get

    async def apply(*args):
        nonlocal finished
        finished = True

    async def get(key):
        nonlocal finished
        value = await original_get(key)
        if key == guard and finished:
            finished = False
            env.db.store[guard] = successor.copy()
        return value

    env.service._apply_zone_network_effects.side_effect = apply
    monkeypatch.setattr(env.db, "get", get)
    await queue.recover(env.service)
    assert env.db.store.get(guard) == successor
    queue._notify.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [None, "stored", 1])
@pytest.mark.parametrize("phase", ["job", "current"])
async def test_unconfirmed_intent_write_is_not_accepted(env, result, phase):
    from api.core.exceptions import NetworkError

    original = env.db.set

    async def set_value(key, value, **kwargs):
        if (phase == "job" and key.startswith(queue.PREFIX)) or (
            phase == "current" and key == queue.current_key(MAC)
        ):
            return result
        return await original(key, value, **kwargs)

    env.db.set = set_value
    with pytest.raises(NetworkError):
        await queue.enqueue(env.assignment, [])


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [None, "stored", 1])
async def test_unconfirmed_attempt_write_never_reaches_network_effects(env, result):
    key = await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    original = env.db.set

    async def set_value(target, value, **kwargs):
        if target == key:
            return result
        return await original(target, value, **kwargs)

    env.db.set = set_value
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert key in env.db.store
    assert env.db.store[key]["attempts"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("revision", [None, "completed-newer-intent"])
async def test_unknown_latest_revision_retains_job_without_granting_access(
    env, revision
):
    key = await prepare(env)
    env.db.store[queue.current_key(MAC)] = revision
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert key in env.db.store
    queue._notify.assert_not_awaited()


@pytest.mark.asyncio
async def test_active_admin_claim_prevents_exhaustion_metadata_overwrite(env):
    key = await prepare(env)
    env.db.store[key]["attempts"] = queue.MAX_ATTEMPTS
    env.clock[0] += queue.GRACE_SECONDS + 1
    env.db.store["zone_change_inflight:" + MAC] = {
        "operation_id": "admin",
        "zone_id": "guest",
    }
    original = copy.deepcopy(env.db.store)
    await queue.recover(env.service)
    assert env.db.store == original


@pytest.mark.asyncio
async def test_recovery_pass_runs_at_most_ten_network_attempts(env):
    for number in range(12):
        assignment = SimpleNamespace(**vars(env.assignment))
        assignment.device_mac = f"aa:bb:cc:dd:ee:{number:02x}"
        assignment.assignment_id = assignment.device_mac.replace(":", "") + "_iot"
        await queue.enqueue(assignment, [])
        env.db.store["zone_assignment:" + assignment.assignment_id] = {
            **vars(assignment),
            "assigned_at": assignment.assigned_at.isoformat(),
            "is_active": True,
        }
        env.db.store["device_info:" + assignment.device_mac] = {"zone": "iot"}
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    assert env.service._apply_zone_network_effects.await_count == 10
    assert len([key for key in env.db.store if key.startswith(queue.PREFIX)]) == 2
    assert not any(key.startswith("zone_change_inflight:") for key in env.db.store)


@pytest.mark.asyncio
async def test_recovery_rechecks_job_after_waiting_for_kernel_lock(env, monkeypatch):
    key = await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    waiting = asyncio.Event()
    original = queue.security_lock
    task = None

    @asynccontextmanager
    async def observed(name):
        if asyncio.current_task() is task:
            waiting.set()
        async with original(name):
            yield

    monkeypatch.setattr(queue, "security_lock", observed)
    try:
        async with original(queue.IPS_MUTATION_LOCK_KEY):
            task = asyncio.create_task(queue.recover(env.service))
            await asyncio.wait_for(waiting.wait(), 2)
            env.db.store[key]["attempts"] = 1
            env.db.store[key]["next_attempt_at"] = env.clock[0] + 1000
        await asyncio.wait_for(task, 2)
        env.service._apply_zone_network_effects.assert_not_awaited()
        assert env.db.store[key]["attempts"] == 1
    finally:
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_recovery_sse_does_not_expose_internal_owner(env, monkeypatch):
    push = AsyncMock()
    monkeypatch.setattr("api.admin.routes.websocket.notify_device_change", push)
    await notify_real(
        {
            "mac": MAC,
            "zone_id": "iot",
            "stage": "done",
            "operation_id": "internal",
            "assignment_revision": "revision",
        }
    )
    assert "operation_id" not in push.await_args.args[2]
    assert "assignment_revision" not in push.await_args.args[2]


@pytest.mark.asyncio
async def test_slow_claim_cleanup_does_not_hold_ips_kernel_lock(env, monkeypatch):
    from api.detection import enforcement_gate as gate

    await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    entered, finish = asyncio.Event(), asyncio.Event()
    original = env.db.execute_lua

    async def execute(script, keys, args):
        if args[1] == "delete":
            entered.set()
            await finish.wait()
        return await original(script, keys, args)

    monkeypatch.setattr(env.db, "execute_lua", execute)
    sweep = AsyncMock(return_value={"expired": 0, "orphans_released": 0, "failures": 0})
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", sweep)
    task = asyncio.create_task(queue.recover(env.service))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        await asyncio.wait_for(gate.reconcile_ips_enforcement(), 2)
        sweep.assert_awaited_once()
    finally:
        finish.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_changed_assignment_during_effects_does_not_publish_old_success(env):
    await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    canonical_key = "zone_assignment:" + env.assignment.assignment_id

    async def apply(*args):
        env.db.store[canonical_key]["assigned_by"] = "new-admin"

    env.service._apply_zone_network_effects.side_effect = apply
    await queue.recover(env.service)
    queue._notify.assert_not_awaited()
    status = env.db.store.get("zone_change_status:" + MAC, {})
    assert status.get("stage") != "done"


@pytest.mark.asyncio
async def test_telemetry_update_preserves_success_of_same_assignment(env):
    await prepare(env)
    env.clock[0] += queue.GRACE_SECONDS + 1
    canonical_key = "zone_assignment:" + env.assignment.assignment_id

    async def apply(*args):
        env.db.store[canonical_key]["last_seen"] = "updated during application"

    env.service._apply_zone_network_effects.side_effect = apply
    await queue.recover(env.service)
    queue._notify.assert_awaited_once()
    assert queue._notify.await_args.args[0]["stage"] == "done"


@pytest.mark.asyncio
async def test_manual_isolation_retires_old_ips_only_after_effects(env, monkeypatch):
    import api.core.database as database_mod

    monkeypatch.setattr(database_mod, "db", env.db)
    env.assignment.zone_id = "isolation"
    env.assignment.assignment_id = MAC.replace(":", "") + "_isolation"
    env.db.store[f"device_info:{MAC}"]["zone"] = "isolation"
    row_key = f"ips_isolation:{MAC}"
    env.db.store[row_key] = {"prior_zone": "trusted", "alert_id": "old-alert"}
    key = await prepare(env)

    async def effects(*args):
        assert row_key in env.db.store

    env.service._apply_zone_network_effects.side_effect = effects
    await env.service.apply_zone_network_effects(MAC, "Printer", "isolation", "admin")
    assert row_key not in env.db.store
    assert key not in env.db.store
    assert f"ips_admin_grace:{MAC}" not in env.db.store
    assert (
        env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "configured"
    )


async def _prepare_manual_isolation(env, monkeypatch, actor="admin"):
    import api.core.database as database_mod

    monkeypatch.setattr(database_mod, "db", env.db)
    env.assignment.zone_id = "isolation"
    env.assignment.assigned_by = actor
    env.assignment.assignment_id = MAC.replace(":", "") + "_isolation"
    env.db.store[f"device_info:{MAC}"]["zone"] = "isolation"
    env.db.store[f"ips_isolation:{MAC}"] = {"prior_zone": "trusted"}
    return await prepare(env)


@pytest.mark.asyncio
@pytest.mark.parametrize("result", [False, None, 1])
async def test_manual_isolation_cleanup_unconfirmed_remains_retryable(
    env, monkeypatch, result
):
    key = await _prepare_manual_isolation(env, monkeypatch)
    row_key = f"ips_isolation:{MAC}"
    original_delete = env.db.delete

    async def delete(target):
        return result if target == row_key else await original_delete(target)

    monkeypatch.setattr(env.db, "delete", delete)
    with pytest.raises(RuntimeError, match="deletion unconfirmed"):
        await env.service.apply_zone_network_effects(
            MAC, "Printer", "isolation", "admin"
        )
    assert row_key in env.db.store
    assert key in env.db.store
    assert env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "failed"
    monkeypatch.setattr(env.db, "delete", original_delete)
    env.clock[0] = env.db.store[key]["next_attempt_at"] + 1
    await queue.recover(env.service)
    assert row_key not in env.db.store
    assert key not in env.db.store
    assert (
        env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "configured"
    )


@pytest.mark.asyncio
async def test_manual_isolation_failed_effects_keep_ips_metadata(env, monkeypatch):
    key = await _prepare_manual_isolation(env, monkeypatch)
    env.service._apply_zone_network_effects.side_effect = RuntimeError(
        "firewall failed"
    )
    with pytest.raises(RuntimeError, match="firewall failed"):
        await env.service.apply_zone_network_effects(
            MAC, "Printer", "isolation", "admin"
        )
    assert f"ips_isolation:{MAC}" in env.db.store
    assert key in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["actor", "revision", "missing"])
async def test_manual_isolation_superseded_during_effects_keeps_ips_metadata(
    env, monkeypatch, change
):
    key = await _prepare_manual_isolation(env, monkeypatch)

    async def effects(*args):
        canonical = "zone_assignment:" + env.assignment.assignment_id
        if change == "actor":
            env.db.store[canonical]["assigned_by"] = "other-admin"
        elif change == "revision":
            env.db.store[queue.current_key(MAC)] = "newer-revision"
        else:
            del env.db.store[canonical]

    env.service._apply_zone_network_effects.side_effect = effects
    with pytest.raises(RuntimeError):
        await env.service.apply_zone_network_effects(
            MAC, "Printer", "isolation", "admin"
        )
    assert f"ips_isolation:{MAC}" in env.db.store
    assert key in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "actor", ["ips_enforcer", "system-auto", "system", "fingerprint-reisolation"]
)
async def test_automatic_isolation_does_not_retire_ips_metadata(
    env, monkeypatch, actor
):
    await _prepare_manual_isolation(env, monkeypatch, actor)
    await env.service.apply_zone_network_effects(MAC, "Printer", "isolation", actor)
    assert f"ips_isolation:{MAC}" in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error", [PermissionError("unsafe lock"), TimeoutError("busy lock")]
)
async def test_manual_isolation_ownership_lock_failure_keeps_retry(
    env, monkeypatch, error
):
    from api.network.zones import operation_ownership

    key = await _prepare_manual_isolation(env, monkeypatch)

    @asynccontextmanager
    async def denied(*args, **kwargs):
        raise error
        yield

    monkeypatch.setattr(operation_ownership, "security_lock", denied)
    with pytest.raises(type(error)):
        await env.service.apply_zone_network_effects(
            MAC, "Printer", "isolation", "admin"
        )
    assert key in env.db.store
    assert f"ips_isolation:{MAC}" in env.db.store
    assert env.db.store[f"device_info:{MAC}"]["zone_application"]["state"] == "failed"


@pytest.mark.asyncio
async def test_manual_isolation_cancellation_keeps_old_ips_and_pending_job(
    env, monkeypatch
):
    key = await _prepare_manual_isolation(env, monkeypatch)
    env.service._apply_zone_network_effects.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await env.service.apply_zone_network_effects(
            MAC, "Printer", "isolation", "admin"
        )
    assert key in env.db.store
    assert f"ips_isolation:{MAC}" in env.db.store


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        None,
        "operation_id",
        "assigned_by",
        "assigned_at",
        "assignment_key",
        "state",
        "canonical",
        "legacy",
    ],
)
async def test_completed_new_revision_retires_old_job_without_reapplying(env, change):
    old_key = await prepare(env)
    env.assignment.zone_id = "guest"
    env.assignment.assignment_id = MAC.replace(":", "") + "_guest"
    env.assignment.assigned_at += timedelta(seconds=1)
    env.db.store[f"device_info:{MAC}"]["zone"] = "guest"
    new_key = await prepare(env)
    await env.service.apply_zone_network_effects(MAC, "Printer", "guest", "admin")
    assert new_key not in env.db.store
    assert old_key in env.db.store
    outcome = env.db.store[f"device_info:{MAC}"]["zone_application"]
    if change == "canonical":
        env.db.store["zone_assignment:" + env.assignment.assignment_id][
            "assigned_by"
        ] = "other-admin"
    elif change == "legacy":
        outcome.pop("operation_id")
    elif change:
        outcome[change] = "different"
    env.service._apply_zone_network_effects.reset_mock()
    env.clock[0] += queue.GRACE_SECONDS + 1
    await queue.recover(env.service)
    env.service._apply_zone_network_effects.assert_not_awaited()
    assert (old_key in env.db.store) is (change is not None)
