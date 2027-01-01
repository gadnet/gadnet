from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_audit
from fastapi import BackgroundTasks, HTTPException

import api.admin.routes.system_control as sc
from api.admin.voice.assistant_session import is_critical_request
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status


class FlushDb:
    def __init__(self):
        self.backup: object = True
        self.snapshot: object = True

    async def backup_to_file(self):
        if isinstance(self.backup, Exception):
            raise self.backup
        return self.backup

    async def snapshot_to_disk(self):
        if isinstance(self.snapshot, Exception):
            raise self.snapshot
        return self.snapshot


@pytest.fixture
def env(monkeypatch):
    db = FlushDb()
    monkeypatch.setattr(module("api.core.database"), "db", db)
    audit_mod = module("api.infrastructure.logging.audit_logger")
    flushed = []

    async def flush_queue(timeout):
        flushed.append(timeout)

    monkeypatch.setattr(audit_mod, "flush_audit_queue", flush_queue)
    lbu = {"value": True}

    async def lbu_now(reason, lock_acquire_timeout):
        if isinstance(lbu["value"], Exception):
            raise lbu["value"]
        return lbu["value"]

    monkeypatch.setattr(sc, "flush_lbu_commit_now", lbu_now)
    power = []
    verify = {"value": (True, "")}

    async def verify_persist():
        if isinstance(verify["value"], Exception):
            raise verify["value"]
        return verify["value"]

    async def reboot():
        power.append("reboot")

    async def shutdown():
        power.append("shutdown")

    monkeypatch.setattr(sc, "priv_verify_persist_async", verify_persist)
    monkeypatch.setattr(sc, "priv_reboot_async", reboot)
    monkeypatch.setattr(sc, "priv_shutdown_async", shutdown)
    monkeypatch.setattr(
        sc,
        "_power_state",
        {
            "action": None,
            "phase": "idle",
            "flush": None,
            "reason": None,
            "started_monotonic": None,
        },
    )
    real_sleep = asyncio.sleep

    async def no_sleep(seconds, *a, **k):
        await real_sleep(0)

    monkeypatch.setattr(sc.asyncio, "sleep", no_sleep)
    conf: dict = {}
    monkeypatch.setattr(
        sc, "_get_system_value", lambda k, d=None, t=None: conf.get(k, d)
    )
    audit = patch_audit(monkeypatch, sc)
    return SimpleNamespace(
        db=db,
        lbu=lbu,
        power=power,
        verify=verify,
        audit=audit,
        conf=conf,
        flushed=flushed,
        u=admin_user(),
    )


def test_timeouts_read_system_conf(env):
    env.conf["SYSTEM_POWER_FLUSH_TIMEOUT_SECONDS"] = "12"
    assert sc._flush_timeout_seconds() == 12.0
    assert sc._db_backup_timeout_seconds() == sc._DB_BACKUP_TIMEOUT_DEFAULT
    assert sc._redis_snapshot_timeout_seconds() == sc._REDIS_SNAPSHOT_TIMEOUT_DEFAULT
    assert sc._lbu_lock_timeout_seconds() == sc._LBU_LOCK_TIMEOUT_DEFAULT
    assert sc._verify_timeout_seconds() == sc._VERIFY_TIMEOUT_DEFAULT


async def test_flush_all_steps(env):
    assert await sc._flush_state_before_power_action("reboot") == {
        "db_backup": True,
        "redis_snapshot": True,
        "lbu_commit": True,
    }
    assert env.flushed == [5.0]
    env.db.backup = RuntimeError("disk")
    env.db.snapshot = RuntimeError("acl")
    env.lbu["value"] = RuntimeError("lock")
    assert await sc._flush_state_before_power_action("shutdown") == {
        "db_backup": False,
        "redis_snapshot": False,
        "lbu_commit": False,
    }


async def test_flush_step_timeouts(env, monkeypatch):
    async def slow():
        await asyncio.Event().wait()

    env.db.backup_to_file = slow
    env.db.snapshot_to_disk = slow
    env.conf["SYSTEM_POWER_DB_BACKUP_TIMEOUT_SECONDS"] = 0.01
    env.conf["SYSTEM_POWER_REDIS_SNAPSHOT_TIMEOUT_SECONDS"] = 0.01
    out = await sc._flush_state_before_power_action("reboot")
    assert out == {"db_backup": False, "redis_snapshot": False, "lbu_commit": True}


async def test_delayed_reboot_success(env):
    await sc._delayed_action("reboot", "admin")
    assert env.power == ["reboot"]
    assert sc._power_state["phase"] == "powering_off"
    types = env.audit.event_types()
    assert types[0] == "system:reboot:intent" and types[-1] == "system:reboot"


async def test_delayed_reboot_aborts_when_not_persisted(env):
    env.lbu["value"] = False
    env.verify["value"] = (False, "apkovl missing")
    await sc._delayed_action("reboot", "admin")
    assert env.power == []
    assert sc._power_state["phase"] == "aborted"
    assert sc._power_state["reason"] == "apkovl missing"
    assert "system:power_flush_degraded" in env.audit.event_types()
    assert env.audit.event_types()[-1] == "system:reboot:aborted"

    env.verify["value"] = RuntimeError("probe crashed")
    await sc._delayed_action("reboot", "admin")
    assert "persistence verify errored" in sc._power_state["reason"]


async def test_delayed_shutdown_with_degraded_and_failing_flush(env, monkeypatch):
    env.db.backup = False
    await sc._delayed_action("shutdown", "admin")
    assert env.power == ["shutdown"]
    assert sc._power_state["flush"]["db_backup"] is False

    async def broken_flush(action):
        raise RuntimeError("flush exploded")

    monkeypatch.setattr(sc, "_flush_state_before_power_action", broken_flush)
    await sc._delayed_action("shutdown", "admin")
    assert env.power == ["shutdown", "shutdown"]
    assert sc._power_state["flush"] == {}


async def test_delayed_action_flush_budget_and_power_failure(env, monkeypatch):
    async def stuck(action):
        await asyncio.Event().wait()

    monkeypatch.setattr(sc, "_flush_state_before_power_action", stuck)
    env.conf["SYSTEM_POWER_FLUSH_TIMEOUT_SECONDS"] = 0.01

    async def failing_shutdown():
        raise OSError("doas denied")

    monkeypatch.setattr(sc, "priv_shutdown_async", failing_shutdown)
    await sc._delayed_action("shutdown", "admin")
    assert sc._power_state["phase"] == "aborted"
    assert "system:shutdown" not in env.audit.event_types()
    status = sc.read_power_action_status()
    assert not status["ready_to_power_off"]
    assert status["degraded_steps"] == ["db_backup", "lbu_commit", "redis_snapshot"]


async def test_power_status_waits_for_the_privileged_handoff(env, monkeypatch):
    entered = asyncio.Event()
    accepted = asyncio.Event()

    async def hold_handoff():
        entered.set()
        await accepted.wait()

    monkeypatch.setattr(sc, "priv_shutdown_async", hold_handoff)
    sc._set_power_phase("flushing", action="shutdown")
    task = asyncio.create_task(sc._delayed_action("shutdown", "admin"))
    try:
        await asyncio.wait_for(entered.wait(), timeout=1)
        assert sc.read_power_action_status()["phase"] == "flushed"
        assert not sc.read_power_action_status()["ready_to_power_off"]
    finally:
        accepted.set()
        await task
    assert sc.read_power_action_status()["ready_to_power_off"]


async def test_control_endpoint_and_status(env):
    bg = BackgroundTasks()
    with pytest.raises(HTTPException) as exc:
        await sc.system_control(
            sc.SystemControlRequest(action="dance"), bg, current_user=env.u
        )
    assert exc.value.status_code == 400
    out = await sc.system_control(
        sc.SystemControlRequest(action="reboot"), bg, current_user=env.u
    )
    assert out == {"status": "accepted", "action": "reboot"}
    assert len(bg.tasks) == 1
    status = await sc.system_control_status(current_user=env.u)
    assert (
        status["phase"],
        status["ready_to_power_off"],
        status["persist_degraded"],
    ) == ("flushing", False, False)
    sc._set_power_phase(
        "flushed", flush={"db_backup": True, "lbu_commit": False}, reason="x"
    )
    status = await sc.system_control_status(current_user=env.u)
    assert status["degraded_steps"] == ["lbu_commit", "redis_snapshot"]


@pytest.mark.parametrize(
    "question",
    ["Czy zapisano dane przed wyłączeniem?", "Show shutdown save status"],
)
def test_power_status_questions_are_reads(question):
    command = quick_plan_request(question, "admin")
    assert command.operation == "get_power_action_status"
    assert not is_critical_request(question)


def test_power_status_request_does_not_allow_a_combined_reboot():
    assert is_critical_request("Show shutdown save status and reboot")


async def test_assistant_power_snapshot_does_not_reuse_prior_attempt(env):
    assert (await read_status("get_power_action_status", "en")).details[
        "phase"
    ] == "idle"
    sc._set_power_phase(
        "powering_off",
        action="shutdown",
        flush={"db_backup": True, "redis_snapshot": False},
    )
    saved = await read_status("get_power_action_status", "en")
    assert saved.details["flush"] == {
        "db_backup": True,
        "redis_snapshot": False,
        "lbu_commit": None,
    }
    assert (
        "safe to power off" not in saved.message
        and "Confirm completion" in saved.message
    )

    sc._set_power_phase("flushing", action="reboot")
    active = await read_status("get_power_action_status", "pl")
    assert active.details == {"phase": "flushing", "action": "reboot", "flush": {}}
    assert sc.read_power_action_status()["flush"] is None


async def test_restart_app_and_detached_restart(env, monkeypatch, tmp_path):
    monkeypatch.setattr(sc, "IS_WINDOWS", True)
    out = await sc.system_control_restart_app(current_user=env.u)
    assert out["dev_noop"] is True
    assert await sc.schedule_detached_app_restart("toggle") is None

    monkeypatch.setattr(sc, "IS_WINDOWS", False)
    monkeypatch.setattr(sc, "IS_DEVELOPMENT", False)
    spawn = {"value": (1234, None)}
    monkeypatch.setattr(sc, "_spawn_app_restart", lambda: spawn["value"])
    out = await sc.system_control_restart_app(current_user=env.u)
    assert out == {"status": "accepted", "action": "restart_app"}
    assert await sc.schedule_detached_app_restart("toggle") is None
    spawn["value"] = (None, "script missing")
    assert await sc.schedule_detached_app_restart("toggle") == "script missing"
    with pytest.raises(HTTPException) as exc:
        await sc.system_control_restart_app(current_user=env.u)
    assert exc.value.status_code == 500


def test_spawn_app_restart_missing_script(monkeypatch, tmp_path):
    monkeypatch.setattr(sc, "_APP_RESTART_SCRIPT", str(tmp_path / "missing.sh"))
    pid, err = sc._spawn_app_restart()
    assert pid is None and err.startswith("Restart script not found")
