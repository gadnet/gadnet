from __future__ import annotations

import asyncio
import logging
import types

import pytest
from _cov_api_root_helpers import Recorder, forever

import api.core.config as core_config
import api.network.dns_filter.conditional_manager as cond_mod
import api.network.dns_filter.enforcement_control as enf_control
import api.network.dns_filter.scheduler_tasks as sched_tasks
import api.network.zones.manager as zones_manager
import api.scheduling.scheduler as scheduler_mod
from api import enforcer
from api.core import enforcer_mode
from api.network.dns_filter import dns_stats


class _Zones:
    def __init__(self, rec, exc=None):
        self.rec, self.exc, self.kwargs = rec, exc, None

    async def soft_initialize(self, **kwargs):
        self.kwargs = kwargs
        self.rec.add("zones.soft_initialize")
        if self.exc:
            raise self.exc


class _CondMgr:
    def __init__(self, rec, fail):
        self.rec, self.fail = rec, fail

    async def initialize(self):
        self.rec.add("cond.initialize")
        if "init" in self.fail:
            raise RuntimeError("init")

    async def resync_enforcement(self):
        self.rec.add("cond.resync")
        if "resync" in self.fail:
            raise RuntimeError("resync")


class _Sched:
    def __init__(self, rec, running=True, exc=None):
        self.rec, self.running, self.exc = rec, running, exc
        self.shutdown_kwargs = None

    def shutdown(self, **kwargs):
        self.rec.add("scheduler.shutdown")
        self.shutdown_kwargs = kwargs
        if self.exc:
            raise self.exc


def _install(monkeypatch, *, fail=frozenset(), sched=None, mirror_exc_on_cancel=False):
    rec = Recorder()
    h = types.SimpleNamespace()
    h.zones = _Zones(rec, RuntimeError("zones") if "zones" in fail else None)
    monkeypatch.setattr(zones_manager, "zone_manager", h.zones)
    monkeypatch.setattr(cond_mod, "conditional_block_manager", _CondMgr(rec, fail))

    if "control" in fail:

        def _control():
            raise RuntimeError("control")

    else:
        _control = forever(
            rec,
            "control",
            exc_on_cancel=RuntimeError("ctl") if "control_stop" in fail else None,
        )
    monkeypatch.setattr(enf_control, "enforcement_control_subscriber", _control)

    async def _start_mon():
        rec.add("monitor.start")
        if "monitor" in fail:
            raise RuntimeError("monitor")

    async def _stop_mon():
        rec.add("monitor.stop")
        if "monitor_stop" in fail:
            raise RuntimeError("monitor stop")

    async def _setup_dns_sched():
        rec.add("dns_scheduler.setup")
        if "dns_sched" in fail:
            raise RuntimeError("dns sched")

    monkeypatch.setattr(sched_tasks, "start_conditional_monitor", _start_mon)
    monkeypatch.setattr(sched_tasks, "stop_conditional_monitor", _stop_mon)
    monkeypatch.setattr(sched_tasks, "setup_dns_filter_scheduler", _setup_dns_sched)

    monkeypatch.setattr(
        enforcer,
        "_dns_stats_mirror_loop",
        forever(
            rec,
            "mirror",
            exc_on_cancel=RuntimeError("mirror") if mirror_exc_on_cancel else None,
        ),
    )

    h.sched = sched if sched is not None else _Sched(rec)
    if "get_scheduler" in fail:

        def _get():
            raise RuntimeError("no scheduler")

        monkeypatch.setattr(scheduler_mod, "get_scheduler", _get)
    else:
        monkeypatch.setattr(scheduler_mod, "get_scheduler", lambda: h.sched)

    h.metrics = []
    monkeypatch.setattr(
        enforcer,
        "start_metrics_server",
        lambda n, l, **kw: (h.metrics.append(kw), rec.add("metrics.start"), "H")[2],
    )
    monkeypatch.setattr(
        enforcer,
        "stop_metrics_server",
        lambda n, l, handle: (h.metrics.append(handle), rec.add("metrics.stop")),
    )

    def _stop_event():
        ev = asyncio.Event()
        asyncio.get_running_loop().call_soon(ev.set)
        rec.add("stop_event.installed")
        return ev

    monkeypatch.setattr(enforcer, "install_stop_event", _stop_event)
    return rec, h


async def test_run_happy_path_order_and_shutdown(monkeypatch):
    rec, h = _install(monkeypatch)

    await enforcer._run()

    ev = rec.events
    for a, b in [
        ("metrics.start", "zones.soft_initialize"),
        ("zones.soft_initialize", "cond.initialize"),
        ("cond.initialize", "cond.resync"),
        ("cond.resync", "monitor.start"),
        ("monitor.start", "dns_scheduler.setup"),
        ("dns_scheduler.setup", "stop_event.installed"),
        ("mirror.cancelled", "monitor.stop"),
        ("monitor.stop", "control.cancelled"),
        ("control.cancelled", "scheduler.shutdown"),
        ("scheduler.shutdown", "metrics.stop"),
    ]:
        assert rec.index(a) < rec.index(b), (a, b, ev)
    assert h.zones.kwargs == {"read_only": True}
    assert "mirror.run" in ev and "control.run" in ev
    assert h.sched.shutdown_kwargs == {"wait": False}
    assert h.metrics[0]["default_port"] == 9110
    assert h.metrics[-1] == "H"


async def test_monitor_failure_skips_mirror_and_monitor_stop(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger="gadnet.enforcer")
    rec, _ = _install(
        monkeypatch,
        fail={"zones", "init", "resync", "control", "monitor", "dns_sched"},
    )

    await enforcer._run()

    ev = rec.events
    assert "dns_scheduler.setup" in ev and "stop_event.installed" in ev
    assert "mirror.run" not in ev
    assert "monitor.stop" not in ev
    assert ev[-1] == "metrics.stop"
    for msg in (
        "zone manager soft init failed",
        "conditional block manager init failed",
        "startup resync failed",
        "enforcement control subscriber failed",
        "DNS query monitor failed to start",
        "DNS filter scheduler failed to register",
    ):
        assert msg in caplog.text, msg


async def test_stop_failures_are_logged(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger="gadnet.enforcer")
    rec, h = _install(
        monkeypatch,
        fail={"monitor_stop", "control_stop"},
        mirror_exc_on_cancel=True,
    )
    h.sched.exc = RuntimeError("sched")

    await enforcer._run()

    assert rec.events[-1] == "metrics.stop"
    for msg in (
        "mirror task stop failed",
        "monitor stop failed",
        "control task stop failed",
        "scheduler stop failed",
    ):
        assert msg in caplog.text, msg


async def test_scheduler_not_running_or_absent_is_left_alone(monkeypatch):
    rec, h = _install(monkeypatch)
    h.sched.running = False
    await enforcer._run()
    assert "scheduler.shutdown" not in rec.events

    rec2, _ = _install(monkeypatch, fail={"get_scheduler"})
    await enforcer._run()
    assert rec2.events[-1] == "metrics.stop"


async def test_cancelled_wait_still_shuts_down(monkeypatch):
    rec, _ = _install(monkeypatch)

    class _Ev:
        async def wait(self):
            raise asyncio.CancelledError

    monkeypatch.setattr(enforcer, "install_stop_event", lambda: _Ev())
    await enforcer._run()
    assert "monitor.stop" in rec.events


class _Agg:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    async def mirror_snapshot_to_redis(self):
        self.calls += 1
        out = self.outcomes.pop(0)
        if isinstance(out, BaseException):
            raise out


async def test_mirror_loop_uses_configured_interval_survives_errors_and_stops_on_cancel(
    monkeypatch, caplog
):
    caplog.set_level(logging.INFO, logger="gadnet.enforcer")
    agg = _Agg([RuntimeError("redis down"), None, asyncio.CancelledError()])
    monkeypatch.setattr(dns_stats, "dns_stats_aggregator", agg)
    monkeypatch.setattr(
        core_config,
        "get_config",
        lambda: types.SimpleNamespace(
            monitoring=types.SimpleNamespace(METRICS_HISTORY_SAMPLE_SEC=7)
        ),
    )
    sleeps = []

    async def _sleep(s):
        sleeps.append(s)

    monkeypatch.setattr(enforcer.asyncio, "sleep", _sleep)

    await enforcer._dns_stats_mirror_loop()

    assert sleeps == [7, 7, 7]
    assert agg.calls == 3
    assert "DNS stats mirror failed: redis down" in caplog.text
    assert "DNS stats mirror loop cancelled" in caplog.text


async def test_mirror_loop_falls_back_to_30s_when_config_unreadable(monkeypatch):
    agg = _Agg([asyncio.CancelledError()])
    monkeypatch.setattr(dns_stats, "dns_stats_aggregator", agg)

    def _broken():
        raise RuntimeError("config not ready")

    monkeypatch.setattr(core_config, "get_config", _broken)
    sleeps = []

    async def _sleep(s):
        sleeps.append(s)

    monkeypatch.setattr(enforcer.asyncio, "sleep", _sleep)

    await enforcer._dns_stats_mirror_loop()

    assert sleeps == [30]


def test_main_dormant_in_process(monkeypatch):
    booted = []
    monkeypatch.setattr(
        enforcer, "bootstrap_environment", lambda n, l: booted.append(n)
    )
    monkeypatch.setattr(enforcer_mode, "is_separate_enforcer_mode", lambda: False)
    monkeypatch.setattr(enforcer_mode, "get_enforcer_mode", lambda: "in_process")

    async def _never():
        raise AssertionError("must stay dormant")

    monkeypatch.setattr(enforcer, "_run", _never)
    enforcer.main()
    assert booted == ["gadnet-enforcer"]


def test_main_separate_runs_and_handles_keyboard_interrupt(monkeypatch):
    monkeypatch.setattr(enforcer, "bootstrap_environment", lambda n, l: None)
    monkeypatch.setattr(enforcer_mode, "is_separate_enforcer_mode", lambda: True)
    ran = []

    async def _run():
        ran.append(1)
        raise KeyboardInterrupt

    monkeypatch.setattr(enforcer, "_run", _run)
    enforcer.main()
    assert ran == [1]


def test_main_propagates_other_errors(monkeypatch):
    monkeypatch.setattr(enforcer, "bootstrap_environment", lambda n, l: None)
    monkeypatch.setattr(enforcer_mode, "is_separate_enforcer_mode", lambda: True)

    async def _run():
        raise ValueError("bad")

    monkeypatch.setattr(enforcer, "_run", _run)
    with pytest.raises(ValueError):
        enforcer.main()
