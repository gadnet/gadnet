from __future__ import annotations

import asyncio
import importlib
import logging
import types

import pytest
from _cov_api_root_helpers import FakeService, Recorder, forever

import api.core.config_hot_reload as hot_reload
import api.detection as detection_pkg
import api.infrastructure.notifications.push_worker as push_mod
import api.infrastructure.persistence.retention_manager as retention_mod
import api.network.tls_fingerprint as tls_fp
import api.network.zones.manager as zones_manager
from api import scheduling, worker
from api.core import worker_mode
from api.detection import auth_failures, portscan_tail

anomaly_mod = importlib.import_module("api.detection.anomaly_detector")


class _Zones:
    def __init__(self, rec, exc=None):
        self.rec = rec
        self.exc = exc
        self.kwargs = None

    async def soft_initialize(self, **kwargs):
        self.kwargs = kwargs
        self.rec.add("zones.soft_initialize")
        if self.exc:
            raise self.exc


class _TlsFp:
    def __init__(self, rec, exc=None):
        self.rec = rec
        self.exc = exc

    async def initialize(self):
        self.rec.add("tls.initialize")
        if self.exc:
            raise self.exc


def _install(monkeypatch, *, fail=frozenset(), stop_fail=frozenset()):
    rec = Recorder()
    err = RuntimeError("boom")
    h = types.SimpleNamespace()

    h.zones = _Zones(rec, err if "zones" in fail else None)
    monkeypatch.setattr(zones_manager, "zone_manager", h.zones)

    h.detector = FakeService(
        rec,
        "detector",
        start_exc=err if "detector" in fail else None,
        stop_exc=err if "detector" in stop_fail else None,
    )
    monkeypatch.setattr(detection_pkg, "anomaly_detector", h.detector)

    h.portscan = FakeService(
        rec,
        "portscan",
        start_result=True,
        start_exc=err if "portscan" in fail else None,
        stop_exc=err if "portscan" in stop_fail else None,
    )
    monkeypatch.setattr(portscan_tail, "portscan_producer", h.portscan)

    h.bruteforce = FakeService(
        rec,
        "bruteforce",
        start_result=True,
        start_exc=err if "bruteforce" in fail else None,
        stop_exc=err if "bruteforce" in stop_fail else None,
    )
    monkeypatch.setattr(auth_failures, "brute_force_producer", h.bruteforce)

    h.retention = FakeService(
        rec,
        "retention",
        start_exc=err if "retention" in fail else None,
        stop_exc=err if "retention" in stop_fail else None,
    )
    monkeypatch.setattr(retention_mod, "retention_manager", h.retention)

    def _task_factory(name):
        if name in fail:

            def _raise(*a, **k):
                raise err

            return _raise
        return forever(rec, name, exc_on_cancel=err if name in stop_fail else None)

    monkeypatch.setattr(
        anomaly_mod, "anomaly_control_subscriber", _task_factory("control")
    )
    monkeypatch.setattr(
        hot_reload, "traffic_acct_mode_pubsub_listener", _task_factory("acct")
    )
    monkeypatch.setattr(
        hot_reload, "config_changed_pubsub_listener", _task_factory("config")
    )
    monkeypatch.setattr(push_mod, "push_worker", _task_factory("push"))

    def _setup_sched():
        rec.add("scheduler.setup")
        if "scheduler" in fail:
            raise err

    def _shutdown_sched():
        rec.add("scheduler.shutdown")
        if "scheduler" in stop_fail:
            raise err

    monkeypatch.setattr(scheduling, "setup_scheduler", _setup_sched)
    monkeypatch.setattr(scheduling, "shutdown_scheduler", _shutdown_sched)

    monkeypatch.setattr(
        tls_fp, "tls_fingerprint_manager", _TlsFp(rec, err if "tls" in fail else None)
    )

    async def _tls_sched():
        rec.add("tls.scheduler")

    monkeypatch.setattr(tls_fp, "setup_tls_fingerprint_scheduler", _tls_sched)

    h.metrics_handle = object()
    h.metrics_calls = []

    def _start_metrics(name, logger, **kw):
        h.metrics_calls.append(("start", name, kw))
        rec.add("metrics.start")
        return h.metrics_handle

    def _stop_metrics(name, logger, handle):
        h.metrics_calls.append(("stop", name, handle))
        rec.add("metrics.stop")

    monkeypatch.setattr(worker, "start_metrics_server", _start_metrics)
    monkeypatch.setattr(worker, "stop_metrics_server", _stop_metrics)

    def _stop_event():
        ev = asyncio.Event()
        asyncio.get_running_loop().call_soon(ev.set)
        rec.add("stop_event.installed")
        return ev

    monkeypatch.setattr(worker, "install_stop_event", _stop_event)
    return rec, h


async def test_run_starts_everything_then_shuts_down_in_reverse(monkeypatch):
    rec, h = _install(monkeypatch)

    await worker._run()

    ev = rec.events
    assert ev[0] == "zones.soft_initialize"
    assert h.zones.kwargs == {"read_only": True}
    for a, b in [
        ("metrics.start", "detector.start"),
        ("detector.start", "portscan.start"),
        ("portscan.start", "bruteforce.start"),
        ("bruteforce.start", "scheduler.setup"),
        ("scheduler.setup", "tls.initialize"),
        ("tls.initialize", "tls.scheduler"),
        ("retention.start", "stop_event.installed"),
    ]:
        assert rec.index(a) < rec.index(b), (a, b, ev)
    for name in ("control", "acct", "config", "push"):
        assert f"{name}.run" in ev
        assert f"{name}.cancelled" in ev
    for a, b in [
        ("retention.stop", "scheduler.shutdown"),
        ("scheduler.shutdown", "bruteforce.stop"),
        ("bruteforce.stop", "portscan.stop"),
        ("portscan.stop", "detector.stop"),
        ("detector.stop", "metrics.stop"),
    ]:
        assert rec.index(a) < rec.index(b), (a, b, ev)
    assert ev[-1] == "metrics.stop"
    assert h.metrics_calls[0][2]["default_port"] == 9109
    assert h.metrics_calls[-1] == ("stop", "gadnet-worker", h.metrics_handle)


async def test_zone_mirror_failure_refuses_startup(monkeypatch):
    rec, _ = _install(monkeypatch, fail={"zones"})

    with pytest.raises(RuntimeError, match="boom"):
        await worker._run()

    assert rec.events == ["zones.soft_initialize"]


async def test_failed_starts_are_fail_open_and_not_stopped(monkeypatch, caplog):
    rec, _ = _install(
        monkeypatch,
        fail={
            "detector",
            "portscan",
            "bruteforce",
            "control",
            "scheduler",
            "tls",
            "acct",
            "config",
            "push",
            "retention",
        },
    )
    caplog.set_level(logging.WARNING, logger="gadnet.worker")

    await worker._run()

    ev = rec.events
    assert "retention.start" in ev and "stop_event.installed" in ev
    for name in ("detector.stop", "portscan.stop", "bruteforce.stop", "retention.stop"):
        assert name not in ev
    assert "scheduler.shutdown" in ev
    assert ev[-1] == "metrics.stop"
    text = caplog.text
    for msg in (
        "anomaly detector failed to start",
        "port-scan producer failed to start",
        "brute-force producer failed to start",
        "anomaly control subscriber failed",
        "scheduler failed to start",
        "TLS fingerprint scheduler failed to register",
        "traffic accounting mode listener failed",
        "config change listener failed",
        "push consumer failed to start",
        "retention sweeper failed to start",
    ):
        assert msg in text, msg


async def test_producers_that_report_not_started_are_not_stopped(monkeypatch):
    rec, h = _install(monkeypatch)
    h.portscan.start_result = False
    h.bruteforce.start_result = False

    await worker._run()

    assert "portscan.start" in rec.events and "portscan.stop" not in rec.events
    assert "bruteforce.start" in rec.events and "bruteforce.stop" not in rec.events


async def test_stop_failures_are_logged_and_shutdown_continues(monkeypatch, caplog):
    rec, _ = _install(
        monkeypatch,
        stop_fail={
            "retention",
            "config",
            "acct",
            "control",
            "push",
            "scheduler",
            "bruteforce",
            "portscan",
            "detector",
        },
    )
    caplog.set_level(logging.WARNING, logger="gadnet.worker")

    await worker._run()

    assert rec.events[-1] == "metrics.stop"
    text = caplog.text
    for msg in (
        "retention stop failed",
        "config change listener stop failed",
        "traffic accounting mode listener stop failed",
        "control task stop failed",
        "push task stop failed",
        "scheduler stop failed",
        "brute-force producer stop failed",
        "port-scan producer stop failed",
        "anomaly detector stop failed",
    ):
        assert msg in text, msg


async def test_cancelled_wait_still_runs_shutdown(monkeypatch):
    rec, _ = _install(monkeypatch)

    class _CancelledEvent:
        async def wait(self):
            raise asyncio.CancelledError

    monkeypatch.setattr(worker, "install_stop_event", lambda: _CancelledEvent())

    await worker._run()

    assert "detector.stop" in rec.events
    assert rec.events[-1] == "metrics.stop"


def test_main_dormant_in_process_mode_does_not_run(monkeypatch):
    calls = []
    monkeypatch.setattr(worker, "bootstrap_environment", lambda n, l: calls.append(n))
    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: False)
    monkeypatch.setattr(worker_mode, "get_worker_mode", lambda: "in_process")

    async def _never():
        raise AssertionError("_run must not start in in_process mode")

    monkeypatch.setattr(worker, "_run", _never)

    worker.main()

    assert calls == ["gadnet-worker"]


def test_main_separate_mode_runs_and_swallows_keyboard_interrupt(monkeypatch):
    ran = []
    monkeypatch.setattr(worker, "bootstrap_environment", lambda n, l: None)
    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: True)

    async def _run():
        ran.append(True)
        raise KeyboardInterrupt

    monkeypatch.setattr(worker, "_run", _run)

    worker.main()

    assert ran == [True]
