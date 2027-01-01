from __future__ import annotations

import inspect

import api.worker as worker_module
from api.core import worker_mode


def test_worker_run_starts_detector_and_scheduler_together():
    lifecycle = inspect.getsource(worker_module._run)
    assert "await _start_detection_services(" in lifecycle
    assert "await _start_scheduled_jobs(" in lifecycle
    assert "anomaly_detector.start" in inspect.getsource(
        worker_module._start_detection_services
    )
    assert "setup_scheduler" in inspect.getsource(worker_module._start_scheduled_jobs)


def test_separate_mode_keeps_scheduler_off_the_web(monkeypatch):

    def fake_get(key, default=None, value_type=str):
        return "separate_process" if key == "GADNET_WORKER_MODE" else default

    monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)
    assert worker_mode.scheduler_runs_in_web() is False


def test_in_process_runs_everything_on_web(monkeypatch):
    def fake_get(key, default=None, value_type=str):
        return "in_process" if key == "GADNET_WORKER_MODE" else default

    monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)
    assert worker_mode.scheduler_runs_in_web() is True
