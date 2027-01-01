from __future__ import annotations

import pytest

from api.core import worker_mode


@pytest.fixture
def set_mode(monkeypatch):

    def _set(value):
        def fake_get(key, default=None, value_type=str):
            if key == "GADNET_WORKER_MODE":
                return value if value is not None else default
            return default

        monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)

    return _set


def test_default_is_in_process(set_mode):
    set_mode(None)
    assert worker_mode.get_worker_mode() == "in_process"
    assert worker_mode.is_separate_worker_mode() is False
    assert worker_mode.scheduler_runs_in_web() is True


def test_separate_process_recognised(set_mode):
    set_mode("separate_process")
    assert worker_mode.get_worker_mode() == "separate_process"
    assert worker_mode.is_separate_worker_mode() is True
    assert worker_mode.scheduler_runs_in_web() is False


def test_in_process_explicit(set_mode):
    set_mode("in_process")
    assert worker_mode.is_separate_worker_mode() is False
    assert worker_mode.scheduler_runs_in_web() is True


def test_unknown_value_degrades_to_in_process(set_mode):
    set_mode("seperate")
    assert worker_mode.get_worker_mode() == "in_process"
    assert worker_mode.scheduler_runs_in_web() is True


def test_worker_module_imports_without_bootstrap():
    import api.worker as worker_module

    assert callable(worker_module.main)
    assert callable(worker_module._run)
    assert callable(worker_module.bootstrap_environment)


@pytest.mark.parametrize(
    "environ",
    [
        {},
        {"WEB_CONCURRENCY": "1"},
        {"GUNICORN_WORKERS": "1"},
        {"WEB_CONCURRENCY": "1", "GUNICORN_WORKERS": "1"},
    ],
)
def test_single_web_worker_environment_is_accepted(environ):
    worker_mode.validate_web_worker_environment(environ)


@pytest.mark.parametrize("name", ["WEB_CONCURRENCY", "GUNICORN_WORKERS"])
@pytest.mark.parametrize("value", ["2", "0", "-1", "many", "", "1.5"])
def test_invalid_web_worker_count_is_rejected(name, value):
    other = "GUNICORN_WORKERS" if name == "WEB_CONCURRENCY" else "WEB_CONCURRENCY"
    with pytest.raises(RuntimeError, match=name):
        worker_mode.validate_web_worker_environment({name: value, other: "1"})
