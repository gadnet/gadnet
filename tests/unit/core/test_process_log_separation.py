from __future__ import annotations

import logging

import pytest

from api.core import process_identity
from api.core.process_identity import (
    ENFORCER_ROLE,
    WEB_ROLE,
    WORKER_ROLE,
    get_process_role,
    log_file_for_role,
    set_process_role,
)


@pytest.fixture(autouse=True)
def _reset_role():
    original = process_identity._explicit_role
    yield
    process_identity._explicit_role = original


def test_web_app_keeps_api_log():
    assert log_file_for_role("/var/log/gadnet/api.log", WEB_ROLE) == (
        "/var/log/gadnet/api.log"
    )


@pytest.mark.parametrize(
    "role,expected",
    [
        (WORKER_ROLE, "/var/log/gadnet/api-worker.log"),
        (ENFORCER_ROLE, "/var/log/gadnet/api-enforcer.log"),
    ],
)
def test_background_processes_get_their_own_file(role, expected):
    assert log_file_for_role("/var/log/gadnet/api.log", role) == expected


def test_every_role_maps_to_a_distinct_path():
    paths = {
        log_file_for_role("/var/log/gadnet/api.log", role)
        for role in (WEB_ROLE, WORKER_ROLE, ENFORCER_ROLE)
    }
    assert len(paths) == 3, f"roles collide on the same log file: {paths}"


def test_explicit_role_wins_over_environment(monkeypatch):
    monkeypatch.setenv("GADNET_PROCESS_ROLE", "gadnet-worker")
    set_process_role(ENFORCER_ROLE)
    assert get_process_role() == ENFORCER_ROLE


def test_environment_is_used_when_nothing_was_declared(monkeypatch):
    process_identity._explicit_role = None
    monkeypatch.setenv("GADNET_PROCESS_ROLE", ENFORCER_ROLE)
    assert get_process_role() == ENFORCER_ROLE


def test_argv_identifies_a_python_m_entrypoint(monkeypatch):
    process_identity._explicit_role = None
    monkeypatch.delenv("GADNET_PROCESS_ROLE", raising=False)
    monkeypatch.setattr("sys.argv", ["/opt/gadnet/api/enforcer.py"])
    assert get_process_role() == ENFORCER_ROLE


def test_unknown_entrypoint_falls_back_to_the_web_role(monkeypatch):
    process_identity._explicit_role = None
    monkeypatch.delenv("GADNET_PROCESS_ROLE", raising=False)
    monkeypatch.setattr("sys.argv", ["/usr/bin/uvicorn"])
    assert get_process_role() == WEB_ROLE


def test_bootstrap_declares_the_role_before_logging_is_configured():
    import inspect

    from api.core import process_bootstrap

    source = inspect.getsource(process_bootstrap.bootstrap_environment)
    set_at = source.index("set_process_role(process_name)")
    basic_config_at = source.index("logging.basicConfig")
    assert set_at < basic_config_at, (
        "the role must be declared before any logging configuration, "
        "otherwise handlers are built against the wrong path"
    )


def test_formatter_emits_the_pid():
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s[%(process)d] - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    record = logging.LogRecord(
        name="gadnet.enforcer",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="running (awaiting SIGTERM)",
        args=(),
        exc_info=None,
    )
    rendered = formatter.format(record)
    assert f"[{record.process}]" in rendered


def test_configured_formatter_includes_process_id():
    import inspect

    from api.infrastructure.logging import logger_factory

    source = inspect.getsource(logger_factory)
    assert "%(process)d" in source, (
        "logger_factory no longer emits a PID; a shared log becomes "
        "unattributable again"
    )
