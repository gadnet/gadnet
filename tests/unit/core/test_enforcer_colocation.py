from __future__ import annotations

import inspect
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest

import api.enforcer as enforcer_module
from api.core import enforcer_mode

_REPO = Path(__file__).resolve().parents[3]


def test_enforcer_run_starts_monitor_and_owns_the_manager():
    src = inspect.getsource(enforcer_module._run)
    assert "start_conditional_monitor" in src
    assert "conditional_block_manager.initialize()" in src
    assert "resync_enforcement" in src
    assert "enforcement_control_subscriber" in src
    assert "_mgr.shutdown()" in src


def test_enforcer_is_dormant_unless_the_flag_is_flipped():
    src = inspect.getsource(enforcer_module.main)
    assert "is_separate_enforcer_mode" in src


def test_mode_helpers(monkeypatch):
    def fake_get(key, default=None, value_type=str):
        return "separate_process" if key == "GADNET_ENFORCER_MODE" else default

    monkeypatch.setattr(enforcer_mode, "_get_system_value", fake_get)
    assert enforcer_mode.is_separate_enforcer_mode() is True
    assert enforcer_mode.enforcement_runs_in_web() is False


def test_unknown_mode_degrades_to_in_process(monkeypatch):

    def fake_get(key, default=None, value_type=str):
        return "seperate_process" if key == "GADNET_ENFORCER_MODE" else default

    monkeypatch.setattr(enforcer_mode, "_get_system_value", fake_get)
    assert enforcer_mode.get_enforcer_mode() == "in_process"
    assert enforcer_mode.enforcement_runs_in_web() is True


@pytest.mark.parametrize("enforce_here", [False, True])
async def test_web_startup_gates_the_monitor_on_the_mode(monkeypatch, enforce_here):
    from api.admin import startup
    from api.network.dns_filter import conditional_manager, scheduler_tasks

    manager = Mock(
        initialize=AsyncMock(), get_health=AsyncMock(return_value={"healthy": True})
    )
    start = AsyncMock()
    schedule = AsyncMock()
    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: enforce_here)
    monkeypatch.setattr(conditional_manager, "conditional_block_manager", manager)
    monkeypatch.setattr(scheduler_tasks, "start_conditional_monitor", start)
    monkeypatch.setattr(scheduler_tasks, "setup_dns_filter_scheduler", schedule)

    await startup._initialize_conditional_blocking(Mock())

    manager.initialize.assert_awaited_once_with(read_only=not enforce_here)
    if enforce_here:
        start.assert_awaited_once_with()
        schedule.assert_awaited_once_with()
    else:
        start.assert_not_awaited()
        schedule.assert_not_awaited()


def test_openrc_service_exists_with_lf_endings_and_static_depend():
    script = _REPO / "router" / "system" / "init.d" / "gadnet-enforcer"
    raw = script.read_bytes()
    assert b"\r" not in raw, "CRLF breaks the OpenRC shebang (hook H1)"

    text = raw.decode("utf-8")
    depend = text[
        text.index("depend() {") : text.index("# ====", text.index("depend() {"))
    ]
    assert "GADNET_ENFORCER_MODE" not in depend, (
        "depend() must be static — gendepends sources it with an empty "
        "system.conf (rule 30)"
    )
    assert "GADNET_ENFORCER_MODE:-in_process" in text
    assert 'command_args="-m api.enforcer"' in text
