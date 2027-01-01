from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

import api.monitoring.health_check as hc


@pytest.mark.parametrize("status", ["unknown", "not_initialized", "unexpected", None])
def test_unknown_firewall_state_is_not_healthy(status):
    data = {
        "services": {
            name: {"status": "healthy"}
            for name in ("database", "network_monitor", "firewall", "zone_manager")
        },
        "security": {"monitor_status": "healthy"},
    }
    data["services"]["firewall"]["status"] = status
    assert hc._determine_overall_status(data) == "degraded"


def test_browser_only_failure_degrades_health_and_names_the_cause():
    data = {
        "services": {
            name: {"status": "healthy"}
            for name in ("database", "network_monitor", "firewall", "zone_manager")
        },
        "security": {"monitor_status": "healthy"},
    }
    data["services"]["browser_only"] = {"status": "degraded"}
    assert hc._determine_overall_status(data) == "degraded"
    assert "browser_only=degraded" in hc._collect_degraded_subsystems(data)


def test_collect_degraded_subsystems_empty_when_all_healthy():
    health_data = {
        "services": {
            "database": {"status": "healthy"},
            "network_monitor": {"status": "healthy"},
            "firewall": {"status": "healthy"},
        },
        "security": {"monitor_status": "healthy"},
    }
    assert hc._collect_degraded_subsystems(health_data) == []


def test_collect_degraded_subsystems_names_each_offender():
    health_data = {
        "services": {
            "database": {"status": "healthy"},
            "network_monitor": {"status": "stopped"},
            "firewall": {"status": "disabled"},
        },
        "security": {"monitor_status": "degraded"},
    }
    offenders = hc._collect_degraded_subsystems(health_data)
    assert "network_monitor=stopped" in offenders
    assert "firewall=disabled" in offenders
    assert "security=degraded" in offenders
    assert "database=healthy" not in " ".join(offenders)


def _network_status(task) -> str:
    fake = SimpleNamespace(
        _monitoring_task=task,
        get_router_status=AsyncMock(return_value=SimpleNamespace(status="healthy")),
    )
    health_data: dict = {"services": {}}
    with patch("api.network.network_monitor", fake):
        asyncio.run(hc._check_network_health(health_data))
    return health_data["services"]["network_monitor"]["status"]


def test_network_health_running_task_is_healthy():
    assert _network_status(SimpleNamespace(done=lambda: False)) == "healthy"


def test_network_health_finished_task_is_stopped_not_healthy():
    assert _network_status(SimpleNamespace(done=lambda: True)) == "stopped"


def test_network_health_no_task_is_stopped():
    assert _network_status(None) == "stopped"


def test_firewall_health_none_singletons_do_not_raise():
    health_data: dict = {"services": {}}
    with patch("api.network.firewall_manager", None), patch(
        "api.network.zone_manager", None
    ):
        asyncio.run(hc._check_firewall_health(health_data))
    assert health_data["services"]["firewall"]["status"] == "unknown"
    assert health_data["services"]["zone_manager"]["status"] == "unknown"
