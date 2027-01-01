from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.browser_only_status import (
    browser_only_snapshot,
    device_browser_only_snapshot,
)
from api.admin.voice.command_intent import quick_plan_request
from api.browser import gateway
from api.network.browser import mode_manager
from api.network.zones import mac_assignment

_MAC = "02:00:00:00:00:ab"


@pytest.mark.parametrize(
    "question",
    [
        "Tryb tylko GADNET Browser",
        "Ile urządzeń ma tryb Tylko GADNET Browser?",
        "How many devices are in Browser-only mode?",
    ],
)
def test_browser_only_status_intents(question):
    assert quick_plan_request(question, "admin").operation == "get_browser_only_status"


@pytest.mark.parametrize(
    "question",
    [
        "Czy Mój Laptop ma tryb „Tylko GADNET Browser”?",
        "Is Mój Laptop in Browser-only mode?",
    ],
)
def test_browser_only_named_device_intents(question):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.device_view, command.target) == (
        "get_device",
        "browser_only",
        "Mój Laptop",
    )


async def test_browser_only_counts_distinguish_assignments_and_last_apply(monkeypatch):
    rows = [
        SimpleNamespace(device_mac=_MAC, is_active=True),
        SimpleNamespace(device_mac=_MAC.upper(), is_active=True),
        SimpleNamespace(device_mac=None, is_active=True),
        SimpleNamespace(device_mac="02:00:00:00:00:cd", is_active=False),
    ]
    read = AsyncMock(return_value=rows)
    manager = SimpleNamespace(
        collect_devices=read,
        last_applied_macs=lambda: (),
        last_init_error="private error",
    )
    monkeypatch.setattr(mode_manager, "get_browser_only_manager", lambda: manager)
    monkeypatch.setattr(gateway, "gateway_enabled", lambda: False)

    answer = await browser_only_snapshot("en")

    assert answer.details == {
        "manager_initialized": True,
        "gateway_enabled": False,
        "configured_device_count": 1,
        "last_applied_device_count": 0,
        "last_apply_failed": True,
    }
    assert "last successful rules apply" in answer.message
    assert _MAC not in answer.model_dump_json()
    assert "private error" not in answer.model_dump_json()
    read.assert_awaited_once_with(raise_on_error=True)


async def test_browser_only_counts_do_not_invent_zero_on_unavailable_read(monkeypatch):
    manager = SimpleNamespace(
        collect_devices=AsyncMock(side_effect=OSError("read failed")),
        last_applied_macs=lambda: None,
        last_init_error=None,
    )
    monkeypatch.setattr(mode_manager, "get_browser_only_manager", lambda: manager)
    monkeypatch.setattr(gateway, "gateway_enabled", lambda: True)

    answer = await browser_only_snapshot("pl")

    assert answer.details == {"manager_initialized": True, "gateway_enabled": True}
    assert "niedostępna" in answer.message


@pytest.mark.parametrize(
    "configured, applied", [(True, ()), (False, (_MAC,)), (True, None)]
)
async def test_named_browser_only_keeps_saved_and_last_apply_separate(
    monkeypatch, configured, applied
):
    assignment = SimpleNamespace(browser_only=configured)
    read = AsyncMock(return_value=("trusted", assignment))
    manager = SimpleNamespace(last_applied_macs=lambda: applied, last_init_error=None)
    monkeypatch.setattr(mac_assignment, "find_active_device_by_mac", read)
    monkeypatch.setattr(mode_manager, "get_browser_only_manager", lambda: manager)

    answer = await device_browser_only_snapshot("Laptop", _MAC, "en")

    assert answer["success"]
    assert answer["data"]["configured"] is configured
    if applied is None:
        assert "included_in_last_apply" not in answer["data"]
        assert "unavailable" in answer["message"]
    else:
        assert answer["data"]["included_in_last_apply"] is (_MAC in applied)
    assert _MAC not in repr(answer)
    read.assert_awaited_once_with(_MAC)


async def test_named_browser_only_reports_unavailable_without_an_active_assignment(
    monkeypatch,
):
    read = AsyncMock(return_value=(None, None))
    monkeypatch.setattr(mac_assignment, "find_active_device_by_mac", read)

    answer = await device_browser_only_snapshot("Laptop", _MAC, "pl")

    assert not answer["success"]
    assert "niedostępne" in answer["message"]
    assert "data" not in answer
