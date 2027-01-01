from ipaddress import IPv4Address, IPv6Address
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin import pwa
from api.admin.voice import assistant_session, internet_diagnostics
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_models import RoutineCommand, RoutinePlan
from api.admin.voice.assistant_session import direct_request
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.status_reads import read_status
from api.monitoring import internet_connectivity


@pytest.mark.parametrize(
    ("version", "question", "language", "address"),
    [
        (4, "Jaki IP widzi internet?", "pl", IPv4Address("8.8.8.8")),
        (6, "Jaki IPv6 widzi internet?", "pl", IPv6Address("2606:4700:4700::1111")),
        (
            6,
            "What IPv6 address does the internet see?",
            "en",
            IPv6Address("2606:4700:4700::1111"),
        ),
    ],
)
async def test_external_ip_answers_a_direct_question_with_measurement_source(
    monkeypatch,
    version,
    question,
    language,
    address,
):
    probe = AsyncMock(return_value=address)
    monkeypatch.setattr(internet_connectivity, f"observe_external_ipv{version}", probe)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    result = await assistant_session.plan(
        None,
        question,
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        language,
    )

    assert result["success"]
    details = result["details"]["results"][0]["data"]
    assert details[f"egress_ipv{version}"] == str(address)
    assert details["observer"] == "ipify" and details["observed_at"]
    assert "ipify" in result["message"]
    probe.assert_awaited_once_with()


@pytest.mark.parametrize("version", [4, 6])
async def test_external_ip_cannot_be_triggered_by_the_model_without_a_direct_request(
    monkeypatch,
    version,
):
    probe = AsyncMock()
    monkeypatch.setattr(internet_connectivity, f"observe_external_ipv{version}", probe)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=Inventory())
    )
    engine = SimpleNamespace(
        interpret_routine=lambda *_: RoutinePlan(
            steps=[RoutineCommand(operation=f"get_egress_ipv{version}")]
        )
    )
    result = await assistant_session.plan(
        engine,
        "What is the current IPv4 situation?",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "en",
    )

    assert result["needs_clarification"]
    probe.assert_not_awaited()


@pytest.mark.parametrize("version", [4, 6])
async def test_external_ip_failure_does_not_substitute_the_wan_address(
    monkeypatch, version
):
    probe = AsyncMock(side_effect=TimeoutError("private timeout detail"))
    monkeypatch.setattr(internet_connectivity, f"observe_external_ipv{version}", probe)
    result = await read_status(f"get_egress_ipv{version}", "en")

    assert not result.success and not result.details
    assert "private timeout detail" not in result.message


@pytest.mark.parametrize(
    "prompt",
    [
        "Dlaczego nie mam internetu?",
        "Dlaczego internet nie działa?",
        "Pokaż diagnostykę połączenia z internetem",
        "Why isn't the internet working?",
        "Show internet probe results",
        "Nie mam internetu",
        "Brak internetu",
        "Internet nie działa",
        "We lost internet access.",
        "The internet is down.",
        "No internet.",
    ],
)
def test_internet_diagnostics_intent_after_device_and_wan_addresses(prompt):
    session = uuid4()
    for question, operation in (
        ("Jaki mam adres IP?", "get_device"),
        ("Jaki jest adres WAN?", "get_wan_address"),
        (prompt, "get_internet_diagnostics"),
    ):
        command = direct_request(question, "admin", session)
        assert command is not None
        assert command.operation == operation


@pytest.mark.parametrize("stale", [False, True])
async def test_diagnostics_uses_dashboard_evidence_without_echoing_target_data(
    monkeypatch, stale
):
    read = AsyncMock(
        return_value={
            "_stale": stale,
            "_age_seconds": 9,
            "status": "online",
            "unavailable": False,
            "targets": [
                {
                    "host": "private-probe.test",
                    "addresses": ["192.0.2.2"],
                    "dns_ok": True,
                    "https_ok": False,
                    "https_reason": "certificate_error",
                },
                {
                    "host": "other-probe.test",
                    "dns_ok": False,
                    "dns_reason": "timeout",
                    "https_ok": True,
                },
            ],
        }
    )
    link = AsyncMock(
        return_value=ExecutionResult(
            action="get_wan_connection_status",
            success=True,
            message="unused",
            speech_text="unused",
            details={
                "physical_interface": "eth0",
                "carrier": True,
                "ipv4_assigned": True,
                "configured_vlan_id": 42,
            },
        )
    )
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", read)
    monkeypatch.setattr(internet_diagnostics, "wan_connection_snapshot", link)

    result = await read_status("get_internet_diagnostics", "en")
    assert result.success
    assert result.details["status"] == ("unknown" if stale else "online")
    assert result.details["wan"] == {
        "physical_interface": "eth0",
        "carrier": True,
        "ipv4_assigned": True,
    }
    if stale:
        assert "certificate validation error" not in result.message
        assert "probes" not in result.details
        assert "measurement_age_seconds" not in result.details
    else:
        assert "certificate validation error (1)" in result.message
        assert "DNS succeeded at 1 of 2 targets" in result.message
        assert result.details["measurement_age_seconds"] == 9
        assert result.details["probes"] == {
            "dns": {"checked": 2, "passed": 1, "failures": {"timeout": 1}},
            "https": {"checked": 2, "passed": 1, "failures": {"certificate_error": 1}},
        }
    assert "private-probe" not in result.model_dump_json()
    assert "192.0.2.2" not in result.model_dump_json()
    read.assert_awaited_once_with("internet_connectivity")
    link.assert_awaited_once_with("en")


async def test_diagnostics_when_no_measurement_or_wan_is_available(monkeypatch):
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", AsyncMock(return_value={}))
    monkeypatch.setattr(
        internet_diagnostics,
        "wan_connection_snapshot",
        AsyncMock(side_effect=OSError("read failed")),
    )
    result = await read_status("get_internet_diagnostics", "pl")
    assert not result.success
    assert result.details == {"status": "unknown"}
