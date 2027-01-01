from dataclasses import replace
from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.voice import assistant_session, browser_diagnostics, status_reads
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.device_network_state import DnsLeaseEvidence
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.intent import REQUEST_DEVICE

MAC = "02:00:00:00:00:01"
ADDRESS = "192.0.2.9"
LEASE = DnsLeaseEvidence(ADDRESS, 1, "initial-lease")


@pytest.fixture
def signals(monkeypatch):
    simulate = AsyncMock(return_value={"success": True, "data": {"verdict": "allowed"}})
    observed = AsyncMock(
        return_value={
            "success": True,
            "message": "Laptop. DNS blocked the query.",
            "data": {"status": "observed", "action": "nxdomain", "blocked": True},
        }
    )
    internet = AsyncMock(
        return_value={
            "success": True,
            "message": "Laptop — Direct internet access is limited.",
            "data": {"basis": "router_policy", "access": "limited"},
        }
    )
    installed = AsyncMock(
        return_value={
            "success": True,
            "message": "Laptop. The linked IPv4 Internet Access chains contain a device policy.",
            "data": {
                "basis": "installed_ipv4_internet_access",
                "path": "attached",
                "scope": "device",
                "accept_rules": 1,
                "reject_rules": 1,
            },
        }
    )
    lease = AsyncMock(return_value=LEASE)
    monkeypatch.setattr(browser_diagnostics, "browser_simulation_snapshot", simulate)
    monkeypatch.setattr(browser_diagnostics, "named_device_dns_observation", observed)
    monkeypatch.setattr(browser_diagnostics, "device_internet_snapshot", internet)
    monkeypatch.setattr(
        browser_diagnostics, "device_internet_runtime_snapshot", installed
    )
    monkeypatch.setattr(browser_diagnostics, "dns_lease_evidence", lease)
    return SimpleNamespace(
        simulate=simulate,
        observed=observed,
        internet=internet,
        installed=installed,
        lease=lease,
    )


@pytest.mark.parametrize(
    "failure", [None, "evidence", "result", "field", "login", "leak"]
)
async def test_live_website_audit_detects_wrong_results(monkeypatch, signals, failure):
    from scripts.audit import voice_coverage

    from api.admin.routes import voice
    from api.admin.voice import device_network_state

    peer = IPv4Address(ADDRESS)
    device = {"id": MAC, "mac": MAC, "name": "Laptop", "ip": ADDRESS}
    monkeypatch.setattr(voice_coverage, "_wan_kernel_ipv4", lambda: ("wan", set()))
    monkeypatch.setattr(
        voice_coverage, "_observed_lan_device", AsyncMock(return_value=device)
    )
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(return_value=Inventory(devices=[device])),
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(device_network_state, "dns_lease_evidence", signals.lease)
    plan = voice.plan_assistant_action

    async def audited_reply(payload, request, user):
        result = await plan(payload, request, user)
        if failure == "evidence" and result.get("success"):
            result["details"]["results"][0]["data"]["domain"] = "other.example"
        if failure == "field" and result.get("success"):
            result["details"]["results"][0]["data"][
                "private field name"
            ] = "private value"
        if failure == "result" and result.get("success"):
            result["details"]["results"].clear()
        if request.state.verified_passkey_claims["auth_proof_id"] == "second":
            if failure == "login":
                result["needs_clarification"] = False
            if failure == "leak":
                result["details"] = {"results": [{"data": {"domain": "example.com"}}]}
        return result

    monkeypatch.setattr(voice, "plan_assistant_action", audited_reply)
    if failure:
        message = {
            "evidence": r"live diagnostic \(pl, direct\): domain",
            "field": r"live diagnostic \(pl, direct\): unexpected fields",
            "result": "expected one successful read without confirmation",
        }.get(failure, "different login")
        with pytest.raises(ValueError, match=message) as error:
            await voice_coverage._verify_website_diagnostics(peer)
        assert "private" not in str(error.value)
        assert "other.example" not in str(error.value)
    else:
        result = await voice_coverage._verify_website_diagnostics(peer)
        assert set(result) == {"pl", "en"}
        for language in result.values():
            assert language["direct"]["cases"] == 3
            assert language["matched_replies"] == 9
            assert language["cross_login_references_rejected"] == 6


@pytest.mark.parametrize(
    ("language", "question", "own", "wan"),
    [
        (
            "pl",
            "Dlaczego Laptop nie otwiera example.com?",
            False,
            "Jaki jest adres WAN?",
        ),
        ("en", "Why can't Laptop open example.com?", False, "What is my WAN IP?"),
        ("pl", "Dlaczego nie mogę otworzyć example.com?", True, "Jaki jest adres WAN?"),
        ("en", "Why can't I open example.com?", True, "What is my WAN IP?"),
        ("pl", "example.com u mnie nie działa", True, "Jaki jest adres WAN?"),
        (
            "pl",
            "Czemu example.com nie ładuje się na Laptop?",
            False,
            "Jaki jest WAN IP?",
        ),
        (
            "en",
            "Why isn't example.com loading on my device?",
            True,
            "What is my WAN IP?",
        ),
        ("en", "Why doesn't example.com work on Laptop?", False, "What is my WAN IP?"),
        ("en", "example.com doesn't work", True, "What is my WAN IP?"),
        (
            "en",
            "The website example.com isn't loading on Laptop",
            False,
            "What is my WAN IP?",
        ),
        ("en", "example.com won’t open for me", True, "What is my WAN IP?"),
    ],
)
async def test_browser_diagnostics_and_wan_use_separate_sources(
    monkeypatch, signals, language, question, own, wan
):
    inventory = Inventory(
        devices=[{"id": MAC, "mac": MAC, "name": "Laptop", "ip": ADDRESS}]
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    wan_read = AsyncMock(
        return_value=ExecutionResult(
            success=True, action="get_wan_address", message="WAN", speech_text="WAN"
        )
    )
    monkeypatch.setitem(status_reads._STATUS_READERS, "get_wan_address", wan_read)
    request = Request({"type": "http", "client": (ADDRESS, 1234), "headers": []})
    identifier, user = uuid4(), SimpleNamespace(username="admin")

    answer = await assistant_session.plan(
        None, question, identifier, request, user, language
    )
    assert answer["success"], answer
    data = answer["details"]["results"][0]["data"]
    assert data == {
        "basis": "browser_diagnostics",
        "domain": "example.com",
        "zone_dns_simulation": "allowed",
        "dns_observation": {
            "status": "observed",
            "action": "nxdomain",
            "blocked": True,
        },
        "direct_internet_policy": {"basis": "router_policy", "access": "limited"},
        "installed_ipv4_internet_access": {
            "basis": "installed_ipv4_internet_access",
            "path": "attached",
            "scope": "device",
            "accept_rules": 1,
            "reject_rules": 1,
        },
    }
    signals.simulate.assert_awaited_once_with("Laptop", MAC, "example.com", language)
    signals.observed.assert_awaited_once_with("Laptop", MAC, "example.com", language)
    signals.internet.assert_awaited_once_with("Laptop", MAC, language)
    signals.installed.assert_awaited_once_with("Laptop", MAC, language)
    assert signals.lease.await_count == (2 if own else 0)
    assert "HTTP" in answer["message"] and "TLS" in answer["message"]
    next_answer = await assistant_session.plan(
        None, wan, identifier, request, user, language
    )
    assert next_answer["success"] and next_answer["message"] == "WAN"
    wan_read.assert_awaited_once_with(language)
    reference = (
        "Dlaczego ta strona nie działa?"
        if language == "pl"
        else "Why isn't this site working?"
    )
    fresh = assistant_session.informational_reply(
        reference, user.username, identifier, language
    )
    assert fresh["needs_clarification"]


@pytest.mark.parametrize(
    ("language", "question"),
    [
        ("pl", "Dlaczego ta strona u mnie nie działa?"),
        ("en", "Why isn't this site working?"),
        ("en", "This site doesn't work."),
    ],
)
async def test_website_clarification_accepts_a_bare_domain_only_in_the_same_session(
    monkeypatch, signals, language, question
):
    inventory = Inventory(
        devices=[{"id": MAC, "mac": MAC, "name": "Laptop", "ip": ADDRESS}]
    )
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "client": (ADDRESS, 1234), "headers": []})
    identifier, user = uuid4(), SimpleNamespace(username="admin")

    clarification = await assistant_session.plan(
        None, question, identifier, request, user, language
    )
    assert (
        clarification["needs_clarification"]
        and "example.com" in clarification["message"]
    )
    assert (
        assistant_session.direct_request("example.com", "other-admin", identifier)
        is None
    )
    assert (
        assistant_session.direct_request("example.com", user.username, uuid4()) is None
    )
    assert (
        assistant_session.direct_request("*.example.com", user.username, identifier)
        is None
    )
    context = assistant_session.conversation(user.username, identifier)
    pending = context.diagnostic_domain_request
    assert pending is not None
    context.diagnostic_domain_request = replace(
        pending,
        asked_at=pending.asked_at - assistant_session._DNS_QUESTION_TTL_SECONDS,
    )
    assert (
        assistant_session.direct_request("example.com", user.username, identifier)
        is None
    )
    context.diagnostic_domain_request = pending

    result = await assistant_session.plan(
        None, "EXAMPLE.COM.", identifier, request, user, language
    )
    assert result["success"]
    assert result["details"]["results"][0]["data"]["domain"] == "example.com"
    signals.observed.assert_awaited_once_with("Laptop", MAC, "example.com", language)
    assert (
        assistant_session.direct_request(
            "another.example.com", user.username, identifier
        )
        is None
    )


@pytest.mark.parametrize(
    ("language", "followup"),
    [
        ("pl", "A dlaczego ta strona nie działa?"),
        ("en", "Why won't that site load?"),
    ],
)
def test_site_reference_keeps_named_device_and_domain(language, followup):
    identifier = uuid4()
    state = assistant_session.conversation("admin", identifier)
    state.device_diagnostic_request = assistant_session._DeviceDiagnosticRequest(
        MAC, MAC, state.touched, dns_domain="example.com"
    )
    assert (
        assistant_session.informational_reply(followup, "admin", identifier, language)
        is None
    )
    result = assistant_session.direct_request(followup, "admin", identifier)
    assert isinstance(result, assistant_session._DeviceDiagnosticPlan)
    (command,) = result.steps
    assert (command.target, command.device_view, command.name) == (
        MAC,
        "browser_diagnostics",
        "example.com",
    )
    away = assistant_session.informational_reply(
        followup, "other-admin", identifier, language
    )
    assert away["needs_clarification"]


@pytest.mark.parametrize(
    ("language", "question", "own", "invalidated"),
    [
        ("pl", "Dlaczego ta strona nie działa?", False, None),
        ("en", "Why isn't this site working?", False, None),
        ("pl", "Dlaczego ta strona u mnie nie działa?", True, None),
        ("en", "Why isn't this site working on my device?", True, None),
        ("pl", "Dlaczego ta strona nie działa?", False, "expired"),
        ("en", "Why isn't this site working?", False, "replaced"),
    ],
)
async def test_website_domain_clarification_respects_device_scope(
    monkeypatch, signals, language, question, own, invalidated
):
    from api.admin.voice import device_internet_diagnostics

    named_mac = "02:00:00:00:00:02"
    named = {"id": "laptop", "mac": named_mac, "name": "Laptop", "ip": "192.0.2.10"}
    peer = {"id": MAC, "mac": MAC, "name": "Phone", "ip": ADDRESS}
    inventory = Inventory(devices=[named, peer])
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        device_internet_diagnostics,
        "device_internet_diagnostics_snapshot",
        AsyncMock(return_value={"success": True, "message": "Router online."}),
    )
    request = Request({"type": "http", "client": (ADDRESS, 1234), "headers": []})
    identifier, user = uuid4(), SimpleNamespace(username="admin")
    opening = (
        "Laptop nie ma internetu" if language == "pl" else "Laptop has no internet"
    )
    initial = await assistant_session.plan(
        None, opening, identifier, request, user, language
    )
    assert initial["success"]

    clarification = await assistant_session.plan(
        None, question, identifier, request, user, language
    )
    assert (
        clarification["needs_clarification"]
        and "example.com" in clarification["message"]
    )
    assert (
        assistant_session.direct_request("example.com", user.username, uuid4()) is None
    )
    state = assistant_session.conversation(user.username, identifier)
    if invalidated == "expired":
        previous = state.device_diagnostic_request
        assert previous is not None
        state.device_diagnostic_request = replace(
            previous,
            asked_at=previous.asked_at
            - assistant_session._DEVICE_DIAGNOSTIC_TTL_SECONDS,
        )
    elif invalidated == "replaced":
        named["mac"] = "02:00:00:00:00:03"

    result = await assistant_session.plan(
        None, "example.com", identifier, request, user, language
    )

    if invalidated:
        assert result["needs_clarification"]
        signals.observed.assert_not_awaited()
    else:
        assert result["success"]
        target = peer if own else named
        signals.observed.assert_awaited_once_with(
            target["name"], target["mac"], "example.com", language
        )


def test_explicit_own_website_reference_switches_from_the_previously_named_device():
    identifier = uuid4()
    state = assistant_session.conversation("admin", identifier)
    state.device_diagnostic_request = assistant_session._DeviceDiagnosticRequest(
        MAC, MAC, state.touched, dns_domain="example.com"
    )
    command = assistant_session.direct_request(
        "Dlaczego ta strona u mnie nie działa?", "admin", identifier
    )
    assert (command.target, command.device_view, command.name) == (
        REQUEST_DEVICE,
        "browser_diagnostics",
        "example.com",
    )


async def test_reported_failure_without_dns_log_is_not_a_confirmed_dns_block(signals):
    signals.observed.side_effect = OSError("Unusable log")
    signals.internet.return_value = {"success": False}
    signals.installed.return_value = {"success": False}
    result = await browser_diagnostics.browser_diagnostics_snapshot(
        "Laptop", MAC, "example.com", "en"
    )
    assert result["data"]["dns_observation"] == {"status": "unavailable"}
    assert result["data"]["direct_internet_policy"] == {"access": "unavailable"}
    assert result["data"]["zone_dns_simulation"] == "allowed"
    assert result["data"]["installed_ipv4_internet_access"] == {"path": "unavailable"}


async def test_installed_internet_rules_remain_available_without_process_plan(signals):
    signals.internet.return_value = {"success": False}
    signals.installed.return_value["data"].update(
        scope=None, accept_rules=0, reject_rules=0
    )
    result = await browser_diagnostics.browser_diagnostics_snapshot(
        "Laptop", MAC, "example.com", "en"
    )
    assert result["data"]["direct_internet_policy"] == {"access": "unavailable"}
    installed = result["data"]["installed_ipv4_internet_access"]
    assert installed["path"] == "attached" and installed["scope"] is None
    assert "HTTP" in result["message"] and "TLS" in result["message"]


async def test_browser_diagnostics_discards_evidence_when_lease_changes(signals):
    signals.lease.side_effect = [LEASE, DnsLeaseEvidence(ADDRESS, 2, "reassigned")]
    result = await browser_diagnostics.browser_diagnostics_snapshot(
        "Laptop", MAC, "example.com", "pl", requester_ip=ADDRESS
    )
    assert not result["success"] and "data" not in result
