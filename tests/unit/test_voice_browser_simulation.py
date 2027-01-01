from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, call
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.voice import assistant_session, browser_simulation, status_reads
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.device_network_state import DnsLeaseEvidence
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.intent import REQUEST_DEVICE
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter.models import DomainLookupResult

MAC = "02:00:00:00:00:01"
DEVICE = {"mac_address": MAC, "zone": "guest", "device_uuid": "test-device"}
DEVICE_KEY = DatabaseKeys.device_info_key(MAC)
ZONE_KEY = DatabaseKeys.network_zone_key("guest")


@pytest.mark.parametrize(
    ("language", "question", "dns_followup", "wan_question"),
    [
        (
            "pl",
            "Czy Laptop otworzy EXAMPLE.com?",
            "Czy DNS ją blokuje?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "Can Laptop open EXAMPLE.com?",
            "Would DNS block it?",
            "What is my WAN IP?",
        ),
    ],
)
async def test_named_device_browser_read(
    monkeypatch, language, question, dns_followup, wan_question
):
    preview, reads = _set_policy(
        monkeypatch, {"zone_id": "guest", "internet_access": True}
    )
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.device_view, command.target, command.name) == (
        "get_device",
        "browser_simulation",
        "Laptop",
        "example.com",
    )
    inventory = Inventory(devices=[{"id": MAC, "mac": MAC, "name": "Laptop"}])
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    wan = AsyncMock(
        return_value=ExecutionResult(
            success=True, action="get_wan_address", message="WAN", speech_text="WAN"
        )
    )
    monkeypatch.setitem(status_reads._STATUS_READERS, "get_wan_address", wan)
    conversation, user = uuid4(), SimpleNamespace(username="admin")
    result = await assistant_session.plan(
        None, question, conversation, None, user, language
    )

    assert result["success"], result
    expected = {
        "basis": "browser_policy_simulation",
        "domain": "example.com",
        "verdict": "allowed",
    }
    assert result["details"]["results"][0]["data"] == expected
    assert reads.await_args_list == [
        call([DEVICE_KEY]),
        call([ZONE_KEY]),
        call([DEVICE_KEY]),
    ]
    preview.assert_awaited_once_with("example.com", device_key=MAC)
    for requester, identifier in (
        ("other-admin", conversation),
        (user.username, uuid4()),
    ):
        unresolved = assistant_session.direct_request(
            dns_followup, requester, identifier
        )
        assert (
            unresolved.operation == "get_client_dns_preview"
            and unresolved.target is None
        )
    dns_reply = await assistant_session.plan(
        None, dns_followup, conversation, None, user, language
    )
    assert dns_reply["success"], dns_reply
    dns_data = dns_reply["details"]["results"][0]["data"]
    assert (dns_data["domain"], dns_data["basis"], dns_data["action"]) == (
        "example.com",
        "configured_dns_policy",
        "no_matching_rule",
    )
    assert preview.await_args_list == [
        call("example.com", device_key=MAC),
        call("example.com", client_ip=None, device_key=MAC),
    ]
    reply = await assistant_session.plan(
        None, wan_question, conversation, None, user, language
    )
    assert reply["success"] and reply["message"] == "WAN"
    wan.assert_awaited_once_with(language)
    unresolved = assistant_session.direct_request(
        dns_followup, user.username, conversation
    )
    assert (
        unresolved.operation == "get_client_dns_preview" and unresolved.target is None
    )


@pytest.mark.parametrize(
    "question",
    [
        "Czy urządzenie Laptop może otworzyć stronę example.com?",
        "Czy „Laptop” wejdzie na example.com?",
        "Czy Laptop ma dostęp do example.com?",
        "Can device Laptop access the site example.com?",
        "Will «Laptop» reach example.com?",
        "Could Laptop visit example.com?",
        "Zasymuluj dostęp do example.com z urządzenia Laptop",
        "Simulate access to example.com from device Laptop",
    ],
)
def test_browser_question_variants(question):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.device_view, command.target, command.name) == (
        "get_device",
        "browser_simulation",
        "Laptop",
        "example.com",
    )


@pytest.mark.parametrize(
    "question",
    [
        "Czy mogę otworzyć example.com?",
        "Czy wejdę na example.com?",
        "Can I reach example.com?",
    ],
)
def test_current_device_browser_question(question):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.device_view, command.target, command.name) == (
        "get_device",
        "browser_simulation",
        REQUEST_DEVICE,
        "example.com",
    )


@pytest.mark.parametrize(
    ("addresses", "request_ip", "lease_ip", "changed_lease", "expected"),
    [
        (["192.0.2.9"], "192.0.2.9", "192.0.2.9", False, "allowed"),
        (["192.0.2.9"], "::ffff:192.0.2.9", "192.0.2.9", False, "allowed"),
        (["192.0.2.9"], "192.0.2.9", "192.0.2.10", False, "device_unavailable"),
        (["192.0.2.9"], "192.0.2.9", "192.0.2.9", True, "device_unavailable"),
        (["192.0.2.9", "192.0.2.9"], "192.0.2.9", "192.0.2.9", False, None),
        (["192.0.2.9"], "192.0.2.10", "192.0.2.9", False, None),
        (["192.0.2.9"], "::1", "192.0.2.9", False, None),
    ],
)
async def test_current_device_browser_requires_matching_lease(
    monkeypatch, addresses, request_ip, lease_ip, changed_lease, expected
):
    preview, reads = _set_policy(
        monkeypatch, {"zone_id": "guest", "internet_access": True}
    )
    inventory = Inventory(
        devices=[
            {
                "id": f"test-{index}",
                "mac": MAC,
                "name": f"Laptop-{index}",
                "ip": address,
            }
            for index, address in enumerate(addresses)
        ]
    )
    lease = DnsLeaseEvidence(lease_ip, 1, "lease")
    rebound = DnsLeaseEvidence(lease_ip, 2, "reassigned")
    evidence = AsyncMock(side_effect=[lease, rebound if changed_lease else lease])
    monkeypatch.setattr(browser_simulation, "dns_lease_evidence", evidence)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "client": (request_ip, 1234), "headers": []})
    conversation, user = uuid4(), SimpleNamespace(username="admin")
    result = await assistant_session.plan(
        None, "Can I open example.com?", conversation, request, user, "en"
    )
    if expected is None:
        assert result["needs_clarification"] and not result["success"]
        reads.assert_not_awaited()
    else:
        assert result["details"]["results"][0]["data"]["verdict"] == expected

    if expected == "allowed":
        assert result["success"]
        different_request = Request(
            {"type": "http", "client": ("192.0.2.19", 1234), "headers": []}
        )
        followup = await assistant_session.plan(
            None, "Would DNS block it?", conversation, different_request, user, "en"
        )
        assert not followup["success"] and followup["needs_clarification"]
        preview.assert_awaited_once()


@pytest.mark.parametrize(
    "question",
    [
        "Did Laptop open example.com?",
        "Czy Laptop otworzył example.com?",
        "Will Laptop reach 192.0.2.1?",
        "Can Laptop open *.example.com?",
        "Can Laptop open example.com or example.org?",
    ],
)
def test_ambiguous_or_non_predictive_question_is_not_a_browser_simulation(question):
    from api.admin.voice.intent import quick_read_request

    command = quick_read_request(question, "admin")
    assert command is None or command.device_view != "browser_simulation"


def _set_policy(monkeypatch, zone, *, preview_result=False, final_device=DEVICE):
    redis = SimpleNamespace(
        mget_primary=AsyncMock(side_effect=[[DEVICE], [zone], [final_device]])
    )
    preview = AsyncMock(
        return_value=(
            None
            if preview_result is None
            else DomainLookupResult(
                domain="example.com", blocked=preview_result, whitelisted=False
            )
        )
    )
    monkeypatch.setattr(import_module("api.core.database"), "db", redis)
    monkeypatch.setattr(browser_simulation, "db", redis)
    lookup = import_module("api.network.dns_filter.domain_lookup")
    monkeypatch.setattr(lookup, "preview_domain_for_client", preview)
    return preview, redis.mget_primary


@pytest.mark.parametrize(
    ("internet_access", "preview_result", "changed", "expected", "checked_dns"),
    [
        (False, False, False, "zone_policy", False),
        ("false", False, False, "zone_unavailable", False),
        (True, True, False, "dns_filter", True),
        (True, None, False, "dns_unavailable", True),
        (True, False, True, "device_unavailable", True),
    ],
)
async def test_browser_simulation_policy_and_missing_evidence(
    monkeypatch, internet_access, preview_result, changed, expected, checked_dns
):
    preview, _ = _set_policy(
        monkeypatch,
        {"zone_id": "guest", "internet_access": internet_access},
        preview_result=preview_result,
        final_device={**DEVICE, "zone": "private"} if changed else DEVICE,
    )
    result = await browser_simulation.browser_simulation_snapshot(
        "Laptop", MAC, "example.com", "pl"
    )
    assert result["data"]["verdict"] == expected
    assert result["success"] == (expected in {"zone_policy", "dns_filter"})
    assert preview.await_count == int(checked_dns)


@pytest.mark.parametrize(
    "target", ["https://example.com/", "192.168.1.1", "*.example.com"]
)
async def test_browser_simulation_requires_exact_domain(monkeypatch, target):
    preview, reads = _set_policy(monkeypatch, {})
    result = await browser_simulation.browser_simulation_snapshot(
        "Laptop", MAC, target, "en"
    )
    assert not result["success"]
    reads.assert_not_awaited()
    preview.assert_not_awaited()
