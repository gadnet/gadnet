from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin import pwa
from api.admin.routes import traffic_destinations
from api.admin.voice import assistant_session
from api.admin.voice import device_internet_diagnostics as diagnostics
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_session import direct_request
from api.admin.voice.device_network_state import DnsLeaseEvidence
from api.admin.voice.intent import REQUEST_DEVICE
from api.infrastructure.logging.audit_logger import audit_logger


@pytest.mark.parametrize(
    "question",
    [
        "Dlaczego MICHAL-LAPTOP nie ma internetu?",
        "Czemu na MICHAL-LAPTOP nie działa internet?",
        "Why can't MICHAL-LAPTOP connect to the internet?",
        "Why does MICHAL-LAPTOP have no internet access?",
        "MICHAL-LAPTOP nie ma internetu",
        "Na MICHAL-LAPTOP nie działa internet",
        "MICHAL-LAPTOP has no internet",
    ],
)
def test_diagnostics_intent_keeps_network_scopes_distinct(question):
    session = uuid4()
    for prompt, operation, expected_view in (
        ("Jaki mam adres IP?", "get_device", None),
        ("Jaki jest adres WAN?", "get_wan_address", None),
        ("Dlaczego internet nie działa?", "get_internet_diagnostics", None),
        (question, "get_device", "internet_diagnostics"),
    ):
        intent = direct_request(prompt, "admin", session)
        assert intent is not None
        assert intent.operation == operation
        assert intent.device_view == expected_view
        if expected_view:
            assert intent.target == "MICHAL-LAPTOP"


@pytest.mark.parametrize(
    "question",
    [
        "Na tym urządzeniu nie działa internet",
        "Brak internetu na tym urządzeniu",
        "To urządzenie nie ma internetu",
        "No internet on this device",
        "Why does my device have no internet?",
    ],
)
def test_current_device_internet_reports_use_the_request_peer(question):
    intent = direct_request(question, "admin", uuid4())
    assert intent.operation == "get_device"
    assert intent.device_view == "internet_diagnostics"
    assert intent.target == REQUEST_DEVICE


@pytest.mark.parametrize("found", [True, False])
async def test_current_device_internet_report_passes_bound_peer(monkeypatch, found):
    mac, ip = "02:00:00:00:00:04", "192.0.2.4"
    device = {"id": mac, "mac": mac, "name": "Laptop", "ip": ip}
    inventory = Inventory(devices=[device] if found else [])
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    read = AsyncMock(
        return_value={
            "success": True,
            "message": "Router online.",
            "data": {"router_probe": "online"},
        }
    )
    monkeypatch.setattr(diagnostics, "device_internet_diagnostics_snapshot", read)
    identifier = uuid4()
    request = Request({"type": "http", "client": (ip, 1234), "headers": []})
    user = SimpleNamespace(username="admin")
    reply = await assistant_session.plan(
        None,
        "No internet on this device",
        identifier,
        request,
        user,
        "en",
    )
    if found:
        assert reply["success"]
        read.assert_awaited_once_with(
            "Laptop", mac, "en", requester="admin", requester_ip=ip
        )
        context = assistant_session.conversation(
            "admin", identifier
        ).device_diagnostic_request
        assert context and context.requester_ip == ip
        new_peer = Request(
            {"type": "http", "client": ("192.0.2.5", 1234), "headers": []}
        )
        followup = await assistant_session.plan(
            None, "And DHCP?", identifier, new_peer, user, "en"
        )
        assert followup["needs_clarification"]
        assert "data" not in followup
    else:
        assert reply["needs_clarification"]
        read.assert_not_awaited()


@pytest.mark.parametrize("change", [None, "missing", "other_address", "lease_reissued"])
async def test_current_device_internet_diagnostics_requires_a_stable_lease(
    monkeypatch, change
):
    mac, ip = "02:00:00:00:00:04", "192.0.2.4"
    lease = DnsLeaseEvidence(ip, 1, "original")
    evidence = {
        None: [lease, lease],
        "missing": [None],
        "other_address": [DnsLeaseEvidence("192.0.2.5", 1, "other")],
        "lease_reissued": [lease, DnsLeaseEvidence(ip, 2, "reissued")],
    }[change]
    monkeypatch.setattr(
        diagnostics, "dns_lease_evidence", AsyncMock(side_effect=evidence)
    )
    policy = AsyncMock(
        return_value={
            "success": True,
            "message": "Limited",
            "data": {"access": "limited"},
        }
    )
    monkeypatch.setattr(diagnostics, "device_internet_snapshot", policy)
    monkeypatch.setattr(diagnostics, "describe_lease", AsyncMock(return_value={}))
    monkeypatch.setattr(
        diagnostics, "describe_device_block", AsyncMock(return_value={})
    )
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", AsyncMock(return_value={}))

    reply = await diagnostics.device_internet_diagnostics_snapshot(
        "Laptop", mac, "en", requester_ip=ip
    )

    if change is None:
        assert reply["success"] and reply["data"]["policy"] == {"access": "limited"}
    else:
        assert not reply["success"] and "data" not in reply
        assert "could not confirm" in reply["message"]
    assert policy.await_count == (1 if change in {None, "lease_reissued"} else 0)


@pytest.mark.parametrize("stale", [False, True])
async def test_device_diagnostics_preserves_lease_block_policy_and_probe_provenance(
    monkeypatch, stale
):
    name, mac = "MICHAL-LAPTOP", "02:00:00:00:00:04"
    lease = AsyncMock(
        return_value={"data": {"lease_status": "present", "lease_ip": "192.0.2.4"}}
    )
    block = AsyncMock(
        return_value={
            "data": {
                "block_record_status": "recorded",
                "firewall_isolation": {"ipv4": "loaded", "ipv6": "unavailable"},
            }
        }
    )
    policy = AsyncMock(
        return_value={
            "success": True,
            "message": f"{name} — direct internet access blocked.",
            "data": {"basis": "router_policy", "access": "blocked"},
        }
    )
    probe = AsyncMock(
        return_value={"status": "online", "_stale": stale, "_age_seconds": 9}
    )
    monkeypatch.setattr(diagnostics, "describe_lease", lease)
    monkeypatch.setattr(diagnostics, "describe_device_block", block)
    monkeypatch.setattr(diagnostics, "device_internet_snapshot", policy)
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", probe)

    result = await diagnostics.device_internet_diagnostics_snapshot(name, mac, "en")
    assert result["success"]
    assert result["data"]["lease"] == {"status": "present", "ipv4": "192.0.2.4"}
    assert result["data"]["manual_block"] == "recorded"
    assert result["data"]["firewall_isolation"] == {
        "ipv4": "loaded",
        "ipv6": "unavailable",
    }
    assert result["data"]["policy"] == {"basis": "router_policy", "access": "blocked"}
    assert result["data"].get("router_probe") == (None if stale else "online")
    assert result["data"].get("router_probe_age_seconds") == (None if stale else 9)
    assert "Connectivity from the device requires its own test." in result["message"]
    assert mac not in str(result)
    for read in (lease, block, policy):
        read.assert_awaited_once_with(name, mac, "en")
    probe.assert_awaited_once_with("internet_connectivity")


async def test_missing_evidence_is_neither_a_lease_absence_nor_allowance(monkeypatch):
    read = AsyncMock(side_effect=OSError("read unavailable"))
    monkeypatch.setattr(diagnostics, "describe_lease", read)
    monkeypatch.setattr(diagnostics, "describe_device_block", read)
    monkeypatch.setattr(diagnostics, "device_internet_snapshot", read)
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", read)
    result = await diagnostics.device_internet_diagnostics_snapshot(
        "Laptop", "mac", "pl"
    )
    assert not result["success"] and result["data"] == {}
    assert "Odczyt dzierżawy DHCP z routera jest niedostępny" in result["message"]
    assert "Brak weryfikacji reguł izolacji przekazywanego ruchu" in result["message"]


@pytest.mark.parametrize("event", ["stable", "disabled", "mode_change"])
async def test_device_reply_evidence_uses_traffic_limit_and_audit(monkeypatch, event):
    settings = SimpleNamespace(
        TRAFFIC_ACCT_MODE="aggregate" if event == "disabled" else "per-device",
        TRAFFIC_ACCT_VIEW_RATE_PER_MIN=12,
        traffic_acct_mode_revision=1,
    )
    monkeypatch.setattr(
        diagnostics, "get_config", lambda: SimpleNamespace(monitoring=settings)
    )
    limiter = AsyncMock()
    stamp = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
    sample = AsyncMock(return_value=stamp)

    async def audit_event(**_kwargs):
        if event == "mode_change":
            settings.traffic_acct_mode_revision = 2

    audit = AsyncMock(side_effect=audit_event)
    monkeypatch.setattr(
        traffic_destinations, "_limit_traffic_destination_view", limiter
    )
    monkeypatch.setattr(diagnostics, "recent_device_internet_reply", sample)
    monkeypatch.setattr(audit_logger, "log_security_event", audit)
    mac = "02:00:00:00:00:04"
    result = await diagnostics._observed_reply(mac, "admin")
    assert result == (stamp if event == "stable" else None)
    if event == "disabled":
        limiter.assert_not_awaited()
        sample.assert_not_awaited()
        audit.assert_not_awaited()
    else:
        limiter.assert_awaited_once_with("admin", 12)
        sample.assert_awaited_once_with(mac)
        audit.assert_awaited_once_with(
            event_type="security.traffic_device_reply_viewed",
            username="admin",
            details={"device_mac": mac},
            severity="medium",
        )


@pytest.mark.parametrize("privacy_change", [False, True])
async def test_device_diagnostics_rechecks_reply_visibility_before_return(
    monkeypatch, privacy_change
):
    settings = SimpleNamespace(
        TRAFFIC_ACCT_MODE="per-device", traffic_acct_mode_revision=1
    )
    monkeypatch.setattr(
        diagnostics, "get_config", lambda: SimpleNamespace(monitoring=settings)
    )
    empty = AsyncMock(return_value={})
    monkeypatch.setattr(diagnostics, "describe_lease", empty)
    monkeypatch.setattr(diagnostics, "describe_device_block", empty)
    monkeypatch.setattr(diagnostics, "device_internet_snapshot", empty)
    monkeypatch.setattr(pwa, "get_panel_or_placeholder", empty)
    now = datetime.now(UTC)

    async def read(_mac, _requester):
        if privacy_change:
            settings.traffic_acct_mode_revision += 1
        return now

    monkeypatch.setattr(diagnostics, "_observed_reply", read)
    result = await diagnostics.device_internet_diagnostics_snapshot(
        "Laptop", "02:00:00:00:00:04", "en", requester="admin"
    )
    assert result["data"].get("device_internet_reply_recorded_at") == (
        None if privacy_change else now.isoformat(timespec="seconds")
    )
    assert result["success"] is not privacy_change
