import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.routes import voice
from api.admin.voice import assistant_session, router_summary
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.status_reads import read_status
from api.core import database

OPERATION = "get_router_configuration"


@pytest.mark.parametrize(
    ("language", "overview", "wan"),
    [
        ("pl", READ_EXAMPLES[OPERATION][0], "Jaki jest adres WAN?"),
        ("en", READ_EXAMPLES[OPERATION][1], "What is the WAN IP?"),
        ("pl", "Ustawienia mojego routera", "Jaki jest adres WAN?"),
        ("en", "Router settings summary", "What is the WAN IP?"),
    ],
)
def test_summary_is_an_independent_read(language, overview, wan):
    conversation = uuid4()
    user = "test-admin"
    assert (
        assistant_session.informational_reply(overview, user, conversation, language)
        is None
    )
    assert (
        assistant_session.direct_request(overview, user, conversation).operation
        == OPERATION
    )
    assert (
        assistant_session.informational_reply(wan, user, conversation, language) is None
    )
    assert (
        assistant_session.direct_request(wan, user, conversation).operation
        == "get_wan_address"
    )


def _result(**details):
    return ExecutionResult(
        success=True,
        action=OPERATION,
        message="internal-canary",
        speech_text="internal-canary",
        details=details,
    )


@pytest.mark.asyncio
async def test_summary_endpoint_bypasses_the_busy_model(monkeypatch):
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    audit = AsyncMock()
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", audit)
    for source in (
        "wan_connection_snapshot",
        "topology_snapshot",
        "firewall_backend_snapshot",
        "_wifi_service",
    ):
        monkeypatch.setattr(router_summary, source, AsyncMock(return_value=None))
    monkeypatch.setattr(
        router_summary, "_saved_dns", AsyncMock(return_value=("dot", "strict"))
    )
    request = Request({"type": "http", "headers": [], "client": ("192.0.2.9", 1234)})
    payload = voice.AssistantRequest(
        prompt=READ_EXAMPLES[OPERATION][0], conversation_id=uuid4()
    )
    async with voice._voice_job:
        result = await asyncio.wait_for(
            voice.plan_assistant_action(
                payload, request, SimpleNamespace(username="test-admin")
            ),
            timeout=1,
        )
    assert result["success"]
    assert result["details"]["results"][0]["data"]["settings"]["dns_upstream"] == "dot"
    audit.assert_awaited_once_with(
        "assistant_read", "test-admin", {"operations": [OPERATION]}
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("language", ["pl", "en"])
async def test_summary_preserves_evidence_boundaries(monkeypatch, language):
    sources = {
        "wan_connection_snapshot": _result(
            configured_mode="pppoe",
            configured_vlan_id=101,
            carrier=False,
            ipv4_assigned=None,
        ),
        "topology_snapshot": _result(
            reported_mode="vlan", zone_configuration=[{"zone": "internal-zone-name"}]
        ),
        "_wifi_service": "started",
        "firewall_backend_snapshot": _result(
            configured_backend="nftables", recorded_backend="iptables"
        ),
    }
    for source, value in sources.items():
        monkeypatch.setattr(router_summary, source, AsyncMock(return_value=value))
    monkeypatch.setattr(
        router_summary, "_saved_dns", AsyncMock(return_value=("dot", "strict"))
    )
    result = await read_status(OPERATION, language)
    assert result.success
    assert result.details == {
        "settings": {
            "wan_mode": "pppoe",
            "wan_vlan": 101,
            "configured_zone_count": 1,
            "dns_upstream": "dot",
            "dnssec": "strict",
            "firewall_engine": "nftables",
        },
        "observed": {
            "wan_carrier": False,
            "wan_ipv4_assigned": None,
            "reported_network_mode": "vlan",
            "wifi_service": "started",
            "firewall_selected_engine": "iptables",
        },
    }
    saved, observations = result.message.splitlines()
    assert "nftables" in saved and "iptables" in observations
    assert "VLAN 101" in saved and "DoT" in saved
    assert ("brak danych" if language == "pl" else "unavailable") in observations
    assert "internal-" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_summary_cancels_slow_reads_and_keeps_available_facts(monkeypatch):
    started = asyncio.Event()
    stopped = asyncio.Event()

    async def stalled(language):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr(router_summary, "_SUMMARY_READ_TIMEOUT", 0.02)
    monkeypatch.setattr(router_summary, "wan_connection_snapshot", stalled)
    monkeypatch.setattr(
        router_summary, "topology_snapshot", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        router_summary,
        "_wifi_service",
        AsyncMock(return_value="stopped"),
    )
    monkeypatch.setattr(
        router_summary, "firewall_backend_snapshot", AsyncMock(side_effect=OSError)
    )
    monkeypatch.setattr(
        router_summary, "_saved_dns", AsyncMock(return_value=(None, None))
    )

    result = await asyncio.wait_for(read_status(OPERATION, "pl"), timeout=1)
    assert started.is_set() and stopped.is_set()
    assert result.success and result.details["observed"]["wifi_service"] == "stopped"
    assert set(result.details["settings"].values()) == {None}
    router_summary._wifi_service.return_value = None
    assert not (await read_status(OPERATION, "pl")).success


@pytest.mark.asyncio
async def test_wifi_overview_reads_openrc_without_collecting_ap_details(monkeypatch):
    from api.network.wireless.wifi_config import wifi_config_manager

    read_service = AsyncMock(side_effect=["starting", ""])
    read_ap = AsyncMock()
    monkeypatch.setattr(wifi_config_manager, "hostapd_rc_status", read_service)
    monkeypatch.setattr(wifi_config_manager, "get_wifi_status", read_ap)
    assert await router_summary._wifi_service() == "starting"
    assert await router_summary._wifi_service() is None
    read_service.assert_awaited_with(timeout=1.2)
    read_ap.assert_not_awaited()


@pytest.mark.asyncio
async def test_saved_dns_reads_redis_on_request_without_model_defaults(monkeypatch):
    records = [
        None,
        {"upstream_protocol": "dot", "dnssec_enabled": True, "dnssec_mode": "strict"},
        {"upstream_protocol": "doq", "dnssec_enabled": False},
        {"dnssec_enabled": True},
    ]
    read = AsyncMock(side_effect=records)
    monkeypatch.setattr(
        database, "db", SimpleNamespace(redis_backend=SimpleNamespace(get=read))
    )
    assert await router_summary._saved_dns() == (None, None)
    assert await router_summary._saved_dns() == ("dot", "strict")
    assert await router_summary._saved_dns() == ("doq", "off")
    assert await router_summary._saved_dns() == (None, None)
    assert read.await_count == len(records)
    read.assert_awaited_with("dns:protocol_settings")
