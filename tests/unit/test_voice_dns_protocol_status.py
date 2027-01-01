import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.routes import _audit_query, dns_protocol
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

manager = importlib.import_module("api.network.dns_filter.dns_protocol_manager")


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Jakich serwerów DNS używa router?", "get_dns_upstream_resolvers"),
        ("Show upstream DNS resolvers", "get_dns_upstream_resolvers"),
        ("Pokaż gotowe zestawy serwerów DNS", "get_dns_resolver_presets"),
        ("Show DNS resolver presets", "get_dns_resolver_presets"),
        ("Pokaż wyjątki DNSSEC", "get_dnssec_exceptions"),
        ("Show DNSSEC exceptions", "get_dnssec_exceptions"),
        ("Pokaż zdarzenia konfiguracji DNS", "get_dns_protocol_audit"),
        ("Show DNS protocol audit events", "get_dns_protocol_audit"),
        ("Czy udało się zastosować filtr DNS?", "get_dns_filter_apply"),
    ],
)
def test_dns_protocol_intents(prompt, operation):
    plan = quick_plan_request(prompt, "admin")
    assert plan is not None and plan.operation == operation


def test_quoted_device_keeps_history_intent():
    plan = quick_plan_request('Pokaż zdarzenia "konfiguracji DNS"', "admin")
    assert plan is not None and plan.operation == "get_device"
    assert plan.target == "konfiguracji DNS" and plan.device_view == "history"


async def test_dns_saved_configuration_and_local_exception(monkeypatch):
    rows = [
        {"name": "Disabled", "address": "192.0.2.1", "priority": 1, "enabled": False},
        {"name": "Backup", "address": "2001:db8::1", "priority": 20},
        {"name": "Primary", "address": "192.0.2.4", "priority": 10},
    ]
    record = {
        "upstream_protocol": "plain",
        "upstream_resolvers": [
            {**row, "protocol": "plain", "port": 53} for row in rows
        ],
        "domain_insecure_list": ["printer.example"],
        "updated_by": "private-user",
    }
    read = AsyncMock(return_value=[record])
    write = AsyncMock()
    absent = AsyncMock(return_value=True)
    monkeypatch.setattr(
        manager,
        "db",
        SimpleNamespace(mget_primary=read, absence_confirmed_primary=absent, set=write),
    )
    monkeypatch.setattr(
        manager, "_get_system_value", lambda key, default: "router.example"
    )
    resolvers = await read_status("get_dns_upstream_resolvers", "en")
    exceptions = await read_status("get_dnssec_exceptions", "pl")
    assert resolvers.success and exceptions.success
    assert resolvers.details["total_resolvers"] == 3
    assert [row["name"] for row in resolvers.details["enabled_preview"]] == [
        "Primary",
        "Backup",
    ]
    assert resolvers.details["configured_transport"] == "plain"
    assert (
        "plain DNS" in resolvers.message
        and "private-user" not in resolvers.model_dump_json()
    )
    assert exceptions.details == {
        "configuration_source": "redis",
        "exception_count": 2,
        "domain_preview": ["router.example", "printer.example"],
    }
    assert record["domain_insecure_list"] == ["printer.example"]
    write.assert_not_awaited()
    absent.assert_not_awaited()

    read.side_effect = RuntimeError("sensitive exception")
    for operation in ("get_dns_upstream_resolvers", "get_dnssec_exceptions"):
        answer = await read_status(operation, "en")
        assert not answer.success and "sensitive" not in answer.model_dump_json()


async def test_dns_confirmed_absence_uses_defaults_without_writing(monkeypatch):
    read = AsyncMock(return_value=[None])
    write = AsyncMock()
    absent = AsyncMock(return_value=True)
    monkeypatch.setattr(
        manager,
        "db",
        SimpleNamespace(mget_primary=read, absence_confirmed_primary=absent, set=write),
    )
    monkeypatch.setattr(
        manager.DNSProtocolManager,
        "_default_settings",
        staticmethod(
            lambda: DNSProtocolSettings(domain_insecure_list=["local.example"])
        ),
    )
    settings, source = await manager.dns_protocol_manager.read_settings()
    assert source == "system_conf" and settings.domain_insecure_list == [
        "local.example"
    ]
    read.assert_awaited_once_with([manager.DNSProtocolManager.REDIS_KEY])
    write.assert_not_awaited()
    absent.assert_awaited_once_with(manager.DNSProtocolManager.REDIS_KEY)
    absent.return_value = False
    result = await read_status("get_dns_upstream_resolvers", "en")
    assert not result.success and not result.details


async def test_dns_presets_use_panel_catalog():
    result = await read_status("get_dns_resolver_presets", "en")
    panel = await dns_protocol.get_resolver_presets(current_user=SimpleNamespace())
    assert result.success
    assert result.details["preset_sizes"] == {
        key: len(rows) for key, rows in panel.presets.items()
    }


async def test_dns_protocol_audit_uses_bounded_panel_selection(monkeypatch):
    from api.core import database

    events = [
        {"event_type": "unrelated"},
        {
            "event_type": "dns_apply_succeeded",
            "timestamp": 1730000000,
            "username": "private-user",
            "details": {"payload": "private-data"},
        },
        '{"event_type":"dns_doq_listener_stopped"}',
    ]
    records = AsyncMock(return_value=events)
    index = AsyncMock(return_value=[("other", 3), ("dns1", 2), ("dns2", 1)])
    monkeypatch.setattr(_audit_query, "read_scored_index", index)
    monkeypatch.setattr(database, "db", SimpleNamespace(mget_primary=records))
    result = await read_status("get_dns_protocol_audit", "en")
    assert result.success and result.details["event_count"] == 2
    assert result.details["latest_event_type"] == "dns_apply_succeeded"
    assert (
        "latest_event_at" in result.details
        and "private" not in result.model_dump_json()
    )
    assert index.await_args.kwargs == {"offset": 0, "count": 50, "primary_only": True}
    records.assert_awaited_once_with(["other", "dns1", "dns2"])

    index.return_value = []
    empty = await read_status("get_dns_protocol_audit", "pl")
    assert empty.success and empty.details == {"event_count": 0}
    index.side_effect = RuntimeError("private failure")
    unavailable = await read_status("get_dns_protocol_audit", "pl")
    assert not unavailable.success and not unavailable.details
