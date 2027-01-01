from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_session, encrypted_dns_status
from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings


@pytest.mark.parametrize(
    ("language", "prompt", "protocol", "transport"),
    [
        ("pl", "Czy DoH działa na routerze?", "DoH", "TCP"),
        ("pl", "Czy działa DoH?", "DoH", "TCP"),
        ("pl", "Czy działa DoQ?", "DoQ", "UDP"),
        ("en", "Is the router's DoH listener active?", "DoH", "TCP"),
        ("en", "Does the router provide DNS over QUIC?", "DoQ", "UDP"),
    ],
)
async def test_encrypted_dns_question_reads_settings_and_sockets_independently(
    monkeypatch, language, prompt, protocol, transport
):
    settings = DNSProtocolSettings(
        doh_server_zones=["admin"] if protocol == "DoH" else [],
        doq_server_zones=["admin"] if protocol == "DoQ" else [],
        doh_server_port=8443,
        doq_server_port=8853,
    )
    port = 8443 if protocol == "DoH" else 8853
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones.unbound_supports_doq_server",
        lambda: False,
    )
    saved = AsyncMock(return_value=(settings, "redis"))
    monkeypatch.setattr(encrypted_dns_status, "_saved_settings", saved)
    monkeypatch.setattr(
        encrypted_dns_status, "_generated_listener", lambda protocol: False
    )
    planned = SimpleNamespace(listen_ips=["192.0.2.1", "192.0.2.2"])
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones.load_zone_net_info",
        AsyncMock(return_value={}),
    )
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones.build_listener_plan",
        lambda *args, **kwargs: planned,
    )
    sockets = AsyncMock(return_value={"192.0.2.1", "*", "2001:db8::1"})
    monkeypatch.setattr(encrypted_dns_status, "_listening_addresses", sockets)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    answer = await assistant_session.plan(
        None, prompt, uuid4(), None, SimpleNamespace(username="admin"), language
    )
    assert answer["success"]
    data = {
        "configured_zones": ["admin"],
        "configuration_source": "redis",
        "generated_listener": False,
        "configured_port": port,
        "planned_addresses": ["192.0.2.1", "192.0.2.2"],
        f"matching_{transport.lower()}_addresses": ["192.0.2.1"],
    }
    data.update(
        {"configured_endpoint": "/dns-query"}
        if protocol == "DoH"
        else {"unbound_doq_supported": False}
    )
    assert answer["details"]["results"][0]["data"] == data
    assert not answer.get("confirmation_token")
    sockets.assert_awaited_once_with(port, transport=transport)


async def test_doh_reports_generated_listener_when_saved_settings_are_disabled(
    monkeypatch,
):
    monkeypatch.setattr(
        encrypted_dns_status,
        "_saved_settings",
        AsyncMock(return_value=(DNSProtocolSettings(), "redis")),
    )
    monkeypatch.setattr(
        encrypted_dns_status, "_generated_listener", lambda protocol: True
    )
    sockets = AsyncMock()
    monkeypatch.setattr(encrypted_dns_status, "_listening_addresses", sockets)

    answer = await encrypted_dns_status.encrypted_dns_status_snapshot(
        "en", protocol="DoH"
    )

    assert answer.success and answer.details["configured_zones"] == []
    assert answer.details["generated_listener"] is True
    assert "still contains" in answer.message
    sockets.assert_not_awaited()


async def test_doh_settings_read_uses_primary_redis_without_saving(monkeypatch):
    from api.core.database import db

    read = AsyncMock(
        return_value=[{"doh_server_enabled": True, "doh_server_port": 8443}]
    )
    write = AsyncMock()
    monkeypatch.setattr(db, "mget_primary", read)
    monkeypatch.setattr(db, "set", write)

    settings, source = await encrypted_dns_status._saved_settings()

    assert source == "redis" and settings.doh_server_zones
    read.assert_awaited_once()
    write.assert_not_awaited()


@pytest.mark.parametrize(
    ("transport", "state", "flag"), [("TCP", "LISTEN", "-t"), ("UDP", "UNCONN", "-u")]
)
async def test_local_socket_read_matches_transport_and_exact_addresses(
    monkeypatch, transport, state, flag
):
    ss = AsyncMock(
        return_value=(
            0,
            f"{state} 0 0 192.0.2.1:8853 0.0.0.0:*\n"
            f"{state} 0 0 [2001:db8::1]:8853 [::]:*\n".encode(),
            b"",
        )
    )
    monkeypatch.setattr(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout", ss
    )
    assert await encrypted_dns_status._listening_addresses(
        8853, transport=transport
    ) == {"192.0.2.1", "2001:db8::1"}
    assert ss.await_args.args[0] == [
        "/sbin/ss",
        "-H",
        "-l",
        flag,
        "-n",
        "sport = :8853",
    ]


async def test_disabled_doq_explains_installed_unbound_capability(monkeypatch):
    monkeypatch.setattr(
        encrypted_dns_status,
        "_saved_settings",
        AsyncMock(return_value=(DNSProtocolSettings(), "redis")),
    )
    monkeypatch.setattr(
        encrypted_dns_status, "_generated_listener", lambda protocol: False
    )
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones.unbound_supports_doq_server",
        lambda: False,
    )
    result = await encrypted_dns_status.encrypted_dns_status_snapshot(
        "pl", protocol="DoQ"
    )
    assert result.success
    assert result.details["unbound_doq_supported"] is False
    assert "wyłączony" in result.message and "Unbound nie zgłasza" in result.message
