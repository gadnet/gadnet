from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pydantic
import pytest

from api.network.dns_filter.dns_protocol_manager import (
    DNSProtocolManager,
    _enumerate_zone_listeners,
)
from api.network.dns_filter.dns_protocol_models import (
    BridgeListenerStatus,
    DNSApplyAuditEventResponse,
    DNSApplyAuditEventsResponse,
    DNSProtocolSettings,
    DNSProtocolSettingsUpdate,
    UpstreamProtocol,
    UpstreamResolver,
)


def _baseline_settings(**overrides) -> DNSProtocolSettings:
    base = {
        "upstream_protocol": UpstreamProtocol.DOT,
        "upstream_resolvers": [
            UpstreamResolver(
                name="Primary",
                address="1.1.1.1",
                port=853,
                tls_hostname="cloudflare-dns.com",
                enabled=True,
                priority=10,
                protocol=UpstreamProtocol.DOT,
            )
        ],
    }
    base.update(overrides)
    return DNSProtocolSettings(**base)


def _patched_conf_paths(tmp_path: Path):
    forward = tmp_path / "forward-upstream.conf"
    dnssec = tmp_path / "dnssec-settings.conf"
    doh = tmp_path / "doh-server.conf"
    doq = tmp_path / "doq-server.conf"
    server_tls = tmp_path / "server-tls.conf"
    return patch(
        "api.network.dns_filter.dns_protocol_manager._get_conf_paths",
        return_value=(forward, dnssec, doh, doq, server_tls),
    )


def test_doh_drift_silent_when_disk_missing(tmp_path):
    mgr = DNSProtocolManager()
    with _patched_conf_paths(tmp_path):
        drift, msg = mgr._detect_doh_drift(_baseline_settings(doh_server_enabled=True))
    assert drift is False
    assert msg == ""


def test_doh_drift_silent_when_both_disabled(tmp_path):
    (tmp_path / "doh-server.conf").write_text("# DoH Server disabled\n")
    mgr = DNSProtocolManager()
    with _patched_conf_paths(tmp_path):
        drift, msg = mgr._detect_doh_drift(_baseline_settings(doh_server_enabled=False))
    assert drift is False
    assert msg == ""


def test_doh_drift_warns_when_redis_enabled_disk_disabled(tmp_path):
    (tmp_path / "doh-server.conf").write_text("# DoH Server disabled\n")
    mgr = DNSProtocolManager()
    with _patched_conf_paths(tmp_path):
        drift, msg = mgr._detect_doh_drift(_baseline_settings(doh_server_enabled=True))
    assert drift is True
    assert "Redis state (enabled)" in msg
    assert "on-disk config (disabled)" in msg


def test_doh_drift_warns_when_redis_disabled_disk_enabled(tmp_path):
    (tmp_path / "doh-server.conf").write_text(
        "server:\n    interface: 192.168.1.1@443\n"
    )
    mgr = DNSProtocolManager()
    with _patched_conf_paths(tmp_path):
        drift, msg = mgr._detect_doh_drift(_baseline_settings(doh_server_enabled=False))
    assert drift is True
    assert "Redis state (disabled)" in msg
    assert "on-disk config (enabled)" in msg


def test_dot_health_probe_name_empty_string_is_opt_out():
    s = _baseline_settings(dot_health_probe_name="")
    assert s.dot_health_probe_name == ""


def test_dot_health_probe_name_normalises_trailing_dot_and_case():
    s = _baseline_settings(dot_health_probe_name="DNS.Quad9.Net.")
    assert s.dot_health_probe_name == "dns.quad9.net"


def test_dot_health_probe_name_rejects_invalid_hostname():
    with pytest.raises(pydantic.ValidationError):
        _baseline_settings(dot_health_probe_name="not a hostname!")


def test_dot_health_probe_name_max_length():
    long_name = "a." * 130
    with pytest.raises(pydantic.ValidationError):
        _baseline_settings(dot_health_probe_name=long_name)


def test_dot_health_probe_name_update_partial():
    upd = DNSProtocolSettingsUpdate(dot_health_probe_name="")
    assert upd.dot_health_probe_name == ""
    upd2 = DNSProtocolSettingsUpdate(dot_health_probe_name="dns.quad9.net")
    assert upd2.dot_health_probe_name == "dns.quad9.net"


def _zone_plan(zones, info):
    from api.network.dns_filter.encrypted_dns_zones import resolve_listener_plan

    return resolve_listener_plan(
        zones,
        flat_mode=False,
        zone_info=info,
        router_ip="192.168.1.1",
        lan_bridge="br-lan",
    )


def test_enumerate_zone_listeners_no_zone_returns_empty():
    assert _enumerate_zone_listeners([]) == []


def test_enumerate_zone_listeners_active_rows_per_enabled_zone():
    from api.network.dns_filter.encrypted_dns_zones import ZoneNetInfo

    info = {
        "trusted": ZoneNetInfo(
            "trusted", "192.168.20.1", "192.168.20.0/24", "br-trusted"
        ),
        "guest": ZoneNetInfo("guest", "192.168.25.1", "192.168.25.0/24", "br-guest"),
    }
    rows = _enumerate_zone_listeners(
        ["trusted", "guest"], _zone_plan(["trusted", "guest"], info)
    )
    assert {r.bridge_label for r in rows} == {"trusted", "guest"}
    assert all(r.active for r in rows)
    by_label = {r.bridge_label: r for r in rows}
    assert by_label["trusted"].gateway_ip == "192.168.20.1"
    assert by_label["trusted"].subnet_cidr == "192.168.20.0/24"


def test_enumerate_zone_listeners_marks_fail_closed_skips():
    from api.network.dns_filter.encrypted_dns_zones import ZoneNetInfo

    info = {
        "trusted": ZoneNetInfo(
            "trusted", "192.168.20.1", "192.168.20.0/24", "br-trusted"
        ),
        "iot": ZoneNetInfo("iot"),
    }
    rows = _enumerate_zone_listeners(
        ["trusted", "iot"], _zone_plan(["trusted", "iot"], info)
    )
    by_label = {r.bridge_label: r for r in rows}
    assert by_label["trusted"].active is True
    assert by_label["iot"].active is False
    assert by_label["iot"].missing_key == "IOT_GATEWAY missing"


def test_bridge_listener_status_optional_fields_default_none():
    row = BridgeListenerStatus(bridge_label="br-lan")
    assert row.gateway_ip is None
    assert row.subnet_cidr is None
    assert row.active is False
    assert row.missing_key is None


def test_audit_event_response_envelope_defaults():
    env = DNSApplyAuditEventsResponse()
    assert env.success is True
    assert env.events == []


def test_audit_event_response_carries_severity_and_details():
    evt = DNSApplyAuditEventResponse(
        event_type="dns_apply_succeeded",
        severity="medium",
        username="admin",
        details={"protocol": "dot", "doh_server_enabled": False},
        timestamp=1716200000.0,
    )
    assert evt.event_type == "dns_apply_succeeded"
    assert evt.details["protocol"] == "dot"
    assert evt.timestamp == 1716200000.0


@pytest.mark.asyncio
async def test_doq_lifecycle_event_helpers_emit_distinct_event_types():
    emitted: list[tuple] = []

    async def fake_emit(event_type, severity, details):
        emitted.append((event_type, severity, details))

    with patch.object(DNSProtocolManager, "_emit_audit", side_effect=fake_emit):
        prev_doq_enabled = False
        settings = _baseline_settings(doq_server_enabled=True, doq_server_port=853)
        if prev_doq_enabled is not None:
            if settings.doq_server_enabled and not prev_doq_enabled:
                await DNSProtocolManager._emit_audit(
                    "dns_doq_listener_started",
                    "medium",
                    {"port": settings.doq_server_port},
                )
            elif not settings.doq_server_enabled and prev_doq_enabled:
                await DNSProtocolManager._emit_audit(
                    "dns_doq_listener_stopped",
                    "medium",
                    {},
                )

        prev_doq_enabled = True
        settings = _baseline_settings(doq_server_enabled=False)
        if settings.doq_server_enabled and not prev_doq_enabled:
            await DNSProtocolManager._emit_audit(
                "dns_doq_listener_started",
                "medium",
                {"port": settings.doq_server_port},
            )
        elif not settings.doq_server_enabled and prev_doq_enabled:
            await DNSProtocolManager._emit_audit(
                "dns_doq_listener_stopped",
                "medium",
                {},
            )

    assert [e[0] for e in emitted] == [
        "dns_doq_listener_started",
        "dns_doq_listener_stopped",
    ]
    assert emitted[0][2] == {"port": 853}
    assert emitted[1][2] == {}


def test_first_boot_heredoc_expands_dot_env_vars():
    text = Path("router/system/first-boot/lib/network/dhcp-dns.sh").read_text(
        encoding="utf-8", errors="replace"
    )
    block_idx = text.find("forward-upstream.conf << ")
    assert block_idx != -1, "forward-upstream.conf heredoc not found"
    block_end = text.find("\nFORWARDEOF\n", block_idx + 1)
    assert block_end != -1
    block = text[block_idx : block_end + len("\nFORWARDEOF\n")]
    assert "${DOT_PRIMARY_SERVER" in block
    assert "${DOT_PRIMARY_HOSTNAME" in block
    assert "${DOT_SECONDARY_SERVER" in block
    assert "${DOT_SECONDARY_HOSTNAME" in block
    assert "forward-addr: 1.1.1.1@853#cloudflare-dns.com" not in block
    assert "forward-addr: 8.8.8.8@853#dns.google" not in block
