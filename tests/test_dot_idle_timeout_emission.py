from __future__ import annotations

import pytest

from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    UpstreamProtocol,
    UpstreamResolver,
)


def _settings(idle_seconds: int) -> DNSProtocolSettings:
    return DNSProtocolSettings(
        upstream_protocol=UpstreamProtocol.DOT,
        upstream_resolvers=[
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
        dot_tls_idle_timeout_sec=idle_seconds,
    )


def test_default_idle_timeout_emitted():
    mgr = DNSProtocolManager()
    cfg_text = mgr.generate_unbound_server_overrides(_settings(10))
    assert "server:" in cfg_text
    assert "edns-tcp-keepalive: yes" in cfg_text
    assert "edns-tcp-keepalive-timeout: 10000" in cfg_text
    assert "tcp-idle-timeout: 10000" in cfg_text


def test_operator_change_propagates():
    mgr = DNSProtocolManager()
    cfg_text = mgr.generate_unbound_server_overrides(_settings(30))
    assert "edns-tcp-keepalive-timeout: 30000" in cfg_text
    assert "tcp-idle-timeout: 30000" in cfg_text


def test_emission_marks_source():
    mgr = DNSProtocolManager()
    cfg_text = mgr.generate_unbound_server_overrides(_settings(45))
    assert "DNSProtocolSettings.dot_tls_idle_timeout_sec" in cfg_text
    assert "operator value 45s" in cfg_text


def test_dot_idle_timeout_reads_settings_not_system_value():
    mgr = DNSProtocolManager()
    cfg_text = mgr.generate_unbound_server_overrides(_settings(42))
    assert "edns-tcp-keepalive-timeout: 42000" in cfg_text
    assert "tcp-idle-timeout: 42000" in cfg_text
    assert "edns-tcp-keepalive-timeout: 10000" not in cfg_text
    assert "tcp-idle-timeout: 10000" not in cfg_text


def test_no_invented_directives_emitted():
    mgr = DNSProtocolManager()
    cfg_text = mgr.generate_unbound_server_overrides(_settings(10))
    assert "tls-idle-timeout" not in cfg_text
    assert "tls-min-version" not in cfg_text
    assert "tls-protocols" not in cfg_text


def test_server_tls_conf_in_paths_tuple():
    from api.network.dns_filter.dns_protocol_manager import _get_conf_paths

    paths = _get_conf_paths()
    assert len(paths) == 5
    assert any("server-tls.conf" in str(p) for p in paths)


def test_dot_tls_idle_timeout_field_bounds():
    import pydantic

    with pytest.raises(pydantic.ValidationError):
        DNSProtocolSettings(dot_tls_idle_timeout_sec=0)
    with pytest.raises(pydantic.ValidationError):
        DNSProtocolSettings(dot_tls_idle_timeout_sec=3601)
    assert DNSProtocolSettings(dot_tls_idle_timeout_sec=1).dot_tls_idle_timeout_sec == 1
    assert (
        DNSProtocolSettings(dot_tls_idle_timeout_sec=3600).dot_tls_idle_timeout_sec
        == 3600
    )
