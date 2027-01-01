from __future__ import annotations

import importlib

import pytest


@pytest.fixture
def _reload_models(monkeypatch):
    import api.core.config as cfg

    yield_state = {"original_system_config": dict(cfg.SYSTEM_CONFIG)}

    def _patch(**values):
        for k, v in values.items():
            cfg.SYSTEM_CONFIG[k] = v
        importlib.reload(
            importlib.import_module("api.network.dns_filter.dns_protocol_models")
        )

    yield _patch

    cfg.SYSTEM_CONFIG.clear()
    cfg.SYSTEM_CONFIG.update(yield_state["original_system_config"])
    importlib.reload(
        importlib.import_module("api.network.dns_filter.dns_protocol_models")
    )


def test_doh_server_port_reads_system_conf(_reload_models):
    _reload_models(DOH_SERVER_PORT="8443")
    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

    assert DNSProtocolSettings().doh_server_port == 8443


def test_doq_server_port_reads_system_conf(_reload_models):
    _reload_models(DOQ_SERVER_PORT="18353")
    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

    assert DNSProtocolSettings().doq_server_port == 18353


def test_allow_plain_fallback_reads_system_conf(_reload_models):
    _reload_models(ALLOW_PLAIN_FALLBACK="true")
    from api.network.dns_filter.dns_protocol_models import (
        DNSProtocolSettings,
        DNSSECMode,
    )

    s = DNSProtocolSettings(dnssec_mode=DNSSECMode.PERMISSIVE)
    assert s.allow_plain_fallback is True


def test_doh_padding_reads_system_conf(_reload_models):
    _reload_models(DOH_RESPONSE_PADDING_ENABLED="false")
    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

    assert DNSProtocolSettings().doh_response_padding_enabled is False


def test_doh_discovery_reads_system_conf(_reload_models):
    _reload_models(DOH_DISCOVERY_ENABLED="false")
    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

    assert DNSProtocolSettings().doh_discovery_enabled is False


def test_port_defaults_when_env_missing(_reload_models):
    _reload_models()
    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettings

    s = DNSProtocolSettings()
    assert 1 <= s.doh_server_port <= 65535
    assert 1 <= s.doq_server_port <= 65535
