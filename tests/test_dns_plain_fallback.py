from __future__ import annotations

import pytest

from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    DNSSECMode,
    UpstreamProtocol,
    UpstreamResolver,
)


def _settings(*, protocol, allow_fallback, resolvers=None):
    dnssec_mode = (
        DNSSECMode.PERMISSIVE
        if allow_fallback and protocol == UpstreamProtocol.DOT
        else DNSSECMode.STRICT
    )
    return DNSProtocolSettings(
        upstream_protocol=protocol,
        upstream_resolvers=resolvers
        or [
            UpstreamResolver(
                id="r1",
                name="Primary",
                address="1.1.1.1",
                port=853,
                tls_hostname="cloudflare-dns.com",
                enabled=True,
                priority=10,
                protocol=UpstreamProtocol.DOT,
            )
        ],
        allow_plain_fallback=allow_fallback,
        dnssec_mode=dnssec_mode,
    )


def test_fallback_empty_when_disabled():
    mgr = DNSProtocolManager()
    config = mgr.generate_plain_fallback_forward_config(
        _settings(protocol=UpstreamProtocol.DOT, allow_fallback=False)
    )
    assert config == ""


def test_fallback_empty_when_protocol_not_dot():
    mgr = DNSProtocolManager()
    config = mgr.generate_plain_fallback_forward_config(
        _settings(protocol=UpstreamProtocol.PLAIN, allow_fallback=True)
    )
    assert config == ""


def test_fallback_block_emitted_when_enabled():
    mgr = DNSProtocolManager()
    config = mgr.generate_plain_fallback_forward_config(
        _settings(protocol=UpstreamProtocol.DOT, allow_fallback=True)
    )
    assert "forward-zone:" in config
    assert "forward-tls-upstream: no" in config
    assert "forward-addr: 1.1.1.1" in config
    assert "@853" not in config


def test_fallback_preserves_priority_order():
    mgr = DNSProtocolManager()
    resolvers = [
        UpstreamResolver(
            id="secondary",
            name="Secondary",
            address="1.0.0.1",
            port=853,
            tls_hostname="cloudflare-dns.com",
            enabled=True,
            priority=20,
            protocol=UpstreamProtocol.DOT,
        ),
        UpstreamResolver(
            id="primary",
            name="Primary",
            address="1.1.1.1",
            port=853,
            tls_hostname="cloudflare-dns.com",
            enabled=True,
            priority=10,
            protocol=UpstreamProtocol.DOT,
        ),
    ]
    config = mgr.generate_plain_fallback_forward_config(
        _settings(
            protocol=UpstreamProtocol.DOT, allow_fallback=True, resolvers=resolvers
        )
    )
    primary = config.find("1.1.1.1")
    secondary = config.find("1.0.0.1")
    assert primary != -1 and secondary != -1
    assert primary < secondary
