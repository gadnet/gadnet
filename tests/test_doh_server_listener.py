from __future__ import annotations

from unittest.mock import patch

import pytest

from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    UpstreamProtocol,
    UpstreamResolver,
)
from api.network.dns_filter.encrypted_dns_zones import (
    ENCRYPTED_DNS_ZONE_IDS,
    ZoneNetInfo,
    resolve_listener_plan,
)

_ZONE_INFO = {
    "admin": ZoneNetInfo(
        "admin",
        "192.168.5.1",
        "192.168.5.0/24",
        "br-admin",
        "192.168.1.2",
        "192.168.1.10",
    ),
    "trusted": ZoneNetInfo(
        "trusted",
        "192.168.20.1",
        "192.168.20.0/24",
        "br-trusted",
        "192.168.1.11",
        "192.168.1.50",
    ),
    "iot": ZoneNetInfo(
        "iot",
        "192.168.30.1",
        "192.168.30.0/24",
        "br-iot",
        "192.168.1.101",
        "192.168.1.150",
    ),
    "guest": ZoneNetInfo(
        "guest",
        "192.168.25.1",
        "192.168.25.0/24",
        "br-guest",
        "192.168.1.51",
        "192.168.1.100",
    ),
    "isolation": ZoneNetInfo(
        "isolation",
        "192.168.10.1",
        "192.168.10.0/24",
        "br-isolation",
        "192.168.1.200",
        "192.168.1.250",
    ),
}


def _plan(zones, *, flat=False, info=None):
    return resolve_listener_plan(
        zones,
        flat_mode=flat,
        zone_info=info or _ZONE_INFO,
        router_ip="192.168.1.1",
        lan_bridge="br-lan",
    )


def _settings(
    *,
    zones: list[str] | None = None,
    doh_enabled: bool | None = None,
    doh_port: int = 443,
    doh_endpoint: str = "/dns-query",
    padding: bool = True,
    discovery: bool = True,
) -> DNSProtocolSettings:
    kwargs: dict = {}
    if zones is not None:
        kwargs["doh_server_zones"] = zones
    if doh_enabled is not None:
        kwargs["doh_server_enabled"] = doh_enabled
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
        doh_server_port=doh_port,
        doh_server_endpoint=doh_endpoint,
        doh_response_padding_enabled=padding,
        doh_discovery_enabled=discovery,
        **kwargs,
    )


def _gen(settings, plan=None):
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        side_effect=lambda key, default="", typ=str: (
            "gadnet.local" if key == "GADNET_HOSTNAME" else default
        ),
    ):
        return DNSProtocolManager().generate_doh_server_config(settings, plan=plan)


def test_doh_no_zone_returns_stub():
    config = _gen(_settings(zones=[]))
    assert config == "# DoH Server disabled\n"
    assert "https-port" not in config


def test_doh_vlan_binds_only_enabled_zone_gateways():
    zones = ["trusted", "guest"]
    config = _gen(_settings(zones=zones), _plan(zones))
    assert "interface: 192.168.20.1@443" in config
    assert "interface: 192.168.25.1@443" in config
    assert "access-control: 192.168.20.0/24 allow" in config
    assert "access-control: 192.168.25.0/24 allow" in config
    for ip in ("192.168.5.1", "192.168.30.1", "192.168.10.1", "192.168.1.1"):
        assert f"interface: {ip}@" not in config
    assert "192.168.30.0/24" not in config
    assert "https-port: 443" in config
    assert 'http-endpoint: "/dns-query"' in config
    assert "tls-service-key" in config and "tls-service-pem" in config
    assert "pad-responses: yes" in config
    assert "tls-protocols" not in config
    assert "tls-min-version" not in config
    assert "interface: 0.0.0.0" not in config
    assert "interface: ::0" not in config
    assert "access-control: 0.0.0.0/0" not in config


def test_doh_flat_binds_router_ip_once_and_scopes_by_range():
    zones = ["admin", "trusted"]
    config = _gen(_settings(zones=zones), _plan(zones, flat=True))
    assert config.count("interface: 192.168.1.1@443") == 1
    assert "interface: 192.168.5.1@" not in config
    assert "interface: 192.168.20.1@" not in config
    assert "access-control: 192.168.1.2/31 allow" in config
    assert "access-control: 192.168.1.8/31 allow" in config
    assert "access-control: 192.168.1.10/32 allow" in config
    assert "access-control: 192.168.1.32/28 allow" in config
    assert "access-control: 192.168.1.0/24 allow" not in config


def test_doh_skips_zone_with_missing_keys_fail_closed():
    info = dict(_ZONE_INFO)
    info["iot"] = ZoneNetInfo("iot")
    config = _gen(_settings(zones=["iot"]), _plan(["iot"], info=info))
    assert "interface:" not in config
    assert "https-port" not in config
    assert config.startswith("# DoH Server disabled")
    assert "IOT_GATEWAY missing" in config


def test_doh_flat_zone_without_range_is_skipped_not_widened():
    info = dict(_ZONE_INFO)
    info["guest"] = ZoneNetInfo("guest", "192.168.25.1", "192.168.25.0/24", "br-guest")
    plan = _plan(["guest", "trusted"], flat=True, info=info)
    config = _gen(_settings(zones=["guest", "trusted"]), plan)
    assert "192.168.1.0/24" not in config
    assert "# skipped guest" in config
    assert "access-control: 192.168.1.32/28 allow" in config


def test_doh_preamble_documents_h2_invariant():
    config = _gen(_settings(zones=["trusted"]), _plan(["trusted"]))
    assert "RFC 8484 §5.2" in config
    assert "h2-only" in config


def test_doh_custom_port_and_endpoint_propagate():
    config = _gen(
        _settings(zones=["trusted"], doh_port=8443, doh_endpoint="/q"),
        _plan(["trusted"]),
    )
    assert "https-port: 8443" in config
    assert 'http-endpoint: "/q"' in config
    assert "interface: 192.168.20.1@8443" in config


def test_doh_padding_disabled_omits_directive():
    config = _gen(_settings(zones=["trusted"], padding=False), _plan(["trusted"]))
    assert "pad-responses" not in config


def test_doh_ddr_published_only_when_every_zone_enabled():
    all_zones = list(ENCRYPTED_DNS_ZONE_IDS)
    config = _gen(_settings(zones=all_zones), _plan(all_zones))
    assert 'local-zone: "_dns.resolver.arpa." transparent' in config
    assert "alpn=h2" in config
    assert "port=443" in config
    assert "dohpath=/dns-query{?dns}" in config

    partial = _gen(_settings(zones=["trusted"]), _plan(["trusted"]))
    assert "_dns.resolver.arpa." not in partial


def test_doh_discovery_disabled_omits_svcb():
    all_zones = list(ENCRYPTED_DNS_ZONE_IDS)
    config = _gen(_settings(zones=all_zones, discovery=False), _plan(all_zones))
    assert "_dns.resolver.arpa." not in config


def test_legacy_global_flag_maps_to_every_zone():
    assert _settings(doh_enabled=True).doh_server_zones == list(ENCRYPTED_DNS_ZONE_IDS)
    assert _settings(doh_enabled=False).doh_server_zones == []


@pytest.mark.parametrize(
    "path",
    [
        "/dns-query",
        "/q",
        "/dns/query",
        "/a" * 100,
    ],
)
def test_doh_path_regex_accepts_valid(path):
    s = _settings(zones=["trusted"], doh_endpoint=path)
    assert s.doh_server_endpoint == path


@pytest.mark.parametrize(
    "bad_path",
    [
        "/dns-query?inject=x",
        "/dns#frag",
        "/dns query",
        "dns-query",
        "/" + "a" * 257,
    ],
)
def test_doh_path_regex_rejects_invalid(bad_path):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        _settings(zones=["trusted"], doh_endpoint=bad_path)
