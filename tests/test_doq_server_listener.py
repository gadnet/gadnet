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
    unbound_supports_doq_server,
)

_ZONE_INFO = {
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
}


def _plan(zones, *, flat=False):
    return resolve_listener_plan(
        zones,
        flat_mode=flat,
        zone_info=_ZONE_INFO,
        router_ip="192.168.1.1",
        lan_bridge="br-lan",
    )


def _settings(
    *, zones: list[str], doq_port: int = 853, doh_zones=None
) -> DNSProtocolSettings:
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
        doq_server_zones=zones,
        doh_server_zones=doh_zones or [],
        doq_server_port=doq_port,
    )


def _gen(settings, plan=None, *, supported=True):
    with (
        patch(
            "api.network.dns_filter.dns_protocol_manager.unbound_supports_doq_server",
            return_value=supported,
        ),
        patch(
            "api.network.dns_filter.dns_protocol_manager._get_system_value",
            side_effect=lambda key, default="", typ=str: (
                "gadnet.local" if key == "GADNET_HOSTNAME" else default
            ),
        ),
    ):
        return DNSProtocolManager().generate_doq_server_config(settings, plan=plan)


def test_doq_no_zone_returns_stub():
    config = _gen(_settings(zones=[]))
    assert config == "# DoQ Server disabled\n"
    assert "quic-port" not in config


def test_doq_without_resolver_capability_emits_stub():
    config = _gen(_settings(zones=["trusted"]), _plan(["trusted"]), supported=False)
    assert config.startswith("# DoQ Server disabled")
    assert "quic-port" not in config
    assert "interface:" not in config


def test_doq_emits_quic_directives_for_enabled_zones_only():
    config = _gen(_settings(zones=["trusted"]), _plan(["trusted"]))
    assert "quic-port: 853" in config
    assert "quic-size: 8m" in config
    assert "interface: 192.168.20.1@853" in config
    assert "interface: 192.168.30.1@853" not in config
    assert "access-control: 192.168.20.0/24 allow" in config
    assert "192.168.30.0/24" not in config
    assert "tls-service-key" in config
    assert "tls-service-pem" in config


def test_doq_flat_mode_binds_router_ip():
    config = _gen(_settings(zones=["iot"]), _plan(["iot"], flat=True))
    assert "interface: 192.168.1.1@853" in config
    assert "access-control: 192.168.1.101/32 allow" in config
    assert "interface: 192.168.30.1@" not in config


def test_doq_custom_port_propagates():
    config = _gen(_settings(zones=["trusted"], doq_port=8853), _plan(["trusted"]))
    assert "quic-port: 8853" in config
    assert "interface: 192.168.20.1@8853" in config


def test_doq_carries_ddr_only_when_doh_is_off_everywhere():
    all_zones = list(ENCRYPTED_DNS_ZONE_IDS)
    info = {
        z: ZoneNetInfo(z, f"10.0.{i}.1", f"10.0.{i}.0/24", f"br-{z}")
        for i, z in enumerate(all_zones)
    }
    plan = resolve_listener_plan(
        all_zones,
        flat_mode=False,
        zone_info=info,
        router_ip="10.9.9.1",
        lan_bridge="br-lan",
    )
    with patch(
        "api.network.dns_filter.dns_protocol_manager.unbound_supports_doq_server",
        return_value=True,
    ):
        config = _gen(_settings(zones=all_zones), plan)
        assert 'SVCB 2 gadnet.local. alpn=doq port=853"' in config
        with_doh = _gen(_settings(zones=all_zones, doh_zones=["trusted"]), plan)
    assert "_dns.resolver.arpa." not in with_doh


def test_capability_marker_parsing(tmp_path):
    from api.network.dns_filter import encrypted_dns_zones as ez

    caps = tmp_path / "unbound-caps"
    probe = patch.object(ez, "_probe_unbound_doq_server", return_value=False)
    with (
        patch.object(ez, "_get_system_value", return_value=str(caps)),
        probe as probed,
        patch.object(ez, "_RUNTIME_DOQ_PROBE", None),
    ):
        caps.write_text(
            "UNBOUND_SUPPORTS_DOQ_UPSTREAM=0\nUNBOUND_SUPPORTS_DOQ_SERVER=0\n"
        )
        assert unbound_supports_doq_server() is False
        caps.write_text("# marker\nUNBOUND_SUPPORTS_DOQ_SERVER=1\n")
        assert unbound_supports_doq_server() is True
        probed.assert_not_called()


def test_absent_marker_line_probes_binary_once_and_caches(tmp_path):
    from api.network.dns_filter import encrypted_dns_zones as ez

    caps = tmp_path / "unbound-caps"
    caps.write_text("UNBOUND_SUPPORTS_DOQ_UPSTREAM=0\n")
    with (
        patch.object(ez, "_get_system_value", return_value=str(caps)),
        patch.object(ez, "_probe_unbound_doq_server", return_value=True) as probed,
        patch.object(ez, "_RUNTIME_DOQ_PROBE", None),
    ):
        assert unbound_supports_doq_server() is True
        assert unbound_supports_doq_server() is True
        probed.assert_called_once()
    missing = tmp_path / "absent"
    with (
        patch.object(ez, "_get_system_value", return_value=str(missing)),
        patch.object(ez, "_probe_unbound_doq_server", return_value=False) as probed,
        patch.object(ez, "_RUNTIME_DOQ_PROBE", None),
    ):
        assert unbound_supports_doq_server() is False
        probed.assert_called_once()


def test_runtime_probe_reads_ngtcp2_from_unbound_v():
    import subprocess

    from api.network.dns_filter import encrypted_dns_zones as ez

    quic = subprocess.CompletedProcess(
        [],
        0,
        stdout="Configure line: --with-libngtcp2=/usr\nLinked libs: libngtcp2 1.9",
        stderr="",
    )
    stock = subprocess.CompletedProcess(
        [], 0, stdout="Configure line: --with-ssl\nLinked libs: libevent", stderr=""
    )
    with patch.object(ez.subprocess, "run", return_value=quic):
        assert ez._probe_unbound_doq_server() is True
    with patch.object(ez.subprocess, "run", return_value=stock):
        assert ez._probe_unbound_doq_server() is False
    with patch.object(ez.subprocess, "run", side_effect=FileNotFoundError()):
        assert ez._probe_unbound_doq_server() is False


@pytest.mark.parametrize("zones", [["lan"], ["TRUSTED", "nope"], ["isolation"]])
def test_unknown_zone_rejected(zones):
    from pydantic import ValidationError

    from api.network.dns_filter.dns_protocol_models import DNSProtocolSettingsUpdate

    with pytest.raises(ValidationError):
        DNSProtocolSettingsUpdate(doq_server_zones=zones)
