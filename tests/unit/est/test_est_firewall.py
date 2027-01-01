from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.est import firewall as mod


@pytest.mark.asyncio
async def test_sync_est_firewall_nftables_vlan_and_flat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    applied_scripts: list[str] = []

    async def fake_apply(script) -> None:
        applied_scripts.append(script.render())

    monkeypatch.setattr(mod.nft, "apply", fake_apply)
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )

    zones = {
        "admin": SimpleNamespace(
            bridge_name="br-admin",
            flat_mode_ip_start="192.168.1.10",
            flat_mode_ip_end="192.168.1.50",
        ),
        "trusted": SimpleNamespace(
            bridge_name="br-trusted",
            flat_mode_ip_start="192.168.1.51",
            flat_mode_ip_end="192.168.1.150",
        ),
        "wan": SimpleNamespace(bridge_name="eth0", subnet="203.0.113.0/24"),
    }

    ok, detail = await mod.sync_est_firewall_rules(
        enabled=True,
        est_port=8447,
        allowed_zones=["admin", "wan"],
        zones_map=zones,
        is_flat=False,
    )
    assert ok and detail == "nftables:1"
    assert "br-admin" in applied_scripts[-1]
    assert "eth0" not in applied_scripts[-1]
    assert "8447" in applied_scripts[-1]
    assert "counter accept" in applied_scripts[-1]

    ok2, detail2 = await mod.sync_est_firewall_rules(
        enabled=True,
        est_port=8447,
        allowed_zones=["admin", "trusted"],
        zones_map=zones,
        is_flat=True,
    )
    assert ok2 and detail2 == "nftables:2"
    assert "192.168.1.10-192.168.1.50" in applied_scripts[-1]
    assert "192.168.1.51-192.168.1.150" in applied_scripts[-1]

    ok3, detail3 = await mod.sync_est_firewall_rules(
        enabled=False,
        est_port=8447,
        allowed_zones=["admin"],
        zones_map=zones,
        is_flat=False,
    )
    assert ok3 and detail3 == "nftables:0"
    assert "flush chain inet gadnet GADNET_EST_LISTEN" in applied_scripts[-1]


def test_est_dns_resolution_reserved_hostnames_and_tls_san_consistency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pathlib import Path

    from api.admin.routes.est import _est_urls
    from api.certificates.manager import router_server_san_domains
    from api.core import config as cfg_mod
    from api.est.listener import _is_allowed_est_host
    from api.network.dns_filter.local_records_models import router_reserved_hostnames

    dhcp_dns = Path("router/system/first-boot/lib/network/dhcp-dns.sh").read_text(
        encoding="utf-8"
    )
    setup_dnsmasq = Path(
        "router/system/first-boot/config/dnsmasq-gadnet-setup.conf.template"
    ).read_text(encoding="utf-8")
    assert "host-record=pki.${GADNET_HOSTNAME}" in dhcp_dns
    assert "host-record=pki.${BASE_NAME}" in dhcp_dns
    assert 'domain-insecure: "${GADNET_HOSTNAME}"' in dhcp_dns
    assert 'private-domain: "${GADNET_HOSTNAME}"' in dhcp_dns
    assert "host-record=pki.${GADNET_HOSTNAME}" in setup_dnsmasq

    unbound_tpl = Path("router/system/config-templates/unbound.conf").read_text(
        encoding="utf-8"
    )
    assert "forward-addr: 127.0.0.1@53" in unbound_tpl

    hostname = cfg_mod.router_hostname().lower()
    default_pki = f"pki.{hostname}"
    assert default_pki in router_reserved_hostnames()
    assert default_pki in [s.lower() for s in router_server_san_domains()]

    monkeypatch.setenv("ZT_PKI_FQDN", "est-custom.gadnet.lan")
    host, base_url, pq_url = _est_urls(8447)
    assert host == "est-custom.gadnet.lan"
    assert base_url == "https://est-custom.gadnet.lan:8447/.well-known/est"
    assert pq_url == "https://est-custom.gadnet.lan:8447/.well-known/est/pq"
    assert "est-custom.gadnet.lan" in router_reserved_hostnames()
    assert _is_allowed_est_host("est-custom.gadnet.lan:8447") is True
