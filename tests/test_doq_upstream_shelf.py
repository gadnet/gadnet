from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from api.core.exceptions import ValidationError
from api.network.dns_filter.dns_protocol_manager import (
    DNSProtocolManager,
    _unbound_supports_doq_upstream,
)
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    UpstreamProtocol,
    UpstreamResolver,
)


def _settings(protocol: UpstreamProtocol) -> DNSProtocolSettings:
    return DNSProtocolSettings(
        upstream_protocol=protocol,
        upstream_resolvers=[
            UpstreamResolver(
                name="cloudflare",
                address="1.1.1.1",
                port=853,
                tls_hostname="cloudflare-dns.com",
                protocol=protocol,
                enabled=True,
            )
        ],
    )


def test_capability_helper_false_when_marker_missing(tmp_path: Path) -> None:
    missing = tmp_path / "no-such-file"
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        return_value=str(missing),
    ):
        assert _unbound_supports_doq_upstream() is False


def test_capability_helper_false_when_marker_says_zero(tmp_path: Path) -> None:
    marker = tmp_path / "unbound-caps"
    marker.write_text(
        "# build-time marker\nUNBOUND_SUPPORTS_DOQ_UPSTREAM=0\n",
        encoding="utf-8",
    )
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        return_value=str(marker),
    ):
        assert _unbound_supports_doq_upstream() is False


def test_capability_helper_true_when_marker_says_one(tmp_path: Path) -> None:
    marker = tmp_path / "unbound-caps"
    marker.write_text(
        "# header\nUNBOUND_SUPPORTS_DOQ_UPSTREAM=1\nUNRELATED=foo\n",
        encoding="utf-8",
    )
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        return_value=str(marker),
    ):
        assert _unbound_supports_doq_upstream() is True


def test_doq_selection_without_capability_raises_validation_error() -> None:
    mgr = DNSProtocolManager()
    with patch(
        "api.network.dns_filter.dns_protocol_manager._unbound_supports_doq_upstream",
        return_value=False,
    ):
        with pytest.raises(ValidationError) as excinfo:
            mgr.generate_forward_zone_config(_settings(UpstreamProtocol.DOQ))
    msg = str(excinfo.value)
    assert "forward-quic-upstream" in msg
    assert "#1125" in msg or "unbound" in msg.lower()


def test_doq_selection_with_capability_emits_directive() -> None:
    mgr = DNSProtocolManager()
    with patch(
        "api.network.dns_filter.dns_protocol_manager._unbound_supports_doq_upstream",
        return_value=True,
    ):
        cfg = mgr.generate_forward_zone_config(_settings(UpstreamProtocol.DOQ))
    assert "forward-quic-upstream: yes" in cfg
    assert "forward-tls-upstream: no" in cfg
    assert "tls-cert-bundle:" in cfg
    assert "1.1.1.1@853#cloudflare-dns.com" in cfg


def test_dot_branch_unchanged_by_doq_addition() -> None:
    mgr = DNSProtocolManager()
    cfg = mgr.generate_forward_zone_config(_settings(UpstreamProtocol.DOT))
    assert "forward-quic-upstream" not in cfg
    assert "forward-tls-upstream: yes" in cfg
    assert "tls-cert-bundle:" in cfg


def test_plain_branch_unchanged_by_doq_addition() -> None:
    mgr = DNSProtocolManager()
    cfg = mgr.generate_forward_zone_config(_settings(UpstreamProtocol.PLAIN))
    assert "forward-quic-upstream" not in cfg
    assert "forward-tls-upstream: no" in cfg
    assert "tls-cert-bundle:" not in cfg
