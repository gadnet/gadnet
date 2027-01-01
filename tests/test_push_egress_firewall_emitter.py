from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.core.config import NetworkConfig
from api.network.dns_filter.manager import _push_service_whitelist_domains

def test_push_service_domains_list_dedups_and_lowercases():
    fake = SimpleNamespace(
        PUSH_SERVICE_DOMAINS="MTALK.google.com, fcm.googleapis.com ,, fcm.googleapis.com"
    )
    got = NetworkConfig.push_service_domains_list.fget(fake)
    assert got == ["mtalk.google.com", "fcm.googleapis.com"]


def test_shipped_domains_cover_every_supported_browser_push_service():
    from pathlib import Path

    conf = Path("config/system.conf")
    if not conf.exists():
        pytest.skip("config/system.conf not found")

    line = next(
        ln
        for ln in conf.read_text(encoding="utf-8").splitlines()
        if ln.startswith("export PUSH_SERVICE_DOMAINS=")
    )
    domains = NetworkConfig.push_service_domains_list.fget(
        SimpleNamespace(PUSH_SERVICE_DOMAINS=line.split("=", 1)[1].strip().strip('"'))
    )

    joined = " ".join(domains)
    assert "fcm.googleapis.com" in domains, "Chrome/Chromium (FCM) missing"
    assert "notify.windows.com" in domains, "Edge (WNS) missing"
    assert "push.services.mozilla.com" in domains, "Firefox (autopush) missing"
    assert "push.apple.com" in domains, "Safari (APNs) missing"
    assert "*" not in joined


def test_push_egress_fcm_ports_list_strips_blanks():
    fake = SimpleNamespace(PUSH_EGRESS_FCM_PORTS="5228, 5229 ,,5230, ")
    assert NetworkConfig.push_egress_fcm_ports_list.fget(fake) == [
        "5228",
        "5229",
        "5230",
    ]


def test_whitelist_helper_returns_normalized_when_enabled(monkeypatch):
    fake_network = SimpleNamespace(
        PUSH_EGRESS_ALLOWLIST_ENABLED=True,
        push_service_domains_list=["MTALK.google.com", "fcm.googleapis.com"],
    )
    monkeypatch.setattr(
        "api.core.config.get_config",
        lambda: SimpleNamespace(network=fake_network),
    )
    got = _push_service_whitelist_domains()
    assert got == {"mtalk.google.com", "fcm.googleapis.com"}


def test_whitelist_helper_empty_when_disabled(monkeypatch):
    fake_network = SimpleNamespace(
        PUSH_EGRESS_ALLOWLIST_ENABLED=False,
        push_service_domains_list=["mtalk.google.com"],
    )
    monkeypatch.setattr(
        "api.core.config.get_config",
        lambda: SimpleNamespace(network=fake_network),
    )
    assert _push_service_whitelist_domains() == set()
