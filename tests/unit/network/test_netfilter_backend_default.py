from __future__ import annotations

import re
from pathlib import Path

from api.core import config as cfg
from api.network.netfilter import backend

SYSTEM_CONF = Path(__file__).resolve().parents[3] / "config" / "system.conf"


def _conf_value(key: str) -> str:
    m = re.search(
        rf'^export {key}="([^"]*)"$',
        SYSTEM_CONF.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert m, key
    return m.group(1)


def test_shipped_default_is_nftables() -> None:
    assert _conf_value("FIREWALL_BACKEND") == "nftables"
    marker = _conf_value("FIREWALL_BACKEND_MARKER_PATH")
    assert marker.startswith("/run/") and not marker.startswith("/run/gadnet/")


def test_missing_key_means_nftables(monkeypatch) -> None:
    monkeypatch.delitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", raising=False)
    assert backend.configured_backend() == "nftables"


def test_iptables_marker_and_config_still_return_nftables(
    monkeypatch, tmp_path
) -> None:
    marker = tmp_path / "backend"
    marker.write_text("iptables\n", encoding="ascii")
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "iptables")
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND_MARKER_PATH", str(marker))
    assert backend.firewall_backend() == "nftables"
    assert backend.is_nftables() is True


def test_dev_host_uses_nftables(monkeypatch, tmp_path) -> None:
    monkeypatch.setitem(
        cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND_MARKER_PATH", str(tmp_path / "absent")
    )
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    assert backend.firewall_backend() == "nftables"
