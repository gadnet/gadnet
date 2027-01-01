from __future__ import annotations

import re
from pathlib import Path

from api.core.config import WPAgentConfig, resolve_wp_agent_relay_url
from api.infrastructure.notifications.alert_catalog import ALERTS_BY_ID

ROOT = Path(__file__).resolve().parents[3]
SYSTEM_CONF = ROOT / "config" / "system.conf"
KEYS_LIST = ROOT / "scripts" / "lib" / "system-conf-keys.list"


def _conf_keys() -> set[str]:
    keys: set[str] = set()
    for line in SYSTEM_CONF.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(?:export\s+)?([A-Z0-9_]+)=", line.strip())
        if m:
            keys.add(m.group(1))
    return keys


def _allowlist_keys() -> set[str]:
    return {
        ln.strip()
        for ln in KEYS_LIST.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    }


def test_wp_agent_keys_present_in_system_conf_and_allowlist() -> None:
    conf = _conf_keys()
    allow = _allowlist_keys()
    for field_name in WPAgentConfig.model_fields:
        assert field_name in conf, f"{field_name} missing in config/system.conf"
        assert field_name in allow, f"{field_name} missing in system-conf-keys.list"

    for alert_id in (
        "wp_agent_fim",
        "wp_agent_db",
        "wp_agent_release",
        "wp_agent_offline",
        "wp_agent_health",
        "wp_agent_proc",
    ):
        assert alert_id in ALERTS_BY_ID
        setting_key = ALERTS_BY_ID[alert_id].setting_key
        assert setting_key in conf, f"{setting_key} missing in config/system.conf"
        assert setting_key in allow, f"{setting_key} missing in system-conf-keys.list"


def test_allowed_zones_excludes_wan_isolation_and_admin(monkeypatch) -> None:
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: (
            "wan,isolation,admin,trusted,dmz,trusted"
            if k == "WP_AGENT_ALLOWED_ZONES"
            else d
        ),
    )
    cfg = WPAgentConfig()
    assert cfg.WP_AGENT_ALLOWED_ZONES == ["trusted", "dmz"]


def test_relay_url_inheritance_and_fail_closed(monkeypatch) -> None:
    values = {"WP_AGENT_RELAY_URL": "", "BROWSER_REMOTE_RELAY_URL": ""}
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: values.get(k, d)
    )
    assert resolve_wp_agent_relay_url() == ""

    values["BROWSER_REMOTE_RELAY_URL"] = "wss://inherited.example/remote/v1/"
    assert resolve_wp_agent_relay_url() == "wss://inherited.example/remote/v1"

    values["WP_AGENT_RELAY_URL"] = "wss://explicit.example/remote/v1/"
    assert resolve_wp_agent_relay_url() == "wss://explicit.example/remote/v1"
