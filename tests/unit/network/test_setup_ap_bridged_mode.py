from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP_AP_CONTROL = REPO_ROOT / "router" / "scripts" / "network" / "setup-ap-control.sh"
UNIFIED_TEMPLATE = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "config"
    / "dnsmasq-gadnet-setup.conf.template"
)


def _make_manager(mode: str):
    from api.network.wireless.setup_ap import SetupAPManager

    lookup = {
        "bridged": {
            "SETUP_AP_MODE": "bridged",
            "ROUTER_IP": "192.168.1.1",
            "ROUTER_SUBNET": "192.168.1.0/24",
            "BRIDGE_LAN": "br-lan",
        },
        "isolated": {
            "SETUP_AP_MODE": "isolated",
            "SETUP_AP_IP": "192.168.100.1",
            "SETUP_AP_SUBNET": "192.168.100.0/24",
            "BRIDGE_LAN": "br-lan",
        },
    }[mode]
    with patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: lookup.get(key, default),
    ):
        m = SetupAPManager()
    m._skip_system_ops = True
    m.setup_interface = "wlan0"
    return m


@pytest_asyncio.fixture
async def manager_bridged():
    return _make_manager("bridged")


@pytest_asyncio.fixture
async def manager_isolated():
    return _make_manager("isolated")


async def _capture_hostapd_content(manager) -> str:
    captured: dict[str, object] = {}

    async def fake_priv_write(path, data, *, mode=None, owner=None, timeout=None):
        captured["path"] = str(path)
        captured["content"] = data if isinstance(data, bytes) else data.encode()
        captured["mode"] = mode

    with patch(
        "api.network.wireless.setup_ap.priv_write_async",
        new=AsyncMock(side_effect=fake_priv_write),
    ):
        await manager._create_hostapd_config("TestSSID", "TestPass12345")

    assert captured["path"] == str(manager.hostapd_config_path)
    assert captured["mode"] == "600", "hostapd.conf carries the WPA passphrase"
    return captured["content"].decode()


@pytest.mark.asyncio
async def test_hostapd_bridged_mode_emits_bridge_line(manager_bridged):
    content = await _capture_hostapd_content(manager_bridged)
    assert "interface=wlan0" in content
    assert "bridge=br-lan" in content, (
        "bridged mode hostapd config missing `bridge=br-lan` — WiFi clients "
        "will not be attached to br-lan and will not see 192.168.1.1 as gateway"
    )


@pytest.mark.asyncio
async def test_hostapd_isolated_mode_omits_bridge_line(manager_isolated):
    content = await _capture_hostapd_content(manager_isolated)
    assert "interface=wlan0" in content
    assert "bridge=" not in content, (
        "isolated mode hostapd must not emit a bridge= directive — wlan0 "
        "needs its own IP for a separate /24"
    )


def test_setup_ip_bridged_is_router_ip():
    from api.network.wireless.setup_ap import SetupAPManager

    with patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: {
            "SETUP_AP_MODE": "bridged",
            "ROUTER_IP": "192.168.1.1",
            "ROUTER_SUBNET": "192.168.1.0/24",
        }.get(key, default),
    ):
        m = SetupAPManager()
    assert m.setup_ap_mode == "bridged"
    assert m.setup_ip == "192.168.1.1"
    assert m.setup_network == "192.168.1.0/24"


def test_setup_ip_isolated_uses_setup_ap_subnet():
    from api.network.wireless.setup_ap import SetupAPManager

    with patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: {
            "SETUP_AP_MODE": "isolated",
            "SETUP_AP_IP": "192.168.100.1",
            "SETUP_AP_SUBNET": "192.168.100.0/24",
        }.get(key, default),
    ):
        m = SetupAPManager()
    assert m.setup_ap_mode == "isolated"
    assert m.setup_ip == "192.168.100.1"
    assert m.setup_network == "192.168.100.0/24"


def test_is_client_on_setup_ap_bridged_returns_false_for_lan_client():
    m = _make_manager("bridged")
    assert m.is_client_on_setup_ap("192.168.1.76") is False
    assert m.is_client_on_setup_ap("192.168.1.1") is False
    assert m.is_client_on_setup_ap(None) is False
    assert m.is_client_on_setup_ap("unknown") is False
    assert m.is_client_on_setup_ap("127.0.0.1") is False


def test_is_client_on_setup_ap_isolated_uses_subnet_membership():
    m = _make_manager("isolated")
    assert m.is_client_on_setup_ap("192.168.100.42") is True
    assert m.is_client_on_setup_ap("192.168.100.1") is True
    assert m.is_client_on_setup_ap("192.168.1.76") is False


def _bridged_branch_code(text: str) -> str:
    fn = re.search(
        r"^configure_interface\(\)\s*\{\n(.*?)^\}", text, re.DOTALL | re.MULTILINE
    )
    assert fn, "setup-ap-control.sh has no configure_interface() function"
    m = re.search(
        r'if\s+\[\s*"\$SETUP_AP_MODE"\s*=\s*"bridged"\s*\]\s*;\s*then\n(.*?)\n\s*else\b',
        fn.group(1),
        re.DOTALL,
    )
    assert m, "configure_interface has no bridged branch"
    code_lines = [
        ln for ln in m.group(1).splitlines() if not ln.strip().startswith("#")
    ]
    return "\n".join(code_lines)


def test_setup_ap_control_bridged_defers_enslave_to_hostapd():
    text = SETUP_AP_CONTROL.read_text(encoding="utf-8")
    bridged = _bridged_branch_code(text)

    assert not re.search(
        r"ip\s+link\s+set\b.*\bmaster\b", bridged
    ), "bridged branch must not enslave wlan0 manually (EOPNOTSUPP in managed mode)"
    assert "interface_add_ip" not in bridged, "bridged mode puts no IP on wlan0"
    assert "interface_up" not in bridged, "wlan0 must stay DOWN for hostapd"
    assert re.search(
        r"hostapd will attach it to \$BRIDGE_LAN via bridge= directive", bridged
    ), "bridged branch must log that hostapd's bridge= directive does the enslave"

    assert (
        'interface_add_ip "$INTERFACE" "$SETUP_IP"' in text
    ), "isolated branch must still assign SETUP_IP via interface_add_ip"
    assert 'interface_up "$INTERFACE"' in text


def test_setup_ap_control_cleanup_detaches_wlan0():
    text = SETUP_AP_CONTROL.read_text(encoding="utf-8")
    assert 'ip link set "$INTERFACE" nomaster' in text, (
        "cleanup_interface must detach wlan0 from br-lan with "
        "`ip link set wlan0 nomaster` before bringing it down"
    )


def test_unified_template_is_single_subnet_br_lan_only():
    text = UNIFIED_TEMPLATE.read_text(encoding="utf-8")
    assert re.search(r"^interface=br-lan\s*$", text, re.MULTILINE)
    assert not re.search(
        r"^interface=wlan0\s*$", text, re.MULTILINE
    ), "unified bridged template must not declare interface=wlan0 — wlan0 is a bridge port"
    assert not re.search(
        r"listen-address=\$\{SETUP_AP_IP\}", text
    ), "bridged template must not listen on SETUP_AP_IP"
    ranges = re.findall(r"^dhcp-range=", text, re.MULTILINE)
    assert (
        len(ranges) == 1
    ), f"expected exactly one dhcp-range in bridged template, found {len(ranges)}"
    assert "${SETUP_LAN_DHCP_START}" in text
    assert "${SETUP_LAN_DHCP_END}" in text
