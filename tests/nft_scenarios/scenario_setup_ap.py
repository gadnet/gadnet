from __future__ import annotations

import contextlib
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

_SYSCONF = {
    "bridged": {
        "SETUP_AP_MODE": "bridged",
        "ROUTER_IP": "192.168.1.1",
        "ROUTER_SUBNET": "192.168.1.0/24",
        "BRIDGE_LAN": "br-lan",
        "WAN_IFACE": "eth0",
        "CERT_PROBE_PORT": "8444",
        "FIREWALL_BACKEND": "nftables",
    },
    "isolated": {
        "SETUP_AP_MODE": "isolated",
        "SETUP_AP_IP": "192.168.100.1",
        "SETUP_AP_SUBNET": "192.168.100.0/24",
        "ROUTER_IP": "192.168.1.1",
        "BRIDGE_LAN": "br-lan",
        "WAN_IFACE": "eth0",
        "CERT_PROBE_PORT": "8444",
        "FIREWALL_BACKEND": "nftables",
    },
}


@contextlib.contextmanager
def _sysconf(mode: str) -> Iterator[None]:
    lookup = _SYSCONF[mode]
    with patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: lookup.get(key, default),
    ):
        yield


def _manager(mode: str):
    from api.network.wireless.setup_ap import SetupAPManager

    with _sysconf(mode):
        m = SetupAPManager()
    m._skip_system_ops = True
    m.setup_interface = "wlan0"
    return m


@contextlib.contextmanager
def _device_host() -> Iterator[None]:
    with patch("api.network.captive_portal.setup_https_grant.IS_WINDOWS", False):
        yield


async def bridged_install() -> None:
    m = _manager("bridged")
    with _sysconf("bridged"):
        await m._install_setup_portal_firewall()


async def isolated_install() -> None:
    m = _manager("isolated")
    with _sysconf("isolated"):
        await m._install_setup_portal_firewall()


async def isolated_install_wired_port() -> None:
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        lan_file = Path(tmp) / "setup-ap-lan-iface"
        lan_file.write_text("eth0\n", encoding="utf-8")
        lookup = dict(_SYSCONF["isolated"], SETUP_AP_LAN_IFACE_FILE=str(lan_file))
        m = _manager("isolated")
        with patch(
            "api.network.wireless.setup_ap._get_system_value",
            side_effect=lambda key, default=None: lookup.get(key, default),
        ):
            await m._install_setup_portal_firewall()


async def pin_grant_after_install() -> None:
    from api.network.captive_portal.setup_https_grant import grant_setup_https

    m = _manager("bridged")
    with _sysconf("bridged"), _device_host():
        await m._install_setup_portal_firewall()
        await grant_setup_https("192.168.1.50")


async def post_registration_isolated() -> None:
    m = _manager("isolated")
    m._skip_system_ops = False
    with (
        _sysconf("isolated"),
        patch.object(m, "_detect_wan_interface", new=AsyncMock(return_value="eth0")),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            new=AsyncMock(),
        ),
    ):
        await m._install_setup_portal_firewall()
        assert await m.enable_post_registration_internet()


async def finalize_sweep() -> None:
    m = _manager("isolated")
    with _sysconf("isolated"):
        await m._install_setup_portal_firewall()
        await m._nft_finalize_sweep()


async def teardown() -> None:
    m = _manager("isolated")
    m._wan_iface_post_reg = "eth0"
    with _sysconf("isolated"), _device_host():
        await m._install_setup_portal_firewall()
        await m._remove_setup_iface_rules()
        await m.revoke_post_registration_internet()
        await m._nft_stop_setup_ap_firewall()


async def xbridge_grant() -> None:
    from api.auth.services.zone_assigner import ZoneAssigner

    za = ZoneAssigner()
    await za._install_ipv6_cross_bridge_rule("fd00:1:2:3::1234")
    await za._install_ipv6_cross_bridge_rule("fd00:1:2:3::1234")
    await za._install_ipv6_cross_bridge_rule("2001:db8::77")


async def ipv6_zone_block() -> None:
    from api.auth.services.ip_reconciler import IPReconciler

    r = IPReconciler()
    assert await r._apply_ipv6_zone_block_nft(
        [
            ("aa:bb:cc:dd:ee:01", "fd00:5::10", "trusted"),
            ("aa:bb:cc:dd:ee:02", "fd00:9::20", "iot"),
            ("aa:bb:cc:dd:ee:02", "fd00:9::20", "iot"),
            ("aa:bb:cc:dd:ee:03", "not-an-address", "guest"),
        ]
    )
    assert await r._apply_ipv6_zone_block_nft([])


SCENARIOS = [
    ("bridged_install", bridged_install),
    ("isolated_install", isolated_install),
    ("isolated_install_wired_port", isolated_install_wired_port),
    ("pin_grant_after_install", pin_grant_after_install),
    ("post_registration_isolated", post_registration_isolated),
    ("finalize_sweep", finalize_sweep),
    ("teardown", teardown),
    ("xbridge_grant", xbridge_grant),
    ("ipv6_zone_block", ipv6_zone_block),
]
