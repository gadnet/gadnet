from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network import gateway_detector as gd
from api.network import netifaces_compat as nc

GW_MAC = "aa:bb:cc:00:00:01"


@pytest.fixture
def det():
    return object.__new__(gd.GatewayDetector)


def _linux(monkeypatch):
    monkeypatch.setattr(gd.platform, "system", lambda: "Linux")


def _info(**kw):
    base = {
        "gateway_ip": "192.0.2.1",
        "gateway_mac": GW_MAC,
        "wan_interface": "eth0",
        "detected_at": datetime(2026, 1, 1, tzinfo=UTC),
        "detection_method": "ip_route",
    }
    base.update(kw)
    return gd.GatewayInfo(**base)


def test_singleton_returns_same_instance():
    assert gd.GatewayDetector() is gd.GatewayDetector()


def test_parse_default_route():
    out = "10.0.0.0/8 dev eth1\ndefault dev ppp0\ndefault via 192.0.2.1 dev eth0 metric 5\n"
    assert gd.GatewayDetector._parse_default_route(out) == ("192.0.2.1", "eth0")
    assert gd.GatewayDetector._parse_default_route("") == (None, None)


async def test_detect_default_gateway_linux_and_windows(det, monkeypatch):
    _linux(monkeypatch)
    cmd = AsyncMock(return_value=(0, "default via 192.0.2.1 dev eth0\n", ""))
    with patch.object(gd, "execute_validated_network_command", cmd):
        assert await det._detect_default_gateway() == ("192.0.2.1", "eth0")
    cmd.assert_awaited_once_with(["ip", "route", "show", "default"], ignore_errors=True)
    with patch.object(
        gd, "execute_validated_network_command", AsyncMock(side_effect=OSError())
    ):
        assert await det._detect_default_gateway() == (None, None)

    monkeypatch.setattr(gd.platform, "system", lambda: "Windows")
    with patch.object(nc, "default_gateway", return_value=("192.0.2.9", "Wi-Fi")):
        assert await det._detect_default_gateway() == ("192.0.2.9", "Wi-Fi")
    with patch.object(nc, "default_gateway", side_effect=RuntimeError("x")):
        assert det._detect_default_gateway_windows() == (None, None)
    with patch.object(nc, "default_gateway", return_value=None):
        assert det._detect_default_gateway_windows() == (None, None)


async def test_read_arp_mac(det):
    out = "192.0.2.1 dev eth0 lladdr AA:BB:CC:00:00:01 REACHABLE"
    with patch.object(
        gd, "execute_validated_network_command", AsyncMock(return_value=(0, out, ""))
    ):
        assert await det._read_arp_mac("192.0.2.1") == GW_MAC
    with patch.object(
        gd,
        "execute_validated_network_command",
        AsyncMock(return_value=(0, "192.0.2.1 dev eth0 FAILED", "")),
    ):
        assert await det._read_arp_mac("192.0.2.1") is None
    with patch.object(
        gd, "execute_validated_network_command", AsyncMock(side_effect=OSError())
    ):
        assert await det._read_arp_mac("192.0.2.1") is None


async def test_resolve_mac_pings_when_missing(det, monkeypatch):
    _linux(monkeypatch)
    read = AsyncMock(side_effect=[None, GW_MAC])
    proc = MagicMock()
    proc.communicate = AsyncMock(return_value=(b"", b""))
    spawn = AsyncMock(return_value=proc)
    with (
        patch.object(det, "_read_arp_mac", read),
        patch.object(gd.asyncio, "create_subprocess_exec", spawn),
        patch.object(gd.asyncio, "sleep", AsyncMock()),
    ):
        assert await det._resolve_mac_for_ip("192.0.2.1") == GW_MAC
    assert spawn.call_args.args[:6] == ("ping", "-c", "1", "-W", "1", "192.0.2.1")

    with (
        patch.object(det, "_read_arp_mac", AsyncMock(side_effect=[None, None])),
        patch.object(
            gd.asyncio, "create_subprocess_exec", AsyncMock(side_effect=OSError())
        ),
        patch.object(gd.asyncio, "sleep", AsyncMock()),
    ):
        assert await det._resolve_mac_for_ip("192.0.2.1") is None
    with patch.object(det, "_read_arp_mac", AsyncMock(return_value=GW_MAC)):
        assert await det._resolve_mac_for_ip("192.0.2.1") == GW_MAC


async def test_resolve_mac_windows(det, monkeypatch):
    monkeypatch.setattr(gd.platform, "system", lambda: "Windows")
    proc = MagicMock()
    proc.communicate = AsyncMock(
        return_value=(b"  192.0.2.1   AA-BB-CC-00-00-01   dynamic", b"")
    )
    with patch.object(
        gd.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    ):
        assert await det._resolve_mac_for_ip("192.0.2.1") == GW_MAC
    proc.communicate = AsyncMock(return_value=(b"No ARP Entries Found.", b""))
    with patch.object(
        gd.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    ):
        assert await det._resolve_mac_windows("192.0.2.1") is None
    with patch.object(
        gd.asyncio, "create_subprocess_exec", AsyncMock(side_effect=OSError())
    ):
        assert await det._resolve_mac_windows("192.0.2.1") is None


async def test_detect_local_interface_info(det):
    addrs = {
        nc.AF_INET: [{"addr": "192.168.1.1"}],
        nc.AF_LINK: [{"addr": "DC:A6:32:00:00:01"}],
    }
    with patch.object(nc, "ifaddresses", return_value=addrs):
        assert await det._detect_local_interface_info("br-lan") == (
            "192.168.1.1",
            "dc:a6:32:00:00:01",
        )
    with patch.object(nc, "ifaddresses", return_value={}):
        assert await det._detect_local_interface_info("x") == (None, None)
    with patch.object(nc, "ifaddresses", side_effect=ValueError("no iface")):
        assert await det._detect_local_interface_info("x") == (None, None)


async def test_detect_lan_bridge_interface(det, monkeypatch):
    _linux(monkeypatch)
    out = "1: lo: <LOOPBACK>\n4: br-lan: <BROADCAST,MULTICAST,UP>\n"
    with patch.object(
        gd, "execute_validated_network_command", AsyncMock(return_value=(0, out, ""))
    ):
        assert await det._detect_lan_bridge_interface() == "br-lan"
    cfg = SimpleNamespace(network=SimpleNamespace(ROUTER_INTERFACE="eth1"))
    with (
        patch.object(
            gd, "execute_validated_network_command", AsyncMock(side_effect=OSError())
        ),
        patch("api.core.config.get_config", return_value=cfg),
    ):
        assert await det._detect_lan_bridge_interface() == "eth1"
    monkeypatch.setattr(gd.platform, "system", lambda: "Windows")
    with patch("api.core.config.get_config", side_effect=RuntimeError("x")):
        assert await det._detect_lan_bridge_interface() is None


async def test_detect_gateway_full_and_cached(det, fake_db):
    with (
        patch.object(
            det,
            "_detect_default_gateway",
            AsyncMock(return_value=("192.0.2.1", "eth0")),
        ),
        patch.object(det, "_resolve_mac_for_ip", AsyncMock(return_value=GW_MAC)),
        patch.object(
            det,
            "_detect_local_interface_info",
            AsyncMock(
                side_effect=[
                    ("203.0.113.5", None),
                    ("192.168.1.1", "dc:a6:32:00:00:01"),
                    ("203.0.113.5", None),
                    ("192.168.1.1", "dc:a6:32:00:00:01"),
                ]
            ),
        ),
        patch.object(
            det, "_detect_lan_bridge_interface", AsyncMock(return_value="br-lan")
        ),
    ):
        info = await det.detect_gateway()
        again = await det.detect_gateway()
    assert info.gateway_ip == "192.0.2.1"
    assert info.gadnet_lan_mac == "dc:a6:32:00:00:01"
    assert again.detection_method == "ip_route"
    cached = fake_db.store[gd._REDIS_KEY]
    assert cached["gateway_mac"] == GW_MAC
    assert fake_db.ttls[gd._REDIS_KEY] == gd._CACHE_TTL

    fresh = object.__new__(gd.GatewayDetector)
    hit = await fresh.get_cached_gateway()
    assert hit.gateway_ip == "192.0.2.1"
    assert fresh._last_info == hit


async def test_detect_gateway_error_returns_last(det):
    det._last_info = _info()
    with patch.object(
        det, "_detect_default_gateway", AsyncMock(side_effect=RuntimeError("x"))
    ):
        assert await det.detect_gateway() is det._last_info


async def test_netifaces_fallback(det, fake_db):
    with (
        patch.object(
            det, "_detect_default_gateway", AsyncMock(return_value=(None, None))
        ),
        patch.object(nc, "default_gateway", return_value=("192.0.2.1", "eth0")),
        patch.object(det, "_resolve_mac_for_ip", AsyncMock(return_value=None)),
        patch.object(
            det, "_detect_local_interface_info", AsyncMock(return_value=(None, None))
        ),
        patch.object(det, "_detect_lan_bridge_interface", AsyncMock(return_value=None)),
    ):
        info = await det.detect_gateway()
    assert info.detection_method == "netifaces"
    assert fake_db.store[gd._REDIS_KEY]["wan_interface"] == "eth0"

    with patch.object(nc, "default_gateway", return_value=None):
        assert await det._try_netifaces_fallback() is None
    with patch.object(nc, "default_gateway", side_effect=RuntimeError("x")):
        assert await det._try_netifaces_fallback() is None


async def test_cache_info_failure_is_swallowed(det, fake_db):
    fake_db.fail.add("set")
    await det._cache_info(_info())
    assert gd._REDIS_KEY not in fake_db.store


async def test_cached_gateway_lookup_can_skip_detection(det, fake_db):
    with patch.object(det, "detect_gateway", AsyncMock()) as detect:
        assert await det.get_cached_gateway(detect_on_miss=False) is None
    detect.assert_not_awaited()


async def test_get_cached_gateway_db_error_detects(det, fake_db):
    fake_db.fail.add("get")
    with patch.object(det, "detect_gateway", AsyncMock(return_value=None)) as detect:
        assert await det.get_cached_gateway() is None
    detect.assert_awaited_once()


async def test_refresh_if_changed(det, fake_db):
    det._last_info = None
    with patch.object(det, "detect_gateway", AsyncMock(return_value=_info())):
        assert await det.refresh_if_changed() is False

    fake_db.store["network_topology"] = {"x": 1}
    fake_db.store["network_map:a"] = 1
    det._last_info = _info()
    changed = _info(gateway_ip="192.0.2.2", gateway_mac="aa:bb:cc:00:00:02")
    with patch.object(det, "detect_gateway", AsyncMock(return_value=changed)):
        assert await det.refresh_if_changed() is True
    assert "network_topology" not in fake_db.store
    assert "network_map:a" not in fake_db.store

    det._last_info = _info()
    with patch.object(det, "detect_gateway", AsyncMock(return_value=_info())):
        assert await det.refresh_if_changed() is False

    det._last_info = _info()
    fake_db.fail.add("delete")
    with patch.object(
        det, "detect_gateway", AsyncMock(return_value=_info(gateway_ip="192.0.2.3"))
    ):
        assert await det.refresh_if_changed() is True


async def test_get_gadnet_mac():
    single = gd.gateway_detector
    with patch.object(
        single,
        "get_cached_gateway",
        AsyncMock(return_value=_info(gadnet_lan_mac="dc:a6:32:00:00:09")),
    ):
        assert await gd.get_gadnet_mac() == "dc:a6:32:00:00:09"
    with patch.object(single, "get_cached_gateway", AsyncMock(return_value=None)):
        assert await gd.get_gadnet_mac() == "00:00:00:00:00:01"
