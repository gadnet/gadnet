from __future__ import annotations

import struct
from unittest.mock import AsyncMock, patch

import pytest

from api.devices import manager as manager_mod
from api.devices.manager import DeviceManager, _bridge_port_for_mac

MAC = "AA:BB:CC:DD:EE:01"
IP = "192.0.2.10"


def _fdb_entry(mac: str, port: int, is_local: int = 0) -> bytes:
    raw_mac = bytes.fromhex(mac.replace(":", ""))
    return raw_mac + struct.pack("<BBIBBH", port & 0xFF, is_local, 0, port >> 8, 0, 0)


@pytest.fixture
def fake_bridge(tmp_path, monkeypatch):
    br = tmp_path / "br-lan"
    for name, num in (("eth0", "0x1"), ("wlan0", "0x2")):
        (br / "brif" / name).mkdir(parents=True)
        (br / "brif" / name / "port_no").write_text(num + "\n")
    monkeypatch.setattr(manager_mod, "_SYS_CLASS_NET", tmp_path)
    return br


def test_port_lookup_names_the_radio(fake_bridge) -> None:
    (fake_bridge / "brforward").write_bytes(
        _fdb_entry("11:22:33:44:55:66", 1) + _fdb_entry(MAC, 2)
    )
    assert _bridge_port_for_mac("br-lan", MAC) == "wlan0"
    assert _bridge_port_for_mac("br-lan", "11:22:33:44:55:66") == "eth0"


def test_aged_out_or_local_entry_gives_no_port(fake_bridge) -> None:
    (fake_bridge / "brforward").write_bytes(_fdb_entry(MAC, 2, is_local=1))
    assert _bridge_port_for_mac("br-lan", MAC) is None
    assert _bridge_port_for_mac("br-lan", "00:00:00:00:00:09") is None
    assert _bridge_port_for_mac("missing-br", MAC) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("port", "expected"),
    [
        ("wlan0", ("wifi", "wlan0")),
        ("eth0", ("ethernet", "eth0")),
        (None, ("unknown", None)),
    ],
)
async def test_bridge_never_means_ethernet(port, expected) -> None:
    mgr = DeviceManager()
    with (
        patch.object(mgr, "_get_arp_interface", AsyncMock(return_value="br-lan")),
        patch.object(manager_mod, "_bridge_port_for_mac", return_value=port),
    ):
        assert (
            await mgr._detect_connection_type(MAC, IP, wifi_clients=set()) == expected
        )


@pytest.mark.asyncio
async def test_neigh_match_is_by_whole_token() -> None:
    out = (
        "192.0.2.100 dev eth0 lladdr 11:22:33:44:55:66 STALE\n"
        f"{IP} dev wlan0 lladdr {MAC.lower()} REACHABLE\n"
    )
    with patch.object(
        manager_mod,
        "execute_validated_device_command",
        AsyncMock(return_value=(0, out, "")),
    ):
        iface = await DeviceManager()._get_arp_interface("00:00:00:00:00:09", IP)
    assert iface == "wlan0"
