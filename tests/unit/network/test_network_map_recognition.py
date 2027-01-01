from __future__ import annotations

from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from api.network.ui.network_map import NetworkMapDevice, NetworkMapService

ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36"
)


def _raw(**extra) -> dict:
    data = {
        "mac_address": "AA:BB:CC:DD:EE:31",
        "ip_address": "192.168.1.31",
        "hostname": "living-room-tv",
        "zone": "trusted",
        "is_online": True,
        "device_type": "tv",
        "vendor": "Samsung",
        "nic_vendor": "Samsung Electronics",
        "os": "Tizen",
        "identity_source": "dhcp_vendor_class",
        "identity_confidence": 0.85,
        "hostname_source": "dhcp",
    }
    data.update(extra)
    return data


def _device(**extra) -> NetworkMapDevice:
    service = NetworkMapService()
    return NetworkMapDevice(
        **service._transform_device_info_to_network_map(_raw(**extra))
    )


def test_recognition_fields_reach_the_map():
    device = _device()
    assert device.os == "Tizen"
    assert device.identity_source == "dhcp_vendor_class"
    assert device.identity_confidence == 0.85
    assert device.hostname == "living-room-tv"
    assert device.vendor == "Samsung"
    assert device.nic_vendor == "Samsung Electronics"


def test_icon_keeps_the_precise_type_after_the_collapse():
    device = _device()
    assert device.device_type.value == "iot"
    assert device.icon == "tv"


def test_free_text_is_capped_never_rejected():
    device = _device(hostname="x" * 500, os="y" * 300, identity_confidence="n/a")
    assert len(device.hostname) == 128
    assert len(device.os) == 128
    assert device.identity_confidence is None


def test_unknown_placeholders_read_as_absent():
    device = _device(hostname="unknown", os="")
    assert device.hostname is None
    assert device.os is None


def test_port80_app_records_the_requesting_devices_os():
    from api.network.captive_portal.http_app import http_captive_app

    with patch("api.devices.ua_identity.schedule_user_agent_os") as scheduled:
        with TestClient(http_captive_app) as client:
            client.get("/generate_204", headers={"user-agent": ANDROID_UA})
    assert scheduled.call_count == 1
    _ip, headers = scheduled.call_args.args
    assert headers["user-agent"] == ANDROID_UA


def test_port80_app_without_user_agent_records_nothing():
    from api.network.captive_portal.http_app import http_captive_app

    with patch("api.devices.ua_identity.schedule_user_agent_os") as scheduled:
        with TestClient(http_captive_app) as client:
            client.get("/generate_204", headers={"user-agent": ""})
    scheduled.assert_not_called()


async def test_switch_inventory_adds_and_promotes_map_nodes(monkeypatch):
    from api.network.switch import inventory
    from api.network.switch.models import NetworkSwitch

    existing = _device()
    discovered = [
        NetworkSwitch(
            mac=existing.mac_address,
            name="Managed switch",
            ip="192.168.1.31",
            connected=True,
        ),
        NetworkSwitch(
            mac="6C:4C:BC:00:53:30",
            name="TP-Link TL-SG105E",
            ip="192.168.1.48",
            router_port="eth1",
        ),
    ]
    monkeypatch.setattr(
        inventory, "switch_inventory", AsyncMock(return_value=discovered)
    )
    devices = [existing]
    await NetworkMapService._append_map_switches(devices, "08:be:ac:00:53:87")

    assert len(devices) == 2
    assert all(
        device.online and device.device_type.value == "switch" for device in devices
    )
    assert devices[0].name == existing.name
    assert devices[1].zone == "infrastructure"
    assert devices[1].connected_to == "08:be:ac:00:53:87"


async def test_map_places_wired_clients_under_the_only_switch_on_the_port(monkeypatch):
    from api.network.ports import bridge_fdb, loop_guard
    from api.network.switch import inventory
    from api.network.switch.models import NetworkSwitch

    router = "08:be:ac:00:53:87"
    switch_mac = "6c:4c:bc:00:53:30"
    laptop = _device(mac_address="00:e0:4c:00:53:5d")
    wifi = _device(mac_address="00:e0:4c:00:53:6d")
    laptop.connected_to = wifi.connected_to = router
    switches = [
        NetworkSwitch(mac=switch_mac.upper(), name="TL-SG105E", router_port="eth1")
    ]
    monkeypatch.setattr(inventory, "switch_inventory", AsyncMock(return_value=switches))
    monkeypatch.setattr(
        bridge_fdb,
        "learned_ports",
        lambda _: {
            laptop.mac_address: "eth1",
            wifi.mac_address: "wlan0",
            switch_mac: "eth1",
        },
    )
    monkeypatch.setattr(loop_guard, "wired_members", lambda _: ["eth1"])

    await NetworkMapService._append_map_switches([laptop, wifi], router)

    assert laptop.connected_to == switch_mac
    assert laptop.connection_inferred
    assert wifi.connected_to == router
    assert not wifi.connection_inferred

    switches.append(
        NetworkSwitch(mac="6C:4C:BC:00:53:31", name="Second switch", router_port="eth1")
    )
    laptop.connected_to = router
    laptop.connection_inferred = False
    await NetworkMapService._append_map_switches([laptop], router)
    assert laptop.connected_to == router
    assert not laptop.connection_inferred
