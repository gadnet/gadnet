import ipaddress
import struct

from api.network.switch import inventory, passive

MAC = bytes.fromhex("6c4cbc005330")


def dhcp_request(model: bytes, *, mac: bytes = MAC, client_mac: bytes = MAC) -> bytes:
    options = (
        bytes.fromhex("350103 3604c0a80101 3204c0a80130")
        + bytes([60, len(model)])
        + model
        + b"\xff"
    )
    bootp = bytearray(240)
    bootp[:3] = b"\x01\x01\x06"
    bootp[28:34] = client_mac
    bootp[236:] = bytes.fromhex("63825363")
    udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp) + len(options), 0)
    ip = bytearray(20)
    ip[0], ip[9] = 0x45, 17
    ip[2:4] = (len(ip) + len(udp) + len(bootp) + len(options)).to_bytes(2, "big")
    ip[12:16] = ipaddress.IPv4Address("192.168.0.1").packed
    ip[16:20] = bytes.fromhex("ffffffff")
    return (
        bytes.fromhex("ffffffffffff") + mac + b"\x08\x00" + ip + udp + bootp + options
    )


def lldp_frame(*, ttl: int, capabilities: int) -> bytes:
    def tlv(kind: int, value: bytes) -> bytes:
        return ((kind << 9) | len(value)).to_bytes(2, "big") + value

    payload = (
        tlv(1, b"\x04" + MAC)
        + tlv(2, b"\x05port-1")
        + tlv(3, ttl.to_bytes(2, "big"))
        + tlv(5, b"Core switch")
        + tlv(7, struct.pack("!HH", capabilities, capabilities))
        + tlv(0, b"")
    )
    return bytes.fromhex("0180c200000e") + MAC + b"\x88\xcc" + payload


async def test_inventory_displays_switch_without_a_lease_or_neighbour(monkeypatch):
    observer = passive.SwitchObserver()
    observer.record("eth1", dhcp_request(b"TL-SG105E"))
    monkeypatch.setattr(inventory, "switch_observer", observer)
    monkeypatch.setattr(inventory, "learned_ports", lambda _: {})

    (switch,) = await inventory.switch_inventory([])
    assert switch.mac == "6C:4C:BC:00:53:30"
    assert switch.name == "TP-Link TL-SG105E"
    assert switch.router_port == "eth1"
    assert switch.ports == 5
    assert switch.ip is None
    assert not switch.connected
    assert switch.vlan_capable is True


def test_dhcp_rejects_unknown_models_and_mismatched_client_mac():
    observer = passive.SwitchObserver()
    observer.record("eth1", dhcp_request(b"other"))
    observer.record("eth1", dhcp_request(b"TL-SG105E", client_mac=b"\x00" * 6))
    assert not observer.sightings()


def test_lldp_bridge_expires_and_access_point_is_not_a_switch(monkeypatch):
    now = 100.0
    monkeypatch.setattr(passive, "monotonic", lambda: now)
    observer = passive.SwitchObserver()
    observer.record("eth1", lldp_frame(ttl=120, capabilities=12))
    assert observer.sightings() == []

    observer.record("eth1", lldp_frame(ttl=120, capabilities=4))
    assert observer.sightings()[0].name == "Core switch"
    observer.record("eth1", lldp_frame(ttl=0, capabilities=0))
    assert observer.sightings() == []

    observer.record("eth1", lldp_frame(ttl=120, capabilities=4))
    now = 221
    assert observer.sightings() == []


async def test_observer_reads_packet_buffered_pcap_stream(tmp_path, monkeypatch):
    packet = dhcp_request(b"TL-SG105E")
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(
        struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 768, 1)
        + struct.pack("<IIII", 0, 0, len(packet), len(packet))
        + packet
    )
    monkeypatch.setattr(passive, "_doas_argv", lambda *args: ["cat", str(pcap)])
    observer = passive.SwitchObserver()

    await observer._capture("br-lan", "eth1")

    assert observer.sightings()[0].router_port == "eth1"
