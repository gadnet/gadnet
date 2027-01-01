from __future__ import annotations

from types import SimpleNamespace

from api.network.cameras.firewall_extension import (
    WS_DISCOVERY_GROUP_V4,
    WS_DISCOVERY_PORT,
    _emit_pinhole_rules,
)

CAMERA_MAC = "aa:bb:cc:dd:ee:01"
CAMERA_IP = "192.168.30.41"
RECORDER_MAC = "11:22:33:44:55:66"
PORTS = ["554", "8554", "80", "443"]


def _camera(mac: str = CAMERA_MAC, ip: str | None = CAMERA_IP):
    return SimpleNamespace(device_mac=mac, current_ip=ip, device_name=f"cam-{mac}")


def _recorder(mac: str = RECORDER_MAC, ip: str | None = "192.168.20.5"):
    return SimpleNamespace(device_mac=mac, current_ip=ip, device_name="nvr")


def _mac_source(rule: list[str]) -> str | None:
    if "--mac-source" in rule:
        return rule[rule.index("--mac-source") + 1]
    return None


def _emit(**overrides):
    kwargs = {
        "family": "ipv4",
        "mode": "preview",
        "cameras": [_camera()],
        "recorders": [_recorder()],
        "pinhole_ports": PORTS,
        "allow_recorder_discovery": False,
    }
    kwargs.update(overrides)
    return _emit_pinhole_rules(**kwargs)


def _forward_rules(rules: list[list[str]]) -> list[list[str]]:
    return [r for r in rules if "ACCEPT" in r and "--dport" in r and "-p" in r]


def test_forward_accept_is_keyed_on_the_recorder_mac():
    rules = _emit()
    forward = _forward_rules(rules)

    assert len(forward) == len(PORTS)
    for rule in forward:
        assert _mac_source(rule) == RECORDER_MAC, (
            "forward ACCEPT must match the RECORDER's MAC — keying it on the "
            "camera reproduces PRT-HIGH-01"
        )
        assert rule[rule.index("-d") + 1] == CAMERA_IP


def test_return_path_is_keyed_on_the_camera_mac():
    rules = _emit()
    ret = [r for r in rules if "ESTABLISHED,RELATED" in r]

    assert len(ret) == 1
    assert _mac_source(ret[0]) == CAMERA_MAC
    assert ret[0][ret[0].index("-s") + 1] == CAMERA_IP


def test_disabled_mode_emits_only_the_terminator():
    rules = _emit(mode="disabled")
    assert rules == [["-j", "RETURN"]]


def test_discover_mode_applies_containment_too():
    discover = _emit(mode="discover")
    preview = _emit(mode="preview")
    assert discover == preview


def test_no_recorder_opens_nothing():
    rules = _emit(recorders=[])
    assert _forward_rules(rules) == []
    assert rules[-1] == ["-j", "RETURN"]


def test_camera_without_a_lease_is_skipped():
    rules = _emit(cameras=[_camera(ip=None)])
    assert _forward_rules(rules) == []


def test_address_families_do_not_cross():
    v4 = _emit(family="ipv4", cameras=[_camera(ip="192.168.30.41")])
    v6 = _emit(family="ipv6", cameras=[_camera(ip="192.168.30.41")])
    assert len(_forward_rules(v4)) == len(PORTS)
    assert _forward_rules(v6) == [], "a v4 address must not leak into the v6 chain"

    v6_cam = _emit(family="ipv6", cameras=[_camera(ip="fd00::41")])
    assert len(_forward_rules(v6_cam)) == len(PORTS)


def test_recorder_discovery_is_opt_in():
    off = _emit(allow_recorder_discovery=False)
    assert not any(WS_DISCOVERY_PORT in r for r in off)

    on = _emit(allow_recorder_discovery=True)
    probe = [r for r in on if WS_DISCOVERY_PORT in r]
    assert len(probe) == 1
    assert _mac_source(probe[0]) == RECORDER_MAC
    assert probe[0][probe[0].index("-d") + 1] == WS_DISCOVERY_GROUP_V4
    assert "udp" in probe[0]


def test_chain_always_terminates_with_return():
    for mode in ("disabled", "discover", "preview"):
        rules = _emit(mode=mode)
        assert rules[-1] == ["-j", "RETURN"]


def test_every_pinhole_port_is_emitted_per_recorder_camera_pair():
    rules = _emit(
        cameras=[_camera(), _camera(mac="aa:bb:cc:dd:ee:02", ip="192.168.30.42")],
        recorders=[_recorder(), _recorder(mac="11:22:33:44:55:77")],
    )
    forward = _forward_rules(rules)
    assert len(forward) == 2 * 2 * len(PORTS)
