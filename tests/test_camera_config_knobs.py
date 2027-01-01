from __future__ import annotations

import re
from pathlib import Path

import pytest

from api.core.config import get_config

SYSTEM_CONF = Path(__file__).resolve().parents[1] / "config" / "system.conf"


def _exported(name: str) -> str:
    text = SYSTEM_CONF.read_text(encoding="utf-8")
    match = re.search(rf'^export {re.escape(name)}="([^"]*)"', text, re.MULTILINE)
    assert match is not None, f"{name} is not exported by config/system.conf"
    return match.group(1)


@pytest.mark.parametrize(
    "attr",
    [
        "CAMERA_MODE",
        "CAMERA_PINHOLE_PORTS",
        "CAMERA_RECORDER_DISCOVERY_ENABLED",
        "CAMERA_GRID_MAX",
        "CAMERA_SNAPSHOT_INTERVAL_SEC",
        "CAMERA_SNAPSHOT_BURST_FPS",
        "CAMERA_PROBE_TIMEOUT_SEC",
        "CAMERA_LIVE_IDLE_TIMEOUT_SEC",
        "CAMERA_WS_DISCOVERY_TIMEOUT_SEC",
    ],
)
def test_every_camera_knob_is_exported_by_system_conf(attr: str):
    _exported(attr)
    assert hasattr(get_config().network, attr)


def test_int_knobs_match_the_file():
    network = get_config().network
    for attr in (
        "CAMERA_GRID_MAX",
        "CAMERA_SNAPSHOT_INTERVAL_SEC",
        "CAMERA_SNAPSHOT_BURST_FPS",
        "CAMERA_PROBE_TIMEOUT_SEC",
        "CAMERA_LIVE_IDLE_TIMEOUT_SEC",
        "CAMERA_WS_DISCOVERY_TIMEOUT_SEC",
    ):
        assert getattr(network, attr) == int(
            _exported(attr)
        ), f"{attr} did not resolve from system.conf"


def test_mode_and_ports_match_the_file():
    network = get_config().network
    assert _exported("CAMERA_MODE") == network.CAMERA_MODE
    assert _exported("CAMERA_PINHOLE_PORTS") == network.CAMERA_PINHOLE_PORTS


def test_recorder_discovery_is_off_by_default():
    assert _exported("CAMERA_RECORDER_DISCOVERY_ENABLED") == "false"
    assert get_config().network.CAMERA_RECORDER_DISCOVERY_ENABLED is False


def test_camera_mode_ships_disabled():
    assert _exported("CAMERA_MODE") == "disabled"


def test_pinhole_ports_cover_streams_and_control():
    ports = {p.strip() for p in _exported("CAMERA_PINHOLE_PORTS").split(",")}
    assert {"554", "8554"} <= ports, "RTSP stream ports must be open to the recorder"
    assert {"80", "443"} <= ports, "the recorder also needs the ONVIF control endpoint"
