import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "router/system/first-boot"))
import setup_devices as devices


@pytest.fixture(autouse=True)
def kernel_long(monkeypatch):
    monkeypatch.setattr(devices, "WORD_BITS", 64)


def bitmap(*bits):
    value = sum(1 << bit for bit in bits)
    words = []
    while True:
        words.append(f"{value & (2**64 - 1):x}")
        value >>= 64
        if not value:
            break
    return " ".join(reversed(words))


def add_event(root, n, **caps):
    entry = root / "sys/class/input" / f"event{n}" / "device/capabilities"
    entry.mkdir(parents=True)
    for name, text in caps.items():
        (entry / name).write_text(text + "\n", encoding="ascii")
    node = root / "dev/input" / f"event{n}"
    node.parent.mkdir(parents=True, exist_ok=True)
    node.touch()
    return str(node)


def detect(root):
    return devices.input_devices(root / "sys", root / "dev")


def test_typical_keyboard_and_mouse_bitmaps(tmp_path):
    keyboard = add_event(
        tmp_path,
        0,
        ev="120013",
        key="1000000000007 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe",
    )
    mouse = add_event(tmp_path, 1, ev="17", key="1f0000 0 0 0 0", rel="1943")
    assert detect(tmp_path) == ([keyboard], [mouse], [])


def test_touchscreen_is_not_a_mouse(tmp_path):
    touch = add_event(
        tmp_path,
        2,
        ev="b",
        key=bitmap(devices.BTN_TOUCH),
        abs=bitmap(devices.ABS_X, devices.ABS_Y),
    )
    assert detect(tmp_path) == ([], [], [touch])


def test_power_button_and_missing_node_are_ignored(tmp_path):
    add_event(tmp_path, 0, ev="3", key=bitmap(116))
    hidden = add_event(
        tmp_path, 1, ev="3", key=bitmap(devices.KEY_ENTER, devices.KEY_A)
    )
    Path(hidden).unlink()
    assert detect(tmp_path) == ([], [], [])


def test_devices_are_listed_in_numeric_order(tmp_path):
    keys = bitmap(devices.KEY_ENTER, devices.KEY_A)
    second = add_event(tmp_path, 10, ev="3", key=keys)
    first = add_event(tmp_path, 2, ev="3", key=keys)
    assert detect(tmp_path)[0] == [first, second]


def test_no_input_class_means_no_devices(tmp_path):
    assert detect(tmp_path) == ([], [], [])


def test_garbage_bitmap_is_not_a_keyboard(tmp_path):
    add_event(tmp_path, 0, ev="3", key="zz")
    assert detect(tmp_path) == ([], [], [])


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ({"card1-HDMI-A-1": "disconnected", "card1-HDMI-A-2": "connected"}, True),
        ({"card1-HDMI-A-1": "disconnected", "card1-HDMI-A-2": "disconnected"}, False),
        ({"card1-DSI-1": "connected"}, True),
        ({}, False),
    ],
)
def test_display_connected(tmp_path, statuses, expected):
    for name, status in statuses.items():
        connector = tmp_path / "class/drm" / name
        connector.mkdir(parents=True)
        (connector / "status").write_text(status + "\n", encoding="ascii")
    assert devices.display_connected(tmp_path) is expected


def test_firmware_framebuffer_has_no_kms_connector(tmp_path):
    (tmp_path / "class/drm/card0").mkdir(parents=True)
    (tmp_path / "class/graphics/fb0").mkdir(parents=True)
    assert devices.kms_connectors(tmp_path) is False
    assert devices.display_connected(tmp_path) is False


def test_disconnected_kms_connector_still_counts_as_kms(tmp_path):
    connector = tmp_path / "class/drm/card1-HDMI-A-1"
    connector.mkdir(parents=True)
    (connector / "status").write_text("disconnected\n", encoding="ascii")
    assert devices.kms_connectors(tmp_path) is True
    assert devices.display_connected(tmp_path) is False


def test_cli_requires_env_argument(capsys):
    assert devices.main(["setup_devices.py"]) == 2
    assert "usage" in capsys.readouterr().err
