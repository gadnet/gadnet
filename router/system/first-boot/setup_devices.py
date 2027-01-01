from __future__ import annotations

import struct
import sys
from pathlib import Path

EV_KEY, EV_REL, EV_ABS = 1, 2, 3
KEY_ENTER, KEY_A = 28, 30
REL_X, REL_Y = 0, 1
ABS_X, ABS_Y = 0, 1
BTN_LEFT, BTN_TOUCH = 0x110, 0x14A

WORD_BITS = struct.calcsize("l") * 8


def _bitmap(path: Path) -> int:
    try:
        words = path.read_text(encoding="ascii").split()
    except OSError:
        return 0
    value = 0
    for word in words:
        try:
            value = (value << WORD_BITS) | int(word, 16)
        except ValueError:
            return 0
    return value


def _has(bitmap: int, *bits: int) -> bool:
    return all(bitmap >> bit & 1 for bit in bits)


def input_devices(
    sys_root: Path = Path("/sys"), dev_root: Path = Path("/dev")
) -> tuple[list[str], list[str], list[str]]:
    keyboards: list[str] = []
    mice: list[str] = []
    touch: list[str] = []
    events = sys_root / "class" / "input"
    if not events.is_dir():
        return keyboards, mice, touch
    for entry in sorted(events.glob("event*"), key=lambda p: int(p.name[5:] or 0)):
        node = dev_root / "input" / entry.name
        if not node.exists():
            continue
        caps = entry / "device" / "capabilities"
        ev = _bitmap(caps / "ev")
        key = _bitmap(caps / "key")
        if _has(ev, EV_KEY) and _has(key, KEY_ENTER, KEY_A):
            keyboards.append(str(node))
        if _has(ev, EV_REL) and _has(_bitmap(caps / "rel"), REL_X, REL_Y):
            mice.append(str(node))
        elif (
            _has(ev, EV_ABS)
            and _has(_bitmap(caps / "abs"), ABS_X, ABS_Y)
            and _has(key, BTN_TOUCH)
        ):
            touch.append(str(node))
    return keyboards, mice, touch


def kms_connectors(sys_root: Path = Path("/sys")) -> bool:
    return any((sys_root / "class" / "drm").glob("card*-*/status"))


def display_connected(sys_root: Path = Path("/sys")) -> bool:
    for status in (sys_root / "class" / "drm").glob("card*-*/status"):
        try:
            if status.read_text(encoding="ascii").strip() == "connected":
                return True
        except OSError:
            continue
    return False


def main(argv: list[str]) -> int:
    if argv[1:] != ["env"]:
        print("usage: setup_devices.py env", file=sys.stderr)
        return 2
    keyboards, mice, touch = input_devices()
    print("KEYBOARDS=" + ":".join(keyboards))
    print("MICE=" + ":".join(mice))
    print("TOUCH=" + ":".join(touch))
    print("DISPLAY_CONNECTED=" + ("1" if display_connected() else "0"))
    print("DISPLAY_KMS=" + ("1" if kms_connectors() else "0"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
