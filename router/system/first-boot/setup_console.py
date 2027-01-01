import fcntl
import json
import os
import struct
import sys
import termios
from pathlib import Path


def main():
    action, device, filename = sys.argv[1:]
    path = Path(filename)
    fd = os.open(device, os.O_RDWR | os.O_NOCTTY)
    try:
        if action == "save":
            state = {}
            for name, request in (("display", 0x4B3B), ("keyboard", 0x4B44)):
                state[name] = struct.unpack("i", fcntl.ioctl(fd, request, bytes(4)))[0]
            state["vt_mode"] = fcntl.ioctl(fd, 0x5601, bytes(8)).hex()
            attributes = termios.tcgetattr(fd)
            attributes[-1] = [
                {"byte": item[0]} if isinstance(item, bytes) else item
                for item in attributes[-1]
            ]
            state["attributes"] = attributes
            path.write_text(json.dumps(state))
            path.chmod(0o600)
        elif action == "restore":
            state = json.loads(path.read_text())
            fcntl.ioctl(fd, 0x4B3A, state["display"])
            fcntl.ioctl(fd, 0x4B45, state["keyboard"])
            fcntl.ioctl(fd, 0x5602, bytes.fromhex(state["vt_mode"]))
            attributes = state["attributes"]
            attributes[-1] = [
                bytes([item["byte"]]) if isinstance(item, dict) else item
                for item in attributes[-1]
            ]
            termios.tcsetattr(fd, termios.TCSANOW, attributes)
        else:
            raise ValueError("Unknown console operation")
    finally:
        os.close(fd)


if __name__ == "__main__":
    main()
