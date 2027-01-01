import asyncio
import struct
from contextlib import suppress
from pathlib import Path
from time import monotonic

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged import _doas_argv
from ..ports.loop_guard import wired_members
from ..ports.service import bridge_name
from .discovery import _load_fingerprint_db
from .models import NetworkSwitch, SwitchCapability

_logger = get_module_logger(__name__)
_MAX_PACKET = 768
_MAX_SWITCHES = 512


def tplink_model(name: str) -> int | None:
    driver = _load_fingerprint_db().get("drivers", {}).get("tplink_easy_smart", {})
    return driver.get("models", {}).get(name.upper(), {}).get("ports")


def tplink_vlan_capable() -> bool:
    driver = _load_fingerprint_db().get("drivers", {}).get("tplink_easy_smart", {})
    return SwitchCapability.VLAN_802_1Q.value in driver.get("capabilities", [])


def _lldp(payload: bytes) -> tuple[str, int | None, int] | None:
    name, ttl, bridge = "", None, False
    while len(payload) >= 2:
        header = int.from_bytes(payload[:2], "big")
        kind, size = header >> 9, header & 511
        if len(payload) < size + 2:
            break
        value, payload = payload[2 : size + 2], payload[size + 2 :]
        if kind == 0:
            if size == 0 and ttl is not None and (bridge or ttl == 0):
                return name or "LLDP switch", None, ttl
            break
        if kind == 3 and size == 2:
            ttl = int.from_bytes(value, "big")
        elif kind == 5:
            name = "".join(
                char for char in value.decode("utf-8", "replace") if char.isprintable()
            )[:64]
        elif kind == 7 and size == 4:
            capabilities = int.from_bytes(value[2:], "big")
            bridge = bool(capabilities & 4) and not bool(capabilities & 8)
    return None


def _dhcp(packet: bytes, source_mac: bytes) -> tuple[str, int | None, int] | None:
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    if int.from_bytes(packet[6:8], "big") & 0x3FFF:
        return None
    header_size = (packet[0] & 15) * 4
    udp = packet[header_size : int.from_bytes(packet[2:4], "big")]
    if header_size < 20 or len(udp) < 248 or udp[:4] != b"\x00\x44\x00\x43":
        return None
    bootp = udp[8 : int.from_bytes(udp[4:6], "big")]
    if (
        len(bootp) < 240
        or bootp[:3] != b"\x01\x01\x06"
        or bootp[28:34] != source_mac
        or bootp[236:240] != b"\x63\x82\x53\x63"
    ):
        return None
    options = bootp[240:]
    while options:
        code, options = options[0], options[1:]
        if code == 0:
            continue
        if code == 255 or not options or len(options) <= options[0]:
            break
        size = options[0]
        value, options = options[1 : size + 1], options[size + 1 :]
        if code in (12, 60) and value.isascii():
            model = value.decode("ascii").upper()
            if (ports := tplink_model(model)) is not None:
                return f"TP-Link {model}", ports, 600
    return None


def _announcement(frame: bytes) -> tuple[str, str, int | None, int] | None:
    if len(frame) < 14 or frame[6] & 1 or frame[6:12] == bytes(6):
        return None
    protocol = frame[12:14]
    if protocol == b"\x88\xcc":
        result = _lldp(frame[14:])
    elif protocol == b"\x08\x00":
        result = _dhcp(frame[14:], frame[6:12])
    else:
        return None
    if result is None:
        return None
    name, ports, ttl = result
    return frame[6:12].hex(":").upper(), name, ports, ttl


class SwitchObserver:

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str, bytes], tuple[NetworkSwitch, float]] = {}

    def _expire(self, now: float) -> None:
        for key, (_, until) in list(self._seen.items()):
            if now >= until:
                del self._seen[key]

    def record(self, port: str, frame: bytes) -> None:
        announcement = _announcement(frame)
        if announcement is None:
            return
        mac, name, ports, ttl = announcement
        key = port, mac, frame[12:14]
        if ttl == 0:
            self._seen.pop(key, None)
            return
        now = monotonic()
        self._expire(now)
        if key in self._seen or len(self._seen) < _MAX_SWITCHES:
            self._seen[key] = (
                NetworkSwitch(
                    mac=mac,
                    name=name,
                    ports=ports,
                    router_port=port,
                    vlan_capable=None if ports is None else tplink_vlan_capable(),
                ),
                now + min(ttl, 600),
            )

    def sightings(self) -> list[NetworkSwitch]:
        self._expire(monotonic())
        by_mac: dict[str, NetworkSwitch] = {}
        for item, _ in sorted(
            self._seen.values(), key=lambda row: (row[0].ports is not None, row[1])
        ):
            by_mac[item.mac] = item
        return list(by_mac.values())

    async def _capture(self, bridge: str, port: str) -> None:
        process = await asyncio.create_subprocess_exec(
            *_doas_argv("switch_capture", bridge, port),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        assert process.stdout is not None
        try:
            header = await process.stdout.readexactly(24)
            order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}.get(header[:4])
            if (
                order is None
                or struct.unpack(order + "I", header[20:])[0] & 0xFFFF != 1
            ):
                return
            while True:
                header = await process.stdout.readexactly(16)
                size = struct.unpack(order + "I", header[8:12])[0]
                if not 14 <= size <= _MAX_PACKET:
                    return
                self.record(port, await process.stdout.readexactly(size))
        except asyncio.IncompleteReadError:
            _logger.debug("Switch capture ended on %s", port)
        finally:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.terminate()
            await process.communicate()

    async def run(self) -> None:
        tasks: dict[tuple[str, str], asyncio.Task[None]] = {}
        try:
            while True:
                bridge = bridge_name()
                members = {
                    (bridge, port)
                    for port in await asyncio.to_thread(wired_members, bridge)
                    if (Path("/sys/class/net") / port / "device").exists()
                }
                for key, task in list(tasks.items()):
                    if key in members and not task.done():
                        continue
                    task.cancel()
                    (outcome,) = await asyncio.gather(task, return_exceptions=True)
                    if isinstance(outcome, Exception):
                        _logger.debug(
                            "Switch capture on %s failed: %s", key[1], outcome
                        )
                    del tasks[key]
                active_ports = {port for _, port in members}
                for key in list(self._seen):
                    if key[0] not in active_ports:
                        del self._seen[key]
                for key in members - tasks.keys():
                    tasks[key] = asyncio.create_task(self._capture(*key))
                await asyncio.sleep(15)
        finally:
            for task in tasks.values():
                task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)
            self._seen.clear()


switch_observer = SwitchObserver()
