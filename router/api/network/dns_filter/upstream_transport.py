from __future__ import annotations

import asyncio
import logging
import socket
import struct
import sys
import time
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

_logger = logging.getLogger(__name__)
_CONTENT_TYPE = b"protobuf:dnstap.Dnstap"
_START_FRAME = struct.pack("!III", 2, 1, len(_CONTENT_TYPE)) + _CONTENT_TYPE
_STOP_FRAME = struct.pack("!I", 3)
_MAX_FRAME_SIZE = 128 * 1024
_MAX_CONTROL_SIZE = 512

_UPSTREAM_RESPONSE_TYPES = {4, 8}
_PROTOCOLS = {1: "udp", 2: "tcp", 3: "dot", 4: "doh", 7: "doq"}
_SOCKET_PATH = Path("/run/gadnet/dns-upstream.sock")
_WINDOW_SECONDS = 180


@dataclass(frozen=True, slots=True)
class UpstreamResponse:

    transport: str
    observed_at: int


def _read_varint(data: memoryview, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if offset == len(data):
            break
        byte = data[offset]
        offset += 1
        if shift == 63 and byte > 1:
            break
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
    raise ValueError("Invalid dnstap varint")


def _fields(data: memoryview) -> Iterator[tuple[int, int | memoryview]]:
    offset = 0
    while offset < len(data):
        tag, offset = _read_varint(data, offset)
        field, wire_type = divmod(tag, 8)
        if not 0 < field < 1 << 29:
            raise ValueError("Invalid dnstap field number")
        if wire_type == 0:
            number, offset = _read_varint(data, offset)
            yield field, number
            continue
        if wire_type == 2:
            size, offset = _read_varint(data, offset)
        elif wire_type in (1, 5):
            size = 8 if wire_type == 1 else 4
        else:
            raise ValueError("Unsupported dnstap wire type")
        end = offset + size
        if end > len(data):
            raise ValueError("Truncated dnstap field")
        if wire_type == 2:
            yield field, data[offset:end]
        offset = end


def _response(frame: bytes) -> UpstreamResponse | None:
    envelope = {
        key: value for key, value in _fields(memoryview(frame)) if key in (14, 15)
    }
    message = envelope.get(14)
    if envelope.get(15) != 1 or not isinstance(message, memoryview):
        return None
    fields = {key: value for key, value in _fields(message) if key in (1, 3, 12)}
    kind, protocol, timestamp = fields.get(1), fields.get(3), fields.get(12)
    if (
        not isinstance(kind, int)
        or kind not in _UPSTREAM_RESPONSE_TYPES
        or not isinstance(protocol, int)
        or not isinstance(timestamp, int)
        or timestamp <= 0
    ):
        return None
    return UpstreamResponse(_PROTOCOLS.get(protocol, "other"), timestamp)


async def upstream_responses(
    reader: asyncio.StreamReader,
) -> AsyncIterator[UpstreamResponse]:
    started = False
    while True:
        size = int.from_bytes(await reader.readexactly(4), "big")
        if not size:
            control_size = int.from_bytes(await reader.readexactly(4), "big")
            if not 0 < control_size <= _MAX_CONTROL_SIZE:
                raise ValueError("Invalid dnstap control size")
            control = await reader.readexactly(control_size)
            if not started and control == _START_FRAME:
                started = True
                continue
            if started and control == _STOP_FRAME:
                return
            raise ValueError("Unexpected dnstap control frame")
        if not started or size > _MAX_FRAME_SIZE:
            raise ValueError("Unexpected dnstap data frame")
        response = _response(await reader.readexactly(size))
        if response is not None:
            yield response


@dataclass(frozen=True, slots=True)
class UpstreamTransportSnapshot:

    counts: dict[str, int]
    last_observed_at: int | None
    window_seconds: int
    connected: bool


class UpstreamTransportObserver:

    def __init__(self) -> None:
        self._server: asyncio.Server | None = None
        self._resolver_uid: int | None = None
        self._streams: set[asyncio.StreamWriter] = set()
        self._seconds: dict[int, tuple[int, Counter[str]]] = {}

    async def start(self) -> None:
        if self._server is not None or sys.platform != "linux":
            return
        import pwd

        try:
            self._resolver_uid = pwd.getpwnam("unbound").pw_uid
        except KeyError:
            return
        if not _SOCKET_PATH.parent.is_dir():
            return
        try:
            self._server = await asyncio.start_unix_server(
                self._accept, path=_SOCKET_PATH, start_serving=False
            )
            _SOCKET_PATH.chmod(0o622)
            await self._server.start_serving()
        except OSError as exc:
            await self.stop()
            _logger.warning("Could not start upstream DNS transport observer: %s", exc)

    async def stop(self) -> None:
        if self._server is None:
            return
        self._server.close()
        for writer in self._streams:
            writer.close()
        await self._server.wait_closed()
        self._server = None
        self._seconds.clear()
        with suppress(OSError):
            _SOCKET_PATH.unlink(missing_ok=True)

    async def _accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            peer = writer.get_extra_info("socket")
            if peer is None:
                return
            credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            _, uid, _ = struct.unpack("=iII", credentials)
            if uid != self._resolver_uid or self._server is None:
                return
            self._streams.add(writer)
            async for response in upstream_responses(reader):
                self._record(response, int(time.time()))
        except (asyncio.IncompleteReadError, OSError):
            pass
        except ValueError as exc:
            _logger.debug("Discarded malformed upstream DNS stream: %s", exc)
        finally:
            self._streams.discard(writer)
            writer.close()

    def _record(self, response: UpstreamResponse, now: int) -> None:
        if not now - _WINDOW_SECONDS < response.observed_at <= now:
            return
        slot = response.observed_at % _WINDOW_SECONDS
        current = self._seconds.get(slot)
        if current is None or current[0] != response.observed_at:
            current = (response.observed_at, Counter())
            self._seconds[slot] = current
        current[1][response.transport] += 1

    def snapshot(self) -> UpstreamTransportSnapshot:
        now = int(time.time())
        latest = 0
        totals: Counter[str] = Counter()
        for observed_at, counts in self._seconds.values():
            if now - _WINDOW_SECONDS < observed_at <= now:
                totals.update(counts)
                latest = max(latest, observed_at)
        return UpstreamTransportSnapshot(
            dict(totals), latest or None, _WINDOW_SECONDS, bool(self._streams)
        )


upstream_transport_observer = UpstreamTransportObserver()
