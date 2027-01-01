from __future__ import annotations

import asyncio
import struct
from collections.abc import Awaitable, Callable
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

OPEN, OPENED, REFUSED, DATA, FIN, RESET, WINDOW = range(1, 8)
HEADER = struct.Struct(">BI")
MAX_FRAME = 65536
MAX_PAYLOAD = MAX_FRAME - HEADER.size
READ_CHUNK = 32768
CONNECT_TIMEOUT = 5
SEND_TIMEOUT = 10
MAX_PENDING_REFUSALS = 64

Send = Callable[[bytes], Awaitable[None]]
Connect = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, Any]]]


class MuxError(ValueError):
    pass


def frame(kind: int, conn_id: int, payload: bytes = b"") -> bytes:
    return HEADER.pack(kind, conn_id) + payload


class _Connection:
    __slots__ = (
        "conn_id",
        "credit",
        "credit_ready",
        "inbound",
        "local_fin",
        "peer_allowance",
        "remote_fin",
        "tasks",
        "writer",
    )

    def __init__(self, conn_id: int, window: int) -> None:
        self.conn_id = conn_id
        self.writer: Any = None
        self.tasks: list[asyncio.Task] = []
        self.credit = window
        self.credit_ready = asyncio.Event()
        self.credit_ready.set()
        self.peer_allowance = window
        self.inbound: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.local_fin = False
        self.remote_fin = False


class MuxSession:

    def __init__(
        self,
        send: Send,
        address: str,
        ports: list[int],
        *,
        limit: int,
        window: int,
        connect: Connect | None = None,
        reserve: Callable[[], bool] = lambda: True,
        release: Callable[[], None] = lambda: None,
        on_activity: Callable[[], None] = lambda: None,
    ) -> None:
        self._send_raw = send
        self._send_lock = asyncio.Lock()
        self.address = address
        self.ports = frozenset(ports)
        self.limit = limit
        self.window = window
        self._connect = connect or asyncio.open_connection
        self._reserve = reserve
        self._release = release
        self._activity = on_activity
        self.connections: dict[int, _Connection] = {}
        self._last_id = 0
        self._closed = False
        self._refusals: set[asyncio.Task] = set()

    async def _send(self, data: bytes) -> None:
        async with self._send_lock:
            await asyncio.wait_for(self._send_raw(data), SEND_TIMEOUT)

    async def handle(self, data: bytes) -> None:
        if len(data) < HEADER.size or len(data) > MAX_FRAME:
            raise MuxError("frame_size")
        kind, conn_id = HEADER.unpack_from(data)
        payload = data[HEADER.size :]
        self._activity()
        if kind == OPEN:
            await self._open(conn_id, payload)
            return
        conn = self.connections.get(conn_id)
        if conn_id == 0 or conn_id > self._last_id:
            raise MuxError("unknown_connection")
        if conn is None:
            return
        if kind == DATA:
            if conn.remote_fin or len(payload) > conn.peer_allowance:
                raise MuxError("flow_control")
            if payload:
                conn.peer_allowance -= len(payload)
                conn.inbound.put_nowait(payload)
        elif kind == FIN:
            if not conn.remote_fin:
                conn.remote_fin = True
                conn.inbound.put_nowait(None)
        elif kind == RESET:
            await self._finish(conn, notify=False)
        elif kind == WINDOW:
            if len(payload) != 4:
                raise MuxError("frame_size")
            (increment,) = struct.unpack(">I", payload)
            conn.credit += increment
            if conn.credit > self.window:
                raise MuxError("flow_control")
            conn.credit_ready.set()
        else:
            raise MuxError("unknown_frame")

    async def _open(self, conn_id: int, payload: bytes) -> None:
        if conn_id <= self._last_id or len(payload) != 2:
            raise MuxError("bad_open")
        self._last_id = conn_id
        (port,) = struct.unpack(">H", payload)
        if port not in self.ports:
            self._refuse_later(conn_id, b"port_not_granted")
            return
        if len(self.connections) >= self.limit or not self._reserve():
            self._refuse_later(conn_id, b"too_many_streams")
            return
        conn = _Connection(conn_id, self.window)
        self.connections[conn_id] = conn
        conn.tasks.append(asyncio.create_task(self._run(conn, port)))

    async def _run(self, conn: _Connection, port: int) -> None:
        try:
            reader, conn.writer = await asyncio.wait_for(
                self._connect(self.address, port), CONNECT_TIMEOUT
            )
        except (OSError, TimeoutError):
            await self._refuse(conn, b"unreachable")
            return
        except asyncio.CancelledError:
            await self._finish(conn, notify=False)
            raise
        try:
            await self._send(
                frame(OPENED, conn.conn_id, struct.pack(">I", self.window))
            )
            pumps = [
                asyncio.create_task(self._from_device(conn, reader)),
                asyncio.create_task(self._to_device(conn)),
            ]
            conn.tasks.extend(pumps)
            done, _ = await asyncio.wait(pumps, return_when=asyncio.FIRST_EXCEPTION)
            for task in done:
                if (exc := task.exception()) is not None:
                    raise exc
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _logger.debug("mux connection %s ended: %s", conn.conn_id, type(exc))
            await self._finish(conn, notify=True)
            return
        await self._finish(conn, notify=False)

    async def _from_device(self, conn: _Connection, reader) -> None:
        while True:
            while conn.credit <= 0:
                conn.credit_ready.clear()
                await conn.credit_ready.wait()
            data = await reader.read(min(READ_CHUNK, conn.credit, MAX_PAYLOAD))
            if not data:
                conn.local_fin = True
                await self._send(frame(FIN, conn.conn_id))
                return
            conn.credit -= len(data)
            self._activity()
            await self._send(frame(DATA, conn.conn_id, data))

    async def _to_device(self, conn: _Connection) -> None:
        while (data := await conn.inbound.get()) is not None:
            conn.writer.write(data)
            await asyncio.wait_for(conn.writer.drain(), SEND_TIMEOUT)
            conn.peer_allowance += len(data)
            await self._send(frame(WINDOW, conn.conn_id, struct.pack(">I", len(data))))
        if conn.writer.can_write_eof():
            conn.writer.write_eof()

    def _refuse_later(self, conn_id: int, reason: bytes) -> None:
        if len(self._refusals) >= MAX_PENDING_REFUSALS:
            raise MuxError("refusal_backlog")
        task = asyncio.create_task(self._send_refusal(conn_id, reason))
        self._refusals.add(task)
        task.add_done_callback(self._refusals.discard)

    async def _send_refusal(self, conn_id: int, reason: bytes) -> None:
        if self._closed:
            return
        try:
            await self._send(frame(REFUSED, conn_id, reason))
        except Exception:  # noqa: BLE001
            pass

    async def _refuse(self, conn: _Connection, reason: bytes) -> None:
        self._forget(conn)
        if not self._closed:
            try:
                await self._send(frame(REFUSED, conn.conn_id, reason))
            except Exception:  # noqa: BLE001
                pass

    def _forget(self, conn: _Connection) -> bool:
        if self.connections.pop(conn.conn_id, None) is None:
            return False
        self._release()
        if conn.writer is not None:
            conn.writer.close()
        return True

    async def _finish(self, conn: _Connection, *, notify: bool) -> None:
        if not self._forget(conn):
            return
        current = asyncio.current_task()
        for task in conn.tasks:
            if task is not current:
                task.cancel()
        if notify and not self._closed:
            try:
                await self._send(frame(RESET, conn.conn_id))
            except Exception:  # noqa: BLE001
                pass

    async def close(self) -> None:
        self._closed = True
        tasks = list(self._refusals)
        for conn in list(self.connections.values()):
            self._forget(conn)
            tasks.extend(conn.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
