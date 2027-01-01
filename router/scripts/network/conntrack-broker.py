#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import contextlib
import grp
import json
import logging
import os
import signal
import socket
import stat
import struct
import time
from pathlib import Path

from conntrack_netlink import (
    MAX_BYTES,
    MAX_FLOWS,
    NETLINK_NETFILTER,
    Entry,
    decode_entry,
    merge_entry,
    messages,
    read_entries,
)

SOCKET_PATH = Path("/run/gadnet-conntrack/broker.sock")
CACHE_SECONDS = 1.0
RESYNC_SECONDS = 30.0
MAX_PENDING_EVENTS = 8192
MAX_CLIENTS = 8
EVENT_RECV_BYTES = 1024 * 1024
CLOSE_TIMEOUT_SECONDS = 1.0
EVENT_MODE_PATH = Path("/proc/sys/net/netfilter/nf_conntrack_events")
logger = logging.getLogger("conntrack-broker")


def read_event_mode() -> bool:
    try:
        return EVENT_MODE_PATH.read_text(encoding="ascii").strip() in ("1", "2")
    except (OSError, UnicodeError):
        return False


async def receive_event(sock: socket.socket) -> bytes:
    loop = asyncio.get_running_loop()
    future: asyncio.Future[bytes] = loop.create_future()
    descriptor = sock.fileno()

    def ready() -> None:
        if future.done():
            return
        try:
            packet, _ancillary, flags, sender = sock.recvmsg(EVENT_RECV_BYTES)
            if flags & socket.MSG_TRUNC:
                raise OSError("Truncated conntrack event datagram")
            if not isinstance(sender, tuple) or not sender or sender[0] != 0:
                raise OSError("Untrusted conntrack event sender")
            if not packet:
                raise ValueError("Empty conntrack event datagram")
        except BlockingIOError:
            return
        except Exception as exc:
            future.set_exception(exc)
        else:
            future.set_result(packet)
        loop.remove_reader(descriptor)

    loop.add_reader(descriptor, ready)
    try:
        return await future
    finally:
        loop.remove_reader(descriptor)


class SnapshotBroker:
    def __init__(self) -> None:
        self.generation = 0
        self.snapshot_generation = -1
        self.collected_at = 0.0
        self.snapshot: tuple[bytes, bytes] | None = None
        self.entries: dict[bytes, Entry] | None = None
        self.unobserved_snat: set[bytes] = set()
        self.byte_count = 0
        self.pending: list[tuple[int, Entry]] | None = None
        self.pending_overflow = False
        self.events_healthy = False
        self.kernel_events_enabled = False
        self.mode_checked_at = float("-inf")
        self.lock = asyncio.Lock()
        self.changed = asyncio.Condition()
        self.clients = 0
        self.dumps = 0
        self.events = 0
        self.event_errors = 0
        self.snapshot_requests = {"all": 0, "ipv4": 0}

    async def invalidate(self) -> None:
        self.entries = None
        self.unobserved_snat.clear()
        self.snapshot = None
        if self.pending is not None:
            self.pending_overflow = True
        async with self.changed:
            self.generation += 1
            self.changed.notify_all()

    async def get_snapshot(self, family: str) -> tuple[int, bytes]:
        async with self.lock:
            if time.monotonic() - self.mode_checked_at >= CACHE_SECONDS:
                enabled = await asyncio.to_thread(read_event_mode)
                if enabled != self.kernel_events_enabled:
                    self.kernel_events_enabled = enabled
                    await self.invalidate()
                self.mode_checked_at = time.monotonic()
            age = time.monotonic() - self.collected_at
            lifetime = (
                CACHE_SECONDS
                if family == "all"
                or not self.events_healthy
                or not self.kernel_events_enabled
                or self.unobserved_snat
                else RESYNC_SECONDS
            )
            if self.entries is None or age >= lifetime:
                if self.entries is not None and age < CACHE_SECONDS:
                    await asyncio.sleep(CACHE_SECONDS - age)
                self.pending = []
                self.pending_overflow = False
                previous_keys = set(self.entries or ())
                try:
                    entries = await asyncio.to_thread(read_entries)
                    if self.pending_overflow:
                        raise OSError("Conntrack events lost during snapshot")
                    self.entries = entries
                    self.unobserved_snat = {
                        key
                        for key, entry in entries.items()
                        if entry.source_nat
                        and (key not in previous_keys or key in self.unobserved_snat)
                    }
                    self.byte_count = sum(len(entry.line) for entry in entries.values())
                    for kind, entry in self.pending:
                        self.apply_event(kind, entry)
                except Exception:
                    self.entries = None
                    self.snapshot = None
                    raise
                finally:
                    self.pending = None
                self.snapshot = None
                self.collected_at = time.monotonic()
                self.dumps += 1
            if self.snapshot is None:
                lines4: list[bytes] = []
                lines6: list[bytes] = []
                for entry in self.entries.values():
                    (lines4 if entry.family == socket.AF_INET else lines6).append(
                        entry.line
                    )
                self.snapshot = b"".join(lines4), b"".join(lines6)
                self.snapshot_generation = self.generation
            ipv4, ipv6 = self.snapshot
            return self.snapshot_generation, ipv4 if family == "ipv4" else ipv4 + ipv6

    def apply_event(self, kind: int, entry: Entry) -> None:
        self.unobserved_snat.discard(entry.key)
        if self.entries is None:
            return
        old = self.entries.get(entry.key)
        if old is not None:
            self.byte_count -= len(old.line)
        if kind == 0x102:
            self.entries.pop(entry.key, None)
        else:
            updated = merge_entry(old, entry)
            self.entries[entry.key] = updated
            self.byte_count += len(updated.line)
        self.snapshot = None
        if len(self.entries) > MAX_FLOWS or self.byte_count > MAX_BYTES:
            raise ValueError("Conntrack event state exceeds limit")

    async def wait(self, generation: int, timeout: float = CACHE_SECONDS) -> None:
        async with self.changed:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    self.changed.wait_for(lambda: self.generation != generation),
                    timeout=timeout,
                )

    async def serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self.clients >= MAX_CLIENTS:
            writer.close()
            return
        self.clients += 1
        try:
            request = await asyncio.wait_for(reader.readline(), timeout=2)
            parts = request.decode("ascii").strip().split()
            if parts == ["STATS"]:
                generation = self.generation
                payload = json.dumps(
                    {
                        "dumps": self.dumps,
                        "events": self.events,
                        "event_errors": self.event_errors,
                        "event_mirror_active": self.events_healthy
                        and self.kernel_events_enabled,
                        "kernel_events_enabled": self.kernel_events_enabled,
                        "snapshot_requests": self.snapshot_requests,
                        "unobserved_snat_entries": len(self.unobserved_snat),
                    }
                ).encode("ascii")
            elif (
                len(parts) == 2
                and parts[0] == "SNAPSHOT"
                and parts[1] in ("all", "ipv4")
            ):
                self.snapshot_requests[parts[1]] += 1
                generation, payload = await self.get_snapshot(parts[1])
            elif (
                len(parts) in (2, 3)
                and parts[0] == "WAIT"
                and parts[1].isdigit()
                and len(parts[1]) <= 20
            ):
                milliseconds = int(parts[2]) if len(parts) == 3 else 1000
                if not 1 <= milliseconds <= 1000:
                    raise ValueError("Invalid wait duration")
                await self.wait(int(parts[1]), milliseconds / 1000)
                generation, payload = self.generation, b""
            else:
                raise ValueError("Unknown broker request")
            writer.write(f"OK {generation} {len(payload)}\n".encode("ascii"))
            writer.write(payload)
            await asyncio.wait_for(writer.drain(), timeout=2)
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError):
            with contextlib.suppress(OSError, TimeoutError):
                writer.write(b"ERROR\n")
                await asyncio.wait_for(writer.drain(), timeout=1)
        except Exception:
            logger.exception("Conntrack snapshot unavailable")
            with contextlib.suppress(OSError):
                writer.write(b"ERROR\n")
        finally:
            try:
                writer.close()
                with contextlib.suppress(OSError, TimeoutError):
                    await asyncio.wait_for(
                        writer.wait_closed(), timeout=CLOSE_TIMEOUT_SECONDS
                    )
            finally:
                self.clients -= 1
                writer.transport.abort()

    async def watch_events(self) -> None:
        while True:
            try:
                with socket.socket(
                    socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER
                ) as sock:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                    sock.bind((0, 7))
                    sock.setblocking(False)
                    await self.invalidate()
                    self.events_healthy = True
                    while True:
                        packet = await receive_event(sock)
                        count = 0
                        for kind, _flags, _seq, payload in messages(packet):
                            if kind in (2, 4):
                                raise OSError("Conntrack event loss")
                            if kind in (0x100, 0x102):
                                entry = decode_entry(payload)
                                if entry is None:
                                    continue
                                if self.pending is not None:
                                    if len(self.pending) >= MAX_PENDING_EVENTS:
                                        self.pending_overflow = True
                                    else:
                                        self.pending.append((kind, entry))
                                else:
                                    self.apply_event(kind, entry)
                                count += 1
                        if count:
                            self.events += count
                            async with self.changed:
                                self.generation += 1
                                self.changed.notify_all()
            except (OSError, ValueError, KeyError, IndexError, struct.error):
                self.event_errors += 1
                self.events_healthy = False
                await self.invalidate()
                logger.warning(
                    "Conntrack events unavailable; periodic snapshots remain enabled"
                )
                await asyncio.sleep(5)


async def main() -> None:
    if os.geteuid() != 0:
        raise PermissionError("The conntrack broker requires root")
    parent = SOCKET_PATH.parent
    metadata = parent.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o022
    ):
        raise PermissionError("Unsafe conntrack socket directory")
    if SOCKET_PATH.exists() or SOCKET_PATH.is_symlink():
        metadata = SOCKET_PATH.lstat()
        if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != 0:
            raise PermissionError("Unsafe existing conntrack socket")
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            try:
                probe.connect(str(SOCKET_PATH))
            except ConnectionRefusedError:
                SOCKET_PATH.unlink()
            else:
                raise RuntimeError("Conntrack broker already running")
    broker = SnapshotBroker()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    old_mask = os.umask(0o177)
    try:
        server = await asyncio.start_unix_server(
            broker.serve, path=str(SOCKET_PATH), limit=128
        )
    finally:
        os.umask(old_mask)
    os.chown(SOCKET_PATH, 0, grp.getgrnam("gadnet").gr_gid)
    SOCKET_PATH.chmod(0o660)
    watcher = asyncio.create_task(broker.watch_events(), name="conntrack-events")
    watcher.add_done_callback(lambda _task: stop.set())
    try:
        async with server:
            logger.info("Read-only conntrack broker started")
            await stop.wait()
    finally:
        watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher
        SOCKET_PATH.unlink(missing_ok=True)
        logger.info(
            "Stopped: dumps=%d events=%d event_errors=%d",
            broker.dumps,
            broker.events,
            broker.event_errors,
        )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
