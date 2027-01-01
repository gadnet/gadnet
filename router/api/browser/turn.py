from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import ipaddress
import os
import secrets
import socket
import struct
import time
import zlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

MAGIC_COOKIE = 0x2112A442
_FINGERPRINT_XOR = 0x5354554E

BINDING = 0x001
ALLOCATE = 0x003
REFRESH = 0x004
SEND = 0x006
DATA = 0x007
CREATE_PERMISSION = 0x008
CHANNEL_BIND = 0x009

REQUEST = 0
INDICATION = 1
SUCCESS = 2
ERROR = 3

ATTR_MAPPED_ADDRESS = 0x0001
ATTR_USERNAME = 0x0006
ATTR_MESSAGE_INTEGRITY = 0x0008
ATTR_ERROR_CODE = 0x0009
ATTR_UNKNOWN_ATTRIBUTES = 0x000A
ATTR_CHANNEL_NUMBER = 0x000C
ATTR_LIFETIME = 0x000D
ATTR_XOR_PEER_ADDRESS = 0x0012
ATTR_DATA = 0x0013
ATTR_REALM = 0x0014
ATTR_NONCE = 0x0015
ATTR_XOR_RELAYED_ADDRESS = 0x0016
ATTR_REQUESTED_ADDRESS_FAMILY = 0x0017
ATTR_EVEN_PORT = 0x0018
ATTR_REQUESTED_TRANSPORT = 0x0019
ATTR_DONT_FRAGMENT = 0x001A
ATTR_MESSAGE_INTEGRITY_SHA256 = 0x001C
ATTR_PASSWORD_ALGORITHM = 0x001D
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_RESERVATION_TOKEN = 0x0022
ATTR_PASSWORD_ALGORITHMS = 0x8002
ATTR_SOFTWARE = 0x8022
ATTR_FINGERPRINT = 0x8028

_KNOWN_REQUIRED = frozenset(
    {
        ATTR_USERNAME,
        ATTR_MESSAGE_INTEGRITY,
        ATTR_MESSAGE_INTEGRITY_SHA256,
        ATTR_PASSWORD_ALGORITHM,
        ATTR_CHANNEL_NUMBER,
        ATTR_LIFETIME,
        ATTR_XOR_PEER_ADDRESS,
        ATTR_DATA,
        ATTR_REALM,
        ATTR_NONCE,
        ATTR_REQUESTED_ADDRESS_FAMILY,
        ATTR_REQUESTED_TRANSPORT,
        ATTR_DONT_FRAGMENT,
        ATTR_EVEN_PORT,
        ATTR_RESERVATION_TOKEN,
    }
)
_EVEN_PORT_ATTEMPTS = 16

UDP_PROTOCOL = 17
PERMISSION_LIFETIME = 300.0
CHANNEL_LIFETIME = 600.0
DEFAULT_ALLOCATION_LIFETIME = 600
CHANNEL_MIN = 0x4000
CHANNEL_MAX = 0x4FFF
NONCE_LIFETIME = 3600.0
_NONCE_COOKIE = b"obMatJos2gAAA"
_MD5 = b"\x00\x01\x00\x00"
_SHA256 = b"\x00\x02\x00\x00"
_PASSWORD_ALGORITHMS = _SHA256 + _MD5
MAX_PERMISSIONS_PER_ALLOCATION = 64
_TCP_WRITE_HIGH_WATER = 1 << 20
_MEDIA_BURST_SECONDS = 0.25
_IPV4_UDP_HEADER_BYTES = 28
SECRET_KEY = "browser:turn:secret"
FEDERATION_USERNAME = "gadnet-federation"
FEDERATION_HEADER = b"GADNET-FED-TURN/1"
_FEDERATION_HEADER_SKEW = 30


def _int_setting(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(key, default, int))
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def turn_enabled() -> bool:
    return bool(_get_system_value("BROWSER_TURN_ENABLED", True, bool))


def turn_port() -> int:
    return _int_setting("BROWSER_TURN_PORT", 3478, 1024, 65535)


def credential_ttl_seconds() -> int:
    return _int_setting("BROWSER_TURN_CREDENTIAL_TTL_SECONDS", 86400, 300, 7 * 86400)


def max_allocations() -> int:
    return _int_setting("BROWSER_TURN_MAX_ALLOCATIONS", 256, 1, 4096)


def max_allocations_per_session() -> int:
    return _int_setting("BROWSER_TURN_MAX_ALLOCATIONS_PER_SESSION", 16, 1, 256)


def media_bytes_per_second() -> int:
    return _int_setting(
        "BROWSER_TURN_MEDIA_BYTES_PER_SECOND", 4 << 20, 1 << 18, 64 << 20
    )


def max_lifetime_seconds() -> int:
    return _int_setting(
        "BROWSER_TURN_ALLOCATION_LIFETIME_MAX_SECONDS", 3600, 600, 86400
    )


def federation_turn_port() -> int:
    return _int_setting("FEDERATION_TURN_PORT", 3479, 1024, 65535)


def turn_host() -> str:
    return str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan"))


def turn_advert() -> dict[str, Any]:
    return {"enabled": turn_enabled(), "port": turn_port()}


def password_for(secret: bytes, username: str) -> str:
    digest = hmac.new(secret, username.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def long_term_key(
    username: str, realm: str, password: str, *, sha256: bool = False
) -> bytes:
    material = f"{username}:{realm}:{password}".encode()
    if sha256:
        return hashlib.sha256(material).digest()
    return hashlib.md5(material, usedforsecurity=False).digest()


def parse_username(username: str) -> tuple[int, str] | None:
    expiry, sep, session_id = username.partition(":")
    if not sep or not expiry.isdigit() or not session_id or len(username) > 256:
        return None
    return int(expiry), session_id


async def load_secret() -> bytes:
    from api.core.database import db

    record = await db.get(SECRET_KEY)
    if not (isinstance(record, dict) and record.get("secret")):
        await db.set_nx(
            SECRET_KEY,
            {
                "secret": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
                "created_at": int(time.time()),
            },
        )
        record = await db.get(SECRET_KEY)
    if not (isinstance(record, dict) and record.get("secret")):
        raise RuntimeError("turn secret unavailable")
    return base64.b64decode(str(record["secret"]))


async def issue_credentials(session_id: str) -> dict[str, Any]:
    ttl = credential_ttl_seconds()
    username = f"{int(time.time()) + ttl}:{session_id}"
    secret = await load_secret()
    host = turn_host()
    port = turn_port()
    return {
        "urls": [
            f"turn:{host}:{port}?transport=udp",
            f"turn:{host}:{port}?transport=tcp",
        ],
        "username": username,
        "credential": password_for(secret, username),
        "ttl": ttl,
    }


async def federation_credentials() -> dict[str, str]:
    secret = await load_secret()
    return {
        "username": FEDERATION_USERNAME,
        "credential": password_for(secret, FEDERATION_USERNAME),
    }


def federation_header(secret: bytes, partner: str, service_id: str, now: int) -> bytes:
    body = b" ".join(
        (FEDERATION_HEADER, str(now).encode(), partner.encode(), service_id.encode())
    )
    mac = hmac.new(secret, body, hashlib.sha256).hexdigest().encode()
    return body + b" " + mac + b"\n"


def parse_federation_header(
    secret: bytes, line: bytes, now: float
) -> tuple[str, str] | None:
    parts = line.rstrip(b"\r\n").split(b" ")
    if len(parts) != 5 or parts[0] != FEDERATION_HEADER or not parts[1].isdigit():
        return None
    body = b" ".join(parts[:4])
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest().encode()
    if not hmac.compare_digest(expected, parts[4]):
        return None
    if abs(now - int(parts[1])) > _FEDERATION_HEADER_SKEW:
        return None
    try:
        return parts[2].decode("ascii"), parts[3].decode("ascii")
    except UnicodeDecodeError:
        return None


def local_address_towards(host: str) -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((host, 9))
            return str(sock.getsockname()[0])
    except OSError:
        return None


def encode_type(method: int, cls: int) -> int:
    return (
        (method & 0x000F)
        | ((method & 0x0070) << 1)
        | ((method & 0x0F80) << 2)
        | ((cls & 0x1) << 4)
        | ((cls & 0x2) << 7)
    )


def decode_type(value: int) -> tuple[int, int]:
    method = (value & 0x000F) | ((value & 0x00E0) >> 1) | ((value & 0x3E00) >> 2)
    cls = ((value & 0x0010) >> 4) | ((value & 0x0100) >> 7)
    return method, cls


@dataclass
class Message:
    method: int
    cls: int
    tid: bytes
    attrs: list[tuple[int, bytes]] = field(default_factory=list)
    raw: bytes = b""
    integrity_at: int | None = None
    integrity_sha256_at: int | None = None

    def get(self, attr: int) -> bytes | None:
        for kind, value in self.attrs:
            if kind == attr:
                return value
        return None

    def all(self, attr: int) -> list[bytes]:
        return [value for kind, value in self.attrs if kind == attr]


def parse_message(data: bytes) -> Message | None:
    if len(data) < 20 or data[0] & 0xC0:
        return None
    msg_type, length, cookie = struct.unpack_from("!HHI", data, 0)
    if cookie != MAGIC_COOKIE or length % 4 or len(data) != 20 + length:
        return None
    method, cls = decode_type(msg_type)
    msg = Message(method, cls, bytes(data[8:20]), raw=bytes(data))
    offset = 20
    seen_integrity = False
    while offset + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, offset)
        start = offset + 4
        end = start + size
        if end > len(data):
            return None
        if kind == ATTR_FINGERPRINT:
            if size != 4 or end != len(data):
                return None
            (got,) = struct.unpack_from("!I", data, start)
            if got != (zlib.crc32(data[:offset]) & 0xFFFFFFFF) ^ _FINGERPRINT_XOR:
                return None
        integrity = kind in (ATTR_MESSAGE_INTEGRITY, ATTR_MESSAGE_INTEGRITY_SHA256)
        if integrity and msg.get(kind) is not None:
            return None
        if seen_integrity and kind != ATTR_FINGERPRINT and not integrity:
            offset = start + ((size + 3) & ~3)
            continue
        if kind == ATTR_MESSAGE_INTEGRITY:
            msg.integrity_at = offset
            seen_integrity = True
        elif kind == ATTR_MESSAGE_INTEGRITY_SHA256:
            msg.integrity_sha256_at = offset
            seen_integrity = True
        msg.attrs.append((kind, bytes(data[start:end])))
        offset = start + ((size + 3) & ~3)
    if offset != len(data):
        return None
    return msg


def _releases(msg: Message) -> bool:
    raw = msg.get(ATTR_LIFETIME)
    return raw is not None and len(raw) == 4 and struct.unpack("!I", raw)[0] == 0


def _attr(kind: int, value: bytes) -> bytes:
    pad = (-len(value)) % 4
    return struct.pack("!HH", kind, len(value)) + value + b"\x00" * pad


def encode_message(
    method: int,
    cls: int,
    tid: bytes,
    attrs: list[tuple[int, bytes]],
    *,
    key: bytes | None = None,
    sha256: bool = False,
    fingerprint: bool = True,
) -> bytes:
    body = b"".join(_attr(k, v) for k, v in attrs)
    msg_type = encode_type(method, cls)
    if key is not None:
        digest = hashlib.sha256 if sha256 else hashlib.sha1
        kind = ATTR_MESSAGE_INTEGRITY_SHA256 if sha256 else ATTR_MESSAGE_INTEGRITY
        length = len(body) + 4 + digest().digest_size
        head = struct.pack("!HHI", msg_type, length, MAGIC_COOKIE) + tid
        mac = hmac.new(key, head + body, digest).digest()
        body += _attr(kind, mac)
    if fingerprint:
        length = len(body) + 8
        head = struct.pack("!HHI", msg_type, length, MAGIC_COOKIE) + tid
        crc = (zlib.crc32(head + body) & 0xFFFFFFFF) ^ _FINGERPRINT_XOR
        body += _attr(ATTR_FINGERPRINT, struct.pack("!I", crc))
    return struct.pack("!HHI", msg_type, len(body), MAGIC_COOKIE) + tid + body


def integrity_ok(msg: Message, key: bytes) -> bool:
    sha256 = msg.integrity_sha256_at is not None
    offset = msg.integrity_sha256_at if sha256 else msg.integrity_at
    if offset is None:
        return False
    kind = ATTR_MESSAGE_INTEGRITY_SHA256 if sha256 else ATTR_MESSAGE_INTEGRITY
    digest = hashlib.sha256 if sha256 else hashlib.sha1
    value = msg.get(kind)
    if value is None or len(value) != digest().digest_size:
        return False
    head = bytearray(msg.raw[:offset])
    struct.pack_into("!H", head, 2, offset - 20 + 4 + len(value))
    expected = hmac.new(key, bytes(head), digest).digest()
    return hmac.compare_digest(expected, value)


def encode_xor_address(ip: str, port: int, tid: bytes) -> bytes:
    addr = ipaddress.ip_address(ip)
    xport = port ^ (MAGIC_COOKIE >> 16)
    if addr.version == 4:
        xaddr = int(addr) ^ MAGIC_COOKIE
        return struct.pack("!BBHI", 0, 1, xport, xaddr)
    mask = int.from_bytes(struct.pack("!I", MAGIC_COOKIE) + tid, "big")
    xaddr6 = (int(addr) ^ mask).to_bytes(16, "big")
    return struct.pack("!BBH", 0, 2, xport) + xaddr6


def decode_xor_address(value: bytes, tid: bytes) -> tuple[str, int] | None:
    if len(value) < 8:
        return None
    family = value[1]
    port = struct.unpack_from("!H", value, 2)[0] ^ (MAGIC_COOKIE >> 16)
    if family == 1 and len(value) == 8:
        raw = struct.unpack_from("!I", value, 4)[0] ^ MAGIC_COOKIE
        return str(ipaddress.IPv4Address(raw)), port
    if family == 2 and len(value) == 20:
        mask = int.from_bytes(struct.pack("!I", MAGIC_COOKIE) + tid, "big")
        raw6 = int.from_bytes(value[4:20], "big") ^ mask
        return str(ipaddress.IPv6Address(raw6)), port
    return None


def error_attr(code: int, reason: str) -> tuple[int, bytes]:
    return (
        ATTR_ERROR_CODE,
        struct.pack("!HBB", 0, code // 100, code % 100) + reason.encode("utf-8"),
    )


def channel_data(channel: int, payload: bytes, *, pad: bool) -> bytes:
    frame = struct.pack("!HH", channel, len(payload)) + payload
    if pad:
        frame += b"\x00" * ((-len(payload)) % 4)
    return frame


@dataclass(frozen=True)
class FederationGrant:

    partner: str
    service_id: str
    peers: frozenset[str]
    relay_ip: str

    @property
    def session_id(self) -> str:
        return f"fed:{self.partner}:{self.service_id}"


@dataclass
class Client:

    key: tuple[Any, ...]
    address: tuple[str, int]
    send: Callable[[bytes], None]
    stream: bool
    session_id: str | None = None
    federation: FederationGrant | None = None


@dataclass
class Allocation:
    client: Client
    username: str
    session_id: str
    key: bytes
    transport: Any
    relayed: tuple[str, int]
    expires: float
    created_tid: bytes
    created_response: bytes
    permissions: dict[str, float] = field(default_factory=dict)
    permission_ports: dict[str, int] = field(default_factory=dict)
    channels: dict[int, tuple[tuple[str, int], float]] = field(default_factory=dict)
    peer_channels: dict[tuple[str, int], int] = field(default_factory=dict)
    password_algorithm: bytes | None = None


class _RelayProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: TurnServer) -> None:
        self.server = server
        self.allocation: Allocation | None = None

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        if self.allocation is not None:
            self.server.from_peer(self.allocation, data, (str(addr[0]), int(addr[1])))

    def error_received(self, exc: Exception) -> None:
        _logger.debug("turn: relay socket error: %s", exc)


class _ListenerProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: TurnServer) -> None:
        self.server = server
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        transport = self.transport
        if transport is None:
            return
        address = (str(addr[0]), int(addr[1]))
        client = Client(
            key=("udp", id(self), address),
            address=address,
            send=lambda payload: transport.sendto(payload, addr),
            stream=False,
        )
        self.server.handle(client, data)


@dataclass
class TurnStats:
    allocations: int = 0
    refused_auth: int = 0
    refused_peer: int = 0
    refused_quota: int = 0
    refused_policy: int = 0
    dropped_policy: int = 0
    dropped_bandwidth: int = 0
    to_peer: int = 0
    from_peer: int = 0

    def line(self) -> str:
        return (
            f"turn allocations={self.allocations} refused_auth={self.refused_auth} "
            f"refused_peer={self.refused_peer} refused_quota={self.refused_quota} "
            f"refused_policy={self.refused_policy} "
            f"dropped_policy={self.dropped_policy} "
            f"dropped_bandwidth={self.dropped_bandwidth} "
            f"to_peer={self.to_peer} from_peer={self.from_peer}"
        )


class TurnServer:

    def __init__(
        self,
        *,
        realm: str,
        secret: Callable[[], Awaitable[bytes]],
        session_alive: Callable[[str], Awaitable[bool | None]],
        peer_allowed: Callable[[str], bool],
        relay_ip: Callable[[], str | None],
        relay_bind: str = "0.0.0.0",  # noqa: S104
        allocation_policy: Callable[[str, str], Awaitable[bool]] | None = None,
        peer_policy: Callable[[str, int, Allocation], bool] | None = None,
        federation_grant: (
            Callable[[str, str], Awaitable[FederationGrant | None]] | None
        ) = None,
    ) -> None:
        self.realm = realm
        self._federation_grant = federation_grant
        self._federation_servers: list[asyncio.Server] = []
        self._secret = secret
        self._session_alive = session_alive
        self._peer_allowed = peer_allowed
        self._allocation_policy = allocation_policy
        self._peer_policy = peer_policy
        self._relay_ip = relay_ip
        self._relay_bind = relay_bind
        self._nonce_key = secrets.token_bytes(32)
        self.allocations: dict[tuple[Any, ...], Allocation] = {}
        self.stats = TurnStats()
        self._listeners: list[asyncio.DatagramTransport] = []
        self._tasks: set[asyncio.Task[Any]] = set()
        self._alive_cache: dict[str, tuple[float, bool]] = {}
        self._media_rate = media_bytes_per_second()
        self._media_until: dict[str, float] = {}

    async def serve_udp(self, host: str, port: int) -> None:
        loop = asyncio.get_running_loop()
        hosts = [host]
        if host in ("0.0.0.0", ""):  # noqa: S104
            hosts.append("::")
        for h in hosts:
            family = socket.AF_INET6 if ":" in h else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM)
            try:
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((h, port))
            except OSError as exc:
                sock.close()
                if h == "::":
                    _logger.info("turn: no IPv6 listener: %s", exc)
                    continue
                raise
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _ListenerProtocol(self), sock=sock
            )
            self._listeners.append(transport)

    async def serve_federation(self, host: str, port: int) -> None:
        server = await asyncio.start_server(self._federation_stream, host, port)
        self._federation_servers.append(server)

    async def _grant(self, partner: str, service_id: str) -> FederationGrant | None:
        if self._federation_grant is None:
            return None
        try:
            return await self._federation_grant(partner, service_id)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("turn: federation grant failed: %s", exc)
            return None

    async def _federation_stream(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), 10)
            parsed = parse_federation_header(await self._secret(), line, time.time())
            grant = await self._grant(*parsed) if parsed else None
            if grant is None:
                self.stats.refused_auth += 1
                return
            await self.serve_stream(
                reader,
                writer,
                address=("127.0.0.1", 0),
                session_id=grant.session_id,
                idle_seconds=float(DEFAULT_ALLOCATION_LIFETIME),
                federation=grant,
            )
        except (TimeoutError, ConnectionError, ValueError, RuntimeError):
            return
        finally:
            writer.close()

    async def close(self) -> None:
        for server in self._federation_servers:
            server.close()
        self._federation_servers.clear()
        for transport in self._listeners:
            transport.close()
        self._listeners.clear()
        for alloc in list(self.allocations.values()):
            self._drop(alloc)
        self._media_until.clear()
        for task in list(self._tasks):
            task.cancel()

    async def serve_stream(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        address: tuple[str, int],
        session_id: str | None,
        idle_seconds: float,
        federation: FederationGrant | None = None,
    ) -> None:

        def send(payload: bytes) -> None:
            transport = writer.transport
            if transport.is_closing():
                return
            if transport.get_write_buffer_size() > _TCP_WRITE_HIGH_WATER:
                return
            writer.write(payload)

        client = Client(
            key=("tcp", id(writer)),
            address=address,
            send=send,
            stream=True,
            session_id=session_id,
            federation=federation,
        )
        try:
            while True:
                head = await asyncio.wait_for(reader.readexactly(4), idle_seconds)
                if head[0] & 0xC0 == 0:
                    length = struct.unpack_from("!H", head, 2)[0]
                    rest = await asyncio.wait_for(
                        reader.readexactly(16 + length), idle_seconds
                    )
                    self.handle(client, head + rest)
                elif head[0] & 0xC0 == 0x40:
                    length = struct.unpack_from("!H", head, 2)[0]
                    padded = length + ((-length) % 4)
                    rest = await asyncio.wait_for(
                        reader.readexactly(padded), idle_seconds
                    )
                    self.handle(client, head + rest[:length])
                else:
                    return
                with contextlib.suppress(ConnectionError):
                    await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            return
        finally:
            alloc = self.allocations.get(client.key)
            if alloc is not None:
                self._drop(alloc)

    def handle(self, client: Client, data: bytes) -> None:
        if len(data) >= 4 and data[0] & 0xC0 == 0x40:
            self._channel_from_client(client, data)
            return
        msg = parse_message(data)
        if msg is None:
            return
        if msg.cls == INDICATION:
            if msg.method == SEND:
                self._send_indication(client, msg)
            return
        if msg.cls != REQUEST:
            return
        if msg.method == BINDING:
            self._reply(
                client,
                msg,
                [
                    (
                        ATTR_XOR_MAPPED_ADDRESS,
                        encode_xor_address(*client.address, msg.tid),
                    )
                ],
            )
            return
        if msg.method not in (ALLOCATE, REFRESH, CREATE_PERMISSION, CHANNEL_BIND):
            self._error(client, msg, 400, "Bad Request")
            return
        unknown = [
            kind
            for kind, _ in msg.attrs
            if kind < 0x8000 and kind not in _KNOWN_REQUIRED
        ]
        if unknown:
            self._error(
                client,
                msg,
                420,
                "Unknown Attribute",
                extra=[
                    (
                        ATTR_UNKNOWN_ATTRIBUTES,
                        b"".join(struct.pack("!H", k) for k in unknown),
                    )
                ],
            )
            return
        task = asyncio.ensure_future(self._authenticated(client, msg))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _nonce(self, client: Client) -> bytes:
        stamp = f"{int(time.time() + NONCE_LIFETIME):016x}".encode()
        signed = _NONCE_COOKIE + stamp
        return signed + self._nonce_mac(client, signed)

    def _nonce_mac(self, client: Client, signed: bytes) -> bytes:
        ip, port = client.address
        data = signed + f"|{ip}|{port}".encode()
        return hmac.new(self._nonce_key, data, hashlib.sha256).hexdigest()[:24].encode()

    def _nonce_ok(self, client: Client, nonce: bytes) -> bool:
        if len(nonce) != len(_NONCE_COOKIE) + 16 + 24 or not nonce.startswith(
            _NONCE_COOKIE
        ):
            return False
        signed, mac = nonce[:-24], nonce[-24:]
        try:
            expires = int(signed[len(_NONCE_COOKIE) :], 16)
        except ValueError:
            return False
        return expires > time.time() and hmac.compare_digest(
            self._nonce_mac(client, signed), mac
        )

    def _challenge(self, client: Client, msg: Message, code: int, reason: str) -> None:
        self._error(
            client,
            msg,
            code,
            reason,
            extra=[
                (ATTR_REALM, self.realm.encode()),
                (ATTR_NONCE, self._nonce(client)),
                (ATTR_PASSWORD_ALGORITHMS, _PASSWORD_ALGORITHMS),
            ],
        )

    async def _alive(self, session_id: str) -> bool:
        now = time.monotonic()
        cached = self._alive_cache.get(session_id)
        if cached and cached[0] > now:
            return cached[1]
        try:
            answer = await self._session_check(session_id)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("turn: session check failed: %s", exc)
            answer = None
        alive = bool(answer)
        if answer is not None:
            if len(self._alive_cache) > 4096:
                self._alive_cache.clear()
            self._alive_cache[session_id] = (now + 30.0, alive)
        return alive

    async def _session_check(self, session_id: str) -> bool | None:
        if session_id.startswith("fed:"):
            _, partner, service_id = session_id.split(":", 2)
            return await self._grant(partner, service_id) is not None
        return await self._session_alive(session_id)

    async def _authenticated(self, client: Client, msg: Message) -> None:
        try:
            await self._authenticated_inner(client, msg)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("turn: request failed: %s", exc)
            self._error(client, msg, 500, "Server Error")

    async def _authenticated_inner(self, client: Client, msg: Message) -> None:
        if msg.integrity_at is None and msg.integrity_sha256_at is None:
            self._challenge(client, msg, 401, "Unauthorized")
            return
        username_raw = msg.get(ATTR_USERNAME)
        realm = msg.get(ATTR_REALM)
        nonce = msg.get(ATTR_NONCE)
        if username_raw is None or realm is None or nonce is None:
            self._error(client, msg, 400, "Bad Request")
            return
        username = username_raw.decode("utf-8", "replace")
        if client.federation is not None:
            parsed = (
                (2**62, client.federation.session_id)
                if username == FEDERATION_USERNAME
                else None
            )
        else:
            parsed = (
                None if username == FEDERATION_USERNAME else parse_username(username)
            )
        if parsed is None or realm.decode("utf-8", "replace") != self.realm:
            self.stats.refused_auth += 1
            self._challenge(client, msg, 401, "Unauthorized")
            return
        expiry, session_id = parsed
        alloc = self.allocations.get(client.key)
        algorithm = msg.get(ATTR_PASSWORD_ALGORITHM)
        advertised = msg.get(ATTR_PASSWORD_ALGORITHMS)
        if algorithm is not None or advertised is not None:
            cached = (
                advertised is None
                and alloc is not None
                and alloc.username == username
                and alloc.password_algorithm == algorithm
            )
            if algorithm not in (_MD5, _SHA256) or not (
                cached or advertised == _PASSWORD_ALGORITHMS
            ):
                self._error(client, msg, 400, "Bad Request")
                return
        secret = await self._secret()
        key = long_term_key(
            username,
            self.realm,
            password_for(secret, username),
            sha256=algorithm == _SHA256,
        )
        if not integrity_ok(msg, key):
            self.stats.refused_auth += 1
            self._challenge(client, msg, 401, "Unauthorized")
            return
        if not self._nonce_ok(client, nonce):
            self._challenge(client, msg, 438, "Stale Nonce")
            return
        alloc = self.allocations.get(client.key)
        if alloc is not None and (
            alloc.username != username or alloc.password_algorithm != algorithm
        ):
            self._error(client, msg, 441, "Wrong Credentials", key=key)
            return
        if client.session_id is not None and client.session_id != session_id:
            self.stats.refused_auth += 1
            self._error(client, msg, 441, "Wrong Credentials", key=key)
            return
        if not await self._alive(session_id):
            self.stats.refused_auth += 1
            self._challenge(client, msg, 401, "Unauthorized")
            return
        if expiry <= time.time() and not (msg.method == ALLOCATE and alloc is not None):
            if not (msg.method == REFRESH and alloc is not None and _releases(msg)):
                self.stats.refused_auth += 1
                self._challenge(client, msg, 401, "Unauthorized")
                return
        if msg.method == ALLOCATE:
            await self._allocate(client, msg, username, session_id, key)
        elif alloc is None:
            self._error(client, msg, 437, "Allocation Mismatch", key=key)
        elif msg.method == REFRESH:
            self._refresh(client, msg, alloc)
        elif msg.method == CREATE_PERMISSION:
            self._create_permission(client, msg, alloc)
        else:
            self._channel_bind(client, msg, alloc)

    def _reply_to_existing_allocation(
        self,
        client: Client,
        msg: Message,
        existing: Allocation,
        username: str,
        key: bytes,
    ) -> None:
        if existing.username != username or existing.password_algorithm != msg.get(
            ATTR_PASSWORD_ALGORITHM
        ):
            self._error(client, msg, 441, "Wrong Credentials", key=key)
        elif existing.created_tid == msg.tid:
            client.send(existing.created_response)
        else:
            self._error(client, msg, 437, "Allocation Mismatch", key=key)

    def _lifetime(self, msg: Message) -> int:
        raw = msg.get(ATTR_LIFETIME)
        wanted = (
            struct.unpack("!I", raw)[0]
            if raw is not None and len(raw) == 4
            else DEFAULT_ALLOCATION_LIFETIME
        )
        return min(max(wanted, DEFAULT_ALLOCATION_LIFETIME), max_lifetime_seconds())

    async def _allocate(
        self, client: Client, msg: Message, username: str, session_id: str, key: bytes
    ) -> None:
        existing = self.allocations.get(client.key)
        if existing is not None:
            self._reply_to_existing_allocation(client, msg, existing, username, key)
            return
        transport_attr = msg.get(ATTR_REQUESTED_TRANSPORT)
        if transport_attr is None or len(transport_attr) != 4:
            self._error(client, msg, 400, "Bad Request", key=key)
            return
        if transport_attr[0] != UDP_PROTOCOL:
            self._error(client, msg, 442, "Unsupported Transport Protocol", key=key)
            return
        family = msg.get(ATTR_REQUESTED_ADDRESS_FAMILY)
        even_port = msg.get(ATTR_EVEN_PORT)
        if msg.get(ATTR_RESERVATION_TOKEN) is not None:
            if even_port is not None or family is not None:
                self._error(client, msg, 400, "Bad Request", key=key)
            else:
                self._error(client, msg, 508, "Insufficient Capacity", key=key)
            return
        if family is not None and (len(family) != 4 or family[0] != 1):
            self._error(client, msg, 440, "Address Family not Supported", key=key)
            return
        if even_port is not None:
            if len(even_port) != 1:
                self._error(client, msg, 400, "Bad Request", key=key)
                return
            if even_port[0] & 0x80:
                self._error(client, msg, 508, "Insufficient Capacity", key=key)
                return
        if self._allocation_quota_exceeded(client, msg, session_id, key):
            return
        grant = client.federation
        if (
            grant is None
            and self._allocation_policy is not None
            and not await self._allocation_policy(client.address[0], session_id)
        ):
            self.stats.refused_policy += 1
            self._error(client, msg, 403, "Forbidden", key=key)
            return
        relay_ip = grant.relay_ip if grant is not None else self._relay_ip()
        if not relay_ip:
            self._error(client, msg, 508, "Insufficient Capacity", key=key)
            return
        if grant is not None:
            bound = await self._bind_relay(
                even=even_port is not None, bind=grant.relay_ip
            )
        else:
            bound = await self._bind_relay(even=even_port is not None)
        if bound is None:
            self._error(client, msg, 508, "Insufficient Capacity", key=key)
            return
        transport, protocol = bound
        if msg.get(ATTR_DONT_FRAGMENT) is not None:
            sock = transport.get_extra_info("socket")
            with contextlib.suppress(OSError, AttributeError):
                sock.setsockopt(socket.IPPROTO_IP, 10, 2)
        existing = self.allocations.get(client.key)
        if existing is not None:
            transport.close()
            self._reply_to_existing_allocation(client, msg, existing, username, key)
            return
        if self._allocation_quota_exceeded(client, msg, session_id, key):
            transport.close()
            return
        port = int(transport.get_extra_info("sockname")[1])
        lifetime = self._lifetime(msg)
        response = encode_message(
            ALLOCATE,
            SUCCESS,
            msg.tid,
            [
                (ATTR_XOR_RELAYED_ADDRESS, encode_xor_address(relay_ip, port, msg.tid)),
                (ATTR_LIFETIME, struct.pack("!I", lifetime)),
                (
                    ATTR_XOR_MAPPED_ADDRESS,
                    encode_xor_address(*client.address, msg.tid),
                ),
            ],
            key=key,
            sha256=msg.get(ATTR_PASSWORD_ALGORITHM) is not None,
        )
        alloc = Allocation(
            client=client,
            username=username,
            session_id=session_id,
            key=key,
            transport=transport,
            relayed=(relay_ip, port),
            expires=time.monotonic() + lifetime,
            created_tid=msg.tid,
            created_response=response,
            password_algorithm=msg.get(ATTR_PASSWORD_ALGORITHM),
        )
        protocol.allocation = alloc
        self.allocations[client.key] = alloc
        self.stats.allocations += 1
        client.send(response)

    def _allocation_quota_exceeded(
        self, client: Client, msg: Message, session_id: str, key: bytes
    ) -> bool:
        if len(self.allocations) >= max_allocations():
            code, reason = 508, "Insufficient Capacity"
        elif (
            sum(a.session_id == session_id for a in self.allocations.values())
            >= max_allocations_per_session()
        ):
            code, reason = 486, "Allocation Quota Reached"
        else:
            return False
        self.stats.refused_quota += 1
        self._error(client, msg, code, reason, key=key)
        return True

    async def _bind_relay(
        self, *, even: bool, bind: str | None = None
    ) -> tuple[asyncio.DatagramTransport, _RelayProtocol] | None:
        loop = asyncio.get_running_loop()
        for _ in range(_EVEN_PORT_ATTEMPTS if even else 1):
            protocol = _RelayProtocol(self)

            def factory(made: _RelayProtocol = protocol) -> _RelayProtocol:
                return made

            transport, _ = await loop.create_datagram_endpoint(
                factory, local_addr=(bind or self._relay_bind, 0)
            )
            if not even or int(transport.get_extra_info("sockname")[1]) % 2 == 0:
                return transport, protocol
            transport.close()
        return None

    def _refresh(self, client: Client, msg: Message, alloc: Allocation) -> None:
        if _releases(msg):
            self._drop(alloc)
            lifetime = 0
        else:
            lifetime = self._lifetime(msg)
            alloc.expires = time.monotonic() + lifetime
        self._reply(
            client, msg, [(ATTR_LIFETIME, struct.pack("!I", lifetime))], key=alloc.key
        )

    def _peer(self, msg: Message, value: bytes) -> tuple[str, int] | None:
        return decode_xor_address(value, msg.tid)

    def _check_peer(
        self, client: Client, msg: Message, alloc: Allocation, value: bytes
    ) -> tuple[str, int] | None:
        peer = self._peer(msg, value)
        if peer is None:
            self._error(client, msg, 400, "Bad Request", key=alloc.key)
            return None
        if ":" in peer[0]:
            self._error(client, msg, 443, "Peer Address Family Mismatch", key=alloc.key)
            return None
        grant = alloc.client.federation
        if grant is not None:
            if peer[0] not in grant.peers:
                self.stats.refused_peer += 1
                self._error(client, msg, 403, "Forbidden", key=alloc.key)
                return None
            return peer
        if not self._peer_allowed(peer[0]):
            self.stats.refused_peer += 1
            self._error(client, msg, 403, "Forbidden", key=alloc.key)
            return None
        if self._peer_policy is not None and not self._peer_policy(
            peer[0], peer[1], alloc
        ):
            self.stats.refused_policy += 1
            self._error(client, msg, 403, "Forbidden", key=alloc.key)
            return None
        return peer

    def _create_permission(
        self, client: Client, msg: Message, alloc: Allocation
    ) -> None:
        values = msg.all(ATTR_XOR_PEER_ADDRESS)
        if not values:
            self._error(client, msg, 400, "Bad Request", key=alloc.key)
            return
        peers = []
        for value in values:
            peer = self._check_peer(client, msg, alloc, value)
            if peer is None:
                return
            peers.append(peer)
        fresh = {ip for ip, _ in peers if ip not in alloc.permissions}
        if len(alloc.permissions) + len(fresh) > MAX_PERMISSIONS_PER_ALLOCATION:
            self.stats.refused_quota += 1
            self._error(client, msg, 508, "Insufficient Capacity", key=alloc.key)
            return
        until = time.monotonic() + PERMISSION_LIFETIME
        for ip, port in peers:
            alloc.permissions[ip] = until
            alloc.permission_ports[ip] = port
        self._reply(client, msg, [], key=alloc.key)

    def _channel_bind(self, client: Client, msg: Message, alloc: Allocation) -> None:
        raw_channel = msg.get(ATTR_CHANNEL_NUMBER)
        value = msg.get(ATTR_XOR_PEER_ADDRESS)
        if raw_channel is None or len(raw_channel) != 4 or value is None:
            self._error(client, msg, 400, "Bad Request", key=alloc.key)
            return
        channel = struct.unpack_from("!H", raw_channel, 0)[0]
        if not CHANNEL_MIN <= channel <= CHANNEL_MAX:
            self._error(client, msg, 400, "Bad Request", key=alloc.key)
            return
        peer = self._check_peer(client, msg, alloc, value)
        if peer is None:
            return
        bound = alloc.channels.get(channel)
        other = alloc.peer_channels.get(peer)
        if (bound is not None and bound[0] != peer) or (
            other is not None and other != channel
        ):
            self._error(client, msg, 400, "Bad Request", key=alloc.key)
            return
        if peer[0] not in alloc.permissions and (
            len(alloc.permissions) >= MAX_PERMISSIONS_PER_ALLOCATION
        ):
            self.stats.refused_quota += 1
            self._error(client, msg, 508, "Insufficient Capacity", key=alloc.key)
            return
        now = time.monotonic()
        alloc.channels[channel] = (peer, now + CHANNEL_LIFETIME)
        alloc.peer_channels[peer] = channel
        alloc.permissions[peer[0]] = now + PERMISSION_LIFETIME
        self._reply(client, msg, [], key=alloc.key)

    def _permitted(self, alloc: Allocation, ip: str) -> bool:
        until = alloc.permissions.get(ip)
        return until is not None and min(alloc.expires, until) > time.monotonic()

    def _consume_media_budget(self, session_id: str, size: int) -> bool:
        now = time.monotonic()
        start = max(now, self._media_until.get(session_id, now))
        until = start + (size + _IPV4_UDP_HEADER_BYTES) / self._media_rate
        if until > now + _MEDIA_BURST_SECONDS:
            self.stats.dropped_bandwidth += 1
            return False
        self._media_until[session_id] = until
        return True

    def _send_indication(self, client: Client, msg: Message) -> None:
        alloc = self.allocations.get(client.key)
        value = msg.get(ATTR_XOR_PEER_ADDRESS)
        data = msg.get(ATTR_DATA)
        if alloc is None or value is None or data is None:
            return
        peer = self._peer(msg, value)
        if peer is None or not self._permitted(alloc, peer[0]):
            return
        if not self._consume_media_budget(alloc.session_id, len(data)):
            return
        alloc.transport.sendto(data, peer)
        self.stats.to_peer += 1

    def _channel_from_client(self, client: Client, data: bytes) -> None:
        alloc = self.allocations.get(client.key)
        if alloc is None:
            return
        channel, length = struct.unpack_from("!HH", data, 0)
        if len(data) < 4 + length:
            return
        bound = alloc.channels.get(channel)
        if bound is None or bound[1] <= time.monotonic():
            return
        peer = bound[0]
        if not self._permitted(alloc, peer[0]):
            return
        if not self._consume_media_budget(alloc.session_id, length):
            return
        alloc.transport.sendto(data[4 : 4 + length], peer)
        self.stats.to_peer += 1

    def from_peer(self, alloc: Allocation, data: bytes, peer: tuple[str, int]) -> None:
        if self.allocations.get(alloc.client.key) is not alloc:
            return
        if not self._permitted(alloc, peer[0]):
            return
        if not self._consume_media_budget(alloc.session_id, len(data)):
            return
        self.stats.from_peer += 1
        channel = alloc.peer_channels.get(peer)
        if channel is not None:
            bound = alloc.channels.get(channel)
            if bound is not None and bound[1] > time.monotonic():
                alloc.client.send(channel_data(channel, data, pad=alloc.client.stream))
                return
        tid = os.urandom(12)
        alloc.client.send(
            encode_message(
                DATA,
                INDICATION,
                tid,
                [
                    (ATTR_XOR_PEER_ADDRESS, encode_xor_address(*peer, tid)),
                    (ATTR_DATA, data),
                ],
                fingerprint=False,
            )
        )

    def _reply(
        self,
        client: Client,
        msg: Message,
        attrs: list[tuple[int, bytes]],
        *,
        key: bytes | None = None,
    ) -> None:
        client.send(
            encode_message(
                msg.method,
                SUCCESS,
                msg.tid,
                attrs,
                key=key,
                sha256=msg.get(ATTR_PASSWORD_ALGORITHM) is not None,
            )
        )

    def _error(
        self,
        client: Client,
        msg: Message,
        code: int,
        reason: str,
        *,
        extra: list[tuple[int, bytes]] | None = None,
        key: bytes | None = None,
    ) -> None:
        attrs = [error_attr(code, reason), *(extra or [])]
        client.send(
            encode_message(
                msg.method,
                ERROR,
                msg.tid,
                attrs,
                key=key,
                sha256=msg.get(ATTR_PASSWORD_ALGORITHM) is not None,
            )
        )

    def _drop(self, alloc: Allocation) -> None:
        if self.allocations.get(alloc.client.key) is alloc:
            del self.allocations[alloc.client.key]
        with contextlib.suppress(Exception):
            alloc.transport.close()

    def drop_session(self, session_id: str) -> int:
        gone = [a for a in self.allocations.values() if a.session_id == session_id]
        for alloc in gone:
            self._drop(alloc)
        self._alive_cache.pop(session_id, None)
        return len(gone)

    async def sweep(self) -> None:
        now = time.monotonic()
        self._media_until = {
            session: until
            for session, until in self._media_until.items()
            if until > now
        }
        for alloc in list(self.allocations.values()):
            if alloc.expires <= now:
                self._drop(alloc)
                continue
            for ip, until in list(alloc.permissions.items()):
                if until <= now or not self._policy_keeps(
                    ip, alloc.permission_ports.get(ip, 0), alloc
                ):
                    del alloc.permissions[ip]
                    alloc.permission_ports.pop(ip, None)
            for channel, (peer, until) in list(alloc.channels.items()):
                if until <= now or not self._policy_keeps(peer[0], peer[1], alloc):
                    del alloc.channels[channel]
                    alloc.peer_channels.pop(peer, None)
        if self._allocation_policy is not None:
            for alloc in list(self.allocations.values()):
                if alloc.client.federation is not None:
                    continue
                try:
                    keep = await self._allocation_policy(
                        alloc.client.address[0], alloc.session_id
                    )
                except Exception:  # noqa: BLE001
                    keep = True
                if not keep:
                    self.stats.dropped_policy += 1
                    self._drop(alloc)
        sessions = {a.session_id for a in self.allocations.values()}
        for session_id in sessions:
            self._alive_cache.pop(session_id, None)
            if session_id.startswith("fed:"):
                await self._sweep_federation(session_id)
                continue
            try:
                answer = await self._session_alive(session_id)
            except Exception:  # noqa: BLE001
                answer = None
            if answer is False:
                self.drop_session(session_id)

    async def _sweep_federation(self, session_id: str) -> None:
        _, partner, service_id = session_id.split(":", 2)
        grant = await self._grant(partner, service_id)
        for alloc in [
            a for a in self.allocations.values() if a.session_id == session_id
        ]:
            old = alloc.client.federation
            if grant is None or old is None or grant.relay_ip != old.relay_ip:
                self.stats.dropped_policy += 1
                self._drop(alloc)
                continue
            alloc.client.federation = grant
            for ip in [ip for ip in alloc.permissions if ip not in grant.peers]:
                del alloc.permissions[ip]
                alloc.permission_ports.pop(ip, None)
            for channel, (peer, _until) in list(alloc.channels.items()):
                if peer[0] not in grant.peers:
                    del alloc.channels[channel]
                    alloc.peer_channels.pop(peer, None)

    def _policy_keeps(self, ip: str, port: int, alloc: Allocation) -> bool:
        if self._peer_policy is None or alloc.client.federation is not None:
            return True
        try:
            return bool(self._peer_policy(ip, port, alloc))
        except Exception:  # noqa: BLE001
            return True

    async def supervise(self, interval: float) -> None:
        while True:
            await asyncio.sleep(interval)
            try:
                await self.sweep()
            except Exception as exc:  # noqa: BLE001
                _logger.warning("turn: sweep failed: %s", exc)


def wan_ipv4() -> str | None:
    import psutil

    from .gateway import _wan_interface

    wan = _wan_interface()
    for name, addrs in psutil.net_if_addrs().items():
        if wan and name != wan:
            continue
        for a in addrs:
            if a.family == socket.AF_INET:
                try:
                    ip = ipaddress.IPv4Address(a.address)
                except ValueError:
                    continue
                if not ip.is_loopback and not ip.is_link_local:
                    return str(ip)
    return None


def is_turn_target(host: str, port: int) -> bool:
    if port != turn_port() or not turn_enabled():
        return False
    name = host.strip("[]").rstrip(".").lower()
    try:
        from ..core.config import router_host_names

        names = {n.lower() for n in router_host_names()}
    except Exception:  # noqa: BLE001
        names = set()
    names.add(turn_host().lower())
    if name in names:
        return True
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        return False
    try:
        import psutil

        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                with contextlib.suppress(ValueError):
                    if ipaddress.ip_address(a.address.split("%", 1)[0]) == addr:
                        return True
    except Exception:  # noqa: BLE001
        return False
    return False
