#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import base64
import contextlib
import functools
import hashlib
import ipaddress
import logging
import os
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass, field
from typing import Any

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)
_PROCESS_NAME = "gadnet-browser-gateway"

MAX_HEAD_BYTES = 16 * 1024
_REQUEST_LINE = re.compile(r"^([A-Z]{3,10}) (\S+) HTTP/1\.([01])$")
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_HOSTPORT = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[^:\[\]/\s]+):(\d{1,5})$")
_HOST_FIELD = re.compile(
    r"(\[[0-9A-Fa-f:.]+\]|(?:[A-Za-z0-9._~!$&'()*+;=,-]|%[0-9A-Fa-f]{2})+)"
    r"(?::([0-9]{0,5}))?"
)
_HOP_BY_HOP = {
    "proxy-authorization",
    "proxy-connection",
    "proxy-authenticate",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
_VIA_RECEIVED_BY = "gadnet-gateway"
_RESPONSE_LINE = re.compile(rb"HTTP/(1\.[01]) ([1-5][0-9]{2})(?: [^\r\n]*)?")


def _int_setting(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(key, default, int))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def gateway_enabled() -> bool:
    return bool(_get_system_value("BROWSER_GATEWAY_ENABLED", True, bool))


def gateway_port() -> int:
    return _int_setting("BROWSER_GATEWAY_PORT", 8446, 1024, 65535)


def allowed_ports() -> frozenset[int]:
    raw = str(_get_system_value("BROWSER_GATEWAY_ALLOWED_PORTS", "80,443"))
    ports: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit() and 1 <= int(part) <= 65535:
            ports.add(int(part))
    return frozenset(ports or {80, 443})


def verdict_ttl_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_VERDICT_TTL_SECONDS", 60, 5, 3600)


def inputs_ttl_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_INPUTS_TTL_SECONDS", 30, 5, 3600)


def dns_cache_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_DNS_CACHE_SECONDS", 30, 0, 300)


def dns_cache_max_entries() -> int:
    return _int_setting("BROWSER_GATEWAY_DNS_CACHE_MAX", 2048, 16, 65536)


def dns_threads() -> int:
    return _int_setting("BROWSER_GATEWAY_DNS_THREADS", 8, 1, 64)


def connect_stagger_ms() -> int:
    return _int_setting("BROWSER_GATEWAY_CONNECT_STAGGER_MS", 250, 0, 5000)


def auth_ttl_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_AUTH_TTL_SECONDS", 20, 1, 300)


def max_connections() -> int:
    return _int_setting("BROWSER_GATEWAY_MAX_CONNECTIONS", 512, 16, 8192)


def idle_timeout_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_IDLE_TIMEOUT_SECONDS", 300, 10, 3600)


def connect_timeout_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_CONNECT_TIMEOUT_SECONDS", 15, 2, 120)


def max_connections_per_ip() -> int:
    return _int_setting("BROWSER_GATEWAY_MAX_CONN_PER_IP", 64, 1, 8192)


def head_timeout_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_HEAD_TIMEOUT_SECONDS", 10, 1, 120)


def refusal_log_interval_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_REFUSAL_LOG_INTERVAL_SECONDS", 60, 0, 3600)


def tunnel_max_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_TUNNEL_MAX_SECONDS", 3600, 60, 86400)


def revalidate_seconds() -> int:
    return _int_setting("BROWSER_GATEWAY_REVALIDATE_SECONDS", 30, 5, 600)


def allow_ip_literals() -> bool:
    return bool(_get_system_value("BROWSER_GATEWAY_ALLOW_IP_LITERALS", False, bool))


def gateway_advert() -> dict[str, Any]:
    hostname = str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan"))
    return {
        "enabled": gateway_enabled(),
        "host": hostname,
        "port": gateway_port(),
        "allowed_ports": sorted(allowed_ports()),
        "turn": _turn_advert(),
    }


def _turn_advert() -> dict[str, Any]:
    from .turn import turn_advert

    return turn_advert()


@dataclass
class Principal:
    username: str
    session_id: str
    user_uuid: str | None = None
    via: str = "token"
    serial: str | None = None
    key_thumbprint: str | None = None


class Authenticator:

    def __init__(self) -> None:
        self._cache: dict[str, tuple[float, Principal | None]] = {}
        self._cert_cache: dict[str, tuple[float, Principal | None]] = {}

    def forget_session(self, session_id: str) -> None:
        for cache in (self._cache, self._cert_cache):
            for key, (_until, principal) in list(cache.items()):
                if principal is not None and principal.session_id == session_id:
                    cache.pop(key, None)

    async def principal_alive(self, principal: Principal) -> bool | None:
        from . import store

        try:
            if principal.via == "certificate":
                from .certs import session_for_serial

                session = await session_for_serial(
                    principal.serial or "", expected_thumbprint=principal.key_thumbprint
                )
                return (
                    session is not None
                    and session.get("session_id") == principal.session_id
                )
            session = await store.get_session(principal.session_id)
            return session is not None and await store.session_identity_is_active(
                session
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("gateway: session check failed: %s", exc)
            return None

    async def note_alive(self, principal: Principal, ip: str | None) -> None:
        if principal.via != "certificate":
            return
        from . import store

        await store.touch_session_throttled(principal.session_id, ip)

    async def from_certificate(
        self, ssl_object: Any, ip: str | None = None
    ) -> Principal | None:
        try:
            der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
        except Exception:
            der = None
        if not der:
            return None
        key = hashlib.sha256(der + b"|" + str(ip or "").encode()).hexdigest()
        now = time.monotonic()
        cached = self._cert_cache.get(key)
        if cached and cached[0] > now:
            principal = cached[1]
            if principal is None:
                return None
            try:
                from .certs import session_for_serial

                session = await session_for_serial(
                    principal.serial or "", expected_thumbprint=principal.key_thumbprint
                )
                live = (
                    session is not None
                    and session.get("session_id") == principal.session_id
                )
            except Exception as exc:  # noqa: BLE001
                _logger.debug("gateway: certificate liveness check failed: %s", exc)
                live = False
            if live:
                return principal
            self._cert_cache.pop(key, None)
            return None
        principal, definitive = await self._verify_certificate(der)
        if definitive:
            if len(self._cert_cache) > 4096:
                self._cert_cache.clear()
            self._cert_cache[key] = (now + auth_ttl_seconds(), principal)
        return principal

    async def _verify_certificate(self, der: bytes) -> tuple[Principal | None, bool]:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            from cryptography.x509.oid import NameOID

            from ..certificates import certificate_manager
            from .certs import (
                HOUSEHOLD_OU,
                certificate_key_thumbprint,
                session_for_serial,
            )

            cert = x509.load_der_x509_certificate(der)
            units = [
                a.value
                for a in cert.subject.get_attributes_for_oid(
                    NameOID.ORGANIZATIONAL_UNIT_NAME
                )
            ]
            if HOUSEHOLD_OU not in units:
                return None, True
            thumbprint = certificate_key_thumbprint(cert)
            if thumbprint is None:
                return None, True
            serial = str(cert.serial_number)
            session = await session_for_serial(serial, expected_thumbprint=thumbprint)
            if session is None:
                return None, True
            pem = cert.public_bytes(serialization.Encoding.PEM).decode()
            if not await certificate_manager.verify_certificate(
                pem, str(session["username"])
            ):
                return None, True
            return (
                Principal(
                    username=str(session["username"]),
                    session_id=str(session["session_id"]),
                    user_uuid=session.get("user_uuid"),
                    via="certificate",
                    serial=serial,
                    key_thumbprint=thumbprint,
                ),
                True,
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("gateway: peer certificate not usable: %s", exc)
            return None, False

    async def from_header(self, value: str | None, ip: str | None) -> Principal | None:
        token = _token_from_header(value)
        if not token:
            return None
        from . import store

        key = hashlib.sha256(
            f"{token}|{store.normalise_client_ip(ip) or ''}".encode()
        ).hexdigest()
        now = time.monotonic()
        cached = self._cache.get(key)
        if cached and cached[0] > now:
            if cached[1] is None:
                return None
            try:
                live = await store.tunnel_token_live(token)
            except Exception as exc:  # noqa: BLE001
                _logger.debug("gateway: token liveness check failed: %s", exc)
                live = False
            if live:
                return cached[1]
            self._cache.pop(key, None)
            return None

        try:
            resolved = await store.verify_tunnel_token(token, ip)
        except store.TokenAddressMismatch:
            resolved = None
        principal = (
            Principal(
                username=str(resolved["username"]),
                session_id=str(resolved["session_id"]),
                user_uuid=resolved.get("user_uuid"),
            )
            if resolved
            else None
        )
        if len(self._cache) > 4096:
            self._cache.clear()
        self._cache[key] = (now + auth_ttl_seconds(), principal)
        return principal


def _token_from_header(value: str | None) -> str | None:
    if not value:
        return None
    scheme, _, rest = value.strip().partition(" ")
    rest = rest.strip()
    if not rest or len(rest) > 1024:
        return None
    if scheme.lower() == "bearer":
        return rest
    if scheme.lower() == "basic":
        try:
            decoded = base64.b64decode(rest, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        _sid, sep, token = decoded.partition(":")
        return token if sep and token else None
    return None


@dataclass
class Verdict:
    blocked: bool
    source: str | None = None


class VerdictCache:

    def __init__(self) -> None:
        from .policy_generation import GenerationWatch

        self._inputs: Any = None
        self._inputs_at = 0.0
        self._reload: asyncio.Task | None = None
        self._verdicts: dict[tuple[str, str, str], tuple[float, Verdict]] = {}
        self._listeners: list[Any] = []
        self._generation = GenerationWatch()
        self._loaded_generation: int | None = None

    def add_listener(self, callback: Any) -> None:
        self._listeners.append(callback)

    async def warm(self) -> None:
        await self._current_inputs()

    def zone_subnets(self) -> dict[str, list[str]]:
        return getattr(self._inputs, "zone_subnets", None) or {}

    def client_now(self, username: str, ip: str | None) -> Any:
        inputs = self._inputs
        return inputs.client_for(username, ip) if inputs is not None else None

    async def _load(self) -> Any:
        from ..network.dns_filter.domain_lookup import LookupInputs

        generation = await self._generation.current(force=True)
        try:
            inputs = await LookupInputs.load()
        except Exception:
            self._inputs_at = time.monotonic()
            self._loaded_generation = generation
            raise
        previous = self._inputs
        self._inputs = inputs
        self._inputs_at = time.monotonic()
        self._loaded_generation = generation
        if previous is None or getattr(previous, "revision", None) != getattr(
            inputs, "revision", object()
        ):
            self._verdicts.clear()
            if previous is not None:
                for callback in list(self._listeners):
                    with contextlib.suppress(Exception):
                        callback()
        return inputs

    def _start_reload(self) -> asyncio.Task:
        if self._reload is None or self._reload.done():
            self._reload = asyncio.create_task(self._load())
            self._reload.add_done_callback(_log_reload_failure)
        return self._reload

    async def _current_inputs(self) -> Any:
        if self._inputs is None:
            return await asyncio.shield(self._start_reload())
        generation = await self._generation.current()
        if (
            generation is not None
            and self._loaded_generation is not None
            and generation != self._loaded_generation
        ):
            task = self._start_reload()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.shield(task), timeout=float(connect_timeout_seconds())
                )
            return self._inputs
        if time.monotonic() - self._inputs_at >= inputs_ttl_seconds():
            self._start_reload()
        return self._inputs

    async def judge(self, host: str, principal: Principal, ip: str | None) -> Verdict:
        try:
            ipaddress.ip_address(host.strip("[]"))
            return Verdict(False)
        except ValueError:
            pass
        inputs = await self._current_inputs()
        client = inputs.client_for(principal.username, ip)
        key = (principal.username, client.signature(), host.lower())
        now = time.monotonic()
        cached = self._verdicts.get(key)
        if cached and cached[0] > now:
            return cached[1]
        from ..network.dns_filter.domain_lookup import decide_for_person

        result = await decide_for_person(host, principal.username, ip, inputs)
        verdict = Verdict(bool(result.blocked), result.source)
        if len(self._verdicts) > 20000:
            self._verdicts.clear()
        self._verdicts[key] = (now + verdict_ttl_seconds(), verdict)
        return verdict


def _log_reload_failure(task: asyncio.Task) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        _logger.warning("gateway: lookup inputs reload failed: %s", exc)


def address_is_public(address: str) -> bool:
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network(
        "100.64.0.0/10"
    ):
        return False
    return True


def _interface_table() -> list[tuple[str, str, str | None]]:
    import psutil

    rows: list[tuple[str, str, str | None]] = []
    for name, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                rows.append((name, str(a.address), a.netmask))
    return rows


def _wan_interface() -> str:
    try:
        from ..core.config import get_config

        return str(get_config().network.WAN_INTERFACE or "")
    except Exception:  # noqa: BLE001
        return ""


class LocalDestinations:

    _TTL_SECONDS = 60.0

    def __init__(self) -> None:
        self._at = 0.0
        self._own: frozenset[Any] = frozenset()
        self._networks: tuple[Any, ...] = ()
        self._zones: tuple[Any, tuple[Any, ...]] | None = None

    def _zone_networks(self, zone_subnets: dict[str, list[str]]) -> tuple[Any, ...]:
        cached = self._zones
        if cached is not None and cached[0] is zone_subnets:
            return cached[1]
        networks: list[Any] = []
        for subnets in zone_subnets.values():
            for subnet in subnets:
                try:
                    networks.append(ipaddress.ip_network(subnet, strict=False))
                except ValueError:
                    continue
        parsed = tuple(networks)
        self._zones = (zone_subnets, parsed)
        return parsed

    def _refresh(self) -> None:
        now = time.monotonic()
        if self._at and now - self._at < self._TTL_SECONDS:
            return
        self._at = now
        own: set[Any] = set()
        networks: list[Any] = []
        try:
            rows = _interface_table()
        except Exception as exc:  # noqa: BLE001
            _logger.debug("gateway: interface table unavailable: %s", exc)
            rows = []
        wan = _wan_interface()
        for name, raw, netmask in rows:
            try:
                addr = ipaddress.ip_address(raw.split("%", 1)[0])
            except ValueError:
                continue
            if addr.is_loopback or addr.is_link_local:
                continue
            own.add(addr)
            if name == wan or not netmask:
                continue
            try:
                bits = int(ipaddress.ip_address(netmask)).bit_count()
                net = ipaddress.ip_network(f"{addr}/{bits}", strict=False)
            except ValueError:
                continue
            if net.prefixlen:
                networks.append(net)
        self._own = frozenset(own)
        self._networks = tuple(networks)

    def forbids(self, address: str, zone_subnets: dict[str, list[str]]) -> bool:
        try:
            addr: Any = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            return True
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        self._refresh()
        if addr in self._own:
            return True
        if any(addr.version == n.version and addr in n for n in self._networks):
            return True
        return any(
            addr.version == net.version and addr in net
            for net in self._zone_networks(zone_subnets)
        )


def _system_getaddrinfo(host: str, port: int) -> list[str]:
    addresses: list[str] = []
    last_error = None
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            infos = socket.getaddrinfo(
                host, port, family, socket.SOCK_STREAM, socket.IPPROTO_TCP
            )
        except socket.gaierror as exc:
            last_error = exc
            continue
        addresses.extend(str(info[4][0]) for info in infos)
    if not addresses and last_error is not None:
        raise last_error
    return addresses


class Resolver:

    def __init__(self) -> None:
        self._cache: dict[tuple[str, int], tuple[float, tuple[str, ...]]] = {}
        self._inflight: dict[tuple[str, int], asyncio.Future] = {}
        self._executor: Any = None

    def _pool(self) -> Any:
        if self._executor is None:
            from concurrent.futures import ThreadPoolExecutor

            self._executor = ThreadPoolExecutor(
                max_workers=dns_threads(), thread_name_prefix="gateway-dns"
            )
        return self._executor

    def close(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None
        self._cache.clear()

    async def resolve(self, host: str, port: int, timeout: float) -> list[str]:
        key = (host, port)
        cached = self._cache.get(key)
        if cached is not None and cached[0] > time.monotonic():
            return list(cached[1])
        loop = asyncio.get_running_loop()
        fut = self._inflight.get(key)
        if fut is None or fut.done() or fut.get_loop() is not loop:
            fut = loop.run_in_executor(self._pool(), _system_getaddrinfo, host, port)
            self._inflight[key] = fut
            fut.add_done_callback(functools.partial(self._settle, key))
        addresses = await asyncio.wait_for(asyncio.shield(fut), timeout=timeout)
        self._settle(key, fut)
        return list(addresses)

    def _settle(self, key: tuple[str, int], fut: asyncio.Future) -> None:
        if self._inflight.get(key) is not fut:
            return
        self._inflight.pop(key, None)
        if fut.cancelled() or fut.exception() is not None:
            return
        ttl = dns_cache_seconds()
        addresses = tuple(fut.result() or ())
        if ttl <= 0 or not addresses:
            return
        limit = dns_cache_max_entries()
        if len(self._cache) >= limit:
            now = time.monotonic()
            for stale in [k for k, (until, _a) in self._cache.items() if until <= now]:
                self._cache.pop(stale, None)
            if len(self._cache) >= limit:
                self._cache.clear()
        self._cache[key] = (time.monotonic() + ttl, addresses)


def _interleave(addresses: list[str]) -> list[str]:
    by_family: dict[bool, list[str]] = {}
    for address in addresses:
        by_family.setdefault(":" in address, []).append(address)
    queues = list(by_family.values())
    out: list[str] = []
    while any(queues):
        for q in queues:
            if q:
                out.append(q.pop(0))
    return out


async def _open_one(
    address: str, port: int, timeout: float
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.wait_for(
        asyncio.open_connection(address, port, limit=RELAY_CHUNK_BYTES),
        timeout=timeout,
    )


def _discard_connection(result: Any) -> None:
    with contextlib.suppress(Exception):
        result[1].close()


async def open_staggered(
    addresses: list[str], port: int, *, delay: float, timeout: float
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if not addresses:
        raise OSError("no address to connect to")
    pending: set[asyncio.Future] = set()
    last: BaseException | None = None
    winner: tuple[asyncio.StreamReader, asyncio.StreamWriter] | None = None
    started = 0
    try:
        while winner is None and (started < len(addresses) or pending):
            if started < len(addresses) and (delay > 0 or not pending):
                pending.add(
                    asyncio.ensure_future(_open_one(addresses[started], port, timeout))
                )
                started += 1
            more = started < len(addresses)
            done, pending = await asyncio.wait(
                pending,
                timeout=(delay if more and delay > 0 else None),
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in done:
                exc = task.exception()
                if exc is not None:
                    last = exc
                elif winner is None:
                    winner = task.result()
                else:
                    _discard_connection(task.result())
    finally:
        for task in pending:
            task.cancel()
        for result in await asyncio.gather(*pending, return_exceptions=True):
            if isinstance(result, tuple):
                _discard_connection(result)
    if winner is not None:
        return winner
    if isinstance(last, (OSError, TimeoutError)):
        raise last
    raise OSError(str(last) if last else "connect failed")


@dataclass
class Target:
    method: str
    host: str
    port: int
    head: bytes = b""
    body_length: int = 0
    ip_literal: bool = False


_DEFAULT_CODES = {
    400: "bad_request",
    408: "head_timeout",
    411: "length_required",
    431: "head_too_large",
}

SELFTEST_HOST = "relay-selftest.invalid"


class _InternetRefused(Exception):
    pass


class RequestError(Exception):
    def __init__(self, status: int, reason: str, code: str = "") -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.code = code or _DEFAULT_CODES.get(status, f"http_{status}")


def parse_head(raw: bytes) -> tuple[str, str, dict[str, str], list[tuple[str, str]]]:
    try:
        text = raw.decode("iso-8859-1")
    except UnicodeDecodeError as exc:
        raise RequestError(400, "Bad Request") from exc
    lines = text.split("\r\n")
    match = _REQUEST_LINE.fullmatch(lines[0])
    if not match or not match.group(2).isascii():
        raise RequestError(400, "Bad Request")
    method, target = match.group(1), match.group(2)
    headers: dict[str, str] = {}
    ordered: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            break
        if any(c in line for c in "\r\n\x00") or line[0] in " \t":
            raise RequestError(400, "Bad Request")
        name, sep, value = line.partition(":")
        if not sep or not _TOKEN.match(name):
            raise RequestError(400, "Bad Request")
        low = name.lower()
        value = value.strip(" \t")
        if low == "host":
            host = _HOST_FIELD.fullmatch(value)
            if low in headers or not host:
                raise RequestError(400, "Bad Request")
            if host[2] and int(host[2]) > 65535:
                raise RequestError(400, "Bad Request")
            if host[1].startswith("["):
                try:
                    ipaddress.IPv6Address(host[1][1:-1])
                except ValueError as exc:
                    raise RequestError(400, "Bad Request") from exc
        headers[low] = value
        ordered.append((name, value))
    if match[3] == "1" and "host" not in headers:
        raise RequestError(400, "Bad Request")
    return method, target, headers, ordered


def canonical_host(host: str) -> tuple[str, bool]:
    try:
        return str(ipaddress.ip_address(host)), True
    except ValueError:
        pass
    if not host.isascii():
        raise RequestError(400, "Bad Request", "invalid_host")
    from ..network.dns_filter.parsers import normalize_domain

    name = normalize_domain(host)
    if not name:
        raise RequestError(403, "Forbidden", "invalid_host")
    last = name.rsplit(".", 1)[-1]
    return name, last.isdigit() or last.startswith("0x")


def resolve_target(
    method: str,
    target: str,
    headers: dict[str, str],
    ordered: list[tuple[str, str]],
    allowed: frozenset[int],
    *,
    received_version: str = "1.1",
) -> Target:
    if method == "CONNECT":
        m = _HOSTPORT.match(target)
        if not m:
            raise RequestError(400, "Bad Request")
        port = int(m.group(2))
        if port not in allowed:
            raise RequestError(403, "Forbidden", "port_not_allowed")
        host, literal = canonical_host(m.group(1).strip("[]"))
        return Target(method, host, port, ip_literal=literal)
    m = re.match(r"^http://([^/?#\s]+)([/?].*)?$", target, re.IGNORECASE)
    if not m:
        raise RequestError(400, "Bad Request")
    authority, path = m.group(1), m.group(2) or "/"
    if path.startswith("?"):
        path = "/" + path
    if "@" in authority:
        raise RequestError(400, "Bad Request")
    if authority.startswith("["):
        raw_host, _, rest = authority[1:].partition("]")
        port_text = rest.removeprefix(":")
    else:
        raw_host, _, port_text = authority.partition(":")
    if port_text and not (port_text.isascii() and port_text.isdigit()):
        raise RequestError(400, "Bad Request")
    port = int(port_text) if port_text else 80
    if not raw_host or port not in allowed:
        raise RequestError(403, "Forbidden", "port_not_allowed")
    host, literal = canonical_host(raw_host)
    if "transfer-encoding" in headers:
        raise RequestError(411, "Length Required", "chunked_body_refused")
    lengths = {v for n, v in ordered if n.lower() == "content-length"}
    if len(lengths) > 1 or any(not (v.isascii() and v.isdigit()) for v in lengths):
        raise RequestError(400, "Bad Request")
    body_length = int(lengths.pop()) if lengths else 0
    host_value = f"[{host}]" if ":" in host else host
    if port_text:
        host_value += f":{port}"
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host_value}"]
    for name, value in ordered:
        low = name.lower()
        if low in _HOP_BY_HOP or low == "host":
            continue
        lines.append(f"{name}: {value}")
    lines.extend((f"Via: {received_version} {_VIA_RECEIVED_BY}", "Connection: close"))
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
    return Target(method, host, port, head, body_length, literal)


def _turn_target(target: str) -> tuple[str, int] | None:
    m = _HOSTPORT.match(target)
    if not m:
        return None
    from .turn import is_turn_target

    host, port = m.group(1), int(m.group(2))
    return (host, port) if is_turn_target(host, port) else None


async def _read_head(reader: asyncio.StreamReader) -> bytes:
    try:
        return await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"), timeout=head_timeout_seconds()
        )
    except asyncio.LimitOverrunError as exc:
        raise RequestError(431, "Request Header Fields Too Large") from exc
    except asyncio.IncompleteReadError as exc:
        raise RequestError(400, "Bad Request", "head_incomplete") from exc
    except TimeoutError as exc:
        raise RequestError(408, "Request Timeout") from exc


RELAY_CHUNK_BYTES = 65536


def _widen_reader(reader: asyncio.StreamReader) -> None:
    limit = getattr(reader, "_limit", None)
    if isinstance(limit, int) and limit < RELAY_CHUNK_BYTES:
        setattr(reader, "_limit", RELAY_CHUNK_BYTES)  # noqa: B010


def _response(
    status: int, reason: str, headers: dict[str, str] | None = None, body: bytes = b""
) -> bytes:
    lines = [f"HTTP/1.1 {status} {reason}"]
    hdrs = {"Connection": "close", "Content-Length": str(len(body))}
    if body:
        hdrs["Content-Type"] = "text/plain; charset=utf-8"
    hdrs.update(headers or {})
    lines.extend(f"{k}: {v}" for k, v in hdrs.items())
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


def _blocked_response(source: str) -> bytes:
    return _response(
        403,
        "Forbidden",
        {"X-GADNET-Block": source},
        b"Blocked by your household rules.\n",
    )


class _Activity:

    def __init__(self) -> None:
        self.last = time.monotonic()


async def _pipe(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    idle: float,
    activity: _Activity | None = None,
) -> bool:
    activity = activity or _Activity()
    try:
        while True:
            wait = activity.last + idle - time.monotonic()
            if wait <= 0:
                return False
            try:
                chunk = await asyncio.wait_for(src.read(65536), timeout=wait)
            except TimeoutError:
                continue
            if not chunk:
                break
            activity.last = time.monotonic()
            dst.write(chunk)
            await dst.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        return False
    with contextlib.suppress(Exception):
        if dst.can_write_eof():
            dst.write_eof()
            return True
    return False


async def _forward_http_response(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    idle: float,
    activity: _Activity,
) -> bool:
    while True:
        wait = activity.last + idle - time.monotonic()
        if wait <= 0:
            return False
        try:
            head = await asyncio.wait_for(src.readuntil(b"\r\n\r\n"), timeout=wait)
        except TimeoutError:
            continue
        except (
            ConnectionError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
        ):
            return False
        match = _RESPONSE_LINE.fullmatch(head.partition(b"\r\n")[0])
        if not match:
            return False
        activity.last = time.monotonic()
        version, code = match.groups()
        via = f"Via: {version.decode('ascii')} {_VIA_RECEIVED_BY}\r\n\r\n"
        dst.write(head[:-2] + via.encode("ascii"))
        await dst.drain()
        if code == b"101" or not code.startswith(b"1"):
            return await _pipe(src, dst, idle, activity)


async def _copy_exactly(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    length: int,
    idle: float,
    activity: _Activity | None = None,
) -> bool:
    activity = activity or _Activity()
    remaining = length
    try:
        while remaining > 0:
            chunk = await asyncio.wait_for(
                src.read(min(65536, remaining)), timeout=idle
            )
            if not chunk:
                break
            activity.last = time.monotonic()
            remaining -= len(chunk)
            dst.write(chunk)
            await dst.drain()
    except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        pass
    return True


async def _relay(*directions: Any) -> None:
    tasks = [asyncio.ensure_future(d) for d in directions]
    try:
        pending = set(tasks)
        while pending:
            done, pending = await asyncio.wait(
                pending, return_when=asyncio.FIRST_COMPLETED
            )
            if any(t.cancelled() or t.exception() or t.result() is False for t in done):
                return
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@dataclass(eq=False)
class _Tunnel:

    principal: Principal
    client_ip: str | None
    host: str
    writers: tuple[Any, ...]
    opened_at: float = field(default_factory=time.monotonic)
    closed_reason: str | None = None
    turn: bool = False
    port: int = 0
    address: str | None = None

    def close(self, reason: str) -> bool:
        if self.closed_reason is not None:
            return False
        self.closed_reason = reason
        for w in self.writers:
            with contextlib.suppress(Exception):
                w.transport.abort()
        return True


@dataclass
class Stats:
    accepted: int = 0
    tunnels: int = 0
    refused_auth: int = 0
    blocked: int = 0
    refused_range: int = 0
    refused_busy: int = 0
    failed: int = 0
    active: int = 0
    selftest: int = 0
    turn_streams: int = 0
    refused: dict[str, int] = field(default_factory=dict)
    closed: dict[str, int] = field(default_factory=dict)

    def note_refused(self, code: str) -> None:
        self.refused[code] = self.refused.get(code, 0) + 1

    def note_closed(self, reason: str) -> None:
        self.closed[reason] = self.closed.get(reason, 0) + 1

    def line(self) -> str:
        refused = (
            ",".join(f"{k}:{v}" for k, v in sorted(self.refused.items())) or "none"
        )
        closed = ",".join(f"{k}:{v}" for k, v in sorted(self.closed.items())) or "none"
        return (
            f"accepted={self.accepted} tunnels={self.tunnels} active={self.active} "
            f"blocked={self.blocked} auth_refused={self.refused_auth} "
            f"range_refused={self.refused_range} busy_refused={self.refused_busy} "
            f"failed={self.failed} selftest={self.selftest} "
            f"turn_streams={self.turn_streams} refused={refused} closed={closed}"
        )


class RefusalLog:

    def __init__(self) -> None:
        self._last: dict[tuple[str, str], float] = {}
        self._held: dict[tuple[str, str], int] = {}

    def note(self, code: str, status: int, ip: str, who: str | None = None) -> bool:
        key = (code, ip)
        now = time.monotonic()
        interval = refusal_log_interval_seconds()
        last = self._last.get(key)
        if last is not None and interval and now - last < interval:
            self._held[key] = self._held.get(key, 0) + 1
            return False
        if len(self._last) > 4096:
            self._last.clear()
            self._held.clear()
        self._last[key] = now
        held = self._held.pop(key, 0)
        _logger.info(
            "gateway: refused %s (%d) from %s%s%s",
            code,
            status,
            ip or "?",
            f" user={who}" if who else "",
            f" (+{held} more since the last line)" if held else "",
        )
        return True


class Gateway:
    def __init__(self) -> None:
        self.auth = Authenticator()
        self.verdicts = VerdictCache()
        self.stats = Stats()
        self.refusals = RefusalLog()
        self.local = LocalDestinations()
        self.resolver = Resolver()
        self._server: asyncio.base_events.Server | None = None
        self._sem = asyncio.Semaphore(max_connections())
        self._per_ip: dict[str, int] = {}
        self._per_ip_cap = max_connections_per_ip()
        self._tunnels: set[_Tunnel] = set()
        self._recheck = asyncio.Event()
        self.turn: Any = None
        self.internet: Any = None
        self.verdicts.add_listener(self._recheck.set)

    def enable_internet_policy(self) -> Any:
        from .internet_gate import InternetGate

        gate = InternetGate(lambda username, ip: self.verdicts.client_now(username, ip))
        gate.add_listener(self._recheck.set)
        self.internet = gate
        return gate

    @staticmethod
    def build_ssl_context() -> ssl.SSLContext:
        from ..certificates.household_cert import household_tls_files
        from ..certificates.ssl_manager import (
            STRICT_CIPHER_SUITES,
            apply_http_alpn,
            apply_strict_tls_options,
            validate_tls_posture_against_declared,
        )
        from ..core.config import get_config

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(*household_tls_files())
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ca_bundle = str(get_config().security.CA_BUNDLE_PATH)
        if ca_bundle and os.path.exists(ca_bundle):
            ctx.load_verify_locations(cafile=ca_bundle)
        ctx.set_ciphers(STRICT_CIPHER_SUITES)
        apply_strict_tls_options(ctx)
        validate_tls_posture_against_declared(ctx)
        apply_http_alpn(ctx)
        return ctx

    async def serve(self, host: str, port: int, ssl_context: ssl.SSLContext | None):
        self._server = await asyncio.start_server(
            self.handle,
            host=host,
            port=port,
            ssl=ssl_context,
            limit=MAX_HEAD_BYTES,
            reuse_address=True,
            backlog=256,
            ssl_handshake_timeout=(
                float(head_timeout_seconds()) if ssl_context else None
            ),
        )
        return self._server

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=5)
            self._server = None
        self.resolver.close()

    def _close_tunnel(self, tunnel: _Tunnel, reason: str) -> None:
        if tunnel.close(reason):
            self.stats.note_closed(reason)
            _logger.debug(
                "gateway: closed a tunnel of %s (%s)", tunnel.principal.username, reason
            )

    async def supervise_once(self) -> int:
        now = time.monotonic()
        max_age = tunnel_max_seconds()
        alive: dict[tuple[str, str, str | None], bool | None] = {}
        closed = 0
        check = getattr(self.auth, "principal_alive", None)
        gate = self.internet
        if gate is not None:
            with contextlib.suppress(Exception):
                await gate.current()
        for tunnel in list(self._tunnels):
            if tunnel.closed_reason is not None:
                continue
            if not tunnel.turn and now - tunnel.opened_at >= max_age:
                self._close_tunnel(tunnel, "max_age")
                closed += 1
                continue
            p = tunnel.principal
            from .posture import allows as posture_allows

            if not await posture_allows(p.session_id, ip=tunnel.client_ip):
                self._close_tunnel(tunnel, "device_posture_required")
                closed += 1
                continue
            key = (p.via, p.session_id, p.serial)
            if key not in alive:
                alive[key] = await check(p) if check else None
                if alive[key] is False:
                    forget = getattr(self.auth, "forget_session", None)
                    if forget:
                        forget(p.session_id)
                    if self.turn is not None:
                        self.turn.drop_session(p.session_id)
            if alive[key] is False:
                self._close_tunnel(tunnel, "revoked")
                closed += 1
                continue
            if gate is not None and not self._internet_keeps(gate, tunnel):
                from .internet_gate import BLOCK_SOURCE

                self._close_tunnel(tunnel, BLOCK_SOURCE)
                closed += 1
                continue
            if tunnel.turn:
                continue
            try:
                verdict = await self.verdicts.judge(tunnel.host, p, tunnel.client_ip)
            except Exception as exc:  # noqa: BLE001
                _logger.debug("gateway: re-judging a tunnel failed: %s", exc)
                continue
            if verdict.blocked:
                self._close_tunnel(tunnel, "blocked")
                closed += 1
        return closed

    @staticmethod
    def _internet_keeps(gate: Any, tunnel: _Tunnel) -> bool:
        try:
            rule = gate.rule(tunnel.principal.username, tunnel.client_ip)
            if tunnel.turn:
                return rule is None or rule.mode != "block_all"
            return bool(
                gate.destination_allowed(rule, tunnel.host, tunnel.address, tunnel.port)
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("gateway: internet re-check failed: %s", exc)
            return True

    def _refuse_internet(
        self, writer: asyncio.StreamWriter, client_ip: str | None, principal: Principal
    ) -> None:
        from .internet_gate import BLOCK_SOURCE

        self.stats.blocked += 1
        self.stats.note_refused(BLOCK_SOURCE)
        self.refusals.note(BLOCK_SOURCE, 403, str(client_ip or ""), principal.username)
        writer.write(_blocked_response(BLOCK_SOURCE))

    async def supervise(self) -> None:
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    self._recheck.wait(), timeout=float(revalidate_seconds())
                )
            self._recheck.clear()
            try:
                await self.supervise_once()
            except Exception as exc:  # noqa: BLE001
                _logger.warning("gateway: tunnel supervision failed: %s", exc)

    def _zone_subnets(self) -> dict[str, list[str]]:
        getter = getattr(self.verdicts, "zone_subnets", None)
        try:
            return (getter() or {}) if callable(getter) else {}
        except Exception:  # noqa: BLE001
            return {}

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.stats.accepted += 1
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if peer else ""
        if self._per_ip.get(client_ip, 0) >= self._per_ip_cap:
            self.stats.refused_busy += 1
            with contextlib.suppress(Exception):
                writer.write(_response(503, "Service Unavailable"))
                await writer.drain()
            with contextlib.suppress(Exception):
                writer.close()
            return
        self._per_ip[client_ip] = self._per_ip.get(client_ip, 0) + 1
        try:
            async with self._sem:
                self.stats.active += 1
                try:
                    await self._handle(reader, writer)
                except (
                    Exception
                ) as exc:  # noqa: BLE001
                    self.stats.failed += 1
                    self.refusals.note(f"failed:{type(exc).__name__}", 0, client_ip)
                    _logger.debug("gateway: connection failed: %s", exc)
                finally:
                    self.stats.active -= 1
                    with contextlib.suppress(Exception):
                        writer.close()
        finally:
            left = self._per_ip.get(client_ip, 1) - 1
            if left > 0:
                self._per_ip[client_ip] = left
            else:
                self._per_ip.pop(client_ip, None)

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_ip = peer[0] if peer else None
        principal: Principal | None = None
        try:
            head = await _read_head(reader)
            _widen_reader(reader)
            method, target, headers, ordered = parse_head(head)
            principal = await self.auth.from_certificate(
                writer.get_extra_info("ssl_object"), client_ip
            )
            if principal is None:
                principal = await self.auth.from_header(
                    headers.get("proxy-authorization"), client_ip
                )
            if principal is None:
                self.stats.refused_auth += 1
                self.refusals.note("auth_required", 407, str(client_ip or ""))
                writer.write(
                    _response(
                        407,
                        "Proxy Authentication Required",
                        {
                            "Proxy-Authenticate": 'Bearer realm="GADNET Browser", '
                            'Basic realm="GADNET Browser"'
                        },
                    )
                )
                await writer.drain()
                return
            from .posture import allows as posture_allows

            if not await posture_allows(principal.session_id, ip=client_ip):
                writer.write(_blocked_response("device_posture_required"))
                await writer.drain()
                return
            await self.auth.note_alive(principal, client_ip)
            gate = self.internet
            if gate is not None:
                await gate.current()
            inet_rule = (
                gate.rule(principal.username, client_ip) if gate is not None else None
            )
            if inet_rule is not None and inet_rule.mode == "block_all":
                self._refuse_internet(writer, client_ip, principal)
                await writer.drain()
                return
            if self.turn is not None and method == "CONNECT":
                turn_peer = _turn_target(target)
                if turn_peer is not None:
                    await self._serve_turn(reader, writer, principal, client_ip, peer)
                    return
            tgt = resolve_target(
                method,
                target,
                headers,
                ordered,
                allowed_ports(),
                received_version=head.partition(b"\r\n")[0][-3:].decode("ascii"),
            )
            if tgt.host == SELFTEST_HOST:
                self.stats.selftest += 1
                writer.write(
                    _response(502, "Bad Gateway", {"X-GADNET-Error": "resolve_failed"})
                )
                await writer.drain()
                return
            if tgt.ip_literal and not allow_ip_literals():
                verdict = Verdict(True, "ip_literal")
            else:
                verdict = await self.verdicts.judge(tgt.host, principal, client_ip)
            if verdict.blocked:
                self.stats.blocked += 1
                _record_ai_usage(client_ip, tgt.host, blocked=True)
                _logger.debug(
                    "gateway: blocked %s for %s (%s)",
                    tgt.host,
                    principal.username,
                    verdict.source,
                )
                writer.write(_blocked_response(str(verdict.source or "policy")))
                await writer.drain()
                return
            by_address = (
                inet_rule
                if gate is not None
                and not gate.host_allowed(inet_rule, tgt.host, tgt.port)
                else None
            )
            try:
                upstream_reader, upstream_writer = await self._connect(tgt, by_address)
            except _InternetRefused:
                self._refuse_internet(writer, client_ip, principal)
                await writer.drain()
                return
        except RequestError as exc:
            self.stats.note_refused(exc.code)
            self.refusals.note(
                exc.code,
                exc.status,
                str(client_ip or ""),
                principal.username if principal else None,
            )
            hdrs = {"X-GADNET-Error": exc.code} if exc.code else {}
            writer.write(_response(exc.status, exc.reason, hdrs))
            with contextlib.suppress(Exception):
                await writer.drain()
            return

        await self._relay_connected_proxy(
            reader, writer, upstream_reader, upstream_writer, tgt, principal, client_ip
        )

    async def _relay_connected_proxy(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        tgt: Target,
        principal: Principal,
        client_ip: str | None,
    ) -> None:
        self.stats.tunnels += 1
        _record_ai_usage(client_ip, tgt.host, blocked=False)
        _check_fraud(client_ip, tgt.host, principal.username)
        idle = float(idle_timeout_seconds())
        activity = _Activity()
        upstream_peer = upstream_writer.get_extra_info("peername")
        tunnel = _Tunnel(
            principal,
            client_ip,
            tgt.host,
            (writer, upstream_writer),
            port=tgt.port,
            address=str(upstream_peer[0]) if upstream_peer else None,
        )
        self._tunnels.add(tunnel)
        try:
            if tgt.method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
                await _relay(
                    _pipe(reader, upstream_writer, idle, activity),
                    _pipe(upstream_reader, writer, idle, activity),
                )
            else:
                upstream_writer.write(tgt.head)
                await upstream_writer.drain()
                await _relay(
                    _copy_exactly(
                        reader, upstream_writer, tgt.body_length, idle, activity
                    ),
                    _forward_http_response(upstream_reader, writer, idle, activity),
                )
        finally:
            self._tunnels.discard(tunnel)
            with contextlib.suppress(Exception):
                upstream_writer.close()

    async def _serve_turn(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        principal: Principal,
        client_ip: str | None,
        peer: Any,
    ) -> None:
        self.stats.turn_streams += 1
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        tunnel = _Tunnel(principal, client_ip, "turn", (writer,), turn=True)
        self._tunnels.add(tunnel)
        try:
            await self.turn.serve_stream(
                reader,
                writer,
                address=(str(client_ip or ""), int(peer[1]) if peer else 0),
                session_id=principal.session_id,
                idle_seconds=float(max(idle_timeout_seconds(), 600)),
            )
        finally:
            self._tunnels.discard(tunnel)

    async def _connect(
        self, tgt: Target, internet_rule: Any = None
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            addresses = await self.resolver.resolve(
                tgt.host, tgt.port, float(connect_timeout_seconds())
            )
        except (socket.gaierror, TimeoutError, OSError) as exc:
            raise RequestError(502, "Bad Gateway", "resolve_failed") from exc
        if not addresses:
            raise RequestError(502, "Bad Gateway", "resolve_failed")
        zone_subnets = self._zone_subnets()
        if not all(
            address_is_public(a) and not self.local.forbids(a, zone_subnets)
            for a in addresses
        ):
            self.stats.refused_range += 1
            raise RequestError(403, "Forbidden", "address_not_public")
        if internet_rule is not None and self.internet is not None:
            addresses = [
                a
                for a in addresses
                if self.internet.address_allowed(internet_rule, a, tgt.port)
            ]
            if not addresses:
                raise _InternetRefused
        try:
            return await open_staggered(
                _interleave(addresses)[:4],
                tgt.port,
                delay=connect_stagger_ms() / 1000.0,
                timeout=float(connect_timeout_seconds()),
            )
        except (OSError, TimeoutError) as exc:
            raise RequestError(502, "Bad Gateway", "connect_failed") from exc


async def stage2_ready() -> bool:
    marker = str(
        _get_system_value("SETUP_COMPLETE_MARKER", "/etc/gadnet/.setup-complete")
    )
    if not os.path.exists(marker):
        return False
    from ..core.admin_state import is_admin_configured

    return bool(await is_admin_configured())


async def mirror_zones() -> bool:
    try:
        from ..network.zones.manager import zone_manager

        await zone_manager.soft_initialize(read_only=True)
        _logger.info("%s: zone set mirrored (read-only)", _PROCESS_NAME)
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.warning(
            "%s: zone mirror failed - verdicts will not see zone policies: %s",
            _PROCESS_NAME,
            exc,
        )
        return False


_FRAUD_CHECK_INTERVAL_SECONDS = 60.0
_FRAUD_CHECK_MAX_ENTRIES = 4096
_fraud_checked: dict[tuple[str, str], float] = {}
_fraud_tasks: set[asyncio.Task] = set()


def _check_fraud(client_ip: str | None, host: str, username: str) -> None:
    if not client_ip or not host:
        return
    now = time.monotonic()
    key = (str(client_ip), host.lower())
    if now - _fraud_checked.get(key, -_FRAUD_CHECK_INTERVAL_SECONDS) < (
        _FRAUD_CHECK_INTERVAL_SECONDS
    ):
        return
    if len(_fraud_checked) >= _FRAUD_CHECK_MAX_ENTRIES:
        for old in [
            k
            for k, at in _fraud_checked.items()
            if now - at >= _FRAUD_CHECK_INTERVAL_SECONDS
        ]:
            del _fraud_checked[old]
        if len(_fraud_checked) >= _FRAUD_CHECK_MAX_ENTRIES:
            _fraud_checked.clear()
    _fraud_checked[key] = now

    async def _run() -> None:
        try:
            from ..detection.fraud_analyzer import fraud_analyzer

            await fraud_analyzer.check_fraud_trigger(
                host, str(client_ip), source="gateway", username=username
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("gateway: Push Protection check failed: %s", exc)

    try:
        task = asyncio.get_running_loop().create_task(_run())
    except RuntimeError:
        return
    _fraud_tasks.add(task)
    task.add_done_callback(_fraud_tasks.discard)


async def init_fraud_enforcement() -> None:
    try:
        from ..core.enforcer_mode import is_separate_enforcer_mode
        from ..network.dns_filter.conditional_manager import conditional_block_manager

        if is_separate_enforcer_mode():
            await conditional_block_manager.initialize(read_only=True)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(
            "%s: Push Protection blocks unavailable: %s", _PROCESS_NAME, exc
        )


def _record_ai_usage(client_ip: str | None, host: str, *, blocked: bool) -> None:
    if not client_ip:
        return
    try:
        from ..network.ai_access.usage import gateway_usage_recorder

        gateway_usage_recorder.record(client_ip, host, blocked=blocked)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("gateway: AI usage record failed: %s", exc)


async def _flush_ai_usage(final: bool = False) -> None:
    try:
        from ..network.ai_access.usage import gateway_usage_recorder

        if final:
            await gateway_usage_recorder.flush()
        else:
            await gateway_usage_recorder.maybe_flush()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("gateway: AI usage flush failed: %s", exc)


async def _session_alive(session_id: str) -> bool | None:
    from . import store
    from .posture import allows

    try:
        session = await store.get_session(session_id)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("turn: session check failed: %s", exc)
        return None
    return bool(session) and not session.get("revoked") and await allows(session_id)


async def _federation_grant(partner: str, service_id: str) -> Any:
    from ..federation import serve as fed_serve
    from . import turn as turn_mod

    verdict = await asyncio.to_thread(fed_serve.admit, partner, service_id)
    if isinstance(verdict, str) or verdict.protocol != "turn":
        return None
    relay_ip = await asyncio.to_thread(
        turn_mod.local_address_towards, verdict.target_host
    )
    if not relay_ip:
        return None
    return turn_mod.FederationGrant(
        partner=partner,
        service_id=service_id,
        peers=frozenset({verdict.target_host, *verdict.peer_hosts}),
        relay_ip=relay_ip,
    )


async def _start_turn(gateway: Gateway, host: str) -> Any:
    from . import turn as turn_mod

    if not turn_mod.turn_enabled():
        _logger.info("%s: BROWSER_TURN_ENABLED=false - no TURN relay", _PROCESS_NAME)
        return None
    cached: dict[str, Any] = {}

    async def secret() -> bytes:
        now = time.monotonic()
        if cached.get("until", 0.0) > now:
            return bytes(cached["value"])
        value = await turn_mod.load_secret()
        cached.update(value=value, until=now + 60.0)
        return value

    def peer_allowed(ip: str) -> bool:
        return address_is_public(ip) and not gateway.local.forbids(
            ip, gateway._zone_subnets()
        )

    gate = gateway.internet

    def peer_policy(ip: str, port: int, alloc: Any) -> bool:
        return bool(
            gate.peer_allowed(ip, port, alloc.client.address[0], alloc.session_id)
        )

    server = turn_mod.TurnServer(
        realm=turn_mod.turn_host(),
        secret=secret,
        session_alive=_session_alive,
        peer_allowed=peer_allowed,
        relay_ip=turn_mod.wan_ipv4,
        allocation_policy=gate.allocation_allowed if gate is not None else None,
        peer_policy=peer_policy if gate is not None else None,
        federation_grant=_federation_grant,
    )
    fed_port = turn_mod.federation_turn_port()
    try:
        await server.serve_federation("127.0.0.1", fed_port)
    except OSError as exc:
        _logger.warning(
            "%s: federation TURN listener on 127.0.0.1:%d failed: %s",
            _PROCESS_NAME,
            fed_port,
            exc,
        )
    port = turn_mod.turn_port()
    try:
        await server.serve_udp(host, port)
        _logger.info("%s: TURN relay on UDP %s:%d", _PROCESS_NAME, host, port)
    except OSError as exc:
        _logger.warning(
            "%s: TURN UDP listener on %d failed (TCP via the gateway stays): %s",
            _PROCESS_NAME,
            port,
            exc,
        )
    gateway.turn = server
    return server


async def _run() -> None:
    from ..core.config import get_config
    from ..core.process_bootstrap import install_stop_event

    if not gateway_enabled():
        _logger.info("%s: BROWSER_GATEWAY_ENABLED=false - dormant", _PROCESS_NAME)
        return
    if not await stage2_ready():
        _logger.info("%s: Stage 1 - dormant until an admin exists", _PROCESS_NAME)
        return

    await mirror_zones()
    await init_fraud_enforcement()
    gateway = Gateway()
    host = str(get_config().network.API_HOST)
    port = gateway_port()
    try:
        ssl_context = Gateway.build_ssl_context()
    except Exception as exc:
        _logger.error(
            "%s: cannot build the TLS context (certificate or cipher policy): %s",
            _PROCESS_NAME,
            exc,
        )
        sys.exit(1)
    from ..certificates.household_cert import (
        register_household_context,
        reload_household_tls_if_changed,
    )

    register_household_context(ssl_context)

    async def _watch_household_cert() -> None:
        while True:
            await asyncio.sleep(3600)
            with contextlib.suppress(Exception):
                reload_household_tls_if_changed()

    _cert_watch_task = asyncio.create_task(_watch_household_cert())  # noqa: RUF006
    try:
        await gateway.verdicts.warm()
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: lookup inputs not loaded yet: %s", _PROCESS_NAME, exc)
    internet = gateway.enable_internet_policy()
    try:
        await internet.load()
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: internet access policy not loaded: %s", _PROCESS_NAME, exc)
    await gateway.serve(host, port, ssl_context)
    _logger.info(
        "%s: listening on %s:%d (TLS, CERT_OPTIONAL; allowed ports %s)",
        _PROCESS_NAME,
        host,
        port,
        ",".join(str(p) for p in sorted(allowed_ports())),
    )
    turn = await _start_turn(gateway, host)
    stop_event = install_stop_event()

    async def _report() -> None:
        while True:
            await asyncio.sleep(300)
            _logger.info("%s: %s", _PROCESS_NAME, gateway.stats.line())
            if turn is not None:
                _logger.info("%s: %s", _PROCESS_NAME, turn.stats.line())

    async def _usage() -> None:
        while True:
            await asyncio.sleep(30)
            await _flush_ai_usage()

    reporter = asyncio.create_task(_report())
    usage_flusher = asyncio.create_task(_usage())
    supervisor = asyncio.create_task(gateway.supervise())
    turn_supervisor = (
        asyncio.create_task(turn.supervise(float(revalidate_seconds())))
        if turn is not None
        else None
    )
    try:
        await stop_event.wait()
    finally:
        reporter.cancel()
        usage_flusher.cancel()
        supervisor.cancel()
        if turn_supervisor is not None:
            turn_supervisor.cancel()
        if turn is not None:
            await turn.close()
        await gateway.close()
        await _flush_ai_usage(final=True)
        _logger.info("%s: stopped", _PROCESS_NAME)


def main() -> None:
    from ..core.process_bootstrap import bootstrap_environment

    bootstrap_environment(_PROCESS_NAME, logging.getLogger(_PROCESS_NAME))
    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        _logger.info("%s: interrupted", _PROCESS_NAME)


if __name__ == "__main__":
    main()
