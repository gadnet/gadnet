from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import itertools
import json
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.netfilter import expr as E
from ..network.netfilter import names
from . import datagram as D
from . import handshake as H
from . import protocol as P
from . import service as S
from . import terms as T
from . import web_proxy as WP

_logger = get_module_logger(__name__)
ALLOCATIONS_FILE = "federation-gateway.json"
PREROUTING_CHAIN = names.FED_PREROUTING
INPUT_CHAIN = names.FED_INPUT
STREAM_PATH = "/federation/v1/stream"
RELAY_READY_TIMEOUT = 20
_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$"
)

STATE: dict[str, Any] = {"enabled": False, "error": None, "routes": []}
_servers: dict[int, asyncio.Server] = {}
_udp_servers: dict[int, dict[str, tuple[asyncio.BaseTransport, D.FlowServer]]] = {}
_udp_partners: dict[int, str] = {}
_active_tcp: dict[int, set[tuple[asyncio.Task[None], str, str]]] = {}
_routes: dict[int, Route] = {}
_task: asyncio.Task[None] | None = None
_kick = asyncio.Event()
_applied: tuple[Any, ...] | None = None


def service_subnet() -> ipaddress.IPv4Network:
    raw = str(S._get_system_value("FEDERATION_SERVICE_SUBNET", "198.18.77.0/24"))
    return ipaddress.IPv4Network(raw, strict=False)


def port_base() -> int:
    return S._int_setting("FEDERATION_GATEWAY_PORT_BASE", 47100, 1024, 65000)


def max_routes() -> int:
    wanted = S._int_setting("FEDERATION_MAX_USED_SERVICES", 256, 1, 4096)
    return min(wanted, 65536 - port_base())


def dns_conf_path() -> Path:
    return Path(
        str(
            S._get_system_value(
                "FEDERATION_DNS_CONF", "/etc/unbound/conf.d/gadnet-federation.conf"
            )
        )
    )


@dataclass(frozen=True)
class Route:
    partner: str
    partner_label: str
    service: str
    name: str
    public_name: str | None
    protocol: str
    port: int
    address: str
    local_port: int
    sources: tuple[str, ...]
    relay: dict[str, Any] = field(hash=False, compare=False)
    gateways: tuple[tuple[str, str], ...] = ()

    @property
    def key(self) -> str:
        return f"{self.partner}:{self.service}"


def _zone_subnets(zone_ids: list[str]) -> tuple[str, ...]:
    zones = T._zones()
    out = []
    for zid in zone_ids:
        subnet = (zones.get(zid) or {}).get("subnet")
        if zid == "isolation" or not subnet:
            continue
        try:
            out.append(str(ipaddress.ip_network(str(subnet), strict=False)))
        except ValueError:
            continue
    return tuple(sorted(set(out)))


def _zone_gateways(zone_ids: list[str]) -> tuple[tuple[str, str], ...]:
    zones = T._zones()
    out: set[tuple[str, str]] = set()
    for zid in zone_ids:
        zone = zones.get(zid) or {}
        if zid == "isolation" or not zone.get("subnet"):
            continue
        try:
            net = ipaddress.ip_network(str(zone["subnet"]), strict=False)
            gateway = ipaddress.ip_address(
                str(zone.get("gateway") or next(iter(net.hosts())))
            )
        except (ValueError, StopIteration):
            continue
        if net.version == 4 and gateway in net:
            out.add((str(net), str(gateway)))
    return tuple(sorted(out))


def _overlaps_zone(subnet: ipaddress.IPv4Network) -> bool:
    for zone in T._zones().values():
        try:
            other = ipaddress.ip_network(str(zone.get("subnet")), strict=False)
        except ValueError:
            continue
        if other.version == 4 and subnet.overlaps(other):
            return True
    return False


def _name_skip(published: str | None, name: str, approved: set[str]) -> str | None:
    if published is None:
        return "name_too_long"
    if not _NAME.match(published):
        return "name_reserved"
    refusal = T.name_refusal(published)
    if refusal is not None:
        return refusal
    return None if name in approved else "name_pending"


def plan(
    routers: list[dict[str, Any]],
    previous: dict[str, Any],
    subnet: ipaddress.IPv4Network,
    base: int,
    limit: int = 256,
) -> tuple[list[Route], dict[str, Any], list[dict[str, str]]]:
    hosts = [str(h) for h in itertools.islice(subnet.hosts(), limit)]
    known = set(hosts)
    prev_addr = dict(previous.get("addresses") or {})
    prev_port = dict(previous.get("ports") or {})
    names: dict[str, str] = {}
    wanted: list[
        tuple[dict[str, Any], dict[str, Any], tuple[str, ...], str, str, str | None]
    ] = []
    gateways: dict[str, tuple[tuple[str, str], ...]] = {}
    skipped: list[dict[str, str]] = []
    ordered = sorted(
        routers, key=lambda r: (str(r.get("trusted_at")), r["fingerprint"])
    )
    for entry in ordered:
        if entry.get("suspended"):
            continue
        if S.passport_revocation_problem(entry) is not None:
            continue
        offer = entry.get("received_offer")
        sources = _zone_subnets(list(entry.get("allowed_zones") or []))
        if not isinstance(offer, dict) or not sources:
            continue
        gateways[entry["fingerprint"]] = _zone_gateways(
            list(entry.get("allowed_zones") or [])
        )
        relay = offer.get("relay") or {}
        if not (
            relay.get("url") and relay.get("channel") and relay.get("client_secret")
        ):
            continue
        approved = set(entry.get("approved_names") or [])
        for svc in offer.get("services") or []:
            label = str(svc.get("name", ""))
            offered = svc.get("public_name")
            name = P.partner_name(T.name_prefix(entry), offered) if offered else None
            reason = _name_skip(name, offered, approved) if offered else None
            if reason is not None:
                skipped.append({"service": label, "reason": reason})
                continue
            owner = names.get(name) if name else None
            if owner is not None and owner != entry["fingerprint"]:
                skipped.append({"service": label, "reason": "name_taken"})
                continue
            if len(wanted) >= limit:
                skipped.append({"service": label, "reason": "limit"})
                continue
            if name:
                names[name] = entry["fingerprint"]
            host_key = f"{entry['fingerprint']}:{name or svc['id']}"
            key = f"{entry['fingerprint']}:{svc['id']}"
            wanted.append((entry, svc, sources, host_key, key, name))

    addresses: dict[str, str] = {}
    ports: dict[str, int] = {}
    port_range = range(base, base + limit)
    for _entry, _svc, _src, host_key, key, _name in wanted:
        old = prev_addr.get(host_key)
        if old in known and old not in addresses.values():
            addresses.setdefault(host_key, old)
        port = prev_port.get(key)
        if isinstance(port, int) and port in port_range and port not in ports.values():
            ports[key] = port
    routes: list[Route] = []
    for entry, svc, sources, host_key, key, published in wanted:
        if host_key not in addresses:
            taken = set(addresses.values())
            free = next((h for h in hosts if h not in taken), None)
            if free is None:
                skipped.append(
                    {"service": str(svc.get("name", "")), "reason": "no_address"}
                )
                continue
            addresses[host_key] = free
        if key not in ports:
            taken_ports = set(ports.values())
            ports[key] = next(p for p in port_range if p not in taken_ports)
        routes.append(
            Route(
                partner=entry["fingerprint"],
                partner_label=str(entry.get("label") or ""),
                service=svc["id"],
                name=str(svc.get("name", "")),
                public_name=published,
                protocol=str(svc.get("protocol", "tcp")),
                port=int(svc["port"]),
                address=addresses[host_key],
                local_port=ports[key],
                sources=sources,
                relay=dict(entry["received_offer"].get("relay") or {}),
                gateways=(
                    gateways.get(entry["fingerprint"], ())
                    if svc.get("protocol") == "udp"
                    else ()
                ),
            )
        )
    return routes, {"addresses": addresses, "ports": ports}, skipped


def nft_rules(routes: list[Route], base: int, limit: int = 256) -> dict[str, list[str]]:
    pre: list[str] = []
    inp: list[str] = []
    for route in routes:
        sources = E.anon_set(E.cidr(s) for s in route.sources)
        address = E.ipv4(route.address)
        port, local = E.port(route.port), E.port(route.local_port)
        if route.protocol == "udp":
            for subnet, gateway in route.gateways:
                pre.append(
                    f"meta nfproto ipv4 ip saddr {E.cidr(subnet)} ip daddr {address} "
                    f"udp dport {port} counter dnat ip to {E.ipv4(gateway)}:{local}"
                )
            inp.append(
                f"meta nfproto ipv4 ip saddr {sources} udp dport {local} "
                f"ct status dnat counter accept"
            )
            continue
        pre.append(
            f"meta nfproto ipv4 ip saddr {sources} ip daddr {address} "
            f"tcp dport {port} counter redirect to :{local}"
        )
        inp.append(
            f"meta nfproto ipv4 ip saddr {sources} tcp dport {local} "
            f"ct status dnat counter accept"
        )
    span = f"{E.port(base)}-{E.port(base + limit - 1)}"
    inp.append(f"ct state new tcp dport {span} counter drop")
    inp.append(f"ct state new udp dport {span} counter drop")
    return {PREROUTING_CHAIN: pre, INPUT_CHAIN: inp}


def dns_config(routes: list[Route]) -> str:
    lines = ["# Router federation services (api/federation/gateway.py).", "server:"]
    seen: set[str] = set()
    for route in routes:
        name = route.public_name
        if not name or name in seen or not _NAME.match(name):
            continue
        seen.add(name)
        address = str(ipaddress.IPv4Address(route.address))
        lines.append(f'    local-zone: "{name}." transparent')
        lines.append(f'    local-data: "{name}. 60 IN A {address}"')
    return "\n".join(lines) + "\n"


class _Bridge:

    def __init__(self, ws: Any) -> None:
        self.ws = ws
        self.near, self.far = socket.socketpair()
        self.near.setblocking(False)
        self.far.setblocking(False)
        self.task: asyncio.Task[None] | None = None

    async def run(self) -> None:
        import aiohttp

        reader, writer = await asyncio.open_connection(sock=self.far)

        async def up() -> None:
            while data := await reader.read(32768):
                await self.ws.send_bytes(data)

        async def down() -> None:
            async for message in self.ws:
                if message.type != aiohttp.WSMsgType.BINARY:
                    break
                writer.write(message.data)
                await writer.drain()

        tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            writer.close()


async def _await_ready(ws: Any) -> None:
    import aiohttp

    message = await asyncio.wait_for(ws.receive(), RELAY_READY_TIMEOUT)
    if message.type == aiohttp.WSMsgType.TEXT and len(message.data) <= 128:
        with contextlib.suppress(ValueError):
            answer = json.loads(message.data)
            if isinstance(answer, dict) and answer.get("ready") is True:
                return
    raise H.HandshakeError("relay_not_ready")


def _inner_tls() -> ssl.SSLContext:
    from ..certificates.ssl_manager import STRICT_TLS_GROUPS

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with contextlib.suppress(Exception):
        context.set_groups(STRICT_TLS_GROUPS)
    return context


def _relay_connector(pin: str | None) -> Any:
    from ..browser.remote_transport import relay_connector

    return relay_connector(pin)


def _partner_succession(expected: str, server: str, links: list[Any]) -> Any:
    if links:
        return S.judge_succession(links, server, known=expected)
    event = S.report_retired_key(server)
    if event is not None:
        raise event
    raise H.HandshakeError("wrong_router")


async def open_stream(route: Route, key: Any) -> tuple[Any, Any, Any, str | None]:
    import aiohttp
    from websockets.asyncio.client import connect

    from ..core.config import router_hostname

    relay = route.relay
    T.check_received_relay(relay)
    proxy_tls = route.protocol == "https" and WP.can_proxy_tls(route.public_name)
    session = aiohttp.ClientSession(
        connector=_relay_connector(relay.get("certificate_sha256")),
        timeout=aiohttp.ClientTimeout(total=None, connect=10, sock_read=None),
    )
    try:
        outer = await session.ws_connect(
            f"{relay['url']}/client/{relay['channel']}",
            headers={"Authorization": "Bearer " + str(relay["client_secret"])},
            max_msg_size=65537,
            compress=0,
            heartbeat=25,
        )
        await _await_ready(outer)
        bridge = _Bridge(outer)
        bridge.task = asyncio.create_task(bridge.run())
        inner = await asyncio.wait_for(
            connect(
                f"wss://{router_hostname()}{STREAM_PATH}",
                sock=bridge.near,
                ssl=_inner_tls(),
                server_hostname=str(router_hostname()),
                max_size=H.MAX_SUCCESSION_BYTES,
                compression=None,
                open_timeout=15,
            ),
            20,
        )
        ssl_object = inner.transport.get_extra_info("ssl_object")
        observed = H.certificate_sha256(ssl_object.getpeercert(True))
        hello, nonce = H.client_hello(
            key, route.service, expect=route.partner, proxy_tls=proxy_tls
        )
        await inner.send(hello)
        challenge = await asyncio.wait_for(inner.recv(), 15)
        if H.message_type(challenge) == "key_unknown":
            history = await asyncio.to_thread(S.own_history)
            await inner.send(H.client_succession(list(history.get("links") or [])))
            challenge = await asyncio.wait_for(inner.recv(), 15)
        server, links = H.challenge_key(challenge)
        succession = (
            await asyncio.to_thread(_partner_succession, route.partner, server, links)
            if server != route.partner
            else None
        )
        proof = await asyncio.to_thread(
            H.client_proof,
            key,
            challenge,
            expected_server=server,
            observed_cert=observed,
            client_nonce=nonce,
            service=route.service,
        )
        await inner.send(proof)
        mode = H.ready_mode(await asyncio.wait_for(inner.recv(), 15))
        if succession is not None:
            await asyncio.to_thread(S.apply_succession, succession)
        return session, bridge, inner, mode
    except BaseException:
        await session.close()
        raise


def _source_allowed(peer: str, sources: tuple[str, ...]) -> bool:
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in ipaddress.ip_network(s) for s in sources)


def _partner_dial_refusal(partner: str) -> str | None:
    entry = next(
        (r for r in S.trusted_routers() if r.get("fingerprint") == partner), None
    )
    if entry is None:
        return "untrusted"
    if entry.get("suspended"):
        return "suspended"
    return S.passport_revocation_problem(entry)


async def _dial(route: Route) -> tuple[Any, Any, Any, str | None] | None:
    refusal = await asyncio.to_thread(_partner_dial_refusal, route.partner)
    if refusal is not None:
        STATE.setdefault("errors", {})[route.key] = {
            "code": refusal,
            "at": int(time.time()),
        }
        _logger.info(
            "federation dial refused for service %s: %s", route.service, refusal
        )
        return None
    key = await asyncio.to_thread(S._load_key)
    if key is None:
        return None
    try:
        opened = await open_stream(route, key)
    except Exception as exc:  # noqa: BLE001
        if isinstance(exc, S.KeyEvent):
            await S.announce_key_event(exc)
        code = getattr(exc, "code", None) or type(exc).__name__
        STATE.setdefault("errors", {})[route.key] = {
            "code": str(code),
            "at": int(time.time()),
        }
        _logger.info("federation dial failed for service %s: %s", route.service, code)
        return None
    STATE.setdefault("errors", {}).pop(route.key, None)
    return opened


async def _close_stream(session: Any, bridge: Any, inner: Any) -> None:
    for closer in (
        getattr(inner, "close", None),
        getattr(getattr(bridge, "ws", None), "close", None),
        getattr(session, "close", None),
    ):
        if closer is not None:
            with contextlib.suppress(Exception):
                await closer()
    if bridge is not None:
        if bridge.task is not None:
            bridge.task.cancel()
        with contextlib.suppress(Exception):
            bridge.near.close()


async def _dial_udp(local: int) -> tuple[Any, Any] | None:
    route = _routes.get(local)
    if route is None or route.protocol != "udp":
        return None
    opened = await _dial(route)
    if opened is None:
        return None
    session, bridge, inner, _mode = opened
    return inner, functools.partial(_close_stream, session, bridge, inner)


def _udp_allowed(local: int, peer: str) -> bool:
    route = _routes.get(local)
    return route is not None and _source_allowed(peer, route.sources)


async def _handle(
    route_port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    route = _routes.get(route_port)
    peer = str((writer.get_extra_info("peername") or ("",))[0])
    task = asyncio.current_task()
    entry: tuple[asyncio.Task[None], str, str] | None = None
    session = inner = bridge = None
    paused = False
    try:
        if route is None or not _source_allowed(peer, route.sources):
            return
        if task is not None:
            entry = (task, route.partner, peer)
            _active_tcp.setdefault(route_port, set()).add(entry)
        if route.protocol == "https" and WP.can_proxy_tls(route.public_name):
            with contextlib.suppress(Exception):
                writer.transport.pause_reading()
                paused = True
        opened = await _dial(route)
        if opened is None:
            return
        session, bridge, inner, mode = opened
        if mode == "http_proxy":
            ssl_ctx = await WP.proxy_ssl_context(route.public_name or "")
            if ssl_ctx is None:
                return
            reader, writer = await WP.upgrade_client_tls(reader, writer, ssl_ctx)
            paused = False
        elif paused:
            with contextlib.suppress(Exception):
                writer.transport.resume_reading()
            paused = False

        async def up() -> None:
            while data := await reader.read(32768):
                await inner.send(data)

        async def down() -> None:
            async for data in inner:
                if isinstance(data, str):
                    break
                writer.write(data)
                await writer.drain()

        tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        if entry is not None:
            bucket = _active_tcp.get(route_port)
            if bucket is not None:
                bucket.discard(entry)
                if not bucket:
                    _active_tcp.pop(route_port, None)
        if paused:
            with contextlib.suppress(Exception):
                writer.transport.resume_reading()
        await _close_stream(session, bridge, inner)
        writer.close()


async def _sync_udp(routes: dict[int, Route]) -> None:
    for local in list(_udp_servers):
        if local not in routes or _udp_partners.get(local) != routes[local].partner:
            keep: set[str] = set()
        else:
            keep = {g for _s, g in routes[local].gateways}
        sockets = _udp_servers[local]
        for address in list(sockets):
            if address not in keep:
                transport, server = sockets.pop(address)
                server.close()
                transport.close()
        if not sockets:
            _udp_servers.pop(local)
            _udp_partners.pop(local, None)
    loop = asyncio.get_running_loop()
    for local, route in routes.items():
        sockets = _udp_servers.setdefault(local, {})
        for _subnet, address in route.gateways:
            if address in sockets:
                continue
            try:
                transport, server = await loop.create_datagram_endpoint(
                    functools.partial(_flow_server, local),
                    local_addr=(address, local),
                )
            except OSError as exc:
                _logger.warning(
                    "federation gateway udp %s:%d: %s", address, local, exc.strerror
                )
                continue
            sockets[address] = (transport, server)
        if sockets:
            _udp_partners[local] = route.partner
        else:
            _udp_servers.pop(local, None)
            _udp_partners.pop(local, None)


def _flow_server(local: int) -> D.FlowServer:
    return D.FlowServer(
        functools.partial(_dial_udp, local), functools.partial(_udp_allowed, local)
    )


def _listening(route: Route) -> bool:
    if route.protocol == "udp":
        return bool(_udp_servers.get(route.local_port))
    return route.local_port in _servers


def udp_flows() -> int:
    return sum(len(s.flows) for v in _udp_servers.values() for _t, s in v.values())


async def _sync_listeners(routes: list[Route]) -> None:
    _routes.clear()
    _routes.update({r.local_port: r for r in routes})
    await _sync_udp({r.local_port: r for r in routes if r.protocol == "udp"})
    wanted = {r.local_port: r for r in routes if r.protocol != "udp"}
    for local in list(_active_tcp):
        route = wanted.get(local)
        if route is None:
            for task, _partner, _peer in list(_active_tcp.pop(local, ())):
                task.cancel()
            continue
        for task, partner, peer in list(_active_tcp.get(local, ())):
            if partner != route.partner or not _source_allowed(peer, route.sources):
                task.cancel()
    for local in list(_servers):
        if local not in wanted:
            server = _servers.pop(local)
            server.close()
    for local in wanted:
        if local in _servers:
            continue
        try:
            _servers[local] = await asyncio.start_server(
                functools.partial(_handle, local), host=None, port=local
            )
        except OSError as exc:
            _logger.warning("federation gateway port %d: %s", local, exc.strerror)


async def _apply_firewall(rules: dict[str, list[str]]) -> None:
    from ..network.netfilter import nft

    for chain in (PREROUTING_CHAIN, INPUT_CHAIN):
        await nft.replace_chain(chain, rules[chain])


async def _apply_dns(content: str) -> None:
    from ..network.dns_filter.unbound_utils import atomic_write, reload_unbound

    if await atomic_write(dns_conf_path(), content):
        await reload_unbound()


async def reconcile() -> None:
    global _applied

    with contextlib.suppress(Exception):
        await asyncio.to_thread(S.migrate_trusted_routers)
    subnet = service_subnet()
    if _overlaps_zone(subnet):
        STATE.update(enabled=False, error="subnet_overlaps_zone", routes=[])
        await _sync_listeners([])
        return
    base, limit = port_base(), max_routes()
    routers = await asyncio.to_thread(S.trusted_routers)
    previous = await asyncio.to_thread(S._read_json, ALLOCATIONS_FILE, {})
    routes, allocation, skipped = await asyncio.to_thread(
        plan,
        routers,
        previous if isinstance(previous, dict) else {},
        subnet,
        base,
        limit,
    )
    if allocation != previous:
        await asyncio.to_thread(S._write_json, ALLOCATIONS_FILE, allocation)
    rules = nft_rules(routes, base, limit)
    dns = dns_config(routes)
    signature = (tuple(sorted(rules[PREROUTING_CHAIN])), tuple(rules[INPUT_CHAIN]), dns)
    if signature != _applied:
        await _apply_firewall(rules)
        await _apply_dns(dns)
        _applied = signature
    await _sync_listeners(routes)
    STATE.update(
        enabled=True,
        error=None,
        skipped=skipped,
        udp_flows=udp_flows(),
        routes=[
            {
                "partner": r.partner,
                "partner_label": r.partner_label,
                "service": r.service,
                "name": r.name,
                "public_name": r.public_name,
                "protocol": r.protocol,
                "port": r.port,
                "address": r.address,
                "url": T.service_url(r.protocol, r.public_name or r.address, r.port),
                "listening": _listening(r),
            }
            for r in routes
        ],
    )


_ROTATION_CHECK_SECONDS = 3600.0
_rotation_checked = 0.0


async def _rotate_if_due() -> None:
    global _rotation_checked
    now = time.monotonic()
    if _rotation_checked and now - _rotation_checked < _ROTATION_CHECK_SECONDS:
        return
    _rotation_checked = now
    try:
        if await asyncio.to_thread(S.rotate_if_due):
            await S.persist_key_change()
            _logger.info("federation key rotated on schedule")
    except Exception as exc:  # noqa: BLE001
        _logger.warning("scheduled federation key rotation failed: %s", exc)


async def _loop(interval: float = 30.0) -> None:
    while True:
        await _rotate_if_due()
        try:
            await reconcile()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            STATE["error"] = type(exc).__name__
            _logger.warning(
                "federation gateway reconcile failed: %s", type(exc).__name__
            )
        _kick.clear()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(_kick.wait(), interval)


def kick() -> None:
    _kick.set()


def start() -> None:
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_loop())


async def stop() -> None:
    global _task, _applied
    if _task is not None:
        _task.cancel()
        await asyncio.gather(_task, return_exceptions=True)
    _task = None
    for server in _servers.values():
        server.close()
    _servers.clear()
    for entries in list(_active_tcp.values()):
        for task, _partner, _peer in list(entries):
            task.cancel()
    _active_tcp.clear()
    for sockets in _udp_servers.values():
        for transport, server in sockets.values():
            server.close()
            transport.close()
    _udp_servers.clear()
    _udp_partners.clear()
    _routes.clear()
    _applied = None
