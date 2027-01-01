from __future__ import annotations

import asyncio
import contextlib
import functools
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool

from ..infrastructure.logging.logger_factory import get_module_logger
from . import datagram as D
from . import handshake as H
from . import protocol as P
from . import service as S
from . import terms as T
from . import web_proxy as WP

_logger = get_module_logger(__name__)
federation_stream_router = APIRouter()
HANDSHAKE_TIMEOUT = 10.0
CHUNK = 32768
_open = 0
_handshaking = 0
_recheck_wakeups: set[asyncio.Event] = set()


def kick_recheck() -> None:
    for event in list(_recheck_wakeups):
        event.set()


def _setting(name: str, default: int, low: int, high: int) -> int:
    return S._int_setting(name, default, low, high)


def max_streams() -> int:
    return _setting("FEDERATION_MAX_STREAMS", 32, 1, 256)


def max_handshakes() -> int:
    return _setting("FEDERATION_MAX_HANDSHAKES", 8, 1, 64)


def recheck_seconds() -> int:
    return _setting("FEDERATION_STREAM_RECHECK_SECONDS", 30, 5, 600)


def max_lifetime() -> int:
    return _setting("FEDERATION_STREAM_MAX_SECONDS", 3600, 60, 86400)


def idle_seconds() -> int:
    return _setting("FEDERATION_STREAM_IDLE_SECONDS", 900, 30, 86400)


@functools.lru_cache(maxsize=4)
def _cert_sha256(path: str, mtime_ns: int) -> str:
    return H.pem_certificate_sha256(Path(path).read_bytes())


def own_certificate_sha256() -> str:
    from ..certificates.household_cert import household_tls_files

    cert, _key = household_tls_files()
    return _cert_sha256(cert, Path(cert).stat().st_mtime_ns)


def admit(client: str, service_id: str) -> T.LocalService | str:
    entry = next(
        (r for r in S.trusted_routers() if r.get("fingerprint") == client), None
    )
    if entry is None:
        return "untrusted"
    if entry.get("suspended"):
        return "suspended"
    problem = S.passport_revocation_problem(entry)
    if problem is not None:
        return problem
    for raw in entry.get("offered") or []:
        if raw.get("id") != service_id:
            continue
        try:
            local = T.LocalService.model_validate(raw)
            T._check_target(local.target_host)
            for host in local.peer_hosts:
                T._check_target(host)
        except (ValueError, S.FederationError):
            return "target_unavailable"
        return local
    return "not_offered"


async def _open_target(client: str, service: T.LocalService) -> tuple[Any, Any]:
    if service.protocol == "udp":
        target = await asyncio.wait_for(
            D.DatagramTarget.open(service.target_host, service.port), 5
        )
        return target, target
    if service.protocol != "turn":
        return await asyncio.wait_for(
            asyncio.open_connection(service.target_host, service.port), 5
        )
    from ..browser import turn

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", turn.federation_turn_port()), 5
    )
    try:
        secret = await turn.load_secret()
        writer.write(
            turn.federation_header(secret, client, service.id, int(time.time()))
        )
        await writer.drain()
    except BaseException:
        writer.close()
        raise
    return reader, writer


async def _authenticate(
    ws: WebSocket,
) -> tuple[str, T.LocalService, bool, str | None] | None:
    key = await run_in_threadpool(S._load_key)
    if key is None:
        await ws.send_bytes(H.refused("untrusted"))
        return None
    own_cert = await run_in_threadpool(own_certificate_sha256)
    hello = await asyncio.wait_for(ws.receive_bytes(), HANDSHAKE_TIMEOUT)
    claimed = H.hello_client(hello)
    client_proxy_tls = H.hello_proxy_tls(hello)
    trusted = await run_in_threadpool(S.trusted_routers)
    succession: S.Succession | None = None
    if not any(r.get("fingerprint") == claimed for r in trusted):
        succession = await _partner_rotated(ws, claimed)
        if succession is None:
            return None
    expect = H.hello_expect(hello)
    own_links = (
        await run_in_threadpool(S.own_succession, expect)
        if expect and expect != key.public.fingerprint
        else []
    )
    reply, state = await run_in_threadpool(
        functools.partial(
            H.server_challenge, key, hello, own_cert=own_cert, succession=own_links
        )
    )
    await ws.send_bytes(reply)
    proof = await asyncio.wait_for(ws.receive_bytes(), HANDSHAKE_TIMEOUT)
    await run_in_threadpool(H.server_verify, state, proof)
    client = state.client_key.fingerprint
    if succession is not None:
        try:
            await run_in_threadpool(S.apply_succession, succession)
        except S.KeyEvent as event:
            await S.announce_key_event(event)
            await ws.send_bytes(H.refused("untrusted"))
            return None
    verdict = await run_in_threadpool(admit, client, state.transcript.service)
    if isinstance(verdict, str):
        await ws.send_bytes(H.refused(verdict))
        _logger.info("federation stream refused (%s) for %s", verdict, client[:16])
        return None
    expected_host: str | None = None
    if verdict.public_name:
        entry = next(
            (
                r
                for r in (await run_in_threadpool(S.trusted_routers))
                if r.get("fingerprint") == client
            ),
            None,
        )
        prefix = (
            T.own_prefix(entry, key.public.fingerprint)
            if entry is not None
            else key.public.fingerprint[: P.NAME_PREFIX_CHARS]
        )
        expected_host = P.partner_name(prefix, verdict.public_name)
    return client, verdict, client_proxy_tls, expected_host


async def _partner_rotated(ws: WebSocket, claimed: str) -> S.Succession | None:
    try:
        event = await run_in_threadpool(S.report_retired_key, claimed)
    except S.FederationError:
        event = None
    if event is not None:
        await S.announce_key_event(event)
        await ws.send_bytes(H.refused("untrusted"))
        _logger.warning("federation stream from a retired key %s", claimed[:16])
        return None
    await ws.send_bytes(H.key_unknown())
    try:
        raw = await asyncio.wait_for(ws.receive_bytes(), HANDSHAKE_TIMEOUT)
        chain = H.server_succession(raw)
        return await run_in_threadpool(S.judge_succession, chain, claimed)
    except S.KeyEvent as event:
        await S.announce_key_event(event)
    except (H.HandshakeError, S.FederationError) as exc:
        _logger.info(
            "federation stream refused (untrusted) for %s: %s", claimed[:16], exc
        )
    await ws.send_bytes(H.refused("untrusted"))
    return None


async def _judge(client: str, service: T.LocalService, last: dict[str, float]) -> str:
    started = time.monotonic()
    wake = asyncio.Event()
    _recheck_wakeups.add(wake)
    try:
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(wake.wait(), timeout=recheck_seconds())
            wake.clear()
            now = time.monotonic()
            if now - started > max_lifetime():
                return "lifetime"
            if now - last["io"] > idle_seconds():
                return "idle"
            current = await run_in_threadpool(admit, client, service.id)
            if isinstance(current, str):
                return current
            if (
                current.target_host,
                current.port,
                current.protocol,
                current.upstream_host,
                current.upstream_cert_sha256,
            ) != (
                service.target_host,
                service.port,
                service.protocol,
                service.upstream_host,
                service.upstream_cert_sha256,
            ):
                return "not_offered"
    finally:
        _recheck_wakeups.discard(wake)


async def _pipe(
    ws: WebSocket,
    reader: Any,
    writer: Any,
    client: str,
    service: T.LocalService,
) -> str:
    last = {"io": time.monotonic()}

    async def upload() -> None:
        while True:
            data = await ws.receive_bytes()
            last["io"] = time.monotonic()
            writer.write(data)
            await asyncio.wait_for(writer.drain(), 30)

    async def download() -> None:
        while data := await reader.read(CHUNK):
            last["io"] = time.monotonic()
            await asyncio.wait_for(ws.send_bytes(data), 30)

    tasks = {
        asyncio.create_task(upload()): "client_closed",
        asyncio.create_task(download()): "target_closed",
    }
    referee = asyncio.create_task(_judge(client, service, last))
    done, _ = await asyncio.wait([*tasks, referee], return_when=asyncio.FIRST_COMPLETED)
    for task in [*tasks, referee]:
        task.cancel()
    await asyncio.gather(*tasks, referee, return_exceptions=True)
    if referee in done and not referee.cancelled() and referee.exception() is None:
        return str(referee.result())
    return next((tasks[t] for t in done if t in tasks), "closed")


async def _handshake(
    ws: WebSocket,
) -> tuple[str, T.LocalService, bool, str | None] | None:
    global _handshaking
    if _handshaking >= max_handshakes():
        await ws.send_bytes(H.refused("busy"))
        return None
    _handshaking += 1
    try:
        return await _authenticate(ws)
    except H.HandshakeError as exc:
        with contextlib.suppress(Exception):
            await ws.send_bytes(H.refused(exc.code))
        _logger.info("federation stream handshake failed: %s", exc.code)
        return None
    except (TimeoutError, WebSocketDisconnect):
        return None
    finally:
        _handshaking -= 1


@federation_stream_router.websocket("/federation/v1/stream")
async def federation_stream(ws: WebSocket) -> None:
    global _open
    await ws.accept()
    if _open >= max_streams():
        await ws.send_bytes(H.refused("busy"))
        await ws.close()
        return
    writer: Any = None
    counted = False
    try:
        admitted = await _handshake(ws)
        if admitted is None:
            return
        if _open >= max_streams():
            await ws.send_bytes(H.refused("busy"))
            return
        _open += 1
        counted = True
        client, service, client_proxy_tls, expected_host = admitted
        if service.upstream_host:
            if service.protocol == "https" and not client_proxy_tls:
                await ws.send_bytes(H.refused("proxy_tls_required"))
                _logger.info(
                    "federation stream refused (proxy_tls_required) for %s",
                    client[:16],
                )
                return
            await ws.send_bytes(
                H.ready("http_proxy" if service.protocol == "https" else None)
            )
            _logger.info(
                "federation web proxy opened: %s -> service %s",
                client[:16],
                service.id,
            )
            last = {"io": time.monotonic()}

            def touch() -> None:
                last["io"] = time.monotonic()

            reason = await WP.proxy_http_stream(
                ws, service, expected_host, _judge(client, service, last), touch
            )
            _logger.info("federation web proxy closed (%s): %s", reason, client[:16])
            return
        try:
            reader, writer = await _open_target(client, service)
        except (OSError, TimeoutError, RuntimeError):
            await ws.send_bytes(H.refused("target_unavailable"))
            return
        await ws.send_bytes(H.ready())
        _logger.info(
            "federation stream opened: %s -> service %s", client[:16], service.id
        )
        reason = await _pipe(ws, reader, writer, client, service)
        _logger.info("federation stream closed (%s): %s", reason, client[:16])
    finally:
        if counted:
            _open -= 1
        if writer is not None:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        with contextlib.suppress(Exception):
            await ws.close()


def status() -> dict[str, Any]:
    return {
        "open_streams": _open,
        "max_streams": max_streams(),
        "handshakes": _handshaking,
    }
