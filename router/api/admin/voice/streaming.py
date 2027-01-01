from __future__ import annotations

import asyncio
import json
import secrets
import time
from collections import OrderedDict
from contextlib import suppress
from dataclasses import dataclass

import anyio
from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from . import service
from .stt import MAX_PCM_BYTES, PCM_BYTES_PER_SECOND, PCM_SAMPLE_RATE, whisper_stt

stream_router = APIRouter(prefix="/admin/api/voice", tags=["Voice Assistant"])
logger = get_module_logger(__name__)
TICKET_TTL = 20
MAX_CONNECTIONS = 4
MAX_FRAME_BYTES = 32768
_connections = 0


@dataclass(frozen=True)
class Ticket:
    username: str
    address: str
    origin: str
    created: float


_tickets: OrderedDict[str, Ticket] = OrderedDict()


async def _close(websocket: WebSocket, code: int = 1000) -> None:
    if websocket.application_state.name != "DISCONNECTED":
        with suppress(WebSocketDisconnect, RuntimeError):
            await websocket.close(code=code)


def issue_ticket(request: Request, username: str) -> dict:
    now = time.monotonic()
    for key, ticket in list(_tickets.items()):
        if now - ticket.created >= TICKET_TTL:
            del _tickets[key]
    while len(_tickets) >= 128:
        _tickets.popitem(last=False)
    token = secrets.token_urlsafe(32)
    _tickets[token] = Ticket(
        username, get_client_ip(request), str(request.base_url).rstrip("/"), now
    )
    return {"ticket": token, "max_seconds": 30, "sample_rate": PCM_SAMPLE_RATE}


def consume_ticket(token: str, request: Request, origin: str) -> bool:
    ticket = _tickets.pop(token, None)
    return bool(
        ticket
        and time.monotonic() - ticket.created < TICKET_TTL
        and ticket.address == get_client_ip(request)
        and ticket.origin == origin
    )


async def _capture(websocket: WebSocket, language: str) -> None:
    audio = bytearray()
    changed = asyncio.Event()
    stopped = False
    disconnected = False
    invalid = False

    async def receive_audio():
        nonlocal stopped, disconnected, invalid
        deadline = time.monotonic() + 35
        try:
            while not stopped:
                message = await asyncio.wait_for(
                    websocket.receive(), min(5, max(0.01, deadline - time.monotonic()))
                )
                if message["type"] == "websocket.disconnect":
                    disconnected = True
                    break
                if message.get("text") == "stop":
                    break
                frame = message.get("bytes")
                if (
                    not frame
                    or len(frame) % 2
                    or len(frame) > MAX_FRAME_BYTES
                    or len(audio) + len(frame) > MAX_PCM_BYTES
                ):
                    invalid = True
                    break
                audio.extend(frame)
                changed.set()
                if len(audio) == MAX_PCM_BYTES or time.monotonic() >= deadline:
                    break
        except (TimeoutError, WebSocketDisconnect, RuntimeError):
            disconnected = websocket.client_state.name == "DISCONNECTED"
        finally:
            stopped = True
            changed.set()

    async def transcribe_audio():
        nonlocal stopped, disconnected
        last_size = -1
        last_text = ""
        last_decode = 0.0
        interval = max(
            0.5, _get_system_value("VOICE_STT_PARTIAL_INTERVAL_SECONDS", 2.0, float)
        )
        while True:
            await changed.wait()
            changed.clear()
            if disconnected:
                return
            if invalid:
                await websocket.send_json({"type": "error", "code": "INVALID_AUDIO"})
                return
            size = len(audio)
            if not stopped and size < interval * PCM_BYTES_PER_SECOND:
                continue
            remaining = interval - (time.monotonic() - last_decode)
            if not stopped and remaining > 0:
                try:
                    await asyncio.wait_for(changed.wait(), remaining)
                except TimeoutError:
                    pass
                changed.set()
                continue
            text = last_text if size == last_size else ""
            try:
                if size and size != last_size:
                    snapshot = bytes(audio)
                    last_decode = time.monotonic()
                    await websocket.send_json({"type": "processing"})
                    try:
                        text = await anyio.to_thread.run_sync(
                            lambda: whisper_stt.transcribe_pcm(snapshot, language)
                        )
                    except Exception as exc:
                        logger.warning(
                            "Speech decoding failed: error_type=%s", type(exc).__name__
                        )
                        stopped = True
                        if not disconnected:
                            await websocket.send_json(
                                {"type": "error", "code": "TRANSCRIPTION_FAILED"}
                            )
                            await _close(websocket, 1011)
                        return
                    last_size = size
                    last_text = text
                if disconnected:
                    return
                final = stopped and len(audio) == size
                await websocket.send_json(
                    {"type": "transcript", "text": text, "final": final}
                )
                if final:
                    return
            except (WebSocketDisconnect, RuntimeError) as exc:
                logger.warning("Speech stream ended: error_type=%s", type(exc).__name__)
                disconnected = True
                stopped = True
                await _close(websocket, 1011)
                return
            except Exception as exc:
                logger.warning(
                    "Speech decoding failed: error_type=%s", type(exc).__name__
                )
                stopped = True
                await websocket.send_json(
                    {"type": "error", "code": "TRANSCRIPTION_FAILED"}
                )
                await _close(websocket, 1011)
                return

    async with asyncio.TaskGroup() as group:
        group.create_task(receive_audio())
        group.create_task(transcribe_audio())


@stream_router.websocket("/stream")
async def speech_stream(websocket: WebSocket):
    global _connections
    origin = websocket.headers.get("origin", "")
    expected_origin = "https://" + websocket.headers.get("host", "")
    if origin != expected_origin or _connections >= MAX_CONNECTIONS:
        await _close(websocket, 1008)
        return
    _connections += 1
    try:
        await websocket.accept()
        message = await asyncio.wait_for(websocket.receive(), 5)
        first = message.get("text")
        if not isinstance(first, str) or len(first) > 512:
            await _close(websocket, 1008)
            return
        credentials = json.loads(first)
        request = Request({**websocket.scope, "type": "http", "method": "GET"})
        token = credentials.get("ticket") if isinstance(credentials, dict) else None
        if not isinstance(token, str) or not consume_ticket(token, request, origin):
            await _close(websocket, 1008)
            return
        from ...i18n import get_configured_language

        if (
            not service.is_enabled()
            or not whisper_stt.is_ready()
            or service.speech_lock.locked()
        ):
            await websocket.send_json({"type": "error", "code": "SPEECH_UNAVAILABLE"})
            await _close(websocket, 1013)
            return
        async with service.speech_lock:
            await websocket.send_json({"type": "ready", "max_seconds": 30})
            await _capture(websocket, get_configured_language())
        await _close(websocket)
    except (TimeoutError, ValueError, WebSocketDisconnect, RuntimeError):
        await _close(websocket, 1008)
    finally:
        _connections -= 1
