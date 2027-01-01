import asyncio
import hashlib
import time

import anyio
from fastapi import Request

from ...core.config import _get_system_value

_panels: dict[tuple[str, str], float] = {}
_release_lock = asyncio.Lock()


def identity(request: Request) -> str:
    from ...auth.endpoints import _extract_token_from_request

    token = _extract_token_from_request(request)
    if token:
        return hashlib.sha256(token.encode()).hexdigest()
    from ...network.utilities import get_client_ip

    return "cert:" + str(get_client_ip(request))


def touch(request: Request, panel: str) -> None:
    active_count()
    key = (identity(request), panel)
    if len(_panels) >= 256 and key not in _panels:
        return
    _panels[key] = time.monotonic()


def active_count() -> int:
    deadline = time.monotonic() - _get_system_value(
        "VOICE_PANEL_TIMEOUT_SECONDS", 300, int
    )
    for key, seen in list(_panels.items()):
        if seen <= deadline:
            del _panels[key]
    return len(_panels)


async def logout(request: Request) -> None:
    owner = identity(request)
    for key in list(_panels):
        if key[0] == owner:
            del _panels[key]
    if not active_count():
        try:
            await release_if_idle()
        except Exception:
            from ...infrastructure.logging.logger_factory import get_module_logger

            get_module_logger(__name__).exception("Voice cleanup after logout failed")


async def release(*, shutdown: bool = False) -> None:
    from . import maintenance, service
    from .compute import voice_compute
    from .stt import whisper_stt

    for runtime in (service.engine._llm, whisper_stt.worker):
        process = getattr(runtime, "process", None)
        if process is not None and process.poll() is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
    if shutdown:
        await maintenance.cancel_background()

    def close() -> None:
        with voice_compute:
            service.engine.unload_model()
            whisper_stt.worker.close()

    await anyio.to_thread.run_sync(close)


async def release_if_idle() -> None:
    from . import service

    if service.command_lock.locked() or service.speech_lock.locked():
        return
    async with _release_lock, service.command_lock, service.speech_lock:
        await release()


async def wait_for_release() -> None:
    async with _release_lock:
        pass


async def run() -> None:
    from .service import is_enabled

    try:
        while True:
            try:
                if not is_enabled() or not active_count():
                    await release_if_idle()
            except Exception:
                from ...infrastructure.logging.logger_factory import get_module_logger

                get_module_logger(__name__).exception("Voice memory cleanup failed")
            await asyncio.sleep(5)
    finally:
        with anyio.CancelScope(shield=True):
            await release(shutdown=True)
