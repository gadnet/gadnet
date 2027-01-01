from __future__ import annotations

import asyncio
from typing import Any


class Recorder:

    def __init__(self) -> None:
        self.events: list[str] = []

    def add(self, name: str) -> None:
        self.events.append(name)

    def index(self, name: str) -> int:
        return self.events.index(name)


class FakeService:

    def __init__(
        self,
        rec: Recorder,
        name: str,
        *,
        start_result: Any = None,
        start_exc: BaseException | None = None,
        stop_exc: BaseException | None = None,
    ) -> None:
        self.rec = rec
        self.name = name
        self.start_result = start_result
        self.start_exc = start_exc
        self.stop_exc = stop_exc

    async def start(self):
        self.rec.add(f"{self.name}.start")
        if self.start_exc is not None:
            raise self.start_exc
        return self.start_result

    async def stop(self):
        self.rec.add(f"{self.name}.stop")
        if self.stop_exc is not None:
            raise self.stop_exc


def forever(rec: Recorder, name: str, *, exc_on_cancel: BaseException | None = None):

    async def _coro(*args, **kwargs):
        rec.add(f"{name}.run")
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            rec.add(f"{name}.cancelled")
            if exc_on_cancel is not None:
                raise exc_on_cancel from None
            raise

    return _coro


def set_event() -> asyncio.Event:
    ev = asyncio.Event()
    ev.set()
    return ev


def import_main(tmp_dir):
    import importlib
    import sys

    import pytest

    if "api.main" in sys.modules:
        return sys.modules["api.main"]
    import api.core.config as core_config
    import api.infrastructure.configuration.env_initializer as ei

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(ei, "initialize_secure_environment", lambda: True)
        mp.setattr(
            core_config, "FIRST_BOOT_MARKER", str(tmp_dir / ".first-boot-completed")
        )
        mp.setenv("LOCALAPPDATA", str(tmp_dir))
        return importlib.import_module("api.main")
