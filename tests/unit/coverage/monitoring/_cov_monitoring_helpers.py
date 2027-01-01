from __future__ import annotations

import io
from typing import Any


class FakeProc:

    def __init__(
        self,
        returncode: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        raise_timeout: bool = False,
    ) -> None:
        self.returncode = returncode
        self._stdout = stdout
        self._stderr = stderr
        self._raise_timeout = raise_timeout
        self.killed = False
        self.waited = False

    async def communicate(self):
        if self._raise_timeout:
            raise TimeoutError
        return self._stdout, self._stderr

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> int:
        self.waited = True
        return self.returncode


class FakeKV:

    def __init__(self, data: dict[str, Any] | None = None, fail: bool = False):
        self.data: dict[str, Any] = dict(data or {})
        self.fail = fail
        self.sets: list[tuple[str, Any, Any]] = []

    async def get(self, key: str):
        if self.fail:
            raise RuntimeError("storage down")
        return self.data.get(key)

    async def set(self, key: str, value: Any, expire: Any = None, **_kw):
        if self.fail:
            raise RuntimeError("storage down")
        self.data[key] = value
        self.sets.append((key, value, expire))
        return True

    async def ping(self, *, primary_only=False):
        if self.fail:
            raise RuntimeError("redis unreachable")
        return True


def fake_open_factory(files: dict[str, str]):

    def _open(path, mode="r", *args, **kwargs):
        key = str(path)
        if key not in files:
            raise FileNotFoundError(key)
        content = files[key]
        if isinstance(content, BaseException):
            raise content
        if "b" in mode:
            return io.BytesIO(content.encode() if isinstance(content, str) else content)
        return io.StringIO(content)

    return _open
