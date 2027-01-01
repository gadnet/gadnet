from __future__ import annotations

import builtins
import fnmatch
import json
import os
import pathlib
from typing import Any


class FakeRedisClient:
    def __init__(self, *, fail_ping: int = 0, corrupt: bool = False) -> None:
        self.fail_ping = fail_ping
        self.corrupt = corrupt
        self.store: dict[str, Any] = {}
        self.ping_calls = 0
        self.deleted: list[str] = []

    async def ping(self):
        self.ping_calls += 1
        if self.fail_ping > 0:
            self.fail_ping -= 1
            raise ConnectionError("redis down")
        return True

    async def set(self, key, value, ex=None):
        self.store[key] = value

    async def get(self, key):
        if self.corrupt:
            return json.dumps({"startup_check": False})
        return self.store.get(key)

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)


class FakeRedisBackend:
    def __init__(self, client: FakeRedisClient, *, fail_connect: int = 0) -> None:
        self.client = client
        self.fail_connect = fail_connect
        self.connect_calls = 0

    async def _connect(self):
        self.connect_calls += 1
        if self.fail_connect > 0:
            self.fail_connect -= 1
            raise ConnectionError("connect refused")


class FakeDB:
    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.data: dict[str, Any] = dict(data or {})
        self.sets: dict[str, set] = {}
        self.file_health: dict[str, Any] = {
            "available": True,
            "data_directory": "/var/lib/gadnet",
        }
        self.redis_backend = FakeRedisBackend(FakeRedisClient())
        self.fail_get: set[str] = set()
        self.fail_set: set[str] = set()
        self.fail_keys = False
        self.fail_scan = False
        self.scan_page = 2
        self.set_calls: list[tuple[str, Any]] = []

    async def _check_file_health(self):
        if isinstance(self.file_health, Exception):
            raise self.file_health
        return self.file_health

    async def keys(self, pattern, user_context=None):
        if self.fail_keys:
            raise ConnectionError("keys failed")
        return [k for k in self.data if fnmatch.fnmatchcase(k, pattern)]

    async def get(self, key, *a, **kw):
        if key in self.fail_get:
            raise ConnectionError(f"get {key} failed")
        return self.data.get(key)

    async def set(self, key, value, *a, **kw):
        if key in self.fail_set:
            raise ConnectionError(f"set {key} failed")
        self.set_calls.append((key, value))
        self.data[key] = value
        return True

    async def delete(self, key):
        return 1 if self.data.pop(key, None) is not None else 0

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def scan(self, cursor, match="*", count=10):
        if self.fail_scan:
            raise ConnectionError("scan failed")
        keys = sorted(k for k in self.data if fnmatch.fnmatchcase(k, match))
        page = keys[cursor : cursor + self.scan_page]
        nxt = cursor + self.scan_page
        return (0 if nxt >= len(keys) else nxt), page


class FsRedirect:

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.map: dict[str, pathlib.Path] = {}
        self.live_pids: set[int] = set()

    def target(self, device_path: str) -> pathlib.Path:
        tgt = self.map.get(device_path)
        if tgt is None:
            tgt = self.root / device_path.strip("/").replace("/", "__")
            self.map[device_path] = tgt
        return tgt

    def put(self, device_path: str, content: str) -> pathlib.Path:
        tgt = self.target(device_path)
        tgt.write_text(content, encoding="utf-8")
        return tgt

    def _resolve(self, p) -> pathlib.Path | None:
        key = p.as_posix() if isinstance(p, pathlib.PurePath) else str(p)
        key = key.replace("\\", "/")
        return self.map.get(key)

    def install(self, monkeypatch, module) -> None:
        orig_exists = pathlib.Path.exists
        orig_os_exists = os.path.exists
        redirect = self

        def fake_path_exists(self_path, *a, **kw):
            tgt = redirect._resolve(self_path)
            if tgt is not None:
                return orig_exists(tgt)
            return orig_exists(self_path, *a, **kw)

        def fake_os_exists(p):
            s = str(p).replace("\\", "/")
            if s.startswith("/proc/"):
                try:
                    return int(s.split("/")[2]) in redirect.live_pids
                except ValueError:
                    return False
            tgt = redirect._resolve(s)
            if tgt is not None:
                return orig_os_exists(tgt)
            return orig_os_exists(p)

        def fake_open(file, *a, **kw):
            tgt = redirect._resolve(file)
            if tgt is not None:
                return builtins.open(tgt, *a, **kw)
            return builtins.open(file, *a, **kw)

        monkeypatch.setattr(pathlib.Path, "exists", fake_path_exists)
        monkeypatch.setattr(os.path, "exists", fake_os_exists)
        monkeypatch.setattr(module, "open", fake_open, raising=False)
