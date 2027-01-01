from __future__ import annotations

import base64
import importlib
from types import SimpleNamespace
from typing import Any

import pytest


class FakePipeline:
    def __init__(self, db: FakeCacheDB) -> None:
        self._db = db
        self._ops: list[tuple[str, tuple]] = []

    def srem(self, key, member):
        self._ops.append(("srem", (key, member)))
        return self

    def sadd(self, key, member):
        self._ops.append(("sadd", (key, member)))
        return self

    def delete(self, key):
        self._ops.append(("delete", (key,)))
        return self

    def expire(self, key, seconds):
        self._ops.append(("expire", (key, seconds)))
        return self

    async def execute(self):
        if self._db.fail_pipeline:
            raise ConnectionError("pipeline down")
        out = []
        for op, args in self._ops:
            if op == "srem":
                self._db.sets.setdefault(args[0], set()).discard(args[1])
            elif op == "sadd":
                self._db.sets.setdefault(args[0], set()).add(args[1])
            elif op == "delete":
                self._db.store.pop(args[0], None)
                self._db.sets.pop(args[0], None)
            elif op == "expire":
                self._db.expires[args[0]] = args[1]
            out.append(True)
        self._ops.clear()
        return out


class FakeCacheDB:
    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set[str]] = {}
        self.expires: dict[str, int | None] = {}
        self.fail_get = False
        self.fail_set = False
        self.fail_pipeline = False
        self.fail_count = False
        self.set_calls = 0
        self.redis_backend = None

    async def get(self, key):
        if self.fail_get:
            raise ConnectionError("redis down")
        return self.store.get(key)

    async def mget(self, keys):
        if self.fail_get:
            raise ConnectionError("redis down")
        return [self.store.get(k) for k in keys]

    async def set(self, key, value, expire=None):
        if self.fail_set:
            raise ConnectionError("redis down")
        self.set_calls += 1
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def execute_lua(self, script, keys, args):
        assert script.startswith("-- cache-tag-index-add")
        key = keys[0]
        existed = key in self.sets
        self.sets.setdefault(key, set()).add(args[0])
        requested = int(args[1])
        remaining = self.expires.get(key)
        if requested <= 0:
            self.expires.pop(key, None)
        elif not existed or (remaining is not None and remaining < requested):
            self.expires[key] = requested
        return 1

    async def count_keys(self, pattern):
        if self.fail_count:
            raise ConnectionError("redis down")
        prefix = pattern.rstrip("*")
        return sum(1 for k in self.store if k.startswith(prefix))

    def pipeline(self):
        return FakePipeline(self)


@pytest.fixture
def fake_db(monkeypatch):
    ac = importlib.import_module("api.cache.advanced_cache")

    fdb = FakeCacheDB()
    monkeypatch.setattr(ac, "db", fdb)
    return fdb


def make_config(encrypt: bool):
    return SimpleNamespace(
        security=SimpleNamespace(ENCRYPT_REDIS_DATA=encrypt, ENCRYPTION_KEY="k" * 32)
    )


@pytest.fixture
def fake_crypto(monkeypatch):
    ac = importlib.import_module("api.cache.advanced_cache")
    from api.infrastructure.security.crypto_utils import CryptoUtils

    state = {"fail_decrypt": False, "encrypts": 0}

    def _enc(data, key=None):
        state["encrypts"] += 1
        raw = data if isinstance(data, bytes) else data.encode("utf-8")
        return "ENC:" + base64.b64encode(raw).decode("ascii")

    def _dec(data, key=None, **kwargs):
        if state["fail_decrypt"] or not str(data).startswith("ENC:"):
            raise ValueError("bad tag")
        return base64.b64decode(data[4:]).decode("utf-8")

    monkeypatch.setattr(CryptoUtils, "encrypt_data", staticmethod(_enc))
    monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(_dec))
    monkeypatch.setattr(ac, "get_config", lambda: make_config(True))
    return state


@pytest.fixture
def fake_system_values(monkeypatch):
    ac = importlib.import_module("api.cache.advanced_cache")
    import api.core.config as cfg

    values: dict[str, Any] = {}

    def _get(key, default=None, value_type=None):
        v = values.get(key, default)
        return value_type(v) if value_type and v is not None else v

    monkeypatch.setattr(cfg, "_get_system_value", _get)
    monkeypatch.setattr(ac, "_GZIP_OFFLOAD_MIN_BYTES", None)
    return values
