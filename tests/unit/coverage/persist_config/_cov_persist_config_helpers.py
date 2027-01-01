from __future__ import annotations

import fnmatch
import hashlib
from typing import Any

from api.infrastructure.security.crypto_utils import CryptoUtils


def fast_derive_key(
    password: bytes, salt: bytes, length: int = 32, iterations: int = 600000
) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, 1, length)


def install_fast_kdf(monkeypatch) -> None:
    monkeypatch.setattr(CryptoUtils, "derive_key", staticmethod(fast_derive_key))


class FakeKV:

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.store: dict[str, Any] = dict(data or {})
        self.set_calls: list[tuple[str, Any, Any]] = []
        self.keys_calls: list[tuple[str, Any]] = []

    async def get(self, key: str, default: Any = None) -> Any:
        return self.store.get(key, default)

    async def mget(self, keys: list[str]) -> list[Any]:
        return [self.store.get(key) for key in keys]

    async def set(self, key: str, value: Any, expire: Any = None, **_: Any) -> bool:
        self.set_calls.append((key, value, expire))
        self.store[key] = value
        return True

    async def delete(self, key: str) -> bool:
        return self.store.pop(key, None) is not None

    async def keys(
        self,
        pattern: str = "*",
        user_context: Any = None,
        *,
        scan_count: int = 100,
        primary_only: bool = False,
    ) -> list[str]:
        self.keys_calls.append((pattern, user_context))
        self.scan_counts = getattr(self, "scan_counts", []) + [scan_count]
        return sorted(k for k in self.store if fnmatch.fnmatchcase(k, pattern))


class FailingKV(FakeKV):

    async def get(self, key: str, default: Any = None) -> Any:
        raise RuntimeError("db down")

    async def set(self, key: str, value: Any, expire: Any = None, **_: Any) -> bool:
        raise RuntimeError("db down")

    async def delete(self, key: str) -> bool:
        raise RuntimeError("db down")

    async def keys(
        self,
        pattern: str = "*",
        user_context: Any = None,
        *,
        scan_count: int = 100,
        primary_only: bool = False,
    ) -> list[str]:
        raise RuntimeError("db down")
