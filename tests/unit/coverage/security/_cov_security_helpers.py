from __future__ import annotations

import fnmatch
from typing import Any


class FakeDb:

    def __init__(self, fail: set[str] | None = None) -> None:
        self.store: dict[str, Any] = {}
        self.expires: dict[str, Any] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.fail = set(fail or ())
        self.calls: list[tuple[str, tuple]] = []

    def _check(self, name: str, *args: Any) -> None:
        self.calls.append((name, args))
        if name in self.fail:
            raise RuntimeError(f"db.{name} unavailable")

    async def get(self, key: str, default: Any = None) -> Any:
        self._check("get", key)
        return self.store.get(key, default)

    async def set(self, key: str, value: Any, expire: Any = None, **_: Any) -> bool:
        self._check("set", key)
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key: str) -> bool:
        self._check("delete", key)
        self.expires.pop(key, None)
        return self.store.pop(key, None) is not None

    async def keys(self, pattern: str = "*", **_: Any) -> list[str]:
        self._check("keys", pattern)
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def get_user_safe(self, username: str) -> Any:
        self._check("get_user_safe", username)
        return self.store.get(f"user:{username}")

    async def zadd(self, key: str, member: str, score: float) -> int:
        self._check("zadd", key)
        self.zsets.setdefault(key, {})[member] = score
        return 1

    async def zremrangebyscore(self, key: str, low: float, high: float) -> int:
        self._check("zremrangebyscore", key)
        bucket = self.zsets.get(key, {})
        doomed = [m for m, s in bucket.items() if low <= s <= high]
        for m in doomed:
            del bucket[m]
        return len(doomed)

    async def zcard(self, key: str) -> int:
        self._check("zcard", key)
        return len(self.zsets.get(key, {}))

    async def expire(self, key: str, seconds: int) -> bool:
        self._check("expire", key)
        self.expires[key] = seconds
        return True


class FakeResponse:

    def __init__(self, status: int, json_body: Any = None, text: str = "") -> None:
        self.status = status
        self._json = json_body if json_body is not None else {}
        self._text = text

    async def json(self) -> Any:
        return self._json

    async def text(self) -> str:
        return self._text

    async def __aenter__(self) -> FakeResponse:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False


class FakeSessionFactory:

    def __init__(self, status: int = 200, json_body: Any = None, text: str = ""):
        self.status = status
        self.json_body = json_body
        self.text = text
        self.posts: list[dict[str, Any]] = []
        self.session_kwargs: list[dict[str, Any]] = []
        self.raise_on_post: Exception | None = None

    def __call__(self, **kwargs: Any) -> _FakeSession:
        self.session_kwargs.append(kwargs)
        return _FakeSession(self)


class _FakeSession:
    def __init__(self, factory: FakeSessionFactory) -> None:
        self._factory = factory

    async def __aenter__(self) -> _FakeSession:
        return self

    async def __aexit__(self, *exc: object) -> bool:
        return False

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        if self._factory.raise_on_post is not None:
            raise self._factory.raise_on_post
        self._factory.posts.append({"url": url, **kwargs})
        return FakeResponse(
            self._factory.status, self._factory.json_body, self._factory.text
        )
