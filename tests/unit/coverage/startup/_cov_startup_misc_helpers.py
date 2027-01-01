from __future__ import annotations

from typing import Any


class FakeAudit:

    def __init__(self, fail: BaseException | None = None) -> None:
        self.events: list[dict[str, Any]] = []
        self.fail = fail

    async def log_security_event(self, **kwargs: Any) -> None:
        if self.fail is not None:
            raise self.fail
        self.events.append(kwargs)

    def types(self) -> list[str]:
        return [e["event_type"] for e in self.events]


class FakeDB:

    def __init__(self, data: dict | None = None) -> None:
        self.data: dict[str, Any] = dict(data or {})
        self.sets: list[tuple[str, Any, Any]] = []
        self.fail_get = False
        self.fail_set = False

    async def get(self, key: str) -> Any:
        if self.fail_get:
            raise ConnectionError("redis down")
        return self.data.get(key)

    async def set(self, key: str, value: Any, expire: Any = None) -> bool:
        if self.fail_set:
            raise ConnectionError("redis down")
        self.sets.append((key, value, expire))
        self.data[key] = value
        return True


def install_audit(monkeypatch, audit: FakeAudit) -> FakeAudit:
    from api.infrastructure.logging import audit_logger as al_mod

    monkeypatch.setattr(al_mod, "audit_logger", audit)
    return audit
