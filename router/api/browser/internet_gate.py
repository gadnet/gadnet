from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.internet_access.enforce import ProfileIndex, effective_rule
from ..network.internet_access.planner import ActiveRule, Plan

_logger = get_module_logger(__name__)

BLOCK_SOURCE = "internet_access"
_MAX_PEOPLE = 4096


def _mac_keys(keys: Any) -> list[str]:
    from ..network.dns_filter.device_keys import is_mac_key

    return [k for k in keys or () if is_mac_key(k)]


class InternetGate:

    def __init__(self, client_of: Callable[[str, str | None], Any] | None) -> None:
        from .policy_generation import GenerationWatch

        self._client_of = client_of
        self._plan: Plan | None = None
        self._index = ProfileIndex({})
        self._closed: frozenset[str] = frozenset()
        self._digest: str | None = None
        self._loaded_at = 0.0
        self._loaded_generation: int | None = None
        self._generation = GenerationWatch()
        self._reload: asyncio.Task[bool] | None = None
        self._listeners: list[Callable[[], None]] = []
        self._people: dict[str, str] = {}

    def add_listener(self, callback: Callable[[], None]) -> None:
        self._listeners.append(callback)

    @property
    def loaded(self) -> bool:
        return self._plan is not None

    async def load(self) -> bool:
        from ..network.internet_access import service
        from ..network.zones.manager import zone_manager

        generation = await self._generation.current(force=True)
        try:
            plan = await service.current_plan()
            zones = await zone_manager.list_zones()
        finally:
            self._loaded_at = time.monotonic()
        closed = [
            z.zone_id for z in zones if getattr(z, "internet_access", True) is False
        ]
        self._loaded_generation = generation
        return self.use(plan, closed)

    def use(self, plan: Plan, closed_zones: Any = ()) -> bool:
        closed = frozenset(closed_zones)
        digest = plan.digest(sorted(closed))
        changed = digest != self._digest
        self._plan = plan
        self._index = ProfileIndex(plan.profiles)
        self._closed = closed
        self._digest = digest
        if changed:
            for callback in list(self._listeners):
                with contextlib.suppress(Exception):
                    callback()
        return changed

    def _start_reload(self) -> asyncio.Task[bool]:
        if self._reload is None or self._reload.done():
            self._reload = asyncio.create_task(self.load())
            self._reload.add_done_callback(_log_reload_failure)
        return self._reload

    async def current(self, wait: float = 2.0) -> None:
        from ..network.internet_access.service import tick_seconds

        if self._plan is None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self._start_reload()), wait)
            return
        generation = await self._generation.current()
        if generation is not None and generation != self._loaded_generation:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(asyncio.shield(self._start_reload()), wait)
            return
        if time.monotonic() - self._loaded_at >= tick_seconds():
            self._start_reload()

    def rule(self, username: str | None, client_ip: str | None) -> ActiveRule | None:
        if self._plan is None:
            return None
        zone_ids: list[str] = []
        macs: list[str] = []
        if self._client_of is not None:
            try:
                client = self._client_of(username or "", client_ip)
            except Exception as exc:  # noqa: BLE001
                _logger.debug("internet gate: client identity unknown: %s", exc)
                client = None
            if client is not None:
                zone_ids = sorted(getattr(client, "zone_ids", ()) or ())
                macs = sorted(_mac_keys(getattr(client, "device_keys", ())))
        return effective_rule(
            self._plan,
            zone_ids=zone_ids,
            macs=macs,
            username=username,
            closed_zones=self._closed,
        )

    def host_allowed(self, rule: ActiveRule | None, host: str, port: int) -> bool:
        return self._index.allows(rule, host=host, port=port)

    def address_allowed(self, rule: ActiveRule | None, ip: str, port: int) -> bool:
        return self._index.allows(rule, ip=ip, port=port)

    def destination_allowed(
        self, rule: ActiveRule | None, host: str, ip: str | None, port: int
    ) -> bool:
        return self._index.allows(rule, host=host, port=port) or (
            ip is not None and self._index.allows(rule, ip=ip, port=port)
        )

    async def person_of_session(self, session_id: str) -> str | None:
        known = self._people.get(session_id)
        if known is not None:
            return known
        from . import store

        try:
            record = await store.get_session(session_id, with_seen=False)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("internet gate: session %s unknown: %s", session_id, exc)
            return None
        username = str((record or {}).get("username") or "") or None
        if username:
            if len(self._people) >= _MAX_PEOPLE:
                self._people.clear()
            self._people[session_id] = username
        return username

    async def allocation_allowed(self, client_ip: str | None, session_id: str) -> bool:
        await self.current()
        rule = self.rule(await self.person_of_session(session_id), client_ip)
        return rule is None or rule.mode != "block_all"

    def peer_allowed(
        self, peer_ip: str, peer_port: int, client_ip: str | None, session_id: str
    ) -> bool:
        rule = self.rule(self._people.get(session_id), client_ip)
        return self._index.allows(rule, ip=peer_ip, port=peer_port)


def _log_reload_failure(task: asyncio.Task[Any]) -> None:
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        _logger.warning("internet gate: policy reload failed: %s", exc)


__all__ = ["BLOCK_SOURCE", "InternetGate"]
