from __future__ import annotations

import asyncio
import time
from collections import OrderedDict
from uuid import uuid4
from weakref import WeakValueDictionary

from ...core.database import db
from ...core.db_utils.constants import TTL_NETWORK_LOG
from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)
MAX_HISTORY = 10
HISTORY_TTL = TTL_NETWORK_LOG


class HistoryGeneration:
    pass


class VoiceHistoryStore:
    def __init__(self, backend=None):
        self.backend = backend if backend is not None else db
        self._lock = asyncio.Lock()
        self._fallback: OrderedDict[str, list[dict]] = OrderedDict()
        self._generations: WeakValueDictionary[str, HistoryGeneration] = (
            WeakValueDictionary()
        )

    def generation(self, username: str) -> HistoryGeneration:
        token = self._generations.get(username)
        if token is None:
            token = HistoryGeneration()
            self._generations[username] = token
        return token

    def is_current(self, username: str, generation: HistoryGeneration) -> bool:
        return self._generations.get(username) is generation

    @staticmethod
    def key(username: str) -> str:
        return f"voice_history:{username}"

    def _remember(self, username: str, rows: list[dict]) -> None:
        self._fallback[username] = [dict(row) for row in rows[:MAX_HISTORY]]
        self._fallback.move_to_end(username)
        while len(self._fallback) > 128:
            self._fallback.popitem(last=False)

    @staticmethod
    def _retained_rows(data: list) -> list[dict]:
        now = time.time()
        cutoff = now - HISTORY_TTL
        return [
            dict(row)
            for row in data
            if isinstance(row, dict)
            and type(row.get("created_at")) in (int, float)
            and cutoff <= row["created_at"] <= now
        ][:MAX_HISTORY]

    async def _read(self, username: str) -> list[dict]:
        try:
            data = await self.backend.get(self.key(username))
        except Exception as exc:
            logger.warning(
                "Voice history read failed: error_type=%s", type(exc).__name__
            )
            data = None
        if not isinstance(data, list):
            data = self._fallback.get(username, [])
        rows = self._retained_rows(data)
        self._remember(username, rows)
        return rows

    async def list(self, username: str) -> list[dict]:
        async with self._lock:
            return await self._read(username)

    async def saved_summary(self, username: str) -> tuple[int, float | None]:
        async with self._lock:
            (data,) = await self.backend.mget_confirmed_records([self.key(username)])
            if data is None:
                return 0, None
            if not isinstance(data, list):
                raise ValueError("Invalid assistant history record")
            rows = self._retained_rows(data)
            return len(rows), max(
                (float(row["created_at"]) for row in rows), default=None
            )

    async def record(
        self,
        username: str,
        entry: dict,
        entry_id: str | None = None,
        *,
        generation: HistoryGeneration | None = None,
    ) -> str:
        async with self._lock:
            if generation is not None and not self.is_current(username, generation):
                return entry_id or uuid4().hex
            rows = await self._read(username)
            if entry_id:
                current = next((row for row in rows if row.get("id") == entry_id), None)
                if current is None:
                    return entry_id
            else:
                entry_id = uuid4().hex
                current = {"id": entry_id, "created_at": time.time()}
                rows.insert(0, current)
            current.update(
                timestamp=time.strftime("%Y-%m-%d %H:%M:%S"),
                prompt=str(entry.get("prompt", current.get("prompt", "")))[:1024],
                action=entry.get("action", current.get("action", "assistant")),
                success=entry.get("success"),
                speech_text=str(entry.get("speech_text") or "")[:4096],
            )
            rows = rows[:MAX_HISTORY]
            self._remember(username, rows)
            try:
                if not await self.backend.set(
                    self.key(username), rows, expire=HISTORY_TTL
                ):
                    raise RuntimeError("History storage rejected write")
            except Exception as exc:
                logger.warning(
                    "Voice history write failed: error_type=%s", type(exc).__name__
                )
            return entry_id

    async def clear(self, username: str) -> bool:
        async with self._lock:
            try:
                deleted = await self.backend.delete_confirmed(self.key(username))
            except Exception as exc:
                logger.warning(
                    "Voice history deletion failed: error_type=%s", type(exc).__name__
                )
                return False
            if deleted is not True:
                return False
            self._generations.pop(username, None)
            self._fallback.pop(username, None)
            return True


voice_history = VoiceHistoryStore()
