from __future__ import annotations

import json
import time
from collections import OrderedDict
from datetime import UTC, datetime

from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

_OBSERVATIONS_KEY_PREFIX = "sni:observations:"
_RECENT_KEY = "sni:observations:recent"
_RECENT_MAX = 200
_THROTTLE_MAX_KEYS = 4096


class _SniObserver:

    def __init__(self) -> None:
        self._throttle: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._observations_total = 0
        self._observations_throttled = 0
        self._last_retention_write: float | None = None

    def _throttle_window_seconds(self) -> int:
        from ...core.config import get_config

        per_hour = max(1, get_config().security.SNI_MONITOR_THROTTLE_PER_HOUR)
        return max(1, 3600 // per_hour)

    def _check_throttle(self, key: tuple[str, str]) -> bool:
        now = time.time()
        last = self._throttle.get(key)
        window = self._throttle_window_seconds()
        if last is not None and (now - last) < window:
            self._observations_throttled += 1
            return False
        self._throttle[key] = now
        self._throttle.move_to_end(key)
        while len(self._throttle) > _THROTTLE_MAX_KEYS:
            self._throttle.popitem(last=False)
        return True

    async def observe(self, *, src_ip: str, dst_ip: str, sni: str) -> bool:
        if not sni:
            return False

        self._observations_total += 1

        try:
            if await self._push_raw_stream(src_ip=src_ip, dst_ip=dst_ip, sni=sni):
                self._last_retention_write = time.monotonic()
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        key = (src_ip or "unknown", sni)
        if not self._check_throttle(key):
            return True

        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="network.sni_observed",
                username="system",
                details={
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "sni": sni,
                    "via": "client_hello",
                },
                severity="low",
            )
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        return True

    async def _push_raw_stream(self, *, src_ip: str, dst_ip: str, sni: str) -> bool:
        from ...core.config import get_config
        from ...core.database import db

        retention_hours = get_config().security.SNI_MONITOR_RETENTION_HOURS
        ttl_seconds = max(60, int(retention_hours) * 3600)

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return False

        client = db.redis_backend.client
        entry = json.dumps(
            {
                "ts": datetime.now(UTC).isoformat(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "sni": sni,
            }
        )
        from ...infrastructure.security.crypto_utils import CryptoUtils

        stored = CryptoUtils.encrypt_data(entry)

        per_ip_key = f"{_OBSERVATIONS_KEY_PREFIX}{src_ip}"
        async with client.pipeline(transaction=True) as batch:
            for key in (_RECENT_KEY, per_ip_key):
                batch.lpush(key, stored)
                batch.ltrim(key, 0, _RECENT_MAX - 1)
                batch.expire(key, ttl_seconds)
            results = await batch.execute()
        return bool(results[2] and results[5])

    async def list_recent(
        self, limit: int = 50, *, require_readable: bool = False
    ) -> list[dict[str, str]]:
        from ...core.database import db

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            if require_readable:
                raise RuntimeError("The primary SNI observation list is unavailable")
            return []

        from ...infrastructure.security.crypto_utils import CryptoUtils

        bounded = max(1, min(limit, _RECENT_MAX))
        raw = await db.redis_backend.client.lrange(_RECENT_KEY, 0, bounded - 1)
        out: list[dict[str, str]] = []
        for item in raw:
            try:
                raw_str = item if isinstance(item, str) else item.decode("utf-8")
                decrypted = CryptoUtils.decrypt_data(raw_str)
                data = (
                    json.loads(decrypted) if isinstance(decrypted, str) else decrypted
                )
                if isinstance(data, dict):
                    out.append(data)
                elif require_readable:
                    raise ValueError("Invalid SNI observation record")
            except (json.JSONDecodeError, UnicodeDecodeError, AttributeError):
                if require_readable:
                    raise ValueError("Unreadable SNI observation record") from None
                continue
        return out

    async def count_last_24h(self) -> int:
        return (await self.retained_count()) or 0

    async def retained_count(self) -> int | None:
        from ...core.database import db

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return None

        return int(await db.redis_backend.client.llen(_RECENT_KEY))

    def retention_write_age(self) -> int | None:
        stamp = self._last_retention_write
        return int(time.monotonic() - stamp) if stamp is not None else None

    def get_stats(self) -> dict[str, int]:
        return {
            "observations_total": self._observations_total,
            "observations_throttled": self._observations_throttled,
            "tracked_pairs": len(self._throttle),
        }


sni_observer = _SniObserver()


__all__ = ["sni_observer"]
