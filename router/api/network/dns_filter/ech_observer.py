from __future__ import annotations

import time
from collections import OrderedDict

from ...infrastructure.logging.logger_factory import get_module_logger
from ..tls_fingerprint.sni_parser import (
    ECH_EXTENSION_TYPE,
    parse_ech_from_client_hello,
)

_audit_silent_logger = get_module_logger(__name__)

_ECH_THROTTLE_SECONDS = 3600
_ECH_THROTTLE_MAX_KEYS = 4096


class _EchObserver:

    def __init__(self) -> None:
        self._throttle: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._observations_total = 0
        self._observations_throttled = 0

    def _check_throttle(self, key: tuple[str, str]) -> bool:
        now = time.time()
        last = self._throttle.get(key)
        if last is not None and (now - last) < _ECH_THROTTLE_SECONDS:
            self._observations_throttled += 1
            return False
        self._throttle[key] = now
        self._throttle.move_to_end(key)
        while len(self._throttle) > _ECH_THROTTLE_MAX_KEYS:
            self._throttle.popitem(last=False)
        return True

    async def observe(
        self, source_ip: str, dst_ip: str, client_hello_bytes: bytes
    ) -> bool:
        try:
            has_ech, outer_sni = parse_ech_from_client_hello(client_hello_bytes)
            if not has_ech:
                return False

            self._observations_total += 1
            key = (source_ip or "unknown", dst_ip or "unknown")
            if not self._check_throttle(key):
                return True

            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="dns_ech_observed",
                    username="system",
                    details={
                        "source_ip": source_ip,
                        "destination_ip": dst_ip,
                        "outer_sni": outer_sni,
                        "note": (
                            "Encrypted ClientHello observed — destination "
                            "hostname is not visible to the DNS filter."
                        ),
                    },
                    severity="low",
                )
            except Exception as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            return True
        except Exception:
            return False

    def get_stats(self) -> dict[str, int]:
        return {
            "observations_total": self._observations_total,
            "observations_throttled": self._observations_throttled,
            "tracked_pairs": len(self._throttle),
        }

    def list_recent(self, limit: int = 50) -> list[dict[str, str | float]]:
        items = list(self._throttle.items())
        items.reverse()
        return [
            {
                "source_ip": src,
                "destination_ip": dst,
                "last_seen_unix": ts,
            }
            for (src, dst), ts in items[:limit]
        ]


ech_observer = _EchObserver()


__all__ = [
    "ECH_EXTENSION_TYPE",
    "ech_observer",
    "parse_ech_from_client_hello",
]
