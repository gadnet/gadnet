from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime

from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
_logger = get_module_logger(__name__)

_LAST_CHECK_REDIS_KEY = "sni:echconfig_last_check"
_DAILY_INFO_SECONDS = 86400


_ECH_PARAM_RE = re.compile(rb"\bech=([A-Za-z0-9+/=]+)", re.IGNORECASE)
_PROBE_HOSTNAME_RE = re.compile(
    r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?",
    re.ASCII,
)


async def _dig_https_rr(hostname: str, *, timeout: float = 5.0) -> bytes:
    if not _PROBE_HOSTNAME_RE.fullmatch(hostname):
        raise ValueError(f"not a DNS hostname: {hostname!r}")
    cmd = [
        "dig",
        "+short",
        "+time=3",
        "+tries=1",
        "-t",
        "HTTPS",
        "-q",
        hostname,
        "@127.0.0.1",
    ]
    process = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except TimeoutError:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
        raise
    return stdout or b""


def _extract_ech(stdout: bytes) -> str | None:
    match = _ECH_PARAM_RE.search(stdout)
    if not match:
        return None
    value = match.group(1).decode("ascii", errors="replace").strip()
    return value or None


async def _persist_last_check(*, intact: bool, ech: str | None, hostname: str) -> None:
    try:
        from ...core.database import db

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return
        payload = {
            "ts": datetime.now(UTC).isoformat(),
            "hostname": hostname,
            "intact": "true" if intact else "false",
            "ech_prefix": (ech[:16] if ech else ""),
        }
        await db.redis_backend.client.hset(_LAST_CHECK_REDIS_KEY, mapping=payload)
        await db.redis_backend.client.expire(_LAST_CHECK_REDIS_KEY, 7 * 86400)
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )


async def get_last_check() -> dict[str, str] | None:
    try:
        from ...core.database import db

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return None
        raw = await db.redis_backend.client.hgetall(_LAST_CHECK_REDIS_KEY)
        if not raw:
            return None
        out: dict[str, str] = {}
        for k, v in raw.items():
            key = k.decode("utf-8") if isinstance(k, bytes) else k
            val = v.decode("utf-8") if isinstance(v, bytes) else v
            out[key] = val
        return out
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
        return None


async def run_once() -> tuple[bool, str | None]:
    from ...core.config import get_config

    cfg = get_config().security
    hostname = cfg.SNI_HIDE_VERIFY_PROBE_HOSTNAME

    try:
        stdout = await _dig_https_rr(hostname)
    except (FileNotFoundError, TimeoutError, OSError, ValueError) as exc:
        _logger.warning(f"echconfig verifier dig failed: {exc!r}")
        await _persist_last_check(intact=False, ech=None, hostname=hostname)
        await _emit(
            "dns.echconfig_probe_failed",
            severity="medium",
            details={
                "hostname": hostname,
                "error": type(exc).__name__,
            },
        )
        return (False, None)

    ech = _extract_ech(stdout)
    intact = ech is not None
    await _persist_last_check(intact=intact, ech=ech, hostname=hostname)

    if intact:
        if await _should_emit_daily_info():
            await _emit(
                "dns.echconfig_intact",
                severity="info",
                details={"hostname": hostname, "ech_prefix": ech[:16] if ech else ""},
            )
    else:
        await _emit(
            "dns.echconfig_stripped",
            severity="high",
            details={
                "hostname": hostname,
                "note": (
                    "HTTPS RR (RFC 9460) for the probe hostname returned no "
                    "ech= SvcParam — clients cannot retrieve ECH config via "
                    "this resolver. SNI privacy for LAN clients is degraded."
                ),
            },
        )
    return (intact, ech)


async def _should_emit_daily_info() -> bool:
    try:
        from ...core.database import db

        if not (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            return True
        key = "sni:echconfig_intact_emitted"
        was_set = await db.redis_backend.client.set(
            key, "1", ex=_DAILY_INFO_SECONDS, nx=True
        )
        return bool(was_set)
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
        return True


async def _emit(event_type: str, *, severity: str, details: dict[str, str]) -> None:
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type=event_type,
            username="system",
            details=details,
            severity=severity,
        )
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )


async def run_loop() -> None:
    from ...core.config import get_config

    _logger.info("echconfig verifier started")
    while True:
        try:
            await run_once()
        except asyncio.CancelledError:
            _logger.info("echconfig verifier cancelled")
            raise
        except Exception as exc:
            _logger.warning(f"echconfig verifier cycle error: {exc!r}")

        interval_hours = max(1, get_config().security.SNI_HIDE_VERIFY_INTERVAL_HOURS)
        try:
            await asyncio.sleep(interval_hours * 3600)
        except asyncio.CancelledError:
            _logger.info("echconfig verifier cancelled")
            raise


__all__ = ["run_loop", "run_once", "get_last_check"]
