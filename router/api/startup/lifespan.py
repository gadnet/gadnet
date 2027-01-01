#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import os
import signal
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from api.core.config import IS_DEVELOPMENT, IS_WINDOWS, get_config
from api.core.config_hot_reload import (
    TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL as _TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL,
)
from api.core.config_hot_reload import (
    config_changed_pubsub_listener,
    traffic_acct_mode_pubsub_listener,
)
from api.core.lifespan_context import LifespanContext
from api.infrastructure.logging.logger_factory import get_module_logger
from api.updates.commit_status import (
    UPDATE_COMMIT_REQUEST_PATH,
    UPDATE_COMMIT_RESULT_PATH,
)

if TYPE_CHECKING:
    from types import ModuleType

    from fastapi import FastAPI

    from api.certificates import InternalCAManager
    from api.certificates.ssl_manager import DynamicSSLManager
    from api.infrastructure.system.system_events import SystemEventBus
    from api.network.packet_router import Route
    from api.network.wireless.setup_ap import SetupAPManager

_audit_silent_logger = get_module_logger(__name__)

_GROUP3_BOOTSTRAP_BUDGET_SECONDS = 10.0
_SECURITY_SERVICES_STARTUP_TIMEOUT_SECONDS = 30.0


def _stepwise(cumulative: dict[str, float]):
    previous = 0.0
    for name, mark in cumulative.items():
        yield name, mark - previous
        previous = mark


_logger = get_module_logger(__name__)


STARTUP_PHASES: dict[str, dict] = {}
STARTUP_META: dict[str, object] = {
    "completed_at": None,
    "yield_at_ms": None,
}


def _record_phase(
    phase_id: str,
    status: str,
    *,
    duration_ms: int | None = None,
    error: BaseException | str | None = None,
) -> None:
    err_str: str | None = None
    if error is not None:
        err_str = repr(error) if isinstance(error, BaseException) else str(error)
    STARTUP_PHASES[phase_id] = {
        "status": status,
        "duration_ms": duration_ms,
        "error": err_str,
    }


@contextmanager
def _tracked_startup_phase(phase_id: str) -> Iterator[None]:
    started = time.monotonic()
    try:
        yield
    except Exception as error:
        _record_phase(
            phase_id,
            "failed",
            duration_ms=int((time.monotonic() - started) * 1000),
            error=error,
        )
        raise
    else:
        _record_phase(
            phase_id, "ok", duration_ms=int((time.monotonic() - started) * 1000)
        )


async def _check_redis_connectivity(
    ctx: LifespanContext, event_bus, redis_timeout: int
) -> bool:
    from api.core import database

    redis_ready = False

    if database.is_db_initialized():
        try:
            if await database.db.ping():
                redis_ready = True
                _logger.info("Redis is already ready")
                await event_bus.emit("service.redis.ready", {"status": "running"})
        except (ConnectionError, TimeoutError, OSError) as e:
            _logger.debug(f"Redis not ready yet: {e}")
        except Exception as e:
            _logger.debug(f"Redis ping failed: {type(e).__name__}")

    if not redis_ready:
        _logger.info("Redis not ready, starting service...")
        redis_ready = await _start_redis_service(event_bus, redis_timeout)

    return redis_ready


async def _ensure_redis_service_started() -> None:
    try:
        result = await asyncio.create_subprocess_exec(
            "doas",
            "/sbin/rc-service",
            "redis",
            "status",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await result.communicate()

        if b"stopped" in stdout.lower() or result.returncode != 0:
            _logger.info("Starting Redis service...")
            start_proc = await asyncio.create_subprocess_exec(
                "doas",
                "/sbin/rc-service",
                "redis",
                "start",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await start_proc.communicate()
            if start_proc.returncode != 0:
                _logger.warning(
                    f"Redis start returned non-zero: {start_proc.returncode}"
                )

    except Exception as e:
        _logger.warning(f"Could not check/start Redis service: {e}")


async def _wait_for_redis_readiness(
    database: ModuleType, event_bus: SystemEventBus, timeout: int
) -> bool:
    _logger.info(f"Waiting for Redis (max {timeout}s)...")
    for _ in range(timeout * 10):
        try:
            if database.db and await database.db.ping():
                _logger.info("Redis is ready (polling)")
                await event_bus.emit("service.redis.ready", {"status": "running"})
                return True
        except (ConnectionError, TimeoutError, OSError) as _silent_err:
            _logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        await asyncio.sleep(0.1)

    return False


async def _start_redis_service(event_bus: SystemEventBus, timeout: int) -> bool:
    from api.core import database

    await _ensure_redis_service_started()
    return await _wait_for_redis_readiness(database, event_bus, timeout)


async def _reconcile_device_info_key_case(database) -> int:
    merged = 0
    try:
        from api.core.database_keys import DatabaseKeys

        keys = await database.db.smembers("index:device_info")
        keys = [k.decode() if isinstance(k, bytes) else k for k in (keys or [])]

        for key in keys:
            if not key.startswith("device_info:"):
                continue
            mac = key[len("device_info:") :]
            if mac.startswith("ip:"):
                continue
            try:
                canonical = DatabaseKeys.device_info_key(mac)
            except ValueError:
                continue
            if canonical == key:
                continue

            twin_data = await database.db.get(key)
            canonical_data = await database.db.get(canonical)

            if isinstance(twin_data, dict):
                if isinstance(canonical_data, dict):
                    twin_pos = twin_data.get("position")
                    canonical_pos = canonical_data.get("position")
                    canonical_placed = isinstance(canonical_pos, dict) and (
                        canonical_pos.get("x", 0) != 0 or canonical_pos.get("y", 0) != 0
                    )
                    for field, value in twin_data.items():
                        canonical_data.setdefault(field, value)
                    if not canonical_placed and isinstance(twin_pos, dict):
                        canonical_data["position"] = twin_pos
                        if twin_data.get("position_locked"):
                            canonical_data["position_locked"] = True
                    await database.db.set(canonical, canonical_data)
                else:
                    twin_data["mac_address"] = canonical[len("device_info:") :]
                    await database.db.set(canonical, twin_data)
                await database.db.sadd("index:device_info", canonical)

            await database.db.delete(key)
            await database.db.srem("index:device_info", key)
            merged += 1

        if merged:
            _logger.info(
                "device_info key-case reconcile: merged %d duplicate record(s)", merged
            )
    except Exception as e:
        _logger.warning(f"device_info key-case reconcile skipped: {e}")
    return merged


async def _cleanup_stale_cache_keys(database) -> None:
    try:
        _logger.info("Cleaning stale cache keys from previous session...")

        redis_client = None

        if database.db:
            if hasattr(database.db, "redis_backend") and database.db.redis_backend:
                backend = database.db.redis_backend
                try:
                    if backend.client:
                        await backend.client.ping()
                        redis_client = backend.client
                except Exception:
                    _logger.debug(
                        "Existing Redis client stale, creating fresh connection"
                    )

                if redis_client is None and hasattr(backend, "pool") and backend.pool:
                    try:
                        import redis.asyncio as aioredis

                        redis_client = aioredis.Redis(connection_pool=backend.pool)
                        await redis_client.ping()  # type: ignore[misc, unused-ignore]
                    except Exception:
                        redis_client = None

        if redis_client:
            cleaned_count = 0

            cache_meta_keys = []
            async for key in redis_client.scan_iter(match="cache_meta:*", count=100):
                cache_meta_keys.append(key)
            if cache_meta_keys:
                await redis_client.delete(*cache_meta_keys)
                cleaned_count += len(cache_meta_keys)
                _logger.info(f"  Cleaned {len(cache_meta_keys)} stale cache_meta keys")

            cache_keys = []
            async for key in redis_client.scan_iter(match="cache:*", count=100):
                cache_keys.append(key)
            if cache_keys:
                await redis_client.delete(*cache_keys)
                cleaned_count += len(cache_keys)
                _logger.info(f"  Cleaned {len(cache_keys)} stale cache keys")

            if cleaned_count > 0:
                _logger.info(f"Cache cleanup complete: {cleaned_count} keys removed")
            else:
                _logger.info("Cache is clean (no stale keys)")
        else:
            _logger.info("Redis client not available for cache cleanup")

    except Exception as e:
        _logger.warning(f"Cache cleanup failed (non-critical): {e}")


def _read_shell_env_value(path: str, key: str) -> str:
    prefix_a = f"{key}="
    prefix_b = f"export {key}="
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith(prefix_b):
                    rhs = line[len(prefix_b) :]
                elif line.startswith(prefix_a):
                    rhs = line[len(prefix_a) :]
                else:
                    continue
                return rhs.strip().strip('"').strip("'")
    except OSError:
        return ""
    return ""


async def _check_observability_flags() -> None:
    from api.core.config import get_config
    from api.infrastructure.logging.audit_logger import audit_logger

    cfg = get_config()
    disabled = []
    if not cfg.security.STRUCTURED_LOGGING_ENABLED:
        disabled.append("STRUCTURED_LOGGING_ENABLED")
    if not cfg.security.REAL_TIME_ALERTING_ENABLED:
        disabled.append("REAL_TIME_ALERTING_ENABLED")
    if not disabled:
        return
    await audit_logger.log_security_event(
        event_type="observability_flag_disabled_at_startup",
        details={
            "disabled_flags": disabled,
            "remediation": (
                "Re-enable the flag in env or system.conf; both default True. "
                "Disabling either degrades SIEM ingestion and alerting."
            ),
            "finding": "F-OBS-03",
        },
        severity="medium",
    )


_OPENSSL_PQC_OK: bool = False


def is_openssl_pqc_available() -> bool:
    return _OPENSSL_PQC_OK


async def _check_openssl_pqc_posture() -> None:
    import ssl

    from api.infrastructure.logging.audit_logger import audit_logger

    global _OPENSSL_PQC_OK

    version = ssl.OPENSSL_VERSION_INFO
    version_str = ".".join(str(v) for v in version[:3])

    if version < (3, 5, 0):
        _OPENSSL_PQC_OK = False
        await audit_logger.log_security_event(
            event_type="pqc_posture_degraded",
            details={
                "openssl_version": version_str,
                "openssl_full": ssl.OPENSSL_VERSION,
                "required_floor": "3.5.0",
                "impact": (
                    "hybrid TLS groups X25519MLKEM768 / SecP256r1MLKEM768 "
                    "unavailable; admin sessions degrade to classical "
                    "X25519 / P-384 / P-256 (no HNDL defence)"
                ),
                "remediation": (
                    "ensure openssl@edge-main>=3.5.0 pulled at image build; "
                    "check image/build-lib/alpine-packages.sh:628"
                ),
                "finding": "PQC-A-02",
            },
            severity="high",
        )
        _logger.warning(
            "PQC-A-02: linked OpenSSL %s < 3.5 — hybrid TLS posture degraded",
            version_str,
        )
    else:
        _OPENSSL_PQC_OK = True
        _logger.info(
            "PQC-A-02: OpenSSL %s satisfies hybrid PQC floor (>=3.5)",
            version_str,
        )


async def _check_pq_listener_misconfig() -> None:
    from api.certificates.ssl_manager import (
        get_pq_ssl_build_error,
        get_pq_ssl_context,
        probe_configured_pq_listener,
    )
    from api.core.config import get_config
    from api.infrastructure.logging.audit_logger import audit_logger

    sec = get_config().security
    if not getattr(sec, "PQ_LISTENER_ENABLED", False):
        return

    leaf_path = getattr(sec, "CA_PQ_SERVER_CERT_PATH", None)
    if get_pq_ssl_context() is not None:
        return
    reason = get_pq_ssl_build_error()
    if reason is None:
        reason = await asyncio.to_thread(probe_configured_pq_listener)
    if reason is None:
        return

    await audit_logger.log_security_event(
        event_type="pq_listener_misconfigured",
        details={
            "enabled": True,
            "reason": reason,
            "leaf_cert_path": leaf_path,
            "leaf_key_path": getattr(sec, "CA_PQ_SERVER_KEY_PATH", None),
            "hostname": getattr(sec, "CA_PQ_SERVER_HOSTNAME", "admin-pq.gadnet"),
            "impact": (
                "admin-pq.gadnet silently serves the classical leaf — "
                "browsers reach the PQ hostname and see a "
                "hostname-mismatch error on the EC P-384 cert. The SNI "
                "callback was not installed."
            ),
            "remediation": (
                "Resolve the PQ CA bring-up (check audit log for "
                "pqc_ca_init_failed / pqc_leaf_init_failed and ensure "
                "/etc/gadnet/ca/pq/ is writable by the gadnet user). "
                "Alternatively set PQ_LISTENER_ENABLED=false in "
                "/config/system.conf until the PQ leaf is provisioned. "
                "See docs/security/pq-leaf-operator-guide.md."
            ),
            "finding": "PQC-A-ext-T1-2-Phase2",
        },
        severity="high",
    )
    _logger.warning(
        "PQ_LISTENER_ENABLED=true but the ML-DSA-65 leaf chain does not load "
        "(%s) — admin-pq.gadnet will hostname-mismatch in browsers; "
        "audit event pq_listener_misconfigured emitted",
        reason,
    )


SNI_MODE_PUBSUB_CHANNEL = "sni:mode_changed"
TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL = _TRAFFIC_ACCT_MODE_PUBSUB_CHANNEL


async def _start_sni_pipeline(ctx: LifespanContext) -> None:
    if IS_WINDOWS:
        _logger.info("SNI pipeline: skipped on Windows")
        return

    _sec_cfg = get_config().security
    mode = _sec_cfg.SNI_MODE
    fraud_sni = _sec_cfg.FRAUD_SNI_DETECTION_ENABLED
    capture_wanted = mode == "monitor" or fraud_sni

    if ctx.sni_verifier_task is not None and not ctx.sni_verifier_task.done():
        ctx.sni_verifier_task.cancel()
        try:
            await ctx.sni_verifier_task
        except asyncio.CancelledError:
            pass
        ctx.sni_verifier_task = None

    if ctx.sni_capture_active and not capture_wanted:
        try:
            from api.network.tls_fingerprint.capture import tls_capture_backend

            await tls_capture_backend.stop()
        except Exception as exc:
            _logger.warning(f"SNI pipeline: stop TLS capture failed: {exc}")
        try:
            from api.network.tls_fingerprint.enforcer import tls_enforcer

            await tls_enforcer.shutdown()
        except Exception as exc:
            _logger.warning(f"SNI pipeline: TLS enforcer shutdown failed: {exc}")
        ctx.sni_capture_active = False

    if capture_wanted:
        try:
            from api.network.tls_fingerprint.capture import tls_capture_backend

            if not tls_capture_backend.is_running:
                from api.network.tls_fingerprint.enforcer import tls_enforcer

                if not await tls_enforcer.initialize():
                    _logger.warning(
                        "SNI pipeline: TLS enforcer chain unavailable - "
                        "fingerprint blocking will stay inactive"
                    )

                started = await tls_capture_backend.start()
                ctx.sni_capture_active = bool(started)
                _reasons = []
                if mode == "monitor":
                    _reasons.append("SNI_MODE=monitor")
                if fraud_sni:
                    _reasons.append("FRAUD_SNI_DETECTION_ENABLED")
                _logger.info(
                    "SNI pipeline: TLS capture started "
                    f"({', '.join(_reasons)}, running={ctx.sni_capture_active})"
                )
            else:
                ctx.sni_capture_active = True
        except Exception as exc:
            _logger.warning(f"SNI pipeline: TLS capture start failed: {exc}")

    if mode == "hide":
        try:
            from api.network.dns_filter.echconfig_verifier import run_loop

            ctx.sni_verifier_task = asyncio.create_task(
                run_loop(), name="gadnet_sni_echconfig_verifier"
            )
            _logger.info("SNI pipeline: echconfig verifier started for SNI_MODE=hide")
        except Exception as exc:
            _logger.warning(f"SNI pipeline: echconfig verifier start failed: {exc}")

    if not capture_wanted and mode != "hide":
        _logger.info(
            "SNI pipeline: SNI_MODE=off and fraud-SNI disabled — "
            "passive, no capture or verifier"
        )


async def _sni_mode_pubsub_listener(ctx: LifespanContext) -> None:
    from redis.exceptions import TimeoutError as RedisTimeoutError

    from api.core import database
    from api.core.pubsub_utils import iter_pubsub_messages

    subscribed_once = False
    while True:
        try:
            client = database.db.redis_backend.client if database.db else None
            if client is None:
                await asyncio.sleep(5.0)
                continue

            pubsub = client.pubsub()
            await pubsub.subscribe(SNI_MODE_PUBSUB_CHANNEL)
            (_logger.debug if subscribed_once else _logger.info)(
                f"SNI mode pubsub listener: subscribed to {SNI_MODE_PUBSUB_CHANNEL}"
            )
            subscribed_once = True
            try:
                async for _message in iter_pubsub_messages(pubsub):
                    _logger.info("SNI mode pubsub: change signal received")
                    await _start_sni_pipeline(ctx)
            finally:
                try:
                    await pubsub.unsubscribe(SNI_MODE_PUBSUB_CHANNEL)
                    await pubsub.aclose()
                except Exception as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
        except asyncio.CancelledError:
            _logger.info("SNI mode pubsub listener cancelled")
            raise
        except (TimeoutError, RedisTimeoutError) as exc:
            _logger.debug(
                f"SNI mode pubsub listener idle/timeout: {exc!r} — reconnecting in 10s"
            )
            await asyncio.sleep(10.0)
        except Exception as exc:
            _logger.warning(
                f"SNI mode pubsub listener error: {exc!r} — retrying in 10s"
            )
            await asyncio.sleep(10.0)


async def _check_p384_hybrid_availability() -> None:
    from api.certificates.ssl_manager import HAS_SECP384R1_MLKEM1024
    from api.infrastructure.logging.audit_logger import audit_logger

    if HAS_SECP384R1_MLKEM1024:
        _logger.info(
            "B-2: linked OpenSSL exposes SecP384r1MLKEM1024 — CNSA 2.0 "
            "P-384 hybrid parity active"
        )
        return

    await audit_logger.log_security_event(
        event_type="pqc_p384_hybrid_unavailable",
        details={
            "missing_group": "SecP384r1MLKEM1024",
            "iana_codepoint": "0x11ed",
            "impact": (
                "CNSA-2.0-leaning clients that offer ONLY the P-384 hybrid "
                "fall through to classical secp384r1 (no HNDL defence). "
                "X25519 and P-256 hybrids remain active."
            ),
            "remediation": (
                "verify OpenSSL build exposes mlkem1024 via "
                "`openssl list -kem-algorithms`; revisit @edge-main pin "
                "with the next openssl rebase"
            ),
            "finding": "B-2",
        },
        severity="low",
    )
    _logger.info(
        "B-2: SecP384r1MLKEM1024 unavailable in linked OpenSSL — "
        "CNSA-2.0 P-384 parity gap recorded"
    )


_UPDATE_COMMIT_MARGIN_SECONDS = 15.0


def _update_commit_deadline(request: str) -> float:
    from api.core.config import _get_system_value

    try:
        budget = float(_get_system_value("UPDATE_COMMIT_WAIT_SEC", "180"))
    except (TypeError, ValueError):
        budget = 180.0
    from api.infrastructure.system.privileged import lbu_commit_timeout_seconds

    budget = max(budget, lbu_commit_timeout_seconds() + 60)
    try:
        age = max(0.0, time.time() - os.stat(request).st_mtime)
    except OSError:
        age = 0.0
    return time.monotonic() + budget - age - _UPDATE_COMMIT_MARGIN_SECONDS


async def _handle_update_commit_request() -> None:
    request = UPDATE_COMMIT_REQUEST_PATH
    result = UPDATE_COMMIT_RESULT_PATH

    if not os.path.exists(request):
        return

    from api.infrastructure.logging.logger_factory import get_module_logger

    logger_ = get_module_logger(__name__)
    logger_.info("Update applier requested an apkovl commit")

    outcome = "failed"
    try:
        from api.infrastructure.system.lbu_debounce import flush_lbu_commit_until

        if await flush_lbu_commit_until(
            "update-apply", _update_commit_deadline(request)
        ):
            outcome = "ok"
    except Exception:
        logger_.exception("Update commit request failed")

    try:
        os.makedirs(os.path.dirname(result), exist_ok=True)
        with open(result, "w", encoding="utf-8") as handle:
            handle.write(outcome)
    except OSError:
        logger_.exception("Could not record the commit result for the applier")

    try:
        os.unlink(request)
    except FileNotFoundError:
        pass
    except OSError:
        logger_.exception("Could not remove the update commit request")

    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="update_applied" if outcome == "ok" else "update_commit_failed",
            username="system",
            severity="high",
            details={"outcome": outcome},
        )
    except Exception:
        logger_.debug("Could not audit the update commit outcome", exc_info=True)


_UPDATE_COMMIT_POLL_SECONDS = 2


async def _watch_update_commit_requests() -> None:
    while True:
        try:
            await asyncio.sleep(_UPDATE_COMMIT_POLL_SECONDS)
            if os.path.exists(UPDATE_COMMIT_REQUEST_PATH):
                await _handle_update_commit_request()
        except asyncio.CancelledError:
            raise
        except Exception:
            _logger.exception("Update commit watcher iteration failed")


async def _check_backup_offsite_configured() -> None:
    from api.infrastructure.logging.audit_logger import audit_logger

    sources = (
        "/etc/gadnet/system.conf",
        "/etc/conf.d/gadnet-redis-backup-remote",
        "/etc/conf.d/gadnet-redis-backup-s3",
    )
    dest = os.environ.get("AUDIT_BACKUP_DESTINATION", "")
    s3_remote = os.environ.get("AUDIT_BACKUP_S3_REMOTE", "")
    for src in sources:
        if not dest:
            dest = _read_shell_env_value(src, "AUDIT_BACKUP_DESTINATION")
        if not s3_remote:
            s3_remote = _read_shell_env_value(src, "AUDIT_BACKUP_S3_REMOTE")
        if dest and s3_remote:
            break

    if dest or s3_remote:
        return

    await audit_logger.log_security_event(
        event_type="backup_offsite_not_configured",
        details={
            "tier2_destination": "unset",
            "tier3_remote": "unset",
            "audit_retention_days": 2555,
            "remediation": (
                "Run the setup wizard 'Off-device backup' step or set "
                "AUDIT_BACKUP_DESTINATION / AUDIT_BACKUP_S3_REMOTE in "
                "/etc/gadnet/system.conf. Until configured, the 7-year "
                "audit-log retention promise (TTL_AUDIT_LOG) is on-card-only."
            ),
            "finding": "BACKUP-LOW-01; REDIS-BACKUP-02",
        },
        severity="high",
    )


async def _run_required_startup_tasks(
    *initializers: Coroutine[None, None, None], timeout: float
) -> None:
    tasks: list[asyncio.Task[None]] = []
    try:
        for initializer in initializers:
            tasks.append(asyncio.create_task(initializer))
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=timeout)
    finally:
        for initializer in initializers[len(tasks) :]:
            initializer.close()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _initialize_startup_i18n() -> None:
    from api.i18n import init_i18n

    init_i18n()
    _logger.info("I18n system initialized")


async def _initialize_advanced_cache(
    ctx: LifespanContext, event_bus: SystemEventBus
) -> None:
    from api.cache import advanced_cache as ac

    ctx.advanced_cache = ac
    for attempt in range(3):
        try:
            await ctx.advanced_cache.start()
            _logger.info("Advanced cache system initialized")
            try:
                await ctx.advanced_cache.invalidate_by_tags(["admin-shell"])
            except Exception as _shell_flush_exc:  # noqa: BLE001
                _logger.debug(
                    f"admin-shell cache flush on boot skipped: {_shell_flush_exc}"
                )
            await event_bus.emit("cache.ready", {"status": "initialized"})
            return
        except Exception as e:
            _logger.warning(f"Cache initialization attempt {attempt + 1} failed: {e}")
            if attempt < 2:
                await asyncio.sleep(0.1)
    raise RuntimeError("Cache system initialization failed after 3 attempts")


async def _initialize_cache_invalidation(ctx: LifespanContext) -> None:
    from api.cache import cache_invalidation_manager as cim

    ctx.cache_invalidation_manager = cim
    for attempt in range(3):
        try:
            await ctx.cache_invalidation_manager.start()
            _logger.info("Cache invalidation manager initialized")
            return
        except Exception as e:
            _logger.warning(f"Cache invalidation attempt {attempt + 1} failed: {e}")
            if attempt < 2:
                await asyncio.sleep(0.1)
    raise RuntimeError("Cache invalidation manager failed after 3 attempts")


async def _preload_startup_assets() -> None:
    if IS_WINDOWS:
        _logger.info("Windows mode: Skipping asset cache preload (dev mode)")
        return
    from api.cache import CRITICAL_ASSETS, asset_cache_middleware

    await asset_cache_middleware.preload_critical_assets(CRITICAL_ASSETS)
    _logger.info("Asset cache preloaded")


async def _init_core_services(ctx: LifespanContext, event_bus: SystemEventBus) -> float:
    group_start = time.time()
    _logger.info("GROUP 2: Initializing core services in parallel...")

    try:
        from api.core.config import _get_system_value

        prod_group2_timeout = _get_system_value(
            "LIFESPAN_GROUP2_TIMEOUT_SECONDS", 8.0, float
        )
        group2_timeout = 15.0 if (IS_WINDOWS or IS_DEVELOPMENT) else prod_group2_timeout
        await _run_required_startup_tasks(
            _initialize_startup_i18n(),
            _initialize_advanced_cache(ctx, event_bus),
            _initialize_cache_invalidation(ctx),
            _preload_startup_assets(),
            timeout=group2_timeout,
        )
        elapsed = time.time() - group_start
        _logger.info(f"GROUP 2: Core services initialized in {elapsed:.2f}s")
        return elapsed
    except TimeoutError:
        _logger.error(f"GROUP 2 timeout: Core services took >{group2_timeout}s")
        raise RuntimeError("Core services initialization timeout")
    except (ImportError, OSError, RuntimeError) as e:
        _logger.error(f"GROUP 2 failed: {e}")
        raise


async def _broadcast_dhcp_presence_after_delay() -> None:
    try:
        await asyncio.sleep(2)
        from api.core.config import _get_system_value
        from api.network.zones.utils import _execute_validated_command

        router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
        bridge = _get_system_value("BRIDGE_LAN", "br-lan")
        await _execute_validated_command(
            ["arping", "-U", "-c", "3", "-I", bridge, router_ip],
            ignore_errors=True,
        )
        _logger.info(
            f"Sent gratuitous ARP on {bridge} for {router_ip} "
            f"(stimulating DHCP from pre-connected devices)"
        )
    except Exception as e:
        _logger.warning(f"Failed to broadcast DHCP presence: {e}")


async def _audit_restore_failure(component: str, error: Exception | None) -> None:
    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        await asyncio.wait_for(
            audit_logger.log_security_event(
                event_type=f"system:startup:{component}_restore_failed",
                details={
                    "error": str(error)[:500] if error else "unknown",
                    "impact": (
                        "Router booted degraded: saved zone/firewall rules "
                        "were not re-applied; devices may lack correct WAN "
                        "access until the gadnet service is restarted."
                    ),
                    "health_signal": f"/health services.{component}.init_error",
                },
                severity="critical",
            ),
            timeout=5.0,
        )
    except Exception as exc:
        _logger.warning(f"{component} restore-failure audit emit failed: {exc!r}")


async def _wait_for_startup_lan_bridge() -> bool:
    from api.core.config import _get_system_value

    bridge = str(_get_system_value("BRIDGE_LAN", "br-lan"))
    is_first_boot = not os.path.exists("/etc/gadnet/.first-boot-completed")
    bridge_timeout = 30.0 if is_first_boot else 15.0
    _logger.info(
        f"Waiting for {bridge} (max {bridge_timeout}s, first_boot={is_first_boot})..."
    )

    start = time.time()
    while time.time() - start < bridge_timeout:
        if os.path.exists(f"/sys/class/net/{bridge}"):
            _logger.info(f"{bridge} bridge detected ({time.time() - start:.1f}s)")
            break
        await asyncio.sleep(0.5)
    else:
        raise RuntimeError(f"{bridge} bridge not available after {bridge_timeout}s")
    return is_first_boot


async def _initialize_network_zones(ctx: LifespanContext) -> None:
    from api.network import zone_manager

    if IS_DEVELOPMENT or IS_WINDOWS:
        _logger.info("Dev mode: skipping br-lan wait + zone manager init")
        return

    is_first_boot = await _wait_for_startup_lan_bridge()

    max_retries = 3
    last_error = None
    for attempt in range(max_retries):
        try:
            _logger.info(
                f"Initializing zone manager (attempt {attempt + 1}/{max_retries})..."
            )
            await zone_manager.initialize()
            zone_manager.last_init_error = None
            _logger.info("Zone manager initialized successfully")

            if is_first_boot:
                ctx.dhcp_presence_broadcast_task = asyncio.create_task(
                    _broadcast_dhcp_presence_after_delay(),
                    name="gadnet_dhcp_presence_broadcast",
                )

            return
        except Exception as e:
            last_error = e
            _logger.warning(f"Zone manager attempt {attempt + 1} failed: {e}")
            if attempt < max_retries - 1:
                backoff = 1.0 * (2**attempt)
                await asyncio.sleep(backoff)

    zone_manager.last_init_error = str(last_error)[:500] if last_error else "unknown"
    _logger.error(f"Zone manager failed after {max_retries} attempts: {last_error}")
    _logger.warning("Starting with degraded zone functionality")
    await _audit_restore_failure("zone_manager", last_error)


async def _initialize_network_firewall() -> None:
    from api.network import firewall_manager

    max_retries = 3
    last_error = None
    for attempt in range(max_retries):
        try:
            _logger.info(
                f"Initializing firewall (attempt {attempt + 1}/{max_retries})..."
            )
            await firewall_manager.initialize_firewall()
            _logger.info("Firewall initialized successfully")
            firewall_manager.last_init_error = None
            return
        except Exception as e:
            last_error = e
            _logger.warning(f"Firewall attempt {attempt + 1} failed: {e}")
            if attempt < max_retries - 1:
                backoff = 1.0 * (2**attempt)
                await asyncio.sleep(backoff)

    firewall_manager.last_init_error = (
        str(last_error)[:500] if last_error else "unknown"
    )
    _logger.error(f"Firewall failed after {max_retries} attempts: {last_error}")
    _logger.warning("Starting with degraded firewall functionality")
    await _audit_restore_failure("firewall", last_error)


async def _detect_startup_gateway() -> None:
    try:
        from api.network.gateway_detector import gateway_detector

        gw_info = await gateway_detector.detect_gateway()
        if gw_info:
            _logger.info(
                f"Gateway detected: {gw_info.gateway_ip} via {gw_info.wan_interface} "
                f"(method={gw_info.detection_method})"
            )
        else:
            _logger.warning("No upstream gateway detected")
    except Exception as e:
        _logger.warning(f"Gateway detection failed: {e} - continuing without it")


async def _start_network_monitor(ctx: LifespanContext) -> None:
    try:
        from api.network import network_monitor as nm

        if nm is None:
            from api.network.monitor import get_network_monitor

            monitor = get_network_monitor()
            if monitor:
                ctx.network_monitor = monitor
                await ctx.network_monitor.start_monitoring()
        else:
            ctx.network_monitor = nm
            await ctx.network_monitor.start_monitoring()
        _logger.info("Network monitoring started")
    except Exception as e:
        _logger.warning(f"Network monitoring failed: {e} - continuing without it")


async def _initialize_network_nat() -> None:
    from api.network.nat_manager import get_nat_manager

    try:
        nat_mgr = get_nat_manager()
        await nat_mgr.initialize()
        from api.network.dynamic_hairpin import start as start_dynamic_hairpin

        await start_dynamic_hairpin()
        from api.network.ipv6_ce import start as start_ipv6_ce

        await start_ipv6_ce()
        _logger.info("NAT manager initialized successfully")
    except Exception as e:
        _logger.warning(f"NAT manager failed: {e} - continuing without it")


async def _refresh_stage2_dhcp_profile() -> None:
    _logger.warning(
        "Re-asserted system:admin_configured (flag was lost while a "
        "credentialed admin exists) — refreshing DHCP base range to "
        "the Stage-2 lease profile"
    )
    try:
        from api.network.zones.services.dhcp_service import DHCPService

        dhcp_svc = DHCPService()
        if (
            await dhcp_svc.update_base_dnsmasq_for_flat_mode(admin_configured=True)
            is not True
        ):
            raise RuntimeError("Stage-2 DHCP profile application unconfirmed")
    except Exception as _dhcp_err:
        _logger.warning(
            "DHCP base-range refresh after admin-flag re-assert failed "
            f"(reboot will apply Stage-2 profile): {_dhcp_err}"
        )


async def _restore_setup_complete_marker(setup_ap_manager: SetupAPManager) -> None:
    from os.path import exists as _path_exists

    from api.core.database import db

    try:
        _flag = await db.get(setup_ap_manager.admin_configured_key)
    except Exception:
        _flag = None
    if _flag and not _path_exists("/etc/gadnet/.setup-complete"):
        wrote = await setup_ap_manager._ensure_setup_complete_marker(
            "lifespan_marker_recreate"
        )
        if wrote:
            _logger.warning(
                "Recreated stale-missing /etc/gadnet/.setup-complete "
                "(Redis flag set, disk marker absent)"
            )
            try:
                from api.infrastructure.logging.audit_logger import (
                    audit_logger,
                )

                await audit_logger.log_security_event(
                    event_type="setup_complete_marker_recreated",
                    username="system",
                    severity="high",
                    details={
                        "trigger": "lifespan_reconcile_admin_flag",
                        "marker_path": "/etc/gadnet/.setup-complete",
                    },
                )
            except Exception as _audit_err:
                _logger.debug(
                    f"setup_complete_marker_recreated audit emit "
                    f"failed: {_audit_err}"
                )
        else:
            _logger.warning(
                "Recreate of /etc/gadnet/.setup-complete failed; "
                "shell init scripts will keep treating boot as "
                "pre-admin until next admin write"
            )


async def _reconcile_startup_admin_flag() -> None:
    try:
        from api.network.wireless.setup_ap import setup_ap_manager

        reconcile_result = await setup_ap_manager.reconcile_admin_flag()
        if reconcile_result == "cleared":
            _logger.info(
                "Cleared stale system:admin_configured flag "
                "(no admin user in Redis) — pre-admin behaviour re-enabled"
            )
        elif reconcile_result == "reasserted":
            from api.core import admin_state as _admin_state

            _admin_state.forget_admin_at_process_start()
            await _refresh_stage2_dhcp_profile()
        else:
            await _restore_setup_complete_marker(setup_ap_manager)
    except Exception as e:
        _logger.warning(
            f"reconcile_admin_flag failed, continuing with current flag state: {e}"
        )


async def _cleanup_startup_cache() -> None:
    from api.core import database as _db_module

    await _cleanup_stale_cache_keys(_db_module)


async def _reconcile_startup_device_keys() -> None:
    from api.core import database as _db_module

    await _reconcile_device_info_key_case(_db_module)


async def _initialize_network_policy(ctx: LifespanContext) -> None:
    await _initialize_network_firewall()
    await _initialize_network_zones(ctx)
    await _initialize_network_nat()


async def _initialize_network_tasks(
    ctx: LifespanContext, group3_timeout: float
) -> float:
    phase3_gather_start = time.monotonic()
    results = await asyncio.wait_for(
        asyncio.gather(
            _detect_startup_gateway(),
            _initialize_network_policy(ctx),
            _start_network_monitor(ctx),
            _reconcile_startup_admin_flag(),
            _cleanup_startup_cache(),
            _reconcile_startup_device_keys(),
            return_exceptions=True,
        ),
        timeout=group3_timeout,
    )
    phase3_elapsed = time.monotonic() - phase3_gather_start
    if phase3_elapsed > 30.0:
        _logger.warning(
            "phase3_budget_exceeded elapsed_seconds=%.2f "
            "budget_seconds=30 ceiling_seconds=%.0f",
            phase3_elapsed,
            group3_timeout,
        )
    for i, result in enumerate(results):
        if isinstance(result, Exception):
            _logger.error(f"GROUP 3 task {i} returned exception: {result}")
    return phase3_elapsed


async def _restore_network_feature_policies(ctx: LifespanContext) -> float:
    started = time.monotonic()
    timings: dict[str, float] = {}
    phases = (
        ("smart_home", _bootstrap_smart_home),
        ("printing", _bootstrap_printing),
        ("cameras", _bootstrap_cameras),
        ("connection_rules", _bootstrap_connection_rule_scopes),
        ("geoblock", _bootstrap_geoblock),
        ("p2p_block", _bootstrap_p2p_block),
        ("push_egress", _bootstrap_push_egress),
        ("browser_only", _bootstrap_browser_only),
        ("threat_ip", _bootstrap_threat_ip),
        ("policy_roles", _bootstrap_policy_roles),
        ("browser_api", _bootstrap_browser_api_listener),
        ("est_listener", _bootstrap_est_listener),
        ("wp_agent_listener", _bootstrap_wp_agent_listener),
        ("spoof_alerts", _bootstrap_spoof_alerts),
        ("internet_access", _restore_network_egress),
    )
    for name, restore in phases:
        await restore(ctx)
        timings[name] = time.monotonic() - started

    await _bootstrap_ssh_access(ctx)
    await _bootstrap_port_watcher(ctx)
    elapsed = time.monotonic() - started
    if elapsed > _GROUP3_BOOTSTRAP_BUDGET_SECONDS:
        _logger.warning(
            "phase3_bootstrap_budget_exceeded elapsed_seconds=%.2f "
            "budget_seconds=%.0f breakdown=%s",
            elapsed,
            _GROUP3_BOOTSTRAP_BUDGET_SECONDS,
            ", ".join(f"{name}={seconds:.2f}s" for name, seconds in _stepwise(timings)),
        )
    return elapsed


async def _restore_network_egress(ctx: LifespanContext) -> None:
    await _bootstrap_internet_access(ctx)
    from api.network.wireguard import service as wireguard_egress

    await wireguard_egress.start()
    from api.network.remote_access import service as remote_network

    await remote_network.start()


async def _init_network_services(
    ctx: LifespanContext, event_bus: SystemEventBus
) -> float:
    from api.startup.startup_helpers import log_firewall_backend

    try:
        await log_firewall_backend()
    except Exception as e:
        _logger.warning(f"Firewall backend report failed: {e}")

    if IS_WINDOWS:
        _logger.info(
            "Windows mode: Skipping network services (using mocks for UI testing)"
        )
        return 0.0

    group_start = time.time()
    _logger.info("GROUP 3: Initializing network services in parallel...")

    from api.core.config import _get_system_value

    group3_timeout = _get_system_value("LIFESPAN_GROUP3_TIMEOUT_SECONDS", 150.0, float)
    try:
        phase3_elapsed = await _initialize_network_tasks(ctx, group3_timeout)
        bootstrap_elapsed = await _restore_network_feature_policies(ctx)
        elapsed = time.time() - group_start
        _logger.info(
            f"GROUP 3: Network services initialized in {elapsed:.2f}s "
            f"(gather {phase3_elapsed:.2f}s + bootstraps {bootstrap_elapsed:.2f}s)"
        )
        return elapsed
    except TimeoutError:
        _logger.error(f"GROUP 3 timeout: Network services took >{group3_timeout:.0f}s")
        raise RuntimeError("Network services initialization timeout")
    except (ImportError, OSError, RuntimeError) as e:
        _logger.error(f"GROUP 3 failed: {e}")
        raise


async def _bootstrap_smart_home(ctx: LifespanContext) -> None:
    try:
        from api.network.smart_home.capabilities import reapply_smart_home_artefacts
        from api.network.zones.manager import zone_manager

        device_service = zone_manager.device_service
        firewall_service = zone_manager.firewall_service
        if device_service is None or firewall_service is None:
            _logger.info("smart_home bootstrap skipped: zone services not initialized")
            return

        ok, msg = await reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zone_manager.zones,
            reason="lifespan_bootstrap",
        )
        if ok:
            _logger.info(f"smart_home bootstrap: {msg}")
        else:
            _logger.warning(f"smart_home bootstrap returned not-ok: {msg}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"smart_home bootstrap failed (non-fatal): {e}")


async def _bootstrap_geoblock(ctx: LifespanContext) -> None:
    try:
        from api.core.admin_state import is_admin_configured
        from api.core.config import get_config
        from api.network.geoblock_manager import geoblock_manager

        if not get_config().network.GEOBLOCK_ENABLED:
            return
        admin_configured = await is_admin_configured()
        result = await geoblock_manager.apply_geoblock(
            admin_configured=admin_configured
        )
        _logger.info(f"geoblock bootstrap: {result}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"geoblock bootstrap failed (non-fatal): {e}")


async def _bootstrap_threat_ip(ctx: LifespanContext) -> None:
    try:
        from api.core.admin_state import is_admin_configured
        from api.network.threat_ip import bootstrap

        result = await bootstrap(admin_configured=await is_admin_configured())
        _logger.info(f"threat-ip bootstrap: {result}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"threat-ip bootstrap failed (non-fatal): {e}")


async def _bootstrap_p2p_block(ctx: LifespanContext) -> None:
    try:
        from api.core.admin_state import is_admin_configured
        from api.core.config import get_config
        from api.network.p2p_block import p2p_block_manager

        if not get_config().network.P2P_BLOCK_ENABLED:
            return
        admin_configured = await is_admin_configured()
        result = await p2p_block_manager.apply_p2p_block(
            admin_configured=admin_configured
        )
        _logger.info(f"p2p-block bootstrap: {result}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"p2p-block bootstrap failed (non-fatal): {e}")


async def _bootstrap_push_egress(ctx: LifespanContext) -> None:
    try:
        from api.core.admin_state import is_admin_configured
        from api.core.config import get_config
        from api.network.dns_filter.dnsmasq_ipset_generator import (
            sync_push_service_ipsets,
            warm_seed_push_ipsets,
        )
        from api.network.firewall_push_egress import apply_push_egress_rules
        from api.network.zones.manager import zone_manager

        network = get_config().network
        admin_configured = await is_admin_configured()
        active = bool(network.PUSH_EGRESS_ALLOWLIST_ENABLED) and admin_configured

        firewall_service = zone_manager.firewall_service
        if firewall_service is None:
            _logger.info(
                "push-egress bootstrap skipped: firewall service not initialized"
            )
            return

        await firewall_service._detect_wan_interface()

        domains = network.push_service_domains_list if active else []
        if await sync_push_service_ipsets(domains):
            try:
                dhcp_svc = getattr(zone_manager, "_dhcp_svc", None)
                if dhcp_svc is not None:
                    await dhcp_svc.restart_dnsmasq()
            except Exception as exc:  # noqa: BLE001
                _logger.warning(
                    f"push-egress: dnsmasq restart failed (non-fatal): {exc}"
                )

        fw_ok, fw_msg = await apply_push_egress_rules(
            firewall_service=firewall_service,
            enabled=active,
            fcm_ports=network.push_egress_fcm_ports_list,
        )
        _logger.info(f"push-egress firewall bootstrap: ok={fw_ok} {fw_msg}")

        if domains:
            ctx.push_egress_warm_task = asyncio.create_task(
                _push_egress_warm(domains, warm_seed=warm_seed_push_ipsets),
                name="push-egress-warm-seed",
            )

    except Exception as e:  # noqa: BLE001
        _logger.warning(f"push-egress bootstrap failed (non-fatal): {e}")


async def _push_egress_warm(
    domains: list[str],
    *,
    warm_seed: Callable[[list[str]], Awaitable[int]],
) -> None:
    started = time.monotonic()
    try:
        seeded = await warm_seed(domains)
    except Exception as exc:
        _logger.warning(f"push-egress: ipset warm-seed failed (non-fatal): {exc}")
        return
    _logger.info(
        "push-egress background seed done in %.2fs (%d address(es) seeded)",
        time.monotonic() - started,
        seeded,
    )


async def _bootstrap_browser_only(ctx: LifespanContext) -> None:
    try:
        from api.network.browser.mode_manager import BrowserOnlyManager
        from api.network.zones.manager import zone_manager

        device_service = zone_manager.device_service
        firewall_service = zone_manager.firewall_service
        if device_service is None or firewall_service is None:
            _logger.info(
                "browser-only bootstrap skipped: zone services not initialized"
            )
            return

        manager = BrowserOnlyManager(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zone_manager.zones,
        )
        zone_manager._browser_only_manager = manager

        ok, msg = await manager.reconcile_on_boot()
        if ok:
            _logger.info(f"browser-only bootstrap: {msg}")
        else:
            _logger.warning(f"browser-only bootstrap returned not-ok: {msg}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"browser-only bootstrap failed (non-fatal): {e}")


async def _bootstrap_policy_roles(ctx: LifespanContext) -> None:
    try:
        from api.auth.roles.seed import seed_builtin_roles, seed_enabled
        from api.core.admin_state import is_admin_configured

        if not seed_enabled():
            return
        if not await is_admin_configured():
            _logger.info("policy-role seed skipped: no admin configured (Stage 1)")
            return
        written = await seed_builtin_roles()
        if written:
            _logger.info(f"policy-role seed: created {', '.join(written)}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"policy-role seed failed (non-fatal): {e}")


async def _bootstrap_browser_api_listener(ctx: LifespanContext) -> None:
    try:
        from api.browser.listener import start_browser_api_listener

        await start_browser_api_listener()
        from api.browser.remote_connector import start_remote_connector

        await start_remote_connector()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"GADNET Browser API listener bootstrap failed: {e}")


async def _bootstrap_est_listener(ctx: LifespanContext) -> None:
    try:
        from api.est.listener import start_est_listener

        await start_est_listener()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"EST listener bootstrap failed: {e}")


async def _bootstrap_wp_agent_listener(ctx: LifespanContext) -> None:
    try:
        from api.wp_agent.listener import start_wp_agent_listener

        await start_wp_agent_listener()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"WP agent listener bootstrap failed: {e}")
    try:
        from api.wp_agent.plugin_host import plugin_dns_lines, refresh_plugin_dns

        if plugin_dns_lines():
            await refresh_plugin_dns()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"Plugin domain bootstrap failed: {e}")


async def _start_switch_orchestrator() -> None:
    _ph_start = time.monotonic()
    try:
        from api.network.switch.orchestrator import switch_orchestrator

        await switch_orchestrator.initialize()
        if switch_orchestrator.has_managed_switch:
            _logger.info(
                "GROUP 3.7: Managed switch detected — " "VLAN management active"
            )
            from api.network.switch.orchestrator import auto_sync_allowed

            if auto_sync_allowed():
                await switch_orchestrator.sync_zones_to_switch()
                _logger.info("GROUP 3.7: Zone VLANs synced to switch")
            else:
                await _offer_vlan_mode_for_switch()
        else:
            _logger.info(
                "GROUP 3.7: No managed switches found — " "VLAN management unavailable"
            )
        _record_phase(
            "3.7", "ok", duration_ms=int((time.monotonic() - _ph_start) * 1000)
        )
    except Exception as e:
        _record_phase(
            "3.7",
            "failed",
            duration_ms=int((time.monotonic() - _ph_start) * 1000),
            error=e,
        )
        _logger.warning(f"GROUP 3.7: Switch orchestrator failed: {e}")
        return

    try:
        from api.network.switch.boot_refresh import refresh_after_boot

        await refresh_after_boot(switch_orchestrator)
    except Exception as e:
        _logger.warning(f"Switch restart after boot failed: {e}")


async def _offer_vlan_mode_for_switch() -> None:
    from datetime import UTC, datetime

    from api.core.database import db
    from api.network.zones.manager import zone_manager

    if not zone_manager._is_flat_mode():
        return
    await db.set(
        "system:topology_upgrade_available",
        {
            "available": True,
            "detected_at": datetime.now(UTC).isoformat(),
            "current_mode": "flat",
            "suggested_mode": "vlan",
        },
    )


async def _bootstrap_spoof_alerts(ctx: LifespanContext) -> None:
    try:
        from api.detection.spoof_tail import spoof_alert_producer

        await spoof_alert_producer.start()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"address-misuse alert bootstrap failed: {e}")


async def _bootstrap_internet_access(ctx: LifespanContext) -> None:
    try:
        from api.network.internet_access import service as internet_access

        await internet_access.start()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"internet access policy bootstrap failed: {e}")


async def _bootstrap_ssh_access(ctx: LifespanContext) -> None:
    try:
        from api.core.admin_state import household_surface_active
        from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

        if IS_WINDOWS or IS_DEVELOPMENT or not household_surface_active():
            return
        from api.admin.ssh.service import start_converge

        start_converge()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"SSH access bootstrap failed: {e}")


async def _bootstrap_port_watcher(ctx: LifespanContext) -> None:
    try:
        from api.network.ports.watcher import port_watcher

        await port_watcher.start()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"network-port watcher bootstrap failed: {e}")
    try:
        from api.network.ports.loop_guard import loop_guard

        await loop_guard.start()
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"loop guard bootstrap failed: {e}")


async def _bootstrap_printing(ctx: LifespanContext) -> None:
    try:
        from api.network.printing.mode_manager import PrintModeManager
        from api.network.zones.manager import zone_manager

        device_service = zone_manager.device_service
        firewall_service = zone_manager.firewall_service
        if device_service is None or firewall_service is None:
            _logger.info("printing bootstrap skipped: zone services not initialized")
            return

        manager = PrintModeManager(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zone_manager.zones,
        )
        zone_manager._print_mode_manager = manager

        ok, msg = await manager.reconcile_on_boot()
        if ok:
            _logger.info(f"printing bootstrap: {msg}")
        else:
            _logger.warning(f"printing bootstrap returned not-ok: {msg}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"printing bootstrap failed (non-fatal): {e}")


async def _bootstrap_cameras(ctx: LifespanContext) -> None:
    try:
        from api.network.cameras.mode_manager import CameraModeManager
        from api.network.zones.manager import zone_manager

        device_service = zone_manager.device_service
        firewall_service = zone_manager.firewall_service
        if device_service is None or firewall_service is None:
            _logger.info("camera bootstrap skipped: zone services not initialized")
            return

        manager = CameraModeManager(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zone_manager.zones,
        )
        zone_manager._camera_mode_manager = manager

        ok, msg = await manager.reconcile_on_boot()
        if ok:
            _logger.info(f"camera bootstrap: {msg}")
        else:
            _logger.warning(f"camera bootstrap returned not-ok: {msg}")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"camera bootstrap failed (non-fatal): {e}")


async def _bootstrap_connection_rule_scopes(ctx: LifespanContext) -> None:
    try:
        from api.network.ui.network_map import network_map_service
        from api.network.zones.manager import zone_manager

        if zone_manager.firewall_service is None:
            _logger.info(
                "connection-rule scope bootstrap skipped: zone services not initialized"
            )
            return
        from api.core.config import _get_system_value

        timeout = float(
            _get_system_value("CONNECTION_RULE_SCOPE_BOOT_TIMEOUT_SECONDS", 60, float)
        )
        try:
            checked = await asyncio.wait_for(
                network_map_service.reconcile_connection_rule_scopes(reason="boot"),
                timeout=timeout,
            )
        except TimeoutError:
            _logger.warning(
                f"connection-rule scope bootstrap exceeded {timeout:.0f}s; rules "
                f"not reached yet are re-scoped by their devices' next DHCP event"
            )
            return
        _logger.info(f"connection-rule scope bootstrap: {checked} rule(s) checked")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"connection-rule scope bootstrap failed (non-fatal): {e}")


async def _start_security_monitor(ctx: LifespanContext) -> None:
    from api.security import security_monitor as secmon

    ctx.security_monitor = secmon
    await ctx.security_monitor.start_monitoring()
    _logger.info("Security monitoring started")


async def _start_owned_anomaly_detector(ctx: LifespanContext) -> None:
    from api.core.worker_mode import scheduler_runs_in_web
    from api.detection import anomaly_detector as ad

    if scheduler_runs_in_web():
        ctx.anomaly_detector = ad
        await ctx.anomaly_detector.start()
        _logger.info("Anomaly detector started")
    else:
        _logger.info(
            "Anomaly detector NOT started on web "
            "(GADNET_WORKER_MODE=separate_process; owned by gadnet-worker)"
        )


async def _start_certificate_rotation(ctx: LifespanContext) -> None:
    from api.certificates import certificate_rotation_manager as crm

    ctx.certificate_rotation_manager = crm
    await ctx.certificate_rotation_manager.start()
    _logger.info("Certificate rotation manager started")


async def _start_hostapd_monitor(ctx: LifespanContext) -> None:
    if IS_WINDOWS:
        _logger.info("Windows mode: Skipping hostapd log monitor")
        return
    import shutil

    if shutil.which("hostapd") is None:
        _logger.info("hostapd binary not present: Skipping hostapd log monitor")
        return
    from api.network.wireless.hostapd_log_monitor import hostapd_log_monitor as hlm

    ctx.hostapd_log_monitor = hlm
    await ctx.hostapd_log_monitor.start_monitoring()
    _logger.info("Hostapd log monitor started")


async def _init_security_services(ctx: LifespanContext) -> float:
    group_start = time.time()
    _logger.info("GROUP 4: Initializing security services in parallel...")

    try:
        await _run_required_startup_tasks(
            _start_security_monitor(ctx),
            _start_owned_anomaly_detector(ctx),
            _start_certificate_rotation(ctx),
            _start_hostapd_monitor(ctx),
            timeout=_SECURITY_SERVICES_STARTUP_TIMEOUT_SECONDS,
        )
        elapsed = time.time() - group_start
        _logger.info(f"GROUP 4: Security services initialized in {elapsed:.2f}s")
        return elapsed
    except TimeoutError:
        _logger.error(
            "GROUP 4 timeout: Security services took >%.0fs",
            _SECURITY_SERVICES_STARTUP_TIMEOUT_SECONDS,
        )
        raise RuntimeError("Security services initialization timeout")
    except (ImportError, OSError, RuntimeError) as e:
        _logger.error(f"GROUP 4 failed: {e}")
        raise


async def _emit_pqc_crl_refresh_failed(errors: object) -> None:
    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="pqc_crl_refresh_failed",
            details={
                "errors": str(errors)[:500] if errors else "unknown",
                "finding": "PKI-PQ-07",
            },
            severity="high",
        )
    except Exception as audit_exc:
        _logger.warning("pqc_crl_refresh_failed audit emission failed: %s", audit_exc)


async def _refresh_crls_periodically(
    ca_factory: Callable[[], InternalCAManager],
) -> None:
    config = get_config()
    refresh_hours = getattr(config.security, "CRL_REFRESH_HOURS", 24)
    refresh_seconds = refresh_hours * 3600
    retry_backoffs_s = (300, 900, 2700)

    while True:
        try:
            await asyncio.sleep(refresh_seconds)
            _logger.info("Refreshing CRLs (scheduled task)...")

            ca_manager = ca_factory()
            result = await ca_manager.generate_all_crls()

            if result.get("success"):
                _logger.info(
                    f"CRLs refreshed: root={result['root_crl'].get('revoked_count', 0)}, "
                    f"intermediate={result['intermediate_crl'].get('revoked_count', 0)}"
                )
            else:
                _logger.error(f"CRL refresh failed: {result.get('errors')}")
                await _emit_pqc_crl_refresh_failed(result.get("errors"))
                for attempt, backoff_s in enumerate(retry_backoffs_s, 1):
                    await asyncio.sleep(backoff_s)
                    _logger.info(
                        "CRL refresh retry %d/%d after %d s backoff",
                        attempt,
                        len(retry_backoffs_s),
                        backoff_s,
                    )
                    retry = await ca_manager.generate_all_crls()
                    if retry.get("success"):
                        _logger.info("CRL refresh recovered on attempt %d", attempt)
                        break
                    await _emit_pqc_crl_refresh_failed(retry.get("errors"))

        except asyncio.CancelledError:
            _logger.info("CRL refresh task cancelled")
            break
        except Exception as e:
            _logger.error(f"CRL refresh error: {e}")


async def _generate_startup_crls(ca_factory: Callable[[], InternalCAManager]) -> None:
    try:
        ca_manager = ca_factory()
        if ca_manager.root_ca_cert.exists():
            result = await ca_manager.generate_all_crls()
            if result.get("success"):
                _logger.info("GROUP 6: Initial CRLs generated successfully")
            else:
                _logger.warning(
                    f"Initial CRL generation issues: {result.get('errors')}"
                )

            if await ca_manager.ensure_ca_bundle():
                _logger.info("GROUP 6: CA bundle created/verified for mTLS")
            else:
                _logger.warning("CA bundle creation failed")
        else:
            _logger.info("GROUP 6: CA not initialized yet, CRL generation skipped")
    except Exception as e:
        _logger.warning(f"Initial CRL generation failed: {e}")


async def _init_crl_and_scheduler(ctx: LifespanContext) -> None:
    _logger.info("GROUP 6: Initializing CRL generation...")

    try:
        from api.certificates import InternalCAManager

        await _generate_startup_crls(InternalCAManager)

        from api.core.worker_mode import scheduler_runs_in_web

        if scheduler_runs_in_web():
            ctx.crl_refresh_task = asyncio.create_task(
                _refresh_crls_periodically(InternalCAManager)
            )
            _logger.info("GROUP 6: CRL refresh scheduler started")
        else:
            _logger.info(
                "GROUP 6: CRL refresh loop NOT started on web "
                "(separate_process; owned by gadnet-worker regenerate_crls)"
            )

    except Exception as crl_error:
        _logger.error(f"GROUP 6 failed: CRL initialization error: {crl_error}")


async def _cleanup_connection_rules_periodically() -> None:
    interval_seconds = 300

    try:
        from api.network.ui.network_map import rebuild_rule_by_device_index

        rebuilt = await rebuild_rule_by_device_index()
        if rebuilt:
            _logger.info(
                f"GROUP 6: rule_by_device index rebuilt for {rebuilt} pre-existing rule(s)"
            )
    except Exception as e:
        _logger.error(f"rule_by_device rebuild error: {e}")

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            from api.network.ui.network_map import network_map_service

            active_count = await network_map_service.prune_expired_rules()
            _logger.debug(f"Connection rule cleanup tick: {active_count} active rules")
        except asyncio.CancelledError:
            _logger.info("Connection rule cleanup task cancelled")
            break
        except Exception as e:
            _logger.error(f"Connection rule cleanup error: {e}")


async def _init_connection_rule_cleanup(ctx: LifespanContext) -> None:
    _logger.info("GROUP 6: Initializing connection rule cleanup scheduler...")

    ctx.connection_rule_cleanup_task = asyncio.create_task(
        _cleanup_connection_rules_periodically()
    )
    _logger.info("GROUP 6: Connection rule cleanup scheduler started")


@dataclass
class _CertificateReloadState:

    ssl_manager: DynamicSSLManager | None = None
    tasks: set[asyncio.Task[None]] = field(default_factory=set)


async def _reload_ssl_certificates(state: _CertificateReloadState) -> None:
    try:
        _logger.info("Received SIGHUP - checking SSL certificates...")

        if state.ssl_manager is None:
            from api.certificates import get_ssl_manager

            state.ssl_manager = get_ssl_manager()

        cert_status = await state.ssl_manager.get_active_certificate()

        if cert_status.get("renewed"):
            _logger.info("New certificate generated - restart required")
            os.kill(os.getpid(), signal.SIGTERM)
        elif cert_status.get("valid"):
            _logger.info(f"Certificate valid: {cert_status.get('expires')}")
        else:
            _logger.warning(f"Certificate issue: {cert_status.get('reason')}")

    except Exception as e:
        _logger.error(f"Error during certificate reload: {e}")


def _setup_sighup_handler() -> None:
    state = _CertificateReloadState()

    def handle_sighup(signum, frame):
        try:
            loop = asyncio.get_running_loop()
            task = loop.create_task(_reload_ssl_certificates(state))
            state.tasks.add(task)
            task.add_done_callback(state.tasks.discard)
        except RuntimeError:
            _logger.warning("No event loop available for SIGHUP handler")

    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, handle_sighup)
        _logger.info("Registered SIGHUP handler for SSL certificate reload")


def _append_startup_metrics(
    total_time: float, group2_time: float, group3_time: float, group4_time: float
) -> None:
    try:
        from api.core.config import _get_system_value

        log_dir = _get_system_value("GADNET_RAM_LOG_DIR", "/var/log/gadnet")
        if os.path.exists(log_dir):
            startup_log_path = os.path.join(log_dir, "startup_metrics.log")
            with open(startup_log_path, "a", encoding="utf-8") as f:
                from datetime import UTC, datetime

                timestamp = datetime.now(UTC).isoformat()
                f.write(
                    f"{timestamp},total={total_time:.2f}s,"
                    f"group2={group2_time:.2f}s,"
                    f"group3={group3_time:.2f}s,"
                    f"group4={group4_time:.2f}s\n"
                )
    except Exception as e:
        _logger.debug(f"Could not write startup metrics: {e}")


def _log_startup_metrics(
    total_time: float, group2_time: float, group3_time: float, group4_time: float
) -> None:
    _logger.info("=" * 60)
    _logger.info("gadnet.pl Zero Trust Router started successfully")
    _logger.info(f"Total startup time: {total_time:.2f}s")
    if total_time < 5.0:
        _logger.info("TARGET ACHIEVED: Startup time <5s!")
    _logger.info("=" * 60)

    _append_startup_metrics(total_time, group2_time, group3_time, group4_time)


async def _initialize_database_and_events(ctx: LifespanContext) -> SystemEventBus:
    _logger.info("Initializing core components...")

    from api.core import database

    if not database.is_db_initialized():
        _logger.info("Initializing database instance...")
        database.set_db(database.get_db())
        _logger.info("Database instance initialized")
    ctx.db = database.db

    _logger.info("Checking Redis connectivity (REACTIVE mode)...")

    from api.infrastructure.system.system_events import (
        emit_from_fifo,
        get_event_bus,
    )

    event_bus = get_event_bus()
    await event_bus.start()

    ctx.fifo_task = asyncio.create_task(emit_from_fifo())
    _logger.info("FIFO event reader started")
    return event_bus


async def _clear_stale_restart_lock(database: ModuleType) -> None:
    try:
        cleared_in_progress = bool(await database.db.delete("restart:in_progress"))
        if cleared_in_progress:
            _logger.info(
                "Cleared stale restart:in_progress lock from prior cycle "
                "(restart:heartbeat left to its 30 s TTL)"
            )
    except Exception as _stale_lock_err:
        _logger.warning(
            "Stale restart-lock cleanup failed (non-critical): %s",
            _stale_lock_err,
        )


async def _recover_persisted_database(database: ModuleType) -> None:
    try:
        recovery_result = await database.db.startup_recovery()
        if recovery_result.get("recovery_performed"):
            _logger.info(
                f"RECOVERY: Restored {recovery_result['keys_recovered']} keys "
                f"from encrypted files to Redis"
            )
        elif recovery_result.get("recovery_needed") and not recovery_result.get(
            "recovery_performed"
        ):
            _logger.warning(
                f"RECOVERY: Recovery was needed but failed: {recovery_result.get('errors')}"
            )
    except Exception as recovery_error:
        _logger.warning(f"Startup recovery failed (non-critical): {recovery_error}")


async def _restore_startup_database(
    ctx: LifespanContext, event_bus: SystemEventBus
) -> None:
    from api.core import database
    from api.core.config import _get_system_value

    if IS_WINDOWS or IS_DEVELOPMENT:
        _logger.info("Windows/Development mode: Skipping Redis (using file backend)")
        return

    redis_timeout = _get_system_value("REDIS_MAX_WAIT", "30", int)
    _logger.info(f"Redis ready-check timeout: {redis_timeout}s (REDIS_MAX_WAIT)")
    if not await _check_redis_connectivity(ctx, event_bus, redis_timeout):
        raise RuntimeError(f"Redis not available after {redis_timeout}s")

    await _clear_stale_restart_lock(database)
    await _recover_persisted_database(database)


async def _restore_startup_vpn_blocking() -> list[Route]:
    if IS_WINDOWS or IS_DEVELOPMENT:
        _record_phase("1.vpn", "skipped")
        return []

    from api.network.routing.vpn_restore import restore_vpn_blocking_policy

    started = time.monotonic()
    try:
        outcome = await asyncio.wait_for(restore_vpn_blocking_policy(), timeout=6.0)
    except Exception as exc:
        _logger.warning("Saved VPN routing protection restore failed: %s", exc)
        _record_phase(
            "1.vpn",
            "failed",
            duration_ms=int((time.monotonic() - started) * 1000),
            error=type(exc).__name__,
        )
        return []

    status = "skipped"
    if outcome.failed:
        status = "failed"
    elif outcome.verified:
        status = "ok"
    _record_phase(
        "1.vpn",
        status,
        duration_ms=int((time.monotonic() - started) * 1000),
        error=(
            f"{outcome.failed} VPN table(s) could not be restored"
            if outcome.failed
            else None
        ),
    )
    return outcome.egress_routes


async def _restore_startup_vpn_egress(pending: list[Route]) -> None:
    if not pending:
        _record_phase("3.vpn", "skipped")
        return

    from api.network.routing.vpn_restore import restore_vpn_egress_routes

    try:
        with _tracked_startup_phase("3.vpn"):
            failures = await asyncio.wait_for(
                restore_vpn_egress_routes(pending), timeout=3.0
            )
            if failures:
                raise RuntimeError(
                    f"{failures} VPN default route(s) could not be restored"
                )
    except Exception as exc:
        _logger.warning("Saved VPN egress route restore failed: %s", exc)


async def _release_startup_ipv4_gate() -> None:
    if IS_WINDOWS or IS_DEVELOPMENT:
        _record_phase("4.vpn", "skipped")
        return

    from api.network.routing.ipv4_boot_gate import release_ipv4_boot_gate

    try:
        with _tracked_startup_phase("4.vpn"):
            installed = await asyncio.wait_for(
                release_ipv4_boot_gate(
                    vpn_verified=STARTUP_PHASES.get("1.vpn", {}).get("status")
                    in {"ok", "skipped"},
                    zones_verified=STARTUP_PHASES.get("3.3", {}).get("status") == "ok",
                ),
                timeout=3.0,
            )
        if not installed:
            _record_phase("4.vpn", "skipped")
    except Exception as exc:
        _logger.warning("IPv4 startup gate release failed: %s", exc)


async def _initialize_geoip() -> None:
    try:
        from api.network.geoip_service import geoip_service

        await geoip_service.initialize()
        _logger.info("GeoIP service initialized")
    except Exception as e:
        _logger.warning(f"GeoIP initialization failed (non-critical): {e}")


async def _start_early_setup_listeners() -> None:
    if not IS_WINDOWS and not IS_DEVELOPMENT:
        _setup_complete = os.path.exists("/etc/gadnet/.setup-complete")
        if not _setup_complete:
            try:
                from api.network.captive_portal.server_manager import (
                    start_http_server_for_setup,
                )

                _http_early = await start_http_server_for_setup()
                if _http_early:
                    _logger.info("PHASE 1.8: HTTP captive portal server started early")
                else:
                    _logger.warning(
                        "PHASE 1.8: HTTP captive portal server failed to start early "
                        "(will retry in Phase 5 with Setup AP)"
                    )
                try:
                    from api.registration.certificate.tls_probe import (
                        start_tls_probe_for_setup,
                    )

                    if await start_tls_probe_for_setup():
                        _logger.info(
                            "PHASE 1.8: TLS certificate probe started (setup only)"
                        )
                    else:
                        _logger.warning(
                            "PHASE 1.8: TLS certificate probe not running "
                            "(will retry with Setup AP)"
                        )
                except Exception as probe_err:
                    _logger.warning(
                        f"PHASE 1.8: TLS certificate probe start failed: {probe_err}"
                    )
            except Exception as http_early_err:
                _logger.warning(
                    f"PHASE 1.8: Early HTTP server start failed: {http_early_err} "
                    f"(will retry in Phase 5 with Setup AP)"
                )
        else:
            _logger.info(
                "PHASE 1.8: Setup already complete — skipping early HTTP server"
            )


async def _initialize_audit_and_sessions(ctx: LifespanContext) -> None:
    try:
        from api.infrastructure.logging.audit_logger import (
            init_audit_chain_genesis,
            start_audit_queue_drainer,
        )

        await init_audit_chain_genesis()
        start_audit_queue_drainer()
    except Exception as chain_err:
        _logger.warning(f"PHASE 2.5: audit-chain genesis failed: {chain_err}")

    from api.auth.session import session_manager as sm

    ctx.session_manager = sm
    await ctx.session_manager.start()
    _logger.info("Session manager initialized")


async def _restore_certificate_firewall() -> None:
    try:
        with _tracked_startup_phase("3.1"):
            from api.startup.startup_helpers import restore_cert_firewall_rules

            restored = await restore_cert_firewall_rules()
            _logger.info(f"GROUP 3.1: Restored {restored} certificate firewall rules")
    except Exception as e:
        _logger.warning(f"GROUP 3.1: Cert rule restore failed: {e}")


async def _restore_admin_bindings() -> None:
    try:
        with _tracked_startup_phase("3.2"):
            from api.startup.startup_helpers import restore_admin_bindings

            admin_restored = await restore_admin_bindings()
            _logger.info(f"GROUP 3.2: Restored {admin_restored} admin bindings")
    except Exception as e:
        _logger.warning(f"GROUP 3.2: Admin binding restore failed: {e}")


async def _restore_zone_counters() -> None:
    try:
        with _tracked_startup_phase("3.2b"):
            from api.startup.startup_helpers import reconcile_zone_assignment_counters

            reconciled = await reconcile_zone_assignment_counters()
            _logger.info(
                f"GROUP 3.2b: Reconciled {reconciled} zone assignment counters"
            )
    except Exception as e:
        _logger.warning(f"GROUP 3.2b: Zone counter reconcile failed: {e}")


async def _restore_cross_bridge_access() -> None:
    try:
        with _tracked_startup_phase("3.2c"):
            from api.startup.startup_helpers import restore_cross_bridge_admin_rules

            cross_restored = await restore_cross_bridge_admin_rules()
            _logger.info(
                f"GROUP 3.2c: Restored {cross_restored} cross-bridge admin rules"
            )
    except Exception as e:
        _logger.warning(f"GROUP 3.2c: Cross-bridge restore failed: {e}")


async def _reassert_setup_zone_readiness() -> None:
    from api.core.database import db
    from api.network import firewall_manager, zone_manager
    from api.network.wireless.setup_ap import setup_ap_manager

    started = time.monotonic()
    try:
        admin = await db.get(setup_ap_manager.admin_configured_key)
        if isinstance(admin, dict):
            admin = admin.get("configured", True)
        if not admin or await db.get("setup:zones_creating"):
            _record_phase(
                "3.3", "skipped", duration_ms=int((time.monotonic() - started) * 1000)
            )
            return
        if await db.get("setup:zones_failed"):
            raise RuntimeError("Zone transition failure is still recorded")
        if (
            zone_manager.startup_network_ready is not True
            or firewall_manager.last_init_error
        ):
            raise RuntimeError("Startup zone or firewall restoration was not confirmed")

        from datetime import UTC, datetime

        if (
            await db.set(
                "setup:zones_ready",
                {"ready": True, "timestamp": datetime.now(UTC).isoformat()},
                expire=86400,
            )
            is not True
        ):
            raise RuntimeError("Setup zone readiness write was not acknowledged")
        _record_phase("3.3", "ok", duration_ms=int((time.monotonic() - started) * 1000))
    except Exception as error:
        await _clear_unconfirmed_setup_zone_readiness(db)
        _record_phase(
            "3.3",
            "failed",
            duration_ms=int((time.monotonic() - started) * 1000),
            error=error,
        )
        _logger.warning("GROUP 3.3: setup zone readiness unconfirmed: %s", error)


async def _clear_unconfirmed_setup_zone_readiness(db) -> None:
    try:
        if await db.delete_confirmed("setup:zones_ready") is True:
            return
    except Exception:
        _logger.exception("GROUP 3.3: could not clear setup zone readiness")
        return
    _logger.warning("GROUP 3.3: setup zone readiness deletion was not confirmed")


async def _reconcile_captive_dns() -> None:
    try:
        with _tracked_startup_phase("3.4"):
            from api.network.wireless.setup_ap import setup_ap_manager

            if await setup_ap_manager.reconcile_captive_dns_state() is False:
                _logger.warning("GROUP 3.4: captive DNS reconcile unconfirmed")
    except Exception as captive_err:
        _logger.warning(f"GROUP 3.4: captive DNS reconcile failed: {captive_err}")


async def _initialize_admin_managers() -> None:
    try:
        with _tracked_startup_phase("3.5"):
            from api.admin.api import initialize_admin_api

            await initialize_admin_api()
            _logger.info("GROUP 3.5: Admin API managers initialized")
    except Exception as admin_api_error:
        _logger.critical(
            f"GROUP 3.5: Admin API initialization FAILED — aborting boot "
            f"(zero-trust fail-closed): {admin_api_error}"
        )
        raise RuntimeError(
            "GROUP 3.5 admin-API managers failed to initialize — "
            "refusing to serve /admin/* against half-initialized state. "
            "Inspect the preceding exception trace for the failing manager."
        ) from admin_api_error


async def _warm_dashboard_inputs() -> None:
    _phase35b0_start = time.monotonic()
    try:
        from api.certificates.openssl_cli import (
            is_openssl_cli_mlkem_available,
            is_openssl_cli_pqc_available,
        )
        from api.network.gateway_detector import gateway_detector

        await asyncio.gather(
            asyncio.to_thread(is_openssl_cli_pqc_available),
            asyncio.to_thread(is_openssl_cli_mlkem_available),
            gateway_detector.get_cached_gateway(),
            return_exceptions=True,
        )
        from api.admin.dashboard_panel_refresher import refresh_heavy_panels

        await refresh_heavy_panels(force=True)
        _record_phase(
            "3.5.b0",
            "ok",
            duration_ms=int((time.monotonic() - _phase35b0_start) * 1000),
        )
        _logger.info("GROUP 3.5.b0: heavy dashboard panels warmed (BPA-COLD-01)")
    except Exception as warm_err:
        _record_phase(
            "3.5.b0",
            "failed",
            duration_ms=int((time.monotonic() - _phase35b0_start) * 1000),
            error=warm_err,
        )
        _logger.warning(
            f"GROUP 3.5.b0: heavy-panel warm-up failed (first load may be "
            f"slower): {warm_err}"
        )


async def _prewarm_initial_dashboard() -> None:
    try:
        with _tracked_startup_phase("3.5.b"):
            from api.admin.dashboard_prewarm import prewarm_dashboard

            await prewarm_dashboard(force=True)
            _logger.info(
                "GROUP 3.5.b: Dashboard prewarmed for first admin login (BPA-START-01)"
            )
    except Exception as prewarm_err:
        _logger.warning(
            f"GROUP 3.5.b: startup prewarm failed (cache stays cold): {prewarm_err}"
        )


async def _sync_startup_dns_zones() -> None:
    _ph_start = time.monotonic()
    try:
        from api.network import zone_manager
        from api.network.dns_filter import dns_filter_manager

        if (
            dns_filter_manager._initialized
            and hasattr(zone_manager, "zones")
            and zone_manager.zones
        ):
            zone_ids = list(zone_manager.zones.keys())
            await dns_filter_manager.sync_zones(zone_ids)
            if not dns_filter_manager.RPZ_ENABLED:
                _record_phase(
                    "3.6",
                    "skipped",
                    duration_ms=int((time.monotonic() - _ph_start) * 1000),
                )
                return
            if not await dns_filter_manager.regenerate_all_zones_if_changed():
                _record_phase(
                    "3.6",
                    "failed",
                    duration_ms=int((time.monotonic() - _ph_start) * 1000),
                    error="DNS filter apply failed",
                )
                _logger.warning("GROUP 3.6: DNS filter policies were not applied")
                return
            elapsed = time.monotonic() - _ph_start
            _logger.info(
                "GROUP 3.6: DNS filter synced and applied for %d zones in %.2fs",
                len(zone_ids),
                elapsed,
            )
            _record_phase("3.6", "ok", duration_ms=int(elapsed * 1000))
        else:
            _record_phase(
                "3.6",
                "skipped",
                duration_ms=int((time.monotonic() - _ph_start) * 1000),
            )
    except Exception as e:
        _record_phase(
            "3.6",
            "failed",
            duration_ms=int((time.monotonic() - _ph_start) * 1000),
            error=e,
        )
        _logger.warning(f"GROUP 3.6: DNS filter post-init sync failed: {e}")


async def _ensure_startup_captive_listener() -> None:
    _ph_start = time.monotonic()
    try:
        if not IS_WINDOWS and not IS_DEVELOPMENT:
            from api.network.captive_portal.server_manager import (
                ensure_captive_http_listener,
            )

            _listener_up = await ensure_captive_http_listener()
            _record_phase(
                "3.6b",
                "ok" if _listener_up else "skipped",
                duration_ms=int((time.monotonic() - _ph_start) * 1000),
            )
    except Exception as e:
        _record_phase(
            "3.6b",
            "failed",
            duration_ms=int((time.monotonic() - _ph_start) * 1000),
            error=e,
        )
        _logger.warning(f"GROUP 3.6b: captive listener check failed: {e}")


async def _run_startup_dns_healthcheck() -> None:
    started = time.monotonic()
    try:
        from api.startup.startup_helpers import check_dns_and_add_fallback

        dns_ok = await check_dns_and_add_fallback()
        if dns_ok:
            _logger.info(
                "GROUP 3.8: DNS resolution verified — upstream resolvers working"
            )
        else:
            _logger.warning("GROUP 3.8: DNS resolution failed — check WAN connectivity")
        _record_phase(
            "3.8",
            "ok" if dns_ok else "failed",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    except Exception as e:
        _record_phase(
            "3.8",
            "failed",
            duration_ms=int((time.monotonic() - started) * 1000),
            error=e,
        )
        _logger.warning(f"GROUP 3.8: DNS health check failed: {e}")


async def _schedule_network_health_checks(ctx: LifespanContext) -> None:
    ctx.switch_init_task = asyncio.create_task(
        _start_switch_orchestrator(), name="gadnet_switch_orchestrator"
    )

    if not (IS_DEVELOPMENT or IS_WINDOWS):
        from api.network.switch.passive import switch_observer

        ctx.switch_observer_task = asyncio.create_task(
            switch_observer.run(), name="gadnet_switch_observer"
        )

    if not IS_WINDOWS:

        ctx.dns_healthcheck_task = asyncio.create_task(
            _run_startup_dns_healthcheck(), name="gadnet_dns_healthcheck"
        )


async def _start_policy_listeners(ctx: LifespanContext) -> None:
    if not IS_WINDOWS:
        try:
            await _start_sni_pipeline(ctx)
            ctx.sni_pubsub_task = asyncio.create_task(
                _sni_mode_pubsub_listener(ctx),
                name="gadnet_sni_mode_pubsub",
            )
            _logger.info("PHASE 4.5: SNI mode pipeline + pubsub listener started")
        except Exception as sni_err:
            _logger.warning(f"PHASE 4.5: SNI pipeline init failed: {sni_err}")

        try:
            ctx.traffic_acct_pubsub_task = asyncio.create_task(
                traffic_acct_mode_pubsub_listener(),
                name="gadnet_traffic_acct_mode_pubsub",
            )
            _logger.info("PHASE 4.5: traffic accounting mode listener started")
            ctx.config_changed_pubsub_task = asyncio.create_task(
                config_changed_pubsub_listener(),
                name="gadnet_config_changed_pubsub",
            )
        except Exception as ta_err:
            _logger.warning(
                f"PHASE 4.5: traffic accounting listener init failed: {ta_err}"
            )


async def _start_database_sync(ctx: LifespanContext) -> None:
    if ctx.db is not None:
        ctx.startup_backup_task = asyncio.create_task(
            ctx.db.backup_to_file(archive_if_due=True), name="gadnet_startup_db_backup"
        )

        if not IS_WINDOWS:
            try:
                sync_minutes = get_config().network.DB_SYNC_INTERVAL_MINUTES
                await ctx.db.schedule_periodic_sync(interval_minutes=sync_minutes)
                _logger.info(
                    "Periodic database sync scheduled (every %d min)", sync_minutes
                )
            except Exception as sync_error:
                _logger.warning(f"Failed to schedule periodic sync: {sync_error}")


async def _initialize_setup_and_discovery() -> None:
    if IS_DEVELOPMENT or IS_WINDOWS:
        _logger.info("GROUP 5: Dev mode — skipping Setup AP init")
    else:
        _logger.info("GROUP 5: Checking if Setup AP needed...")
        try:
            from api.startup import check_and_start_setup_ap

            setup_ap_started, _admin_configured = await check_and_start_setup_ap()
            if setup_ap_started:
                _logger.info("GROUP 5: Setup AP started")
            else:
                _logger.info("GROUP 5: Setup AP did not start")
        except Exception as setup_error:
            _logger.error(f"GROUP 5 failed: {setup_error}")

    if IS_WINDOWS:
        _logger.info("GROUP 5.5: Windows mode - skipping device discovery")
        discovered = []
    else:
        _logger.info("GROUP 5.5: Running initial device discovery...")
        try:
            from api.devices.manager import device_manager

            discovered = await device_manager.discover_devices()
            _logger.info(f"GROUP 5.5: Found {len(discovered)} devices")
        except Exception as discovery_error:
            _logger.warning(f"GROUP 5.5: Discovery failed: {discovery_error}")


async def _initialize_scheduled_cleanup(ctx: LifespanContext) -> None:
    if IS_WINDOWS:
        _logger.info("GROUP 6: Windows mode - skipping CRL generation")
    else:
        await _init_crl_and_scheduler(ctx)

    try:
        await _init_connection_rule_cleanup(ctx)
    except Exception as cleanup_init_err:
        _logger.warning(
            f"GROUP 6.1: connection rule cleanup init failed: {cleanup_init_err}"
        )

    if not IS_WINDOWS:
        try:
            from api.startup.restart_audit import replay_restart_log_to_audit

            emitted = await replay_restart_log_to_audit()
            if emitted:
                _logger.info(
                    f"GROUP 6.5: Replayed {emitted} restart.log "
                    "correlation_id(s) into audit trail (TOB-HIGH-05)"
                )
        except Exception as restart_audit_error:
            _logger.warning(
                f"GROUP 6.5: restart_audit replay failed: " f"{restart_audit_error}"
            )


async def _initialize_development_state() -> None:
    if IS_DEVELOPMENT and os.environ.get("GADNET_TEST_MOCK_ADMIN") == "1":
        try:
            from api.dev.seed import seed_dev_data

            counts = await seed_dev_data()
            if counts:
                _logger.info(
                    f"GROUP 6.7: Dev seed applied -- "
                    f"{sum(counts.values())} mock entities ({counts})"
                )
            else:
                _logger.info(
                    "GROUP 6.7: Dev seed skipped (sentinel set or not enabled)"
                )
        except Exception as dev_seed_error:
            _logger.warning(f"GROUP 6.7: dev seed failed: {dev_seed_error}")

    if IS_DEVELOPMENT or IS_WINDOWS:
        try:
            from api.network import zone_manager

            await zone_manager.dev_soft_initialize()
        except Exception as dev_zm_error:
            _logger.warning(
                f"GROUP 6.7: dev zone-manager soft init failed: {dev_zm_error}"
            )


async def _start_runtime_scheduler(ctx: LifespanContext) -> None:
    from api.auth.recovery.withdrawal import withdrawal_retry_loop

    ctx.web_side_job_tasks.append(
        asyncio.create_task(withdrawal_retry_loop(), name="gadnet_recovery_withdrawal")
    )
    from api.core.worker_mode import scheduler_runs_in_web

    if scheduler_runs_in_web():
        try:
            from api.scheduling import setup_scheduler

            setup_scheduler()
            _logger.info("Scheduler started")
        except Exception as e:
            _logger.warning(f"Could not start scheduler: {e}")
    else:
        _logger.info(
            "Scheduler NOT started on web "
            "(GADNET_WORKER_MODE=separate_process; owned by gadnet-worker)"
        )
        try:
            from api.core.config import _get_system_value

            if not _get_system_value("SSE_REDIS_RELAY_ENABLED", True, bool):
                _logger.warning(
                    "GADNET_WORKER_MODE=separate_process with "
                    "SSE_REDIS_RELAY_ENABLED=false: worker-produced live "
                    "updates (snapshots, device/zone/cert events) will NOT "
                    "reach the admin UI. Set SSE_REDIS_RELAY_ENABLED=true or "
                    "revert to GADNET_WORKER_MODE=in_process."
                )
        except Exception as e:
            _logger.debug(f"SSE relay coherence check skipped: {e}")
        try:
            from api.startup.web_side_jobs import start_web_side_jobs

            start_web_side_jobs(ctx)
        except Exception as e:
            _logger.warning(f"Could not start web-side jobs: {e}")


async def _start_runtime_metrics(ctx: LifespanContext) -> None:
    try:
        from api.admin.voice.maintenance import start as start_voice_maintenance

        start_voice_maintenance(ctx)
    except Exception as e:
        _logger.warning("Could not start assistant maintenance: %s", type(e).__name__)

    try:
        from api.monitoring.metrics import start_event_loop_lag_sampler

        start_event_loop_lag_sampler()
    except Exception as e:
        _logger.warning(f"Could not start event-loop lag sampler: {e}")


async def _reconcile_startup_device_access(ctx: LifespanContext) -> None:
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            from api.auth.services.ip_reconciler import IPReconciler

            ctx.ip_reconciler_oneshot_task = asyncio.create_task(
                IPReconciler().run_once(force=True),
                name="gadnet_ip_reconciler_oneshot",
            )
            _logger.info("IP zone reconciler: startup pass scheduled")
        except Exception as e:
            _logger.warning(f"IP reconciler startup pass failed: {e}")

        try:
            from api.network.zones import zone_manager

            if zone_manager._firewall_svc:
                applied, _ = (
                    await zone_manager._firewall_svc.reconcile_isolation_rules()
                )
                if applied:
                    _logger.info("GADNET_ISOLATION: startup reconcile complete")
        except Exception as e:
            _logger.warning(f"GADNET_ISOLATION startup reconcile failed: {e}")

        try:
            from api.network.zones import zone_manager

            if zone_manager._firewall_svc:
                ok, msg = await zone_manager._firewall_svc.reconcile_mac_ip_pinning()
                _logger.info(f"MAC/ARP pinning: startup reconcile {msg}")
                if not ok:
                    _logger.warning(f"MAC/ARP pinning startup reconcile: {msg}")
        except Exception as e:
            _logger.warning(f"MAC/ARP pinning startup reconcile failed: {e}")


async def _start_dhcp_decline_watchers(ctx: LifespanContext) -> None:
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            from api.network.infrastructure.dhcp_decline_reconciler import (
                DHCPDeclineReconciler,
            )

            ctx.dhcp_decline_task = asyncio.create_task(
                DHCPDeclineReconciler().start(),
                name="gadnet_dhcp_decline_reconciler",
            )
            _logger.info("DHCP decline reconciler: loop started")
        except Exception as e:
            _logger.warning(f"DHCP decline reconciler failed to start: {e}")

    if not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            from api.network.infrastructure.dhcp_decline_watcher import (
                DHCPDeclineWatcher,
            )

            ctx.dhcp_decline_watcher_task = asyncio.create_task(
                DHCPDeclineWatcher().start(),
                name="gadnet_dhcp_decline_watcher",
            )
            _logger.info("DHCP decline watcher: loop started")
        except Exception as e:
            _logger.warning(f"DHCP decline watcher failed to start: {e}")


async def _start_push_delivery(ctx: LifespanContext) -> None:
    from api.core.worker_mode import scheduler_runs_in_web

    try:
        from api.infrastructure.crypto.vapid import get_or_create_keypair

        await get_or_create_keypair()
        _logger.info("VAPID keypair: provisioned/verified at startup")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"VAPID keypair provisioning skipped (non-fatal): {e}")

    if scheduler_runs_in_web() and not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            from api.infrastructure.notifications.push_worker import push_worker

            ctx.push_worker_task = asyncio.create_task(
                push_worker(),
                name="gadnet_push_worker",
            )
            _logger.info("WebPush worker: background task started")
        except Exception as e:
            _logger.warning(f"WebPush worker failed to start: {e}")


async def _start_cross_process_subscribers(ctx: LifespanContext) -> None:
    try:
        from api.admin.routes.websocket import (
            SSE_REDIS_RELAY_ENABLED,
            sse_redis_subscriber,
        )

        if SSE_REDIS_RELAY_ENABLED:
            ctx.sse_redis_subscriber_task = asyncio.create_task(
                sse_redis_subscriber(),
                name="gadnet_sse_redis_subscriber",
            )
            _logger.info("SSE relay subscriber: background task started")
    except Exception as e:
        _logger.warning(f"SSE relay subscriber failed to start: {e}")

    try:
        from api.core.worker_mode import is_separate_worker_mode

        if is_separate_worker_mode():
            from api.infrastructure.persistence.key_rotation_relay import (
                keys_rotated_subscriber,
            )

            ctx.keys_rotated_subscriber_task = asyncio.create_task(
                keys_rotated_subscriber(),
                name="gadnet_keys_rotated_subscriber",
            )
            _logger.info("keys:rotated subscriber: background task started")
    except Exception as e:
        _logger.warning(f"keys:rotated subscriber failed to start: {e}")


async def _start_owned_retention(ctx: LifespanContext) -> None:
    from api.core.worker_mode import scheduler_runs_in_web

    if scheduler_runs_in_web() and not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            from api.infrastructure.persistence.retention_manager import (
                retention_manager,
            )

            ctx.retention_manager = retention_manager
            await retention_manager.start()
            _logger.info("Data retention sweeper: started")
        except Exception as e:
            _logger.warning(f"Data retention sweeper failed to start: {e}")


async def _check_startup_posture(ctx: LifespanContext) -> None:
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            ctx.update_commit_watcher_task = asyncio.create_task(
                _watch_update_commit_requests()
            )
        except Exception as update_commit_err:
            _logger.warning(
                f"PHASE 7: update commit watcher failed to start: "
                f"{update_commit_err}"
            )
        try:
            await _check_backup_offsite_configured()
        except Exception as backup_check_err:
            _logger.warning(f"PHASE 7: backup-config check failed: {backup_check_err}")
        try:
            await _check_observability_flags()
        except Exception as obs_check_err:
            _logger.warning(
                f"PHASE 7: observability-flag check failed: {obs_check_err}"
            )
        try:
            await _check_openssl_pqc_posture()
        except Exception as pqc_check_err:
            _logger.warning(f"PHASE 7: PQC posture check failed: {pqc_check_err}")
        try:
            await _check_pq_listener_misconfig()
        except Exception as pq_listener_err:
            _logger.warning(
                f"PHASE 7: PQ listener config check failed: {pq_listener_err}"
            )
        try:
            await _check_p384_hybrid_availability()
        except Exception as p384_check_err:
            _logger.warning(
                f"PHASE 7: P-384 hybrid availability check failed: " f"{p384_check_err}"
            )


async def _warm_pqc_status() -> None:
    try:
        from api.certificates.openssl_cli import (
            is_openssl_cli_mlkem_available,
            is_openssl_cli_pqc_available,
        )

        await asyncio.to_thread(is_openssl_cli_pqc_available)
        await asyncio.to_thread(is_openssl_cli_mlkem_available)
    except Exception as cli_warm_err:
        _logger.debug(f"openssl CLI probe warm-up skipped: {cli_warm_err}")
    try:
        from api.admin.routes.pqc_status import compute_pqc_status_payload

        await compute_pqc_status_payload()
    except Exception as pqc_warm_err:
        _logger.debug(f"PQC status payload warm-up skipped: {pqc_warm_err}")


async def _record_startup_completion(startup_start_time: float) -> None:
    from datetime import UTC
    from datetime import datetime as _dt

    try:
        STARTUP_META["yield_at_ms"] = int((time.time() - startup_start_time) * 1000)
    except NameError:
        STARTUP_META["yield_at_ms"] = 0
    STARTUP_META["completed_at"] = _dt.now(UTC).isoformat()


async def _stop_network_consumers(ctx: LifespanContext) -> None:
    _logger.info("Shutting down gadnet.pl Zero Trust Router")

    try:
        from api.network.ports.watcher import port_watcher

        await port_watcher.stop()
    except Exception as e:
        _logger.warning(f"Error stopping the network-port watcher: {e}")

    try:
        from api.network.ports.loop_guard import loop_guard

        await loop_guard.stop()
    except Exception as e:
        _logger.warning(f"Error stopping the loop guard: {e}")

    try:
        from api.detection.spoof_tail import spoof_alert_producer

        await spoof_alert_producer.stop()
    except Exception as e:
        _logger.warning(f"Error stopping the address-misuse alerts: {e}")

    try:
        from api.network.internet_access import service as internet_access

        await internet_access.stop()
        from api.network.wireguard import service as wireguard_egress

        await wireguard_egress.stop()
        from api.network.remote_access import service as remote_network

        await remote_network.stop()
    except Exception as e:
        _logger.warning(f"Error stopping the internet access tick: {e}")

    try:
        from api.browser.listener import stop_browser_api_listener

        await stop_browser_api_listener()
        from api.browser.remote_connector import stop_remote_connector

        await stop_remote_connector()
    except Exception as e:
        _logger.warning(f"Error stopping the GADNET Browser API listener: {e}")

    try:
        from api.est.listener import stop_est_listener

        await stop_est_listener()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"EST listener shutdown error: {exc}")
    try:
        from api.wp_agent.listener import stop_wp_agent_listener

        await stop_wp_agent_listener()
    except Exception as e:
        _logger.warning(f"Error stopping the WP agent listener: {e}")


async def _flush_startup_context(ctx: LifespanContext) -> None:
    if ctx.db is not None:
        try:
            await ctx.db.stop_periodic_sync()
        except Exception as e:
            _logger.warning(f"Error stopping periodic sync: {e}")

    try:
        from api.infrastructure.logging.audit_logger import (
            stop_audit_queue_drainer,
        )

        await stop_audit_queue_drainer(flush_timeout=5.0)
    except Exception as e:
        _logger.warning(f"Error flushing audit queue: {e}")

    await ctx.cleanup()

    try:
        from api.network.switch.orchestrator import switch_orchestrator

        await asyncio.wait_for(switch_orchestrator.shutdown(), timeout=10.0)
    except Exception as e:
        _logger.warning(f"Error closing the switch sessions: {e}")


async def _stop_network_monitors(ctx: LifespanContext) -> None:
    try:
        from api.core.enforcer_mode import enforcement_runs_in_web
        from api.network.dns_filter.scheduler_tasks import stop_conditional_monitor

        if enforcement_runs_in_web():
            await stop_conditional_monitor()
    except Exception as e:
        _logger.warning(f"Error stopping conditional monitor: {e}")

    try:
        from api.network.tls_fingerprint import stop_tls_fingerprint_web_jobs

        await stop_tls_fingerprint_web_jobs()
    except Exception as e:
        _logger.warning(f"Error stopping TLS-FP web jobs: {e}")

    try:
        from api.network.ipv6_ce import stop as stop_ipv6_ce

        await stop_ipv6_ce()
    except Exception:
        _logger.exception("IPv6 CE shutdown failed")

    try:
        from api.network.dynamic_hairpin import stop as stop_dynamic_hairpin

        await stop_dynamic_hairpin()
    except Exception as e:
        _logger.warning(f"Dynamic hairpin shutdown failed: {e}")

    try:
        from api.network.geoip_service import geoip_service

        geoip_service.close()
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )


async def _stop_worker_services(ctx: LifespanContext) -> None:
    from api.core.worker_mode import scheduler_runs_in_web as _sched_in_web

    if _sched_in_web():
        try:
            from api.detection import anomaly_detector as _anomaly_detector

            await _anomaly_detector.stop()
        except Exception as e:
            _logger.warning(f"Error stopping anomaly detector: {e}")

    if _sched_in_web():
        try:
            from api.infrastructure.persistence.retention_manager import (
                retention_manager as _retention_manager,
            )

            await _retention_manager.stop()
        except Exception as e:
            _logger.warning(f"Error stopping data retention sweeper: {e}")


async def _stop_runtime_services(ctx: LifespanContext) -> None:
    try:
        from api.network.cameras.preview import camera_preview_service

        await camera_preview_service.shutdown()
        _logger.info("Camera preview service stopped")
    except Exception as e:
        _logger.warning(f"Error stopping camera preview service: {e}")

    try:
        from api.scheduling import shutdown_scheduler

        shutdown_scheduler()
        _logger.info("Scheduler stopped")
    except Exception as e:
        _logger.warning(f"Error stopping scheduler: {e}")

    from api.core.worker_mode import scheduler_runs_in_web as _sched_in_web

    if _sched_in_web():
        try:
            from api.network.traffic_accounting import (
                traffic_accounting_collector as _traffic_collector,
            )

            await _traffic_collector.save_working_set()
        except Exception as e:
            _logger.warning(f"Error saving traffic working set: {e}")

    try:
        from api.monitoring.metrics import stop_event_loop_lag_sampler

        await stop_event_loop_lag_sampler()
    except Exception as e:
        _logger.warning(f"Error stopping event-loop lag sampler: {e}")

    try:
        from api.infrastructure.security.crypto_utils import shutdown_argon2_pool

        shutdown_argon2_pool()
    except Exception as e:
        _logger.warning(f"Error stopping Argon2 pool: {e}")


@asynccontextmanager
async def create_lifespan(app: FastAPI) -> AsyncIterator[None]:
    startup_start_time = time.time()
    app.state.start_time = startup_start_time

    from api.core.worker_mode import validate_web_worker_environment
    from api.network.dns_filter.upstream_transport import upstream_transport_observer

    validate_web_worker_environment(os.environ)

    _logger.info("Starting gadnet.pl Zero Trust Router")

    ctx = LifespanContext()
    group2_time = group3_time = group4_time = 0.0

    try:
        await upstream_transport_observer.start()
        event_bus = await _initialize_database_and_events(ctx)
        await _restore_startup_database(ctx, event_bus)
        pending_vpn_routes = await _restore_startup_vpn_blocking()
        await _initialize_geoip()
        await _start_early_setup_listeners()

        group2_time = await _init_core_services(ctx, event_bus)
        await _initialize_audit_and_sessions(ctx)

        group3_time = await _init_network_services(ctx, event_bus)
        await _restore_startup_vpn_egress(pending_vpn_routes)
        await _restore_certificate_firewall()
        await _restore_admin_bindings()
        await _restore_zone_counters()
        await _restore_cross_bridge_access()
        await _reassert_setup_zone_readiness()
        await _reconcile_captive_dns()
        await _initialize_admin_managers()
        await _sync_startup_dns_zones()
        await _ensure_startup_captive_listener()
        await _schedule_network_health_checks(ctx)

        group4_time = await _init_security_services(ctx)
        await _warm_dashboard_inputs()
        await _prewarm_initial_dashboard()
        await _start_policy_listeners(ctx)
        await _start_database_sync(ctx)
        from api.network.geoip_updates import update_loop as geoip_update_loop

        ctx.web_side_job_tasks.append(
            asyncio.create_task(geoip_update_loop(), name="gadnet_geoip_updates")
        )
        await _initialize_setup_and_discovery()
        await _initialize_scheduled_cleanup(ctx)
        await _initialize_development_state()

        total_startup_time = time.time() - startup_start_time
        _log_startup_metrics(total_startup_time, group2_time, group3_time, group4_time)
        _setup_sighup_handler()

        await _start_runtime_scheduler(ctx)
        await _start_runtime_metrics(ctx)
        await _reconcile_startup_device_access(ctx)
        await _start_dhcp_decline_watchers(ctx)
        await _start_push_delivery(ctx)
        await _start_cross_process_subscribers(ctx)
        await _start_owned_retention(ctx)
        await _check_startup_posture(ctx)
        await _warm_pqc_status()
        await _release_startup_ipv4_gate()
        await _record_startup_completion(startup_start_time)

        from api.updates import family_dns_sync

        ctx.web_side_job_tasks.append(
            asyncio.create_task(family_dns_sync.sync_loop(), name="gadnet_family_dns")
        )

        yield

    except Exception as e:
        _logger.error(f"Startup error: {e}")
        raise
    finally:
        try:
            await upstream_transport_observer.stop()
            await _stop_network_consumers(ctx)
            await _flush_startup_context(ctx)
            await _stop_network_monitors(ctx)
            await _stop_worker_services(ctx)
            await _stop_runtime_services(ctx)
        finally:
            try:
                from api.infrastructure.system.subprocess_manager import (
                    cleanup_subprocesses,
                )

                await cleanup_subprocesses()
            except Exception:
                _logger.exception("Subprocess cleanup failed during shutdown")

        _logger.info("Shutdown complete")


__all__ = ["create_lifespan"]
