#!/usr/bin/env python3

import asyncio
import builtins
import functools
import gzip
import json
import math
import os
import re
import socket
import stat
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, nullcontext
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatchcase
from ipaddress import ip_address
from pathlib import Path
from typing import Any, cast

import aiofiles
import redis.asyncio as aioredis
from redis.exceptions import WatchError

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security.crypto_utils import CryptoUtils
from ..infrastructure.tasks import spawn_bg

from .config import DatabaseConfig, get_config
from .database_keys import DatabaseKeys
from .db_utils.bytes_json import bytes_default, bytes_object_hook, sync_values_equal

from .db_utils.constants import (
    CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    CIRCUIT_BREAKER_HALF_OPEN_THRESHOLD,
    CIRCUIT_BREAKER_RESET_TIMEOUT,
    CRITICAL_KEY_PREFIXES,
    DANGEROUS_KEY_PATTERNS,
    HIGH_SECURITY_KEY_PREFIXES,
    MEDIUM_SECURITY_KEY_PREFIXES,
    NON_SENSITIVE_KEY_PREFIXES,
    REDIS_DELETE_BATCH_SIZE,
    REDIS_SCAN_BATCH_SIZE,
    REDIS_SOCKET_CONNECT_TIMEOUT,
    REDIS_SOCKET_TIMEOUT,
    SENSITIVE_FILTER_PREFIXES,
    SENSITIVE_KEY_PREFIXES,
    SYSTEM_USER_CONTEXT,
    TTL_AUDIT_LOG,
)
from .exceptions import SecurityError, StorageError

_audit_silent_logger = get_module_logger(__name__)

_BACKGROUND_TASKS: set[asyncio.Task] = set()

_CRYPTO_OFFLOAD_MIN_BYTES: int | None = None


def _crypto_offload_min_bytes() -> int:
    global _CRYPTO_OFFLOAD_MIN_BYTES
    if _CRYPTO_OFFLOAD_MIN_BYTES is None:
        from .config import _get_system_value

        _CRYPTO_OFFLOAD_MIN_BYTES = int(
            _get_system_value("REDIS_CRYPTO_OFFLOAD_MIN_BYTES", 512, int)
        )
    return _CRYPTO_OFFLOAD_MIN_BYTES


async def _sync_redis_password_to_config(correct_password: str):
    import re

    config_path = Path("/etc/gadnet/config.env")
    if not config_path.exists():
        return
    try:
        async with aiofiles.open(config_path) as f:
            text = await f.read()
        new_text = re.sub(
            r"^REDIS_PASSWORD=.*$",
            f"REDIS_PASSWORD={correct_password}",
            text,
            flags=re.MULTILINE,
        )
        if new_text != text:
            async with aiofiles.open(config_path, "w") as f:
                await f.write(new_text)
            get_module_logger(__name__).info(
                "config.env updated with correct Redis password from redis.conf"
            )
    except Exception as e:
        get_module_logger(__name__).warning(
            "Could not update config.env (%s)", type(e).__name__
        )


def _read_redis_requirepass() -> str | None:
    try:
        with open("/etc/redis.conf", encoding="utf-8") as conf:
            for line in conf:
                directive, _, value = line.strip().partition(" ")
                if directive == "requirepass":
                    return value.strip().strip('"').strip("'") or None
    except FileNotFoundError:
        pass
    return None


def _is_redis_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


async def _close_redis_attempt(
    *resources: aioredis.Redis | aioredis.ConnectionPool,
) -> None:
    results = await asyncio.gather(
        *(resource.aclose() for resource in resources), return_exceptions=True
    )
    for result in results:
        if isinstance(result, BaseException):
            get_module_logger(__name__).warning(
                "Could not close Redis connection attempt (%s)", type(result).__name__
            )


async def _reconcile_local_redis_password(
    config: DatabaseConfig, pool_config: dict
) -> None:
    if (
        pool_config.get("username") not in (None, "default")
        or not config.REDIS_PASSWORD
        or not _is_redis_loopback(config.REDIS_HOST)
    ):
        return

    logger = get_module_logger(__name__)
    try:
        password = await asyncio.to_thread(_read_redis_requirepass)
    except (OSError, UnicodeError) as exc:
        logger.warning("Could not read Redis requirepass (%s)", type(exc).__name__)
        return
    if password is None or password == config.REDIS_PASSWORD:
        return

    logger.warning("Synchronizing default Redis credentials from local redis.conf")
    pool_config["password"] = password
    await _sync_redis_password_to_config(password)
    config.REDIS_PASSWORD = password
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="redis_password_auto_resync",
            username="system",
            severity="medium",
            details={
                "reason": "config_env_redis_conf_mismatch",
                "source": "startup_database_init",
                "user_affected": "default",
            },
        )
    except Exception as exc:
        logger.debug("Could not audit Redis credential sync (%s)", type(exc).__name__)


_DOUBLE_ENCRYPT_RECOVERY_PREFIXES_LOGGED: set[str] = set()

_LEGACY_PLAINTEXT_KEYS_LOGGED: set[str] = set()


def _log_double_encrypt_recovery_once(key: str) -> None:
    prefix = key.split(":", 1)[0] + ":" if ":" in key else key
    if prefix in _DOUBLE_ENCRYPT_RECOVERY_PREFIXES_LOGGED:
        return
    _DOUBLE_ENCRYPT_RECOVERY_PREFIXES_LOGGED.add(prefix)
    get_module_logger(__name__).warning(
        "legacy_double_encrypt_recovery prefix=%s — entry was stored "
        "encrypt(encrypt(json)); next write will replace with single-encrypted",
        prefix,
    )


async def _log_encryption_failure_event(
    key: str,
    failure_type: str,
    error_message: str,
    backend: str = "database",
    is_sensitive: bool | None = None,
) -> None:
    get_module_logger(__name__).error(
        f"Encryption failure - Backend: {backend}, Type: {failure_type}, Key: {key}, Error: {error_message}"
    )

    try:
        from api.infrastructure.logging.audit_logger import audit_logger

        if is_sensitive is None:
            is_sensitive = any(
                key.startswith(prefix) for prefix in SENSITIVE_KEY_PREFIXES
            )

        details = {
            "key": key,
            "failure_type": failure_type,
            "error_message": error_message,
            "backend": backend,
            "is_sensitive": is_sensitive,
            "encryption_enabled": get_config().security.ENCRYPT_REDIS_DATA,
            "environment": (
                "production" if get_config().is_production else "development"
            ),
            "timestamp": datetime.now(UTC).isoformat(),
        }

        await audit_logger.log_security_event(
            event_type="database_encryption_failure",
            details=details,
            severity="critical" if is_sensitive else "high",
        )

    except Exception as log_error:
        get_module_logger(__name__).warning(
            f"Failed to log encryption failure to audit system: {log_error}"
        )


def _probe_file_backend(data_dir: Path) -> dict[str, Any]:
    data_dir.mkdir(parents=True, exist_ok=True)
    test_data = {"test": "data", "timestamp": time.time()}
    with tempfile.TemporaryFile(
        mode="w+", encoding="utf-8", dir=data_dir, prefix="gadnet-health-"
    ) as test_file:
        json.dump(test_data, test_file)
        test_file.flush()
        test_file.seek(0)
        read_data = json.load(test_file)

    verified = read_data == test_data
    result: dict[str, Any] = {
        "available": verified,
        "directory_writable": True,
        "read_write_test": verified,
        "data_directory": str(data_dir),
    }
    if not verified:
        result["error"] = "File backend read/write verification failed"
    return result


class StorageBackend(ABC):

    @abstractmethod
    async def get(self, key: str) -> Any | None:
        pass

    @abstractmethod
    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        pass

    @abstractmethod
    async def delete(self, key: str) -> bool:
        pass

    @abstractmethod
    async def exists(self, key: str) -> bool:
        pass

    @abstractmethod
    async def keys(self, pattern: str = "*") -> list[str]:
        pass


_MIN_SCAN_COUNT = 1000


class RedisBackend(StorageBackend):

    def __init__(self):
        self.client: aioredis.Redis | None = None
        self.pool: aioredis.ConnectionPool | None = None
        self._initialized = False
        self._sentinel_client: aioredis.Sentinel | None = None
        self._redis_instances = []

        self.redis_version: str = "0.0.0"
        self.redis_major_version: int = 0
        self.redis8_features: bool = False
        self.redis7_features: bool = False
        self.redis6_features: bool = False

    def _serialize_member(self, member: Any) -> str:
        if isinstance(member, str):
            return member
        return json.dumps(member)

    def _serialize_members(self, members: tuple) -> list[str]:
        return [self._serialize_member(m) for m in members]

    def _deserialize_value(self, value: Any) -> Any:
        if isinstance(value, bytes):
            value = value.decode("utf-8")

        if isinstance(value, str) and (value.startswith("{") or value.startswith("[")):
            try:
                return json.loads(value, object_hook=bytes_object_hook)
            except json.JSONDecodeError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        return value

    def _get_connection_pool_config(self, host: str, port: int) -> dict:
        config = get_config()
        app_password = (config.database.REDIS_APP_PASSWORD or "").strip()
        default_password = (config.database.REDIS_PASSWORD or "").strip()
        if app_password:
            username: str | None = "gadnet-app"
            password = app_password
        else:
            username = None
            password = default_password or None
            if not getattr(self.__class__, "_app_user_fallback_logged", False):
                get_module_logger(__name__).warning(
                    "REDIS-CONFIG-02: REDIS_APP_PASSWORD empty — pool falling back to "
                    "`default` ACL user. Re-run first-boot or rotate via "
                    "scripts/deployment/first-boot/lib/apps/redis.sh to provision "
                    "the least-privilege gadnet-app credential."
                )
                self.__class__._app_user_fallback_logged = True
        pool: dict = {
            "max_connections": config.database.REDIS_MAX_CONNECTIONS,
            "host": host,
            "port": port,
            "db": config.database.REDIS_DB,
            "password": password,
            "decode_responses": False,
            "health_check_interval": config.database.REDIS_HEALTH_CHECK_INTERVAL,
            "socket_keepalive": True,
            "socket_keepalive_options": {
                socket.TCP_KEEPIDLE: 1,
                socket.TCP_KEEPINTVL: 3,
                socket.TCP_KEEPCNT: 5,
            },
            "socket_connect_timeout": REDIS_SOCKET_CONNECT_TIMEOUT,
            "socket_timeout": REDIS_SOCKET_TIMEOUT,
            "protocol": 2,
        }
        if username is not None:
            pool["username"] = username
        return pool

    async def _connect(self):
        if self._initialized:
            return

        if (
            hasattr(get_config().database, "REDIS_SENTINELS")
            and get_config().database.REDIS_SENTINELS
        ):
            if await self._connect_via_sentinel():
                return

        if (
            hasattr(get_config().database, "REDIS_HOSTS")
            and get_config().database.REDIS_HOSTS
        ):
            if await self._connect_via_multiple_instances():
                return

        await self._connect_single_instance()

    async def _connect_via_sentinel(self) -> bool:
        sentinel = None
        master = None
        try:
            sentinel_hosts = (
                get_config().database.REDIS_SENTINELS
            )
            master_name = getattr(
                get_config().database, "REDIS_MASTER_NAME", "mymaster"
            )

            sentinel = aioredis.Sentinel(
                sentinel_hosts,
                password=(
                    get_config().database.REDIS_PASSWORD
                    if get_config().database.REDIS_PASSWORD
                    else None
                ),
                socket_timeout=float(REDIS_SOCKET_TIMEOUT),
                socket_connect_timeout=float(REDIS_SOCKET_CONNECT_TIMEOUT),
            )

            master = sentinel.master_for(
                master_name,
                decode_responses=False,
                db=get_config().database.REDIS_DB,
                password=(
                    get_config().database.REDIS_PASSWORD
                    if get_config().database.REDIS_PASSWORD
                    else None
                ),
                socket_keepalive=True,
                socket_keepalive_options={
                    socket.TCP_KEEPIDLE: 1,
                    socket.TCP_KEEPINTVL: 3,
                    socket.TCP_KEEPCNT: 5,
                },
            )

            if await self._activate_redis_candidate(master):
                self._sentinel_client = sentinel
                get_module_logger(__name__).info(
                    "Connected to Redis via Sentinel - Master: %s", master_name
                )
            return True

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Redis Sentinel connection failed: {e}"
            )
            return False
        finally:
            if sentinel is not None and self._sentinel_client is not sentinel:
                clients = list(sentinel.sentinels)
                if master is not None:
                    clients.append(master)
                await _close_redis_attempt(*clients)

    async def _connect_via_multiple_instances(self) -> bool:
        try:
            hosts = get_config().database.REDIS_HOSTS

            for i, (host, port) in enumerate(hosts):
                try:
                    pool_config = self._get_connection_pool_config(host, port)
                    if await self._connect_pooled_instance(pool_config):
                        get_module_logger(__name__).info(
                            f"Connected to Redis instance {i+1}/{len(hosts)}: {host}:{port}"
                        )
                    return True

                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Failed to connect to Redis instance {host}:{port}: {e}"
                    )
                    continue

            get_module_logger(__name__).error("All Redis instances failed to connect")
            return False

        except Exception as e:
            get_module_logger(__name__).error(
                f"Multiple instance connection failed: {e}"
            )
            return False

    async def _connect_single_instance(self) -> None:
        logger = get_module_logger(__name__)
        try:
            config = get_config().database
            pool_config = self._get_connection_pool_config(
                config.REDIS_HOST, config.REDIS_PORT
            )
            logger.info(
                "Connecting to Redis at %s:%s (db=%s, protocol=%s)",
                config.REDIS_HOST,
                config.REDIS_PORT,
                config.REDIS_DB,
                pool_config.get("protocol", "default"),
            )
            configured = os.getenv("REDIS_PASSWORD")
            legacy = os.getenv("ZT_DB_REDIS_PASSWORD")
            if configured and legacy and configured != legacy:
                logger.critical(
                    "REDIS PASSWORD ENV MISMATCH: REDIS_PASSWORD and "
                    "ZT_DB_REDIS_PASSWORD are inconsistent"
                )
            await _reconcile_local_redis_password(config, pool_config)

            if await self._connect_pooled_instance(pool_config, check_persistence=True):
                logger.info(
                    "Connected to single Redis instance at %s:%s",
                    config.REDIS_HOST,
                    config.REDIS_PORT,
                )

        except Exception as e:
            logger.error(
                "Single Redis instance connection failed (%s)", type(e).__name__
            )
            raise

    async def _connect_pooled_instance(
        self, pool_config: dict, *, check_persistence: bool = False
    ) -> bool:
        pool = aioredis.ConnectionPool(**pool_config)
        accepted = False
        try:
            client = aioredis.Redis(connection_pool=pool)
            accepted = await self._activate_redis_candidate(
                client, pool, check_persistence=check_persistence
            )
            return accepted
        finally:
            if not accepted:
                await _close_redis_attempt(pool)

    async def _activate_redis_candidate(
        self,
        client: aioredis.Redis,
        pool: aioredis.ConnectionPool | None = None,
        *,
        check_persistence: bool = False,
    ) -> bool:
        await client.ping()  # type: ignore[misc, unused-ignore]
        if self._initialized:
            return False
        version, major = await self._inspect_redis_version(client)
        if check_persistence:
            await self._verify_persistence(client)
        if self._initialized:
            return False
        self.client = client
        self.pool = pool
        self.redis_version = version
        self.redis_major_version = major
        self.redis8_features = major >= 8
        self.redis7_features = major == 7
        self.redis6_features = major == 6
        self._initialized = True
        return True

    async def _inspect_redis_version(self, client: aioredis.Redis) -> tuple[str, int]:
        try:
            redis_info = await client.info()
            version = redis_info.get("redis_version", "0.0.0")
            major = int(version.split(".", 1)[0])

            get_module_logger(__name__).info(
                f"Connected to Redis {version} - Pool size: {get_config().database.REDIS_MAX_CONNECTIONS}"
            )

            if major >= 8:
                get_module_logger(__name__).info(
                    "✨ Redis 8+ detected - Query Engine, JSON, Time Series, new hash commands"
                )
                get_module_logger(__name__).info(
                    "   Features: HGETEX, HSETEX, HGETDEL, FT.SEARCH, JSON.*, TS.*"
                )
                get_module_logger(__name__).info(
                    "   Performance: Up to 112% throughput improvement available"
                )
                await self._configure_redis8_features(client)
            elif major == 7:
                get_module_logger(__name__).info(
                    "✨ Redis 7 detected - ACL v2, Lua 5.2, Functions, improved replication"
                )
                await self._configure_redis7_features()
            elif major == 6:
                get_module_logger(__name__).info(
                    "✨ Redis 6 detected - Client-side caching, ACL, SSL/TLS"
                )
                await self._configure_redis6_features()
            else:
                get_module_logger(__name__).warning(
                    f"⚠️  Redis {version} detected - UPGRADE RECOMMENDED"
                )
                get_module_logger(__name__).warning(
                    "   Consider upgrading to Redis 8+ for best performance and features"
                )

            return version, major
        except Exception as e:
            get_module_logger(__name__).warning(f"Could not detect Redis version: {e}")
            return "0.0.0", 0

    async def _verify_persistence(self, client: aioredis.Redis | None = None):
        if client is None:
            client = self.client
        if client is None:
            return
        try:
            info = await client.info("persistence")
            if info.get("aof_enabled", 0) != 1:
                get_module_logger(__name__).warning(
                    "SECURITY: Redis AOF persistence is DISABLED - data may be lost on restart!"
                )
            if not info.get("rdb_last_save_time"):
                get_module_logger(__name__).warning(
                    "SECURITY: Redis RDB snapshots appear DISABLED"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not verify Redis persistence config: {e}"
            )

    async def _configure_redis8_features(self, client: "aioredis.Redis | None" = None):
        if client is None:
            client = self.client
        if client is None:
            return
        try:
            try:
                modules_info = await client.info("modules")
                module_names: set[str] = set()
                for module in modules_info.get("modules", []):
                    if not isinstance(module, dict):
                        continue
                    name = module.get("name")
                    if isinstance(name, bytes):
                        name = name.decode("ascii", errors="replace")
                    if isinstance(name, str):
                        module_names.add(name.lower())
                capabilities = {
                    "search": "   ✓ Query Engine available (FT.* commands for search/vector)",
                    "rejson": "   ✓ JSON support available (JSON.* commands)",
                    "timeseries": "   ✓ Time Series available (TS.* commands)",
                    "bf": "   ✓ Probabilistic data structures available (BF.*, CF.*, TOPK.*)",
                }
                for module_name, message in capabilities.items():
                    if module_name in module_names:
                        get_module_logger(__name__).info(message)
                if "search" not in module_names:
                    get_module_logger(__name__).debug(
                        "   Query Engine modules not detected (may require separate installation)"
                    )
            except Exception as e:
                get_module_logger(__name__).debug(f"Module detection: {e}")

            get_module_logger(__name__).info(
                "   ✓ New hash commands available: HGETEX, HSETEX, HGETDEL"
            )
            get_module_logger(__name__).info("Redis 8 features configured successfully")

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not fully configure Redis 8 features: {e}"
            )

    async def _configure_redis7_features(self):
        try:
            get_module_logger(__name__).info("   ✓ ACL v2 available")
            get_module_logger(__name__).info("   ✓ Lua 5.2 engine available")
            get_module_logger(__name__).info(
                "   ✓ Redis Functions available (FUNCTION LOAD/CALL)"
            )
            get_module_logger(__name__).info("Redis 7 features configured successfully")
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not configure Redis 7 features: {e}"
            )

    async def _configure_redis6_features(self):
        try:
            get_module_logger(__name__).info(
                "   ✓ Client-side caching support available"
            )
            get_module_logger(__name__).info(
                "   ✓ ACL (Access Control Lists) available"
            )
            get_module_logger(__name__).info("   ✓ SSL/TLS support available")
            get_module_logger(__name__).info("Redis 6 features configured successfully")
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not configure Redis 6 features: {e}"
            )

    def _observe_get_type(self, key_type: str, expected: bool) -> None:
        seen: set[tuple[str, str, bool]] = getattr(
            self, "_get_type_observations", set()
        )
        if len(seen) >= 16:
            return
        source = "unknown"
        frame = sys._getframe(1)
        try:
            for _ in range(8):
                module = str(frame.f_globals.get("__name__", ""))
                if module.startswith("api.") and module not in {
                    __name__,
                    "api.infrastructure.observability.redis_op_tracer",
                }:
                    source = f"{module}:{frame.f_code.co_name}"
                    break
                parent = frame.f_back
                if parent is None:
                    break
                frame = parent
        finally:
            del frame
        kind = (
            key_type
            if key_type in {"none", "string", "list", "set", "zset", "hash", "stream"}
            else "other"
        )
        identity = (source, kind, expected)
        if identity not in seen:
            seen.add(identity)
            self._get_type_observations = seen
            get_module_logger(__name__).info(
                "Redis GET type observation: source=%s type=%s expected_native=%s",
                source,
                kind,
                int(expected),
            )

    async def _report_wrong_key_type(
        self, key: str, *, observed_type: str | None = None
    ) -> None:
        try:
            key_type = (
                observed_type
                if observed_type is not None
                else await self.client.type(key)
            )
            if isinstance(key_type, bytes):
                key_type = key_type.decode("utf-8")

            key_str = key if isinstance(key, str) else key.decode("utf-8")
            if any(key_str.startswith(p) for p in EXPECTED_NON_STRING_PREFIXES):
                get_module_logger(__name__).debug(
                    f"Redis key '{key}' is type '{key_type}' (expected non-string keyspace)"
                )
            else:
                get_module_logger(__name__).warning(
                    f"Redis key '{key}' has type '{key_type}', expected 'string'. Skipping GET."
                )
            self._observe_get_type(
                key_type,
                any(key_str.startswith(p) for p in EXPECTED_NON_STRING_PREFIXES),
            )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Could not check type for key '{key}': {e}"
            )

    async def _decrypt_value(self, key_str: str, value: bytes) -> Any:
        crypto_meta: dict[str, Any] = {}
        try:
            if len(value) >= _crypto_offload_min_bytes():
                decrypted_value = await asyncio.to_thread(
                    functools.partial(
                        CryptoUtils.decrypt_data, value, meta_out=crypto_meta
                    )
                )
            else:
                decrypted_value = CryptoUtils.decrypt_data(value, meta_out=crypto_meta)
        except Exception as e:
            if key_str.startswith("cache_meta:") or key_str.startswith("cache:"):
                get_module_logger(__name__).debug(
                    f"Cache decryption failed for {key_str}: {e} - will regenerate"
                )
            else:
                get_module_logger(__name__).critical(
                    f"SECURITY CRITICAL: Failed to decrypt sensitive data for key {key_str}: {e}"
                )

            await self._log_encryption_failure(key_str, "decryption_failed", str(e))

            if key_str.startswith("cache_meta:") or key_str.startswith("cache:"):
                get_module_logger(__name__).debug(
                    f"Removing corrupted cache key: {key_str}"
                )
                try:
                    await self.client.delete(key_str)
                except Exception as del_err:
                    get_module_logger(__name__).debug(
                        f"Failed to delete corrupted cache key: {del_err}"
                    )
                return None

            if get_config().is_production:
                get_module_logger(__name__).critical(
                    f"PRODUCTION: Encryption failure for sensitive key {key_str} - blocking access"
                )
                raise SecurityError(
                    f"Cannot decrypt sensitive data for key {key_str}. Data access blocked."
                )

            get_module_logger(__name__).error(
                "DEVELOPMENT: Sensitive data decryption failed - this would block access in production"
            )
            raise StorageError(
                f"Cannot decrypt sensitive data for key {key_str}. Data may be corrupted."
            )

        return self._decode_decrypted_value(
            key_str, value, decrypted_value, crypto_meta
        )

    def _decode_decrypted_value(
        self,
        key_str: str,
        value: bytes | str,
        decrypted_value: Any,
        crypto_meta: dict[str, Any],
    ) -> Any:
        if crypto_meta.get("legacy_kdf"):
            self._schedule_kdf_upgrade(key_str, decrypted_value, expected_raw=value)
        if crypto_meta.get("legacy_plaintext"):
            self._schedule_legacy_plaintext_rewrite(
                key_str,
                decrypted_value,
                str(crypto_meta["legacy_plaintext"]),
                expected_raw=value,
            )

        if not isinstance(decrypted_value, str):
            return decrypted_value
        try:
            return json.loads(decrypted_value, object_hook=bytes_object_hook)
        except json.JSONDecodeError:
            recovered = self._try_double_encrypt_recovery(
                key_str, decrypted_value, expected_raw=value
            )
            if recovered is not None:
                return recovered
            return decrypted_value

    async def _replace_observed_payload(
        self,
        key: str,
        expected_raw: bytes | str,
        payload: Any,
        *,
        expire: int | None = None,
    ) -> bool:
        if self.client is None:
            return False
        observed = (
            expected_raw.encode() if isinstance(expected_raw, str) else expected_raw
        )
        try:
            async with self.client.pipeline(transaction=True) as pipe:
                await pipe.watch(key)
                current = await pipe.get(key)
                if isinstance(current, str):
                    current = current.encode()
                if not isinstance(current, bytes) or current != observed:
                    return False
                pipe.multi()
                if expire is None:
                    pipe.set(key, payload, xx=True, keepttl=True)
                else:
                    pipe.set(key, payload, xx=True, ex=expire)
                result = await pipe.execute()
                return (
                    isinstance(result, list) and len(result) == 1 and result[0] is True
                )
        except WatchError:
            return False
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional Redis payload not committed (%s)", type(exc).__name__
            )
            return False

    async def _rewrite_observed_value(
        self, key_str: str, value: Any, expected_raw: bytes | str | None
    ) -> bool:
        if self.client is None or not isinstance(expected_raw, (bytes, str)):
            return False
        try:
            if (
                not get_config().security.ENCRYPT_REDIS_DATA
                or not self._is_sensitive_key(key_str)
            ):
                return False
            payload = (
                value
                if isinstance(value, (str, bytes))
                else json.dumps(value, default=bytes_default)
            )
            if len(payload) >= _crypto_offload_min_bytes():
                encrypted = await asyncio.to_thread(CryptoUtils.encrypt_data, payload)
            else:
                encrypted = CryptoUtils.encrypt_data(payload)
            return await self._replace_observed_payload(
                key_str, expected_raw, encrypted
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional Redis migration not committed (%s)", type(exc).__name__
            )
            return False

    def _schedule_legacy_plaintext_rewrite(
        self,
        key_str: str,
        plaintext: Any,
        reason: str,
        *,
        expected_raw: bytes | str | None = None,
    ) -> None:
        if key_str not in _LEGACY_PLAINTEXT_KEYS_LOGGED:
            _LEGACY_PLAINTEXT_KEYS_LOGGED.add(key_str)
            get_module_logger(__name__).warning(
                f"legacy_plaintext_decrypt_fallback key={key_str} reason={reason} "
                "- sensitive entry stored unencrypted; scheduling guarded re-encryption"
            )

        if expected_raw is None:
            return
        value: Any = plaintext
        if isinstance(plaintext, str):
            try:
                value = json.loads(plaintext, object_hook=bytes_object_hook)
            except json.JSONDecodeError:
                pass

        try:
            spawn_bg(
                self._rewrite_observed_value(key_str, value, expected_raw),
                name=f"legacy_plaintext_reencrypt:{key_str}",
                registry=_BACKGROUND_TASKS,
                module_name=__name__,
            )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Re-encryption of {key_str} not scheduled: {e}"
            )

    def _schedule_kdf_upgrade(
        self,
        key_str: str,
        decrypted_value: Any,
        *,
        expected_raw: bytes | str | None = None,
    ) -> None:
        if expected_raw is None:
            return
        try:
            value: Any = decrypted_value
            if isinstance(decrypted_value, str):
                try:
                    value = json.loads(decrypted_value, object_hook=bytes_object_hook)
                except json.JSONDecodeError:
                    value = decrypted_value
            spawn_bg(
                self._rewrite_observed_value(key_str, value, expected_raw),
                name=f"kdf_v2_writeback:{key_str}",
                registry=_BACKGROUND_TASKS,
                module_name=__name__,
            )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"KDF v2 write-back not scheduled for {key_str}: {e}"
            )

    def _try_double_encrypt_recovery(
        self,
        key_str: str,
        decrypted_value: str,
        *,
        expected_raw: bytes | str | None = None,
    ) -> Any | None:
        try:
            inner = CryptoUtils.decrypt_data(decrypted_value, meta_out={})
        except Exception:
            return None
        if not isinstance(inner, str) or inner == decrypted_value:
            return None
        try:
            parsed = json.loads(inner, object_hook=bytes_object_hook)
        except json.JSONDecodeError:
            return None

        _log_double_encrypt_recovery_once(key_str)
        if expected_raw is None:
            return parsed
        try:
            spawn_bg(
                self._rewrite_observed_value(key_str, parsed, expected_raw),
                name=f"double_encrypt_writeback:{key_str}",
                registry=_BACKGROUND_TASKS,
                module_name=__name__,
            )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Could not schedule double-encrypt write-back for {key_str}: {e}"
            )
        return parsed

    def _parse_json_value(self, key_str: str, value: str) -> Any:
        if not value or value.strip() == "":
            get_module_logger(__name__).debug(f"Empty value for key {key_str}")
            return None

        try:
            return json.loads(value, object_hook=bytes_object_hook)
        except json.JSONDecodeError as json_error:
            logger = get_module_logger(__name__)
            if self._is_expected_redis_string(key_str, value):
                logger.debug(
                    "JSON decode skipped for key %s: %s. Length: %d bytes",
                    key_str,
                    json_error,
                    len(value),
                )
            else:
                logger.warning(
                    "JSON decode error for key %s: %s. Type: %s, Length: %d",
                    key_str,
                    json_error,
                    type(value).__name__,
                    len(value),
                )
            return value

    def _is_expected_redis_string(self, key: str, value: str) -> bool:
        size = len(value)
        return (
            (
                size > 20
                and not value.startswith(("{", "["))
                and self._is_sensitive_key(key)
            )
            or ("_index:" in key and size == 36 and value.count("-") == 4)
            or (
                key.startswith(("access_token:", "refresh_token:"))
                and value.startswith("sess_")
                and size <= 64
            )
            or (key.startswith("config:system:") and size <= 64 and "\n" not in value)
            or (key.startswith("dns:ptr:") and size <= 253)
            or (key == "setup:admin_connection_type" and size <= 32)
            or (key == "admin:prewarm:debounce" and size <= 64)
            or (
                key.startswith(RAW_STRING_KEY_PREFIXES)
                and size <= 256
                and not any(ch.isspace() for ch in value)
            )
        )

    async def _handle_stale_cache_meta(self, key_str: str, value: str) -> Any | None:
        is_likely_encrypted = (
            len(value) > 20 and not value.startswith("{") and not value.startswith("[")
        )

        if key_str.startswith("cache_meta:") and is_likely_encrypted:
            get_module_logger(__name__).debug(
                f"Regenerating encrypted cache_meta key {key_str}"
            )
            try:
                await self.client.delete(key_str)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
            return None

        return value

    async def get(self, key: str) -> Any | None:
        await self._connect()
        if not self.client:
            return None

        try:
            key_str = key if isinstance(key, str) else key.decode("utf-8")
            if key_str.startswith(EXPECTED_NON_STRING_PREFIXES):
                current_type = await self.client.type(key)
                if isinstance(current_type, bytes):
                    current_type = current_type.decode("utf-8")
                if current_type != "string":
                    if current_type != "none":
                        await self._report_wrong_key_type(
                            key, observed_type=current_type
                        )
                    return None

            try:
                value = await self.client.get(key)
            except aioredis.ResponseError as type_err:
                if "WRONGTYPE" not in str(type_err).upper():
                    raise
                await self._report_wrong_key_type(key)
                return None
            if not value:
                return None

            key_str = key if isinstance(key, str) else key.decode("utf-8")

            if key_str.startswith("cache:") and not key_str.startswith("cache_meta:"):
                return value

            if key_str.startswith(PLAIN_STRING_KEY_PREFIXES):
                if isinstance(value, bytes):
                    try:
                        return value.decode("utf-8")
                    except UnicodeDecodeError:
                        return value
                return value

            if get_config().security.ENCRYPT_REDIS_DATA and self._is_sensitive_key(
                key_str
            ):
                return await self._decrypt_value(key_str, value)

            if isinstance(value, bytes):
                try:
                    value = value.decode("utf-8")
                except UnicodeDecodeError as e:
                    get_module_logger(__name__).error(
                        f"Failed to decode bytes for key {key}: {e}"
                    )
                    return None

            if isinstance(value, str):
                stale_result = await self._handle_stale_cache_meta(key_str, value)
                if stale_result is None:
                    return None
                value = stale_result

            if isinstance(value, str):
                return self._parse_json_value(key_str, value)
            return value

        except (
            SecurityError,
            StorageError,
            aioredis.ConnectionError,
            aioredis.TimeoutError,
        ):
            raise
        except Exception as e:
            if "WRONGTYPE" in str(e):
                get_module_logger(__name__).error(
                    f"Redis WRONGTYPE error for key {key}: {e}. Key holds wrong data type."
                )
                return None
            get_module_logger(__name__).error(f"Redis get error for key {key}: {e}")
            return None

    async def mget(self, keys: list[str], *, strict: bool = False) -> list[Any | None]:
        if not keys:
            return []

        await self._connect()
        if not self.client:
            if strict:
                raise StorageError("Redis batch read unavailable")
            return [None] * len(keys)

        try:
            raw_values = await self.client.mget(keys)

            return [
                await self._decode_batch_value(key, value)
                for key, value in zip(keys, raw_values, strict=True)
            ]

        except Exception as e:
            if strict:
                raise
            get_module_logger(__name__).error(f"Redis mget error: {e}")
            return [None] * len(keys)

    async def _decode_batch_value(self, key: str, value: Any) -> Any:
        if value is None:
            return None
        key_str = key if isinstance(key, str) else key.decode("utf-8")
        if key_str.startswith("cache:") and not key_str.startswith("cache_meta:"):
            return value
        if key_str.startswith(PLAIN_STRING_KEY_PREFIXES):
            if isinstance(value, bytes):
                try:
                    return value.decode("utf-8")
                except UnicodeDecodeError:
                    pass
            return value
        if get_config().security.ENCRYPT_REDIS_DATA and self._is_sensitive_key(key_str):
            return await self._decrypt_value(key_str, value)
        if isinstance(value, bytes):
            try:
                value = value.decode("utf-8")
            except UnicodeDecodeError:
                return None
        if isinstance(value, str):
            current = await self._handle_stale_cache_meta(key_str, value)
            return (
                self._parse_json_value(key_str, current)
                if current is not None
                else None
            )
        return value

    async def set(
        self,
        key: str,
        value: Any,
        expire: int | None = None,
        *,
        expire_at: float | None = None,
    ) -> bool:
        if expire_at is not None and (
            not math.isfinite(expire_at) or expire_at <= time.time()
        ):
            return False
        await self._connect()
        if not self.client:
            return False
        try:
            expiry_options = (
                {"pxat": math.floor(expire_at * 1000)}
                if expire_at is not None
                else {"ex": expire}
            )
            key_str = key if isinstance(key, str) else key.decode("utf-8")

            if key_str.startswith("cache:") and not key_str.startswith("cache_meta:"):
                serialized_value = value
            else:
                serialized_value = (
                    json.dumps(value, default=bytes_default)
                    if not isinstance(value, (str, bytes))
                    else value
                )

            if get_config().security.ENCRYPT_REDIS_DATA and self._is_sensitive_key(
                key_str
            ):
                try:
                    if len(serialized_value) >= _crypto_offload_min_bytes():
                        encrypted_value = await asyncio.to_thread(
                            CryptoUtils.encrypt_data, serialized_value
                        )
                    else:
                        encrypted_value = CryptoUtils.encrypt_data(serialized_value)
                    result = await self.client.set(
                        key, encrypted_value, **expiry_options
                    )
                except Exception as e:
                    get_module_logger(__name__).critical(
                        f"SECURITY CRITICAL: Failed to encrypt Redis value for key {key}: {e}"
                    )
                    await self._log_encryption_failure(key, "encryption_failed", str(e))

                    if get_config().is_production:
                        get_module_logger(__name__).critical(
                            f"PRODUCTION: Encryption failure for sensitive key {key} - write operation blocked"
                        )
                        raise SecurityError(
                            f"Cannot encrypt sensitive data for key {key}. Write operation blocked for security."
                        )

                    get_module_logger(__name__).error(
                        "DEVELOPMENT: Sensitive data encryption failed - this would block write in production"
                    )
                    raise SecurityError(
                        f"Failed to encrypt sensitive data for key {key}. Check encryption configuration."
                    )
            else:
                result = await self.client.set(key, serialized_value, **expiry_options)

            return bool(result)
        except (SecurityError, StorageError):
            raise
        except Exception as e:
            get_module_logger(__name__).error(f"Redis set error for key {key}: {e}")
            return False

    async def set_nx(self, key: str, value: Any, expire: int | None = None) -> bool:
        await self._connect()
        if not self.client:
            return False
        try:
            key_str = key if isinstance(key, str) else key.decode("utf-8")

            if key_str.startswith("cache:") and not key_str.startswith("cache_meta:"):
                serialized_value = value
            else:
                serialized_value = (
                    json.dumps(value, default=bytes_default)
                    if not isinstance(value, (str, bytes))
                    else value
                )

            if get_config().security.ENCRYPT_REDIS_DATA and self._is_sensitive_key(
                key_str
            ):
                try:
                    encrypted_value = CryptoUtils.encrypt_data(serialized_value)
                    result = await self.client.set(
                        key, encrypted_value, ex=expire, nx=True
                    )
                except Exception as e:
                    get_module_logger(__name__).critical(
                        f"SECURITY CRITICAL: Failed to encrypt Redis value for key {key}: {e}"
                    )
                    await self._log_encryption_failure(
                        key, "encryption_failed_nx", str(e)
                    )

                    if get_config().is_production:
                        get_module_logger(__name__).critical(
                            f"PRODUCTION: Encryption failure for sensitive key {key} - write operation blocked"
                        )
                        raise SecurityError(
                            f"Cannot encrypt sensitive data for key {key}. Write operation blocked for security."
                        )

                    get_module_logger(__name__).error(
                        "DEVELOPMENT: Sensitive data encryption failed - this would block write in production"
                    )
                    raise SecurityError(
                        f"Failed to encrypt sensitive data for key {key}. Check encryption configuration."
                    )
            else:
                result = await self.client.set(
                    key, serialized_value, ex=expire, nx=True
                )

            return bool(result)
        except (SecurityError, StorageError):
            raise
        except Exception as e:
            get_module_logger(__name__).error(f"Redis set_nx error for key {key}: {e}")
            return False

    def _is_sensitive_key(self, key: str) -> bool:
        if any(key.startswith(prefix) for prefix in NON_SENSITIVE_KEY_PREFIXES):
            return False

        return any(key.startswith(prefix) for prefix in SENSITIVE_KEY_PREFIXES)

    def _get_encryption_level(self, key: str) -> str:
        if any(key.startswith(prefix) for prefix in CRITICAL_KEY_PREFIXES):
            return "critical"
        if any(key.startswith(prefix) for prefix in HIGH_SECURITY_KEY_PREFIXES):
            return "high"
        if any(key.startswith(prefix) for prefix in MEDIUM_SECURITY_KEY_PREFIXES):
            return "medium"
        return "low"

    async def delete(self, key: str) -> bool:
        if not self.client:
            return False
        try:
            result = await self.client.delete(key)
            return bool(result)
        except Exception as e:
            get_module_logger(__name__).error(f"Redis delete error for key {key}: {e}")
            return False

    async def absence_confirmed(self, key: str) -> bool:
        if self.client is None:
            return False
        try:
            remaining = await self.client.exists(key)
            return type(remaining) is int and remaining == 0
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Redis absence confirmation failed for %s: %s", key, exc
            )
            return False

    async def delete_confirmed(self, key: str) -> bool:
        if self.client is None:
            return False
        try:
            deleted = await self.client.delete(key)
            if type(deleted) is not int or deleted < 0:
                return False
            return await self.absence_confirmed(key)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Redis confirmed delete failed for %s: %s", key, exc
            )
            return False

    async def delete_matching_confirmed(self, key: str, expected: Any) -> bool:
        if expected is None:
            raise ValueError("Expected value must not be None")
        if self.client is None:
            return False
        try:
            async with self.client.pipeline(transaction=True) as pipe:
                await pipe.watch(key)
                if await pipe.get(key) is None:
                    return True
                current = await self.get(key)
                if current is None or not sync_values_equal(current, expected):
                    return False
                pipe.multi()
                pipe.delete(key)
                result = await pipe.execute()
                return (
                    isinstance(result, list)
                    and len(result) == 1
                    and type(result[0]) is int
                    and result[0] == 1
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional Redis deletion failed for %s: %s",
                key,
                type(exc).__name__,
            )
            return False

    async def replace_matching_confirmed(
        self,
        key: str,
        expected: dict[str, Any],
        value: dict[str, Any],
        *,
        expire: int | None = None,
    ) -> bool:
        if not isinstance(expected, dict) or not isinstance(value, dict):
            raise ValueError("Conditional replacement requires structured records")
        if expire is not None and (type(expire) is not int or expire <= 0):
            raise ValueError("Replacement TTL must be a positive integer")
        if self.client is None:
            return False
        try:
            raw = await self.client.get(key)
            if not isinstance(raw, (bytes, str)):
                return False
            sensitive = (
                get_config().security.ENCRYPT_REDIS_DATA and self._is_sensitive_key(key)
            )
            if sensitive:
                current = await self._decrypt_value(
                    key, raw if isinstance(raw, bytes) else raw.encode()
                )
            else:
                current = json.loads(raw, object_hook=bytes_object_hook)
            if not isinstance(current, dict) or not sync_values_equal(
                current, expected
            ):
                return False
            payload: Any = json.dumps(value, default=bytes_default)
            if sensitive:
                if len(payload) >= _crypto_offload_min_bytes():
                    payload = await asyncio.to_thread(CryptoUtils.encrypt_data, payload)
                else:
                    payload = CryptoUtils.encrypt_data(payload)
            return await self._replace_observed_payload(
                key, raw, payload, expire=expire
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional Redis replacement failed (%s)", type(exc).__name__
            )
            return False

    async def claim_confirmed(self, key: str, value: dict[str, Any]) -> bool:
        if not isinstance(value, dict):
            raise ValueError("Durable claims require a structured record")
        if self.client is None:
            return False
        try:
            async with self.client.pipeline(transaction=True) as pipe:
                await pipe.watch(key)
                if await pipe.get(key) is not None:
                    current = await self.get(key)
                    ttl = await pipe.pttl(key)
                    return (
                        current is not None
                        and sync_values_equal(current, value)
                        and type(ttl) is int
                        and ttl == -1
                    )
                serialized: Any = json.dumps(value, default=bytes_default)
                if get_config().security.ENCRYPT_REDIS_DATA and self._is_sensitive_key(
                    key
                ):
                    if len(serialized) >= _crypto_offload_min_bytes():
                        serialized = await asyncio.to_thread(
                            CryptoUtils.encrypt_data, serialized
                        )
                    else:
                        serialized = CryptoUtils.encrypt_data(serialized)
                pipe.multi()
                pipe.set(key, serialized)
                result = await pipe.execute()
                return (
                    isinstance(result, list) and len(result) == 1 and result[0] is True
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Redis claim failed for %s: %s", key, type(exc).__name__
            )
            return False

    async def delete_many(self, keys: list[str]) -> int:
        if not self.client or not keys:
            return 0
        await self._connect()
        removed = 0
        chunk_size = 512
        for start in range(0, len(keys), chunk_size):
            chunk = keys[start : start + chunk_size]
            try:
                removed += int(await self.client.delete(*chunk) or 0)
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Redis delete_many error for {len(chunk)} keys: {e}"
                )
        return removed

    async def delete_each(self, keys: list[str]) -> list[bool]:
        if not self.client or not keys:
            return [False] * len(keys)
        await self._connect()
        flags: list[bool] = []
        chunk_size = 512
        for start in range(0, len(keys), chunk_size):
            chunk = keys[start : start + chunk_size]
            try:
                pipe = self.client.pipeline(transaction=False)
                for key in chunk:
                    pipe.delete(key)
                replies = await pipe.execute()
                flags.extend(bool(int(r or 0)) for r in replies)
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Redis delete_each error for {len(chunk)} keys: {e}"
                )
                flags.extend([False] * len(chunk))
        return flags

    async def exists(self, key: str) -> bool:
        await self._connect()
        if not self.client:
            return False
        try:
            return bool(await self.client.exists(key))
        except Exception as e:
            get_module_logger(__name__).error(f"Redis exists error for key {key}: {e}")
            return False

    async def type_and_pttl_many(self, keys: list[str]) -> dict[str, tuple[str, int]]:
        meta: dict[str, tuple[str, int]] = {}
        if not keys:
            return meta
        await self._connect()
        if not self.client:
            return meta
        chunk_size = 256
        for start in range(0, len(keys), chunk_size):
            chunk = keys[start : start + chunk_size]
            try:
                pipe = self.client.pipeline(transaction=False)
                for key in chunk:
                    pipe.type(key)
                    pipe.pttl(key)
                replies = await pipe.execute()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis TYPE/PTTL pipeline failed for {len(chunk)} keys: {e}"
                )
                continue
            for i, key in enumerate(chunk):
                key_type = replies[2 * i]
                if isinstance(key_type, bytes):
                    key_type = key_type.decode("utf-8", "replace")
                try:
                    meta[key] = (str(key_type), int(replies[2 * i + 1]))
                except (TypeError, ValueError):
                    continue
        return meta

    async def incr(self, key: str, amount: int = 1) -> int | None:
        await self._connect()
        if not self.client:
            return None
        try:
            result = await self.client.incrby(key, amount)
            return int(result)
        except Exception as e:
            get_module_logger(__name__).error(f"Redis incr error for key {key}: {e}")
            return None

    async def expire(self, key: str, seconds: int) -> bool:
        await self._connect()
        if not self.client:
            return False
        try:
            result = await self.client.expire(key, seconds)
            return bool(result)
        except Exception as e:
            get_module_logger(__name__).error(f"Redis expire error for key {key}: {e}")
            return False

    async def zadd(self, key: str, member: str, score: float) -> int | None:
        await self._connect()
        if not self.client:
            return None
        try:
            return int(await self.client.zadd(key, {member: score}))
        except Exception as e:
            get_module_logger(__name__).debug(f"Redis zadd error for {key}: {e}")
            return None

    async def zrevrange(
        self,
        key: str,
        start: int,
        end: int,
        withscores: bool = False,
    ) -> list[Any]:
        await self._connect()
        if not self.client:
            return []
        try:
            raw = await self.client.zrevrange(key, start, end, withscores=withscores)
            if not raw:
                return []
            if withscores:
                scored = cast("list[tuple[Any, Any]]", raw)
                return [
                    (m.decode("utf-8") if isinstance(m, bytes) else m, s)
                    for m, s in scored
                ]
            else:
                return [m.decode("utf-8") if isinstance(m, bytes) else m for m in raw]
        except Exception as e:
            get_module_logger(__name__).debug(f"Redis zrevrange error for {key}: {e}")
            return []

    async def zrevrangebyscore(
        self,
        key: str,
        min_score: float,
        max_score: float,
        offset: int = 0,
        count: int | None = None,
        withscores: bool = False,
    ) -> list[Any]:
        await self._connect()
        if not self.client:
            return []
        try:
            kwargs: dict[str, Any] = {}
            if count is not None:
                kwargs["start"] = offset
                kwargs["num"] = count
            raw = await self.client.zrevrangebyscore(
                key, max_score, min_score, withscores=withscores, **kwargs
            )
            if not raw:
                return []
            if withscores:
                scored = cast("list[tuple[Any, Any]]", raw)
                return [
                    (m.decode("utf-8") if isinstance(m, bytes) else m, float(s))
                    for m, s in scored
                ]
            return [m.decode("utf-8") if isinstance(m, bytes) else m for m in raw]
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Redis zrevrangebyscore error for {key}: {e}"
            )
            return []

    async def zcard(self, key: str) -> int:
        await self._connect()
        if not self.client:
            return 0
        try:
            return int(await self.client.zcard(key) or 0)
        except Exception as e:
            get_module_logger(__name__).debug(f"Redis zcard error for {key}: {e}")
            return 0

    async def zrem(self, key: str, member: str) -> int | None:
        await self._connect()
        if not self.client:
            return None
        try:
            return int(await self.client.zrem(key, member))
        except Exception as e:
            get_module_logger(__name__).debug(f"Redis zrem error for {key}: {e}")
            return None

    async def zcount(self, key: str, min_score: float, max_score: float) -> int:
        await self._connect()
        if not self.client:
            return 0
        try:
            return int(await self.client.zcount(key, min_score, max_score) or 0)
        except Exception as e:
            get_module_logger(__name__).debug(f"Redis zcount error for {key}: {e}")
            return 0

    async def zremrangebyscore(
        self, key: str, min_score: float, max_score: float
    ) -> int:
        await self._connect()
        if not self.client:
            return 0
        try:
            return int(
                await self.client.zremrangebyscore(key, min_score, max_score) or 0
            )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Redis zremrangebyscore error for {key}: {e}"
            )
            return 0

    async def zremrangebyrank(self, key: str, start: int, stop: int) -> int:
        await self._connect()
        if not self.client:
            return 0
        try:
            return int(await self.client.zremrangebyrank(key, start, stop) or 0)
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Redis zremrangebyrank error for {key}: {e}"
            )
            return 0

    async def keys(
        self,
        pattern: str = "*",
        *,
        scan_count: int = REDIS_SCAN_BATCH_SIZE,
        strict: bool = False,
    ) -> list[str]:
        if type(scan_count) is not int or not 1 <= scan_count <= 500:
            raise ValueError("scan_count must be an integer between 1 and 500")
        if not self.client:
            if strict:
                raise ConnectionError("Redis keys client unavailable")
            return []
        from .db_utils.scan_diagnostics import begin_scan, record_scan

        started, source = begin_scan()
        pages = completed = failed = cancelled = fallback = 0
        try:
            keys = []
            cursor = 0
            while True:
                pages += 1
                cursor, partial_keys = await self.client.scan(
                    cursor=cursor, match=pattern, count=scan_count
                )
                decoded_keys = []
                for key in partial_keys:
                    if isinstance(key, bytes):
                        decoded_keys.append(key.decode("utf-8"))
                    else:
                        decoded_keys.append(key)
                keys.extend(decoded_keys)
                if cursor == 0:
                    break
            completed = 1
            return keys
        except asyncio.CancelledError:
            cancelled = 1
            raise
        except Exception as e:
            failed = fallback = 1
            get_module_logger(__name__).error(
                f"Redis keys error for pattern {pattern}: {e}"
            )
            try:
                fallback_keys = await self.client.keys(pattern)
                decoded_fallback = []
                for key in fallback_keys:
                    if isinstance(key, bytes):
                        decoded_fallback.append(key.decode("utf-8"))
                    else:
                        decoded_fallback.append(key)
                return decoded_fallback
            except Exception as fallback_error:
                get_module_logger(__name__).error(
                    f"Redis keys fallback also failed: {fallback_error}"
                )
                if strict:
                    raise
                return []

        finally:
            record_scan(source, started, pages, completed, failed, cancelled, fallback)

    async def scan(
        self, cursor: int = 0, match: str = "*", count: int = 100
    ) -> tuple[int, list[str]]:
        count = max(count, _MIN_SCAN_COUNT)
        if not self.client:
            raise ConnectionError("Redis scan client unavailable")
        from .db_utils.scan_diagnostics import begin_scan, record_scan

        started, source = begin_scan()
        completed = failed = cancelled = 0
        try:
            new_cursor, partial_keys = await self.client.scan(
                cursor=cursor, match=match, count=count
            )
            decoded_keys = []
            for key in partial_keys:
                if isinstance(key, bytes):
                    decoded_keys.append(key.decode("utf-8"))
                else:
                    decoded_keys.append(key)
            completed = int(new_cursor == 0)
            return (new_cursor, decoded_keys)
        except asyncio.CancelledError:
            cancelled = 1
            raise
        except Exception as e:
            failed = 1
            get_module_logger(__name__).error(f"Redis scan error: {e}")
            raise

        finally:
            record_scan(source, started, 1, completed, failed, cancelled, 0)

    async def delete_pattern(self, pattern: str) -> int:
        if not self.client:
            return 0
        try:
            keys_to_delete = await self.keys(pattern)
            if not keys_to_delete:
                return 0

            deleted_count = 0
            for i in range(0, len(keys_to_delete), REDIS_DELETE_BATCH_SIZE):
                batch = keys_to_delete[i : i + REDIS_DELETE_BATCH_SIZE]
                deleted_count += await self.client.delete(*batch)

            get_module_logger(__name__).info(
                f"Deleted {deleted_count} keys matching pattern '{pattern}'"
            )
            return deleted_count
        except Exception as e:
            get_module_logger(__name__).error(
                f"Redis delete_pattern error for pattern {pattern}: {e}"
            )
            return 0

    async def restore_set_if_absent(
        self, key: str, members: list[Any], expire: int | None = None
    ) -> bool:
        if not members:
            return False
        if expire is not None and expire <= 0:
            raise ValueError("Set restore expiry must be positive")
        serialized = self._serialize_members(tuple(members))
        script = """
            if redis.call('EXISTS', KEYS[1]) ~= 0 then return 0 end
            for i = 2, #ARGV, 128 do
                redis.call('SADD', KEYS[1], unpack(ARGV, i, math.min(i + 127, #ARGV)))
            end
            if tonumber(ARGV[1]) > 0 then
                redis.call('EXPIRE', KEYS[1], ARGV[1])
            end
            return 1
        """
        result = await self.execute_lua(script, [key], [str(expire or 0), *serialized])
        if result not in (0, 1):
            raise StorageError("Redis rejected atomic set restore")
        return bool(result)

    async def sadd(self, key: str, *members: Any) -> int:
        if not self.client:
            return 0
        serialized_members = self._serialize_members(members)
        try:
            return await self.client.sadd(key, *serialized_members)  # type: ignore[misc, unused-ignore]
        except Exception as e:
            if "WRONGTYPE" in str(e) and any(
                key.startswith(p) for p in SET_TYPE_PREFIXES
            ):
                get_module_logger(__name__).warning(
                    f"Redis sadd WRONGTYPE on {key}: self-healing (DEL + retry)"
                )
                try:
                    await self.client.delete(key)
                    return await self.client.sadd(key, *serialized_members)  # type: ignore[misc, unused-ignore]
                except Exception as retry_exc:
                    get_module_logger(__name__).error(
                        f"Redis sadd retry after self-heal failed for {key}: {retry_exc}"
                    )
                    return 0
            get_module_logger(__name__).error(f"Redis sadd error for key {key}: {e}")
            return 0

    async def srem(self, key: str, *members: Any) -> int:
        if not self.client:
            return 0
        serialized_members = self._serialize_members(members)
        try:
            return await self.client.srem(key, *serialized_members)  # type: ignore[misc, unused-ignore]
        except Exception as e:
            if "WRONGTYPE" in str(e) and any(
                key.startswith(p) for p in SET_TYPE_PREFIXES
            ):
                get_module_logger(__name__).warning(
                    f"Redis srem WRONGTYPE on {key}: self-healing (DEL — set was wrong type)"
                )
                try:
                    await self.client.delete(key)
                    return 0
                except Exception as retry_exc:
                    get_module_logger(__name__).error(
                        f"Redis srem self-heal DEL failed for {key}: {retry_exc}"
                    )
                    return 0
            get_module_logger(__name__).error(f"Redis srem error for key {key}: {e}")
            return 0

    async def smembers(self, key: str, *, strict: bool = False) -> builtins.set:
        if not self.client:
            if strict:
                raise StorageError("Redis set read unavailable")
            return set()
        try:
            members = await self.client.smembers(key)  # type: ignore[misc, unused-ignore]
            result_set = set()
            for m in members:
                deserialized = self._deserialize_value(m)
                if isinstance(deserialized, (dict, list)):
                    result_set.add(json.dumps(deserialized))
                else:
                    result_set.add(deserialized)
            return result_set
        except Exception as e:
            if strict:
                raise
            if "WRONGTYPE" in str(e) and any(
                key.startswith(p) for p in SET_TYPE_PREFIXES
            ):
                get_module_logger(__name__).warning(
                    f"Redis smembers WRONGTYPE on {key}: self-healing (DEL — set was wrong type)"
                )
                try:
                    await self.client.delete(key)
                    return set()
                except Exception as retry_exc:
                    get_module_logger(__name__).error(
                        f"Redis smembers self-heal DEL failed for {key}: {retry_exc}"
                    )
                    return set()
            get_module_logger(__name__).error(
                f"Redis smembers error for key {key}: {e}"
            )
            return set()

    async def sismember(self, key: str, member: Any) -> bool:
        if not self.client:
            return False
        try:
            serialized_member = self._serialize_member(member)
            return bool(await self.client.sismember(key, serialized_member))  # type: ignore[misc, unused-ignore]
        except Exception as e:
            get_module_logger(__name__).error(
                f"Redis sismember error for key {key}: {e}"
            )
            return False

    async def pipeline_operations(self, operations: list[dict[str, Any]]) -> list[Any]:
        if not self.client:
            return []

        try:
            pipe = self.client.pipeline()
            for op in operations:
                method_name = op.get("method")
                args = op.get("args", [])
                kwargs = op.get("kwargs", {})

                if hasattr(pipe, method_name):
                    getattr(pipe, method_name)(*args, **kwargs)

            results = await pipe.execute()
            return results
        except Exception as e:
            get_module_logger(__name__).error(f"Redis pipeline error: {e}")
            return []

    async def execute_lua(self, script: str, keys: list[str], args: list[str]) -> Any:
        await self._connect()
        if not self.client:
            return None
        try:
            result = await self.client.eval(script, len(keys), *keys, *args)  # type: ignore[misc, unused-ignore]
            return result
        except Exception as e:
            get_module_logger(__name__).error(f"Redis Lua script error: {e}")
            return None

    async def _log_encryption_failure(
        self, key: str, failure_type: str, error_message: str
    ):
        await _log_encryption_failure_event(
            key=key,
            failure_type=failure_type,
            error_message=error_message,
            backend="redis",
            is_sensitive=self._is_sensitive_key(key),
        )


EPHEMERAL_TTL_THRESHOLD_SECONDS = 3600
_EPHEMERAL_KEY_PREFIXES: tuple[str, ...] = (
    "request_history:",
    "cert_installation_challenge:",
    "cert_installation_used:",
    "setup:zones_creating",
)
_EPHEMERAL_PRUNE_INTERVAL_SECONDS = 60

_SYNC_VALIDATION_COOLDOWN_SECONDS = 60

_SYNC_VALIDATION_UNSET: Any = object()


_BYTES_MIGRATION_MARKER = "db_sync:bytes_serializer_v2"

_BYTES_REPR_RE = re.compile(r"^b['\"]")


def _tree_has_real_bytes(value: Any) -> bool:
    if isinstance(value, bytes):
        return True
    if isinstance(value, dict):
        return any(_tree_has_real_bytes(v) for v in value.values())
    if isinstance(value, list):
        return any(_tree_has_real_bytes(v) for v in value)
    return False


def _tree_has_bytes_repr(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_BYTES_REPR_RE.match(value)) and value.endswith(("'", '"'))
    if isinstance(value, dict):
        return any(_tree_has_bytes_repr(v) for v in value.values())
    if isinstance(value, list):
        return any(_tree_has_bytes_repr(v) for v in value)
    return False


def _normalize_for_sync_compare(value: Any) -> str:
    from .db_utils.bytes_json import canonical_json

    return canonical_json(value)


EXPECTED_NON_STRING_PREFIXES: tuple[str, ...] = (
    "admin:active_last_5min",
    "audit:",
    "audit_index:",
    "rate_limit:",
    "metrics:hist:",
    "index:api_log",
    "cache_tags:",
    "zone:devices_index:",
    "zones:ipv6_unprotected:",
    "index:device_info",
    "index:device_session",
    "index:network_zone",
    "index:zone_assignment",
    "index:network_map_cache",
    "index:anomaly_alert",
    "traffic:dest:index:",
    "traffic:dest:",
    "request_history_z:",
    "index:session:active",
    "sse:events:",
    "roles:index",
    "role_members:",
    "guardian:unlock_pending",
    "user_policies:",
    "active_sessions",
    "admin_static_ips:index",
    "camera:index",
    "printing:jobs",
    "tls_fp:blocklist",
    "tls_fp:allowlist",
    "tls_fp:feed_entries:",
    "browser:sessions_by_user:",
    "browser:session_tokens:",
    "browser:remote:session_tokens:",
    "browser:remote:session_grants:",
    "browser:session_certs:",
    "browser:notification_index:",
    "device_fp_macs:",
    "connection_rule_by_scope_ip:",
)

_SESSION_BACKUP_EXCLUDED_PREFIXES: tuple[str, ...] = (
    "session:",
    "access_token:",
    "refresh_token:",
    "refresh_replay:",
)

_DATABASE_ARCHIVE_EXCLUDED_PREFIXES = (
    *_SESSION_BACKUP_EXCLUDED_PREFIXES,
    DatabaseKeys.DNS_SOURCE_DOMAINS_PREFIX,
    DatabaseKeys.DNS_SOURCE_ALLOW_PREFIX,
    DatabaseKeys.DNS_CATEGORY_DOMAINS_PREFIX,
)

_SYNC_EXCLUDED_STRING_PREFIXES: tuple[str, ...] = (
    *_SESSION_BACKUP_EXCLUDED_PREFIXES,
    "snapshot:",
    "admin:prewarm:debounce",
    "csrf_token:",
    "webauthn_challenge:",
    "direct_passkey_challenge:",
    "setup_verified_key:",
    "cert_issue_inflight:",
    "cache:",
    "cache_meta:",
)

_SYNC_RESTORE_EXCLUDED_SET_PREFIXES: tuple[str, ...] = (
    "cache_tags:",
    "admin:active_last_5min",
)

_RESURRECTED_EPHEMERA_MARKER = "db_sync:resurrected_ephemera_purged_v1"
_RESURRECTED_EPHEMERA_PREFIXES: tuple[str, ...] = (
    "csrf_token:",
    "access_token:",
    "refresh_replay:",
    "webauthn_challenge:",
    "direct_passkey_challenge:",
    "setup_verified_key:",
    "cert_issue_inflight:",
)


def _is_pin_state_key(key: str) -> bool:
    return key.startswith(("cert_pin:", "member_cert_pin:"))


def _is_sync_excluded(key: str) -> bool:
    return _is_non_string_keyspace(key) or any(
        key.startswith(p) for p in _SYNC_EXCLUDED_STRING_PREFIXES
    )


SET_TYPE_PREFIXES: tuple[str, ...] = (
    "admin:active_last_5min",
    "audit:",
    "cache_tags:",
    "zone:devices_index:",
    "zones:ipv6_unprotected:",
    "index:device_info",
    "index:device_session",
    "index:network_zone",
    "index:zone_assignment",
    "index:network_map_cache",
    "roles:index",
    "role_members:",
    "guardian:unlock_pending",
    "user_policies:",
    "active_sessions",
    "admin_static_ips:index",
    "camera:index",
    "printing:jobs",
    "tls_fp:blocklist",
    "tls_fp:allowlist",
    "tls_fp:feed_entries:",
    "browser:sessions_by_user:",
    "browser:session_tokens:",
    "browser:remote:session_tokens:",
    "browser:remote:session_grants:",
    "browser:session_certs:",
    "browser:notification_index:",
    "device_fp_macs:",
    "connection_rule_by_scope_ip:",
)

RAW_STRING_KEY_PREFIXES: tuple[str, ...] = (
    "browser:session_by_thumbprint:",
    "browser:token_ip:",
    "browser:dpop_nonce:",
)

PLAIN_STRING_KEY_PREFIXES: tuple[str, ...] = (
    "audit_chain:",
    "reconciler:zone_hash:",
    "alert_watch:seen:",
    "webauthn_rotation:",
    "zone_application_current:",
)


def _is_set_keyspace(key: str) -> bool:
    return any(key.startswith(p) for p in SET_TYPE_PREFIXES)


_UNREGISTERED_SET_WARNED: set[str] = set()


def _warn_unregistered_set_keyspace(key: str) -> None:
    family = key.rsplit(":", 1)[0] + ":" if ":" in key else key
    if family in _UNREGISTERED_SET_WARNED:
        return
    _UNREGISTERED_SET_WARNED.add(family)
    get_module_logger(__name__).warning(
        f"SADD on unregistered set keyspace '{family}' - add it to "
        "SET_TYPE_PREFIXES / EXPECTED_NON_STRING_PREFIXES in api/core/database.py"
    )


def _is_non_string_keyspace(key: str) -> bool:
    return any(key.startswith(p) for p in EXPECTED_NON_STRING_PREFIXES)


class _EphemeralCache:

    _MAX_ENTRIES = 10000

    def __init__(self) -> None:
        self._data: dict[str, tuple[Any, float]] = {}
        self._lock = threading.Lock()
        self._last_prune = time.time()

    def _maybe_prune(self) -> None:
        now = time.time()
        if now - self._last_prune < _EPHEMERAL_PRUNE_INTERVAL_SECONDS:
            return
        with self._lock:
            self._last_prune = now
            expired = [k for k, (_, exp) in self._data.items() if exp <= now]
            for k in expired:
                self._data.pop(k, None)

    def get(self, key: str) -> Any | None:
        self._maybe_prune()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            value, expires_at = entry
            if expires_at <= time.time():
                self._data.pop(key, None)
                return None
            return value

    def set(
        self,
        key: str,
        value: Any,
        expire: int | None = None,
        *,
        expire_at: float | None = None,
    ) -> bool:
        if expire_at is not None and (
            not math.isfinite(expire_at) or expire_at <= time.time()
        ):
            return False
        self._maybe_prune()
        ttl = (
            expire
            if (expire is not None and expire > 0)
            else EPHEMERAL_TTL_THRESHOLD_SECONDS
        )
        expires_at = expire_at if expire_at is not None else time.time() + ttl
        with self._lock:
            if key not in self._data and len(self._data) >= self._MAX_ENTRIES:
                soonest = min(self._data, key=lambda k: self._data[k][1])
                self._data.pop(soonest, None)
            self._data[key] = (value, expires_at)
        return True

    def delete(self, key: str) -> bool:
        with self._lock:
            return self._data.pop(key, None) is not None

    def transform_existing_record(
        self, key: str, transform: Callable[[dict[str, Any]], dict[str, Any]]
    ) -> bool | None:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            value, deadline = entry
            if deadline <= time.time():
                del self._data[key]
                return None
            if not isinstance(value, dict):
                return False
            replacement = transform(value)
            if sync_values_equal(value, replacement):
                return None
            self._data[key] = (replacement, deadline)
            return True

    def exists(self, key: str) -> bool:
        self._maybe_prune()
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return False
            if entry[1] <= time.time():
                self._data.pop(key, None)
                return False
            return True

    def keys(self, pattern: str) -> list[str]:
        now = time.time()
        with self._lock:
            return [
                key
                for key, (_, deadline) in self._data.items()
                if deadline > now and fnmatchcase(key, pattern)
            ]


def _publish_encrypted_backup(path: Path, payload: bytes) -> None:
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", prefix=f".{path.name}.", dir=path.parent, delete=False
        ) as staged:
            temporary_path = Path(staged.name)
            staged.write(payload)
            staged.flush()
            os.fsync(staged.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def _recent_encrypted_archive(directory: Path, interval_hours: int) -> bool:
    now = time.time()
    cutoff = now - interval_hours * 3600
    try:
        with os.scandir(directory) as entries:
            for entry in entries:
                if not re.fullmatch(
                    r"gadnet_backup_[0-9]{8}_[0-9]{6}\.json\.gz\.enc", entry.name
                ):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if (
                    stat.S_ISREG(info.st_mode)
                    and info.st_size > 0
                    and cutoff < info.st_mtime <= now
                ):
                    return True
    except FileNotFoundError:
        return False
    return False


def _archive_dns_source_for_refetch(key: str, value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    if key.startswith(DatabaseKeys.DNS_LIST_SOURCE_PREFIX):
        return {**value, "last_refresh": None, "last_attempt": None, "last_error": None}
    if key.startswith(DatabaseKeys.DNS_CATEGORY_SOURCE_PREFIX):
        return {**value, "last_refresh": None, "last_error": None}
    return value


class UnifiedDatabase:

    def __init__(self):
        self.redis_backend = RedisBackend()
        self._ephemeral_cache = _EphemeralCache()
        self._backup_archive_lock = asyncio.Lock()

        try:
            from ..infrastructure.persistence.encrypted_file_backend import (
                encrypted_file_backend,
            )

            self.file_backend = encrypted_file_backend
            get_module_logger(__name__).info(
                "[OK] SECURITY: Using encrypted file storage backend"
            )
        except ImportError as e:
            get_module_logger(__name__).critical(
                "[ERROR] SECURITY CRITICAL: Encrypted file backend not available"
            )
            get_module_logger(__name__).critical(f"Import error: {e}")
            get_module_logger(__name__).critical(
                "SECURITY POLICY: Refusing to use insecure plaintext storage"
            )
            get_module_logger(__name__).critical(
                "System will operate in Redis-only mode or fail safely"
            )
            self.file_backend = None
        except (PermissionError, OSError) as e:
            get_module_logger(__name__).critical(
                f"[ERROR] Encrypted file backend failed due to filesystem permissions: {e}"
            )
            get_module_logger(__name__).critical(
                "Fix: ensure /var/lib/gadnet/encrypted is owned by gadnet user, or add /bin/mkdir to doas.conf"
            )
            self.file_backend = None
        except Exception as e:
            get_module_logger(__name__).critical(
                f"[ERROR] Encrypted file backend failed unexpectedly: {e}"
            )
            get_module_logger(__name__).critical(
                "System will operate in Redis-only mode or fail safely"
            )
            self.file_backend = None

        self.use_redis = self.redis_backend.client is not None

        self.redis_circuit_breaker = {
            "failure_count": 0,
            "last_failure_time": None,
            "state": "closed",
            "failure_threshold": CIRCUIT_BREAKER_FAILURE_THRESHOLD,
            "reset_timeout": CIRCUIT_BREAKER_RESET_TIMEOUT,
            "consecutive_successes": 0,
            "half_open_success_threshold": CIRCUIT_BREAKER_HALF_OPEN_THRESHOLD,
        }

        self._operation_lock = None
        self._event_loop_locks: dict[int, asyncio.Lock] = {}
        self._locks_thread_lock = threading.Lock()
        self._sync_integrity_checks = {}
        self._last_redis_skip_reason: str | None = None

        if self.use_redis:
            get_module_logger(__name__).info(
                "Using Redis as primary storage with file backup and circuit breaker protection"
            )
        else:
            get_module_logger(__name__).info("Using file-based storage only")

    def _get_operation_lock(self) -> asyncio.Lock:
        try:
            current_loop = asyncio.get_running_loop()
            loop_id = id(current_loop)

            with self._locks_thread_lock:
                if loop_id in self._event_loop_locks:
                    if not current_loop.is_closed():
                        return self._event_loop_locks[loop_id]
                    del self._event_loop_locks[loop_id]
                    get_module_logger(__name__).debug(
                        f"Removed stale lock for closed loop {loop_id}"
                    )

                new_lock = asyncio.Lock()
                self._event_loop_locks[loop_id] = new_lock
                get_module_logger(__name__).debug(
                    f"Created new operation lock for loop {loop_id}"
                )
                return new_lock

        except RuntimeError:
            return asyncio.Lock()
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Lock creation error: {e}, creating isolated lock"
            )
            return asyncio.Lock()

    def _get_sync_validation_throttle(self):
        throttle = getattr(self, "_sync_validation_throttle", None)
        if throttle is None:
            from .db_utils.persist_throttle import PersistThrottle

            throttle = PersistThrottle()
            self._sync_validation_throttle = throttle
        return throttle

    def _is_ephemeral(self, key: str, expire: int | None = None) -> bool:
        if expire is not None and 0 < expire <= EPHEMERAL_TTL_THRESHOLD_SECONDS:
            return True
        return key.startswith(_EPHEMERAL_KEY_PREFIXES)

    async def _should_attempt_redis(self) -> bool:
        from .config import IS_DEVELOPMENT, IS_WINDOWS

        if IS_WINDOWS or IS_DEVELOPMENT:
            self._last_redis_skip_reason = (
                "windows_dev_mode" if IS_WINDOWS else "development_mode"
            )
            get_module_logger(__name__).debug(
                "redis-skip: %s=True (dev mode bypass)",
                "IS_WINDOWS" if IS_WINDOWS else "IS_DEVELOPMENT",
            )
            return False

        self._get_operation_lock()

        if not self.redis_backend._initialized:
            try:
                await self.redis_backend._connect()
                if self.redis_backend.client is not None and not self.use_redis:
                    self.use_redis = True
                    get_module_logger(__name__).info(
                        "Redis connection established - switching to Redis primary storage"
                    )
            except Exception as e:
                get_module_logger(__name__).warning(f"Failed to connect to Redis: {e}")
                self.use_redis = False
                self._last_redis_skip_reason = (
                    f"not_initialized_reconnect_failed: {type(e).__name__}"
                )

        if self.redis_backend.client is not None and not self.use_redis:
            if await self._probe_client_ping():
                self.use_redis = True
                get_module_logger(__name__).info(
                    "Redis client is healthy — recovering use_redis flag (was False)"
                )

        if not self.use_redis or self.redis_backend.client is None:
            client_state = "set" if self.redis_backend.client is not None else "None"
            if (
                self._last_redis_skip_reason is None
                or not self._last_redis_skip_reason.startswith(
                    "not_initialized_reconnect_failed"
                )
            ):
                self._last_redis_skip_reason = (
                    f"use_redis_false (client={client_state})"
                )
            get_module_logger(__name__).debug(
                "redis-skip: use_redis=%s client=%s (initialization failed or disabled)",
                self.use_redis,
                client_state,
            )
            return False

        return await self._redis_allowed_by_breaker()

    async def _redis_allowed_by_breaker(self) -> bool:
        if self.redis_circuit_breaker["state"] == "closed":
            return True

        async with self._get_operation_lock():
            breaker = self.redis_circuit_breaker
            current_time = time.time()

            if breaker["state"] == "closed":
                return True
            if breaker["state"] == "open":
                if (
                    breaker["last_failure_time"]
                    and current_time - breaker["last_failure_time"]
                    >= breaker["reset_timeout"]
                ):
                    breaker["state"] = "half-open"
                    breaker["consecutive_successes"] = 0
                    get_module_logger(__name__).info(
                        "Redis circuit breaker transitioning to half-open state"
                    )
                    return True
                last_failure = breaker.get("last_failure_time") or current_time
                reset_in = max(
                    0.0, breaker["reset_timeout"] - (current_time - last_failure)
                )
                failure_count = breaker.get("failure_count")
            else:
                if breaker["state"] == "half-open":
                    return True
                reset_in = 0.0
                failure_count = 0

        if await self._probe_client_ping():
            async with self._get_operation_lock():
                breaker = self.redis_circuit_breaker
                if breaker["state"] in ("closed", "half-open"):
                    return True
                if breaker["state"] == "open":
                    breaker["state"] = "half-open"
                    breaker["consecutive_successes"] = 0
                    get_module_logger(__name__).info(
                        "Redis circuit breaker force-recovered to half-open "
                        "(client.ping() succeeded despite open breaker; "
                        "failure_count=%s)",
                        failure_count,
                    )
                    return True

        self._last_redis_skip_reason = (
            f"circuit_breaker_open (failures={failure_count}, reset_in={reset_in:.0f}s)"
        )
        get_module_logger(__name__).debug(
            "redis-skip: %s", self._last_redis_skip_reason
        )
        return False

    async def _probe_client_ping(self) -> bool:
        client = self.redis_backend.client
        if client is None:
            return False
        try:
            await client.ping()
            return True
        except Exception as e:
            get_module_logger(__name__).debug(f"redis-probe: client.ping() failed: {e}")
            return False

    async def _record_redis_success(self):
        breaker = self.redis_circuit_breaker
        if (
            breaker["state"] == "closed"
            and breaker["failure_count"] == 0
            and breaker["last_failure_time"] is None
        ):
            return

        async with self._get_operation_lock():
            breaker = self.redis_circuit_breaker
            breaker["failure_count"] = 0
            breaker["last_failure_time"] = None

            if breaker["state"] == "half-open":
                breaker["consecutive_successes"] += 1
                if (
                    breaker["consecutive_successes"]
                    >= breaker["half_open_success_threshold"]
                ):
                    breaker["state"] = "closed"
                    get_module_logger(__name__).info(
                        "Redis circuit breaker closed - Redis back online"
                    )
            elif breaker["state"] == "closed":
                pass

    async def _record_redis_failure(self):
        async with self._get_operation_lock():
            breaker = self.redis_circuit_breaker
            breaker["failure_count"] += 1
            breaker["last_failure_time"] = time.time()

            if breaker["failure_count"] >= breaker["failure_threshold"]:
                if breaker["state"] != "open":
                    breaker["state"] = "open"
                    get_module_logger(__name__).error(
                        f"Redis circuit breaker opened - {breaker['failure_count']} consecutive failures"
                    )
            elif breaker["state"] == "half-open":
                breaker["state"] = "open"
                get_module_logger(__name__).warning(
                    "Redis circuit breaker returned to open state due to failure during half-open"
                )

    async def _try_redis_operation(
        self, operation_name: str, redis_coro_or_factory, log_key: str | None = None
    ) -> tuple[bool, Any]:
        self._get_operation_lock()

        if not await self._should_attempt_redis():
            return (False, None)

        try:
            if callable(redis_coro_or_factory) and not hasattr(
                redis_coro_or_factory, "__await__"
            ):
                redis_coro = redis_coro_or_factory()
            else:
                redis_coro = redis_coro_or_factory

            result = await redis_coro
            await self._record_redis_success()
            return (True, result)
        except Exception as e:
            log_context = f" for key {log_key}" if log_key else ""
            get_module_logger(__name__).warning(
                f"Redis {operation_name} operation failed{log_context}: {e}"
            )
            await self._record_redis_failure()
            return (False, None)

    async def get(self, key: str) -> Any | None:
        self._get_operation_lock()

        if await self._should_attempt_redis():
            try:
                value = await self.redis_backend.get(key)
                if value is not None:
                    await self._record_redis_success()
                    return value
                await self._record_redis_success()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis get operation failed for key {key}: {e}"
                )
                await self._record_redis_failure()

        if key.startswith("session:"):
            return None

        cached = self._ephemeral_cache.get(key)
        if cached is not None:
            return cached

        if self._is_ephemeral(key):
            return None

        if self.file_backend is not None:
            return await self.file_backend.get(key)

        get_module_logger(__name__).warning(
            f"No storage backend available for key: {key}"
        )
        return None

    async def mget(self, keys: list[str]) -> list[Any | None]:
        if not keys:
            return []

        self._get_operation_lock()

        results: list[Any | None] = [None] * len(keys)

        if await self._should_attempt_redis():
            try:
                redis_values = await self.redis_backend.mget(keys)
                if redis_values:
                    for i, value in enumerate(redis_values):
                        if value is not None:
                            results[i] = value
                    await self._record_redis_success()
                    if all(v is not None for v in results):
                        return results
            except AttributeError:
                get_module_logger(__name__).debug("Redis backend doesn't support mget")
            except Exception as e:
                get_module_logger(__name__).warning(f"Redis mget operation failed: {e}")
                await self._record_redis_failure()

        await self._fill_batch_fallbacks(keys, results)
        return results

    async def _fill_batch_fallbacks(
        self, keys: list[str], results: list[Any | None]
    ) -> None:
        for i, key in enumerate(keys):
            if results[i] is not None or key.startswith("session:"):
                continue
            cached = self._ephemeral_cache.get(key)
            if cached is not None:
                results[i] = cached
                continue
            if self._is_ephemeral(key):
                continue
            if self.file_backend is not None:
                results[i] = await self.file_backend.get(key)

    async def set(
        self,
        key: str,
        value: Any,
        expire: int | None = None,
        *,
        durable: bool = True,
        expire_at: float | None = None,
    ) -> bool:
        if expire_at is not None:
            if (
                isinstance(expire_at, bool)
                or not math.isfinite(expire_at)
                or expire_at <= time.time()
            ):
                return False
            if expire is not None:
                raise ValueError("Specify relative expiry or absolute expiry, not both")
            expire = max(1, math.ceil(expire_at - time.time()))
        expiry_options = {"expire_at": expire_at} if expire_at is not None else {}
        self._get_operation_lock()

        is_ephemeral = self._is_ephemeral(key, expire)
        results = []
        redis_attempted = False
        redis_ok = False

        if await self._should_attempt_redis():
            redis_attempted = True
            try:
                redis_result = await self.redis_backend.set(
                    key, value, expire, **expiry_options
                )
                results.append(redis_result)
                redis_ok = bool(redis_result)
                if redis_result:
                    await self._record_redis_success()
                else:
                    get_module_logger(__name__).warning(
                        f"Redis set operation returned False for key {key}"
                    )
                    await self._record_redis_failure()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis set operation failed for key {key}: {e}"
                )
                await self._record_redis_failure()

        if is_ephemeral or not durable:
            results.append(
                self._ephemeral_cache.set(key, value, expire, **expiry_options)
            )
        elif self.file_backend is not None:
            file_result = await self.file_backend.set(
                key, value, expire, **expiry_options
            )
            results.append(file_result)

        if (
            results
            and not is_ephemeral
            and durable
            and not key.startswith(_SESSION_BACKUP_EXCLUDED_PREFIXES)
            and self._get_sync_validation_throttle().should_persist(
                key, _SYNC_VALIDATION_COOLDOWN_SECONDS
            )
        ):
            spawn_bg(
                self._validate_sync_integrity(key, value),
                name="sync_integrity_validation",
                registry=_BACKGROUND_TASKS,
                module_name=__name__,
            )

        get_module_logger(__name__).debug(
            "db.set path key=%s expire=%s ephemeral=%s redis_attempted=%s redis_ok=%s",
            key,
            expire,
            is_ephemeral,
            redis_attempted,
            redis_ok,
        )

        return any(results) and (expire_at is None or expire_at > time.time())

    async def _durable_backends_ready(self, key: str) -> bool:
        self._get_operation_lock()
        if self._is_ephemeral(key):
            raise ValueError("Confirmed durable operations reject ephemeral keys")
        return self.file_backend is not None and await self._should_attempt_redis()

    async def read_durable_records(
        self, key: str
    ) -> tuple[dict[str, Any], dict[str, Any]] | None:
        if not await self._durable_backends_ready(key):
            return None
        try:
            live = await self.redis_backend.get(key)
            saved = await self.file_backend.get(key)
            if not isinstance(live, dict) or not isinstance(saved, dict):
                return None
            return dict(live), dict(saved)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Durable record read failed: %s", type(exc).__name__
            )
            return None

    async def confirm_durable_value(self, key: str, value: Any) -> bool:
        if not await self._durable_backends_ready(key):
            return False
        try:
            if value is None:
                return (
                    await self.redis_backend.absence_confirmed(key) is True
                    and await self.file_backend.absence_confirmed(key) is True
                )
            return sync_values_equal(
                await self.redis_backend.get(key), value
            ) and sync_values_equal(await self.file_backend.get(key), value)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Durable confirmation failed for %s: %s", key, exc
            )
            return False

    async def confirm_durable_keyset(
        self, pattern: str, keys: list[str], *, exclude_prefixes: tuple[str, ...] = ()
    ) -> bool:
        if not await self._durable_backends_ready(pattern):
            return False
        expected = set(keys)
        try:
            redis_keys: set[str] = set()
            cursor = 0
            visited: set[int] = set()
            while True:
                if cursor in visited:
                    return False
                visited.add(cursor)
                cursor, page = await self.redis_backend.scan(cursor, pattern, 100)
                redis_keys.update(k for k in page if not k.startswith(exclude_prefixes))
                if cursor == 0:
                    break
            file_keys = {
                k
                for k in await self.file_backend.keys(pattern, strict=True)
                if not k.startswith(exclude_prefixes)
            }
            return redis_keys == file_keys == expected
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Durable keyset confirmation failed for %s: %s", pattern, exc
            )
            return False

    async def confirm_durable_candidates(self, key: str, candidates: list[Any]) -> bool:
        if not candidates or len(candidates) > 4:
            raise ValueError("Expected one to four durable transition candidates")
        if not await self._durable_backends_ready(key):
            return False
        try:
            for backend in (self.redis_backend, self.file_backend):
                value = await backend.get(key)
                if value is None:
                    if not any(item is None for item in candidates):
                        return False
                    if await backend.absence_confirmed(key) is not True:
                        return False
                elif not any(
                    item is not None and sync_values_equal(value, item)
                    for item in candidates
                ):
                    return False
            return True
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Durable candidate confirmation failed for %s: %s", key, exc
            )
            return False

    async def set_durable(
        self, key: str, value: Any, expire: int | None = None
    ) -> bool:
        if value is None:
            raise ValueError("None cannot be distinguished from an absent value")
        if expire is not None and (type(expire) is not int or expire <= 0):
            raise ValueError("Durable TTL must be a positive integer")
        if not await self._durable_backends_ready(key):
            return False
        try:
            options = {"expire": expire} if expire is not None else {}
            file_options = (
                {"expire_at": time.time() + expire} if expire is not None else {}
            )
            if await self.redis_backend.set(key, value, **options) is not True:
                await self._record_redis_failure()
                return False
            await self._record_redis_success()
            if await self.file_backend.set(key, value, **file_options) is not True:
                return False
            return await self.confirm_durable_value(key, value)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Confirmed durable write failed for %s: %s", key, exc
            )
            return False

    async def replace_matching_durable(
        self, key: str, expected: dict[str, Any], value: dict[str, Any]
    ) -> bool:
        if not isinstance(expected, dict) or not isinstance(value, dict):
            raise ValueError("Conditional replacement requires structured records")
        if not await self._durable_backends_ready(key):
            return False
        try:
            if await self.confirm_durable_value(key, expected) is not True:
                return False
            if (
                await self.redis_backend.replace_matching_confirmed(
                    key, expected, value
                )
                is not True
            ):
                return False
            await self._record_redis_success()
            if (
                await self.file_backend.replace_matching_confirmed(key, expected, value)
                is not True
            ):
                return False
            return await self.confirm_durable_value(key, value)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional durable replacement failed (%s)", type(exc).__name__
            )
            return False

    async def delete_durable(self, key: str) -> bool:
        if not await self._durable_backends_ready(key):
            return False
        try:
            if await self.redis_backend.delete_confirmed(key) is not True:
                await self._record_redis_failure()
                return False
            await self._record_redis_success()
            self._ephemeral_cache.delete(key)
            return await self.file_backend.delete_confirmed(key) is True
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Confirmed durable deletion failed for %s: %s", key, exc
            )
            return False

    async def delete_matching_durable(self, key: str, expected: Any) -> bool:
        if expected is None:
            raise ValueError("Expected value must not be None")
        if not await self._durable_backends_ready(key):
            return False
        try:
            if (
                await self.redis_backend.delete_matching_confirmed(key, expected)
                is not True
            ):
                return False
            await self._record_redis_success()
            self._ephemeral_cache.delete(key)
            return (
                await self.file_backend.delete_matching_confirmed(key, expected) is True
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional durable deletion failed for %s: %s",
                key,
                type(exc).__name__,
            )
            return False

    async def claim_durable(self, key: str, value: dict[str, Any]) -> bool:
        if not isinstance(value, dict):
            raise ValueError("Durable claims require a structured record")
        if not await self._durable_backends_ready(key):
            return False
        try:
            if await self.redis_backend.claim_confirmed(key, value) is not True:
                return False
            await self._record_redis_success()
            self._ephemeral_cache.delete(key)
            if await self.file_backend.claim_confirmed(key, value) is not True:
                return False
            return await self.confirm_durable_value(key, value)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Durable claim failed for %s: %s", key, type(exc).__name__
            )
            return False

    async def update_fields_atomic(
        self,
        key: str,
        updates: dict[str, Any],
        default_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        from .exceptions import StorageError

        max_retries = 3
        for attempt in range(max_retries):
            try:
                async with self._get_operation_lock():
                    current_data = await self.get(key)
                    if current_data is None:
                        current_data = dict(default_data) if default_data else {}

                    current_data.update(updates)

                    success = await self.set(key, current_data)
                    if not success:
                        raise StorageError(
                            f"Failed to write updated data for key: {key}"
                        )

                    return current_data

            except StorageError:
                raise
            except Exception as e:
                if attempt == max_retries - 1:
                    raise StorageError(
                        f"Atomic update failed after {max_retries} attempts: {e}"
                    )
                await asyncio.sleep(0.1 * (attempt + 1))

        raise StorageError(f"Atomic update failed for key: {key}")

    async def set_nx(self, key: str, value: Any, expire: int | None = None) -> bool:
        self._get_operation_lock()

        is_ephemeral = self._is_ephemeral(key, expire)

        if await self._should_attempt_redis():
            try:
                result = await self.redis_backend.set_nx(key, value, expire)
                if result:
                    await self._record_redis_success()
                    if self.file_backend is not None and not is_ephemeral:
                        await self.file_backend.set(key, value, expire)
                return result
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis set_nx operation failed for key {key}: {e}"
                )
                await self._record_redis_failure()

        if self.file_backend is not None and not is_ephemeral:
            if not await self.file_backend.exists(key):
                return await self.file_backend.set(key, value, expire)

        return False

    async def create_user_atomic(
        self, user_uuid: str, username: str, email: str, user_data: dict[str, Any]
    ) -> tuple[bool, str | None]:
        username_key = DatabaseKeys.username_index_key(username)
        email_key = DatabaseKeys.email_index_key(email)
        user_key = DatabaseKeys.user_key_by_uuid(user_uuid)

        try:
            username_created = await self.set_nx(username_key, user_uuid)
            if not username_created:
                return False, "Username already exists"

            email_created = await self.set_nx(email_key, user_uuid)
            if not email_created:
                await self.delete(username_key)
                return False, "Email already exists"

            user_created = await self.set_nx(user_key, user_data)
            if not user_created:
                await self.delete(username_key)
                await self.delete(email_key)
                return False, "User UUID collision - please retry"

            get_module_logger(__name__).info(
                f"User created atomically: uuid={user_uuid}, username={username}"
            )
            return True, None

        except Exception as e:
            get_module_logger(__name__).error(f"Atomic user creation failed: {e}")
            try:
                await self.delete(username_key)
                await self.delete(email_key)
                await self.delete(user_key)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
            return False, f"User creation failed: {e!s}"

    async def delete_user_with_indexes(self, user_uuid: str) -> bool:
        user_key = DatabaseKeys.user_key_by_uuid(user_uuid)

        try:
            user_data = await self.get(user_key)
            if not user_data:
                return False

            username = user_data.get("username")
            email = user_data.get("email")

            if username:
                await self.delete(DatabaseKeys.username_index_key(username))
            if email:
                await self.delete(DatabaseKeys.email_index_key(email))

            await self.delete(user_key)
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to delete user {user_uuid}: {e}")
            return False

    async def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        try:
            username_key = DatabaseKeys.username_index_key(username)
            user_uuid = await self.get(username_key)
            if not user_uuid:
                return None

            user_key = DatabaseKeys.user_key_by_uuid(user_uuid)
            return await self.get(user_key)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to lookup user by username {username}: {e}"
            )
            return None

    async def get_user_safe(self, identifier: str) -> dict[str, Any] | None:
        import re

        try:
            if not identifier:
                return None

            uuid_pattern = (
                r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
            )

            if re.match(uuid_pattern, identifier.lower()):
                user_key = DatabaseKeys.user_key_by_uuid(identifier)
                user_data = await self.get(user_key)
                if user_data:
                    get_module_logger(__name__).debug(
                        f"User found by UUID: {identifier}"
                    )
                    return user_data
                get_module_logger(__name__).debug(
                    f"UUID lookup failed, trying as username: {identifier}"
                )

            user_data = await self.get_user_by_username(identifier)
            if user_data:
                get_module_logger(__name__).debug(
                    f"User found via username index: {identifier}"
                )
                return user_data

            legacy_key = f"users:{identifier}"
            user_data = await self.get(legacy_key)
            if user_data:
                get_module_logger(__name__).info(
                    f"User found via LEGACY key (migration pending): {identifier}"
                )
                return user_data

            get_module_logger(__name__).debug(
                f"User not found by any method: {identifier}"
            )
            return None

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to safely lookup user {identifier}: {e}"
            )
            return None

    async def _pin_sync_values_agree(self, key: str) -> bool:
        try:
            records = await self.read_durable_records(key)
            if records is None:
                return await self.confirm_durable_value(key, None) is True
            return sync_values_equal(records[0], records[1])
        except Exception as exc:
            get_module_logger(__name__).warning(
                "PIN replica check unavailable (%s)", type(exc).__name__
            )
            return False

    async def _validate_sync_integrity(
        self, key: str, expected_value: Any = _SYNC_VALIDATION_UNSET
    ) -> bool:
        if key.startswith(_SESSION_BACKUP_EXCLUDED_PREFIXES):
            return True
        if _is_pin_state_key(key):
            confirmed = await self._pin_sync_values_agree(key)
            if not confirmed:
                get_module_logger(__name__).warning(
                    "PIN state could not be confirmed for %s; no automatic repair", key
                )
            return confirmed
        try:
            redis_value = None
            file_value = None

            if self.file_backend is not None:
                try:
                    file_value = await self.file_backend.get(key)
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )

            if (
                expected_value is not _SYNC_VALIDATION_UNSET
                and file_value is not None
                and _normalize_for_sync_compare(file_value)
                == _normalize_for_sync_compare(expected_value)
            ):
                return True

            if await self._should_attempt_redis():
                try:
                    redis_value = await self.redis_backend.get(key)
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )

            if redis_value is not None and file_value is not None:
                _normalize = _normalize_for_sync_compare

                if _normalize(redis_value) != _normalize(file_value):
                    get_module_logger(__name__).warning(
                        f"Data conflict detected for key {key}"
                    )

                    if await self._should_attempt_redis():
                        get_module_logger(__name__).info(
                            f"Resolving conflict for key {key}: Redis -> File"
                        )
                        if self.file_backend is not None:
                            await self.file_backend.set(key, redis_value)
                    else:
                        get_module_logger(__name__).info(
                            f"Resolving conflict for key {key}: File -> Redis"
                        )
                        await self.redis_backend.set(key, file_value)

                    return True

            else:
                await self._restore_missing_sync_copy(key, redis_value, file_value)

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Sync integrity validation failed for key {key}: {e}"
            )
            return False

    async def _restore_missing_sync_copy(
        self, key: str, redis_value: Any, file_value: Any
    ) -> None:
        if redis_value is not None and file_value is None:
            mirror, expire = self._file_mirror_plan(
                (await self._redis_key_meta([key])).get(key)
            )
            if mirror and self.file_backend is not None:
                get_module_logger(__name__).debug(
                    f"Syncing missing file data for key {key}"
                )
                await self._file_set(key, redis_value, expire)
        elif (
            file_value is not None
            and redis_value is None
            and not _is_non_string_keyspace(key)
            and await self._should_attempt_redis()
        ):
            meta = (await self._redis_key_meta([key])).get(key)
            remaining = await self._file_ttl_seconds(key)
            if (meta is None or meta[0] == "none") and (
                remaining is None or remaining < 0 or remaining >= 1
            ):
                get_module_logger(__name__).debug(
                    f"Syncing missing Redis data for key {key}"
                )
                await self.redis_backend.set(
                    key,
                    file_value,
                    (
                        -(-int(remaining * 1000) // 1000)
                        if remaining is not None and remaining >= 1
                        else None
                    ),
                )

    async def delete(self, key: str) -> bool:
        self._get_operation_lock()

        is_ephemeral = self._is_ephemeral(key)
        results = []

        if await self._should_attempt_redis():
            try:
                redis_result = await self.redis_backend.delete(key)
                results.append(redis_result)
                await self._record_redis_success()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis delete operation failed for key {key}: {e}"
                )
                await self._record_redis_failure()

        results.append(self._ephemeral_cache.delete(key))

        if not is_ephemeral and self.file_backend is not None:
            file_result = await self.file_backend.delete(key)
            results.append(file_result)

        return any(results)

    async def delete_confirmed(self, key: str, *, file_first: bool = False) -> bool:
        self._ephemeral_cache.delete(key)
        if file_first and not await self._delete_file_copy_confirmed(key):
            return False
        redis_attempted, redis_deleted = await self._try_redis_operation(
            "delete_confirmed", lambda: self.redis_backend.delete_confirmed(key)
        )
        file_deleted = file_first or await self._delete_file_copy_confirmed(key)
        return redis_attempted and redis_deleted is True and file_deleted

    async def _delete_file_copy_confirmed(self, key: str) -> bool:
        if self.file_backend is not None and not self._is_ephemeral(key):
            try:
                return await self.file_backend.delete_confirmed(key) is True
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "File deletion could not be confirmed (%s)", type(exc).__name__
                )
                return False
        return True

    async def delete_many(self, keys: list[str]) -> list[bool]:
        if not keys:
            return []

        self._get_operation_lock()
        deleted_in_redis: set[str] = set()

        if await self._should_attempt_redis():
            try:
                flags = await self.redis_backend.delete_each(keys)
                deleted_in_redis.update(k for k, hit in zip(keys, flags) if hit)
                await self._record_redis_success()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis delete_many failed for {len(keys)} keys: {e}"
                )
                await self._record_redis_failure()

        results: list[bool] = []
        for key in keys:
            hit = key in deleted_in_redis
            hit = self._ephemeral_cache.delete(key) or hit
            if not self._is_ephemeral(key) and self.file_backend is not None:
                hit = await self.file_backend.delete(key) or hit
            results.append(hit)
        return results

    async def exists(self, key: str, *, include_fallback_on_miss: bool = False) -> bool:
        redis_success, redis_exists = await self._try_redis_operation(
            "exists", lambda: self.redis_backend.exists(key), log_key=key
        )
        if redis_success and (redis_exists or not include_fallback_on_miss):
            return bool(redis_exists)

        if self._ephemeral_cache.exists(key):
            return True

        if self._is_ephemeral(key):
            return False

        if self.file_backend is not None:
            return await self.file_backend.exists(key)

        return False

    async def incr(self, key: str, amount: int = 1) -> int | None:
        redis_success, result = await self._try_redis_operation(
            "incr", lambda: self.redis_backend.incr(key, amount), log_key=key
        )
        if redis_success and result is not None:
            return result

        get_module_logger(__name__).warning(
            f"Atomic incr not available for key {key} - Redis required"
        )
        return None

    async def zadd(self, key: str, member: str, score: float) -> int | None:
        return await self.redis_backend.zadd(key, member, score)

    async def zrevrange(
        self,
        key: str,
        start: int,
        end: int,
        withscores: bool = False,
    ) -> list[Any]:
        return await self.redis_backend.zrevrange(
            key, start, end, withscores=withscores
        )

    async def zrevrangebyscore(
        self,
        key: str,
        min_score: float,
        max_score: float,
        offset: int = 0,
        count: int | None = None,
        withscores: bool = False,
    ) -> list[Any]:
        return await self.redis_backend.zrevrangebyscore(
            key,
            min_score,
            max_score,
            offset=offset,
            count=count,
            withscores=withscores,
        )

    async def zcard(self, key: str) -> int:
        return await self.redis_backend.zcard(key)

    async def zrem(self, key: str, member: str) -> int | None:
        return await self.redis_backend.zrem(key, member)

    async def zcount(self, key: str, min_score: float, max_score: float) -> int:
        return await self.redis_backend.zcount(key, min_score, max_score)

    async def zremrangebyscore(
        self, key: str, min_score: float, max_score: float
    ) -> int:
        return await self.redis_backend.zremrangebyscore(key, min_score, max_score)

    async def zremrangebyrank(self, key: str, start: int, stop: int) -> int:
        return await self.redis_backend.zremrangebyrank(key, start, stop)

    async def expire(self, key: str, seconds: int) -> bool:
        redis_success, result = await self._try_redis_operation(
            "expire", lambda: self.redis_backend.expire(key, seconds), log_key=key
        )
        if redis_success:
            return bool(result)

        return False

    def get_circuit_breaker_status(self) -> dict[str, Any]:
        breaker = self.redis_circuit_breaker
        return {
            "state": breaker["state"],
            "failure_count": breaker["failure_count"],
            "last_failure_time": breaker["last_failure_time"],
            "consecutive_successes": breaker["consecutive_successes"],
            "redis_available": self.use_redis and breaker["state"] != "open",
            "using_file_fallback": breaker["state"] == "open",
        }

    def _validate_keys_access(
        self, pattern: str, user_context: dict[str, Any] | None
    ) -> dict[str, Any]:
        if user_context is None:
            get_module_logger(__name__).debug(
                f"System key enumeration with pattern: {pattern}"
            )
            return SYSTEM_USER_CONTEXT

        user_roles = user_context.get("roles", [])
        username = user_context.get("username", "unknown")

        if "admin" not in user_roles:
            get_module_logger(__name__).warning(
                f"Non-admin user {username} attempted key enumeration - BLOCKED"
            )
            raise PermissionError("Admin role required for key enumeration")

        if username != "system":
            get_module_logger(__name__).info(
                f"User key enumeration by {username} with pattern: {pattern}"
            )

        if not user_context.get("is_super_admin", False):
            pattern_lower = pattern.lower()
            for dangerous in DANGEROUS_KEY_PATTERNS:
                if dangerous in pattern_lower:
                    get_module_logger(__name__).warning(
                        f"Dangerous pattern '{pattern}' blocked for user {username}"
                    )
                    raise PermissionError(f"Pattern '{pattern}' is restricted")

        return user_context

    async def _collect_keys_from_backends(
        self,
        pattern: str,
        *,
        scan_count: int = REDIS_SCAN_BATCH_SIZE,
        primary_only: bool = False,
    ) -> builtins.set:
        all_keys = set()

        def redis_keys_operation():
            if primary_only:
                return self.redis_backend.keys(
                    pattern, scan_count=scan_count, strict=True
                )
            if scan_count == REDIS_SCAN_BATCH_SIZE:
                return self.redis_backend.keys(pattern)
            return self.redis_backend.keys(pattern, scan_count=scan_count)

        redis_success, redis_keys = await self._try_redis_operation(
            "keys", redis_keys_operation
        )
        if redis_success and redis_keys:
            all_keys.update(redis_keys)

        if self.file_backend is not None and not (primary_only and redis_success):
            file_keys = await self.file_backend.keys(pattern)
            all_keys.update(file_keys)

        return all_keys

    def _filter_sensitive_keys(
        self, keys: builtins.set, user_context: dict[str, Any]
    ) -> list[str]:
        if user_context.get("is_super_admin", False):
            return list(keys)

        return [
            key
            for key in keys
            if not any(key.startswith(prefix) for prefix in SENSITIVE_FILTER_PREFIXES)
        ]

    async def keys(
        self,
        pattern: str = "*",
        user_context: dict[str, Any] | None = None,
        *,
        scan_count: int = REDIS_SCAN_BATCH_SIZE,
        primary_only: bool = False,
        include_ephemeral: bool = False,
    ) -> list[str]:
        if type(scan_count) is not int or not 1 <= scan_count <= 500:
            raise ValueError("scan_count must be an integer between 1 and 500")
        validated_context = self._validate_keys_access(pattern, user_context)

        if primary_only:
            all_keys = await self._collect_keys_from_backends(
                pattern, scan_count=scan_count, primary_only=True
            )
        else:
            all_keys = await self._collect_keys_from_backends(
                pattern, scan_count=scan_count
            )

        if include_ephemeral:
            all_keys.update(self._ephemeral_cache.keys(pattern))

        return self._filter_sensitive_keys(all_keys, validated_context)

    async def count_keys(
        self,
        pattern: str,
        *,
        ttl_seconds: int = 30,
        user_context: dict[str, Any] | None = None,
        primary_only: bool = False,
    ) -> int:
        context = self._validate_keys_access(pattern, user_context)
        cache = getattr(self, "_count_keys_cache", None)
        if cache is None:
            cache = {}
            self._count_keys_cache = cache

        import time as _t

        now = _t.monotonic()
        cache_key = (
            pattern,
            primary_only,
            context.get("username"),
            tuple(sorted(context.get("roles", []))),
            bool(context.get("is_super_admin", False)),
        )
        cached = cache.get(cache_key)
        if cached is not None and now - cached[0] < ttl_seconds:
            return cached[1]

        try:
            if primary_only:
                keys_list = await self.keys(
                    pattern,
                    user_context=user_context,
                    primary_only=True,
                    scan_count=500,
                )
            else:
                keys_list = await self.keys(pattern, user_context=user_context)
            count = len(keys_list)
        except PermissionError:
            raise
        except Exception:
            return cached[1] if cached else 0

        cache[cache_key] = (now, count)
        return count

    async def delete_matching_primary(self, key: str, expected: Any) -> bool:
        ok, result = await self._try_redis_operation(
            "delete_matching_primary",
            lambda: self.redis_backend.delete_matching_confirmed(key, expected),
        )
        return ok and result is True

    async def mget_primary(self, keys: list[str]) -> list[Any | None]:
        if not keys:
            return []
        ok, result = await self._try_redis_operation(
            "mget", lambda: self.redis_backend.mget(keys, strict=True)
        )
        if not ok or result is None:
            raise StorageError("Redis batch read unavailable")
        return result

    async def absence_confirmed_primary(self, key: str) -> bool:
        ok, result = await self._try_redis_operation(
            "absence_confirmed_primary",
            lambda: self.redis_backend.absence_confirmed(key),
        )
        return ok and result is True

    async def smembers_confirmed(
        self, key: str, *, primary_only: bool = False
    ) -> builtins.set:
        ok, members = await self._try_redis_operation(
            "smembers", lambda: self.redis_backend.smembers(key, strict=True)
        )
        if not ok or not isinstance(members, set):
            raise StorageError("Redis set read unavailable")
        if primary_only or self.file_backend is None:
            return members
        (backup,) = await self.file_backend.read_confirmed_values([key])
        if backup is None:
            return members
        if not isinstance(backup, (set, list, tuple)):
            raise StorageError("Encrypted set copy has an invalid value")
        return members.union(backup)

    async def replace_matching_primary(
        self, key: str, expected: dict[str, Any], value: dict[str, Any], *, expire: int
    ) -> bool:
        ok, result = await self._try_redis_operation(
            "replace_matching_primary",
            lambda: self.redis_backend.replace_matching_confirmed(
                key, expected, value, expire=expire
            ),
        )
        return ok and result is True

    async def mget_durable_copies(
        self, keys: list[str]
    ) -> tuple[list[Any | None], list[Any | None]]:
        if not keys:
            return [], []
        if self.file_backend is None:
            raise StorageError("Encrypted batch read unavailable")
        primary = await self.mget_primary(keys)
        return primary, await self.file_backend.read_confirmed_values(keys)

    async def transform_existing_records(
        self, key: str, transform: Callable[[dict[str, Any]], dict[str, Any]]
    ) -> bool | None:
        try:
            (live,) = await self.mget_primary([key])
            if live is None:
                ok, absent = await self._try_redis_operation(
                    "absence_confirmed",
                    lambda: self.redis_backend.absence_confirmed(key),
                )
                if not ok or absent is not True:
                    return False
            saved = None
            file_backend = self.file_backend
            if file_backend is not None:
                (saved,) = await file_backend.read_confirmed_values([key])
            if (live is not None and not isinstance(live, dict)) or (
                saved is not None and not isinstance(saved, dict)
            ):
                return False

            live_value = transform(live) if live is not None else None
            saved_value = transform(saved) if saved is not None else None
            changed = False
            if live_value is not None and not sync_values_equal(live, live_value):
                ok, updated = await self._try_redis_operation(
                    "replace_matching_confirmed",
                    lambda: self.redis_backend.replace_matching_confirmed(
                        key, live, live_value
                    ),
                )
                if not ok or updated is not True:
                    return False
                changed = True
            if saved_value is not None and not sync_values_equal(saved, saved_value):
                assert file_backend is not None
                if (
                    await file_backend.replace_matching_confirmed(
                        key, saved, saved_value
                    )
                    is not True
                ):
                    return False
                changed = True

            cached = self._ephemeral_cache.transform_existing_record(key, transform)
            if cached is False:
                return False
            return True if changed or cached is True else None
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                "Existing record transformation could not be confirmed (%s)",
                type(exc).__name__,
            )
            return False

    async def scan_primary(
        self, cursor: int = 0, match: str = "*", count: int = 100
    ) -> tuple[int, list[str]]:
        ok, result = await self._try_redis_operation(
            "scan", lambda: self.redis_backend.scan(cursor, match, count)
        )
        if not ok or result is None:
            raise StorageError("Redis scan unavailable")
        return result

    async def _iter_confirmed_redis_key_batches(
        self, pattern: str, count: int
    ) -> AsyncIterator[list[str]]:
        from .config import IS_DEVELOPMENT, IS_WINDOWS

        if IS_DEVELOPMENT or IS_WINDOWS:
            return
        cursor = 0
        visited: set[int] = set()
        while True:
            if cursor in visited:
                raise StorageError("Storage scan repeated its cursor")
            visited.add(cursor)
            cursor, keys = await self.scan_primary(cursor, pattern, count)
            yield keys
            if cursor == 0:
                return

    async def iter_confirmed_key_batches(
        self, pattern: str, count: int
    ) -> AsyncIterator[list[str]]:
        async for keys in self._iter_confirmed_redis_key_batches(pattern, count):
            yield keys
        if self.file_backend is not None:
            yield await self.file_backend.keys(pattern, strict=True)
        yield self._ephemeral_cache.keys(pattern)

    async def read_confirmed_keys(self, pattern: str, count: int) -> list[str]:

        async def redis_keys() -> dict[str, None]:
            return {
                key: None
                async for page in self._iter_confirmed_redis_key_batches(pattern, count)
                for key in page
            }

        if self.file_backend is None:
            found = await redis_keys()
        else:
            live: dict[str, None] | BaseException
            saved: list[str] | BaseException
            live, saved = await asyncio.gather(
                redis_keys(),
                self.file_backend.keys(pattern, strict=True),
                return_exceptions=True,
            )
            if isinstance(live, BaseException):
                raise live
            if isinstance(saved, BaseException):
                raise saved
            found = live
            found.update(dict.fromkeys(saved))
        found.update(dict.fromkeys(self._ephemeral_cache.keys(pattern)))
        return list(found)

    async def mget_confirmed_records(self, keys: list[str]) -> list[Any | None]:
        from .config import IS_DEVELOPMENT, IS_WINDOWS

        values = (
            [None] * len(keys)
            if IS_DEVELOPMENT or IS_WINDOWS
            else await self.mget_primary(keys)
        )
        missing: list[tuple[int, str]] = []
        for index, (key, value) in enumerate(zip(keys, values, strict=True)):
            if value is not None:
                continue
            values[index] = self._ephemeral_cache.get(key)
            if values[index] is None:
                missing.append((index, key))
        if missing and self.file_backend is not None:
            saved = await self.file_backend.read_confirmed_values(
                [key for _, key in missing]
            )
            for (index, _key), value in zip(missing, saved, strict=True):
                values[index] = value
        return values

    async def scan(
        self, cursor: int = 0, match: str = "*", count: int = 100
    ) -> tuple[int, list[str]]:
        try:
            all_keys: list[str] = []

            if cursor >= 0 and await self._should_attempt_redis():
                try:
                    redis_cursor, redis_keys = await self.redis_backend.scan(
                        cursor, match, count
                    )
                    all_keys.extend(redis_keys)
                    await self._record_redis_success()
                    return (redis_cursor, all_keys)
                except Exception as e:
                    get_module_logger(__name__).debug(
                        f"Redis scan failed, falling back to file: {e}"
                    )
                    await self._record_redis_failure()

            if self.file_backend is not None:
                file_keys = await self.file_backend.keys(match)
                file_index = -cursor - 1 if cursor < 0 else 0
                start_idx = file_index if file_index < len(file_keys) else 0
                end_idx = min(start_idx + count, len(file_keys))
                batch_keys = file_keys[start_idx:end_idx]
                all_keys.extend(batch_keys)

                next_cursor = -(end_idx + 1) if end_idx < len(file_keys) else 0
                return (next_cursor, all_keys)

            raise ConnectionError("No storage backend available for scan")

        except Exception as e:
            get_module_logger(__name__).error(f"Scan failed: {e}")
            raise

    async def scan_iter(self, match: str = "*", count: int = 100):
        seen: set[str] = set()
        if await self._should_attempt_redis():
            try:
                cursor = 0
                while True:
                    cursor, batch = await self.redis_backend.scan(cursor, match, count)
                    for key in batch:
                        k = key.decode() if isinstance(key, bytes) else key
                        if k not in seen:
                            seen.add(k)
                            yield k
                    if cursor == 0:
                        break
                await self._record_redis_success()
                return
            except Exception as e:
                get_module_logger(__name__).debug(
                    f"scan_iter redis failed, file fallback: {e}"
                )
                await self._record_redis_failure()

        if self.file_backend is not None:
            for key in await self.file_backend.keys(match):
                k = key.decode() if isinstance(key, bytes) else key
                if k not in seen:
                    seen.add(k)
                    yield k

    async def delete_pattern(self, pattern: str) -> int:
        try:
            deleted_count = 0

            if await self._should_attempt_redis():
                try:
                    redis_deleted = await self.redis_backend.delete_pattern(pattern)
                    deleted_count += redis_deleted
                    await self._record_redis_success()
                    get_module_logger(__name__).debug(
                        f"Deleted {redis_deleted} keys from Redis matching '{pattern}'"
                    )
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Redis delete_pattern failed: {e}"
                    )
                    await self._record_redis_failure()

            if self.file_backend is not None:
                try:
                    file_deleted = await self.file_backend.delete_pattern(pattern)
                    deleted_count += file_deleted
                    get_module_logger(__name__).debug(
                        f"Deleted {file_deleted} keys from file storage matching '{pattern}'"
                    )
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"File backend delete_pattern failed: {e}"
                    )

            get_module_logger(__name__).info(
                f"Total {deleted_count} keys deleted matching pattern '{pattern}'"
            )
            return deleted_count

        except Exception as e:
            get_module_logger(__name__).error(f"Error deleting pattern {pattern}: {e}")
            return 0

    async def sadd(self, key: str, *members: Any) -> int:
        if not _is_set_keyspace(key):
            _warn_unregistered_set_keyspace(key)
        try:
            added_count = 0

            if await self._should_attempt_redis():
                try:
                    added_count = await self.redis_backend.sadd(key, *members)
                    await self._record_redis_success()
                except Exception as e:
                    get_module_logger(__name__).warning(f"Redis sadd failed: {e}")
                    await self._record_redis_failure()

            if self.file_backend is not None:
                try:
                    await self.file_backend.sadd(key, *members)
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"File backend sadd failed: {e}"
                    )

            return added_count
        except Exception as e:
            get_module_logger(__name__).error(f"Error in sadd for key {key}: {e}")
            return 0

    async def srem(self, key: str, *members: Any) -> int:
        try:
            removed_count = 0

            if await self._should_attempt_redis():
                try:
                    removed_count = await self.redis_backend.srem(key, *members)
                    await self._record_redis_success()
                except Exception as e:
                    get_module_logger(__name__).warning(f"Redis srem failed: {e}")
                    await self._record_redis_failure()

            if self.file_backend is not None:
                try:
                    await self.file_backend.srem(key, *members)
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"File backend srem failed: {e}"
                    )

            return removed_count
        except Exception as e:
            get_module_logger(__name__).error(f"Error in srem for key {key}: {e}")
            return 0

    async def smembers(self, key: str) -> builtins.set:
        try:
            redis_success, members = await self._try_redis_operation(
                "smembers", lambda: self.redis_backend.smembers(key), log_key=key
            )
            if redis_success and members:
                return members

            if self.file_backend is not None:
                return await self.file_backend.smembers(key)

            return set()
        except Exception as e:
            get_module_logger(__name__).error(f"Error in smembers for key {key}: {e}")
            return set()

    async def sismember(self, key: str, member: Any) -> bool:
        try:
            redis_success, result = await self._try_redis_operation(
                "sismember",
                lambda: self.redis_backend.sismember(key, member),
                log_key=key,
            )
            if redis_success:
                return bool(result)

            if self.file_backend is not None:
                return await self.file_backend.sismember(key, member)

            return False
        except Exception as e:
            get_module_logger(__name__).error(f"Error in sismember for key {key}: {e}")
            return False

    async def rotate_encryption_keys(self) -> bool:
        try:
            if not get_config().security.ENCRYPT_REDIS_DATA:
                get_module_logger(__name__).info(
                    "Encryption disabled - skipping key rotation"
                )
                return True

            if not getattr(self, "allow_unpersisted_rotation", False):
                get_module_logger(__name__).critical(
                    "Refusing Redis encryption key rotation: the rotated key would "
                    "not be persisted to config.env, so a restart would make every "
                    "re-encrypted value undecryptable (CRY-H-03)."
                )
                return False

            get_module_logger(__name__).info("🔑 Starting encryption key rotation")

            try:
                from ..security.key_manager import key_manager

                new_key = await key_manager.rotate_key("encryption_master", 32)
                get_module_logger(__name__).info(
                    "🔑 New encryption key generated and persisted to key_manager"
                )
            except Exception as e:
                get_module_logger(__name__).critical(
                    f"SECURITY CRITICAL: Failed to generate/persist new encryption key: {e}"
                )
                return False

            all_keys = await self.keys("*")
            sensitive_keys = [key for key in all_keys if self._is_sensitive_key(key)]

            rotation_count = 0
            failed_count = 0

            for key in sensitive_keys:
                try:
                    current_encrypted = (
                        await self.redis_backend.client.get(key)
                        if self.use_redis
                        else None
                    )
                    if not current_encrypted:
                        continue

                    decrypted_data = CryptoUtils.decrypt_data(
                        current_encrypted, get_config().security.ENCRYPTION_KEY
                    )

                    new_encrypted = CryptoUtils.encrypt_data(decrypted_data, new_key)

                    if self.use_redis:
                        await self.redis_backend.client.set(key, new_encrypted)

                    rotation_count += 1

                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to rotate key {key}: {e}"
                    )
                    failed_count += 1

            get_config().security.ENCRYPTION_KEY = new_key
            get_module_logger(__name__).info(
                "🔑 Runtime config updated with new encryption key"
            )

            get_module_logger(__name__).info(
                f"🔑 Encryption key rotation completed: {rotation_count} keys rotated, {failed_count} failed"
            )

            await self.set(
                f"key_rotation:{int(time.time())}",
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "rotated_keys": rotation_count,
                    "failed_keys": failed_count,
                    "success": failed_count == 0,
                },
                expire=TTL_AUDIT_LOG,
            )

            return failed_count == 0

        except Exception as e:
            get_module_logger(__name__).error(f"Encryption key rotation failed: {e}")
            return False

    async def verify_encryption_integrity(self) -> dict[str, Any]:
        try:
            integrity_report = {
                "total_keys": 0,
                "encrypted_keys": 0,
                "corrupted_keys": 0,
                "unencrypted_sensitive_keys": 0,
                "verification_time": datetime.now(UTC).isoformat(),
                "corrupted_key_list": [],
                "unencrypted_sensitive_list": [],
            }

            if not get_config().security.ENCRYPT_REDIS_DATA:
                integrity_report["status"] = "encryption_disabled"
                return integrity_report

            all_keys = await self.keys("*")
            integrity_report["total_keys"] = len(all_keys)

            for key in all_keys:
                if self._is_sensitive_key(key):
                    try:
                        value = await self.get(key)
                        if value is not None:
                            integrity_report["encrypted_keys"] += 1
                        else:
                            raw_value = (
                                await self.redis_backend.client.get(key)
                                if self.use_redis
                                else None
                            )
                            if raw_value:
                                integrity_report["corrupted_keys"] += 1
                                integrity_report["corrupted_key_list"].append(key)

                    except Exception as e:
                        get_module_logger(__name__).warning(
                            f"Integrity check failed for key {key}: {e}"
                        )
                        integrity_report["corrupted_keys"] += 1
                        integrity_report["corrupted_key_list"].append(key)

            total_sensitive = (
                integrity_report["encrypted_keys"] + integrity_report["corrupted_keys"]
            )
            if total_sensitive > 0:
                integrity_score = (
                    integrity_report["encrypted_keys"] / total_sensitive
                ) * 100
                integrity_report["integrity_score"] = round(integrity_score, 2)
            else:
                integrity_report["integrity_score"] = 100.0

            if integrity_report["corrupted_keys"] == 0:
                integrity_report["status"] = "healthy"
            elif integrity_report["corrupted_keys"] < 5:
                integrity_report["status"] = "minor_issues"
            else:
                integrity_report["status"] = "major_issues"

            get_module_logger(__name__).info(
                f"Encryption integrity check completed - Score: {integrity_report['integrity_score']}%"
            )

            return integrity_report

        except Exception as e:
            get_module_logger(__name__).error(
                f"Encryption integrity verification failed: {e}"
            )
            return {
                "status": "verification_failed",
                "error": str(e),
                "verification_time": datetime.now(UTC).isoformat(),
            }

    async def secure_delete(self, key: str) -> bool:
        try:
            if not await self.exists(key):
                return True

            if self._is_sensitive_key(key):
                import secrets

                for _ in range(3):
                    random_data = secrets.token_bytes(1024).hex()
                    await self.set(key, random_data)

            return await self.delete(key)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Secure delete failed for key {key}: {e}"
            )
            return False

    async def get_encryption_statistics(self) -> dict[str, Any]:
        try:
            stats = {
                "encryption_enabled": get_config().security.ENCRYPT_REDIS_DATA,
                "total_keys": 0,
                "sensitive_keys": 0,
                "encrypted_keys": 0,
                "encryption_by_level": {
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                },
                "last_key_rotation": None,
                "statistics_time": datetime.now(UTC).isoformat(),
            }

            all_keys = await self.keys("*")
            stats["total_keys"] = len(all_keys)

            for key in all_keys:
                if self._is_sensitive_key(key):
                    stats["sensitive_keys"] += 1
                    level = self._get_encryption_level(key)
                    stats["encryption_by_level"][level] += 1

                    if get_config().security.ENCRYPT_REDIS_DATA:
                        stats["encrypted_keys"] += 1

            rotation_keys = await self.keys("key_rotation:*")
            if rotation_keys:
                latest_rotation_key = max(rotation_keys)
                rotation_data = await self.get(latest_rotation_key)
                if rotation_data:
                    stats["last_key_rotation"] = rotation_data.get("timestamp")

            if stats["sensitive_keys"] > 0:
                coverage = (stats["encrypted_keys"] / stats["sensitive_keys"]) * 100
                stats["encryption_coverage"] = round(coverage, 2)
            else:
                stats["encryption_coverage"] = 100.0

            return stats

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to get encryption statistics: {e}"
            )
            return {"error": str(e)}

    async def startup_recovery(self) -> dict[str, Any]:
        result = {
            "recovery_needed": False,
            "recovery_performed": False,
            "keys_recovered": 0,
            "errors": [],
            "redis_available": False,
            "redis_key_count": 0,
            "file_key_count": 0,
        }

        logger = get_module_logger(__name__)

        try:
            if not await self._should_attempt_redis():
                logger.info("Startup recovery: Redis not available, skipping")
                return result

            result["redis_available"] = True

            try:
                if self.redis_backend and self.redis_backend.client:
                    redis_size = await self.redis_backend.client.dbsize()
                    result["redis_key_count"] = redis_size
                else:
                    result["errors"].append("Redis client not initialized")
                    return result
            except Exception as e:
                result["errors"].append(f"Failed to check Redis DBSIZE: {e}")
                return result

            if self.file_backend is None:
                logger.info("Startup recovery: File backend not available, skipping")
                return result

            if result["redis_key_count"] >= 5:
                result["file_key_count"] = None
                logger.info(
                    "Startup recovery: Redis has %s keys; recovery is not needed, "
                    "skipping encrypted-file inventory",
                    result["redis_key_count"],
                )
                return result

            try:
                file_keys = await self.file_backend.keys("*")
                result["file_key_count"] = len(file_keys)
            except Exception as e:
                result["errors"].append(f"Failed to list file keys: {e}")
                return result

            if result["redis_key_count"] < 5 and result["file_key_count"] > 0:
                result["recovery_needed"] = True
                logger.warning(
                    f"Startup recovery: Redis has {result['redis_key_count']} keys "
                    f"but files have {result['file_key_count']} keys. "
                    f"Starting file_to_redis recovery..."
                )

                sync_result = await self._sync_file_to_redis()
                result["keys_recovered"] = sync_result.get("keys_synced", 0)
                result["errors"].extend(sync_result.get("errors", []))
                result["recovery_performed"] = sync_result.get("keys_synced", 0) > 0

                if result["recovery_performed"]:
                    logger.info(
                        f"Startup recovery completed: {result['keys_recovered']} keys "
                        f"restored from encrypted files to Redis"
                    )
                elif result["errors"]:
                    logger.error(f"Startup recovery had errors: {result['errors']}")
            else:
                logger.info(
                    f"Startup recovery: No recovery needed "
                    f"(Redis: {result['redis_key_count']} keys, "
                    f"Files: {result['file_key_count']} keys)"
                )

        except Exception as e:
            error_msg = f"Startup recovery failed: {e}"
            logger.error(error_msg)
            result["errors"].append(error_msg)

        return result

    async def data_integrity_check(self) -> dict[str, Any]:
        result = {
            "status": "unknown",
            "redis_available": False,
            "redis_key_count": 0,
            "file_key_count": 0,
            "file_key_count_scope": "critical_categories",
            "categories": {},
            "discrepancies": [],
            "timestamp": datetime.now(UTC).isoformat(),
        }

        logger = get_module_logger(__name__)

        critical_prefixes = [
            "users:",
            "username_index:",
            "device_info:",
            "network_zone:",
        ]

        try:
            redis_available = await self._should_attempt_redis()
            result["redis_available"] = redis_available

            if redis_available and self.redis_backend and self.redis_backend.client:
                try:
                    result["redis_key_count"] = await self.redis_backend.client.dbsize()
                except Exception as e:
                    result["discrepancies"].append(f"Redis DBSIZE failed: {e}")

            if self.file_backend is None:
                result["discrepancies"].append("File backend not available")
                result["status"] = "degraded"
                return result

            for prefix in critical_prefixes:
                category = prefix.rstrip(":")
                cat_result = {"redis_count": 0, "file_count": 0, "in_sync": False}

                try:
                    file_cat_keys = set(
                        await self.file_backend.keys(f"{prefix}*", strict=True)
                    )
                    cat_result["file_count"] = len(file_cat_keys)
                    result["file_key_count"] += cat_result["file_count"]
                except Exception as exc:
                    result["discrepancies"].append(
                        f"File key listing failed for {category}: {exc}"
                    )
                    result["status"] = "error"
                    return result

                redis_cat_keys: set[str] = set()
                if redis_available and self.redis_backend:
                    try:
                        redis_cat_keys = set(
                            await self.redis_backend.keys(f"{prefix}*", strict=True)
                        )
                        cat_result["redis_count"] = len(redis_cat_keys)
                    except Exception as exc:
                        result["discrepancies"].append(
                            f"Redis key listing failed for {category}: {exc}"
                        )
                        result["status"] = "error"
                        return result

                cat_result["in_sync"] = (
                    redis_available and redis_cat_keys == file_cat_keys
                )

                if not cat_result["in_sync"]:
                    if redis_available and len(redis_cat_keys) == len(file_cat_keys):
                        result["discrepancies"].append(
                            f"{category}: Redis and files have different keys despite equal counts"
                        )
                    else:
                        result["discrepancies"].append(
                            f"{category}: Redis has {cat_result['redis_count']}, "
                            f"files have {cat_result['file_count']}"
                        )

                result["categories"][category] = cat_result

            if not redis_available:
                result["discrepancies"].append(
                    "Redis unavailable; consistency could not be verified"
                )
                result["status"] = "degraded"
            elif not result["discrepancies"]:
                result["status"] = "healthy"
            elif any("Redis has 0" in d for d in result["discrepancies"]):
                result["status"] = "redis_empty"
            else:
                result["status"] = "out_of_sync"

            logger.info(
                f"Data integrity check: status={result['status']}, "
                f"Redis={result['redis_key_count']}, Files={result['file_key_count']}, "
                f"discrepancies={len(result['discrepancies'])}"
            )

        except Exception as e:
            error_msg = f"Data integrity check failed: {e}"
            logger.error(error_msg)
            result["discrepancies"].append(error_msg)
            result["status"] = "error"

        return result

    async def perform_full_sync(
        self, direction: str = "redis_to_file"
    ) -> dict[str, Any]:
        sync_result = {
            "success": False,
            "direction": direction,
            "keys_synced": 0,
            "conflicts_resolved": 0,
            "errors": [],
            "start_time": datetime.now(UTC).isoformat(),
            "end_time": None,
        }

        try:
            get_module_logger(__name__).info(f"Starting full sync: {direction}")

            if direction == "bidirectional" and not await self._should_attempt_redis():
                sync_result["errors"].append(
                    f"Redis not available for sync: {self._last_redis_skip_reason}"
                )
                sync_result["success"] = False
                sync_result["end_time"] = datetime.now(UTC).isoformat()
                return sync_result

            if direction == "redis_to_file":
                sync_result.update(await self._sync_redis_to_file())
            elif direction == "file_to_redis":
                sync_result.update(await self._sync_file_to_redis())
            elif direction == "bidirectional":
                await self._migrate_bytes_serialization_once()
                await self._purge_resurrected_ephemera_once()
                redis_result = await self._sync_redis_to_file()
                file_result = await self._sync_file_to_redis()

                sync_result.update(
                    {
                        "keys_synced": redis_result["keys_synced"]
                        + file_result["keys_synced"],
                        "conflicts_resolved": redis_result["conflicts_resolved"]
                        + file_result["conflicts_resolved"],
                        "errors": redis_result["errors"] + file_result["errors"],
                    }
                )

            sync_result["success"] = len(sync_result["errors"]) == 0
            sync_result["end_time"] = datetime.now(UTC).isoformat()

            get_module_logger(__name__).info(
                f"Full sync completed: {sync_result['keys_synced']} keys synced, {sync_result['conflicts_resolved']} conflicts resolved"
            )
            return sync_result

        except Exception as e:
            error_msg = f"Full sync failed: {e}"
            get_module_logger(__name__).error(error_msg)
            sync_result["errors"].append(error_msg)
            sync_result["end_time"] = datetime.now(UTC).isoformat()
            return sync_result

    async def _migrate_bytes_serialization_once(self) -> None:
        try:
            if await self.get(_BYTES_MIGRATION_MARKER):
                return
        except Exception:  # noqa: BLE001
            pass
        if self.file_backend is None or not await self._should_attempt_redis():
            return

        log = get_module_logger(__name__)
        log.info("bytes-serializer migration: starting one-time convergence pass")
        examined = converged = both_leak = 0
        try:
            file_keys = await self.file_backend.keys("*")
            for i, key in enumerate(file_keys):
                if i % 5 == 4:
                    await asyncio.sleep(0)
                try:
                    if _is_sync_excluded(key) or _is_pin_state_key(key):
                        continue
                    file_value = await self.file_backend.get(key)
                    if file_value is None:
                        continue
                    redis_value = await self.redis_backend.get(key)
                    if redis_value is None or sync_values_equal(
                        redis_value, file_value
                    ):
                        continue
                    examined += 1
                    file_bytes = _tree_has_real_bytes(file_value)
                    redis_bytes = _tree_has_real_bytes(redis_value)
                    file_leak = _tree_has_bytes_repr(file_value)
                    redis_leak = _tree_has_bytes_repr(redis_value)

                    winner = None
                    if file_bytes and not redis_bytes and redis_leak:
                        winner, source = file_value, "file"
                    elif redis_bytes and not file_bytes and file_leak:
                        winner, source = redis_value, "redis"
                    elif file_leak and redis_leak:
                        both_leak += 1
                        log.warning(
                            f"bytes-serializer migration: key {key} carries "
                            "repr leakage in BOTH stores — left for normal "
                            "sync (manual follow-up)"
                        )
                        continue
                    else:
                        continue

                    await self.redis_backend.set(key, winner)
                    await self.file_backend.set(key, winner)
                    converged += 1
                    log.info(
                        f"bytes-serializer migration: converged {key} "
                        f"(winner={source})"
                    )
                except Exception as key_err:  # noqa: BLE001
                    log.warning(
                        f"bytes-serializer migration: key {key} failed: {key_err}"
                    )

            await self.set(
                _BYTES_MIGRATION_MARKER,
                {
                    "completed_at": datetime.now(UTC).isoformat(),
                    "examined": examined,
                    "converged": converged,
                    "both_leak": both_leak,
                },
            )
            log.info(
                "bytes-serializer migration: done "
                f"(examined={examined}, converged={converged}, "
                f"both_leak={both_leak})"
            )
        except Exception as e:  # noqa: BLE001
            log.error(f"bytes-serializer migration failed (will retry next sync): {e}")

    async def _purge_resurrected_ephemera_once(self) -> None:
        try:
            if await self.get(_RESURRECTED_EPHEMERA_MARKER):
                return
        except Exception:  # noqa: BLE001
            pass
        if self.file_backend is None or not await self._should_attempt_redis():
            return

        log = get_module_logger(__name__)
        redis_purged = file_purged = 0
        try:
            for prefix in _RESURRECTED_EPHEMERA_PREFIXES:
                keys = list(await self.redis_backend.keys(f"{prefix}*"))
                meta = await self._redis_key_meta(keys)
                for key in keys:
                    if meta.get(key, ("", 0))[1] == -1:
                        if await self.redis_backend.delete(key):
                            redis_purged += 1
                for key in await self.file_backend.keys(f"{prefix}*"):
                    if await self._file_ttl_seconds(key) == -1:
                        await self.file_backend.delete(key)
                        file_purged += 1
                await asyncio.sleep(0)
            await self.set(
                _RESURRECTED_EPHEMERA_MARKER,
                {
                    "completed_at": datetime.now(UTC).isoformat(),
                    "redis_purged": redis_purged,
                    "file_purged": file_purged,
                },
            )
            log.info(
                "resurrected-ephemera purge: done "
                f"(redis={redis_purged}, file={file_purged})"
            )
        except Exception as e:  # noqa: BLE001
            log.error(f"resurrected-ephemera purge failed (will retry): {e}")

    async def _redis_key_meta(self, keys: list[str]) -> dict[str, tuple[str, int]]:
        fetch = getattr(self.redis_backend, "type_and_pttl_many", None)
        if fetch is None or not keys:
            return {}
        try:
            meta = await fetch(list(keys))
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).debug(f"TYPE/PTTL lookup failed: {e}")
            return {}
        return meta if isinstance(meta, dict) else {}

    @staticmethod
    def _file_mirror_plan(meta: tuple[str, int] | None) -> tuple[bool, int | None]:
        if meta is None:
            return True, None
        key_type, pttl = meta
        if key_type != "string" or pttl == -2:
            return False, None
        if pttl > 0:
            if pttl <= EPHEMERAL_TTL_THRESHOLD_SECONDS * 1000:
                return False, None
            return True, -(-pttl // 1000)
        return True, None

    async def _file_set(
        self,
        key: str,
        value: Any,
        expire: float | None,
        unchanged_snapshots: dict[str, tuple[Any | None, float | None]] | None = None,
    ) -> Any:
        if unchanged_snapshots is not None and callable(
            type(self.file_backend).__dict__.get("set_if_changed_with_snapshot")
        ):
            success, record = await self.file_backend.set_if_changed_with_snapshot(
                key, value, expire
            )
            if success and record is not None:
                unchanged_snapshots[key] = record
            return success
        if callable(getattr(type(self.file_backend), "set_if_changed", None)):
            return await self.file_backend.set_if_changed(key, value, expire)
        if expire is None:
            return await self.file_backend.set(key, value)
        return await self.file_backend.set(key, value, expire)

    async def _file_ttl_seconds(self, key: str) -> float | None:
        fetch = getattr(self.file_backend, "ttl_seconds", None)
        if fetch is None:
            return None
        try:
            ttl = await fetch(key)
        except Exception:  # noqa: BLE001
            return None
        return ttl if isinstance(ttl, (int, float)) else None

    async def _file_value_with_ttl(self, key: str) -> tuple[Any | None, float | None]:
        fetch = getattr(self.file_backend, "get_with_ttl", None)
        if callable(
            getattr(type(self.file_backend), "get_with_ttl", None)
        ) and callable(fetch):
            result = await fetch(key)
            if isinstance(result, tuple) and len(result) == 2:
                value, ttl = result
                if ttl is None or isinstance(ttl, (int, float)):
                    return value, ttl
        value = await self.file_backend.get(key)
        ttl = await self._file_ttl_seconds(key) if value is not None else None
        return value, ttl

    @staticmethod
    def _file_ttl_matches(ttl: float | None, expire: float | None) -> bool:
        if ttl is None:
            return True
        if expire is None:
            return ttl == -1
        return abs(expire - ttl) < 0.02

    @staticmethod
    def _aged_redis_meta(
        meta: tuple[str, int] | None, observed_at: float
    ) -> tuple[str, int] | None:
        if meta is None or meta[1] < 0:
            return meta
        remaining = meta[1] - max(0, int((time.monotonic() - observed_at) * 1000))
        return (meta[0], remaining) if remaining > 0 else ("none", -2)

    @staticmethod
    def _webauthn_mirror_guard(key: str) -> AbstractAsyncContextManager[None]:
        if key.startswith(
            ("webauthn_credential:", "user_webauthn_creds:", "webauthn_recovery:")
        ):
            from .security_lock import webauthn_storage_lock

            return webauthn_storage_lock(key)
        return nullcontext()

    async def _sync_redis_key_to_file(
        self,
        key: str,
        observation: tuple[dict[str, tuple[str, int]], float],
        file_reader: Callable[[str], Awaitable[tuple[Any, float | None]]],
        result: dict[str, Any],
    ) -> None:
        meta, observed_at = observation
        expire: int | float | None
        mirror, expire = self._file_mirror_plan(
            self._aged_redis_meta(meta.get(key), observed_at)
        )
        if not mirror:
            return
        async with self._webauthn_mirror_guard(key):
            redis_value = await self.redis_backend.get(key)
            if redis_value is not None:
                file_value, file_ttl = await file_reader(key)
                key_meta = self._aged_redis_meta(meta.get(key), observed_at)
                mirror, expire = self._file_mirror_plan(key_meta)
                if not mirror:
                    return
                if expire is not None and key_meta is not None:
                    expire = key_meta[1] / 1000

                if _is_pin_state_key(key) and file_value is not None:
                    if not sync_values_equal(
                        file_value, redis_value
                    ) and not await self._pin_sync_values_agree(key):
                        result["errors"].append(
                            f"PIN state not confirmed for key {key}; no automatic repair"
                        )
                    return

                if not sync_values_equal(file_value, redis_value):
                    if not await self._file_set(key, redis_value, expire):
                        raise RuntimeError("File backend rejected sync write")
                    result["keys_synced"] += 1

                    if file_value is not None:
                        result["conflicts_resolved"] += 1
                        get_module_logger(__name__).info(
                            f"Sync conflict resolved for key {key}: Redis -> File"
                        )
                elif not self._file_ttl_matches(file_ttl, expire):
                    if not await self._file_set(key, redis_value, expire):
                        raise RuntimeError("File backend rejected TTL repair")

    async def _sync_redis_to_file(self) -> dict[str, Any]:
        result = {"keys_synced": 0, "conflicts_resolved": 0, "errors": []}

        try:
            if not await self._should_attempt_redis():
                result["errors"].append(
                    f"Redis not available for sync: {self._last_redis_skip_reason}"
                )
                return result

            if self.file_backend is None:
                result["errors"].append("File backend not available for sync")
                return result

            redis_keys = [
                k
                for k in await self.redis_backend.keys("*")
                if not _is_sync_excluded(k)
            ]
            meta: dict[str, tuple[str, int]] = {}
            observed_at = time.monotonic()

            from contextlib import AsyncExitStack

            for batch_start in range(0, len(redis_keys), 8):
                if batch_start % 256 == 0:
                    observed_at = time.monotonic()
                    meta = await self._redis_key_meta(
                        redis_keys[batch_start : batch_start + 256]
                    )
                batch_keys = redis_keys[batch_start : batch_start + 8]
                async with AsyncExitStack() as batch_stack:
                    file_reader = self._file_value_with_ttl
                    if callable(
                        getattr(type(self.file_backend), "value_read_batch", None)
                    ):
                        eligible = [
                            key
                            for key in batch_keys
                            if self._file_mirror_plan(
                                self._aged_redis_meta(meta.get(key), observed_at)
                            )[0]
                        ]
                        try:
                            reader = await batch_stack.enter_async_context(
                                self.file_backend.value_read_batch(eligible)
                            )
                            if callable(reader):
                                file_reader = reader
                        except Exception as error:
                            get_module_logger(__name__).debug(
                                "Value read batch unavailable; using individual reads: %s",
                                type(error).__name__,
                            )
                    for i, key in enumerate(batch_keys, start=batch_start):
                        if i % 5 == 4:
                            await asyncio.sleep(0)
                        try:
                            await self._sync_redis_key_to_file(
                                key, (meta, observed_at), file_reader, result
                            )
                        except Exception as e:
                            error_msg = f"Failed to sync key {key}: {e}"
                            result["errors"].append(error_msg)

            return result

        except Exception as e:
            result["errors"].append(f"Redis to file sync error: {e}")
            return result

    async def _sync_file_to_redis(self) -> dict[str, Any]:
        result = {"keys_synced": 0, "conflicts_resolved": 0, "errors": []}

        try:
            if not await self._should_attempt_redis():
                result["errors"].append(
                    f"Redis not available for sync: {self._last_redis_skip_reason}"
                )
                return result

            if self.file_backend is None:
                result["errors"].append("File backend not available for sync")
                return result

            candidates = [
                k
                for k in await self.file_backend.keys("*")
                if (not _is_sync_excluded(k) or _is_set_keyspace(k))
                and not k.startswith(_SYNC_RESTORE_EXCLUDED_SET_PREFIXES)
            ]
            meta = await self._redis_key_meta(candidates)

            for i, key in enumerate(candidates):
                if i % 5 == 4:
                    await asyncio.sleep(0)
                try:
                    async with self._webauthn_mirror_guard(key):
                        restored = await self._restore_missing_file_key(
                            key, meta.get(key)
                        )
                    result["keys_synced"] += restored

                except Exception as e:
                    error_msg = f"Failed to sync key {key}: {e}"
                    result["errors"].append(error_msg)

            return result

        except Exception as e:
            result["errors"].append(f"File to Redis sync error: {e}")
            return result

    async def _restore_missing_file_key(
        self, key: str, key_meta: tuple[str, int] | None
    ) -> bool:
        if key_meta is not None:
            if key_meta[0] != "none":
                return False
        elif _is_set_keyspace(key):
            return False
        elif await self.redis_backend.get(key) is not None:
            return False
        file_value, remaining = await self._file_value_with_ttl(key)
        if file_value is None:
            return False
        expire: int | None = None
        if remaining is not None and remaining >= 0:
            if remaining < 1:
                return False
            expire = -(-int(remaining * 1000) // 1000)
        if _is_set_keyspace(key):
            members = (
                list(file_value)
                if isinstance(file_value, (list, tuple, set))
                else [file_value]
            )
            if not members:
                return False
            if not await self.redis_backend.restore_set_if_absent(key, members, expire):
                return False
        elif not await self.redis_backend.set_nx(key, file_value, expire):
            if await self.redis_backend.exists(key):
                return False
            raise RuntimeError("Redis backend rejected restore write")
        get_module_logger(__name__).info(
            f"Sync restored missing key {key}: File -> Redis"
        )

        return True

    async def schedule_periodic_sync(self, interval_minutes: int = 30) -> bool:
        try:

            async def periodic_sync():
                while True:
                    try:
                        await asyncio.sleep(interval_minutes * 60)
                        sync_result = await self.perform_full_sync("bidirectional")

                        if not sync_result["success"]:
                            get_module_logger(__name__).warning(
                                f"Periodic sync had errors: {sync_result['errors']}"
                            )
                        else:
                            get_module_logger(__name__).info(
                                f"Periodic sync completed successfully: {sync_result['keys_synced']} keys"
                            )

                    except asyncio.CancelledError:
                        get_module_logger(__name__).info("Periodic sync cancelled")
                        break
                    except Exception as e:
                        get_module_logger(__name__).error(f"Periodic sync error: {e}")

            self._sync_task = asyncio.create_task(periodic_sync())
            get_module_logger(__name__).info(
                f"Periodic sync scheduled every {interval_minutes} minutes"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to schedule periodic sync: {e}")
            return False

    async def stop_periodic_sync(self) -> bool:
        try:
            if hasattr(self, "_sync_task") and self._sync_task:
                self._sync_task.cancel()
                try:
                    await self._sync_task
                except asyncio.CancelledError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                get_module_logger(__name__).info("Periodic sync stopped")
                return True
            return True
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to stop periodic sync: {e}")
            return False

    async def backup_to_file(self, *, archive_if_due: bool = False) -> bool:
        started = time.monotonic()
        get_module_logger(__name__).info("File backup cycle begin")
        try:
            if not (self.redis_backend and self.redis_backend.client is not None):
                get_module_logger(__name__).info("Redis not available, skipping backup")
                return True

            if self.file_backend is None:
                get_module_logger(__name__).warning(
                    "File backend not available, skipping backup"
                )
                return False

            save_archive = (
                self._create_due_encrypted_backup
                if archive_if_due
                else self._create_encrypted_backup
            )
            try:
                data_valid = await self._verify_redis_data_integrity()

                if not data_valid:
                    get_module_logger(__name__).error(
                        "Redis data integrity check failed - skipping backup to prevent corruption"
                    )
                    get_module_logger(__name__).warning(
                        "File backend data preserved - not overwritten with potentially corrupt Redis data"
                    )
                    await save_archive()
                    return False

                backup_count, failed_keys, collected, unchanged_snapshots = (
                    await self._mirror_backup_records()
                )

                if failed_keys:
                    get_module_logger(__name__).warning(
                        f"Backup completed with {len(failed_keys)} failed keys: {failed_keys[:10]}..."
                    )

                get_module_logger(__name__).info(
                    f"Backed up {backup_count} keys to file storage (failed: {len(failed_keys)})"
                )

                if unchanged_snapshots:
                    archive_ok = await save_archive(
                        data=collected, unchanged_snapshots=unchanged_snapshots
                    )
                else:
                    archive_ok = await save_archive(data=collected)

                return bool(archive_ok) and not failed_keys

            except Exception as e:
                get_module_logger(__name__).error(f"Backup to file failed: {e}")
                return False
        finally:
            get_module_logger(__name__).info(
                "File backup cycle end: elapsed_seconds=%.6f",
                time.monotonic() - started,
            )

    async def _create_due_encrypted_backup(
        self,
        data: dict[str, Any] | None = None,
        *,
        unchanged_snapshots: dict[str, tuple[Any | None, float | None]] | None = None,
    ) -> bool:
        async with self._backup_archive_lock:
            config = get_config().database
            if await asyncio.to_thread(
                _recent_encrypted_archive,
                Path(config.BACKUP_DIR),
                config.BACKUP_LIFECYCLE_MIN_INTERVAL_HOURS,
            ):
                get_module_logger(__name__).info(
                    "A recent encrypted database archive already exists"
                )
                return True
            return await self._create_encrypted_backup(
                data=data, unchanged_snapshots=unchanged_snapshots
            )

    async def _mirror_backup_records(
        self,
    ) -> tuple[
        int, list[str], dict[str, Any], dict[str, tuple[Any | None, float | None]]
    ]:
        all_keys = [
            k
            for k in await self.redis_backend.keys("*")
            if not _is_non_string_keyspace(k)
            and not k.startswith(_SESSION_BACKUP_EXCLUDED_PREFIXES)
        ]
        meta: dict[str, tuple[str, int]] = {}
        observed_at = time.monotonic()

        backup_count = 0
        failed_keys = []
        collected: dict[str, Any] = {}
        unchanged_snapshots: dict[str, tuple[Any | None, float | None]] = {}

        for i, key in enumerate(all_keys):
            if i % 256 == 0:
                observed_at = time.monotonic()
                meta = await self._redis_key_meta(all_keys[i : i + 256])
            try:
                async with self._webauthn_mirror_guard(key):
                    mirrored = await self._mirror_backup_record(
                        key, meta.get(key), observed_at, collected, unchanged_snapshots
                    )
                backup_count += mirrored
            except Exception as key_error:
                get_module_logger(__name__).error(
                    f"Failed to backup key {key}: {key_error}"
                )
                failed_keys.append(key)
        return backup_count, failed_keys, collected, unchanged_snapshots

    async def _mirror_backup_record(
        self,
        key: str,
        meta: tuple[str, int] | None,
        observed_at: float,
        collected: dict[str, Any],
        unchanged_snapshots: dict[str, tuple[Any | None, float | None]],
    ) -> bool:
        key_meta = self._aged_redis_meta(meta, observed_at)
        if key_meta is not None and (key_meta[0] != "string" or key_meta[1] == -2):
            return False

        value = await self.redis_backend.get(key)
        if value is None:
            return False
        if not isinstance(value, (dict, list, str, int, float, bool, bytes)):
            raise TypeError("Unsupported backup value type")

        key_meta = self._aged_redis_meta(meta, observed_at)
        if key_meta is not None and (key_meta[0] != "string" or key_meta[1] == -2):
            return False
        expire = (
            key_meta[1] / 1000 if key_meta is not None and key_meta[1] > 0 else None
        )
        collected[key] = value
        if not await self._file_set(key, value, expire, unchanged_snapshots):
            raise RuntimeError("File backend rejected backup write")
        return True

    async def snapshot_to_disk(self) -> bool:
        if not (self.redis_backend and self.redis_backend.client is not None):
            get_module_logger(__name__).info("Redis not available, skipping snapshot")
            return True
        try:
            client = self.redis_backend.client
            info = await client.info("persistence")
            before = info.get("rdb_last_save_time")
            try:
                await client.bgsave()
            except Exception as exc:
                if "in progress" not in str(exc).lower():
                    raise
            while True:
                info = await client.info("persistence")
                if info.get("rdb_last_save_time") != before:
                    return True
                if not info.get("rdb_bgsave_in_progress"):
                    status = str(info.get("rdb_last_bgsave_status", "")).lower()
                    return status == "ok"
                await asyncio.sleep(0.2)
        except Exception as e:
            get_module_logger(__name__).error(f"Redis snapshot (BGSAVE) failed: {e}")
            return False

    async def _verify_redis_data_integrity(self) -> bool:
        try:
            critical_prefixes = [
                "users:",
                "session:",
                "webauthn_credential:",
                "cert_ip_binding:",
                "ip_cert_binding:",
            ]
            found_critical = False

            for prefix in critical_prefixes:
                keys = await self.redis_backend.keys(f"{prefix}*")
                if keys and len(keys) > 0:
                    found_critical = True
                    test_key = keys[0]
                    test_value = await self.redis_backend.get(test_key)
                    if test_value is None:
                        get_module_logger(__name__).error(
                            f"Critical key {test_key} returned None - possible corruption"
                        )
                        return False

            if not found_critical:
                get_module_logger(__name__).warning(
                    "No critical data found in Redis - might be fresh install or corrupted"
                )
                return True

            get_module_logger(__name__).debug("Redis data integrity check passed")
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Redis data integrity verification failed: {e}"
            )
            return False

    async def _log_encryption_failure(
        self, key: str, failure_type: str, error_message: str
    ):
        await _log_encryption_failure_event(
            key=key,
            failure_type=failure_type,
            error_message=error_message,
            backend="database",
            is_sensitive=self._is_sensitive_key(key),
        )

    @staticmethod
    def _serialize_and_encrypt(backup_data: dict[str, Any], key: str) -> bytes:
        json_data = json.dumps(backup_data, indent=2, default=bytes_default)
        compressed_data = gzip.compress(json_data.encode())
        encrypted_data = CryptoUtils.encrypt_data(
            compressed_data.decode("latin-1"),
            key,
        )
        return encrypted_data.encode()

    async def _create_encrypted_backup(
        self,
        data: dict[str, Any] | None = None,
        *,
        unchanged_snapshots: dict[str, tuple[Any | None, float | None]] | None = None,
    ) -> bool:
        try:
            backup_dir = Path(get_config().database.BACKUP_DIR)
            backup_dir.mkdir(parents=True, exist_ok=True)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_filename = f"gadnet_backup_{timestamp}.json.gz.enc"
            backup_path = backup_dir / backup_filename

            backup_data: dict[str, Any] = {
                "backup_timestamp": datetime.now(UTC).isoformat(),
                "backup_version": "3.0.0",
                "expires_at": {},
                "data": {},
            }

            if self.file_backend is None or not callable(
                getattr(type(self.file_backend), "get_with_expiry", None)
            ):
                raise StorageError(
                    "Archive requires atomic file value/expiry snapshots"
                )
            archive_keys = (
                list(data) if data is not None else await self.file_backend.keys("*")
            )
            if unchanged_snapshots and (
                data is None or not unchanged_snapshots.keys() <= data.keys()
            ):
                raise StorageError("Unchanged snapshots must belong to this backup")
            reused = 0
            fresh = 0
            for key in archive_keys:
                if key.startswith(_DATABASE_ARCHIVE_EXCLUDED_PREFIXES):
                    continue
                if unchanged_snapshots is not None and key in unchanged_snapshots:
                    self.file_backend.validate_archive_snapshot(key)
                    value, deadline = unchanged_snapshots.pop(key)
                    reused += 1
                else:
                    value, deadline = await self.file_backend.get_with_expiry(key)
                    fresh += 1
                if value is None:
                    continue
                if deadline is not None and (
                    isinstance(deadline, bool)
                    or not isinstance(deadline, (int, float))
                    or not math.isfinite(deadline)
                    or deadline <= 0
                ):
                    raise StorageError(
                        "Archive source returned invalid absolute expiry"
                    )
                if deadline is not None and deadline <= time.time():
                    continue
                backup_data["data"][key] = _archive_dns_source_for_refetch(key, value)
                backup_data["expires_at"][key] = deadline

            get_module_logger(__name__).info(
                "Archive snapshot reuse: reused=%d fresh=%d", reused, fresh
            )

            if not get_config().security.ENCRYPT_REDIS_DATA:
                error_msg = "SECURITY POLICY VIOLATION: Backup encryption is MANDATORY. Cannot create unencrypted backups."
                get_module_logger(__name__).critical(error_msg)
                await self._log_encryption_failure(
                    "backup", "encryption_disabled", error_msg
                )
                raise SecurityError(error_msg)

            try:
                final_data = await asyncio.to_thread(
                    self._serialize_and_encrypt,
                    backup_data,
                    get_config().security.ENCRYPTION_KEY,
                )
                get_module_logger(__name__).info(
                    "Backup encrypted successfully (REQUIRED)"
                )
            except Exception as e:
                get_module_logger(__name__).critical(
                    f"SECURITY CRITICAL: Failed to encrypt backup: {e}"
                )
                await self._log_encryption_failure(
                    "backup", "backup_encryption_failed", str(e)
                )
                raise SecurityError(
                    f"Backup encryption failed: {e}. Cannot create unencrypted backup."
                )

            await asyncio.to_thread(_publish_encrypted_backup, backup_path, final_data)

            await self._cleanup_old_backups(backup_dir)

            get_module_logger(__name__).info(f"Encrypted backup created: {backup_path}")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create encrypted backup: {e}")
            return False

    async def _cleanup_old_backups(self, backup_dir: Path):
        try:
            if not backup_dir.exists():
                return

            retention_days = get_config().database.BACKUP_RETENTION_DAYS
            cutoff_time = datetime.now(UTC) - timedelta(days=retention_days)

            deleted_count = 0
            for backup_file in backup_dir.glob("gadnet_backup_*.json.gz.enc"):
                file_stat = backup_file.stat()
                file_time = datetime.fromtimestamp(file_stat.st_mtime, UTC)

                if file_time < cutoff_time:
                    backup_file.unlink()
                    deleted_count += 1

            if deleted_count > 0:
                get_module_logger(__name__).info(
                    f"Cleaned up {deleted_count} old backup files"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to cleanup old backups: {e}")

    async def restore_from_encrypted_backup(self, backup_path: Path) -> bool:
        try:
            if not backup_path.exists():
                get_module_logger(__name__).error(
                    f"Backup file not found: {backup_path}"
                )
                return False

            async with aiofiles.open(backup_path, "rb") as f:
                file_data = await f.read()

            if get_config().security.ENCRYPT_REDIS_DATA:
                try:
                    decrypted_data = CryptoUtils.decrypt_data(
                        file_data.decode(), get_config().security.ENCRYPTION_KEY
                    )
                    compressed_data = decrypted_data.encode("latin-1")
                except Exception as e:
                    get_module_logger(__name__).error(f"Failed to decrypt backup: {e}")
                    return False
            else:
                compressed_data = file_data

            try:
                json_data = gzip.decompress(compressed_data).decode()
            except Exception as e:
                get_module_logger(__name__).error(f"Failed to decompress backup: {e}")
                return False

            try:
                backup_data = json.loads(json_data, object_hook=bytes_object_hook)
            except Exception as e:
                get_module_logger(__name__).error(f"Failed to parse backup JSON: {e}")
                return False

            if not isinstance(backup_data, dict) or not isinstance(
                backup_data.get("data"), dict
            ):
                get_module_logger(__name__).error("Invalid backup file structure")
                return False

            expiries = backup_data.get("expires_at")
            if (
                backup_data.get("backup_version") != "3.0.0"
                or not isinstance(expiries, dict)
                or expiries.keys() != backup_data["data"].keys()
            ):
                get_module_logger(__name__).error(
                    "Backup lacks complete versioned expiry metadata; restoration refused before writes"
                )
                return False
            for deadline in expiries.values():
                if deadline is not None and (
                    isinstance(deadline, bool)
                    or not isinstance(deadline, (int, float))
                    or not math.isfinite(deadline)
                    or deadline <= 0
                ):
                    get_module_logger(__name__).error(
                        "Invalid backup expiry metadata; restoration refused before writes"
                    )
                    return False

            restored_count, failed_count = await self._restore_archive_records(
                backup_data["data"], expiries
            )
            get_module_logger(__name__).info(
                f"Restored {restored_count} keys from backup {backup_path} "
                f"(failed: {failed_count})"
            )
            return failed_count == 0

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to restore from backup: {e}")
            return False

    async def _restore_archive_records(
        self, data: dict[str, Any], expiries: dict[str, float | None]
    ) -> tuple[int, int]:
        restored_count = 0
        failed_count = 0
        for key, value in data.items():
            if key.startswith(_DATABASE_ARCHIVE_EXCLUDED_PREFIXES):
                continue
            try:
                deadline = expiries[key]
                if deadline is not None and deadline <= time.time():
                    continue
                options = {"expire_at": deadline} if deadline is not None else {}
                if not await self.set(
                    key, _archive_dns_source_for_refetch(key, value), **options
                ):
                    raise RuntimeError("Storage backend rejected restored value")
                restored_count += 1
            except Exception as exc:
                failed_count += 1
                get_module_logger(__name__).error(f"Failed to restore key {key}: {exc}")
        return restored_count, failed_count

    async def ping(self, *, primary_only: bool = False) -> bool:
        try:
            self._get_operation_lock()

            if await self._should_attempt_redis():
                try:
                    await self.redis_backend._connect()
                    await self.redis_backend.client.ping()
                    await self._record_redis_success()
                    get_module_logger(__name__).debug("Redis ping successful")
                    return True
                except Exception as e:
                    if isinstance(e, RuntimeError) and "Event loop is closed" in str(e):
                        get_module_logger(__name__).debug(
                            "Redis ping skipped: Event loop is closed"
                        )
                        return False
                    get_module_logger(__name__).warning(f"Redis ping failed: {e}")
                    await self._record_redis_failure()

            if primary_only or self.file_backend is None:
                return False
            return bool(await self.file_backend.ping())

        except Exception as e:
            get_module_logger(__name__).error(f"Database ping failed: {e}")
            return False

    async def comprehensive_health_check(self) -> dict[str, Any]:
        health_report = {
            "timestamp": datetime.now(UTC).isoformat(),
            "overall_status": "healthy",
            "components": {},
            "warnings": [],
            "errors": [],
            "recommendations": [],
        }

        try:
            from api.core.health.database import check_database_health

            overall_db_health = await check_database_health()
            health_report["components"]["database_operations"] = overall_db_health

            redis_status = await self._check_redis_health()
            health_report["components"]["redis"] = redis_status

            file_status = await self._check_file_health()
            health_report["components"]["file_backend"] = file_status

            cb_status = self.get_circuit_breaker_status()
            health_report["components"]["circuit_breaker"] = cb_status

            if get_config().security.ENCRYPT_REDIS_DATA:
                enc_stats = await self.get_encryption_statistics()
                health_report["components"]["encryption"] = enc_stats

            if not redis_status["available"] and cb_status["state"] == "open":
                health_report["overall_status"] = "degraded"
                health_report["warnings"].append(
                    "Redis unavailable - operating on file fallback"
                )
                health_report["recommendations"].append(
                    "Check Redis connectivity and logs"
                )

            if not file_status["available"]:
                health_report["overall_status"] = "critical"
                health_report["errors"].append(
                    "File backend unavailable - data persistence at risk"
                )
                health_report["recommendations"].append(
                    "Check file system permissions and disk space"
                )

            if (
                get_config().security.ENCRYPT_REDIS_DATA
                and enc_stats.get("encryption_coverage", 0) < 100
            ):
                health_report["warnings"].append(
                    f"Encryption coverage: {enc_stats.get('encryption_coverage', 0)}%"
                )
                health_report["recommendations"].append(
                    "Some sensitive data may not be encrypted"
                )

            get_module_logger(__name__).info(
                f"Database health check completed - Status: {health_report['overall_status']}"
            )
            return health_report

        except Exception as e:
            get_module_logger(__name__).error(f"Database health check failed: {e}")
            return {
                "timestamp": datetime.now(UTC).isoformat(),
                "overall_status": "error",
                "error": str(e),
                "components": {},
                "warnings": [],
                "errors": [f"Health check failed: {e!s}"],
                "recommendations": ["Check database connectivity and system logs"],
            }

    async def _check_redis_health(self) -> dict[str, Any]:
        try:
            if not self.use_redis:
                return {"available": False, "reason": "redis_disabled"}

            await self.redis_backend._connect()
            await self.redis_backend.client.ping()

            test_key = f"health_check:{int(time.time())}"
            await self.redis_backend.set(test_key, "test", expire=10)
            test_value = await self.redis_backend.get(test_key)
            await self.redis_backend.delete(test_key)

            return {
                "available": True,
                "ping_successful": True,
                "read_write_test": test_value == "test",
                "connection_pool_size": get_config().database.REDIS_MAX_CONNECTIONS,
            }

        except Exception as e:
            return {
                "available": False,
                "error": str(e),
                "ping_successful": False,
                "read_write_test": False,
            }

    async def _check_file_health(self) -> dict[str, Any]:
        try:
            data_dir = Path(get_config().database.DATA_DIR)
            return await asyncio.to_thread(_probe_file_backend, data_dir)

        except Exception as e:
            return {
                "available": False,
                "error": str(e),
                "directory_writable": False,
                "read_write_test": False,
            }

    def _is_sensitive_key(self, key: str) -> bool:
        return self.redis_backend._is_sensitive_key(key)

    def _get_encryption_level(self, key: str) -> str:
        return self.redis_backend._get_encryption_level(key)

    @property
    def client(self):
        import warnings

        warnings.warn(
            "UnifiedDatabase.client is deprecated. Use UnifiedDatabase methods "
            "(get, set, delete, pipeline, ping) instead of direct Redis client access.",
            DeprecationWarning,
            stacklevel=2,
        )
        if self.redis_backend and self.redis_backend.client:
            return self.redis_backend.client
        return None

    @property
    def sqlite_backend(self):
        import warnings

        warnings.warn(
            "UnifiedDatabase.sqlite_backend is deprecated. Use UnifiedDatabase methods "
            "(ping, comprehensive_health_check) instead of direct file backend access.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.file_backend

    def pipeline(self):
        return DatabasePipeline(self)

    async def increment(self, key: str, amount: int = 1) -> int:
        try:
            if await self._should_attempt_redis():
                try:
                    result = await self.redis_backend.incr(key, amount)
                    if result is not None:
                        await self._record_redis_success()
                        return result
                    await self._record_redis_failure()
                except Exception as e:
                    get_module_logger(__name__).warning(f"Redis increment failed: {e}")
                    await self._record_redis_failure()

            current = await self.get(key) or 0
            if isinstance(current, str):
                current = int(current)
            new_value = current + amount
            await self.set(key, new_value)
            return new_value

        except Exception as e:
            get_module_logger(__name__).error(f"Error incrementing key {key}: {e}")
            return 0

    def get_current_timestamp(self) -> str:
        return datetime.now(UTC).isoformat()

    async def rpush(self, key: str, *values: Any) -> int:
        try:
            if await self._should_attempt_redis():
                try:
                    result = await self.redis_backend.client.rpush(
                        key,
                        *[
                            json.dumps(v) if isinstance(v, (dict, list)) else v
                            for v in values
                        ],
                    )
                    await self._record_redis_success()
                    return result
                except Exception as e:
                    get_module_logger(__name__).warning(f"Redis rpush failed: {e}")
                    await self._record_redis_failure()

            current_list = await self.get(key) or []
            if not isinstance(current_list, list):
                current_list = [current_list]
            current_list.extend(values)
            await self.set(key, current_list)
            return len(current_list)

        except Exception as e:
            get_module_logger(__name__).error(f"Error in rpush for key {key}: {e}")
            return 0

    async def blpop(self, key: str, timeout: int = 0) -> tuple[str, Any] | None:
        try:
            if await self._should_attempt_redis():
                try:
                    result = await self.redis_backend.client.blpop(key, timeout=timeout)
                    await self._record_redis_success()
                    if result:
                        k, v = result
                        if isinstance(v, bytes):
                            v = v.decode("utf-8")
                        try:
                            v = json.loads(v)
                        except (json.JSONDecodeError, TypeError):
                            pass
                        return (k.decode("utf-8") if isinstance(k, bytes) else k, v)
                    return None
                except Exception as e:
                    get_module_logger(__name__).warning(f"Redis blpop failed: {e}")
                    await self._record_redis_failure()

            for _ in range(max(1, timeout)):
                current_list = await self.get(key)
                if isinstance(current_list, list) and current_list:
                    val = current_list.pop(0)
                    await self.set(key, current_list)
                    return (key, val)
                if timeout == 0:
                    await asyncio.sleep(1)
                else:
                    await asyncio.sleep(1)
            return None

        except Exception as e:
            get_module_logger(__name__).error(f"Error in blpop for key {key}: {e}")
            return None

    async def execute_lua(self, script: str, keys: list[str], args: list[str]) -> Any:
        if await self._should_attempt_redis():
            try:
                result = await self.redis_backend.execute_lua(script, keys, args)
                if result is not None:
                    await self._record_redis_success()
                return result
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Redis Lua script execution failed: {e}"
                )
                await self._record_redis_failure()
        return None


class DatabasePipeline:

    def __init__(self, db: "UnifiedDatabase"):
        self.db = db
        self.operations: list[dict[str, Any]] = []

    def get(self, key: str) -> "DatabasePipeline":
        self.operations.append({"op": "get", "key": key})
        return self

    def set(
        self, key: str, value: Any, expire: int | None = None
    ) -> "DatabasePipeline":
        self.operations.append(
            {"op": "set", "key": key, "value": value, "expire": expire}
        )
        return self

    def delete(self, key: str) -> "DatabasePipeline":
        self.operations.append({"op": "delete", "key": key})
        return self

    def sadd(self, key: str, *members: Any) -> "DatabasePipeline":
        self.operations.append({"op": "sadd", "key": key, "members": list(members)})
        return self

    def srem(self, key: str, *members: Any) -> "DatabasePipeline":
        self.operations.append({"op": "srem", "key": key, "members": list(members)})
        return self

    def expire(self, key: str, seconds: int) -> "DatabasePipeline":
        self.operations.append({"op": "expire", "key": key, "seconds": seconds})
        return self

    _GET_ONLY_PREFIXES: tuple[str, ...] = ()

    @classmethod
    def _batchable_get_key(cls, key: str) -> bool:
        if not cls._GET_ONLY_PREFIXES:
            return True
        key_str = key if isinstance(key, str) else str(key)
        return not key_str.startswith(cls._GET_ONLY_PREFIXES)

    async def _execute_get_batch(self, keys: list[str]) -> list[Any]:
        try:
            return await self.db.mget(keys)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Pipeline mget batch failed, falling back to sequential gets: {e}"
            )
            results: list[Any] = []
            for key in keys:
                try:
                    results.append(await self.db.get(key))
                except Exception as get_err:
                    get_module_logger(__name__).error(
                        f"Pipeline operation failed: {get_err}"
                    )
                    results.append(None)
            return results

    async def _execute_delete_batch(self, keys: list[str]) -> list[Any]:
        try:
            return list(await self.db.delete_many(keys))
        except Exception as e:
            get_module_logger(__name__).error(
                f"Pipeline delete batch failed, falling back to sequential: {e}"
            )
            results: list[Any] = []
            for key in keys:
                try:
                    results.append(await self.db.delete(key))
                except Exception as del_err:
                    get_module_logger(__name__).error(
                        f"Pipeline operation failed: {del_err}"
                    )
                    results.append(None)
            return results

    async def _execute_single(self, op: dict[str, Any]) -> Any:
        try:
            if op["op"] == "get":
                return await self.db.get(op["key"])
            if op["op"] == "set":
                return await self.db.set(
                    op["key"], op["value"], expire=op.get("expire")
                )
            if op["op"] == "delete":
                return await self.db.delete(op["key"])
            if op["op"] == "sadd":
                return await self.db.sadd(op["key"], *op["members"])
            if op["op"] == "srem":
                return await self.db.srem(op["key"], *op["members"])
            if op["op"] == "expire":
                return await self.db.expire(op["key"], op["seconds"])
            return None
        except Exception as e:
            get_module_logger(__name__).error(f"Pipeline operation failed: {e}")
            return None

    async def execute(self) -> list[Any]:
        results: list[Any] = []
        i = 0
        ops = self.operations
        n = len(ops)
        while i < n:
            op = ops[i]
            if op["op"] == "get" and self._batchable_get_key(op["key"]):
                j = i + 1
                while (
                    j < n
                    and ops[j]["op"] == "get"
                    and self._batchable_get_key(ops[j]["key"])
                ):
                    j += 1
                if j - i >= 2:
                    keys = [ops[k]["key"] for k in range(i, j)]
                    results.extend(await self._execute_get_batch(keys))
                    i = j
                    continue
            if op["op"] == "delete":
                j = i + 1
                while j < n and ops[j]["op"] == "delete":
                    j += 1
                if j - i >= 2:
                    keys = [ops[k]["key"] for k in range(i, j)]
                    results.extend(await self._execute_delete_batch(keys))
                    i = j
                    continue
            results.append(await self._execute_single(op))
            i += 1
        self.operations.clear()
        return results


_db_instance = None


def get_db():
    global _db_instance
    if _db_instance is None:
        try:
            from .startup_state import StartupPhase, get_phase

            current_phase = get_phase()
            if current_phase.value < StartupPhase.CONFIG_READY.value:
                get_module_logger(__name__).critical(
                    "❌ CRITICAL: Database accessed before config is ready!"
                )
                get_module_logger(__name__).critical(
                    f"   Current phase: {current_phase.name}"
                )
                get_module_logger(__name__).critical(
                    f"   Required phase: {StartupPhase.CONFIG_READY.name}"
                )
                get_module_logger(__name__).critical(
                    "   Database needs config for Redis connection settings"
                )
                raise RuntimeError(
                    f"Database accessed too early! Current phase: {current_phase.name}, "
                    f"Required: {StartupPhase.CONFIG_READY.name}. "
                    f"Config must be initialized before database."
                )
        except ImportError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        _db_instance = UnifiedDatabase()
    return _db_instance


class _LazyDbProxy:

    __slots__ = ()

    def __getattr__(self, name: str):
        real = _db_instance
        if real is None:
            raise RuntimeError(
                f"api.core.database.db.{name} accessed before initialization. "
                "main.py must call database.set_db(database.get_db()) (or a "
                "test fixture must call set_db()) before first use."
            )
        return getattr(real, name)

    def __setattr__(self, name: str, value) -> None:
        real = _db_instance
        if real is None:
            raise RuntimeError(
                f"api.core.database.db.{name} assigned before initialization."
            )
        setattr(real, name, value)

    def __delattr__(self, name: str) -> None:
        real = _db_instance
        if real is None:
            raise RuntimeError(
                f"api.core.database.db.{name} deleted before initialization."
            )
        delattr(real, name)

    def __bool__(self) -> bool:
        return _db_instance is not None

    def __repr__(self) -> str:
        if _db_instance is None:
            return "<api.core.database.db: NOT INITIALIZED>"
        return f"<api.core.database.db proxy → {_db_instance!r}>"


def set_db(instance) -> None:
    global _db_instance
    _db_instance = instance


def is_db_initialized() -> bool:
    return _db_instance is not None


db: "UnifiedDatabase" = _LazyDbProxy()
