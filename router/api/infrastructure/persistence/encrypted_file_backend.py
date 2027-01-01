#!/usr/bin/env python3

import asyncio
import base64
import builtins
import contextvars
import copy
import fnmatch
import hashlib
import json
import math
import os
import re
import secrets
import stat
import tempfile
import time
import uuid
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import AsyncExitStack, asynccontextmanager
from datetime import UTC, datetime
from functools import partial
from itertools import islice
from pathlib import Path
from typing import Any

import aiofiles

from ...core.config import _get_system_value, get_config
from ...core.database import StorageBackend
from ...core.db_utils.bytes_json import bytes_object_hook, sync_values_equal
from ...core.exceptions import StorageError
from ...infrastructure.logging.logger_factory import get_module_logger
from ..security.crypto_utils import CryptoUtils

_audit_silent_logger = get_module_logger(__name__)

_FILE_LOCKS_BY_LOOP: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, weakref.WeakValueDictionary[str, asyncio.Lock]
] = weakref.WeakKeyDictionary()
_BROWSER_SESSION_SCAN = "browser:session:*"
_BROWSER_SCAN_CACHE_LIMIT = 4096
_DirectoryRevision = tuple[tuple[Path, int, int, int, int], ...]


_SPOOL_STALE_SECONDS = 600
_FileIdentity = tuple[int, int, int]

REQUIRED_SUBDIRS = ("general", "users", "devices", "zones", "sessions", ".tmp")

LBU_EXCLUDED_BUCKETS = frozenset({"session", "device-cache"})


def _small_archive_record(value: Any, budget: list[int], depth: int = 0) -> bool:
    budget[0] -= 1
    if budget[0] < 0 or depth > 16:
        return False
    kind = type(value)
    if kind in (str, bytes, int, float, bool, type(None)):
        return True
    if kind is dict:
        if len(value) * 2 > budget[0]:
            return False
        return all(
            type(key) is str
            and _small_archive_record(key, budget, depth + 1)
            and _small_archive_record(item, budget, depth + 1)
            for key, item in value.items()
        )
    if kind in (list, tuple):
        if len(value) > budget[0]:
            return False
        return all(_small_archive_record(item, budget, depth + 1) for item in value)
    return False


async def _freeze_archive_record(record: Any) -> Any:
    if _small_archive_record(record, [128]):
        return copy.deepcopy(record)
    return await asyncio.to_thread(copy.deepcopy, record)


def _describe_path(path: Path) -> str:
    try:
        if not path.exists():
            parent = path.parent
            if not parent.exists():
                return f"missing (parent {parent} missing too)"
            try:
                st = parent.stat()
                return (
                    f"missing; parent {parent} is uid={st.st_uid} gid={st.st_gid} "
                    f"mode={oct(st.st_mode & 0o7777)}"
                )
            except OSError as exc:
                return f"missing; parent {parent} unreadable: {exc}"
        st = path.stat()
        kind = "directory" if path.is_dir() else "non-directory"
        return (
            f"{kind} uid={st.st_uid} gid={st.st_gid} "
            f"mode={oct(st.st_mode & 0o7777)}"
        )
    except OSError as exc:
        return f"unstatable: {exc}"


class EncryptedFileBackend(StorageBackend):

    def __init__(self, data_dir: Path | None = None):
        if data_dir:
            self.data_dir = data_dir / "encrypted"
        else:
            try:
                cfg = get_config()
                self.data_dir = Path(cfg.database.DATA_DIR) / "encrypted"
            except (RuntimeError, AttributeError):
                self.data_dir = Path("./data") / "encrypted"

        self.spool_dir = self.data_dir / ".tmp"
        self._expiry_sweep: Iterator[Path] | None = None

        self._prepare_storage_directories()
        self._check_storage_write_access(self.data_dir / "general")
        self._check_storage_write_access(self.spool_dir)
        self._sweep_storage_spool()

        self._memory_cache: dict[str, dict[str, Any]] = {}
        self._browser_scan_cache: tuple[_DirectoryRevision, tuple[Path, ...]] | None = (
            None
        )
        self._failed_files: set[str] = set()
        self.crypto = CryptoUtils()

        self._file_locks: weakref.WeakValueDictionary[str, asyncio.Lock] = (
            weakref.WeakValueDictionary()
        )
        self._locks_lock: asyncio.Lock | None = None
        self._locks_loop: asyncio.AbstractEventLoop | None = None

        self._dir_recovery_lock: asyncio.Lock | None = None
        self._recovered_dirs: set[str] = set()

        self._encryption_key = None
        self._keys_derived = False
        self._key_mismatch_detected = False
        self._health_probe_at = float("-inf")
        self._health_probe_ok = False
        self._health_probe_future: asyncio.Future[bool] | None = None
        self._init_encryption_key()

        get_module_logger(__name__).info(
            "Encrypted file backend initialized with AES-256-GCM"
        )

    @staticmethod
    def _ensure_shared_dir_mode(path: Path, mode: int = 0o2770) -> bool:
        st = path.stat()
        current_mode = stat.S_IMODE(st.st_mode)
        if current_mode == mode:
            return True
        try:
            os.chmod(path, mode)
            return True
        except PermissionError:
            if (current_mode & 0o007) == 0 and os.access(
                path, os.R_OK | os.W_OK | os.X_OK
            ):
                return True
            raise

    def _prepare_storage_directories(self) -> None:
        logger = get_module_logger(__name__)
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            self._fix_directory_permissions_with_doas(self.data_dir)

        for subdir in REQUIRED_SUBDIRS:
            try:
                (self.data_dir / subdir).mkdir(parents=True, exist_ok=True)
            except PermissionError:
                self._fix_directory_permissions_with_doas(self.data_dir / subdir)

        try:
            self._ensure_shared_dir_mode(self.data_dir, 0o2770)
        except FileNotFoundError as e:
            logger.warning(
                f"Encrypted store root {self.data_dir} does not exist: {e} "
                f"[{_describe_path(self.data_dir)}]"
            )
        except PermissionError as e:
            logger.warning(
                f"Could not set directory permissions on {self.data_dir}: {e}"
            )
            self._fix_directory_permissions_with_doas(self.data_dir)
        for subdir in REQUIRED_SUBDIRS:
            target = self.data_dir / subdir
            try:
                self._ensure_shared_dir_mode(target, 0o2770)
            except FileNotFoundError:
                try:
                    target.mkdir(parents=True, exist_ok=True)
                    self._ensure_shared_dir_mode(target, 0o2770)
                except OSError as mk_err:
                    logger.warning(
                        f"Could not create {target}: {mk_err} "
                        f"[{_describe_path(target)}]"
                    )
                    self._fix_directory_permissions_with_doas(target)
            except PermissionError as e:
                logger.warning(f"Could not set directory permissions on {target}: {e}")
                self._fix_directory_permissions_with_doas(target)

    @staticmethod
    def _probe_storage_write(test_file: Path) -> None:
        test_file.touch()
        test_file.unlink()

    def _check_storage_write_access(self, probe_dir: Path) -> None:
        logger = get_module_logger(__name__)
        test_file = probe_dir / ".write_test"
        try:
            self._probe_storage_write(test_file)
            return
        except OSError as e:
            first_error = e

        try:
            probe_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            self._fix_directory_permissions_with_doas(probe_dir)
        except OSError as mk_err:
            logger.debug(f"mkdir during write probe of {probe_dir} failed: {mk_err}")

        try:
            self._probe_storage_write(test_file)
        except OSError as e:
            if isinstance(e, FileNotFoundError):
                remedy = (
                    f"mkdir -p {probe_dir} && "
                    f"chown -R gadnet:gadnet {self.data_dir}"
                )
            else:
                remedy = f"chown -R gadnet:gadnet {self.data_dir}"
            logger.critical(
                f"WRITE ACCESS DENIED to {probe_dir}: {e} "
                f"[{_describe_path(probe_dir)}]. Fix: {remedy}"
            )
        else:
            logger.warning(
                f"Write probe of {probe_dir} initially failed "
                f"({first_error}); recreated the directory and recovered."
            )

    def _sweep_storage_spool(self) -> None:
        cutoff = time.time() - _SPOOL_STALE_SECONDS
        try:
            if self.spool_dir.is_dir():
                for stale in self.spool_dir.iterdir():
                    if stale.is_file():
                        try:
                            if stale.stat().st_mtime < cutoff:
                                stale.unlink()
                        except OSError as _silent_err:
                            _audit_silent_logger.debug(
                                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                            )
        except OSError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

    async def ping(self) -> bool:
        if self._key_mismatch_detected:
            return False
        cache_seconds = max(
            0.0, float(_get_system_value("FILE_HEALTH_CACHE_SECONDS", "5", float))
        )
        if time.monotonic() - self._health_probe_at < cache_seconds:
            return self._health_probe_ok
        try:
            timeout = float(
                _get_system_value("DATABASE_HEALTH_TIMEOUT_SECONDS", "2", float)
            )
            future = self._health_probe_future
            if future is None:
                context = contextvars.copy_context()
                future = asyncio.get_running_loop().run_in_executor(
                    None, context.run, self._probe_storage
                )
                self._health_probe_future = future
                future.add_done_callback(self._remember_health_probe)
            ready = await asyncio.wait_for(asyncio.shield(future), timeout=timeout)
            self._remember_health_probe(future)
            return ready and not self._key_mismatch_detected
        except Exception:
            return False

    def _remember_health_probe(self, future: asyncio.Future[bool]) -> None:
        if self._health_probe_future is not future:
            return
        self._health_probe_future = None
        if future.cancelled():
            self._health_probe_ok = False
        else:
            try:
                self._health_probe_ok = (
                    future.result() and not self._key_mismatch_detected
                )
            except Exception:
                get_module_logger(__name__).warning(
                    "Encrypted storage health probe failed", exc_info=True
                )
                self._health_probe_ok = False
        self._health_probe_at = time.monotonic()

    def _probe_storage(self) -> bool:
        access = os.R_OK | os.W_OK | os.X_OK
        if not all(
            path.is_dir() and os.access(path, access)
            for path in (self.data_dir, self.spool_dir, self.data_dir / "general")
        ):
            return False
        value = {"health": uuid.uuid4().hex}
        with tempfile.TemporaryFile(dir=self.spool_dir) as probe:
            probe.write(self.seal(value))
            probe.flush()
            probe.seek(0)
            return bool(self.unseal(probe.read()) == value)

    @staticmethod
    def _blocked_ancestors(dir_path: Path) -> list[Path]:
        blocked: list[Path] = []
        for parent in list(dir_path.parents)[:8]:
            if parent == parent.parent:
                break
            try:
                if os.access(parent, os.X_OK):
                    break
            except OSError:
                break
            blocked.append(parent)
        blocked.reverse()
        return blocked

    @staticmethod
    def _fix_directory_permissions_with_doas(dir_path: Path) -> bool:
        try:
            import subprocess

            from api.infrastructure.system.privileged import (
                priv_chmod,
                priv_chown,
            )

            for ancestor in EncryptedFileBackend._blocked_ancestors(dir_path):
                try:
                    priv_chown("gadnet:gadnet", str(ancestor), recursive=False)
                    priv_chmod("2770", str(ancestor))
                    get_module_logger(__name__).info(
                        "Made ancestor traversable for gadnet: %s", ancestor
                    )
                except Exception as ancestor_err:
                    get_module_logger(__name__).warning(
                        "Could not make ancestor %s traversable: %s",
                        ancestor,
                        ancestor_err,
                    )

            subprocess.run(
                ["doas", "/bin/mkdir", "-p", str(dir_path)],
                check=True,
                timeout=5,
            )
            priv_chown("gadnet:gadnet", str(dir_path), recursive=False)
            priv_chmod("2770", str(dir_path))
            if not Path(str(dir_path)).is_dir():
                get_module_logger(__name__).error(
                    "Privileged dir-fix completed but %s is still not a visible "
                    "directory: %s (running as uid=%s gid=%s)",
                    dir_path,
                    _describe_path(Path(str(dir_path))),
                    os.getuid() if hasattr(os, "getuid") else "n/a",
                    os.getgid() if hasattr(os, "getgid") else "n/a",
                )
                return False
            get_module_logger(__name__).info(
                f"Fixed directory permissions via gadnet-priv: {dir_path}"
            )
            return True
        except Exception as doas_err:
            get_module_logger(__name__).error(
                f"Privileged dir-fix fallback failed for {dir_path}: {doas_err}"
            )
            return False

    @property
    def encryption_key(self):
        if not self._keys_derived:
            self._init_encryption_key()
        if self._encryption_key is None:
            raise RuntimeError("Encryption key not available - environment not loaded")
        return self._encryption_key

    def _init_encryption_key(self) -> None:
        logger = get_module_logger(__name__)
        try:
            from api.core.startup_state import StartupPhase, get_phase

            current_phase = get_phase()
            if current_phase.value < StartupPhase.ENV_LOADED.value:
                logger.debug(
                    f"Environment loading (phase={current_phase.name}); deferring "
                    "file encryption key initialization until ENV_LOADED"
                )
                self._encryption_key = None
                self._keys_derived = False
                return

            base_key = self._resolve_encryption_secret(
                "ZT_FILE_ENCRYPTION_KEY", lambda: secrets.token_urlsafe(32)
            )
            salt_env = self._resolve_encryption_secret(
                "ZT_FILE_STORAGE_SALT",
                lambda: base64.b64encode(secrets.token_bytes(32)).decode(),
            )
            try:
                salt = base64.b64decode(salt_env)
            except Exception:
                raise RuntimeError("ZT_FILE_STORAGE_SALT must be base64 encoded")

            self._encryption_key = self.crypto.derive_key(
                base_key.encode(), salt=salt, iterations=600000
            )
            if len(self._encryption_key) < 32:
                raise ValueError("Encryption key too short - minimum 32 bytes required")

            self._keys_derived = True
            logger.info("File encryption key initialized successfully")
            self._verify_or_create_key_canary()

        except Exception as exc:
            logger.critical(f"Failed to initialize encryption key: {exc}")
            raise RuntimeError("Cannot start with insecure file storage") from exc

    def _resolve_encryption_secret(self, name: str, generate: Callable[[], str]) -> str:
        value = os.getenv(name)
        if value:
            return value

        logger = get_module_logger(__name__)
        value = self._read_env_var_from_file(name)
        if value:
            from .secret_persistence import _set_env_secret

            _set_env_secret(name, value)
            logger.warning(f"Loaded {name} from config file (env fallback)")
            return value

        from api.startup.first_boot import is_first_boot

        if not is_first_boot():
            raise RuntimeError(
                f"Missing required environment variable: {name}. "
                "This is a subsequent boot - auto-generation is disabled. "
                "Please run: python scripts/setup/generate-secure-env.py --regenerate-secrets"
            )

        value = generate()
        logger.info(f"First boot detected: Auto-generating {name}")
        try:
            from .secret_persistence import persist_secret_to_env

            persist_secret_to_env(name, value)
        except Exception as exc:
            logger.error(f"Failed to persist {name} on first boot: {exc}")
            raise RuntimeError(
                f"FIRST BOOT ERROR: Failed to generate and persist {name}: {exc}"
            ) from exc
        logger.warning(f"Auto-generated and persisted {name} during first boot")
        return value

    def _read_env_var_from_file(self, var_name: str) -> str | None:
        dev_override = os.environ.get("GADNET_DEV_ENV_FILE")
        paths = (
            (Path(dev_override),)
            if dev_override
            else (Path("/etc/gadnet/config.env"), Path(".env"))
        )
        for path in paths:
            try:
                lines = path.read_text().splitlines()
            except (OSError, UnicodeError):
                continue
            for line in lines:
                line = line.strip()
                if line.startswith(f"{var_name}=") and not line.startswith("#"):
                    return line.split("=", 1)[1].strip().strip('"').strip("'")
        return None

    def _verify_or_create_key_canary(self):
        canary_path = self.data_dir / ".key_canary.enc"
        canary_value = b"GADNET_KEY_CANARY_OK"
        logger = get_module_logger(__name__)

        try:
            if canary_path.exists():
                with open(canary_path, "rb") as f:
                    encrypted_canary = f.read()
                if encrypted_canary:
                    try:
                        canary_str = (
                            encrypted_canary.decode()
                            if isinstance(encrypted_canary, bytes)
                            else encrypted_canary
                        )
                        decrypted = self.crypto.decrypt_data(
                            canary_str, self._encryption_key
                        )
                        if isinstance(decrypted, str):
                            decrypted = decrypted.encode()
                        if decrypted == canary_value:
                            logger.info(
                                "Key canary verified — encryption key matches previous boot"
                            )
                        else:
                            self._key_mismatch_detected = True
                            logger.critical(
                                "KEY CANARY MISMATCH: Decrypted value differs. "
                                "Encryption key has changed since last boot. "
                                "All existing .enc files will be UNREADABLE. "
                                "Check ZT_FILE_ENCRYPTION_KEY and ZT_FILE_STORAGE_SALT."
                            )
                    except Exception:
                        self._key_mismatch_detected = True
                        logger.critical(
                            "KEY CANARY DECRYPTION FAILED: Cannot decrypt canary file. "
                            "Encryption key has changed since last boot. "
                            "All existing .enc files will be UNREADABLE. "
                            "Check ZT_FILE_ENCRYPTION_KEY and ZT_FILE_STORAGE_SALT."
                        )
            else:
                encrypted_canary = self.crypto.encrypt_data(
                    canary_value, self._encryption_key
                )
                with open(canary_path, "wb") as f:
                    f.write(
                        encrypted_canary.encode()
                        if isinstance(encrypted_canary, str)
                        else encrypted_canary
                    )
                try:
                    os.chmod(canary_path, 0o660)
                except PermissionError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                logger.info("Key canary created for future encryption key verification")
        except Exception as e:
            logger.warning(f"Key canary check failed (non-fatal): {e}")

    def _encrypted_record_path(self, key: str) -> Path:
        safe_key = key.replace(":", "_").replace("/", "_")

        if len(safe_key) > 200:
            key_hash = hashlib.sha256(safe_key.encode()).hexdigest()
            prefix = safe_key[:40]
            safe_key = f"{prefix}_{key_hash}"

        if key.startswith("users:"):
            category_dir = self.data_dir / "users"
        elif key.startswith("devices:"):
            category_dir = self.data_dir / "devices"
        elif (
            key.startswith("session:")
            or key.startswith("refresh_token:")
            or key.startswith("access_token:")
        ):
            category_dir = self.data_dir / "session"
        elif key.startswith("device_info:"):
            category_dir = self.data_dir / "device-cache"
        elif key.startswith("policies:"):
            category_dir = self.data_dir / "policies"
        elif key.startswith("emergency_"):
            category_dir = self.data_dir / "emergency"
        else:
            category_dir = self.data_dir / "general"

        return category_dir / f"{safe_key}.enc"

    def _get_file_path(self, key: str) -> Path:
        path = self._encrypted_record_path(key)
        category_dir = path.parent
        try:
            category_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            self._fix_directory_permissions_with_doas(category_dir)
        try:
            self._ensure_shared_dir_mode(category_dir, 0o2770)
        except PermissionError:
            get_module_logger(__name__).debug(
                f"Could not set permissions on {category_dir}"
            )

        return path

    def _make_spool_temp_path(self, file_path: Path) -> Path:
        try:
            self.spool_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            self._fix_directory_permissions_with_doas(self.spool_dir)
        return self.spool_dir / f"{file_path.stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp"

    def _get_locks_lock(self) -> asyncio.Lock:
        try:
            current_loop = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None

        if (
            self._locks_lock is None
            or getattr(self, "_locks_loop", None) is not current_loop
        ):
            self._locks_lock = asyncio.Lock()
            self._locks_loop = current_loop
            self._file_locks = (
                _FILE_LOCKS_BY_LOOP.setdefault(
                    current_loop, weakref.WeakValueDictionary()
                )
                if current_loop is not None
                else weakref.WeakValueDictionary()
            )

        return self._locks_lock

    async def _get_file_lock(self, file_path: Path) -> asyncio.Lock:
        file_key = os.path.normcase(os.path.abspath(file_path))

        async with self._get_locks_lock():
            file_lock = self._file_locks.get(file_key)
            if file_lock is None:
                file_lock = asyncio.Lock()
                self._file_locks[file_key] = file_lock
            return file_lock

    def _bytes_serializer(self, obj: Any) -> Any:
        from ...core.db_utils.bytes_json import bytes_default

        return bytes_default(obj)

    def _encrypt_data_sync(self, data: Any) -> str:
        try:
            json_data = json.dumps(
                data, default=self._bytes_serializer, separators=(",", ":")
            )

            encrypted_data = self.crypto.encrypt_data(json_data, self.encryption_key)

            return encrypted_data

        except Exception as e:
            get_module_logger(__name__).error(f"Data encryption failed: {e}")
            raise

    async def _encrypt_data(self, data: Any) -> str:
        return await asyncio.to_thread(self._encrypt_data_sync, data)

    def _bytes_deserializer(self, dct: dict) -> Any:
        return bytes_object_hook(dct)

    def _decrypt_data_sync(self, encrypted_data: bytes) -> Any:
        if self._key_mismatch_detected:
            raise RuntimeError(
                "Encryption key mismatch detected — cannot decrypt data. "
                "Check ZT_FILE_ENCRYPTION_KEY and ZT_FILE_STORAGE_SALT."
            )

        try:
            plaintext = self.crypto.decrypt_data(encrypted_data, self.encryption_key)

            if isinstance(plaintext, bytes):
                json_str = plaintext.decode("utf-8")
            else:
                json_str = plaintext

            data = json.loads(json_str, object_hook=self._bytes_deserializer)

            return data

        except Exception as e:
            get_module_logger(__name__).error(f"Data decryption failed: {e}")
            raise

    def seal(self, data: Any) -> bytes:
        return self._encrypt_data_sync(data).encode()

    def unseal(self, blob: bytes) -> Any:
        return self._decrypt_data_sync(blob)

    async def _decrypt_data(self, encrypted_data: bytes) -> Any:
        return await asyncio.to_thread(self._decrypt_data_sync, encrypted_data)

    async def _load_encrypted_file(self, file_path: Path) -> Any | None:
        if self._key_mismatch_detected:
            get_module_logger(__name__).debug(
                f"Skipping load of {file_path}: encryption key mismatch detected"
            )
            return None

        file_key = str(file_path)
        if file_key in self._failed_files:
            return None

        if not file_path.exists():
            return None

        file_lock = await self._get_file_lock(file_path)
        async with file_lock:
            return await self._load_encrypted_file_unlocked(file_path)

    def _read_decrypt_file_sync(self, file_path: Path) -> Any | None:
        encrypted_data = file_path.read_bytes()
        if not encrypted_data:
            return None
        return self._decrypt_data_sync(encrypted_data)

    @staticmethod
    async def _run_locked_file_io(function: Callable[..., Any], *args: Any) -> Any:
        worker = asyncio.create_task(asyncio.to_thread(function, *args))
        try:
            return await asyncio.shield(worker)
        except asyncio.CancelledError:
            while not worker.done():
                try:
                    await asyncio.shield(worker)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break
            if not worker.cancelled():
                error = worker.exception()
                if error is not None:
                    get_module_logger(__name__).warning(
                        "File I/O failed while draining cancelled operation: %s",
                        type(error).__name__,
                    )
            raise

    def _read_key_batch_sync(
        self, paths: list[Path], strict: bool = False
    ) -> list[tuple[Path, Any, Exception | None]]:
        loaded: list[tuple[Path, Any, Exception | None]] = []
        for path in paths:
            try:
                if self._key_mismatch_detected and not strict:
                    loaded.append((path, None, None))
                    continue
                data = self._read_decrypt_file_sync(path)
                if strict and data is None and path.exists():
                    raise ValueError("Encrypted key file could not be read")
                snapshot = (
                    {k: v if k.endswith(":expires") else None for k, v in data.items()}
                    if isinstance(data, dict)
                    else bool(data)
                )
                loaded.append((path, snapshot, None))
                del data
            except Exception as error:
                if strict:
                    if isinstance(error, FileNotFoundError):
                        continue
                    raise
                loaded.append((path, None, error))
                break
        return loaded

    async def _load_key_batch(
        self, paths: list[Path], *, strict: bool = False
    ) -> list[tuple[Path, Any]]:
        if self._key_mismatch_detected and not strict:
            return []
        active = (
            paths
            if strict
            else [p for p in paths if str(p) not in self._failed_files and p.exists()]
        )
        async with AsyncExitStack() as stack:
            for path in sorted(set(active)):
                await stack.enter_async_context(await self._get_file_lock(path))
            if strict:
                loaded = await self._run_locked_file_io(
                    self._read_key_batch_sync, active, True
                )
                return [(path, data) for path, data, _ in loaded]
            result = []
            offset = 0
            while offset < len(active):
                loaded = await self._run_locked_file_io(
                    self._read_key_batch_sync, active[offset:]
                )
                if not loaded:
                    raise RuntimeError("Encrypted key batch made no progress")
                for path, data, error in loaded:
                    result.append(
                        (
                            path,
                            await self._load_encrypted_file_unlocked(
                                path, _preloaded=(data, error)
                            ),
                        )
                    )
                offset += len(loaded)
            return result

    async def _load_encrypted_file_unlocked(
        self,
        file_path: Path,
        *,
        _preloaded: tuple[Any, Exception | None] | None = None,
    ) -> Any | None:
        file_key = str(file_path)

        if _preloaded is None and not file_path.exists():
            return None

        try:
            if _preloaded is not None:
                data, error = _preloaded
                if error is not None:
                    raise error
                return data
            return await self._run_locked_file_io(
                self._read_decrypt_file_sync, file_path
            )

        except FileNotFoundError:
            get_module_logger(__name__).debug(
                f"Encrypted file not present at load time: {file_path}"
            )
            return None
        except Exception as e:
            import traceback

            get_module_logger(__name__).error(
                f"Error loading encrypted file {file_path}: {type(e).__name__}: {e}\n"
                f"{traceback.format_exc()}"
            )
            self._failed_files.add(file_key)

            dir_key = str(file_path.parent)
            dir_was_recovered = dir_key in self._recovered_dirs

            try:
                from ..system.lbu_debounce import lbu_commit_guard
                from ..system.lbu_store_lock import store_mutation_guard

                async with lbu_commit_guard(), store_mutation_guard():
                    if file_path.exists():
                        if dir_was_recovered:
                            file_path.unlink(missing_ok=True)
                            self._failed_files.discard(file_key)
                            get_module_logger(__name__).warning(
                                f"Removed stale encrypted file after dir recovery: {file_path}"
                            )
                        else:
                            backup_path = file_path.with_suffix(".enc.bak")
                            if backup_path.exists():
                                backup_path.unlink(missing_ok=True)
                            file_path.rename(backup_path)
                            self._failed_files.discard(file_key)
                            get_module_logger(__name__).warning(
                                f"Moved corrupted encrypted file to backup: {backup_path}"
                            )
                    else:
                        get_module_logger(__name__).debug(
                            f"Corrupted file already removed by another task: {file_path}"
                        )
            except OSError as move_err:
                get_module_logger(__name__).error(
                    f"Failed to backup corrupted file {file_path}: {move_err}"
                )
            return None

    def _write_atomic_sync(
        self, temp_path: Path, file_path: Path, payload: bytes
    ) -> None:
        with open(temp_path, "wb") as f:
            f.write(payload)
        try:
            os.chmod(temp_path, 0o660)
        except PermissionError as e:
            get_module_logger(__name__).warning(
                f"Could not set file permissions on {temp_path}: {e}"
            )
        os.replace(str(temp_path), str(file_path))

    async def _save_encrypted_file(self, file_path: Path, data: Any) -> bool:
        file_lock = await self._get_file_lock(file_path)

        async with file_lock:
            return await self._save_encrypted_file_unlocked(file_path, data)

    def _prepare_save_directory_sync(self, file_path: Path) -> bool:
        try:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            self._ensure_shared_dir_mode(file_path.parent, 0o2770)
        except PermissionError as e:
            get_module_logger(__name__).warning(
                f"Cannot create/access directory {file_path.parent}: {e}. Trying doas fallback..."
            )
            if not self._fix_directory_permissions_with_doas(file_path.parent):
                get_module_logger(__name__).error(
                    f"Cannot create directory {file_path.parent} even with doas. Fix: chown -R gadnet:gadnet {self.data_dir}"
                )
                return False
        if not file_path.parent.exists():
            get_module_logger(__name__).error(
                f"Directory {file_path.parent} missing after mkdir"
            )
            return False
        return True

    @staticmethod
    def _cleanup_save_spool_sync(temp_path: Path) -> None:
        try:
            if temp_path.exists():
                temp_path.unlink()
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    def _prepare_recovered_directory_sync(self, file_path: Path) -> bool:
        parent = file_path.parent
        if not parent.exists():
            get_module_logger(__name__).warning(
                f"Directory {parent} still missing after recovery, running doas mkdir again"
            )
            if not self._fix_directory_permissions_with_doas(parent):
                get_module_logger(__name__).error(
                    f"Second doas recovery failed for {parent}"
                )
                return False
        try:
            os.stat(str(parent))
            parent_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        except OSError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        if not parent.is_dir() or not os.access(str(parent), os.W_OK):
            get_module_logger(__name__).error(
                f"Directory {parent} not writable after recovery (is_dir={parent.is_dir()}, writable={os.access(str(parent), os.W_OK)})"
            )
            return False
        return True

    @staticmethod
    def _save_failure_details_sync(file_path: Path) -> str:
        forensic = ""
        try:
            p = file_path.parent
            if p.exists():
                st = p.stat()
                try:
                    entries = sorted(e.name for e in p.iterdir())[:20]
                except OSError:
                    entries = ["<iterdir failed>"]
                forensic = f" parent_exists=True mode={oct(st.st_mode)} uid={st.st_uid} gid={st.st_gid} writable={os.access(str(p), os.W_OK)} entries={entries}"
            else:
                forensic = " parent_exists=False"
        except OSError as forensic_err:
            forensic = f" forensic_failed={forensic_err}"
        return forensic

    async def _recover_encrypted_save(
        self, file_path: Path, data: Any, error: FileNotFoundError
    ) -> bool:
        dir_key = str(file_path.parent)
        if dir_key in self._recovered_dirs:
            get_module_logger(__name__).debug(
                f"Directory already recovered this session, retrying write: {file_path}"
            )
        else:
            get_module_logger(__name__).warning(
                f"Directory missing for encrypted file {file_path}: {error}. Attempting doas recovery..."
            )
            if self._dir_recovery_lock is None:
                self._dir_recovery_lock = asyncio.Lock()
            async with self._dir_recovery_lock:
                if dir_key not in self._recovered_dirs:
                    if await self._run_locked_file_io(
                        self._fix_directory_permissions_with_doas, file_path.parent
                    ):
                        self._recovered_dirs.add(dir_key)
                    else:
                        return False
        temp_path: Path | None = None
        try:
            if not await self._run_locked_file_io(
                self._prepare_recovered_directory_sync, file_path
            ):
                self._recovered_dirs.discard(dir_key)
                return False
            encrypted_data = await self._encrypt_data(data)
            temp_path = await self._run_locked_file_io(
                self._make_spool_temp_path, file_path
            )
            try:
                await self._run_locked_file_io(
                    self._write_atomic_sync,
                    temp_path,
                    file_path,
                    encrypted_data.encode(),
                )
            except FileNotFoundError:
                await asyncio.sleep(0.05)
                await self._run_locked_file_io(
                    self._write_atomic_sync,
                    temp_path,
                    file_path,
                    encrypted_data.encode(),
                )
            self._failed_files.discard(str(file_path))
            get_module_logger(__name__).info(
                f"Recovery successful: saved {file_path} after doas mkdir"
            )
            return True
        except Exception as retry_err:
            if temp_path is not None:
                await self._run_locked_file_io(self._cleanup_save_spool_sync, temp_path)
            forensic = await self._run_locked_file_io(
                self._save_failure_details_sync, file_path
            )
            get_module_logger(__name__).error(
                f"Recovery failed after doas mkdir: {retry_err}{forensic}"
            )
            self._recovered_dirs.discard(dir_key)
        return False

    async def _save_encrypted_file_unlocked(self, file_path: Path, data: Any) -> bool:
        try:
            if not await self._run_locked_file_io(
                self._prepare_save_directory_sync, file_path
            ):
                return False
            encrypted_data = await self._encrypt_data(data)
            temp_path = await self._run_locked_file_io(
                self._make_spool_temp_path, file_path
            )
            try:
                await self._run_locked_file_io(
                    self._write_atomic_sync,
                    temp_path,
                    file_path,
                    encrypted_data.encode(),
                )
                self._failed_files.discard(str(file_path))
                get_module_logger(__name__).debug(f"Encrypted file saved: {file_path}")
                return True
            except Exception:
                await self._run_locked_file_io(self._cleanup_save_spool_sync, temp_path)
                raise
        except FileNotFoundError as e:
            return await self._recover_encrypted_save(file_path, data, e)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error saving encrypted file {file_path}: {e}"
            )
            return False

    async def get(self, key: str) -> Any | None:
        try:
            file_path = self._get_file_path(key)
            file_data = await self._load_encrypted_file(file_path)
            if isinstance(file_data, dict) and key in file_data:
                if not self._record_deadline_live(file_data, key):
                    return None
                return file_data[key]
            return file_data
        except Exception as exc:
            get_module_logger(__name__).error(f"Error getting key {key}: {exc}")
            return None

    def validate_archive_snapshot(self, key: str) -> None:
        if (
            self._key_mismatch_detected
            or str(self._get_file_path(key)) in self._failed_files
        ):
            raise StorageError("Archive snapshot unavailable")

    async def get_with_expiry(self, key: str) -> tuple[Any | None, float | None]:
        path = self._get_file_path(key)
        data = await self._load_encrypted_file(path)
        self.validate_archive_snapshot(key)
        if data is None:
            if path.exists():
                raise StorageError("Archive snapshot could not be loaded")
            return None, None
        return self._archive_value_with_expiry(key, data)

    async def read_confirmed_values(self, keys: list[str]) -> list[Any | None]:
        paths = [self._encrypted_record_path(key) for key in keys]
        if self._key_mismatch_detected or any(
            str(path) in self._failed_files for path in paths
        ):
            raise StorageError("Encrypted batch read unavailable")
        present = await asyncio.to_thread(
            lambda: [self._file_entry_exists(path) for path in paths]
        )
        values = []
        for key, path, exists in zip(keys, paths, present, strict=True):
            value = None
            if exists:
                async with await self._get_file_lock(path):
                    try:
                        data = await self._run_locked_file_io(
                            self._read_decrypt_file_sync, path
                        )
                    except FileNotFoundError:
                        values.append(None)
                        continue
                    except Exception as exc:
                        raise StorageError("Encrypted batch record unreadable") from exc
                    if not isinstance(data, dict) or key not in data:
                        raise StorageError("Encrypted batch record has unexpected key")
                    value, _ = self._archive_value_with_expiry(key, data)
            values.append(value)
        return values

    @staticmethod
    def _archive_value_with_expiry(
        key: str, data: Any
    ) -> tuple[Any | None, float | None]:
        if isinstance(data, dict) and key in data:
            deadline = EncryptedFileBackend._record_deadline(data, key)
            if deadline is not None and deadline <= datetime.now(UTC).timestamp():
                return None, deadline
            return data[key], deadline
        return data, None

    async def get_with_ttl(self, key: str) -> tuple[Any | None, float | None]:
        try:
            data = await self._load_encrypted_file(self._get_file_path(key))
            return self._value_with_ttl(key, data)
        except Exception as error:
            get_module_logger(__name__).error(
                f"Error getting key and TTL {key}: {error}"
            )
            return None, None

    @staticmethod
    def _value_with_ttl(key: str, data: Any) -> tuple[Any | None, float | None]:
        if data is None:
            return None, None
        value, deadline = EncryptedFileBackend._archive_value_with_expiry(key, data)
        if deadline is None:
            return value, -1
        remaining = deadline - datetime.now(UTC).timestamp()
        return (value if remaining > 0 else None), remaining

    @staticmethod
    def _value_snapshot_identity(path: Path) -> tuple[int, int, int, int, int]:
        st = path.stat()
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    def _read_value_snapshots_sync(
        self, paths: list[Path]
    ) -> dict[Path, tuple[Any, tuple[int, int, int, int, int]]]:
        snapshots = {}
        remaining = 1024 * 1024
        for path in paths:
            if self._key_mismatch_detected:
                break
            try:
                before = self._value_snapshot_identity(path)
                if before[2] > remaining:
                    continue
                data = self._read_decrypt_file_sync(path)
                after = self._value_snapshot_identity(path)
                if before == after:
                    snapshots[path] = (data, after)
                    remaining -= after[2]
            except Exception:
                break
        return snapshots

    @asynccontextmanager
    async def value_read_batch(
        self, keys: list[str]
    ) -> AsyncIterator[Callable[[str], Awaitable[tuple[Any | None, float | None]]]]:
        if len(keys) > 8:
            raise ValueError("Value read batches are limited to eight keys")
        paths = {}
        for key in keys:
            try:
                path = self._get_file_path(key)
                if str(path) not in self._failed_files and path.exists():
                    paths[key] = path
            except Exception:
                continue
        snapshots = {}
        if paths and not self._key_mismatch_detected:
            async with AsyncExitStack() as stack:
                for path in sorted(set(paths.values())):
                    await stack.enter_async_context(await self._get_file_lock(path))
                snapshots = await self._run_locked_file_io(
                    self._read_value_snapshots_sync, list(dict.fromkeys(paths.values()))
                )

        async def read(key: str) -> tuple[Any | None, float | None]:
            path = paths.get(key)
            if path is None:
                return await self.get_with_ttl(key)
            snapshot = snapshots.pop(path, None)
            if snapshot is None:
                return await self.get_with_ttl(key)
            if self._key_mismatch_detected or str(path) in self._failed_files:
                return None, None
            try:
                async with await self._get_file_lock(path):
                    try:
                        unchanged = self._value_snapshot_identity(path) == snapshot[1]
                    except OSError:
                        unchanged = False
                    data = (
                        snapshot[0]
                        if unchanged
                        else await self._load_encrypted_file_unlocked(path)
                    )
                    return self._value_with_ttl(key, data)
            except Exception as error:
                get_module_logger(__name__).error(
                    f"Error getting key and TTL {key}: {error}"
                )
                return None, None

        try:
            yield read
        finally:
            snapshots.clear()

    async def set(
        self,
        key: str,
        value: Any,
        ex: float | None = None,
        *,
        only_if_changed: bool = False,
        expire_at: float | None = None,
        _unchanged_snapshot_out: dict[str, Any] | None = None,
    ) -> bool:
        try:
            mirror_deadline = (
                expire_at
                if expire_at is not None
                else (
                    datetime.now(UTC).timestamp() + ex
                    if only_if_changed and ex
                    else None
                )
            )
            file_path = self._get_file_path(key)

            if self._key_mismatch_detected:
                get_module_logger(__name__).debug(
                    f"Skipping set for {key}: encryption key mismatch detected"
                )
                return False

            file_lock = await self._get_file_lock(file_path)
            async with file_lock:
                existing_data = await self._load_encrypted_file_unlocked(file_path)

                if existing_data is None:
                    existing_data = {}

                if not isinstance(existing_data, dict):
                    existing_data = {key: existing_data}

                if only_if_changed and key in existing_data:
                    expiry_key = f"{key}:expires"
                    expiry = existing_data.get(expiry_key)
                    same_expiry = not ex and expiry_key not in existing_data
                    if ex and isinstance(expiry, (int, float)):
                        same_expiry = (
                            mirror_deadline is not None
                            and abs(mirror_deadline - expiry) < 0.02
                        )
                    if same_expiry and sync_values_equal(existing_data[key], value):
                        if _unchanged_snapshot_out is not None:
                            self.validate_archive_snapshot(key)
                            record = self._archive_value_with_expiry(key, existing_data)
                            frozen = await _freeze_archive_record(record)
                            self.validate_archive_snapshot(key)
                            _unchanged_snapshot_out["record"] = frozen
                        return True

                existing_data[key] = value

                if ex or expire_at is not None:
                    expiry_time = (
                        mirror_deadline
                        if mirror_deadline is not None
                        else datetime.now(UTC).timestamp() + ex
                    )
                    existing_data[f"{key}:expires"] = expiry_time
                else:
                    existing_data.pop(f"{key}:expires", None)

                success = await self._save_encrypted_file_unlocked(
                    file_path, existing_data
                )

            if success:
                get_module_logger(__name__).debug(
                    f"Key {key} saved to encrypted storage"
                )

            return success

        except Exception as e:
            get_module_logger(__name__).error(f"Error setting key {key}: {e}")
            return False

    async def set_if_changed_with_snapshot(
        self, key: str, value: Any, ex: float | None = None
    ) -> tuple[bool, tuple[Any | None, float | None] | None]:
        captured: dict[str, Any] = {}
        success = await self.set(
            key, value, ex, only_if_changed=True, _unchanged_snapshot_out=captured
        )
        return success, captured.get("record") if success else None

    async def set_if_changed(
        self, key: str, value: Any, ex: float | None = None
    ) -> bool:
        return await self.set(key, value, ex, only_if_changed=True)

    def _publish_claim_sync(self, path: Path, key: str, value: dict[str, Any]) -> bool:
        payload = self._encrypt_data_sync({key: value}).encode()
        temporary = self._make_spool_temp_path(path)
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        descriptor = os.open(temporary, flags, 0o660)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                descriptor = -1
                os.fchmod(stream.fileno(), 0o660)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, path)
            except FileExistsError:
                return False
            return True
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            temporary.unlink(missing_ok=True)

    def _confirm_claim_sync(self, path: Path, key: str, value: dict[str, Any]) -> bool:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        descriptor = os.open(path, flags)
        try:
            with os.fdopen(descriptor, "rb") as stream:
                descriptor = -1
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    return False
                if hasattr(os, "geteuid") and not (
                    info.st_uid == os.geteuid() or info.st_gid == os.getegid()
                ):
                    return False
                data = self._decrypt_data_sync(stream.read())
                if (
                    not isinstance(data, dict)
                    or key not in data
                    or f"{key}:expires" in data
                    or not sync_values_equal(data[key], value)
                ):
                    return False
                if stat.S_IMODE(info.st_mode) not in (0o600, 0o660) or (
                    info.st_mode & 0o007
                ):
                    os.fchmod(stream.fileno(), 0o660)
                confirmed = os.fstat(stream.fileno())
                entry = path.lstat()
                return (
                    stat.S_IMODE(confirmed.st_mode) in (0o600, 0o660)
                    and stat.S_IMODE(entry.st_mode) in (0o600, 0o660)
                    and not (confirmed.st_mode & 0o007)
                    and not (entry.st_mode & 0o007)
                    and (entry.st_dev, entry.st_ino)
                    == (confirmed.st_dev, confirmed.st_ino)
                )
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    async def claim_confirmed(self, key: str, value: dict[str, Any]) -> bool:
        if not isinstance(value, dict):
            raise ValueError("Durable claims require a structured record")
        if self._key_mismatch_detected:
            return False
        try:
            path = await asyncio.to_thread(self._get_file_path, key)
            file_lock = await self._get_file_lock(path)
            async with file_lock:
                if await asyncio.to_thread(self._file_entry_exists, path):
                    return await self._run_locked_file_io(
                        self._confirm_claim_sync, path, key, value
                    )
                if (
                    await self._run_locked_file_io(
                        self._publish_claim_sync, path, key, value
                    )
                    is not True
                ):
                    return False
                self._failed_files.discard(str(path))
                return await self._run_locked_file_io(
                    self._confirm_claim_sync, path, key, value
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Encrypted claim failed for %s: %s", key, type(exc).__name__
            )
            return False

    async def delete(self, key: str) -> bool:
        if self._key_mismatch_detected:
            return False
        try:
            path = await asyncio.to_thread(self._get_file_path, key)
            async with await self._get_file_lock(path):
                if not await asyncio.to_thread(self._file_entry_exists, path):
                    return True
                data = await self._run_locked_file_io(
                    self._read_decrypt_file_sync, path
                )
                if data is None:
                    return False
                if isinstance(data, dict):
                    if key not in data:
                        return True
                    del data[key]
                    data.pop(f"{key}:expires", None)
                    if data:
                        return await self._save_encrypted_file_unlocked(path, data)
                await self._unlink_guarded(path)
                return not await asyncio.to_thread(self._file_entry_exists, path)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Encrypted deletion failed (%s)", type(exc).__name__
            )
            return False

    async def absence_confirmed(self, key: str) -> bool:
        if self._key_mismatch_detected:
            return False
        try:
            file_path = await asyncio.to_thread(self._get_file_path, key)
            file_lock = await self._get_file_lock(file_path)
            async with file_lock:
                if not await asyncio.to_thread(self._file_entry_exists, file_path):
                    return True
                data = await self._run_locked_file_io(
                    self._read_decrypt_file_sync, file_path
                )
                if not isinstance(data, dict) or key not in data:
                    return False
                deadline = self._record_deadline(data, key)
                return (
                    deadline is not None and deadline <= datetime.now(UTC).timestamp()
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Encrypted absence confirmation failed for %s: %s", key, exc
            )
            return False

    @staticmethod
    def _record_deadline(data: dict[str, Any], key: str) -> float | None:
        expiry_key = f"{key}:expires"
        if expiry_key not in data:
            return None
        deadline = data[expiry_key]
        if type(deadline) not in (int, float):
            raise StorageError("Encrypted record has invalid expiry")
        try:
            normalized = float(deadline)
        except OverflowError:
            raise StorageError("Encrypted record has invalid expiry") from None
        if not math.isfinite(normalized) or normalized <= 0:
            raise StorageError("Encrypted record has invalid expiry")
        return normalized

    @staticmethod
    def _record_expired(data: dict[str, Any], key: str) -> bool:
        try:
            deadline = EncryptedFileBackend._record_deadline(data, key)
        except StorageError:
            return False
        return deadline is not None and deadline <= datetime.now(UTC).timestamp()

    @staticmethod
    def _record_deadline_live(data: dict[str, Any], key: str) -> bool:
        try:
            deadline = EncryptedFileBackend._record_deadline(data, key)
            return deadline is None or deadline > datetime.now(UTC).timestamp()
        except StorageError:
            return False

    async def replace_matching_confirmed(
        self, key: str, expected: dict[str, Any], value: dict[str, Any]
    ) -> bool:
        if not isinstance(expected, dict) or not isinstance(value, dict):
            raise ValueError("Conditional replacement requires structured records")
        if self._key_mismatch_detected:
            return False
        try:
            path = await asyncio.to_thread(self._get_file_path, key)
            async with await self._get_file_lock(path):
                if not await asyncio.to_thread(self._file_entry_exists, path):
                    return False
                data = await self._run_locked_file_io(
                    self._read_decrypt_file_sync, path
                )
                if (
                    not isinstance(data, dict)
                    or key not in data
                    or not sync_values_equal(data[key], expected)
                    or not self._record_deadline_live(data, key)
                ):
                    return False
                data[key] = value
                if await self._save_encrypted_file_unlocked(path, data) is not True:
                    return False
                remaining = await self._run_locked_file_io(
                    self._read_decrypt_file_sync, path
                )
                return (
                    isinstance(remaining, dict)
                    and sync_values_equal(remaining, data)
                    and self._record_deadline_live(remaining, key)
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Conditional encrypted replacement failed (%s)", type(exc).__name__
            )
            return False

    async def delete_matching_confirmed(self, key: str, expected: Any) -> bool:
        if expected is None:
            raise ValueError("Expected value must not be None")
        return await self.delete_confirmed(key, expected=expected)

    async def delete_confirmed(self, key: str, *, expected: Any = None) -> bool:
        if self._key_mismatch_detected:
            return False
        try:
            file_path = await asyncio.to_thread(self._get_file_path, key)
            file_lock = await self._get_file_lock(file_path)
            async with file_lock:
                if not await asyncio.to_thread(self._file_entry_exists, file_path):
                    return True
                data = await self._run_locked_file_io(
                    self._read_decrypt_file_sync, file_path
                )
                if data is None:
                    return False
                if not isinstance(data, dict) or key not in data:
                    return False
                if expected is not None and not sync_values_equal(data[key], expected):
                    return False
                del data[key]
                data.pop(f"{key}:expires", None)
                if data:
                    if (
                        await self._save_encrypted_file_unlocked(file_path, data)
                        is not True
                    ):
                        return False
                    remaining = await self._run_locked_file_io(
                        self._read_decrypt_file_sync, file_path
                    )
                    return isinstance(remaining, dict) and key not in remaining
                await self._unlink_guarded(file_path)
                return not await asyncio.to_thread(self._file_entry_exists, file_path)
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Confirmed encrypted deletion failed for %s: %s", key, exc
            )
            return False

    @staticmethod
    def _file_entry_exists(file_path: Path) -> bool:
        try:
            info = file_path.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(info.st_mode):
            raise StorageError("Confirmed deletion requires a regular encrypted file")
        return True

    @staticmethod
    def _unlink_file_sync(file_path: Path) -> None:
        file_path.unlink(missing_ok=True)

    @staticmethod
    def _file_identity(file_path: Path) -> _FileIdentity:
        info = file_path.lstat()
        return info.st_ino, info.st_mtime_ns, info.st_size

    def _claim_and_unlink_sync(self, file_path: Path, seen: _FileIdentity) -> None:
        claimed = self._make_spool_temp_path(file_path)
        try:
            os.rename(file_path, claimed)
        except FileNotFoundError:
            return
        try:
            if self._file_identity(claimed) != seen:
                try:
                    os.link(claimed, file_path)
                except FileExistsError:
                    pass
        finally:
            claimed.unlink(missing_ok=True)

    @staticmethod
    async def _unlink_guarded(
        file_path: Path, remove: Callable[[Path], None] | None = None
    ) -> None:
        remove = remove or EncryptedFileBackend._unlink_file_sync
        if file_path.parent.name in LBU_EXCLUDED_BUCKETS:
            await EncryptedFileBackend._run_locked_file_io(remove, file_path)
            return

        from ..system.lbu_debounce import lbu_commit_guard
        from ..system.lbu_store_lock import store_mutation_guard

        async with lbu_commit_guard(), store_mutation_guard():
            await EncryptedFileBackend._run_locked_file_io(remove, file_path)

    async def exists(self, key: str) -> bool:
        try:
            file_path = self._get_file_path(key)
            if not file_path.exists():
                return False
            data = await self._load_encrypted_file(file_path)
            if data is None:
                return False
            if isinstance(data, dict):
                return key in data and self._record_deadline_live(data, key)
            return True
        except Exception as exc:
            get_module_logger(__name__).error(
                f"Error checking existence of key {key}: {exc}"
            )
            return False

    async def ttl_seconds(self, key: str) -> float | None:
        try:
            data = await self._load_encrypted_file(self._get_file_path(key))
            return self._value_with_ttl(key, data)[1]
        except Exception as exc:
            get_module_logger(__name__).debug(f"ttl_seconds({key}) unreadable: {exc}")
            return None

    _HASHED_STEM_RE = re.compile(r"_[0-9a-f]{64}$")

    def _filename_could_match(self, file_path: Path, pattern: str) -> bool:
        stem = file_path.stem
        if len(stem) >= 65 and self._HASHED_STEM_RE.search(stem, len(stem) - 66):
            return True
        return fnmatch.fnmatchcase(stem, pattern.replace(":", "_").replace("/", "_"))

    async def _iter_key_file_data(
        self, pattern: str, *, strict: bool = False
    ) -> AsyncIterator[tuple[Path, Any]]:
        if strict and os.name == "posix" and pattern == _BROWSER_SESSION_SCAN:
            paths = self._browser_key_file_candidates()
        elif strict:
            paths = self._key_file_candidates(pattern, strict=True)
        else:
            paths = self._key_file_candidates(pattern)
        if strict:
            while batch := await self._run_locked_file_io(
                lambda: list(islice(paths, 8))
            ):
                for item in await self._load_key_batch(batch, strict=True):
                    yield item
            return
        while batch := list(islice(paths, 8)):
            if pattern == "*":
                for item in await self._load_key_batch(batch):
                    yield item
            else:
                for path in batch:
                    try:
                        data = await self._load_encrypted_file(path)
                        yield path, data
                    except Exception as error:
                        get_module_logger(__name__).warning(
                            "Error reading encrypted file %s: %s", path, error
                        )

    def _key_scan_revision(self) -> _DirectoryRevision | None:
        try:
            paths = (self.data_dir, *sorted(self.data_dir.iterdir()))
            return tuple(
                (path, info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)
                for path in paths
                if stat.S_ISDIR((info := path.stat()).st_mode)
            )
        except OSError:
            return None

    def _browser_key_file_candidates(self) -> Iterator[Path]:
        before = self._key_scan_revision()
        cache = self._browser_scan_cache
        if before is not None and cache is not None and before == cache[0]:
            yield from cache[1]
            return

        self._browser_scan_cache = None
        candidates: list[Path] = []
        for path in self._key_file_candidates(_BROWSER_SESSION_SCAN, strict=True):
            if len(candidates) <= _BROWSER_SCAN_CACHE_LIMIT:
                candidates.append(path)
            yield path
        if (
            before is not None
            and len(candidates) <= _BROWSER_SCAN_CACHE_LIMIT
            and self._key_scan_revision() == before
        ):
            self._browser_scan_cache = (before, tuple(candidates))

    async def keys(
        self,
        pattern: str = "*",
        *,
        strict: bool = False,
        include_expired: bool = False,
    ) -> list[str]:
        try:
            all_keys = []

            iterator = (
                self._iter_key_file_data(pattern, strict=True)
                if strict
                else self._iter_key_file_data(pattern)
            )
            async for file_path, data in iterator:
                try:
                    if data and isinstance(data, dict):
                        for key in data.keys():
                            if not key.endswith(":expires"):
                                if not include_expired and self._record_expired(
                                    data, key
                                ):
                                    continue
                                if pattern == "*" or self._matches_pattern(
                                    key, pattern
                                ):
                                    all_keys.append(key)
                    elif data:
                        filename = file_path.stem
                        key = filename.replace("_", ":")
                        if pattern == "*" or self._matches_pattern(key, pattern):
                            all_keys.append(key)

                except Exception as e:
                    if strict:
                        raise
                    get_module_logger(__name__).warning(
                        f"Error reading encrypted file {file_path}: {e}"
                    )
                    continue

            return sorted(list(set(all_keys)))

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting keys with pattern {pattern}: {e}"
            )
            if strict:
                raise
            return []

    def _key_file_candidates(
        self, pattern: str, *, strict: bool = False
    ) -> Iterator[Path]:
        mapped = pattern.replace(":", "_").replace("/", "_")
        match = re.compile(fnmatch.translate(mapped)).match
        prefix = (
            mapped[:-1]
            if mapped.endswith("*") and not any(c in mapped[:-1] for c in "*?[")
            else None
        )
        for category_dir in self.data_dir.iterdir():
            if not category_dir.is_dir():
                continue
            if pattern == "*":
                yield from category_dir.glob("*.enc")
                continue
            try:
                with os.scandir(category_dir) as entries:
                    for entry in entries:
                        name = entry.name
                        if (
                            prefix is not None
                            and not name.startswith(prefix)
                            and len(name) < 69
                        ):
                            continue
                        if not name.endswith(".enc") and not (
                            os.name == "nt" and name.lower().endswith(".enc")
                        ):
                            continue
                        stem = name if len(name) == 4 else name[:-4]
                        if pattern != "*":
                            matches = (
                                stem.startswith(prefix)
                                if prefix is not None
                                else match(stem)
                            )
                            hashed = (
                                not matches
                                and len(stem) >= 65
                                and self._HASHED_STEM_RE.search(stem, len(stem) - 66)
                            )
                            if not matches and not hashed:
                                continue
                        yield Path(entry.path)
            except OSError:
                if strict:
                    raise
                continue

    def _matches_pattern(self, key: str, pattern: str) -> bool:
        if pattern == "*":
            return True

        if "*" in pattern:
            pattern_parts = pattern.split("*")
            if len(pattern_parts) == 2:
                prefix, suffix = pattern_parts
                return key.startswith(prefix) and key.endswith(suffix)

        return key == pattern

    async def delete_pattern(self, pattern: str) -> int:
        try:
            keys_to_delete = await self.keys(pattern, include_expired=True)
            if not keys_to_delete:
                return 0

            deleted_count = 0
            for key in keys_to_delete:
                if await self.delete(key):
                    deleted_count += 1

            get_module_logger(__name__).info(
                f"Deleted {deleted_count} keys matching pattern '{pattern}' from encrypted storage"
            )
            return deleted_count
        except Exception as e:
            get_module_logger(__name__).error(f"Error deleting pattern {pattern}: {e}")
            return 0

    async def _mutate_set_members(
        self, key: str, mutation: Callable[[builtins.set[Any]], None]
    ) -> int:
        if self._key_mismatch_detected:
            return 0
        try:
            path = await asyncio.to_thread(self._get_file_path, key)
            async with await self._get_file_lock(path):
                data: Any = {}
                if await asyncio.to_thread(self._file_entry_exists, path):
                    data = await self._run_locked_file_io(
                        self._read_decrypt_file_sync, path
                    )
                    if data is None:
                        raise ValueError("Encrypted set record could not be read")
                if not isinstance(data, dict):
                    data = {key: data}
                value = data.get(key)
                current = set(value) if isinstance(value, (set, list, tuple)) else set()
                expiry_key = f"{key}:expires"
                expired = False
                if expiry_key in data:
                    deadline = data[expiry_key]
                    if type(deadline) not in (int, float) or not math.isfinite(
                        deadline
                    ):
                        raise ValueError("Encrypted set deadline is invalid")
                    expired = deadline <= datetime.now(UTC).timestamp()
                    if expired:
                        current.clear()
                initial_size = len(current)
                mutation(current)
                changed = abs(len(current) - initial_size)
                if not changed:
                    return 0
                data[key] = list(current)
                if expired:
                    data.pop(expiry_key, None)
                if await self._save_encrypted_file_unlocked(path, data) is not True:
                    return 0
                return changed
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Encrypted set mutation failed (%s)", type(exc).__name__
            )
            return 0

    async def sadd(self, key: str, *members: Any) -> int:
        return await self._mutate_set_members(
            key, lambda current: current.update(members)
        )

    async def srem(self, key: str, *members: Any) -> int:
        return await self._mutate_set_members(
            key, lambda current: current.difference_update(members)
        )

    async def smembers(self, key: str) -> builtins.set:
        try:
            value = await self.get(key)
            if not value:
                return set()
            if isinstance(value, set):
                return value
            if isinstance(value, (list, tuple)):
                return set(value)
            return {value}
        except Exception as e:
            get_module_logger(__name__).error(
                f"File backend smembers error for key {key}: {e}"
            )
            return set()

    async def sismember(self, key: str, member: Any) -> bool:
        try:
            existing_set = await self.smembers(key)
            return member in existing_set
        except Exception as e:
            get_module_logger(__name__).error(
                f"File backend sismember error for key {key}: {e}"
            )
            return False

    async def _cleanup_expired_file(self, path: Path) -> int:
        async with await self._get_file_lock(path):
            if not await asyncio.to_thread(self._file_entry_exists, path):
                return 0
            seen = await asyncio.to_thread(self._file_identity, path)
            data = await self._run_locked_file_io(self._read_decrypt_file_sync, path)
            if data is None:
                raise ValueError("Encrypted expiry record could not be read")
            if not isinstance(data, dict):
                return 0
            now = datetime.now(UTC).timestamp()
            expired = [
                key[:-8]
                for key, deadline in data.items()
                if key.endswith(":expires")
                and type(deadline) in (int, float)
                and math.isfinite(deadline)
                and deadline < now
            ]
            if not expired:
                return 0
            removed = 0
            for key in expired:
                if key in data:
                    del data[key]
                    removed += 1
                data.pop(f"{key}:expires", None)
            if data:
                if await self._save_encrypted_file_unlocked(path, data) is not True:
                    raise RuntimeError("Encrypted expiry write was rejected")
            else:
                await self._unlink_guarded(
                    path, partial(self._claim_and_unlink_sync, seen=seen)
                )
                if await asyncio.to_thread(self._file_entry_exists, path):
                    return 0
            return removed

    async def cleanup_expired_keys(self, budget_seconds: float | None = None) -> int:
        if self._key_mismatch_detected:
            return 0
        cleaned_count = 0
        deadline = None if budget_seconds is None else time.monotonic() + budget_seconds
        paths = self._expiry_sweep if deadline is not None else None
        if paths is None:
            paths = self._key_file_candidates("*")
        self._expiry_sweep = None
        try:
            while batch := await asyncio.to_thread(list, islice(paths, 8)):
                for path in batch:
                    try:
                        cleaned_count += await self._cleanup_expired_file(path)
                    except Exception as exc:
                        get_module_logger(__name__).warning(
                            "Encrypted expiry cleanup failed (%s)", type(exc).__name__
                        )
                if deadline is not None and time.monotonic() >= deadline:
                    self._expiry_sweep = paths
                    break
            if cleaned_count:
                get_module_logger(__name__).info(
                    "Cleaned up %s expired keys from encrypted storage", cleaned_count
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Encrypted expiry scan failed (%s)", type(exc).__name__
            )
        return cleaned_count

    async def find_user_files(self, username: str) -> list[Path]:
        try:
            user_files = []

            search_patterns = [
                f"users_{username}",
                f"devices_{username}",
                f"sessions_{username}",
                f"webauthn_credentials_{username}",
                f"api_key_{username}",
                f"recovery_{username}",
                f"admin_seed_{username}",
                f"rate_limit_{username}",
                f"cache_{username}",
                f"backup_{username}",
            ]

            for category_dir in self.data_dir.iterdir():
                if not category_dir.is_dir():
                    continue

                for pattern in search_patterns:
                    for sub_glob in (f"{pattern}.enc", f"{pattern}_*.enc"):
                        for file_path in category_dir.glob(sub_glob):
                            if file_path.is_file():
                                user_files.append(file_path)

            get_module_logger(__name__).info(
                f"Found {len(user_files)} encrypted files for user {username}"
            )
            return user_files

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error finding user files for {username}: {e}"
            )
            return []

    async def delete_user_files(self, username: str) -> dict[str, Any]:
        try:
            deletion_results = {
                "username": username,
                "deleted_files": [],
                "failed_deletions": [],
                "total_size_deleted": 0,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            user_files = await self.find_user_files(username)

            if not user_files:
                get_module_logger(__name__).info(
                    f"No encrypted files found for user {username}"
                )
                return deletion_results

            for file_path in user_files:
                try:
                    file_size = file_path.stat().st_size

                    with open(file_path, "wb") as f:
                        import secrets

                        f.write(secrets.token_bytes(file_size))

                    await self._unlink_guarded(file_path)

                    deletion_results["deleted_files"].append(str(file_path))
                    deletion_results["total_size_deleted"] += file_size

                    get_module_logger(__name__).info(
                        f"Securely deleted user file: {file_path}"
                    )

                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to delete file {file_path}: {e}"
                    )
                    deletion_results["failed_deletions"].append(
                        {"file": str(file_path), "error": str(e)}
                    )

            get_module_logger(__name__).info(
                f"GDPR deletion completed for {username}: "
                f"{len(deletion_results['deleted_files'])} files deleted, "
                f"{len(deletion_results['failed_deletions'])} failures"
            )

            return deletion_results

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error deleting user files for {username}: {e}"
            )
            return {
                "username": username,
                "error": str(e),
                "deleted_files": [],
                "failed_deletions": [],
                "total_size_deleted": 0,
                "timestamp": datetime.now(UTC).isoformat(),
            }

    async def re_encrypt_all_data(
        self, old_key: str, new_key: str, batch_size: int = 50
    ) -> dict:
        logger = get_module_logger(__name__)
        results = {
            "total_files": 0,
            "re_encrypted": 0,
            "failed": 0,
            "skipped": 0,
            "errors": [],
        }

        enc_files = list(self.data_dir.rglob("*.enc"))
        results["total_files"] = len(enc_files)

        logger.info(
            f"Starting re-encryption of {len(enc_files)} files "
            f"(batch_size={batch_size})"
        )

        for i in range(0, len(enc_files), batch_size):
            batch = enc_files[i : i + batch_size]

            for file_path in batch:
                if file_path.name == ".key_canary.enc":
                    results["skipped"] += 1
                    continue

                try:
                    async with aiofiles.open(file_path, "rb") as f:
                        encrypted_data = await f.read()

                    if not encrypted_data:
                        results["skipped"] += 1
                        continue

                    if isinstance(encrypted_data, bytes):
                        encrypted_str = encrypted_data.decode("utf-8", errors="replace")
                    else:
                        encrypted_str = encrypted_data

                    plaintext = self.crypto.decrypt_data(encrypted_str, old_key)

                    new_encrypted = self.crypto.encrypt_data(plaintext, new_key)

                    temp_path = self._make_spool_temp_path(file_path)
                    write_data = (
                        new_encrypted.encode()
                        if isinstance(new_encrypted, str)
                        else new_encrypted
                    )
                    async with aiofiles.open(temp_path, "wb") as f:
                        await f.write(write_data)

                    try:
                        os.chmod(temp_path, 0o660)
                    except PermissionError as _silent_err:
                        _audit_silent_logger.debug(
                            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                        )

                    os.replace(str(temp_path), str(file_path))
                    results["re_encrypted"] += 1

                except Exception as e:
                    results["failed"] += 1
                    results["errors"].append({"file": str(file_path), "error": str(e)})
                    logger.error(f"Failed to re-encrypt {file_path}: {e}")

            logger.info(
                f"Re-encryption batch {i // batch_size + 1}: "
                f"{results['re_encrypted']}/{results['total_files']} complete"
            )

        logger.info(
            f"Re-encryption complete: {results['re_encrypted']} succeeded, "
            f"{results['failed']} failed, {results['skipped']} skipped"
        )

        return results

    async def rotate_encryption_key(self, new_key: str) -> bool:
        logger = get_module_logger(__name__)
        old_key = self._encryption_key

        if not old_key:
            logger.error("Cannot rotate: current encryption key not initialized")
            return False

        logger.info("Starting file backend encryption key rotation")

        try:
            results = await self.re_encrypt_all_data(old_key, new_key)

            if results["failed"] > 0:
                logger.error(
                    f"Key rotation had {results['failed']} failures - "
                    f"initiating rollback"
                )
                rollback = await self.re_encrypt_all_data(new_key, old_key)
                logger.warning(
                    f"Rollback complete: {rollback['re_encrypted']} files restored"
                )
                return False

            self._encryption_key = new_key
            self._keys_derived = True

            self._memory_cache.clear()
            self._failed_files.clear()

            (self.data_dir / ".key_canary.enc").unlink(missing_ok=True)
            self._key_mismatch_detected = False
            self._verify_or_create_key_canary()

            logger.info(
                f"File backend key rotation complete: "
                f"{results['re_encrypted']} files re-encrypted"
            )
            return True

        except Exception as e:
            logger.critical(f"Key rotation failed: {e}")
            self._encryption_key = old_key
            return False

    def reload_encryption_key(self, new_key: str) -> bool:
        logger = get_module_logger(__name__)
        if not new_key:
            logger.error("reload_encryption_key: refusing to adopt an empty key")
            return False

        self._encryption_key = new_key
        self._keys_derived = True
        self._key_mismatch_detected = False
        self._memory_cache.clear()
        self._failed_files.clear()
        try:
            self._verify_or_create_key_canary()
        except Exception as e:
            logger.warning(f"reload_encryption_key: canary re-verify failed: {e}")
        logger.info("reload_encryption_key: adopted worker-rotated encryption key")
        return True


encrypted_file_backend = EncryptedFileBackend()
