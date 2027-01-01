from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import sys
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from contextvars import ContextVar
from pathlib import Path

from .config import get_config

IPS_MUTATION_LOCK_KEY = "ips-isolation:mutations"
ADDRESS_RECONCILIATION_LOCK_KEY = "ip_reconciler:lock"

_held: ContextVar[tuple[tuple[str, object, int], ...]] = ContextVar(
    "security_locks", default=()
)


def _lock_directory() -> Path:
    directory = Path(get_config().database.DATA_DIR) / ".security-locks"
    created = not directory.exists()
    directory.mkdir(mode=0o2770, parents=True, exist_ok=True)
    if created and sys.platform != "win32":
        os.chmod(directory, 0o2770)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise PermissionError("Security lock directory must not be a symlink")
    if sys.platform != "win32":
        trusted_owner = info.st_uid == os.geteuid() or info.st_gid == os.getegid()
        if not trusted_owner or info.st_mode & 0o007:
            raise PermissionError(
                "Unsafe security lock directory ownership or permissions"
            )
    return directory


def _try_lock(fd: int) -> bool:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError as exc:
            if exc.errno in (13, 11, 36):
                return False
            raise
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


@asynccontextmanager
async def security_lock(key: str, *, timeout: float = 15) -> AsyncIterator[None]:
    async with _security_lock_fd(key, timeout=timeout):
        yield


class _LockRevision:

    def __init__(self, fd: int) -> None:
        self._fd = fd

    def read(self) -> bytes:
        os.lseek(self._fd, 1, os.SEEK_SET)
        return os.read(self._fd, 16)

    def advance(self) -> None:
        revision = os.urandom(16)
        os.lseek(self._fd, 1, os.SEEK_SET)
        if os.write(self._fd, revision) != len(revision):
            raise OSError("Incomplete security lock revision write")


@asynccontextmanager
async def security_lock_revision(key: str) -> AsyncIterator[_LockRevision]:
    async with _security_lock_fd(key, timeout=15) as fd:
        yield _LockRevision(fd)


@asynccontextmanager
async def _security_lock_fd(key: str, *, timeout: float) -> AsyncIterator[int]:
    namespace = key.partition(":")[0] if ":" in key else "generic"
    lock_name = (
        hashlib.sha256(namespace.encode()).hexdigest()[:8]
        + "-"
        + hashlib.sha256(key.encode()).hexdigest()[:3]
    )
    task = asyncio.current_task()
    held = _held.get()
    for name, owner, fd in held:
        if name == lock_name and owner is task:
            yield fd
            return
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    lock_path = _lock_directory() / lock_name
    existed = lock_path.exists()
    fd = os.open(lock_path, flags, 0o660)
    token = None
    try:
        if not existed and sys.platform != "win32":
            os.fchmod(fd, 0o660)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PermissionError("Invalid security lock file")
        if sys.platform != "win32":
            trusted_owner = info.st_uid == os.geteuid() or info.st_gid == os.getegid()
            if not trusted_owner or info.st_mode & 0o007:
                raise PermissionError(
                    "Unsafe security lock file ownership or permissions"
                )
        if sys.platform == "win32" and info.st_size == 0:
            os.write(fd, b"0")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not _try_lock(fd):
            if loop.time() >= deadline:
                raise TimeoutError("Security mutation is busy; retry later")
            await asyncio.sleep(0.01)
        token = _held.set((*held, (lock_name, task, fd)))
        yield fd
    finally:
        if token is not None:
            _held.reset(token)
        os.close(fd)


def device_session_lock(mac: str) -> AbstractAsyncContextManager[None]:
    from .database_keys import DatabaseKeys

    return security_lock(f"network-session:{DatabaseKeys.normalize_mac_for_key(mac)}")


def account_lock(username: str) -> AbstractAsyncContextManager[None]:
    return security_lock(f"account:{username.strip().lower()}")


def webauthn_storage_lock(key: str) -> AbstractAsyncContextManager[None]:
    return security_lock(f"webauthn-storage:{key}")
