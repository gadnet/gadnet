import asyncio
import os
import stat
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

STORE_LOCK_PATH = "/run/gadnet-lbu-store.lock"


@asynccontextmanager
async def store_mutation_guard() -> AsyncIterator[None]:
    if os.name != "posix":
        yield
        return

    import fcntl

    try:
        fd = os.open(STORE_LOCK_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        yield
        return
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise PermissionError("Unsafe LBU store lock inode")
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                await asyncio.sleep(0.05)
        yield
    finally:
        os.close(fd)
