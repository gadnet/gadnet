import json
import math
import os
import stat
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

MAX_HOLD_SECONDS = 300
MAX_BYTES = 1024
LEASE_PATH = Path("/run/gadnet-maintenance-commit.json")


def process_start(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text()
    return int(raw.rsplit(")", 1)[1].split()[19])


def maintenance_commit_active(
    path: Path = LEASE_PATH, *, now: float | None = None
) -> bool:
    if os.name != "posix":
        return False
    try:
        parent = path.parent.lstat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != 0
            or parent.st_mode & 0o022
        ):
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            metadata = os.fstat(fd)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != 0
                or metadata.st_mode & 0o022
                or metadata.st_nlink != 1
                or metadata.st_size > MAX_BYTES
            ):
                return False
            raw = os.read(fd, MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return False
        finally:
            os.close(fd)
        value = json.loads(raw)
        if (
            not isinstance(value, dict)
            or type(value.get("version")) is not int
            or value["version"] != 1
        ):
            return False
        pid, start = value["pid"], value["start_ticks"]
        begin, end = value["created_monotonic"], value["expires_monotonic"]
        if type(pid) is not int or pid <= 1 or type(start) is not int or start < 0:
            return False
        if any(
            type(v) not in (int, float) or not math.isfinite(v) for v in (begin, end)
        ):
            return False
        current = time.monotonic() if now is None else now
        if not begin <= current < end or not begin < end <= begin + MAX_HOLD_SECONDS:
            return False
        if (
            value["boot_id"]
            != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        ):
            return False
        if Path(f"/proc/{pid}").stat().st_uid != 0:
            return False
        status = Path(f"/proc/{pid}/status").read_text()
        uid = next(
            line.split()[1:] for line in status.splitlines() if line.startswith("Uid:")
        )
        if uid != ["0", "0", "0", "0"]:
            return False
        return process_start(pid) == start
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        OverflowError,
        StopIteration,
    ):
        return False


def _safe_root_file(metadata: os.stat_result) -> bool:
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == 0
        and metadata.st_nlink == 1
        and not metadata.st_mode & 0o022
    )


@contextmanager
def maintenance_commit_lease(
    *, path: Path = LEASE_PATH, seconds: float = MAX_HOLD_SECONDS
) -> Iterator[None]:
    if os.name != "posix" or os.geteuid() != 0:
        raise PermissionError("Only root may issue a maintenance commit lease")
    import fcntl

    if (
        type(seconds) not in (int, float)
        or not math.isfinite(seconds)
        or not 0 < seconds <= MAX_HOLD_SECONDS
    ):
        raise ValueError("Invalid maintenance lease duration")
    parent = path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise PermissionError("Unsafe maintenance lease directory")
    lock = os.open(
        str(path) + ".lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600,
    )
    published = None
    temporary = None
    try:
        metadata = os.fstat(lock)
        if not _safe_root_file(metadata) or metadata.st_mode & 0o077:
            raise PermissionError("Unsafe maintenance issuer lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            existing = path.lstat()
        except FileNotFoundError:
            existing = None
        if existing is not None and not _safe_root_file(existing):
            raise PermissionError("Unsafe existing maintenance lease")
        if maintenance_commit_active(path):
            raise BlockingIOError("Another maintenance lease is active")
        begin = time.monotonic()
        payload = {
            "version": 1,
            "pid": os.getpid(),
            "start_ticks": process_start(os.getpid()),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "created_monotonic": begin,
            "expires_monotonic": begin + seconds,
        }
        fd, name = tempfile.mkstemp(prefix=".gadnet-maintenance-", dir=path.parent)
        temporary = Path(name)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
            metadata = os.fstat(stream.fileno())
            published = metadata.st_dev, metadata.st_ino
        os.replace(temporary, path)
        temporary = None
        yield
    finally:
        try:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            if published is not None:
                try:
                    current = path.lstat()
                    if (current.st_dev, current.st_ino) == published:
                        path.unlink()
                except FileNotFoundError:
                    pass
        finally:
            os.close(lock)
