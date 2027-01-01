import asyncio
import os
import re
import stat
import time
from datetime import UTC, datetime
from pathlib import Path

from ...core.config import get_config
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_ARCHIVE_NAME = re.compile(r"gadnet_backup_[0-9]{8}_[0-9]{6}\.json\.gz\.enc")
_MAX_DIRECTORY_ENTRIES = 4096


def _snapshot_inventory(root: Path, retention_days: int, now: float) -> dict:
    cutoff = now - retention_days * 86400
    last_day = now - 86400
    files = file_bytes = expired = recent = 0
    allocated_bytes: int | None = 0
    expired_unshared_bytes: int | None = 0
    oldest = newest = None
    allocated_inodes: set[tuple[int, int]] = set()
    with os.scandir(root) as entries:
        for index, entry in enumerate(entries):
            if index >= _MAX_DIRECTORY_ENTRIES:
                raise ValueError("Database snapshot directory exceeds scan limit")
            if not _ARCHIVE_NAME.fullmatch(entry.name):
                continue
            try:
                metadata = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(metadata.st_mode):
                continue
            files += 1
            file_bytes += metadata.st_size
            blocks = getattr(metadata, "st_blocks", None)
            inode = (metadata.st_dev, metadata.st_ino)
            if blocks is None or blocks < 0:
                allocated_bytes = None
            elif allocated_bytes is not None and inode not in allocated_inodes:
                allocated_bytes += blocks * 512
                allocated_inodes.add(inode)
            modified = metadata.st_mtime
            if 0 < modified <= now:
                recent += modified >= last_day
                if modified < cutoff:
                    expired += 1
                    if metadata.st_nlink == 1:
                        if blocks is None or blocks < 0:
                            expired_unshared_bytes = None
                        elif expired_unshared_bytes is not None:
                            expired_unshared_bytes += blocks * 512
                oldest = modified if oldest is None else min(oldest, modified)
                newest = modified if newest is None else max(newest, modified)
    return {
        "snapshot_count": files,
        "file_bytes": file_bytes,
        "allocated_bytes": allocated_bytes,
        "retention_days": retention_days,
        "snapshots_older_than_retention": expired,
        "snapshots_modified_last_24h": recent,
        "expired_unshared_allocated_bytes": expired_unshared_bytes,
        "oldest_modified_at": (
            datetime.fromtimestamp(oldest, UTC).isoformat()
            if oldest is not None
            else None
        ),
        "newest_modified_at": (
            datetime.fromtimestamp(newest, UTC).isoformat()
            if newest is not None
            else None
        ),
    }


def _configured_inventory() -> dict:
    database = get_config().database
    details = _snapshot_inventory(
        Path(database.BACKUP_DIR), database.BACKUP_RETENTION_DAYS, time.time()
    )
    return {"basis": "local_encrypted_database_snapshots", **details}


def backup_footprint() -> dict:
    database = get_config().database
    directory = Path(database.BACKUP_DIR)
    filesystem = directory.stat().st_dev
    inventory = _snapshot_inventory(
        directory, database.BACKUP_RETENTION_DAYS, time.time()
    )
    same_filesystem = (
        Path("/").stat().st_dev == filesystem
        if directory.stat().st_dev == filesystem
        else None
    )
    return {
        "snapshot_count": inventory["snapshot_count"],
        "allocated_bytes": inventory["allocated_bytes"],
        "retention_days": inventory["retention_days"],
        "snapshots_older_than_retention": inventory["snapshots_older_than_retention"],
        "on_root_filesystem": same_filesystem,
    }


async def local_backup_storage_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    details = await optional_read(asyncio.to_thread(_configured_inventory), timeout=1.0)
    if details is None:
        message = (
            "The local encrypted database snapshot inventory is unavailable."
            if en
            else "Odczyt lokalnych zaszyfrowanych migawek bazy jest niedostępny."
        )
    else:
        count = details["snapshot_count"]
        days = details["retention_days"]
        older = details["snapshots_older_than_retention"]
        recent = details["snapshots_modified_last_24h"]
        allocated = details["allocated_bytes"]
        if allocated is None:
            size = details["file_bytes"] / (1024 * 1024)
            storage = (
                f"combined file size — {size:.1f} MiB"
                if en
                else f"łączny rozmiar plików — {size:.1f} MiB"
            )
        else:
            size = allocated / (1024 * 1024)
            storage = (
                f"allocated on disk — {size:.1f} MiB"
                if en
                else f"miejsce na dysku — {size:.1f} MiB"
            )
        message = (
            f"Local encrypted database snapshots — {count}, {storage}. "
            f"Modified in the last 24 hours — {recent}. "
            f"Age limit — {days} days. Snapshots older than the limit — {older}."
            if en
            else f"Lokalne zaszyfrowane migawki bazy — {count}, {storage}. "
            f"Zmodyfikowane w ostatnich 24 godzinach — {recent}. "
            f"Limit wieku — {days} dni. Migawki starsze od limitu — {older}."
        )
        if not older:
            message += (
                " No snapshots with a valid timestamp qualify for age-based cleanup."
                if en
                else " Żadna migawka z poprawną datą nie kwalifikuje się do usunięcia według limitu wieku."
            )
        elif (expired := details["expired_unshared_allocated_bytes"]) is not None:
            expired_mib = expired / (1024 * 1024)
            message += (
                f" Expired snapshots with no other hard links occupy {expired_mib:.1f} MiB."
                if en
                else f" Starsze migawki bez dodatkowych dowiązań twardych zajmują {expired_mib:.1f} MiB."
            )
        else:
            message += (
                " The disk space occupied by expired snapshots could not be measured."
                if en
                else " Nie udało się zmierzyć miejsca na dysku zajętego przez starsze migawki."
            )
    return ExecutionResult(
        action="get_local_backup_storage",
        success=details is not None,
        message=message,
        speech_text=message,
        details=details or {},
    )
