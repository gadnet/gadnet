#!/usr/bin/env python3

from enum import Enum
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from ...auth.dependencies import require_roles
from ...auth.models import User
from ...infrastructure.logging.logger_factory import get_module_logger, sync_all_logs


class SyncType(str, Enum):

    LOGS = "logs"
    ALL = "all"


class BackupSyncRequest(BaseModel):

    sync_type: SyncType = Field(
        default=SyncType.LOGS,
        description="Type of sync: 'logs' for logs only, 'all' for full sync",
    )


class BackupSyncResponse(BaseModel):

    status: str
    sync_type: str
    synced_files: list[str]
    message: str


backup_router = APIRouter(prefix="/api/admin/backup", tags=["Admin Backup"])


@backup_router.post("/sync", response_model=BackupSyncResponse)
async def sync_backup(
    sync_type: SyncType = Query(
        default=SyncType.LOGS,
        description="Type of sync: 'logs' for logs only, 'all' for full backup",
    ),
    current_user: User = Depends(require_roles(["admin"])),
) -> BackupSyncResponse:
    get_module_logger(__name__).info(
        f"Manual backup sync requested by {current_user.username}, type: {sync_type.value}"
    )

    try:
        result = sync_all_logs()

        synced_files = result.get("synced", [])

        get_module_logger(__name__).info(
            f"Backup sync completed: {len(synced_files)} files synced"
        )

        return BackupSyncResponse(
            status="ok",
            sync_type=sync_type.value,
            synced_files=synced_files,
            message=f"Successfully synced {len(synced_files)} log files to persistent storage",
        )

    except Exception as e:
        get_module_logger(__name__).error(f"Backup sync failed: {e}", exc_info=True)
        return BackupSyncResponse(
            status="error",
            sync_type=sync_type.value,
            synced_files=[],
            message=f"Backup sync failed: {e!s}",
        )


class DatabaseSyncDirection(str, Enum):

    FILE_TO_REDIS = "file_to_redis"
    REDIS_TO_FILE = "redis_to_file"
    BIDIRECTIONAL = "bidirectional"


@backup_router.post("/database/sync")
async def trigger_database_sync(
    direction: DatabaseSyncDirection = Query(
        default=DatabaseSyncDirection.FILE_TO_REDIS,
        description="Sync direction: file_to_redis, redis_to_file, or bidirectional",
    ),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...core import database

    logger = get_module_logger(__name__)
    logger.info(
        f"Manual database sync requested by {current_user.username}, "
        f"direction: {direction.value}"
    )

    if not database.is_db_initialized():
        return {"status": "error", "message": "Database not initialized"}

    try:
        result = await database.db.perform_full_sync(direction.value)
        logger.info(
            f"Database sync completed: {result.get('keys_synced', 0)} keys synced"
        )
        return result
    except Exception as e:
        logger.error(f"Database sync failed: {e}", exc_info=True)
        return {
            "status": "error",
            "message": "Database sync failed",
            "direction": direction.value,
        }


@backup_router.get("/database/integrity")
async def database_integrity_check(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    from ...core import database

    if not database.is_db_initialized():
        return {"status": "error", "message": "Database not initialized"}

    try:
        result = await database.db.data_integrity_check()
        return result
    except Exception as e:
        get_module_logger(__name__).error(f"Integrity check failed: {e}", exc_info=True)
        return {"status": "error", "message": "Integrity check failed"}


@backup_router.get("/status")
async def backup_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    import os
    from pathlib import Path

    backup_dest = os.environ.get(
        "GADNET_PERSISTENT_LOGS", "/media/mmcblk0p1/.gadnet-logs"
    )
    backup_path = Path(backup_dest)

    status = {
        "backup_destination": str(backup_path),
        "destination_exists": backup_path.exists(),
        "destination_writable": (
            os.access(backup_path, os.W_OK) if backup_path.exists() else False
        ),
    }

    if backup_path.exists():
        try:
            files = list(backup_path.glob("*.log*"))
            status["backed_up_files"] = [
                {
                    "name": f.name,
                    "size_bytes": f.stat().st_size,
                    "modified": f.stat().st_mtime,
                }
                for f in sorted(files, key=lambda x: x.stat().st_mtime, reverse=True)[
                    :20
                ]
            ]
        except Exception as e:
            get_module_logger(__name__).error(
                f"Listing backup files failed: {e}", exc_info=True
            )
            status["error"] = "Could not list backup files"

    return status
