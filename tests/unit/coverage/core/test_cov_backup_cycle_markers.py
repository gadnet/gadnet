import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from _cov_core_helpers import make_db

from api.core import database


@pytest.mark.parametrize(
    "mode", ["success", "no_redis", "no_file", "invalid", "error", "cancel"]
)
async def test_full_backup_markers_cover_all_outcomes(monkeypatch, mode):
    db = make_db(monkeypatch)
    logger = Mock()
    monkeypatch.setattr(database, "get_module_logger", lambda _: logger)
    db._verify_redis_data_integrity = AsyncMock(return_value=mode != "invalid")
    db._create_encrypted_backup = AsyncMock(return_value=True)
    if mode == "no_redis":
        db.redis_backend = None
    elif mode == "no_file":
        db.file_backend = None
    elif mode == "error":
        db._verify_redis_data_integrity.side_effect = RuntimeError("synthetic")
    elif mode == "cancel":
        db._verify_redis_data_integrity.side_effect = asyncio.CancelledError()
    if mode == "cancel":
        with pytest.raises(asyncio.CancelledError):
            await db.backup_to_file()
    else:
        assert await db.backup_to_file() is (mode in {"success", "no_redis"})
    calls = logger.info.call_args_list
    assert sum(c.args[0] == "File backup cycle begin" for c in calls) == 1
    ends = [
        c for c in calls if c.args[0] == "File backup cycle end: elapsed_seconds=%.6f"
    ]
    assert len(ends) == 1 and ends[0].args[1] >= 0
