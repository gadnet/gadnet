import logging
from unittest.mock import AsyncMock, patch

import pytest

from api.scheduling import scheduler


@pytest.mark.asyncio
async def test_key_rotation_acquires_lock_via_set_nx():
    mock_db = AsyncMock()
    mock_db.set_nx.return_value = True
    mock_db.delete.return_value = True

    mock_key_manager = AsyncMock()
    mock_key_manager.auto_rotate_expired_keys.return_value = {"rotated": 0}

    with (
        patch("api.core.database.db", mock_db),
        patch("api.security.key_manager.key_manager", mock_key_manager),
    ):
        await scheduler.auto_rotate_expired_keys()

    mock_db.set_nx.assert_awaited_once_with(
        "scheduler:key_rotation_lock", "locked", expire=3600
    )
    assert mock_db.set.await_count == 0
    mock_db.delete.assert_awaited_once_with("scheduler:key_rotation_lock")


@pytest.mark.asyncio
async def test_key_rotation_skips_when_lock_held():
    mock_db = AsyncMock()
    mock_db.set_nx.return_value = False

    mock_key_manager = AsyncMock()

    with (
        patch("api.core.database.db", mock_db),
        patch("api.security.key_manager.key_manager", mock_key_manager),
    ):
        await scheduler.auto_rotate_expired_keys()

    mock_key_manager.auto_rotate_expired_keys.assert_not_awaited()
    mock_db.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_key_rotation_does_not_log_failure(caplog):
    mock_db = AsyncMock()
    mock_db.set_nx.return_value = True
    mock_db.delete.return_value = True

    mock_key_manager = AsyncMock()
    mock_key_manager.auto_rotate_expired_keys.return_value = {"rotated": 0}

    with (
        patch("api.core.database.db", mock_db),
        patch("api.security.key_manager.key_manager", mock_key_manager),
        caplog.at_level(logging.ERROR),
    ):
        await scheduler.auto_rotate_expired_keys()

    assert "Scheduled key rotation failed" not in caplog.text
