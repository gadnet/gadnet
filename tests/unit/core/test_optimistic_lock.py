#!/usr/bin/env python3

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.db_utils.optimistic_lock import (
    OptimisticLockError,
    atomic_list_add,
    atomic_list_remove,
    with_optimistic_lock,
)


@pytest.fixture
def mock_redis_client():
    client = AsyncMock()
    client.pipeline = MagicMock(return_value=client)
    client.__aenter__.return_value = client
    client.watch = AsyncMock()
    client.get = AsyncMock(return_value=None)
    client.multi = MagicMock()
    client.set = MagicMock()
    client.execute = AsyncMock(return_value=[True])
    return client


@pytest.fixture
def mock_db_fallback():
    db = AsyncMock()
    db.get = AsyncMock(return_value=None)
    db.set = AsyncMock()
    db._get_operation_lock = MagicMock(return_value=asyncio.Lock())
    return db


class TestWithOptimisticLock:

    @pytest.mark.asyncio
    async def test_successful_operation(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({"tags": ["a", "b"]})

        async def operation(data):
            data["tags"].append("c")
            return True, data["tags"], None

        success, result, error = await with_optimistic_lock(
            redis_client=mock_redis_client,
            key="device:123",
            operation=operation,
        )

        assert success is True
        assert result == ["a", "b", "c"]
        assert error is None
        mock_redis_client.watch.assert_called_once_with("device:123")
        mock_redis_client.multi.assert_called_once()
        mock_redis_client.__aexit__.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_operation_failure_returns_error(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({"tags": ["existing"]})

        async def operation(data):
            return False, data["tags"], "Item already exists"

        success, result, error = await with_optimistic_lock(
            redis_client=mock_redis_client,
            key="device:123",
            operation=operation,
        )

        assert success is False
        assert result == ["existing"]
        assert error == "Item already exists"

    @pytest.mark.asyncio
    async def test_exec_conflict_reads_the_new_value(self, mock_redis_client):
        mock_redis_client.get.side_effect = [
            json.dumps({"tags": ["first"]}),
            json.dumps({"tags": ["first", "concurrent"]}),
        ]
        mock_redis_client.execute.side_effect = [None, [True]]

        async def operation(data):
            data["tags"].append("mine")
            return True, data["tags"], None

        success, tags, error = await with_optimistic_lock(
            mock_redis_client, "device:123", operation, base_delay=0
        )

        assert success and error is None
        assert tags == ["first", "concurrent", "mine"]
        assert mock_redis_client.watch.await_count == 2
        assert mock_redis_client.__aexit__.await_count == 2

    @pytest.mark.asyncio
    async def test_uses_default_data_when_key_missing(self, mock_redis_client):
        mock_redis_client.get.return_value = None
        captured_data = {}

        async def operation(data):
            captured_data.update(data)
            return True, data, None

        await with_optimistic_lock(
            redis_client=mock_redis_client,
            key="device:123",
            operation=operation,
            default_data={"mac_address": "00:11:22:33:44:55"},
        )

        assert captured_data.get("mac_address") == "00:11:22:33:44:55"

    @pytest.mark.asyncio
    async def test_redis_client_none_with_fallback(self, mock_db_fallback):
        mock_db_fallback.get.return_value = {"tags": ["x"]}

        async def operation(data):
            data["tags"].append("y")
            return True, data["tags"], None

        success, result, error = await with_optimistic_lock(
            redis_client=None,
            key="device:123",
            operation=operation,
            db_fallback=mock_db_fallback,
        )

        assert success is True
        assert "y" in result

    @pytest.mark.asyncio
    async def test_redis_client_none_no_fallback(self):

        async def operation(data):
            return True, data, None

        success, result, error = await with_optimistic_lock(
            redis_client=None, key="device:123", operation=operation, db_fallback=None
        )

        assert success is False
        assert "not available" in error

    @pytest.mark.asyncio
    async def test_watch_error_triggers_retry(self, mock_redis_client):
        call_count = 0

        async def watch_with_conflict(key):
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise Exception("WATCH error - key modified")

        mock_redis_client.watch = watch_with_conflict
        mock_redis_client.get.return_value = json.dumps({"tags": []})

        async def operation(data):
            data["tags"].append("new")
            return True, data["tags"], None

        success, result, error = await with_optimistic_lock(
            redis_client=mock_redis_client,
            key="device:123",
            operation=operation,
            max_attempts=5,
            base_delay=0.001,
        )

        assert call_count == 3
        assert success is True

    @pytest.mark.asyncio
    async def test_max_retries_exceeded(self, mock_redis_client):
        mock_redis_client.watch = AsyncMock(side_effect=Exception("WATCH error"))
        mock_redis_client.get.return_value = json.dumps({"tags": []})

        async def operation(data):
            return True, data, None

        success, result, error = await with_optimistic_lock(
            redis_client=mock_redis_client,
            key="device:123",
            operation=operation,
            max_attempts=3,
            base_delay=0.001,
        )

        assert success is False
        assert error == "Operation failed: maximum retries (3) exceeded"

    @pytest.mark.asyncio
    async def test_database_adapter_handles_encrypted_storage(
        self, mock_redis_client, mock_db_fallback
    ):
        mock_db_fallback.get.return_value = {"tags": ["from_db"]}

        async def operation(data):
            return True, data.get("tags", []), None

        success, result, error = await with_optimistic_lock(
            redis_client=mock_redis_client,
            key="device:123",
            operation=operation,
            db_fallback=mock_db_fallback,
        )

        assert success is True
        assert "from_db" in result
        mock_redis_client.pipeline.assert_not_called()

    @pytest.mark.asyncio
    async def test_adapter_write_must_be_confirmed(self, mock_db_fallback):
        mock_db_fallback.set.return_value = False

        async def operation(data):
            data["tags"] = ["pending"]
            return True, data["tags"], None

        success, tags, error = await with_optimistic_lock(
            None, "device:123", operation, db_fallback=mock_db_fallback
        )

        assert not success and tags is None
        assert error == "Storage did not confirm the update"


class TestAtomicListAdd:

    @pytest.mark.asyncio
    async def test_add_to_empty_list(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({})

        success, tags, error = await atomic_list_add(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="new_tag",
            default_data={"mac": "00:11:22:33:44:55"},
        )

        assert success is True
        assert "new_tag" in tags
        assert error is None

    @pytest.mark.asyncio
    async def test_add_to_existing_list(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({"tags": ["existing"]})

        success, tags, error = await atomic_list_add(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="new_tag",
        )

        assert success is True
        assert "existing" in tags
        assert "new_tag" in tags

    @pytest.mark.asyncio
    async def test_duplicate_item_rejected(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({"tags": ["existing_tag"]})

        success, tags, error = await atomic_list_add(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="existing_tag",
        )

        assert success is False
        assert "already exists" in error
        assert "existing_tag" in tags

    @pytest.mark.asyncio
    async def test_timestamp_field_updated(self, mock_redis_client, mock_db_fallback):
        mock_db_fallback.get.return_value = {"tags": []}
        captured_data = {}

        original_set = mock_db_fallback.set

        async def capture_set(key, data):
            captured_data.update(data)
            return await original_set(key, data)

        mock_db_fallback.set = capture_set

        await atomic_list_add(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="new_tag",
            db_fallback=mock_db_fallback,
            timestamp_field="updated_at",
        )

        assert "updated_at" in captured_data


class TestAtomicListRemove:

    @pytest.mark.asyncio
    async def test_remove_existing_item(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({"tags": ["a", "b", "c"]})

        success, tags, error = await atomic_list_remove(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="b",
        )

        assert success is True
        assert "b" not in tags
        assert "a" in tags
        assert "c" in tags

    @pytest.mark.asyncio
    async def test_remove_nonexistent_item(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({"tags": ["a", "b"]})

        success, tags, error = await atomic_list_remove(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="x",
        )

        assert success is False
        assert "not found" in error
        assert "a" in tags
        assert "b" in tags

    @pytest.mark.asyncio
    async def test_remove_from_empty_list(self, mock_redis_client):
        mock_redis_client.get.return_value = json.dumps({})

        success, tags, error = await atomic_list_remove(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="anything",
        )

        assert success is False
        assert "not found" in error

    @pytest.mark.asyncio
    async def test_timestamp_updated_on_remove(
        self, mock_redis_client, mock_db_fallback
    ):
        mock_db_fallback.get.return_value = {"tags": ["to_remove"]}
        captured_data = {}

        original_set = mock_db_fallback.set

        async def capture_set(key, data):
            captured_data.update(data)
            return await original_set(key, data)

        mock_db_fallback.set = capture_set

        await atomic_list_remove(
            redis_client=mock_redis_client,
            key="device:123",
            list_field="tags",
            item="to_remove",
            db_fallback=mock_db_fallback,
            timestamp_field="modified_at",
        )

        assert "modified_at" in captured_data


class TestOptimisticLockError:

    def test_error_properties(self):
        last_error = ValueError("Original")
        exc = OptimisticLockError("Lock failed", attempts=5, last_error=last_error)

        assert exc.attempts == 5
        assert exc.last_error == last_error
        assert "Lock failed" in str(exc)

    def test_error_without_last_error(self):
        exc = OptimisticLockError("Failed")

        assert exc.attempts == 0
        assert exc.last_error is None


class TestFallbackPath:

    @pytest.mark.asyncio
    async def test_fallback_uses_lock(self, mock_db_fallback):
        mock_db_fallback.get.return_value = {"tags": ["existing"]}
        lock_acquired = False

        original_lock = mock_db_fallback._get_operation_lock

        def track_lock():
            nonlocal lock_acquired
            lock_acquired = True
            return asyncio.Lock()

        mock_db_fallback._get_operation_lock = track_lock

        await atomic_list_add(
            redis_client=None,
            key="device:123",
            list_field="tags",
            item="new",
            db_fallback=mock_db_fallback,
        )

        assert lock_acquired is True

    @pytest.mark.asyncio
    async def test_fallback_success_path(self, mock_db_fallback):
        mock_db_fallback.get.return_value = {"tags": ["a"]}

        success, tags, error = await atomic_list_add(
            redis_client=None,
            key="device:123",
            list_field="tags",
            item="b",
            db_fallback=mock_db_fallback,
        )

        assert success is True
        assert "b" in tags
        mock_db_fallback.set.assert_called_once()
