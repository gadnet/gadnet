#!/usr/bin/env python3

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from api.infrastructure.persistence.encrypted_file_backend import (
    EncryptedFileBackend,
)


def _backend(tmp_path):
    return EncryptedFileBackend(data_dir=Path(tmp_path))


@pytest.mark.asyncio
async def test_get_returns_value_before_expiry(tmp_path):
    backend = _backend(tmp_path)
    assert await backend.set("setup:admin_connection_type", "lan", ex=3600)
    assert await backend.get("setup:admin_connection_type") == "lan"


@pytest.mark.asyncio
async def test_get_returns_none_after_expiry(tmp_path):
    backend = _backend(tmp_path)
    await backend.set("setup:admin_connection_type", "lan", ex=1)

    path = backend._get_file_path("setup:admin_connection_type")
    data = await backend._load_encrypted_file(path)
    data["setup:admin_connection_type:expires"] = datetime.now(UTC).timestamp() - 60
    await backend._save_encrypted_file(path, data)

    assert await backend.get("setup:admin_connection_type") is None


@pytest.mark.asyncio
async def test_exists_agrees_with_get_after_expiry(tmp_path):
    backend = _backend(tmp_path)
    await backend.set("admin:prewarm:debounce", "admin", ex=60)
    assert await backend.exists("admin:prewarm:debounce") is True

    path = backend._get_file_path("admin:prewarm:debounce")
    data = await backend._load_encrypted_file(path)
    data["admin:prewarm:debounce:expires"] = datetime.now(UTC).timestamp() - 1
    await backend._save_encrypted_file(path, data)

    assert await backend.exists("admin:prewarm:debounce") is False
    assert await backend.get("admin:prewarm:debounce") is None


@pytest.mark.asyncio
async def test_key_without_expiry_is_never_treated_as_expired(tmp_path):
    backend = _backend(tmp_path)
    await backend.set("persistent:marker", "value")
    assert await backend.get("persistent:marker") == "value"
    assert await backend.exists("persistent:marker") is True
