#!/usr/bin/env python3

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _init_db_proxy():
    from api.core.database import get_db, set_db

    try:
        set_db(get_db())
    except Exception:
        pass


def _manager_with_ttl(ttl_seconds: int):
    from api.infrastructure.setup.pin_manager import SetupPINManager

    m = SetupPINManager()
    cfg = MagicMock()
    cfg.security.SETUP_VALIDATION_SESSION_TTL_SECONDS = ttl_seconds
    m._cached_config = cfg
    m._config_cache_time = time.monotonic()
    return m


def _write_session_file(dir_path: Path, setup_id: str, age_seconds: int) -> Path:
    ts = (datetime.now(UTC) - timedelta(seconds=age_seconds)).isoformat()
    f = dir_path / f"{setup_id}.txt"
    f.write_text(f"tok_{setup_id}\n{ts}\n1.2.3.4\n")
    return f


def _patch_sessions_dir(monkeypatch, tmp_path: Path):
    def fake_path(p):
        return tmp_path if "pin-sessions" in str(p) else Path(p)

    monkeypatch.setattr("api.infrastructure.setup.pin_manager.Path", fake_path)


async def test_file_session_within_ttl_is_returned(tmp_path, monkeypatch):
    m = _manager_with_ttl(900)
    _write_session_file(tmp_path, "sess01234567890123456", age_seconds=6 * 60)
    _patch_sessions_dir(monkeypatch, tmp_path)

    with patch("api.infrastructure.setup.pin_manager.db") as mdb:
        mdb.get = AsyncMock(return_value=None)
        result = await m.get_validation_session("sess01234567890123456")

    assert result is not None
    assert result["source"] == "file"
    assert result["session_token"] == "tok_sess01234567890123456"


async def test_file_session_beyond_ttl_returns_none_and_unlinks(tmp_path, monkeypatch):
    m = _manager_with_ttl(900)
    f = _write_session_file(tmp_path, "old0123456789012345678", age_seconds=16 * 60)
    _patch_sessions_dir(monkeypatch, tmp_path)

    with patch("api.infrastructure.setup.pin_manager.db") as mdb:
        mdb.get = AsyncMock(return_value=None)
        result = await m.get_validation_session("old0123456789012345678")

    assert result is None
    assert not f.exists()


async def test_window_follows_the_configured_knob(tmp_path, monkeypatch):
    _write_session_file(tmp_path, "cfg0123456789012345678", age_seconds=6 * 60)
    _patch_sessions_dir(monkeypatch, tmp_path)

    with patch("api.infrastructure.setup.pin_manager.db") as mdb:
        mdb.get = AsyncMock(return_value=None)
        m_short = _manager_with_ttl(300)
        assert await m_short.get_validation_session("cfg0123456789012345678") is None

    _write_session_file(tmp_path, "cfg0123456789012345678", age_seconds=6 * 60)
    with patch("api.infrastructure.setup.pin_manager.db") as mdb:
        mdb.get = AsyncMock(return_value=None)
        m_long = _manager_with_ttl(900)
        assert await m_long.get_validation_session("cfg0123456789012345678") is not None
