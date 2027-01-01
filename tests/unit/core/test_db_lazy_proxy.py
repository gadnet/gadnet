from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core import database
from api.core.database import db as captured_db


def setup_function(_func):
    database.set_db(None)


def teardown_function(_func):
    database.set_db(None)


def test_db_module_attr_is_proxy_instance_not_none():
    assert database.db is not None
    assert "NOT INITIALIZED" in repr(database.db)


def test_proxy_is_falsy_when_not_initialised():
    assert not database.db
    assert not database.is_db_initialized()


def test_captured_reference_sees_set_db_installation():
    fake_real = MagicMock()
    fake_real.get = AsyncMock(return_value="hit")

    database.set_db(fake_real)

    assert captured_db is database.db
    assert database.is_db_initialized() is True

    assert captured_db.get is fake_real.get


def test_proxy_raises_clear_error_when_used_before_init():
    with pytest.raises(RuntimeError, match="accessed before initialization"):
        _ = database.db.get


def test_set_db_with_none_returns_proxy_to_uninitialised():
    database.set_db(MagicMock())
    assert database.is_db_initialized()

    database.set_db(None)
    assert not database.is_db_initialized()
    with pytest.raises(RuntimeError):
        _ = database.db.something


@pytest.mark.asyncio
async def test_advanced_cache_get_uses_late_bound_db():
    from api.cache.advanced_cache import advanced_cache

    fake_real = MagicMock()
    fake_real.mget = AsyncMock(return_value=[None, None])

    database.set_db(fake_real)

    result = await advanced_cache._get_from_redis("test_key")
    assert result is None
    fake_real.mget.assert_called()
