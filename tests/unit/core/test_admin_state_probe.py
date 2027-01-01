from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from api.core import admin_state

_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def marker(tmp_path):
    path = tmp_path / ".setup-complete"

    def _value(key, default=None, *args, **kwargs):
        return str(path) if key == "SETUP_COMPLETE_MARKER" else default

    with patch("api.core.config._get_system_value", side_effect=_value):
        yield path


@pytest.fixture
def remembered():
    previous = admin_state.admin_at_process_start()
    yield
    admin_state._ADMIN_AT_PROCESS_START = previous


@pytest.mark.asyncio
async def test_flag_present_is_true(marker):
    with patch.object(
        admin_state.db,
        "get",
        AsyncMock(return_value={"configured": True, "username": "owner"}),
    ):
        assert await admin_state.probe_admin_flag() is True


@pytest.mark.asyncio
async def test_no_flag_and_no_marker_is_a_real_false(marker):
    with patch.object(admin_state.db, "get", AsyncMock(return_value=None)):
        assert await admin_state.probe_admin_flag() is False


@pytest.mark.asyncio
async def test_no_flag_but_setup_finished_is_unknown(marker):
    marker.write_text("1", encoding="utf-8")
    with patch.object(admin_state.db, "get", AsyncMock(return_value=None)):
        assert await admin_state.probe_admin_flag() is None


@pytest.mark.asyncio
async def test_redis_error_is_unknown_not_false(marker):
    with patch.object(
        admin_state.db, "get", AsyncMock(side_effect=RuntimeError("redis gone"))
    ):
        assert await admin_state.probe_admin_flag() is None


@pytest.mark.asyncio
async def test_is_admin_configured_semantics_are_untouched(marker):
    with patch.object(
        admin_state.db, "get", AsyncMock(side_effect=RuntimeError("redis gone"))
    ):
        assert await admin_state.is_admin_configured() is True
    with patch.object(admin_state.db, "get", AsyncMock(return_value=None)):
        assert await admin_state.is_admin_configured() is False


def test_forget_drops_only_a_recorded_false(remembered):
    admin_state.record_admin_at_process_start(False)
    admin_state.forget_admin_at_process_start()
    assert admin_state.admin_at_process_start() is None
    admin_state.record_admin_at_process_start(True)
    admin_state.forget_admin_at_process_start()
    assert admin_state.admin_at_process_start() is True


def test_startup_records_the_probe_and_reassert_forgets_it():
    main_src = (_ROOT / "router/api" / "main.py").read_text(encoding="utf-8")
    assert "admin_state.probe_admin_flag()" in main_src
    assert (
        "admin_state.is_admin_configured(), timeout=STARTUP_STEP_TIMEOUT"
        not in main_src
    )
    lifespan_src = (_ROOT / "router/api" / "startup" / "lifespan.py").read_text(
        encoding="utf-8"
    )
    start = lifespan_src.index('elif reconcile_result == "reasserted":')
    assert "forget_admin_at_process_start()" in lifespan_src[start : start + 1200]
