from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.wireless.setup_ap import SetupAPManager


@pytest.fixture
def manager():
    return SetupAPManager()


@pytest.mark.asyncio
async def test_commits_inside_the_window_collapse_to_one(manager):
    commit = AsyncMock(return_value=True)
    with patch(
        "api.infrastructure.system.privileged.priv_lbu_commit_async", new=commit
    ):
        manager.begin_deferred_lbu_commits()
        await manager._commit_lbu_or_defer("marker")
        await manager._commit_lbu_or_defer("teardown")
        await manager._commit_lbu_or_defer("stop_setup_ap")
        assert commit.await_count == 0, "a commit ran before the window closed"

        await manager.flush_deferred_lbu_commits("admin finalize")

    assert commit.await_count == 1, (
        "finalize must tar the overlay exactly once; "
        f"it ran {commit.await_count} times"
    )


@pytest.mark.asyncio
async def test_flush_reason_names_every_deferred_writer(manager, caplog):
    commit = AsyncMock(return_value=True)
    with (
        patch("api.infrastructure.system.privileged.priv_lbu_commit_async", new=commit),
        caplog.at_level("INFO"),
    ):
        manager.begin_deferred_lbu_commits()
        await manager._commit_lbu_or_defer("marker")
        await manager._commit_lbu_or_defer("teardown")
        await manager.flush_deferred_lbu_commits("admin finalize")

    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "marker" in logged and "teardown" in logged, (
        "the single commit must still attribute what it persisted, or an "
        "operator cannot tell which writer was covered"
    )


@pytest.mark.asyncio
async def test_outside_a_window_a_commit_still_happens_immediately(manager):
    commit = AsyncMock(return_value=True)
    with patch(
        "api.infrastructure.system.privileged.priv_lbu_commit_async", new=commit
    ):
        await manager._commit_lbu_or_defer("standalone")

    assert commit.await_count == 1


@pytest.mark.asyncio
async def test_flush_with_nothing_pending_is_a_no_op(manager):
    commit = AsyncMock(return_value=True)
    with patch(
        "api.infrastructure.system.privileged.priv_lbu_commit_async", new=commit
    ):
        manager.begin_deferred_lbu_commits()
        await manager.flush_deferred_lbu_commits("admin finalize")

    assert commit.await_count == 0


@pytest.mark.asyncio
async def test_nested_windows_commit_only_when_the_outermost_closes(manager):
    commit = AsyncMock(return_value=True)
    with patch(
        "api.infrastructure.system.privileged.priv_lbu_commit_async", new=commit
    ):
        manager.begin_deferred_lbu_commits()
        manager.begin_deferred_lbu_commits()
        await manager._commit_lbu_or_defer("inner")
        await manager.flush_deferred_lbu_commits("inner scope")
        assert commit.await_count == 0, "the inner scope committed early"
        await manager.flush_deferred_lbu_commits("outer scope")

    assert commit.await_count == 1


@pytest.mark.asyncio
async def test_a_failing_commit_does_not_propagate(manager):
    commit = AsyncMock(side_effect=OSError("no space left on device"))
    with patch(
        "api.infrastructure.system.privileged.priv_lbu_commit_async", new=commit
    ):
        manager.begin_deferred_lbu_commits()
        await manager._commit_lbu_or_defer("marker")
        assert await manager.flush_deferred_lbu_commits("admin finalize") is None


@pytest.mark.asyncio
async def test_defer_zones_does_not_await_zone_creation(manager):
    zones = AsyncMock(return_value=None)
    spawned: list[str] = []

    with (
        patch.object(manager, "_mark_admin_flag", AsyncMock(return_value=True)),
        patch.object(manager, "_create_zones_background", zones),
        patch(
            "api.network.wireless.setup_ap.spawn_bg",
            side_effect=lambda coro, name, **kw: (coro.close(), spawned.append(name))[
                1
            ],
        ),
    ):
        await manager.mark_admin_configured("admin", defer_zones=True)

    assert zones.await_count == 0, "zone creation was awaited inside the request"
    assert spawned == ["setup_create_zones_background"]


@pytest.mark.asyncio
async def test_default_still_awaits_zone_creation(manager):
    zones = AsyncMock(return_value=None)
    with (
        patch.object(manager, "_mark_admin_flag", AsyncMock(return_value=True)),
        patch.object(manager, "_create_zones_background", zones),
    ):
        await manager.mark_admin_configured("admin")

    assert zones.await_count == 1
