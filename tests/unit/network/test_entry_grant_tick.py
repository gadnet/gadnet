from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.schedule_evaluator import ScheduleEvaluator


@pytest.mark.asyncio
async def test_only_people_whose_entry_grants_changed_are_told():
    ev = ScheduleEvaluator()
    states = [
        {"kid": {"youtube_video:dQw4w9WgXcQ"}, "teen": {"social_handle:x:a"}},
        {"kid": {"youtube_video:dQw4w9WgXcQ"}, "teen": {"social_handle:x:a"}},
        {"kid": {"youtube_video:dQw4w9WgXcQ"}},
        {"kid": {"youtube_video:dQw4w9WgXcQ"}, "ann": {"social_handle:x:b"}},
    ]
    holders = AsyncMock(side_effect=states)
    with patch("api.auth.guardian.entry_grant_holders", holders), patch(
        "api.browser.events.notify_browser_policy_dirty"
    ) as notify:
        await ev._notify_entry_grant_changes()
        await ev._notify_entry_grant_changes()
        assert notify.call_count == 0
        await ev._notify_entry_grant_changes()
        notify.assert_called_once_with({"teen"}, reason="entry_grant")
        await ev._notify_entry_grant_changes()
        assert notify.call_args.args[0] == {"ann"}


@pytest.mark.asyncio
async def test_a_failing_read_never_breaks_the_tick():
    ev = ScheduleEvaluator()
    with patch(
        "api.auth.guardian.entry_grant_holders",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        await ev._notify_entry_grant_changes()
    assert ev._last_entry_grants is None
