from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from api.network.traffic_accounting import observed_reply
from api.network.traffic_accounting.aggregator import traffic_destinations_aggregator

_MAC = "aa:bb:cc:dd:ee:01"


@pytest.mark.parametrize("event", ["stable", "mode_change", "disabled"])
async def test_reply_read_is_bounded_and_expires_across_epochs(monkeypatch, event):
    now = datetime.now(UTC)
    recent = now - timedelta(seconds=120)
    wrong_epoch = now - timedelta(seconds=10)
    expired = now - timedelta(seconds=301)
    future = now + timedelta(seconds=30)
    settings = SimpleNamespace(
        TRAFFIC_ACCT_MODE="aggregate" if event == "disabled" else "per-device",
        TRAFFIC_ACCT_BUCKET_SECONDS=60,
        traffic_acct_mode_revision=1,
        traffic_acct_mode_epoch="active",
    )
    monkeypatch.setattr(
        observed_reply, "get_config", lambda: SimpleNamespace(monitoring=settings)
    )

    async def replies():
        if event == "mode_change":
            settings.traffic_acct_mode_revision = 2
        return [
            f"active|{expired.isoformat()}",
            f"old|{wrong_epoch.isoformat()}",
            f"active|{recent.isoformat()}".encode(),
            f"active|{future.isoformat()}",
            "active|invalid",
            None,
        ]

    pipe = SimpleNamespace(hget=Mock(), execute=AsyncMock(side_effect=replies))
    client = AsyncMock(return_value=SimpleNamespace(pipeline=Mock(return_value=pipe)))
    monkeypatch.setattr(traffic_destinations_aggregator, "_client", client)
    result = await observed_reply.recent_device_internet_reply(_MAC)

    assert result == (recent if event == "stable" else None)
    if event == "disabled":
        client.assert_not_called()
        return
    assert pipe.hget.call_count == 6
    assert all(
        call.args[0].startswith(f"traffic:dest:{_MAC}:ts:")
        and call.args[1] == "internet_reply_at"
        for call in pipe.hget.call_args_list
    )
