from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.pubsub_utils import iter_pubsub_messages


class _EndOfScript(Exception):
    pass


_REPO = Path(__file__).resolve().parents[3]

CONVERTED_SITES = (
    "router/api/detection/anomaly_detector.py",
    "router/api/infrastructure/persistence/key_rotation_relay.py",
    "router/api/startup/lifespan.py",
    "router/api/admin/routes/websocket.py",
)


def _pubsub(messages):
    pubsub = MagicMock()
    pubsub.get_message = AsyncMock(side_effect=list(messages))
    return pubsub


@pytest.mark.asyncio
async def test_idle_none_reads_are_skipped_not_raised():
    pubsub = _pubsub(
        [None, None, {"type": "message", "data": b"payload"}, _EndOfScript()]
    )

    got = []
    with pytest.raises(_EndOfScript):
        async for message in iter_pubsub_messages(pubsub):
            got.append(message["data"])

    assert got == [b"payload"]
    assert pubsub.get_message.await_count == 4


@pytest.mark.asyncio
async def test_non_matching_message_types_are_filtered():
    pubsub = _pubsub(
        [
            {"type": "subscribe", "data": 1},
            {"type": "pmessage", "data": b"pattern"},
            {"type": "message", "data": b"real"},
            _EndOfScript(),
        ]
    )

    got = []
    with pytest.raises(_EndOfScript):
        async for message in iter_pubsub_messages(pubsub):
            got.append(message["data"])

    assert got == [b"real"]


@pytest.mark.asyncio
async def test_pattern_mode_yields_pmessages():
    pubsub = _pubsub(
        [
            {"type": "message", "data": b"plain"},
            {"type": "pmessage", "data": b"pattern"},
            _EndOfScript(),
        ]
    )

    got = []
    with pytest.raises(_EndOfScript):
        async for message in iter_pubsub_messages(pubsub, pattern=True):
            got.append(message["data"])

    assert got == [b"pattern"]


@pytest.mark.asyncio
async def test_connection_errors_propagate_to_the_reconnect_loop():
    pubsub = _pubsub([ConnectionError("socket closed")])

    with pytest.raises(ConnectionError):
        async for _ in iter_pubsub_messages(pubsub):  # pragma: no branch
            pytest.fail("should not yield")


@pytest.mark.parametrize("relative_path", CONVERTED_SITES)
def test_converted_sites_do_not_call_pubsub_listen(relative_path):
    source = (_REPO / relative_path).read_text(encoding="utf-8")
    assert "pubsub.listen()" not in source, (
        f"{relative_path} uses pubsub.listen(), which raises the client "
        "socket_timeout on an idle channel — use iter_pubsub_messages()"
    )
