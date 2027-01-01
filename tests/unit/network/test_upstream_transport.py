import asyncio
import os
import struct
import sys
from contextlib import suppress
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from api.network.dns_filter import upstream_transport
from api.network.dns_filter.upstream_transport import (
    UpstreamResponse,
    UpstreamTransportObserver,
    upstream_responses,
)


def _control(kind: int, fields: bytes = b"") -> bytes:
    return struct.pack("!III", 0, len(fields) + 4, kind) + fields


_START = _control(2, struct.pack("!II", 1, 22) + b"protobuf:dnstap.Dnstap")
_STOP = _control(3)


def _data(payload: bytes) -> bytes:
    return struct.pack("!I", len(payload)) + payload


def _event(kind: int, transport: int) -> bytes:
    message = bytes((8, kind, 24, transport, 96, 129, 1, 114, 7)) + b"payload"
    return _data(bytes((114, len(message))) + message + b"\x78\x01")


def _reader(payload: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(payload)
    reader.feed_eof()
    return reader


@pytest.mark.asyncio
async def test_reports_upstream_responses_and_discards_other_event_types() -> None:
    reader = _reader(
        _START
        + _event(7, 3)
        + _event(8, 3)
        + _event(4, 1)
        + _event(8, 2)
        + _event(6, 4)
        + _event(8, 42)
        + _STOP
    )

    assert [response async for response in upstream_responses(reader)] == [
        UpstreamResponse("dot", 129),
        UpstreamResponse("udp", 129),
        UpstreamResponse("tcp", 129),
        UpstreamResponse("other", 129),
    ]


@pytest.mark.parametrize(
    "payload",
    [
        _event(8, 3),
        _START + _START,
        _START + struct.pack("!I", 128 * 1024 + 1),
        struct.pack("!II", 0, 513),
        _control(2, struct.pack("!II", 1, 3) + b"bad"),
        _START + _data(b"\x72\x7f"),
        _START + _data(b"\x80" * 10),
    ],
)
@pytest.mark.asyncio
async def test_rejects_malformed_or_oversized_stream(payload: bytes) -> None:
    with pytest.raises(ValueError):
        await anext(upstream_responses(_reader(payload)))


@pytest.mark.asyncio
async def test_truncated_frame_never_produces_an_observation() -> None:
    with pytest.raises(asyncio.IncompleteReadError):
        await anext(upstream_responses(_reader(_START + _event(8, 3)[:-1])))


def test_observation_window_expires_without_new_traffic(monkeypatch) -> None:
    now = 1000
    monkeypatch.setattr(upstream_transport.time, "time", lambda: now)
    observer = UpstreamTransportObserver()
    for event in (
        UpstreamResponse("dot", now),
        UpstreamResponse("udp", now - 1),
        UpstreamResponse("dot", now - 180),
        UpstreamResponse("dot", now + 1),
    ):
        observer._record(event, now)

    assert observer.snapshot().counts == {"dot": 1, "udp": 1}
    assert observer.snapshot().last_observed_at == 1000
    now = 1180
    assert observer.snapshot().counts == {}
    assert observer.snapshot().last_observed_at is None


@pytest.mark.skipif(sys.platform != "linux", reason="Linux Unix peer credentials")
@pytest.mark.parametrize("trusted", [True, False])
@pytest.mark.asyncio
async def test_observer_counts_events_only_from_the_resolver_uid(
    monkeypatch, tmp_path, trusted
) -> None:
    import pwd

    path = tmp_path / "dnstap.sock"
    monkeypatch.setattr(upstream_transport, "_SOCKET_PATH", path)
    resolver_uid = os.getuid() if trusted else os.getuid() + 1
    monkeypatch.setattr(
        pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=resolver_uid)
    )
    observer = UpstreamTransportObserver()
    record = Mock()
    monkeypatch.setattr(observer, "_record", record)

    await observer.start()
    try:
        reader, writer = await asyncio.open_unix_connection(path)
        try:
            writer.write(_START + _event(8, 3) + _STOP)
            if trusted:
                await asyncio.wait_for(reader.read(), timeout=1)
                assert record.call_args.args[0] == UpstreamResponse("dot", 129)
            else:
                with suppress(ConnectionResetError):
                    await asyncio.wait_for(reader.read(), timeout=1)
                record.assert_not_called()
        finally:
            writer.close()
            with suppress(ConnectionResetError):
                await writer.wait_closed()
    finally:
        await observer.stop()
    assert not path.exists()
