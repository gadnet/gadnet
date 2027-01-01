from __future__ import annotations

import asyncio
import struct
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager
from api.network.dns_filter.dns_protocol_models import ResolverHealthStatus


def test_build_dns_a_query_wire_format():
    q = DNSProtocolManager._build_dns_a_query("dns.quad9.net")
    assert len(q) == 31
    assert q[2:4] == b"\x01\x00"
    assert q[4:6] == b"\x00\x01"
    assert q[12:16] == b"\x03dns"
    assert q[26:27] == b"\x00"
    assert q[27:31] == b"\x00\x01\x00\x01"


def test_build_dns_a_query_strips_trailing_dot():
    a = DNSProtocolManager._build_dns_a_query("example.com")
    b = DNSProtocolManager._build_dns_a_query("example.com.")
    assert a[2:] == b[2:]


def test_build_dns_a_query_rejects_oversize_label():
    with pytest.raises(ValueError, match="63-byte"):
        DNSProtocolManager._build_dns_a_query("a" * 64 + ".example.com")


def test_resolver_health_status_resolves_default_none():
    status = ResolverHealthStatus(
        resolver_id="r1",
        address="1.1.1.1",
        reachable=True,
        tls_valid=True,
    )
    assert status.resolves is None


def test_resolver_health_status_accepts_resolves_flag():
    status = ResolverHealthStatus(
        resolver_id="r1",
        address="1.1.1.1",
        reachable=True,
        tls_valid=True,
        resolves=True,
    )
    assert status.resolves is True


@pytest.mark.asyncio
async def test_probe_dot_resolves_true_on_well_formed_response():
    reader, writer = _dot_exchange()

    result = await DNSProtocolManager._probe_dot_resolves(
        reader, writer, "dns.quad9.net", timeout=1.0
    )
    assert result is True
    assert writer.write.called
    sent = writer.write.call_args[0][0]
    assert len(sent) == 33
    assert struct.unpack(">H", sent[:2])[0] == 31


@pytest.mark.asyncio
async def test_probe_dot_resolves_false_on_timeout():
    writer = MagicMock()
    writer.drain = AsyncMock()
    reader = MagicMock()
    reader.readexactly = AsyncMock(side_effect=TimeoutError())

    result = await DNSProtocolManager._probe_dot_resolves(
        reader, writer, "dns.quad9.net", timeout=0.1
    )
    assert result is False


@pytest.mark.asyncio
async def test_probe_dot_resolves_false_on_short_message():
    writer = MagicMock()
    writer.drain = AsyncMock()
    reader = MagicMock()
    reader.readexactly = AsyncMock(return_value=struct.pack(">H", 4))

    result = await DNSProtocolManager._probe_dot_resolves(
        reader, writer, "dns.quad9.net", timeout=1.0
    )
    assert result is False


@pytest.mark.asyncio
async def test_probe_dot_resolves_false_on_incomplete_read():
    writer = MagicMock()
    writer.drain = AsyncMock()
    reader = MagicMock()
    reader.readexactly = AsyncMock(
        side_effect=asyncio.IncompleteReadError(partial=b"", expected=2)
    )

    result = await DNSProtocolManager._probe_dot_resolves(
        reader, writer, "dns.quad9.net", timeout=1.0
    )
    assert result is False


def _dot_exchange(flags=0x8180, *, wrong_id=False, wrong_question=False):
    reader = asyncio.StreamReader()
    writer = MagicMock()
    writer.drain = AsyncMock()

    def respond(frame):
        body = bytearray(frame[2:])
        struct.pack_into(">H", body, 2, flags)
        if wrong_id:
            body[0] ^= 1
        if wrong_question:
            body[13] ^= 1
        reader.feed_data(struct.pack(">H", len(body)) + body)
        reader.feed_eof()

    writer.write.side_effect = respond
    return reader, writer


@pytest.mark.parametrize(("rcode", "expected"), [(2, False), (3, True), (5, False)])
@pytest.mark.asyncio
async def test_probe_dot_resolves_checks_dns_rcode(rcode, expected):
    reader, writer = _dot_exchange(0x8180 | rcode)
    result = await DNSProtocolManager._probe_dot_resolves(
        reader, writer, "dns.quad9.net", timeout=1.0
    )
    assert result is expected


@pytest.mark.parametrize(
    "reply",
    [
        {"wrong_id": True},
        {"wrong_question": True},
        {"flags": 0x0100},
        {"flags": 0x8380},
    ],
)
@pytest.mark.asyncio
async def test_probe_dot_rejects_unmatched_or_incomplete_replies(reply):
    reader, writer = _dot_exchange(**reply)
    assert not await DNSProtocolManager._probe_dot_resolves(
        reader, writer, "dns.quad9.net", timeout=1.0
    )


def test_resolver_health_status_probe_status_default_skipped():
    status = ResolverHealthStatus(
        resolver_id="r1",
        address="1.1.1.1",
        reachable=False,
    )
    assert status.probe_status == "skipped"


def test_resolver_health_status_probe_status_accepts_four_states():
    for state in ("ok", "failed", "disabled", "skipped"):
        status = ResolverHealthStatus(
            resolver_id="r1",
            address="1.1.1.1",
            reachable=True,
            probe_status=state,
        )
        assert status.probe_status == state


def test_resolver_health_status_probe_status_rejects_invalid():
    import pydantic

    with pytest.raises(pydantic.ValidationError):
        ResolverHealthStatus(
            resolver_id="r1",
            address="1.1.1.1",
            reachable=True,
            probe_status="bogus",
        )
