import asyncio
import ipaddress
import secrets
import struct
from typing import Literal, NamedTuple

from ...core.config import _get_system_value, get_config

_ROOT_DNSKEY_QUESTION = b"\x00\x00\x30\x00\x01"
_ROOT_NS_QUESTION = b"\x00\x00\x02\x00\x01"
_BOGUS_A_QUESTION = b"\x0ddnssec-failed\x03org\x00\x00\x01\x00\x01"
_DNS_HEADER = struct.Struct("!6H")
_AUTHENTIC_DATA = 0x0020
_CHECKING_DISABLED = 0x0010
_RECURSION_DESIRED = 0x0100
_IS_RESPONSE = 0x8000
_OPCODE_OR_TRUNCATED = 0x7A00


class DnssecObservation(NamedTuple):
    status: Literal[
        "authenticated", "not_authenticated", "resolver_error", "unavailable"
    ]
    rcode: int | None = None


class LocalDnsObservation(NamedTuple):
    status: Literal["answered", "empty", "resolver_error", "unavailable"]
    rcode: int | None = None


class _DnsReply(NamedTuple):
    rcode: int
    flags: int
    has_answers: bool


_Endpoint = tuple[str, int]
RejectionResult = Literal["rejected", "answered", "inconclusive"]


class DnssecPathObservation(NamedTuple):
    resolver: DnssecObservation
    front: DnssecObservation
    resolver_rejection: RejectionResult
    front_rejection: RejectionResult


async def _query_local_dns(
    question: bytes,
    *,
    checking_disabled: bool = False,
    endpoint: _Endpoint | None = None,
) -> _DnsReply | None:
    identifier = secrets.randbits(16)
    request_flags = _RECURSION_DESIRED | _AUTHENTIC_DATA
    if checking_disabled:
        request_flags |= _CHECKING_DISABLED
    query = _DNS_HEADER.pack(identifier, request_flags, 1, 0, 0, 0) + question
    try:
        async with asyncio.timeout(1.5):
            host, port = endpoint or (
                "127.0.0.1",
                get_config().dns.UNBOUND_RESOLVER_PORT,
            )
            reader, writer = await asyncio.open_connection(host, port)
            try:
                writer.write(struct.pack("!H", len(query)) + query)
                await writer.drain()
                (size,) = struct.unpack("!H", await reader.readexactly(2))
                response = await reader.readexactly(size)
            finally:
                writer.close()
    except (TimeoutError, OSError, asyncio.IncompleteReadError):
        return None

    question_end = _DNS_HEADER.size + len(question)
    if len(response) < question_end:
        return None
    response_id, flags, questions, answers, _, _ = _DNS_HEADER.unpack_from(response)
    if (
        response_id != identifier
        or not flags & _IS_RESPONSE
        or flags & _OPCODE_OR_TRUNCATED
        or questions != 1
        or response[_DNS_HEADER.size : question_end] != question
    ):
        return None
    return _DnsReply(
        flags & 0x0F, flags, bool(answers and len(response) > question_end)
    )


async def probe_dnssec(*, endpoint: _Endpoint | None = None) -> DnssecObservation:
    reply = await _query_local_dns(_ROOT_DNSKEY_QUESTION, endpoint=endpoint)
    if reply is None:
        return DnssecObservation("unavailable")
    if reply.rcode:
        return DnssecObservation("resolver_error", reply.rcode)
    if reply.flags & _AUTHENTIC_DATA and reply.has_answers:
        return DnssecObservation("authenticated", reply.rcode)
    return DnssecObservation("not_authenticated", reply.rcode)


async def probe_dnssec_rejection(
    *, endpoint: _Endpoint | None = None
) -> RejectionResult:
    checked, unchecked = await asyncio.gather(
        _query_local_dns(_BOGUS_A_QUESTION, endpoint=endpoint),
        _query_local_dns(_BOGUS_A_QUESTION, checking_disabled=True, endpoint=endpoint),
    )
    if (
        checked is None
        or unchecked is None
        or unchecked.rcode
        or not unchecked.has_answers
    ):
        return "inconclusive"
    if (
        checked.flags & _CHECKING_DISABLED
        or unchecked.flags & (_CHECKING_DISABLED | _AUTHENTIC_DATA)
        != _CHECKING_DISABLED
    ):
        return "inconclusive"
    if checked.rcode == 2:
        return "rejected"
    if (
        checked.rcode == 0
        and checked.has_answers
        and not checked.flags & _AUTHENTIC_DATA
    ):
        return "answered"
    return "inconclusive"


def _policy_front_endpoint() -> _Endpoint | None:
    host = str(_get_system_value("UNBOUND_HOST", "127.0.0.1"))
    port = _get_system_value("UNBOUND_PORT", 5353, int)
    resolver_port = get_config().dns.UNBOUND_RESOLVER_PORT
    try:
        address = ipaddress.ip_address(host)
        front = (str(address), port)
        if (
            address.is_loopback
            and type(port) is int
            and 0 < port <= 65535
            and front != ("127.0.0.1", resolver_port)
        ):
            return front
    except ValueError:
        pass
    return None


async def probe_local_dns_replies() -> dict[str, LocalDnsObservation]:
    endpoints: dict[str, _Endpoint | None] = {"resolver": None}
    if front := _policy_front_endpoint():
        endpoints["policy_front"] = front
    replies = await asyncio.gather(
        *(
            _query_local_dns(_ROOT_NS_QUESTION, endpoint=endpoint)
            for endpoint in endpoints.values()
        )
    )
    observations: dict[str, LocalDnsObservation] = {
        "policy_front": LocalDnsObservation("unavailable")
    }
    for service, reply in zip(endpoints, replies, strict=True):
        if reply is None:
            observations[service] = LocalDnsObservation("unavailable")
        elif reply.rcode:
            observations[service] = LocalDnsObservation("resolver_error", reply.rcode)
        else:
            observations[service] = LocalDnsObservation(
                "answered" if reply.has_answers else "empty", reply.rcode
            )
    return observations


async def probe_dnssec_path() -> DnssecPathObservation:
    front = _policy_front_endpoint()
    if front is None:
        resolver, rejection = await asyncio.gather(
            probe_dnssec(), probe_dnssec_rejection()
        )
        return DnssecPathObservation(
            resolver, DnssecObservation("unavailable"), rejection, "inconclusive"
        )

    return DnssecPathObservation(
        *await asyncio.gather(
            probe_dnssec(),
            probe_dnssec(endpoint=front),
            probe_dnssec_rejection(),
            probe_dnssec_rejection(endpoint=front),
        )
    )
