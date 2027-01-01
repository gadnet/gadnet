import asyncio
import re
import time
from collections.abc import Hashable
from io import BytesIO

from ...core.config import get_config
from ...network.connection_rule_scope import ipv6_scoping_enabled
from ...network.conntrack_broker import snapshot
from .device_ipv6 import read_ipv6_pair_identities
from .device_network_state import DnsLeaseEvidence, dns_lease_evidence
from .status_sources import optional_read

_SAMPLE_INTERVAL = 1.05
_ROW = re.compile(
    rb"(ipv[46]) \d+ (tcp|udp) \d+ \d+ "
    rb"src=([\da-f:.]+) dst=([\da-f:.]+) sport=(\d+) dport=(\d+) bytes=(\d+) "
    rb"src=\4 dst=\3 sport=\6 dport=\5 bytes=(\d+) id=(\d+) zone=(\d+)\n"
)
_FlowKey = tuple[bytes, ...]
_Counters = tuple[int, int]
_Pair = tuple[DnsLeaseEvidence, DnsLeaseEvidence]
_AddressPair = tuple[dict[bytes, Hashable], dict[bytes, Hashable]]
_Peers = tuple[frozenset[bytes], frozenset[bytes]]
_Exchange = tuple[bool, bool]


def _pair_counters(raw: bytes, pairs: dict[bytes, _Peers]) -> dict[_FlowKey, _Counters]:
    counters: dict[_FlowKey, _Counters] = {}
    for line in BytesIO(raw):
        if match := _ROW.fullmatch(line):
            family, proto, src, dst, sport, dport, outbound, reply, identifier, zone = (
                match.groups()
            )
            peers = pairs.get(family)
            if peers and (
                (src in peers[0] and dst in peers[1])
                or (src in peers[1] and dst in peers[0])
            ):
                counters[family, src, proto, dst, sport, dport, identifier, zone] = (
                    int(outbound),
                    int(reply),
                )
    return counters


async def _leases(source: str, destination: str) -> _Pair | None:
    first, second = await asyncio.gather(
        dns_lease_evidence(source), dns_lease_evidence(destination)
    )
    if first is None or second is None or first.ip == second.ip:
        return None
    return first, second


async def _ipv4_pair(source: str, destination: str) -> _AddressPair | None:
    pair = await _leases(source, destination)
    if pair is None or max(lease.observed_at for lease in pair) >= (
        time.time() - _SAMPLE_INTERVAL
    ):
        return None
    return {pair[0].ip.encode("ascii"): pair[0]}, {pair[1].ip.encode("ascii"): pair[1]}


async def _ipv6_pair(source: str, destination: str) -> _AddressPair | None:
    pair = await read_ipv6_pair_identities(source, destination)
    if pair is None:
        return None
    cutoff = time.time() - _SAMPLE_INTERVAL
    first, second = (
        {
            address: identity
            for address, identity in addresses.items()
            if identity.assigned_at.timestamp() < cutoff
        }
        for addresses in pair
    )
    return dict(first), dict(second)


async def _read_pairs(
    source: str, destination: str, families: tuple[str, ...]
) -> dict[bytes, _AddressPair]:
    readers = {"ipv4": _ipv4_pair, "ipv6": _ipv6_pair}
    pairs = await asyncio.gather(
        *(
            optional_read(readers[family](source, destination), timeout=0.75)
            for family in families
        )
    )
    return {
        family.encode("ascii"): pair
        for family, pair in zip(families, pairs, strict=True)
        if pair is not None and all(pair)
    }


def _stable_pairs(
    before: dict[bytes, _AddressPair], after: dict[bytes, _AddressPair]
) -> dict[bytes, _Peers]:
    stable = {}
    for family in before.keys() & after.keys():
        old_source, old_destination = before[family]
        new_source, new_destination = after[family]
        source = frozenset(
            address
            for address, owner in old_source.items()
            if new_source.get(address) == owner
        )
        destination = frozenset(
            address
            for address, owner in old_destination.items()
            if new_destination.get(address) == owner
        )
        if source and destination and source.isdisjoint(destination):
            stable[family] = (source, destination)
    return stable


async def _sample_exchange(
    source: str,
    destination: str,
    families: tuple[str, ...] = ("ipv4",),
) -> tuple[str, dict[str, _Exchange] | None]:
    first = await _read_pairs(source, destination, families)
    if not first:
        return "identity_unavailable", None
    before = await snapshot("all")
    if before is None:
        return "source_unavailable", None
    await asyncio.sleep(_SAMPLE_INTERVAL)
    after = await snapshot("all")
    if after is None:
        return "source_unavailable", None
    if any(sample.raw and b" id=" not in sample.raw for sample in (before, after)):
        return "source_unavailable", None
    last = await _read_pairs(
        source, destination, tuple(family.decode("ascii") for family in first)
    )
    pairs = _stable_pairs(first, last)
    if not pairs:
        return "identity_unavailable", None
    initial, current = await asyncio.gather(
        asyncio.to_thread(_pair_counters, before.raw, pairs),
        asyncio.to_thread(_pair_counters, after.raw, pairs),
    )
    observed = {
        (key[0], key[1])
        for key in initial.keys() & current.keys()
        if current[key][0] > initial[key][0] and current[key][1] > initial[key][1]
    }
    return "observed", {
        family.decode("ascii"): (
            any((family, address) in observed for address in peers[0]),
            any((family, address) in observed for address in peers[1]),
        )
        for family, peers in pairs.items()
    }


_UNAVAILABLE = {
    "privacy_mode": (
        "Obserwacja wymaga trybu statystyk ruchu dla poszczególnych urządzeń.",
        "Pair observation requires per-device traffic accounting.",
    ),
    "identity_unavailable": (
        "Nie udało się potwierdzić stabilnych adresów obu urządzeń dla wybranej wersji IP.",
        "The router could not confirm stable addresses for both devices for the selected IP version.",
    ),
    "ipv6_disabled": (
        "Obsługa IPv6 jest wyłączona w routerze.",
        "IPv6 is disabled on the router.",
    ),
    "source_unavailable": (
        "Odczyt bieżącego ruchu śledzonego przez router jest niedostępny.",
        "The live connection tracking read is unavailable.",
    ),
}
_EXCHANGE_LABELS = (
    ("Bez potwierdzonej wymiany w próbie", "No exchange confirmed in the sample"),
    ("Wzrosły liczniki ruchu w obie strony", "Traffic counters increased both ways"),
)


async def device_pair_traffic_snapshot(
    source: dict,
    destination: dict,
    language: str,
    *,
    requester: str,
    family: str | None = None,
) -> dict:
    from ...infrastructure.logging.audit_logger import audit_logger
    from ..routes.traffic_destinations import _limit_traffic_destination_view

    en = language == "en"
    settings = get_config().monitoring
    revision = settings.traffic_acct_mode_revision
    state, observed = "privacy_mode", None
    if requester and settings.TRAFFIC_ACCT_MODE == "per-device":
        ipv6 = family != "ipv4" and ipv6_scoping_enabled()
        if family == "ipv6" and not ipv6:
            return {"success": False, "message": _UNAVAILABLE["ipv6_disabled"][en]}
        families = (family,) if family else (("ipv4", "ipv6") if ipv6 else ("ipv4",))
        await _limit_traffic_destination_view(
            requester, settings.TRAFFIC_ACCT_VIEW_RATE_PER_MIN
        )
        sample = await optional_read(
            _sample_exchange(source["mac"], destination["mac"], families), timeout=3.4
        )
        state, observed = sample or ("source_unavailable", None)
        if get_config().monitoring.traffic_acct_mode_revision != revision:
            state, observed = "privacy_mode", None
    if observed is None:
        return {"success": False, "message": _UNAVAILABLE[state][en]}
    await optional_read(
        audit_logger.log_security_event(
            event_type="security.traffic_device_pair_viewed",
            username=requester,
            details={"source_mac": source["mac"], "peer_mac": destination["mac"]},
            severity="medium",
        ),
        timeout=0.3,
    )
    if get_config().monitoring.traffic_acct_mode_revision != revision:
        return {"success": False, "message": _UNAVAILABLE["privacy_mode"][en]}
    return _describe_exchange(source["name"], destination["name"], observed, en)


def _describe_exchange(
    source: str,
    destination: str,
    observed: dict[str, _Exchange],
    en: bool,
) -> dict:
    heading = (
        "Connections opened from {0} to {1}." if en else "Połączenia od {0} do {1}."
    )
    lines = []
    for family, (forward, reverse) in sorted(observed.items()):
        lines.append(
            f"{'IPv4' if family == 'ipv4' else 'IPv6'}. "
            f"{heading.format(source, destination)} {_EXCHANGE_LABELS[forward][en]}. "
            f"{heading.format(destination, source)} {_EXCHANGE_LABELS[reverse][en]}."
        )
    lines.append(
        "The sample covers TCP and UDP flows visible to the router."
        if en
        else "Próba obejmuje ruch TCP i UDP widoczny dla routera."
    )
    return {
        "success": True,
        "message": " ".join(lines),
        "data": {
            "basis": (
                f"{next(iter(observed))}_conntrack_counter_growth"
                if len(observed) == 1
                else "conntrack_counter_growth"
            ),
            "source_initiated": any(values[0] for values in observed.values()),
            "destination_initiated": any(values[1] for values in observed.values()),
            "families": {
                ip: {"source_initiated": forward, "destination_initiated": reverse}
                for ip, (forward, reverse) in observed.items()
            },
        },
    }
