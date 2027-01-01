import asyncio
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address, ip_address

from .dispatcher import ExecutionResult
from .status_sources import optional_read

_LEGACY_COUNTER = re.compile(r"^\[(\d+):\d+\] ")


def _age(value: object, now: float) -> int | None:
    if type(value) is int and 0 < value <= now:
        return int(now - value)
    return None


def _saved_status() -> dict:
    from ...network import threat_ip

    urls = threat_ip.feed_urls()
    state = threat_ip.read_state()
    now = time.time()
    details: dict = {
        "enabled": threat_ip.enabled(),
        "configured_feeds": len(urls),
        "refresh_hours": threat_ip.refresh_hours(),
        "last_record": None,
    }
    if type(applied := state.get("applied")) is not bool:
        return details
    counts = {}
    if applied:
        for key in ("v4", "v6"):
            count = state.get(key)
            if type(count) is int and count >= 0:
                counts[key] = count
    reports = state.get("feeds")
    sources = {"fetched": 0, "cache": 0, "none": 0}
    if applied and isinstance(reports, dict):
        for report in reports.values():
            if isinstance(report, dict) and isinstance(
                source := report.get("source"), str
            ):
                if source in sources:
                    sources[source] += 1
    details["last_record"] = {
        "applied": applied,
        "matches_current_config": state.get("signature")
        == threat_ip.config_signature(),
        "load_age_seconds": _age(state.get("loaded_at"), now) if applied else None,
        "refresh_age_seconds": _age(state.get("refreshed_at"), now),
        "networks": counts,
        "feed_sources": sources if applied and isinstance(reports, dict) else None,
    }
    return details


async def _nft_drop_rules() -> dict[str, int | None]:
    from ...network import threat_ip
    from ...network.netfilter import names, nft

    rules = await nft.table_rules()
    attached = any(
        rule.chain == "forward" and rule.expr == [{"jump": {"target": names.THREAT_IP}}]
        for rule in rules
    )
    results: dict[str, int | None] = {"ipv4": None, "ipv6": None}
    if not attached:
        return results
    for family, protocol, name in (
        ("ipv4", "ip", threat_ip.SET_V4),
        ("ipv6", "ip6", threat_ip.SET_V6),
    ):
        selector = {
            "left": {"payload": {"protocol": protocol, "field": "daddr"}},
            "right": "@" + name,
        }
        expected = tuple({"match": {**selector, "op": op}} for op in ("==", "in"))
        found = [
            rule.packets
            for rule in rules
            if rule.chain == names.THREAT_IP
            and rule.verdict == "drop"
            and any(expr in expected for expr in rule.expr)
        ]
        if found:
            results[family] = sum(found)
    return results


async def _installed_status() -> dict | None:
    from ...network.netfilter.backend import recorded_backend

    backend = await asyncio.to_thread(recorded_backend)
    if backend == "nftables":
        packets = await _nft_drop_rules()
    else:
        return None
    return {"backend": backend, "drop_packets": packets}


def _saved_lines(status: dict, en: bool) -> list[str]:
    enabled = (
        ("wyłączone", "disabled") if not status["enabled"] else ("włączone", "enabled")
    )
    feeds = status["configured_feeds"]
    lines = [
        (
            f"Malicious-address blocking is {enabled[en]} in settings. Configured feeds — {feeds}."
            if en
            else f"Blokowanie złośliwych adresów jest {enabled[en]} w ustawieniach. Skonfigurowane listy — {feeds}."
        )
    ]
    record = status["last_record"]
    if record is None:
        lines.append(
            "No retained list status is available."
            if en
            else "Brak zapisanego stanu list."
        )
        return lines
    if (age := record["refresh_age_seconds"]) is not None:
        lines.append(
            f"The last recorded feed refresh was {age} s ago."
            if en
            else f"Ostatnie zapisane odświeżenie list było {age} s temu."
        )
    else:
        lines.append(
            "There is no recorded feed refresh time."
            if en
            else "Brak zapisanej daty odświeżenia list."
        )
    if (age := record["load_age_seconds"]) is not None:
        lines.append(
            f"The last recorded load was {age} s ago."
            if en
            else f"Listy ostatnio załadowano {age} s temu według zapisu."
        )
        if len(record["networks"]) == 2:
            networks = sum(record["networks"].values())
            lines.append(
                f"The recorded load included {networks} networks."
                if en
                else f"Zapis obejmuje {networks} sieci."
            )
    if record["feed_sources"] is not None:
        cached = record["feed_sources"]["cache"]
        missing = record["feed_sources"]["none"]
        lines.append(
            f"At the recorded load, {cached} feeds used a cached copy and {missing} had no data."
            if en
            else f"Użyto kopii {cached} list. Dla {missing} list brakowało danych."
        )
    if not record["matches_current_config"]:
        lines.append(
            "The record does not match the current configuration."
            if en
            else "Zapis nie odpowiada bieżącej konfiguracji."
        )
    return lines


async def threat_ip_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    saved, firewall = await asyncio.gather(
        optional_read(asyncio.to_thread(_saved_status), timeout=0.6),
        optional_read(_installed_status(), timeout=1.5),
    )
    lines = (
        _saved_lines(saved, en)
        if saved is not None
        else [
            "Settings are unavailable." if en else "Odczyt ustawień jest niedostępny."
        ]
    )
    if firewall is None:
        lines.append(
            "Live drop rules are unavailable."
            if en
            else "Nie można odczytać bieżących reguł odrzucania."
        )
    else:
        recognized = {
            family: packets
            for family, packets in firewall["drop_packets"].items()
            if packets is not None
        }
        if recognized:
            families = ", ".join(sorted(recognized))
            packets = sum(recognized.values())
            lines.append(
                f"Recognized drop rules attached to forwarding — {families}. Packet count — {packets}."
                if en
                else f"Rozpoznane reguły odrzucania w ścieżce przekazywania — {families}. Licznik pakietów — {packets}."
            )
        else:
            lines.append(
                "The forwarding chain has no recognized malicious-address drop rules."
                if en
                else "Brak rozpoznanych reguł odrzucania złośliwych adresów w ścieżce przekazywania."
            )
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_threat_ip_status",
        success=saved is not None or firewall is not None,
        message=message,
        speech_text=message,
        details={"saved": saved, "firewall": firewall},
    )


async def _read_member(backend: str, address: IPv4Address | IPv6Address) -> bool:
    from ...infrastructure.system.privileged import _run_async

    result = await _run_async("threat_ip_member", [backend, str(address)], None, 1.0)
    if result.strip() == b"present":
        return True
    if result.strip() == b"absent":
        return False
    raise ValueError("Unrecognized threat IP membership result")


async def _read_family_drop(version: int) -> bool:
    return (await _nft_drop_rules())[f"ipv{version}"] is not None


async def _live_membership(
    address: IPv4Address | IPv6Address, *, check_drop: bool
) -> tuple[str | None, bool | None, bool | None]:
    from ...network.netfilter.backend import recorded_backend

    backend = await optional_read(asyncio.to_thread(recorded_backend), timeout=0.4)
    if backend != "nftables":
        return backend, None, None
    member_read = optional_read(_read_member(backend, address), timeout=None)
    if check_drop:
        member, drop = await asyncio.gather(
            member_read,
            optional_read(_read_family_drop(address.version), timeout=1.2),
        )
        return backend, member, drop
    return backend, await member_read, None


_MEMBERSHIP = {
    True: ("figuruje na liście zagrożeń w jądrze", "is in the kernel threat list"),
    False: (
        "nie figuruje na liście zagrożeń w jądrze",
        "is absent from the kernel threat list",
    ),
    None: (
        "brak odczytu z listy zagrożeń w jądrze",
        "membership in the kernel threat list is unavailable",
    ),
}


def _target_address(target: str | None) -> IPv4Address | IPv6Address | None:
    if not target or "%" in target:
        return None
    try:
        return ip_address(target)
    except ValueError:
        return None


def _address_required(operation: str, en: bool) -> ExecutionResult:
    message = (
        "Enter one IPv4 or IPv6 address." if en else "Podaj jeden adres IPv4 albo IPv6."
    )
    return ExecutionResult(
        action=operation, success=False, message=message, speech_text=message
    )


async def threat_ip_member_snapshot(language: str, target: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_threat_ip_status"
    address = _target_address(target)
    if address is None:
        return _address_required(operation, en)
    backend, member, drop = await _live_membership(address, check_drop=True)
    membership = _MEMBERSHIP[member][en]
    forwarding = {
        True: (
            "The forwarding chain has a recognized destination drop rule.",
            "Łańcuch przekazywania ma rozpoznaną regułę odrzucania adresu docelowego.",
        ),
        False: (
            "The forwarding chain has no recognized destination drop rule for this address family.",
            "Brak rozpoznanej reguły odrzucania w ścieżce przekazywania dla tej rodziny adresów.",
        ),
        None: (
            "The forwarding-rule reading is unavailable.",
            "Odczyt reguły przekazywania jest niedostępny.",
        ),
    }[drop][en]
    message = f"{address} — {membership}. {forwarding}"
    return ExecutionResult(
        action=operation,
        success=member is not None,
        target=str(address),
        message=message,
        speech_text=message,
        details={"backend": backend, "member": member, "destination_drop_rule": drop},
    )


def _source_message(saved: tuple[int, int, list[str]] | None, en: bool) -> list[str]:
    if saved is None or (saved[0] and not saved[1]):
        return [
            (
                "Saved threat feed copies are unavailable."
                if en
                else "Zapisane kopie list zagrożeń są niedostępne."
            )
        ]
    configured, checked, hosts = saved
    if not configured:
        return [
            (
                "No threat feeds are configured."
                if en
                else "Nie skonfigurowano żadnej listy zagrożeń."
            )
        ]
    sources = ", ".join(hosts)
    if sources:
        lines = [
            (
                f"Found in saved threat feeds from {sources}."
                if en
                else f"Adres występuje w zapisanych kopiach list z {sources}."
            )
        ]
    else:
        lines = [
            (
                "No match in the saved copies that could be checked."
                if en
                else "Brak dopasowania w sprawdzonych kopiach list."
            )
        ]
    if checked < configured:
        lines.append(
            f"Checked {checked} of {configured} saved copies."
            if en
            else f"Sprawdzono {checked} z {configured} zapisanych kopii."
        )
    return lines


async def threat_ip_sources_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    from ...network.threat_ip import cached_feed_sources

    en = language == "en"
    operation = "get_threat_ip_sources"
    address = _target_address(target)
    if address is None:
        return _address_required(operation, en)
    saved, (_, member, _) = await asyncio.gather(
        optional_read(asyncio.to_thread(cached_feed_sources, address), timeout=0.8),
        _live_membership(address, check_drop=False),
    )
    lines = _source_message(saved, en)
    lines.append(f"{address} — {_MEMBERSHIP[member][en]}.")
    if saved is not None and saved[2]:
        lines.append(
            "The saved copies alone cannot establish the source of a current firewall entry."
            if en
            else "Same zapisane kopie nie pozwalają ustalić źródła bieżącego wpisu zapory."
        )
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=member is not None
        or (saved is not None and (not saved[0] or saved[1] > 0)),
        target=str(address),
        message=message,
        speech_text=message,
        details={
            "member": member,
            "configured_feeds": saved[0] if saved is not None else None,
            "checked_feeds": saved[1] if saved is not None else None,
            "matching_hosts": saved[2] if saved is not None else [],
        },
    )


_THREAT_HISTORY_HOURS = 24
_THREAT_HISTORY_LIMIT = 128


@dataclass(frozen=True)
class ThreatConnection:
    device_name: str
    mac: str
    protocol: str
    port: int
    source: tuple[IPv4Address | IPv6Address, int] | None = None

    def matches(self, details: dict) -> bool:
        mac = details.get("device_mac")
        protocol = details.get("protocol")
        port = details.get("destination_port")
        if not (
            isinstance(mac, str)
            and mac.casefold() == self.mac.casefold()
            and isinstance(protocol, str)
            and protocol.casefold() == self.protocol
            and type(port) in (str, int)
            and str(port) == str(self.port)
        ):
            return False
        if self.source is None:
            return True
        source_ip, source_port = self.source
        observed_ip = details.get("source_ip")
        observed_port = details.get("source_port")
        return (
            isinstance(observed_ip, str)
            and _target_address(observed_ip) == source_ip
            and type(observed_port) in (str, int)
            and str(observed_port) == str(source_port)
        )


def _latest_threat_hit(
    records: list[tuple[str, float, object]],
    address: IPv4Address | IPv6Address,
    event_type: str,
    connection: ThreatConnection | None = None,
) -> tuple[float, int | None] | None:
    for key, score, event in records:
        if (
            not isinstance(event, dict)
            or event.get("event_type") != event_type
            or not isinstance(event.get("event_id"), str)
            or key != f"security_event:{event['event_id']}"
        ):
            continue
        details = event.get("details")
        if not isinstance(details, dict):
            continue
        destination = details.get("destination_ip")
        if not isinstance(destination, str) or _target_address(destination) != address:
            continue
        if connection is not None and not connection.matches(details):
            continue
        count = details.get("drops_logged")
        return (
            score,
            count if connection is None and type(count) is int and count > 0 else None,
        )
    return None


async def threat_ip_history_snapshot(
    language: str, target: str | None, *, connection: ThreatConnection | None = None
) -> ExecutionResult:
    from ...infrastructure.logging.audit_logger import (
        AUDIT_INDEX_SECURITY,
        AUDIT_INDEX_THREAT_IP,
        THREAT_IP_HIT_EVENT,
    )
    from .operations_status import _indexed_audit_records

    en = language == "en"
    operation = (
        "get_threat_connection_history" if connection else "get_threat_ip_history"
    )
    address = _target_address(target)
    if address is None:
        return _address_required(operation, en)
    now_ns = time.time_ns()
    pages = await asyncio.gather(
        *(
            optional_read(
                _indexed_audit_records(
                    index,
                    _THREAT_HISTORY_LIMIT,
                    now_ns=now_ns,
                    window_hours=_THREAT_HISTORY_HOURS,
                ),
                timeout=1.0,
            )
            for index in (AUDIT_INDEX_THREAT_IP, AUDIT_INDEX_SECURITY)
        )
    )
    available = any(page is not None for page in pages)
    matches = [
        match
        for page in pages
        if page is not None
        and (
            match := _latest_threat_hit(
                page[1], address, THREAT_IP_HIT_EVENT, connection
            )
        )
        is not None
    ]
    subject = str(address)
    if connection is not None:
        service = f"{address} ({connection.protocol.upper()} {connection.port})"
        origin = connection.device_name
        if connection.source is not None:
            source_ip, source_port = connection.source
            origin = f"{origin} ({source_ip}, {source_port})"
        subject = f"{origin} to {service}" if en else f"{origin} → {service}"
    latest = None
    drops_logged = None
    if matches:
        score, drops_logged = max(matches, key=lambda match: match[0])
        latest = datetime.fromtimestamp(score / 10**9, UTC)
        observed_at = latest.strftime("%Y-%m-%d %H:%M UTC")
        message = (
            f"The latest matching threat-list block entry for {subject} was recorded at {observed_at}."
            if en
            else f"Ostatni wpis o odrzuceniu przez listę zagrożeń dla {subject} pochodzi z {observed_at}."
        )
    elif available:
        message = (
            f"No threat-list block for {subject} was found in the checked audit records from the last 24 hours."
            if en
            else f"W sprawdzonej części dziennika z ostatnich 24 godzin brak wpisu o odrzuceniu przez listę zagrożeń dla {subject}."
        )
    else:
        message = (
            "The threat-list block history is unavailable."
            if en
            else "Historia odrzuceń przez listę zagrożeń jest niedostępna."
        )
    return ExecutionResult(
        action=operation,
        success=available,
        target=str(address),
        message=message,
        speech_text=message,
        details={
            "latest_recorded_block_at": latest.isoformat() if latest else None,
            "drops_in_latest_record": drops_logged,
            "window_hours": _THREAT_HISTORY_HOURS,
            "audit_available": available,
        },
    )
