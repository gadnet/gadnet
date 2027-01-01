import asyncio
from typing import TypedDict

from ...monitoring.network_diagnostics import (
    InterfacePackets,
    WanPacketSample,
    sample_wan_packets,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_INTERVAL_SECONDS = 0.25
_TRAFFIC_INTERVAL_SECONDS = 1.0
_LABELS = {
    "errors_in": ("błędy odbioru", "receive errors"),
    "errors_out": ("błędy wysyłania", "transmit errors"),
    "drops_in": ("odrzucenia przy odbiorze", "receive drops"),
    "drops_out": ("odrzucenia przy wysyłaniu", "transmit drops"),
}


class _InterfaceReading(TypedDict):
    counters: dict[str, int] | None
    changes: dict[str, int] | None


async def _observe_wan(
    interval: float = _INTERVAL_SECONDS,
) -> tuple[WanPacketSample | None, WanPacketSample | None]:
    first = await asyncio.to_thread(sample_wan_packets)
    if first is None or not first.readings:
        return None, first
    await asyncio.sleep(interval)
    return first, await asyncio.to_thread(sample_wan_packets)


def _counter_changes(
    previous: InterfacePackets | None, current: InterfacePackets
) -> dict[str, int] | None:
    if previous is None or previous.ifindex != current.ifindex:
        return None
    changes = {
        key: value - previous.counters[key] for key, value in current.counters.items()
    }
    return changes if all(value >= 0 for value in changes.values()) else None


def _describe_counters(counters: dict[str, int], en: bool) -> str:
    return ", ".join(f"{label[en]} {counters[key]}" for key, label in _LABELS.items())


async def wan_packet_status_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    observed = await optional_read(_observe_wan(), timeout=0.8)
    first, current = observed or (None, None)
    details: dict = {}
    if current is None or not current.readings:
        lines = [
            (
                "The WAN interface counters could not be read."
                if en
                else "Odczyt liczników interfejsu WAN jest niedostępny."
            )
        ]
    else:
        same_uplink = first is not None and (first.physical, first.logical) == (
            current.physical,
            current.logical,
        )
        candidates = first.readings if first is not None and same_uplink else {}
        elapsed = (
            round((current.sampled_at - first.sampled_at) * 1000)
            if first is not None
            else 0
        )
        rows: dict[str, _InterfaceReading] = {}
        lines = []
        for name in dict.fromkeys((current.physical, current.logical)):
            if name is None:
                continue
            role = (
                ("WAN fizyczny i logiczny", "Physical and logical WAN")
                if current.physical == current.logical
                else (
                    ("Port WAN", "Physical WAN")
                    if name == current.physical
                    else ("Interfejs logiczny WAN", "Logical WAN")
                )
            )
            header = f"{role[en]} ({name})"
            sample = current.readings.get(name)
            if sample is None:
                unavailable = "reading unavailable" if en else "odczyt niedostępny"
                lines.append(f"{header} — {unavailable}.")
                rows[name] = {"counters": None, "changes": None}
                continue
            lines.append(f"{header} — {_describe_counters(sample.counters, en)}.")
            changes = (
                _counter_changes(candidates.get(name), sample) if elapsed > 0 else None
            )
            rows[name] = {"counters": sample.counters, "changes": changes}
            if changes is None:
                lines.append(
                    "The change in these counters could not be verified."
                    if en
                    else "Zmiana tych liczników jest niepotwierdzona."
                )
            else:
                interval = (
                    f"Change over {elapsed} ms"
                    if en
                    else f"Zmiana w ciągu {elapsed} ms"
                )
                lines.append(f"{interval} — {_describe_counters(changes, en)}.")
                details["interval_ms"] = elapsed
        details["interfaces"] = rows
        lines.append(
            "These are local interface counters. Measuring packet loss across the connection requires a separate check."
            if en
            else "To lokalne liczniki interfejsów. Pomiar utraty pakietów na całej trasie wymaga osobnego testu."
        )
    message = "\n".join(lines)
    return ExecutionResult(
        success=bool(details),
        action="get_wan_packet_status",
        message=message,
        speech_text=message,
        details=details,
    )


def _traffic_rates(
    first: InterfacePackets | None, current: InterfacePackets | None, seconds: float
) -> dict[str, int] | None:
    if first is None or current is None or first.ifindex != current.ifindex:
        return None
    old_rx, old_tx = first.bytes_recv, first.bytes_sent
    new_rx, new_tx = current.bytes_recv, current.bytes_sent
    if (
        old_rx is None
        or old_tx is None
        or new_rx is None
        or new_tx is None
        or not 0 <= old_rx <= new_rx
        or not 0 <= old_tx <= new_tx
    ):
        return None
    return {
        "download_bps": round((new_rx - old_rx) * 8 / seconds),
        "upload_bps": round((new_tx - old_tx) * 8 / seconds),
    }


def _rate_label(bits_per_second: int) -> str:
    if bits_per_second >= 1_000_000_000:
        return f"{bits_per_second / 1_000_000_000:.3g} Gbit/s"
    if bits_per_second >= 1_000_000:
        return f"{bits_per_second / 1_000_000:.3g} Mbit/s"
    if bits_per_second >= 1_000:
        return f"{bits_per_second / 1_000:.3g} kbit/s"
    return f"{bits_per_second} bit/s"


def _sample_traffic(
    first: WanPacketSample | None, current: WanPacketSample | None
) -> tuple[float, dict[str, dict[str, int] | None]] | None:
    if (
        first is None
        or current is None
        or (first.physical, first.logical) != (current.physical, current.logical)
    ):
        return None
    elapsed = current.sampled_at - first.sampled_at
    if elapsed <= 0:
        return None
    names = dict.fromkeys((current.logical, current.physical))
    rates = {
        name: _traffic_rates(
            first.readings.get(name), current.readings.get(name), elapsed
        )
        for name in names
        if name is not None
    }
    return elapsed, rates


async def wan_live_traffic_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    observed = await optional_read(_observe_wan(_TRAFFIC_INTERVAL_SECONDS), timeout=1.8)
    first, current = observed or (None, None)
    sample = _sample_traffic(first, current)
    elapsed, rates = sample or (0.0, {})
    lines = []
    for name, rate in rates.items():
        label = name
        if current is not None and current.physical != current.logical:
            if name == current.logical:
                role = "Logical WAN" if en else "Logiczny WAN"
            else:
                role = "Physical WAN" if en else "Fizyczny WAN"
            label = f"{role} ({name})"
        if rate is None:
            unavailable = "reading unavailable" if en else "odczyt niedostępny"
            lines.append(f"{label} — {unavailable}.")
            continue
        receive = _rate_label(rate["download_bps"])
        transmit = _rate_label(rate["upload_bps"])
        lines.append(
            f"{label} — receiving {receive}, sending {transmit}."
            if en
            else f"{label} — pobieranie {receive}, wysyłanie {transmit}."
        )
    success = any(rate is not None for rate in rates.values())
    if success:
        lines.insert(
            0,
            (
                f"WAN traffic averaged over {elapsed:.2f} seconds."
                if en
                else f"Średni ruch na WAN z {elapsed:.2f} s."
            ),
        )
    else:
        lines.insert(
            0,
            (
                "WAN traffic rate is unavailable."
                if en
                else "Pomiar ruchu na WAN jest niedostępny."
            ),
        )
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_wan_live_traffic",
        success=success,
        message=message,
        speech_text=message,
        details={
            "interval_ms": round(elapsed * 1000) if success else None,
            "interfaces": rates,
        },
    )
