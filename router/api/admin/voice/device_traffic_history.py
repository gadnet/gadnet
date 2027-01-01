import re
from ipaddress import ip_address

from ...core.config import get_config
from ...core.exceptions import HTTPRateLimitError
from .status_sources import optional_read


def destination_was_requested(prompt: str, destination: str | None) -> bool:
    if not destination:
        return False
    requested = destination.casefold()
    return any(
        word.rstrip(".").casefold() == requested
        for word in re.findall(r"[\w:.%/-]+", prompt)
    )


async def device_destination_volume(
    name: str,
    mac: str,
    requester: str,
    language: str,
    *,
    destination: str | None,
    hours: int,
) -> dict:
    from ...infrastructure.logging.audit_logger import audit_logger
    from ...network.traffic_accounting.aggregator import traffic_destinations_aggregator
    from ..routes.traffic_destinations import _limit_traffic_destination_view

    en = language == "en"
    try:
        address = ip_address(destination or "")
        if "%" in str(address):
            raise ValueError("Scoped destination")
    except ValueError:
        message = (
            "Specify the destination IP address." if en else "Podaj adres IP celu."
        )
        return {"success": False, "message": f"{name}. {message}"}

    mon = get_config().monitoring
    if not mon.flow_enabled:
        message = (
            "Destination history requires per-device accounting and the forensic preset."
            if en
            else "Historia celu wymaga rozliczania ruchu osobno dla urządzeń i trybu forensic."
        )
        return {"success": False, "message": f"{name}. {message}"}
    revision = mon.traffic_acct_mode_revision
    retention = mon.effective_flow_ttl_seconds()

    def can_read() -> bool:
        current = get_config().monitoring
        return (
            current.flow_enabled
            and current.traffic_acct_mode_revision == revision
            and current.effective_flow_ttl_seconds() == retention
        )

    async def read():
        try:
            await _limit_traffic_destination_view(
                requester, int(mon.TRAFFIC_ACCT_VIEW_RATE_PER_MIN)
            )
        except HTTPRateLimitError:
            return None, True
        if not can_read():
            return None, False
        counts = await traffic_destinations_aggregator.read_destination_volume(
            mac, address, hours=hours
        )
        return counts, False

    result = await optional_read(read(), timeout=2.5)
    if result is not None and result[1]:
        message = (
            "The traffic read limit was reached. Try again shortly."
            if en
            else "Osiągnięto limit odczytów ruchu. Spróbuj ponownie za chwilę."
        )
        return {"success": False, "message": f"{name}. {message}"}

    unavailable = (
        "Destination history is unavailable."
        if en
        else "Historia tego celu jest niedostępna."
    )
    counts = result[0] if result is not None else None
    if counts is None or not can_read():
        return {"success": False, "message": f"{name}. {unavailable}"}

    await optional_read(
        audit_logger.log_security_event(
            event_type="security.traffic_flows_viewed",
            username=requester,
            details={
                "device_mac": mac,
                "scope": "exact_destination",
                "hours": hours,
                "hour_buckets_with_volume": counts.observed_hours,
            },
            severity="medium",
        ),
        timeout=0.5,
    )
    if not can_read():
        return {"success": False, "message": f"{name}. {unavailable}"}

    since, until = counts.since, counts.until
    interval = f"{since:%Y-%m-%d %H:%M} – {until:%Y-%m-%d %H:%M} UTC"
    details = {
        "window_start": since.isoformat(),
        "window_end": until.isoformat(),
        "bucket_seconds": 3600,
    }
    if not counts.observed_hours:
        message = (
            f"No byte counters recorded for that destination, {interval}."
            if en
            else f"Brak zapisanych liczników bajtów dla tego celu, {interval}."
        )
        return {"success": False, "message": f"{name}. {message}", "data": details}
    details.update(
        bytes_sent=counts.bytes_out,
        bytes_received=counts.bytes_in,
        observed_hours=counts.observed_hours,
    )
    message = (
        f"Recorded traffic to that destination, {interval}. Sent {counts.bytes_out:,} bytes and received {counts.bytes_in:,} bytes."
        if en
        else f"Zarejestrowany ruch do tego celu, {interval}. Wysłano {counts.bytes_out} bajtów, odebrano {counts.bytes_in} bajtów."
    )
    return {"success": True, "message": f"{name}. {message}", "data": details}
