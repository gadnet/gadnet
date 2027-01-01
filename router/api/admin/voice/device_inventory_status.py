from datetime import UTC, datetime

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_TAG_PREVIEW = 8


async def _saved_device_diagnostics(mac: str | None) -> dict:
    from ...devices.scanner import SCAN_RESULT_TTL

    if not mac:
        raise ValueError("The device has no resolved MAC address")
    identifier = DatabaseKeys.normalize_mac_for_key(mac)
    key = DatabaseKeys.nmap_scan_key(identifier)
    (record,) = await db.mget_primary([key])
    if record is None and await db.absence_confirmed_primary(key):
        return {"state": "no_record"}
    if (
        not isinstance(record, dict)
        or not isinstance(record.get("mac"), str)
        or DatabaseKeys.normalize_mac_for_key(record["mac"]) != identifier
        or not isinstance(record.get("scan_timestamp"), str)
    ):
        raise ValueError("Invalid device diagnostic record")
    observed = datetime.fromisoformat(record["scan_timestamp"])
    now = datetime.now(UTC)
    if observed.tzinfo is None or not CLOCK_SANITY_FLOOR <= observed <= now:
        raise ValueError("Invalid device diagnostic timestamp")
    at = observed.astimezone(UTC).isoformat()
    if (now - observed).total_seconds() >= SCAN_RESULT_TTL:
        return {"state": "expired", "observed_at": at}
    ports = record.get("open_ports")
    if not isinstance(ports, list) or not all(
        isinstance(row, dict) and isinstance(row.get("state"), str) for row in ports
    ):
        raise ValueError("Invalid device diagnostic observations")
    return {
        "state": "recorded",
        "observed_at": at,
        "open_port_count": sum(row["state"] == "open" for row in ports),
    }


async def describe_device_diagnostics(
    name: str, mac: str | None, language: str
) -> dict:
    en = language == "en"
    result = await optional_read(_saved_device_diagnostics(mac), timeout=0.8)
    if result is None:
        message = (
            "The saved diagnostic result is unavailable."
            if en
            else "Odczyt zapisanego wyniku diagnostyki jest niedostępny."
        )
    elif result["state"] == "recorded":
        stamp = datetime.fromisoformat(result["observed_at"]).strftime(
            "%Y-%m-%d %H:%M UTC"
        )
        count = result["open_port_count"]
        message = (
            f"Saved diagnostic from {stamp}. Open ports observed at that time: {count}."
            if en
            else f"Zapisana diagnostyka z {stamp}. Otwarte porty wykryte w tym pomiarze: {count}."
        )
    elif result["state"] == "expired":
        message = (
            "The saved diagnostic is older than its retention window."
            if en
            else "Zapisany wynik diagnostyki przekroczył okres przechowywania."
        )
    else:
        message = (
            "No diagnostic result is retained for this device."
            if en
            else "Brak zachowanego wyniku diagnostyki tego urządzenia."
        )
    return {
        "success": result is not None,
        "message": f"{name}. {message}",
        "data": result or {},
    }


async def _saved_device_tags(mac: str | None) -> list[str]:
    if not mac:
        raise ValueError("The device has no resolved MAC address")
    key = DatabaseKeys.device_key(mac)
    (record,) = await db.mget_primary([key])
    if record is None and await db.absence_confirmed_primary(key):
        return []
    if not isinstance(record, dict):
        raise ValueError("Invalid device tag record")
    tags = record.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(value, str) for value in tags):
        raise ValueError("Invalid assigned tags")
    return tags


async def describe_device_tags(name: str, mac: str | None, language: str) -> dict:
    en = language == "en"
    tags = await optional_read(_saved_device_tags(mac), timeout=0.8)
    if tags is None:
        message = (
            "Assigned tags are unavailable."
            if en
            else "Odczyt przypisanych etykiet jest niedostępny."
        )
        details = {}
    else:
        preview = tags[:_TAG_PREVIEW]
        message = (
            f"Assigned tags: {len(tags)}."
            if en
            else f"Przypisane etykiety: {len(tags)}."
        )
        if preview:
            message += " " + ", ".join(preview) + "."
        details = {"assigned_count": len(tags), "tags_preview": preview}
    return {
        "success": tags is not None,
        "message": f"{name}. {message}",
        "data": details,
    }


async def available_device_tags_snapshot(language: str) -> ExecutionResult:
    from ...infrastructure.configuration.config_store import get_config_store

    en = language == "en"
    rows = await optional_read(
        get_config_store().get_device_tags(primary_only=True), timeout=0.8
    )
    details: dict = {}
    if rows is None or any(
        not isinstance(row, dict)
        or not isinstance(row.get("label"), str)
        or not isinstance(row.get("value"), str)
        for row in rows
    ):
        message = (
            "The device tag catalog is unavailable."
            if en
            else "Katalog etykiet urządzeń jest niedostępny."
        )
    else:
        preview = [
            {key: row[key] for key in ("value", "label")} for row in rows[:_TAG_PREVIEW]
        ]
        details = {"tag_count": len(rows), "tags_preview": preview}
        message = (
            f"Available device tags: {len(rows)}."
            if en
            else f"Dostępne etykiety urządzeń: {len(rows)}."
        )
        if preview:
            message += " " + ", ".join(row["label"] for row in preview) + "."
    return ExecutionResult(
        action="get_device_tag_catalog",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def device_merge_proposals_snapshot(language: str) -> ExecutionResult:
    from ...devices import merge_proposals

    en = language == "en"
    proposals = await optional_read(
        merge_proposals.list_proposals(primary_only=True), timeout=1.0
    )
    details: dict = {}
    if proposals is None:
        message = (
            "Pending device merge proposals are unavailable."
            if en
            else "Odczyt oczekujących propozycji scalenia urządzeń jest niedostępny."
        )
    else:
        details = {"pending_proposals": len(proposals)}
        message = (
            f"Pending device merge proposals: {len(proposals)}."
            if en
            else f"Oczekujące propozycje scalenia urządzeń: {len(proposals)}."
        )
        if proposals:
            message += (
                " Review the suggestions on the Devices page."
                if en
                else " Sprawdź propozycje w panelu Urządzenia."
            )
            try:
                stamp = datetime.fromisoformat(str(proposals[0].get("created_at")))
                if stamp.tzinfo is not None:
                    details["latest_proposed_at"] = stamp.astimezone(UTC).isoformat()
            except ValueError:
                pass
    return ExecutionResult(
        action="get_device_merge_proposals",
        success=proposals is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def device_stream_snapshot(language: str) -> ExecutionResult:
    from ..routes.websocket import SSE_REDIS_RELAY_ENABLED, stream_connection_counts

    en = language == "en"
    counts = await optional_read(stream_connection_counts(), timeout=0.5)
    if counts is None:
        message = (
            "Device update stream counters are unavailable."
            if en
            else "Liczniki strumienia aktualizacji urządzeń są niedostępne."
        )
        details = {}
    else:
        total, channels = counts
        devices = channels.get("devices", 0)
        message = (
            f"Open device update subscriptions: {devices}. Open panel event connections: {total}."
            if en
            else f"Otwarte subskrypcje aktualizacji urządzeń: {devices}. Otwarte połączenia zdarzeń panelu: {total}."
        )
        details = {
            "device_channel_subscriptions": devices,
            "total_panel_event_connections": total,
            "redis_relay_configured": SSE_REDIS_RELAY_ENABLED,
        }
    return ExecutionResult(
        action="get_device_stream_status",
        success=counts is not None,
        message=message,
        speech_text=message,
        details=details,
    )
