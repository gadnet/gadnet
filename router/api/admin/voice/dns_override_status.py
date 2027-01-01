import asyncio

from ...network.dns_filter.models import DeviceDNSOverride, ListType
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_PREVIEW = 6


async def dns_custom_domains_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.dns_filter.manager import dns_filter_manager

    action = "get_dns_custom_domains"
    en = language == "en"
    list_type = {"allow": ListType.WHITELIST, "block": ListType.BLACKLIST}.get(
        target or ""
    )
    if target not in {None, "allow", "block", "global"}:
        message = (
            "Choose allow, block or global entries."
            if en
            else "Wskaż wpisy zezwalające, blokujące lub globalne."
        )
        return ExecutionResult(
            action=action, success=False, message=message, speech_text=message
        )
    entries = await optional_read(
        dns_filter_manager.list_custom_domains(
            list_type=list_type, global_only=target == "global", primary_only=True
        ),
        timeout=1.5,
    )
    if entries is None:
        message = (
            "The saved individual DNS entries are unavailable."
            if en
            else "Zapisane wpisy pojedynczych domen DNS są niedostępne."
        )
        return ExecutionResult(
            action=action, success=False, message=message, speech_text=message
        )
    allowed = sum(row.list_type == ListType.WHITELIST for row in entries)
    total = len(entries)
    global_count = sum(row.zone_id is None for row in entries)
    summary = (
        f"Saved individual DNS entries — {total}, allow {allowed}, block {total - allowed}. Global entries — {global_count}."
        if en
        else f"Zapisane wpisy pojedynczych domen DNS — {total}, zezwalające {allowed}, blokujące {total - allowed}. Globalne — {global_count}."
    )
    preview = [
        {
            "domain": row.domain,
            "action": "allow" if row.list_type == ListType.WHITELIST else "block",
            "zone": row.zone_id,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        }
        for row in entries[:_PREVIEW]
    ]
    message = summary
    if preview:
        shown = ", ".join(str(row["domain"]) for row in preview)
        message += f" Shown — {shown}." if en else f" Przykładowe wpisy — {shown}."
    return ExecutionResult(
        action=action,
        success=True,
        message=message,
        speech_text=summary,
        details={
            "filter": target,
            "total": total,
            "allow": allowed,
            "block": total - allowed,
            "global": global_count,
            "zone_specific": total - global_count,
            "preview": preview,
            "preview_limited": len(preview) < total,
        },
    )


async def dns_device_overrides_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.manager import dns_filter_manager

    action = "get_dns_device_overrides"
    en = language == "en"
    rows = await optional_read(
        dns_filter_manager.list_device_overrides(primary_only=True), timeout=1.5
    )
    if rows is None:
        message = (
            "The saved device DNS overrides are unavailable."
            if en
            else "Zapisane wyjątki DNS urządzeń są niedostępne."
        )
        return ExecutionResult(
            action=action, success=False, message=message, speech_text=message
        )
    enabled = sum(row.enabled for row in rows)
    replacement = sum(row.enabled and row.override_zone for row in rows)
    message = (
        f"Saved device DNS override records — {len(rows)}, enabled — {enabled}. Enabled records set to replace zone settings — {replacement}."
        if en
        else f"Zapisane wyjątki DNS urządzeń — {len(rows)}, włączone — {enabled}. Ustawienie zastępowania konfiguracji strefy — {replacement} włączonych wpisów."
    )
    return ExecutionResult(
        action=action,
        success=True,
        message=message,
        speech_text=message,
        details={
            "total": len(rows),
            "enabled": enabled,
            "disabled": len(rows) - enabled,
            "enabled_zone_replacement": replacement,
        },
    )


async def _device_override_records(
    identifier: str, mac: str
) -> list[tuple[str, DeviceDNSOverride]]:
    from ...core.database import db
    from ...core.database_keys import DatabaseKeys
    from ...network.dns_filter.device_keys import is_mac_key, normalize_device_key

    candidates = list(
        dict.fromkeys(
            key for value in (identifier, mac) if (key := normalize_device_key(value))
        )
    )
    if not candidates:
        raise ValueError("No current device key")
    keys = [DatabaseKeys.dns_device_override_key(key) for key in candidates]
    values = await db.mget_primary(keys)
    missing = [key for key, value in zip(keys, values, strict=True) if value is None]
    if missing and not all(
        await asyncio.gather(*(db.absence_confirmed_primary(key) for key in missing))
    ):
        raise ValueError("Device DNS override value is unreadable")
    records = []
    for candidate, value in zip(candidates, values, strict=True):
        if value is None:
            continue
        row = DeviceDNSOverride.model_validate(value)
        if normalize_device_key(row.device_uuid) != candidate:
            raise ValueError("Device DNS override key does not match its stored ID")
        records.append(("mac" if is_mac_key(candidate) else "uuid", row))
    return records


async def device_dns_override_snapshot(
    name: str, identifier: str, mac: str, language: str
) -> dict:
    en = language == "en"
    rows = await optional_read(_device_override_records(identifier, mac), timeout=1.5)
    if rows is None:
        message = (
            "Saved DNS overrides are unavailable."
            if en
            else "Zapisane wyjątki DNS są niedostępne."
        )
        return {"success": False, "message": f"{name}. {message}"}
    if not rows:
        message = (
            "No saved DNS override for this device."
            if en
            else "Brak zapisanego wyjątku DNS dla tego urządzenia."
        )
        return {
            "success": True,
            "message": f"{name}. {message}",
            "data": {"total": 0, "records": []},
        }
    records = [
        {
            "key_type": kind,
            "enabled": row.enabled,
            "override_zone": row.override_zone,
            "allow_count": len(row.custom_whitelist),
            "block_count": len(row.custom_blacklist),
            "extra_sources": len(row.custom_sources),
            "blocked_sources": len(row.blocked_sources),
        }
        for kind, row in rows
    ]
    message = [
        (
            f"Saved DNS override records — {len(rows)}."
            if en
            else f"Zapisane wyjątki DNS — {len(rows)}."
        )
    ]
    for row in records:
        label = "MAC" if row["key_type"] == "mac" else "UUID"
        if en:
            state = "enabled" if row["enabled"] else "disabled"
            message.append(
                f"{label} — {state}, allow {row['allow_count']}, block {row['block_count']}."
            )
        else:
            state = "włączony" if row["enabled"] else "wyłączony"
            message.append(
                f"{label} — {state}, zezwalające {row['allow_count']}, blokujące {row['block_count']}."
            )
    return {
        "success": True,
        "message": f"{name}. {' '.join(message)}",
        "data": {"total": len(records), "records": records},
    }
