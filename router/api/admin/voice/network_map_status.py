import asyncio
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC
from typing import TYPE_CHECKING

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from .assistant_context import Clarification, Inventory
from .device_observations import (
    recent_device_observations,
    recent_device_observations_by_zone,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read
from .zone_inventory_status import zone_count_speech

if TYPE_CHECKING:
    from ...network.ui.network_map import NetworkMapResponse

_AUDIT_SAMPLE_SIZE = 50
_ONLINE_LIST_LIMIT = 20
_RULE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_AUDIT_LABELS = {
    "create": ("utworzenie", "creation"),
    "update": ("zmiana", "update"),
    "delete": ("usunięcie", "deletion"),
    "expire": ("wygaśnięcie", "expiry"),
}


async def _fresh_map_overview() -> "NetworkMapResponse | None":
    from ...network.ui.network_map import network_map_service

    return await optional_read(network_map_service.read_cached_overview(), timeout=0.8)


async def network_map_overview_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    snapshot = await _fresh_map_overview()
    if snapshot is None:
        message = (
            "A fresh Network Map snapshot is unavailable."
            if en
            else "Aktualna migawka Mapy sieci jest niedostępna."
        )
        details: dict = {}
    else:
        devices = len(snapshot.devices)
        online = sum(row.online for row in snapshot.devices)
        links = len(snapshot.topology.connections)
        reported_rules = len(snapshot.connections)
        message = (
            f"Network Map snapshot: {online} of {devices} devices online, {links} topology links and {reported_rules} displayed rules."
            if en
            else f"Migawka Mapy sieci: {online} z {devices} urządzeń online, {links} połączeń topologii i {reported_rules} wyświetlanych reguł."
        )
        details = {
            "snapshot_at": snapshot.last_updated.isoformat(),
            "devices": devices,
            "online_devices": online,
            "topology_links": links,
            "displayed_rules": reported_rules,
        }
    return ExecutionResult(
        action="get_network_map_overview",
        success=snapshot is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def network_map_online_snapshot(
    language: str, *, by_zone: bool = False, target: str | None = None
) -> ExecutionResult:
    en = language == "en"
    operation = "get_zone_online_devices" if by_zone else "get_online_device_count"
    snapshot = await _fresh_map_overview()
    if snapshot is not None:
        stamp = snapshot.last_updated.isoformat()
        details: dict = {"snapshot_at": stamp}
        if by_zone:
            rows = _snapshot_zone_online_counts(snapshot)
            details["zone_online_counts"] = rows
            total = sum(row["online_count"] for row in rows)
        else:
            total = sum(device.online for device in snapshot.devices)
        details["online_devices"] = total
        message = (
            f"Network Map snapshot — {total} online devices ({stamp})."
            if en
            else f"Migawka Mapy sieci — {total} urządzeń online ({stamp})."
        )
    elif recent := await optional_read(
        _recent_online_device_counts(language, by_zone=by_zone), timeout=0.8
    ):
        message, details = recent
    else:
        message = (
            "Fresh online device counts are unavailable."
            if en
            else "Aktualna liczba urządzeń online jest niedostępna."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    if target is not None:
        return _named_zone_online_result(operation, details, target, en)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=zone_count_speech(
            message, details.get("zone_online_counts", []), en, field="online_count"
        ),
        details=details,
    )


def _named_zone_online_result(
    operation: str, details: dict, target: str, en: bool
) -> ExecutionResult:
    zones = [row for row in details["zone_online_counts"] if isinstance(row["id"], str)]
    try:
        zone = Inventory(zones=zones).resolve("zone", target, {})
    except Clarification:
        message = (
            "Specify an exact zone ID or name."
            if en
            else "Podaj dokładny identyfikator lub nazwę strefy."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    name = zone["name"]
    total = zone["online_count"]
    if "snapshot_at" in details:
        stamp = details["snapshot_at"]
        message = (
            f"{name} — {total} online devices in the Network Map snapshot ({stamp})."
            if en
            else f"{name} — {total} urządzeń online według migawki Mapy sieci ({stamp})."
        )
    else:
        window = details["observation_window_minutes"]
        message = (
            f"{name} — {total} devices seen in the last {window} min with this recorded zone."
            if en
            else f"{name} — {total} urządzeń widzianych w ostatnich {window} min według zapisanej strefy."
        )
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            **details,
            "zone_id": zone["id"],
            "online_devices": total,
            "zone_online_counts": [zone],
        },
    )


def _snapshot_zone_online_counts(snapshot: "NetworkMapResponse") -> list[dict]:
    zones = snapshot.topology.zones
    counts = Counter(device.zone for device in snapshot.devices if device.online)
    return [
        {
            "id": zone_id,
            "name": zones[zone_id].name if zone_id in zones else zone_id,
            "online_count": counts[zone_id],
        }
        for zone_id in sorted(
            zones.keys() | {device.zone for device in snapshot.devices}
        )
    ]


@dataclass(frozen=True)
class _OnlineListEvidence:
    devices: list[tuple[str | None, str]]
    details: dict
    labels: dict[str, str] | None = None


async def _online_list_evidence(named_zone: bool) -> _OnlineListEvidence | None:
    snapshot = await _fresh_map_overview()
    labels = None
    if snapshot is not None:
        names: list[tuple[str | None, str]] = [
            (device.zone, device.name) for device in snapshot.devices if device.online
        ]
        details: dict = {"snapshot_at": snapshot.last_updated.isoformat()}
        if named_zone:
            labels = {device.zone: device.zone for device in snapshot.devices}
            labels.update(
                {
                    zone_id: zone.name
                    for zone_id, zone in snapshot.topology.zones.items()
                }
            )
        return _OnlineListEvidence(names, details, labels)
    if not (recent := await optional_read(recent_device_observations(), timeout=0.8)):
        return None
    checked_at, window, observations = recent
    if named_zone:
        from ...network.zones.manager import zone_manager

        definitions = await optional_read(
            zone_manager.list_primary_zone_definitions(), timeout=0.8
        )
        if definitions:
            labels = {zone.zone_id: zone.zone_name for zone in definitions}
    return _OnlineListEvidence(
        [(item.zone, item.name) for item in observations],
        {
            "basis": "recent_device_discovery",
            "checked_at": checked_at.isoformat(),
            "observation_window_minutes": window,
        },
        labels,
    )


async def network_map_online_devices(
    language: str, *, target: str | None = None
) -> ExecutionResult:
    operation = "get_online_device_list"
    en = language == "en"
    evidence = await _online_list_evidence(target is not None)
    if evidence is None:
        message = (
            "Fresh device presence is unavailable."
            if en
            else "Brak aktualnych odczytów obecności urządzeń."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )

    names = evidence.devices
    zone_name = zone_id = None
    if target is not None:
        if evidence.labels is None:
            message = (
                "Current zone definitions are unavailable."
                if en
                else "Aktualne definicje stref są niedostępne."
            )
            return ExecutionResult(
                action=operation, success=False, message=message, speech_text=message
            )
        try:
            zone = Inventory(
                zones=[
                    {"id": key, "name": label} for key, label in evidence.labels.items()
                ]
            ).resolve("zone", target, {})
        except Clarification:
            message = (
                "Specify an exact zone ID or name."
                if en
                else "Podaj dokładny identyfikator lub nazwę strefy."
            )
            return ExecutionResult(
                action=operation, success=False, message=message, speech_text=message
            )
        zone_name = zone["name"]
        zone_id = zone["id"]
        names = [(item_zone, name) for item_zone, name in names if item_zone == zone_id]

    names.sort(key=lambda item: (item[1].casefold(), item[0] or ""))
    rows = [
        {"name": name[:64], "zone": zone_id}
        for zone_id, name in names[:_ONLINE_LIST_LIMIT]
    ]
    total = len(names)
    if "observation_window_minutes" in evidence.details:
        window = evidence.details["observation_window_minutes"]
        message = (
            f"Devices seen in the last {window} min — {total}."
            if en
            else f"Urządzenia widziane w ostatnich {window} min — {total}."
        )
    else:
        message = (
            f"Online in the Network Map — {total}."
            if en
            else f"Urządzenia online na Mapie sieci — {total}."
        )
    if zone_name:
        message = f"{zone_name}. {message}"
    if total > len(rows):
        message += (
            f" Showing {len(rows)}. See Devices for the full list."
            if en
            else f" Wyświetlam {len(rows)}. Pełna lista jest w sekcji Urządzenia."
        )
    spoken_names = ", ".join(name for _, name in names[:2])[:48].strip()
    speech_text = (
        f"{message} {spoken_names}." if spoken_names and total <= 2 else message
    )
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=speech_text,
        details={
            **evidence.details,
            **({"zone_id": zone_id} if zone_id is not None else {}),
            "online_devices": total,
            "online_device_rows": rows,
        },
    )


async def _recent_online_device_counts(
    language: str, *, by_zone: bool
) -> tuple[str, dict] | None:
    recent = await recent_device_observations_by_zone()
    if recent is None:
        return None
    checked_at, window, counts = recent
    en = language == "en"
    total = sum(counts.values())
    details: dict = {
        "basis": "recent_device_discovery",
        "checked_at": checked_at.isoformat(),
        "observation_window_minutes": window,
        "online_devices": total,
    }
    if by_zone:
        rows = await _recent_zone_online_counts(counts, en)
        if rows is None:
            return None
        details["zone_online_counts"] = rows
    if en:
        source = ", grouped by recorded zone" if by_zone else ""
        message = (
            f"Device discovery — {total} devices seen in the last {window} min{source}."
        )
    else:
        source = ", według zapisanych stref" if by_zone else ""
        message = f"Urządzenia widziane w ostatnich {window} min — {total}{source}."
    return message, details


async def _recent_zone_online_counts(
    counts: Counter[str | None], en: bool
) -> list[dict] | None:
    from ...network.zones.manager import zone_manager

    zones = await zone_manager.list_primary_zone_definitions()
    if not zones:
        return None
    labels = {zone.zone_id: zone.zone_name for zone in zones}
    rows: list[dict] = [
        {"id": zone_id, "name": label, "online_count": counts[zone_id]}
        for zone_id, label in sorted(labels.items())
    ]
    unknown = sum(count for zone_id, count in counts.items() if zone_id not in labels)
    if unknown:
        rows.append(
            {
                "id": None,
                "name": "Zone unconfirmed" if en else "Strefa niepotwierdzona",
                "online_count": unknown,
            }
        )
    return rows


async def saved_connection_rules_snapshot(language: str) -> ExecutionResult:
    from ...network.ui.network_map import effective_action_for, network_map_service

    en = language == "en"
    rules = await optional_read(
        network_map_service.read_saved_active_rules(), timeout=1.0
    )
    if rules is None:
        message = (
            "The saved connection rule inventory is unavailable."
            if en
            else "Odczyt zapisanych reguł połączeń jest niedostępny."
        )
        details: dict = {}
    else:
        counts = Counter(effective_action_for(rule.rule_type) for rule in rules)
        allow, block, log = counts["allow"], counts["block"], counts["log"]
        details = {
            "active_saved_rules": len(rules),
            "allow": allow,
            "block": block,
            "log": log,
        }
        message = (
            f"Active saved connection rules: {len(rules)}. Allow: {allow}, block: {block}, log: {log}."
            if en
            else f"Zapisane aktywne reguły połączeń: {len(rules)}. Zezwalanie: {allow}, blokowanie: {block}, rejestrowanie: {log}."
        )
    return ExecutionResult(
        action="get_saved_connection_rules",
        success=rules is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def describe_device_connection_rules(
    name: str, device_uuid: str, mac: str | None, language: str
) -> dict:
    from ...network.ui.network_map import network_map_service, rule_device_sides

    en = language == "en"
    rules = await optional_read(
        network_map_service.read_saved_active_rules(), timeout=1.0
    )
    if rules is None:
        message = (
            "The device's saved connection rules are unavailable."
            if en
            else "Odczyt zapisanych reguł połączeń urządzenia jest niedostępny."
        )
        details = {}
    else:
        sides = [rule_device_sides(rule, mac, device_uuid) for rule in rules]
        total, source, target = (
            sum(any(side) for side in sides),
            sum(a for a, _ in sides),
            sum(b for _, b in sides),
        )
        message = (
            f"Active saved connection rules: {total}. Listed as source in {source}, as destination in {target}."
            if en
            else f"Zapisane aktywne reguły połączeń: {total}. Urządzenie jest źródłem w {source}, a celem w {target}."
        )
        details = {
            "active_saved_rules": total,
            "source_endpoint": source,
            "destination_endpoint": target,
        }
    return {
        "success": rules is not None,
        "message": f"{name}. {message}",
        "data": details,
    }


async def _connection_audit_sample(rule_id: str) -> dict:
    from ...network.ui.network_map import RuleAuditEntry
    from ..routes._audit_query import read_scored_index

    rule_key = DatabaseKeys.connection_rule_key(rule_id)
    records, index = await asyncio.gather(
        db.mget_primary([rule_key]),
        read_scored_index(
            DatabaseKeys.rule_audits_list_key(rule_id),
            0,
            float("inf"),
            offset=0,
            count=_AUDIT_SAMPLE_SIZE,
            primary_only=True,
        ),
    )
    if records == [None] and not index:
        if not await db.absence_confirmed_primary(rule_key):
            raise ValueError("Connection rule absence could not be confirmed")
        return {"state": "not_found"}
    keys = [DatabaseKeys.rule_audit_key(audit_id) for audit_id, _ in index]
    entries = []
    for (audit_id, _), key, raw in zip(
        index, keys, await db.mget_primary(keys), strict=True
    ):
        if raw is None and await db.absence_confirmed_primary(key):
            continue
        if not isinstance(raw, dict) or raw.get("timestamp") is None:
            raise ValueError("Audit record has no timestamp")
        entry = RuleAuditEntry.model_validate(raw)
        if entry.rule_id != rule_id or entry.audit_id != audit_id:
            raise ValueError("Audit record does not match the selected rule and entry")
        if entry.timestamp.tzinfo is None:
            entry.timestamp = entry.timestamp.replace(tzinfo=UTC)
        entries.append(entry)
    details = {"state": "available", "retained_events_examined": len(entries)}
    if entries:
        latest = max(entries, key=lambda row: row.timestamp)
        details.update(
            latest_action=latest.action.value, latest_at=latest.timestamp.isoformat()
        )
    return details


async def connection_rule_audit_snapshot(
    language: str, rule_id: str | None
) -> ExecutionResult:
    en = language == "en"
    if not rule_id or not _RULE_ID.fullmatch(rule_id):
        message = (
            "Specify the connection rule ID."
            if en
            else "Podaj identyfikator reguły połączeń."
        )
        details: dict = {}
    else:
        details = (
            await optional_read(_connection_audit_sample(rule_id), timeout=0.8) or {}
        )
        if details.get("state") == "not_found":
            message = (
                "The rule and its retained audit history were not found."
                if en
                else "Nie znaleziono reguły ani jej zachowanej historii."
            )
        elif details.get("state") != "available":
            message = (
                "Connection rule audit history is unavailable."
                if en
                else "Odczyt historii reguły połączeń jest niedostępny."
            )
        else:
            count = details["retained_events_examined"]
            message = (
                f"Retained audit entries read: {count}."
                if en
                else f"Odczytane zachowane wpisy audytu: {count}."
            )
            if count:
                action = _AUDIT_LABELS[details["latest_action"]][en]
                message += (
                    f" Latest action: {action}."
                    if en
                    else f" Ostatnia operacja: {action}."
                )
    return ExecutionResult(
        action="get_connection_rule_audit",
        success=details.get("state") == "available",
        message=message,
        speech_text=message,
        details=details,
    )
