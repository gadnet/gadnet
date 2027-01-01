from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...network.reachability import ZonePolicy, zone_forward_verdict
from ...network.zones.compatibility import simulator_zone_matrix
from .assistant_context import load_zone_inventory
from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

_DETAIL_PAIR_LIMIT = 64
_MISMATCH_EXAMPLES = 4


async def _simulator_for_active_zones(zones: dict) -> dict[str, bool] | None:
    zone_ids = tuple(zones)
    records = await db.mget_primary(
        [DatabaseKeys.network_zone_key(zone_id) for zone_id in zone_ids]
    )
    if len(records) != len(zone_ids) or any(
        not isinstance(record, dict)
        or record.get("zone_id") != zone_id
        or not isinstance(record.get("inter_zone_access"), dict)
        for zone_id, record in zip(zone_ids, records, strict=True)
    ):
        return None
    return simulator_zone_matrix(records)


def _summarize_matrix(zones: dict, simulator: dict[str, bool] | None) -> dict:
    policies = {
        key: ZonePolicy(key, zone.internet_access, zone.inter_zone_access)
        for key, zone in zones.items()
    }
    pairs = []
    mismatches = []
    allowed_by_zone: dict[str, list[str]] = {zone_id: [] for zone_id in zones}
    allowed_count = mismatch_count = comparable_count = 0
    for source in zones:
        for destination in zones:
            if source == destination:
                continue
            allowed, reason = zone_forward_verdict(source, destination, policies)
            allowed_count += int(allowed)
            if allowed:
                allowed_by_zone[source].append(destination)
            projected = (
                simulator.get(f"{source},{destination}")
                if simulator is not None
                else None
            )
            if projected is not None:
                comparable_count += 1
                if projected != allowed:
                    mismatch_count += 1
                    if len(mismatches) < _MISMATCH_EXAMPLES:
                        mismatches.append((source, destination))
            if len(pairs) < _DETAIL_PAIR_LIMIT:
                pair = {
                    "source_zone": source,
                    "destination_zone": destination,
                    "allowed": allowed,
                    "reason": reason.code,
                }
                if simulator is not None:
                    pair["simulator_allowed"] = projected
                pairs.append(pair)
    directions = len(zones) * (len(zones) - 1)
    return {
        "zone_count": len(zones),
        "direction_count": directions,
        "allowed_count": allowed_count,
        "blocked_count": directions - allowed_count,
        "pairs": pairs,
        "allowed_by_zone": allowed_by_zone,
        "pairs_truncated": len(pairs) < directions,
        "comparable_count": comparable_count if simulator is not None else None,
        "mismatch_count": mismatch_count if simulator is not None else None,
        "mismatch_examples": mismatches,
    }


async def zone_matrix_snapshot(language: str, target: str | None) -> ExecutionResult:
    operation = "get_zone_matrix"
    en = language == "en"
    inventory = await optional_read(load_zone_inventory(), timeout=1.5)
    zones = {zone.zone_id: zone for zone in inventory.zone_records} if inventory else {}
    if not zones:
        message = (
            "The loaded zone policy is unavailable."
            if en
            else "Brak odczytu bieżącej polityki stref."
        )
        return _reply(operation, message, success=False)
    labels = {zone_id: zone.zone_name or zone_id for zone_id, zone in zones.items()}
    compare = target == "simulator"
    simulator = (
        await optional_read(_simulator_for_active_zones(zones), timeout=0.8)
        if compare
        else None
    )
    summary = _summarize_matrix(zones, simulator)
    allowed, blocked = summary["allowed_count"], summary["blocked_count"]
    lines = [
        (
            f"Zone policy for new connections between different zones. Allowed directions — {allowed}. Blocked directions — {blocked}."
            if en
            else f"Polityka nowych połączeń między różnymi strefami. Kierunki dozwolone — {allowed}. Kierunki blokowane — {blocked}."
        )
    ]
    for source, destinations in list(summary["allowed_by_zone"].items())[:8]:
        names = ", ".join(labels[zone_id] for zone_id in destinations[:8])
        more = len(destinations) - 8
        if more > 0:
            names += f" (+{more})"
        lines.append(f"{labels[source]} → {names or ('none' if en else 'brak')}.")
    if len(zones) > 8:
        lines.append(
            f"The summary includes {len(zones) - 8} more source zones."
            if en
            else f"Podsumowanie uwzględnia jeszcze {len(zones) - 8} stref źródłowych."
        )
    if simulator is not None:
        differences = summary["mismatch_count"]
        compared = summary["comparable_count"]
        lines.append(
            f"Simulator projection from saved Redis settings. {compared} directions compared, {differences} differences."
            if en
            else f"Macierz symulatora z ustawień zapisanych w Redis. Porównane kierunki — {compared}. Różnice — {differences}."
        )
        for source, destination in summary["mismatch_examples"]:
            lines.append(f"{labels[source]} → {labels[destination]}.")
    elif compare:
        lines.append(
            "The saved settings needed for the simulator comparison are unavailable."
            if en
            else "Brakuje zapisanych ustawień potrzebnych do porównania z symulatorem."
        )
    lines.append(
        "Applied device exceptions and traffic observations use separate checks."
        if en
        else "Wyjątki dla urządzeń i obserwację ruchu sprawdza się osobno."
    )
    return _reply(operation, "\n".join(lines), comparison_requested=compare, **summary)
