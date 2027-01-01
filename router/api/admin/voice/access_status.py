import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import TypeVar

from ...network.ai_access.models import AIAccessPolicy, AIAccessRule
from ...network.internet_access.models import InternetPolicy, InternetRule
from ...network.zones.models import NetworkZone
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_Rule = TypeVar("_Rule", InternetRule, AIAccessRule)
_Policy = TypeVar("_Policy", InternetPolicy, AIAccessPolicy)
_AI_CATALOGUE_ID_PREFIX = "catalogue-id:"

_ZONE_STATES = {
    "off": (
        "dostęp wyłączony w ustawieniach strefy",
        "access disabled in zone settings",
    ),
    "on": ("reguła strefy nie ogranicza dostępu", "no restriction from the zone rule"),
    "allowlist": (
        "dostęp tylko do dozwolonych celów",
        "access only to allowed destinations",
    ),
    "blocked": ("reguła strefy blokuje dostęp", "access blocked by the zone rule"),
}
_SCOPES = {
    "all": ("cała sieć", "everyone"),
    "zone": ("strefy", "zones"),
    "role": ("role", "roles"),
    "user": ("użytkownicy", "users"),
    "device": ("urządzenia", "devices"),
}


def _reply(operation: str, message: str, details: dict) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _rule_counts(rules: list[_Rule], active: Callable[[_Rule, datetime], bool]) -> dict:
    now = datetime.now(UTC)
    scopes: dict[str, int] = {}
    for rule in rules:
        if active(rule, now):
            scopes[rule.scope] = scopes.get(rule.scope, 0) + 1
    return {
        "configured_rules": len(rules),
        "currently_applicable_rules": sum(scopes.values()),
        "currently_applicable_by_scope": scopes,
    }


def _recorded_apply(status: dict | None) -> dict:
    if status is None or not isinstance(applied := status.get("applied_at"), str):
        return {}
    try:
        stamp = datetime.fromisoformat(applied)
        if stamp.tzinfo is None or stamp > datetime.now(UTC):
            return {}
    except (ValueError, OverflowError):
        return {}
    result: dict = {"last_applied_at": stamp.astimezone(UTC).isoformat()}
    if isinstance(rules := status.get("active_rules"), list):
        result["rules_at_last_apply"] = len(rules)
    return result


async def _policy_summary(
    operation: str,
    label: str,
    language: str,
    policy_read: Awaitable[_Policy],
    apply_read: Awaitable[dict],
    counts_for: Callable[[_Policy], dict],
) -> ExecutionResult:
    policy, applied = await asyncio.gather(
        optional_read(policy_read), optional_read(apply_read)
    )
    en = language == "en"
    details: dict = _recorded_apply(applied)
    lines = [label]
    if policy is None:
        lines.append(
            "The saved policy is unavailable."
            if en
            else "Zapisana polityka jest niedostępna."
        )
    else:
        counts = counts_for(policy)
        details.update(counts)
        configured, active = (
            counts["configured_rules"],
            counts["currently_applicable_rules"],
        )
        lines.append(
            f"Saved rules — {configured}. Enabled and within schedule — {active}."
            if en
            else f"Zapisane reguły — {configured}. Włączone i zgodne z harmonogramem — {active}."
        )
        scopes = counts["currently_applicable_by_scope"]
        if scopes:
            lines.append(
                ", ".join(
                    f"{_SCOPES[scope][en]} ({scopes[scope]})"
                    for scope in _SCOPES
                    if scope in scopes
                )
                + "."
            )
    if last_applied := details.get("last_applied_at"):
        lines.append(
            f"Last recorded apply — {last_applied}."
            if en
            else f"Ostatnie zapisane zastosowanie — {last_applied}."
        )
    else:
        lines.append(
            "No recorded apply." if en else "Brak zapisu o zastosowaniu polityki."
        )
    return _reply(operation, "\n".join(lines), details)


async def internet_access_snapshot(language: str) -> ExecutionResult:
    from ...network.internet_access import service
    from ...network.internet_access.planner import rule_active

    return await _policy_summary(
        "get_internet_access_status",
        (
            "Internet access policy."
            if language == "en"
            else "Zasady dostępu do internetu."
        ),
        language,
        service.load_policy(raise_on_invalid=True),
        service.status(),
        lambda policy: _rule_counts(policy.rules, rule_active),
    )


async def ai_access_snapshot(language: str) -> ExecutionResult:
    from ...network.ai_access import service
    from ...network.ai_access.planner import rule_active

    return await _policy_summary(
        "get_ai_access_status",
        "AI access policy." if language == "en" else "Zasady dostępu do usług AI.",
        language,
        service.load_policy(raise_on_invalid=True),
        service.status(),
        lambda policy: _rule_counts(policy.rules, rule_active),
    )


async def ai_usage_snapshot(
    language: str, target: str | None = None, *, period: str | None = None
) -> ExecutionResult:
    from ...network.ai_access import usage
    from ...network.ai_access.catalog import load_catalog
    from .device_ai import resolve_ai_service

    operation = "get_ai_usage"
    en = language == "en"
    enabled = usage.usage_enabled()
    service = None
    if target is not None:
        catalog = await optional_read(asyncio.to_thread(load_catalog), timeout=0.5)
        if catalog is None:
            return _reply(
                operation,
                (
                    "The local AI catalogue is unavailable."
                    if en
                    else "Lokalny katalog usług AI jest niedostępny."
                ),
                {},
            )
        service = (
            catalog.get(target.removeprefix(_AI_CATALOGUE_ID_PREFIX))
            if target.startswith(_AI_CATALOGUE_ID_PREFIX)
            else resolve_ai_service(catalog, target)
        )
        if service is None:
            return _reply(
                operation,
                (
                    "I couldn't identify that service in the local AI catalogue."
                    if en
                    else "Nie udało się wskazać tej usługi w lokalnym katalogu AI."
                ),
                {},
            )
    data = await optional_read(
        usage.read_usage_with_daily(
            1 if period == "today" else 7,
            confirmed=True,
            service_id=service.service_id if service is not None else None,
            include_rows=False,
        ),
        timeout=1.5,
    )
    if data is None:
        return _reply(
            operation,
            (
                "AI service usage is unavailable."
                if en
                else "Statystyki usług AI są niedostępne."
            ),
            {},
        )
    _, daily = data
    today = daily[-1]
    queries = sum(day["queries"] for day in daily)
    blocked = sum(day["blocked"] for day in daily)
    days = len(daily)
    if en:
        day = f"AI service requests today — {today['queries']}, refused — {today['blocked']}."
        window = f"Calendar days covered — {days}. Requests — {queries}, refused — {blocked}."
        disabled = "Recording is currently disabled."
        evidence = "These are DNS and GADNET Browser observations. A request alone does not establish a successful connection."
    else:
        day = f"Zapytania o usługi AI dzisiaj — {today['queries']}, odmowy — {today['blocked']}."
        window = f"Liczba dni objętych odczytem — {days}. Zapytania — {queries}, odmowy — {blocked}."
        disabled = "Rejestrowanie jest obecnie wyłączone."
        evidence = "Wynik obejmuje obserwacje DNS i GADNET Browser. Samo zapytanie nie potwierdza połączenia."
    message = " ".join(
        part
        for part in (
            day if period != "week" else "",
            window if period == "week" or days > 1 else "",
            disabled if not enabled else "",
            evidence,
        )
        if part
    )
    service_details = {"service": service.name} if service is not None else {}
    if service is not None:
        message = f"{service.name}. {message}"
    result = _reply(
        operation,
        message,
        {
            **service_details,
            "recording_enabled": enabled,
            "calendar_days": days,
            "period_start": daily[0]["day"],
            "today": today,
            "queries": queries,
            "blocked": blocked,
            "nominal_flush_interval_seconds": usage.FLUSH_INTERVAL_SECONDS,
        },
    )
    if service is not None:
        result.target = _AI_CATALOGUE_ID_PREFIX + service.service_id
    return result


async def zone_internet_snapshot(zone_id: str, language: str) -> ExecutionResult:
    from ...network.internet_access.service import zone_internet_states
    from ...network.zones.manager import zone_manager

    operation = "get_zone_internet_access"
    en = language == "en"
    zone = zone_manager.zones.get(zone_id)
    data = (
        await optional_read(zone_internet_states([zone], require_policy=True))
        if zone
        else None
    )
    if not data:
        message = (
            "Internet settings for this zone are unavailable."
            if en
            else "Ustawienia dostępu dla tej strefy są niedostępne."
        )
        return _reply(operation, message, {})
    record = data[zone_id]
    message = (
        f"Zone policy preview for {zone.zone_name} — {_ZONE_STATES[record['state']][en]}. "
        "Device, user and role rules may also apply."
        if en
        else f"Podgląd polityki strefy {zone.zone_name} — {_ZONE_STATES[record['state']][en]}. "
        "Mogą też obowiązywać reguły urządzenia, użytkownika lub roli."
    )
    return _reply(
        operation,
        message,
        {
            "zone_id": zone_id,
            "state": record["state"],
            "rule_active": record["rule_active"],
            "scheduled": record["scheduled"],
        },
    )


def zone_access_snapshot(
    source: str, destination: str, zones: list[NetworkZone], language: str
) -> ExecutionResult:
    from ...network.reachability import ZonePolicy, zone_forward_verdict

    en = language == "en"
    operation = "get_zone_access"
    catalog = {zone.zone_id: zone for zone in zones}
    if source not in catalog or destination not in catalog:
        message = (
            "The policy for these zones is unavailable."
            if en
            else "Brak odczytu polityki tych stref."
        )
        return _reply(operation, message, {})
    policies = {
        key: ZonePolicy(key, zone.internet_access, zone.inter_zone_access)
        for key, zone in catalog.items()
    }
    labels = {
        True: ("reguła dopuszcza nowe połączenia", "policy allows new connections"),
        False: ("reguła blokuje nowe połączenia", "policy blocks new connections"),
    }
    lines = []
    directions = []
    pairs = (
        [(source, destination), (destination, source)]
        if source != destination
        else [(source, destination)]
    )
    for src, dst in pairs:
        allowed, reason = zone_forward_verdict(src, dst, policies)
        directions.append(
            {
                "source_zone": src,
                "destination_zone": dst,
                "allowed": allowed,
                "reason": reason.code,
            }
        )
        verdict = labels[allowed][en]
        lines.append(
            f"{catalog[src].zone_name} → {catalog[dst].zone_name} — {verdict}."
        )
    lines.append(
        "Individual device rules and observed connectivity are separate checks."
        if en
        else "Reguły poszczególnych urządzeń i faktyczna łączność wymagają osobnego sprawdzenia."
    )
    return _reply(operation, " ".join(lines), {"directions": directions})
