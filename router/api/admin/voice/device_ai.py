import asyncio
from dataclasses import dataclass

from ...network.ai_access.catalog import AICatalog, AIService
from ...network.ai_access.planner import Plan, decide
from .device_policy_context import read_device_policy_context
from .inventory_index import normalized
from .status_sources import optional_read

_CHANNEL = {
    "dns": ("filtr DNS", "DNS filtering"),
    "browser": ("GADNET Browser", "GADNET Browser"),
}
_SCOPE = {
    "device": ("urządzenie", "device"),
    "user": ("konto", "account"),
    "role": ("rola", "role"),
    "zone": ("strefa", "zone"),
    "all": ("wszyscy", "all clients"),
}


@dataclass(frozen=True)
class _PolicySubject:
    zone: str | None = None
    device_id: str | None = None
    alias: str | None = None
    owner: str | None = None


async def _account_roles(username: str | None) -> list[str]:
    from ...auth.roles.store import role_store

    if not username:
        return []
    membership = await role_store.dns_members_by_role([username])
    return sorted(slug for slug, names in membership.items() if username in names)


async def _inputs(
    device_id: str, mac: str
) -> tuple[_PolicySubject, Plan, AICatalog, list[str], dict[str, str]] | None:
    from ...network.ai_access.service import current_plan

    context, (policy, catalog, plan) = await asyncio.gather(
        read_device_policy_context(device_id, mac), current_plan(require_complete=True)
    )
    if context is None:
        return None
    return (
        _PolicySubject(context.zone, context.device_id, context.alias, context.owner),
        plan,
        catalog,
        await _account_roles(context.owner),
        {rule.rule_id: rule.scope for rule in policy.rules},
    )


def _service_result(
    context: _PolicySubject,
    plan: Plan,
    catalog: AICatalog,
    service_id: str,
    roles: list[str],
    scopes: dict[str, str],
) -> tuple[bool | None, str | None]:
    def for_device(key: str | None) -> tuple[bool, str | None]:
        return decide(
            plan,
            catalog,
            service_id,
            device_uuid=key,
            zone_id=context.zone,
            username=context.owner,
            roles=roles,
        )

    allowed, rule = for_device(context.device_id)
    scope = scopes.get(rule or "")
    if context.alias is not None:
        alias_allowed, alias_rule = for_device(context.alias)
        if scopes.get(alias_rule or "") == "device":
            if scope == "device" and allowed != alias_allowed:
                return None, None
            return alias_allowed, "device"
    return allowed, scope


async def device_ai_snapshot(
    name: str,
    device_id: str,
    mac: str,
    language: str,
    service_name: str | None = None,
) -> dict:
    inputs = await optional_read(_inputs(device_id, mac))
    if inputs is None:
        return _unavailable(name, language)
    return _preview(name, language, service_name, *inputs)


async def scoped_ai_snapshot(
    name: str, scope: str, target: str, language: str, service_name: str | None
) -> dict:
    from ...network.ai_access.service import current_plan

    username = target if scope == "user" else None
    result = await optional_read(
        asyncio.gather(current_plan(require_complete=True), _account_roles(username))
    )
    if result is None:
        return _unavailable(name, language)
    (policy, catalog, plan), roles = result
    return _preview(
        name,
        language,
        service_name,
        _PolicySubject(zone=target if scope == "zone" else None, owner=username),
        plan,
        catalog,
        roles,
        {rule.rule_id: rule.scope for rule in policy.rules},
        subject=scope,
    )


def _unavailable(name: str, language: str) -> dict:
    message = (
        "AI access policy is unavailable."
        if language == "en"
        else "Brak odczytu polityki dostępu do AI."
    )
    return {"success": False, "message": f"{name}. {message}"}


def resolve_ai_service(catalog: AICatalog, name: str) -> AIService | None:
    query = normalized(name)
    matches = [
        service
        for service in catalog.services
        if query in {normalized(service.name), normalized(service.service_id)}
    ]
    return matches[0] if len(matches) == 1 else None


def _preview(
    name: str,
    language: str,
    service_name: str | None,
    context: _PolicySubject,
    plan: Plan,
    catalog: AICatalog,
    roles: list[str],
    scopes: dict[str, str],
    *,
    subject: str = "device",
) -> dict:
    en = language == "en"
    services = catalog.services
    if service_name:
        service = resolve_ai_service(catalog, service_name)
        if service is None:
            message = (
                "The local AI catalogue could not identify that service."
                if en
                else "Katalog AI nie pozwala jednoznacznie wskazać tej usługi."
            )
            return {"success": False, "message": message}
        services = (service,)
    rows = []
    for service in services:
        allowed, scope = _service_result(
            context, plan, catalog, service.service_id, roles, scopes
        )
        rows.append(
            {
                "name": service.name,
                "allowed": allowed,
                "scope": scope,
                "channel": "browser" if service.in_page else "dns",
            }
        )
    message = _describe_services(rows, en)
    if subject == "zone":
        message += (
            " This preview covers zone-wide and global rules."
            if en
            else " Podgląd obejmuje reguły strefy i reguły globalne."
        )
    elif subject == "user":
        message += (
            " This preview covers account, household role and global rules."
            if en
            else " Podgląd obejmuje reguły konta, ról domowych i reguły globalne."
        )
    return {
        "success": bool(rows) and any(row["allowed"] is not None for row in rows),
        "message": f"{name}. {message}",
        "data": {"basis": "configured_ai_policy", "subject": subject, "services": rows},
    }


def _describe_services(rows: list[dict], en: bool) -> str:
    if len(rows) == 1:
        row = rows[0]
        verdict = {
            True: ("dopuszcza", "allows"),
            False: ("blokuje", "blocks"),
            None: ("nie rozstrzyga dostępu do", "could not resolve access to"),
        }[row["allowed"]][en]
        channel = _CHANNEL[row["channel"]][en]
        scope = _SCOPE.get(row["scope"])
        message = (
            f"Configured AI policy {verdict} {row['name']} ({channel})."
            if en
            else f"Skonfigurowana polityka AI {verdict} {row['name']} ({channel})."
        )
        if scope:
            message += (
                f" Rule scope: {scope[en]}." if en else f" Zakres reguły: {scope[en]}."
            )
        return message
    blocked = sum(row["allowed"] is False for row in rows)
    unknown = sum(row["allowed"] is None for row in rows)
    return (
        f"Configured AI policy. Blocked services: {blocked} of {len(rows)}. Unresolved: {unknown}."
        if en
        else f"Skonfigurowana polityka AI. Zablokowane usługi: {blocked} z {len(rows)}. Bez rozstrzygnięcia: {unknown}."
    )
