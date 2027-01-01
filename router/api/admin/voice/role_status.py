import asyncio

from ...auth.roles.models import RoleDefinition, RoleSessionDefaults
from ...auth.roles.store import normalise_slugs, role_store
from .dispatcher import ExecutionResult
from .inventory_index import normalized
from .status_sources import optional_read

_ALIASES = {"dziecko": "child", "wspierany dorosly": "assisted"}
_BROWSER_MODE = {
    "browser": ("GADNET Browser", "GADNET Browser"),
    "guard": ("Guard", "Guard"),
    "router_only": ("tylko router", "router only"),
}
_SESSION_MODE = {
    "per_device": ("na urządzenie", "per device"),
    "per_user": ("na konto", "per account"),
    "per_user_with_schedule": (
        "na konto z harmonogramem",
        "per account with a schedule",
    ),
}


async def _find_roles(target: str) -> list[RoleDefinition]:
    slugs = normalise_slugs([target])
    if slugs:
        role = await role_store.get_role(slugs[0], require_complete=True)
        if role is not None:
            return [role]
    query = normalized(target)
    if not query:
        return []
    roles = await role_store.list_roles(require_complete=True)
    named = [role for role in roles if normalized(role.name) == query]
    return named or [
        role for role in roles if role.builtin and role.slug == _ALIASES.get(query)
    ]


def _session_template(
    session: RoleSessionDefaults | None, en: bool
) -> tuple[str, dict | None]:
    if session is None:
        return ("No session template." if en else "Brak szablonu sesji."), None
    labels = "Session template" if en else "Szablon sesji"
    parts = [_SESSION_MODE[session.session_mode][en]]
    if session.timeout_minutes:
        parts.append(f"{session.timeout_minutes} min")
    if session.allowed_zones:
        zone_label = "zones" if en else "strefy"
        parts.append(f"{zone_label} {' / '.join(session.allowed_zones)}")
    if session.require_reauthentication:
        parts.append(
            "reauthentication required" if en else "wymaga ponownego logowania"
        )
    return f"{labels} — {', '.join(parts)}.", {
        "mode": session.session_mode,
        "timeout_minutes": session.timeout_minutes,
        "allowed_zones": session.allowed_zones,
        "require_reauthentication": session.require_reauthentication,
        "has_schedule": session.schedule is not None,
        "has_calendar_restrictions": session.calendar_restrictions is not None,
        "unauthorized_action": session.unauthorized_action,
    }


async def _dns_settings():
    from ...core.database import get_db
    from ...core.database_keys import DatabaseKeys
    from ...network.dns_filter.models import DNSFilterSettings

    (row,) = await get_db().mget_confirmed_records([DatabaseKeys.dns_settings_key()])
    return (
        DNSFilterSettings.model_validate(row)
        if row is not None
        else DNSFilterSettings()
    )


async def _dns_assignment_details(slug: str, en: bool) -> tuple[list[str], dict]:
    from ...core.database_keys import DatabaseKeys
    from ...network.dns_filter._storage import scan_and_load
    from ...network.dns_filter.category_manager import category_manager
    from ...network.dns_filter.models import (
        CustomListAssignment,
        CustomListAssignmentScope,
        PolicyAssignmentScope,
    )

    policies, lists, settings = await asyncio.gather(
        optional_read(
            category_manager.list_policy_assignments(
                scope=PolicyAssignmentScope.ROLE, primary_only=True
            ),
            timeout=1.5,
        ),
        optional_read(
            scan_and_load(
                DatabaseKeys.Patterns.ALL_DNS_LIST_ASSIGNMENTS,
                CustomListAssignment,
                filter_fn=lambda assignment: assignment.scope
                == CustomListAssignmentScope.ROLE,
                primary_only=True,
                require_complete=True,
            ),
            timeout=1.5,
        ),
        optional_read(_dns_settings(), timeout=1.5),
    )
    lines = []
    details: dict = {}
    for key, label, rows in (
        (
            "dns_policies",
            "DNS policy assignments" if en else "Przypisania polityk DNS",
            policies,
        ),
        (
            "filter_lists",
            "Filter list assignments" if en else "Przypisania list filtrowania",
            lists,
        ),
    ):
        if rows is None:
            lines.append(f"{label} — {'unavailable' if en else 'odczyt niedostępny'}.")
            continue
        matching = {row.assignment_id: row for row in rows if row.role == slug}
        enabled = sum(row.enabled for row in matching.values())
        details[key] = {"total": len(matching), "enabled": enabled}
        lines.append(
            f"{label} — {len(matching)}, {'enabled' if en else 'włączone'} {enabled}."
        )
    if settings is None:
        lines.append(
            "SafeSearch settings are unavailable."
            if en
            else "Ustawienia SafeSearch są niedostępne."
        )
    else:
        assigned = slug in settings.safe_search_roles
        details.update(
            safe_search_for_role=assigned,
            safe_search_router_wide=settings.safe_search_router_wide,
        )
        on, off = ("yes", "no") if en else ("tak", "nie")
        role_label, router_label = (
            ("by role", "router-wide") if en else ("z roli", "na całym routerze")
        )
        lines.append(
            f"SafeSearch {role_label} — {on if assigned else off}, "
            f"{router_label} — {on if settings.safe_search_router_wide else off}."
        )
    return lines, details


async def role_settings_snapshot(language: str, target: str) -> ExecutionResult:
    en = language == "en"
    matches = await optional_read(_find_roles(target), timeout=1.5)
    details: dict = {}
    if matches is None:
        lines = [
            (
                "The role registry is unavailable."
                if en
                else "Rejestr ról jest niedostępny."
            )
        ]
    elif not matches:
        lines = [
            (
                "No household role has that name."
                if en
                else "Brak roli domowej o tej nazwie."
            )
        ]
    elif len(matches) > 1:
        lines = [
            (
                "Several household roles share that name. Specify the role identifier."
                if en
                else "Kilka ról domowych ma tę nazwę. Podaj identyfikator roli."
            )
        ]
    else:
        role = matches[0]
        defaults = role.defaults
        session_line, session = _session_template(defaults.session_policy, en)
        dns_lines, dns_details = await _dns_assignment_details(role.slug, en)
        browser_label = "Default browser mode" if en else "Domyślny tryb przeglądarki"
        lines = [
            f"{role.name}. {browser_label} — {_BROWSER_MODE[defaults.browser_mode][en]}."
        ]
        if defaults.browser_only_default:
            lines.append(
                "The role defaults to GADNET Browser only."
                if en
                else "Domyślnie rola zezwala tylko na GADNET Browser."
            )
        if defaults.guardian_ask:
            lines.append(
                "Guardian requests are enabled."
                if en
                else "Włączono prośby do opiekuna."
            )
        if defaults.block_page_style == "large":
            lines.append(
                "The block page uses large text."
                if en
                else "Strona blokady używa dużego tekstu."
            )
        lines.extend([session_line, *dns_lines])
        lines.append(
            "These are saved role settings. Device or account policies can also apply."
            if en
            else "To zapisane ustawienia roli. Mogą mieć zastosowanie także polityki urządzenia lub konta."
        )
        details = {
            "role": role.name,
            "slug": role.slug,
            "browser_mode": defaults.browser_mode,
            "browser_only_default": defaults.browser_only_default,
            "keyword_match_default": defaults.keyword_match_default,
            "block_page_style": defaults.block_page_style,
            "guardian_ask": defaults.guardian_ask,
            "session_template": session,
            **dns_details,
        }
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_roles_status",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )
