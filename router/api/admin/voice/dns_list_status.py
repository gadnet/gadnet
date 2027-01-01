from collections import Counter
from typing import TYPE_CHECKING
from uuid import UUID

from .dispatcher import ExecutionResult
from .status_sources import optional_read

if TYPE_CHECKING:
    from ...network.dns_filter.models import CustomDomainList, CustomListAssignment

_LIST_PREVIEW_LIMIT = 8
_ENTRY_TYPE_LABELS = {
    "domain": ("domeny", "domains"),
    "keyword": ("słowa kluczowe", "keywords"),
    "url_pattern": ("wzorce URL", "URL patterns"),
    "youtube_channel": ("kanały YouTube", "YouTube channels"),
    "youtube_video": ("filmy YouTube", "YouTube videos"),
    "social_handle": ("profile społecznościowe", "social media profiles"),
}


async def dns_named_lists_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.manager import dns_filter_manager
    from ...network.dns_filter.models import ListType

    action = "get_dns_named_lists"
    en = language == "en"
    lists = await optional_read(
        dns_filter_manager.list_custom_lists(primary_only=True), timeout=1.5
    )
    details: dict = {}
    if lists is None:
        message = (
            "The named DNS list catalog is unavailable."
            if en
            else "Katalog nazwanych list DNS jest niedostępny."
        )
    else:
        total = len(lists)
        types = Counter(row.entry_type for row in lists)
        allow = sum(row.list_type == ListType.WHITELIST for row in lists)
        domain = types["domain"]
        preview = [
            {
                "name": " ".join(row.name.split()),
                "entry_type": row.entry_type,
                "default_action": (
                    "allow" if row.list_type == ListType.WHITELIST else "block"
                ),
            }
            for row in lists[:_LIST_PREVIEW_LIMIT]
        ]
        details = {
            "total": total,
            "domain_lists": domain,
            "browser_entry_lists": total - domain,
            "default_allow": allow,
            "default_block": total - allow,
            "by_entry_type": dict(types),
            "preview": preview,
            "preview_limited": len(preview) < total,
        }
        message = (
            f"Saved named lists — {total}, including {domain} domain lists and {total - domain} lists with GADNET Browser entries."
            if en
            else f"Zapisane nazwane listy — {total}, w tym domenowe — {domain}, z wpisami dla GADNET Browser — {total - domain}."
        )
        if preview:
            names = ", ".join(row["name"] for row in preview)
            message += f" Shown — {names}." if en else f" Wybrane listy — {names}."
        message += (
            " Manage them in Domain filtering (DNS) → Named DNS lists."
            if en
            else " Zarządzanie listami znajdziesz w Filtrowanie domen (DNS) → Nazwane listy DNS."
        )
    return ExecutionResult(
        action=action,
        success=lists is not None,
        message=message,
        speech_text=message,
        details=details,
    )


def _list_name(value: str) -> str:
    return " ".join(value.split()).casefold()


async def _find_named_lists(target: str) -> list["CustomDomainList"]:
    from ...network.dns_filter.manager import dns_filter_manager

    try:
        list_id = str(UUID(target))
    except ValueError:
        list_id = None
    if list_id is not None:
        row = await dns_filter_manager.get_custom_list(list_id, primary_only=True)
        if row is not None:
            return [row]

    needle = _list_name(target)
    catalog = await dns_filter_manager.list_custom_lists(primary_only=True)
    matches = [row for row in catalog if _list_name(row.name) == needle]
    if len(matches) != 1:
        return matches
    row = await dns_filter_manager.get_custom_list(
        matches[0].list_id, primary_only=True
    )
    if row is None or _list_name(row.name) != needle:
        raise ValueError("Named DNS list changed during lookup")
    return [row]


async def dns_named_list_detail_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    from ...network.dns_filter.models import ListType

    action = "get_dns_named_list_detail"
    en = language == "en"
    locale = 1 if en else 0
    details: dict = {}
    target = target.strip() if target else ""
    valid_target = 0 < len(target) <= 100 and target.isprintable()
    matches = (
        await optional_read(_find_named_lists(target), timeout=1.5)
        if valid_target
        else None
    )
    if not valid_target:
        message = (
            "Give the exact DNS list name." if en else "Podaj dokładną nazwę listy DNS."
        )
    elif matches is None:
        message = (
            "The saved DNS list is unavailable."
            if en
            else "Zapisana lista DNS jest niedostępna."
        )
    elif not matches:
        message = (
            "No saved DNS list has that name or ID."
            if en
            else "Brak zapisanej listy DNS o tej nazwie lub identyfikatorze."
        )
    elif len(matches) > 1:
        details["choices"] = [
            {"name": row.name, "list_id": row.list_id, "entry_type": row.entry_type}
            for row in matches[:_LIST_PREVIEW_LIMIT]
        ]
        message = (
            "Several DNS lists have that name. Specify the list ID."
            if en
            else "Kilka list DNS ma tę nazwę. Podaj identyfikator listy."
        )
        choices = ", ".join(
            f"{_ENTRY_TYPE_LABELS[row.entry_type][locale]} — {row.list_id}"
            for row in matches[:_LIST_PREVIEW_LIMIT]
        )
        return ExecutionResult(
            action=action,
            success=False,
            message=f"{message} {choices}.",
            speech_text=message,
            details=details,
        )
    else:
        row = matches[0]
        name = " ".join(row.name.split())
        allow = row.list_type == ListType.WHITELIST
        entry_type = _ENTRY_TYPE_LABELS[row.entry_type][locale]
        preview = row.domains[:_LIST_PREVIEW_LIMIT]
        details = {
            "name": name,
            "entry_type": row.entry_type,
            "default_action": "allow" if allow else "block",
            "entry_count": row.domain_count,
            "preview": preview,
            "preview_limited": len(preview) < row.domain_count,
        }
        message = (
            f"{name} — {entry_type}, {row.domain_count} saved entries. Default action: {'allow' if allow else 'block'}."
            if en
            else f"{name} — {entry_type}. Zapisane wpisy — {row.domain_count}. Domyślna akcja to {'zezwolenie' if allow else 'blokada'}."
        )
        if preview:
            sample = ", ".join(" ".join(entry.split())[:100] for entry in preview)
            message += f" Shown — {sample}." if en else f" Widoczne wpisy — {sample}."
        if details["preview_limited"]:
            message += (
                " See all entries in Domain filtering (DNS) → Named DNS lists."
                if en
                else " Wszystkie wpisy znajdziesz w Filtrowanie domen (DNS) → Nazwane listy DNS."
            )
    return ExecutionResult(
        action=action,
        success=matches is not None and len(matches) == 1,
        message=message,
        speech_text=message,
        details=details,
    )


async def dns_list_assignments_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.manager import dns_filter_manager
    from ...network.dns_filter.models import CustomListAssignmentScope

    action = "get_dns_list_assignments"
    en = language == "en"
    assignments = await optional_read(
        dns_filter_manager.list_assignments(primary_only=True), timeout=1.5
    )
    details: dict = {}
    if assignments is None:
        message = (
            "The saved DNS list assignments are unavailable."
            if en
            else "Zapisane przypisania list DNS są niedostępne."
        )
    else:
        counts = {
            scope.value: {"enabled": 0, "disabled": 0}
            for scope in CustomListAssignmentScope
        }
        for row in assignments:
            counts[row.scope.value]["enabled" if row.enabled else "disabled"] += 1
        enabled = sum(count["enabled"] for count in counts.values())
        total = len(assignments)
        feeds = sum(bool(row.source_id) for row in assignments)
        details = {
            "total": total,
            "enabled": enabled,
            "disabled": total - enabled,
            "source_assignments": feeds,
            "named_list_assignments": total - feeds,
            "by_scope": counts,
        }
        zone, device, user, role, all_clients = (
            sum(counts[scope].values())
            for scope in ("zone", "device", "user", "role", "all")
        )
        message = (
            f"Saved DNS list assignments — {total}, enabled — {enabled}. By scope: zones {zone}, devices {device}, "
            f"accounts {user}, household roles {role}, all clients {all_clients}. "
            "Manage them in Domain filtering (DNS) → DNS list assignments."
            if en
            else f"Zapisane przypisania list DNS — {total}, włączone — {enabled}. Według zakresu: strefy {zone}, urządzenia {device}, "
            f"konta {user}, role domowe {role}, wszyscy klienci {all_clients}. "
            "Zarządzanie znajdziesz w Filtrowanie domen (DNS) → Przypisania list DNS."
        )
    return ExecutionResult(
        action=action,
        success=assignments is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def _direct_assignments(
    scope: str, target: str, mac: str | None
) -> list["CustomListAssignment"]:
    from ...network.dns_filter.device_keys import normalize_device_key
    from ...network.dns_filter.manager import dns_filter_manager
    from ...network.dns_filter.models import CustomListAssignmentScope

    assignment_scope = CustomListAssignmentScope(scope)
    if assignment_scope != CustomListAssignmentScope.DEVICE:
        return await dns_filter_manager.list_assignments(
            assignment_scope, target, primary_only=True
        )
    keys = {key for value in (target, mac) if (key := normalize_device_key(value))}
    if not keys:
        raise ValueError("No current device key")
    if len(keys) == 1:
        return await dns_filter_manager.list_assignments(
            assignment_scope, next(iter(keys)), primary_only=True
        )
    assignments = await dns_filter_manager.list_assignments(
        assignment_scope, primary_only=True
    )
    return [row for row in assignments if row.target in keys]


async def _assignment_preview(
    assignments: list["CustomListAssignment"],
) -> list[dict]:
    from ...core.database import db
    from ...core.database_keys import DatabaseKeys

    keys = [
        (
            DatabaseKeys.dns_list_source_key(row.source_id)
            if row.source_id
            else DatabaseKeys.dns_custom_list_key(row.list_id or "")
        )
        for row in assignments
    ]
    unique = list(dict.fromkeys(keys))
    records = dict(zip(unique, await db.mget_primary(unique), strict=True))
    preview = []
    for row, key in zip(assignments, keys, strict=True):
        stored = records[key]
        name = stored.get("name") if isinstance(stored, dict) else None
        preview.append(
            {
                "name": " ".join(name.split())[:100] if isinstance(name, str) else None,
                "kind": "feed" if row.source_id else "named",
                "enabled": row.enabled,
                "action": row.action.value,
                "priority": row.priority,
            }
        )
    return preview


async def scoped_dns_lists_snapshot(
    name: str, scope: str, target: str, language: str, *, mac: str | None = None
) -> ExecutionResult:
    action = "get_scoped_dns_list_assignments"
    en = language == "en"
    subject = " ".join(name.split())[:100]
    assignments = await optional_read(
        _direct_assignments(scope, target, mac), timeout=1.5
    )
    if assignments is None:
        message = (
            f"Saved DNS list assignments for {subject} are unavailable."
            if en
            else f"Zapisane przypisania list DNS dla {subject} są niedostępne."
        )
        return ExecutionResult(
            action=action, success=False, message=message, speech_text=message
        )
    shown = assignments[:_LIST_PREVIEW_LIMIT]
    preview = (
        await optional_read(_assignment_preview(shown), timeout=0.4) if shown else []
    )
    total = len(assignments)
    enabled = sum(row.enabled for row in assignments)
    message = (
        f"Direct DNS list assignments for {subject} — {total}, enabled — {enabled}."
        if en
        else f"Bezpośrednie przypisania list DNS dla {subject} — {total}, włączone — {enabled}."
    )
    if preview:
        entries = [
            (
                f"{row['name']} ({'enabled' if row['enabled'] else 'disabled'})"
                if en
                else f"{row['name']} ({'włączone' if row['enabled'] else 'wyłączone'})"
            )
            for row in preview
            if row["name"]
        ]
        if entries:
            message += " " + ", ".join(entries) + "."
    if preview is None or any(not row["name"] for row in preview):
        message += (
            " Some list names are unavailable."
            if en
            else " Część nazw list jest niedostępna."
        )
    message += (
        " Other scopes may also affect DNS filtering."
        if en
        else " Na filtrowanie DNS mogą wpływać również inne zakresy."
    )
    return ExecutionResult(
        action=action,
        success=True,
        message=message,
        speech_text=message,
        details={
            "scope": scope,
            "name": subject,
            "total": total,
            "enabled": enabled,
            "disabled": total - enabled,
            "preview": preview or [],
            "preview_limited": len(shown) < total,
            "names_available": preview is not None
            and all(row["name"] for row in preview),
        },
    )
