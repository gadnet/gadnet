import asyncio
from collections import Counter

from ...network.dns_filter.category_manager import category_manager
from ...network.dns_filter.models import DomainFilterPolicy, PolicyAssignmentScope
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_PREVIEW = 6
_POLICY_PANEL = (
    "Szczegóły znajdziesz w Filtrowanie domen (DNS) → Polityki DNS.",
    "See DNS filtering → DNS policies for details.",
)
_SCOPE_NAMES = {
    "zone": ("strefy", "zones"),
    "device": ("urządzenia", "devices"),
    "user": ("konta", "accounts"),
    "role": ("role", "roles"),
    "all": ("wszyscy klienci", "all clients"),
}


def _reply(action: str, message: str, data: dict | None = None) -> ExecutionResult:
    return ExecutionResult(
        action=action,
        success=data is not None,
        message=message,
        speech_text=message,
        details=data or {},
    )


async def _policies() -> list[DomainFilterPolicy] | None:
    return await optional_read(
        category_manager.list_policies(primary_only=True), timeout=1.5
    )


async def _select_policy(
    action: str, target: str, en: bool
) -> DomainFilterPolicy | ExecutionResult:
    policies = await _policies()
    if policies is None:
        return _reply(
            action,
            (
                "The saved DNS policies are unavailable."
                if en
                else "Zapisane polityki DNS są niedostępne."
            ),
        )
    needle = " ".join(target.split()).casefold()
    matches = [row for row in policies if row.policy_id.casefold() == needle]
    if not matches:
        matches = [
            row for row in policies if " ".join(row.name.split()).casefold() == needle
        ]
    if not matches:
        return _reply(
            action,
            (
                "No saved DNS policy has that name or ID."
                if en
                else "Brak zapisanej polityki DNS o tej nazwie lub identyfikatorze."
            ),
        )
    if len(matches) > 1:
        ids = ", ".join(row.policy_id for row in matches[:_PREVIEW])
        return _reply(
            action,
            (
                f"Several DNS policies have that name. Specify the policy ID. {ids}."
                if en
                else f"Kilka polityk DNS ma tę nazwę. Podaj identyfikator polityki. {ids}."
            ),
        )
    return matches[0]


async def dns_policy_detail_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    action = "get_dns_policy_detail"
    en = language == "en"
    if not target or not target.strip():
        return _reply(
            action, "Specify a DNS policy name." if en else "Podaj nazwę polityki DNS."
        )
    policy = await _select_policy(action, target, en)
    if isinstance(policy, ExecutionResult):
        return policy
    counts = Counter(rule.action.value for rule in policy.category_rules)
    scheduled = sum(rule.schedule is not None for rule in policy.category_rules)
    name = " ".join(policy.name.split())
    allow = len(policy.custom_whitelist)
    block = len(policy.custom_blacklist)
    base = (
        f"{name} — saved DNS policy. Category rules — {len(policy.category_rules)}, "
        f"scheduled — {scheduled}. Explicit allowed domains — {allow}, blocked — {block}."
        if en
        else f"{name} — zapisana polityka DNS. Reguły kategorii — {len(policy.category_rules)}, "
        f"z harmonogramem — {scheduled}. Domeny zezwolone — {allow}, blokowane — {block}."
    )
    if policy.is_template:
        base += " This policy is a template." if en else " To jest szablon polityki."
    elif not policy.enabled:
        base += " The policy is disabled." if en else " Polityka jest wyłączona."
    if policy.safe_search:
        base += (
            " SafeSearch is configured." if en else " Polityka ma włączony SafeSearch."
        )
    if counts:
        base += (
            f" Category actions — block {counts['block']}, allow {counts['allow']}, inherit {counts['inherit']}."
            if en
            else f" Akcje kategorii — blokuj {counts['block']}, zezwól {counts['allow']}, dziedzicz {counts['inherit']}."
        )
    data = {
        "name": name,
        "enabled": policy.enabled,
        "is_template": policy.is_template,
        "priority": policy.priority,
        "safe_search": policy.safe_search,
        "browser_content_blocking_configured": policy.content_blocking is not None,
        "custom_allow_count": allow,
        "custom_block_count": block,
        "category_rules": len(policy.category_rules),
        "by_action": dict(counts),
        "scheduled_rules": scheduled,
        "rule_preview": [
            {
                "category": rule.category.value,
                "action": rule.action.value,
                "schedule": (
                    rule.schedule.model_dump(mode="json") if rule.schedule else None
                ),
            }
            for rule in policy.category_rules[:_PREVIEW]
        ],
        "allow_user_override": policy.allow_user_override,
        "allow_device_override": policy.allow_device_override,
        "override_direction": policy.override_direction.value,
    }
    return _reply(action, f"{base} {_POLICY_PANEL[1 if en else 0]}", data)


async def dns_policy_assignments_snapshot(
    language: str, target: str | None = None, *, by_scope: bool = False
) -> ExecutionResult:
    action = (
        "get_dns_policy_scope_assignments" if by_scope else "get_dns_policy_assignments"
    )
    en = language == "en"
    locale = 1 if en else 0
    policy: DomainFilterPolicy | None = None
    scope = None
    if by_scope:
        try:
            scope = PolicyAssignmentScope(target)
        except ValueError:
            return _reply(
                action,
                (
                    "Specify zone, device, account, role or all clients."
                    if en
                    else "Podaj zakres: strefy, urządzenia, konta, role lub wszyscy klienci."
                ),
            )
    elif target:
        selected = await _select_policy(action, target, en)
        if isinstance(selected, ExecutionResult):
            return selected
        policy = selected

    read = optional_read(
        category_manager.list_policy_assignments(
            policy_id=policy.policy_id if policy else None,
            scope=scope,
            primary_only=True,
        ),
        timeout=1.5,
    )
    if policy is None:
        assignments, policies = await asyncio.gather(read, _policies())
    else:
        assignments, policies = await read, [policy]
    if assignments is None:
        return _reply(
            action,
            (
                "The saved DNS policy assignments are unavailable."
                if en
                else "Zapisane przypisania polityk DNS są niedostępne."
            ),
        )
    names = {row.policy_id: " ".join(row.name.split()) for row in policies or []}
    scopes = {
        item.value: {"enabled": 0, "disabled": 0} for item in PolicyAssignmentScope
    }
    for row in assignments:
        scopes[row.scope.value]["enabled" if row.enabled else "disabled"] += 1
    enabled = sum(row.enabled for row in assignments)
    policy_names = sorted(
        {names[row.policy_id] for row in assignments if row.policy_id in names}
    )
    message = (
        f"Saved DNS policy assignments — {len(assignments)}, enabled — {enabled}."
        if en
        else f"Zapisane przypisania polityk DNS — {len(assignments)}, włączone — {enabled}."
    )
    if scope is None:
        by_scope_text = ", ".join(
            f"{_SCOPE_NAMES[kind][locale]} {sum(count.values())}"
            for kind, count in scopes.items()
        )
        message += (
            f" By scope — {by_scope_text}."
            if en
            else f" Według zakresu — {by_scope_text}."
        )
    else:
        message = f"{_SCOPE_NAMES[scope.value][locale].capitalize()}. {message}"
    if policy is not None:
        message = f"{names[policy.policy_id]}. {message}"
    elif policy_names:
        shown = ", ".join(policy_names[:_PREVIEW])
        message += (
            f" Shown policies — {shown}." if en else f" Widoczne polityki — {shown}."
        )
    if policies is None:
        message += (
            " Policy names are unavailable." if en else " Nazwy polityk są niedostępne."
        )
    preview = [
        {
            "policy": names.get(row.policy_id),
            "scope": row.scope.value,
            "target": row.zone_id or row.device_uuid or row.username or row.role,
            "enabled": row.enabled,
            "excluded_devices": len(row.excluded_device_uuids),
            "excluded_accounts": len(row.excluded_usernames),
        }
        for row in assignments[:_PREVIEW]
    ]
    return _reply(
        action,
        f"{message} {_POLICY_PANEL[locale]}",
        {
            "policy": names.get(policy.policy_id) if policy else None,
            "scope": scope.value if scope else None,
            "total": len(assignments),
            "enabled": enabled,
            "by_scope": scopes,
            "preview": preview,
            "preview_limited": len(preview) < len(assignments),
        },
    )
