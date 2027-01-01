import asyncio
import re
from collections import Counter
from datetime import UTC, datetime

from ...network.dns_filter.models import DomainCategory, EffectivePolicy
from .device_network_state import dns_lease_evidence
from .device_policy_context import read_device_policy_context
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_RPZ_LABEL = re.compile(r"gadnet-[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}")
_RPZ_SOURCES = {
    "device": ("lista urządzenia", "device list"),
    "zone": ("lista strefy", "zone list"),
    "user": ("lista użytkownika", "user list"),
    "role": ("lista roli", "role list"),
    "policy": ("lista przypisana do polityki DNS", "list assigned to a DNS policy"),
    "subscribed_list": ("zewnętrzna lista DNS", "subscribed DNS list"),
    "conditional": ("warunkowa reguła DNS", "conditional DNS rule"),
    "grant": ("wyjątek dla użytkownika", "user exception"),
    "everyone": ("lista dla wszystkich klientów", "list for all clients"),
}


def _rpz_source(label: str | None, language: str) -> tuple[dict[str, str], str | None]:
    en = language == "en"
    if not label or not _RPZ_LABEL.fullmatch(label):
        return {}, None
    name = label.removeprefix("gadnet-")
    try:
        category = DomainCategory(name)
    except ValueError:
        category = None
    if category is not None:
        from ...i18n import get_translator
        from ...network.dns_filter.category_manager import DOMAIN_CATEGORY_METADATA

        title = DOMAIN_CATEGORY_METADATA.get(category, {}).get("name", name)
        title = get_translator(language).gettext(title)
        return {"policy_source": "category", "category": name}, (
            f"Matched DNS category: {title}."
            if en
            else f"Dopasowana kategoria DNS: {title}."
        )
    if name == "safesearch":
        return {"policy_source": "safesearch"}, (
            "The log identifies the SafeSearch rule."
            if en
            else "Wpis wskazuje regułę SafeSearch."
        )
    prefix, _, suffix = name.partition("-")
    prefix = {"rpz": "zone", "src": "subscribed_list"}.get(prefix, prefix)
    if (suffix or name == "everyone") and prefix in _RPZ_SOURCES:
        source = _RPZ_SOURCES[prefix][en]
        return {"policy_source": prefix}, (
            f"The log identifies this source: {source}."
            if en
            else f"Wpis wskazuje źródło: {source}."
        )
    return {}, None


async def client_dns_observation(
    request, target: str | None, language: str, *, conditional: bool = False
) -> ExecutionResult:
    from ...network.utilities import get_client_ip

    address = get_client_ip(request) if request is not None else "unknown"
    return await _dns_observation(address, target, language, conditional=conditional)


async def named_device_dns_observation(
    name: str, mac: str, target: str | None, language: str, *, conditional: bool = False
) -> dict:
    lease = await optional_read(dns_lease_evidence(mac), timeout=1.5)
    if lease is not None:
        result = await _dns_observation(
            lease.ip, target, language, after=lease.observed_at, conditional=conditional
        )
        if await optional_read(dns_lease_evidence(mac), timeout=1.5) == lease:
            if result.details.get("status") == "no_record":
                result.message += (
                    " The search starts after the confirmed DHCP observation."
                    if language == "en"
                    else " Wyszukiwanie obejmuje wpisy po potwierdzonym zdarzeniu DHCP."
                )
            return {
                "success": result.success,
                "message": f"{name}. {result.message}",
                "data": result.details,
            }
    message = (
        "A current IPv4 DHCP assignment could not be confirmed for this DNS lookup."
        if language == "en"
        else "Nie udało się potwierdzić przypisania IPv4 z DHCP na potrzeby sprawdzenia DNS."
    )
    return {"success": False, "message": f"{name}. {message}"}


def _conditional_verdict(details: dict, english: bool) -> str:
    if not details["blocked"]:
        verdict = "non_blocking_decision"
        message = (
            "The recorded DNS action did not block this query."
            if english
            else "Zapisana decyzja DNS nie zablokowała tego zapytania."
        )
    elif details.get("policy_source") == "conditional":
        verdict = "conditional_block_observed"
        message = (
            "A conditional DNS rule blocked this query."
            if english
            else "Reguła warunkowa DNS zablokowała to zapytanie."
        )
    elif details.get("policy_source"):
        verdict = "different_source"
        message = (
            "The log attributes this block to another DNS policy source."
            if english
            else "Log przypisuje tę blokadę innemu źródłu polityki DNS."
        )
    else:
        verdict = "unattributed_block"
        message = (
            "The log cannot establish whether a conditional rule caused this block."
            if english
            else "Z logu nie da się ustalić, czy blokadę spowodowała reguła warunkowa."
        )
    details["conditional_verdict"] = verdict
    return message


async def _dns_observation(
    address: str,
    target: str | None,
    language: str,
    *,
    after: float | None = None,
    conditional: bool = False,
) -> ExecutionResult:
    from ...network.dns_filter.dns_query_monitor import (
        _RPZ_BLOCK_ACTIONS,
        RECENT_RPZ_WINDOW_SECONDS,
        latest_rpz_observation,
    )
    from ...network.dns_filter.parsers import normalize_domain

    en = language == "en"
    domain = normalize_domain(target) if target and "*" not in target else None
    details: dict = {}
    found = None
    if domain is None:
        message = "Specify one domain name." if en else "Podaj jedną nazwę domeny."
    else:
        minutes = RECENT_RPZ_WINDOW_SECONDS // 60
        details = {
            "domain": domain,
            "window_minutes": minutes,
            "basis": (
                "dns_policy_log_for_confirmed_dhcp_address"
                if after is not None
                else "dns_policy_log_for_request_address"
            ),
        }
        try:
            found = await asyncio.wait_for(
                asyncio.to_thread(latest_rpz_observation, domain, address, after=after),
                timeout=1.0,
            )
        except (OSError, ValueError, TimeoutError):
            details["status"] = "unavailable"
            message = (
                "Could not read the DNS policy log for this address."
                if en
                else "Nie udało się odczytać logu polityki DNS dla tego adresu."
            )
        else:
            details["status"] = "observed" if found else "no_record"
            message = (
                f"No confirmed DNS policy decision for {domain} from this address in the inspected log for the last {minutes} minutes."
                if en
                else f"W sprawdzonej części logu z ostatnich {minutes} minut brak potwierdzonej decyzji DNS dla {domain} z tego adresu."
            )
        if found is not None:
            timestamp, action, query_type, policy_label = found
            observed_at = datetime.fromtimestamp(timestamp, UTC).isoformat()
            details.update(
                action=action,
                query_type=query_type,
                observed_at=observed_at,
                blocked=action in _RPZ_BLOCK_ACTIONS,
            )
            if action in _RPZ_BLOCK_ACTIONS:
                message = (
                    f"DNS policy blocked a {query_type} query for {domain} from this address at {observed_at} ({action})."
                    if en
                    else f"Polityka DNS zablokowała zapytanie {query_type} o {domain} z tego adresu o {observed_at} ({action})."
                )
            else:
                message = (
                    f"DNS policy recorded {action} for a {query_type} query for {domain} from this address at {observed_at}."
                    if en
                    else f"Polityka DNS zapisała akcję {action} dla zapytania {query_type} o {domain} z tego adresu o {observed_at}."
                )
            source, explanation = _rpz_source(policy_label, language)
            details.update(source)
            if conditional:
                verdict = _conditional_verdict(details, en)
                message = (
                    f"{verdict} {query_type}, {domain} — {observed_at} ({action})."
                )
                if explanation and source.get("policy_source") != "conditional":
                    message += " " + explanation
            else:
                message += " " + (
                    explanation
                    or (
                        "The log does not identify a recognized policy source."
                        if en
                        else "Wpis nie wskazuje rozpoznanego źródła reguły."
                    )
                )
    operation = (
        "get_client_dns_conditional_decision"
        if conditional
        else "get_client_dns_decision"
    )
    return ExecutionResult(
        action="get_device" if after is not None else operation,
        success=found is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def _device_dns_policy(identifier: str, mac: str) -> EffectivePolicy | None:
    from ...network.dns_filter.category_manager import category_manager

    context = await read_device_policy_context(identifier, mac)
    if context is None:
        return None
    return await category_manager.resolve_effective_policy(
        zone_id=context.zone,
        device_uuid=context.device_id,
        username=context.owner,
        require_complete=True,
        device_alias=context.alias,
    )


async def device_dns_snapshot(
    name: str, device_id: str, mac: str, language: str
) -> dict:
    effective = await optional_read(_device_dns_policy(device_id, mac))
    en = language == "en"
    if effective is None:
        message = (
            "The device DNS policy is unavailable."
            if en
            else "Brak odczytu polityki DNS urządzenia."
        )
        return {"success": False, "message": f"{name}. {message}"}

    policies = list(
        dict.fromkeys(
            effective.policy_names[policy_id]
            for policy_id in effective.policies_applied
            if policy_id in effective.policy_names
        )
    )
    rules = [
        rule
        for rule in effective.category_rules.values()
        if rule.action.value == "block"
    ]
    sources = dict(
        Counter(
            rule.source_scope.value if rule.source_policy_id != "system" else "system"
            for rule in rules
        )
    )
    scheduled = sum(rule.schedule is not None for rule in rules)
    message = (
        f"Configured DNS policy. Categories with block rules: {len(rules)}, scheduled: {scheduled}."
        if en
        else f"Skonfigurowana polityka DNS. Kategorie z regułą blokującą: {len(rules)}, z harmonogramem: {scheduled}."
    )
    if policies:
        preview = ", ".join(policies[:3])
        message += f" Policies: {preview}." if en else f" Polityki: {preview}."
    return {
        "success": True,
        "message": f"{name}. {message}",
        "data": {
            "basis": "configured_dns_policy",
            "policy_names": policies,
            "blocked_categories_by_scope": sources,
            "scheduled_block_categories": scheduled,
            "domain_allowlist_count": len(effective.whitelist_domains),
            "domain_blocklist_count": len(effective.blacklist_domains),
            "exemption_count": len(effective.exempted_from),
        },
    }
