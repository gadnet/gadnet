import asyncio
from datetime import UTC, datetime
from heapq import nsmallest
from math import ceil
from typing import TYPE_CHECKING

from ...network.dns_filter.conditional_forwarding import observe_conditional_forwarding
from ...network.dns_filter.parsers import normalize_domain
from .dispatcher import ExecutionResult
from .status_sources import optional_read

if TYPE_CHECKING:
    from ...network.dns_filter.models import ConditionalActivation, ConditionalRule

_PREVIEW_LIMIT = 5
_POLISH_PRESET_NAMES = {
    "banking_protection": "Ochrona bankowości",
    "investment_protection": "Ochrona inwestycji",
}


async def dns_conditional_presets_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.conditional_manager import conditional_block_manager

    en = language == "en"
    presets = conditional_block_manager.get_presets()
    preview = [
        {
            "preset_id": row["preset_id"],
            "name": (
                row["name"]
                if en
                else _POLISH_PRESET_NAMES.get(row["preset_id"], row["name"])
            ),
            "trigger_count": row["trigger_count"],
            "blocked_count": row["blocked_count"],
            "timeout_minutes": row["timeout_minutes"],
        }
        for row in presets[:_PREVIEW_LIMIT]
    ]
    message = (
        f"Available conditional DNS templates — {len(presets)}."
        if en
        else f"Dostępne szablony reguł warunkowych DNS — {len(presets)}."
    )
    if preview:
        message += (
            " "
            + ", ".join(
                f"{row['name']} ({row['timeout_minutes']} min)" for row in preview
            )
            + "."
        )
    message += (
        " To create a rule, choose a template in Conditional rules → Presets."
        if en
        else " Regułę utworzysz w Reguły warunkowe → Szablony."
    )
    return ExecutionResult(
        action="get_dns_conditional_presets",
        success=True,
        message=message,
        speech_text=message,
        details={"total": len(presets), "preview": preview},
    )


async def dns_conditional_activations_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.conditional_manager import conditional_block_manager

    action = "get_dns_conditional_activations"
    en = language == "en"
    activations = await optional_read(
        conditional_block_manager.get_active_activations(
            require_complete=True, primary_only=True
        ),
        timeout=1.0,
    )
    if activations is None:
        message = (
            "Conditional DNS activation records are unavailable."
            if en
            else "Odczyt aktywacji warunkowych DNS jest niedostępny."
        )
        return ExecutionResult(
            action=action, success=False, message=message, speech_text=message
        )
    now = datetime.now(UTC)
    active = [row for row in activations if row.expires_at > now]
    preview = [
        {
            "rule_name": " ".join(row.rule_name.split())[:100],
            "zone": row.zone_id,
            "expires_at": row.expires_at.isoformat(),
            "seconds_remaining": ceil((row.expires_at - now).total_seconds()),
        }
        for row in nsmallest(_PREVIEW_LIMIT, active, key=lambda row: row.expires_at)
    ]
    summary = (
        f"Conditional DNS activation records still active — {len(active)}."
        if en
        else f"Trwające aktywacje reguł warunkowych DNS — {len(active)}."
    )
    message = summary
    if preview:
        timers = ", ".join(
            f"{row['rule_name']} ({row['zone']}, ~{ceil(row['seconds_remaining'] / 60)} min)"
            for row in preview
        )
        message += (
            f" Time remaining — {timers}." if en else f" Do wygaśnięcia — {timers}."
        )
        if len(active) > len(preview):
            message += (
                " See all timers in Conditional rules → Active protections."
                if en
                else " Wszystkie timery znajdziesz w Reguły warunkowe → Aktywne zabezpieczenia."
            )
    message += (
        " For installed firewall rules, ask about conditional DNS firewall counters."
        if en
        else " Aby sprawdzić egzekwowanie, zapytaj, czy zapora egzekwuje blokady warunkowe DNS."
    )
    return ExecutionResult(
        action=action,
        success=True,
        message=message,
        speech_text=summary,
        details={
            "total": len(active),
            "preview": preview,
            "preview_limited": len(preview) < len(active),
        },
    )


def _expected_chains(
    rules: dict[str, "ConditionalRule"], activations: list["ConditionalActivation"]
) -> tuple[set[str], set[str]]:
    from ...core.config import DNSConfig
    from ...network.dns_filter.conditional_l3_enforcer import build_chain_name

    addresses: set[str] = set()
    ports: set[str] = set()
    cfg = DNSConfig()
    for activation in activations:
        rule = rules[activation.rule_id]
        if activation.iptables_chain:
            addresses.add(activation.iptables_chain)
        elif cfg.DNS_COND_L3_ENFORCEMENT_ENABLED and rule.blocked_domains:
            addresses.add(
                build_chain_name(
                    cfg.DNS_COND_IPTABLES_CHAIN_PREFIX, activation.activation_id
                )
            )
        if activation.iptables_port_chain:
            ports.add(activation.iptables_port_chain)
        elif (
            cfg.DNS_COND_L3_ENFORCEMENT_ENABLED
            and activation.source_ip != "manual"
            and (rule.blocked_ports_tcp or rule.blocked_ports_udp)
        ):
            ports.add(
                build_chain_name(
                    cfg.DNS_COND_PORT_CHAIN_PREFIX, activation.activation_id
                )
            )
    return addresses, ports


async def _forwarding_status(
    rules: dict[str, "ConditionalRule"],
    activations: list["ConditionalActivation"],
    en: bool,
    details: dict,
) -> str | None:
    if not activations:
        return None
    addresses, ports = _expected_chains(rules, activations)
    if not (addresses or ports):
        return None
    counters = await optional_read(observe_conditional_forwarding(), timeout=1.0)
    if counters is None:
        return (
            "The live forwarding rules could not be checked."
            if en
            else "Odczyt aktywnych reguł przekazywania pakietów jest niedostępny."
        )
    address_drops = addresses & counters.keys()
    port_drops = ports & counters.keys()
    packets = sum(counters[name] for name in address_drops | port_drops)
    details["forwarding"] = {
        "address_chains_expected": len(addresses),
        "address_chains_attached": len(address_drops),
        "port_chains_expected": len(ports),
        "port_chains_attached": len(port_drops),
        "drop_counter_packets": packets,
    }
    return (
        f"Attached forwarding drop chains for these activations: "
        f"destination address {len(address_drops)}/{len(addresses)}, "
        f"destination port {len(port_drops)}/{len(ports)}. "
        f"The current rules count {packets} dropped packets across their full scope."
        if en
        else f"Podpięte łańcuchy blokad dla tych aktywacji: "
        f"adres docelowy {len(address_drops)}/{len(addresses)}, "
        f"port docelowy {len(port_drops)}/{len(ports)}. "
        f"Liczniki bieżących reguł wskazują {packets} odrzuconych pakietów w całym zakresie ich działania."
    )


async def dns_conditional_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.dns_filter.conditional_manager import conditional_block_manager
    from ...network.dns_filter.domain_lookup import _suffixes
    from ...network.dns_filter.models import ConditionalRuleMode

    en = language == "en"
    operation = "get_dns_conditional_status"
    domain = normalize_domain(target) if target and "*" not in target else None
    if target is not None and domain is None:
        message = "Specify one domain name." if en else "Podaj jedną nazwę domeny."
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    rules, activations = await asyncio.gather(
        optional_read(
            conditional_block_manager.get_rules(
                require_complete=True, primary_only=True
            ),
            timeout=1.0,
        ),
        optional_read(
            conditional_block_manager.get_active_activations(
                require_complete=True, primary_only=True
            ),
            timeout=1.0,
        ),
    )
    if rules is None:
        message = (
            "The conditional DNS rule configuration is unavailable."
            if en
            else "Konfiguracja reguł warunkowych DNS jest niedostępna."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    suffixes = set(_suffixes(domain)) if domain else None
    enabled = [
        rule
        for rule in rules
        if rule.enabled
        and (suffixes is None or not suffixes.isdisjoint(rule.blocked_domains))
    ]
    triggered = {
        rule.rule_id: rule
        for rule in enabled
        if rule.mode == ConditionalRuleMode.TRIGGERED
    }
    always_count = sum(rule.mode == ConditionalRuleMode.ALWAYS for rule in enabled)
    details: dict = {
        "enabled_always": always_count,
        "enabled_triggered": len(triggered),
    }
    if domain:
        details["domain"] = domain
    lines = [f"{domain}."] if domain else []
    lines.append(
        f"Enabled rules — always configured: {always_count}, trigger-based: {len(triggered)}."
        if en
        else f"Włączone reguły — stałe: {always_count}, uruchamiane wyzwalaczem: {len(triggered)}."
    )
    if activations is None:
        lines.append(
            "The activation timer read is unavailable."
            if en
            else "Odczyt timerów aktywacji jest niedostępny."
        )
    else:
        matching = [item for item in activations if item.rule_id in triggered]
        count = len(matching)
        details["active_triggered_records"] = count
        lines.append(
            f"Active activation records for these rules: {count}."
            if en
            else f"Aktywne zapisy aktywacji tych reguł: {count}."
        )
        if forwarding := await _forwarding_status(triggered, matching, en, details):
            lines.append(forwarding)
    if domain:
        lines.append(
            "The match covers configured domain lists across all scopes. Check the client's DNS observation for its actual decision."
            if en
            else "Odczyt obejmuje listy domen we wszystkich zakresach. Decyzję dla urządzenia pokazuje jego obserwacja DNS."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details=details,
    )
