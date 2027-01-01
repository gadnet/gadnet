import asyncio

from ...network.nat_observation import PortMapping
from .connectivity_status import _reply
from .dispatcher import ExecutionResult
from .intent import parse_forwarding_selector
from .status_sources import optional_read


def _show_mappings(rules: list[PortMapping], en: bool) -> tuple[list[str], list[dict]]:
    lines = []
    details = []
    for rule in rules[:8]:
        row = f"{rule.protocol.upper()} {rule.port} → {rule.address}:{rule.translated_port}"
        if rule.constrained:
            row += " (additional conditions)" if en else " (dodatkowe warunki)"
        lines.append(f"{row}.")
        details.append(
            {
                "protocol": rule.protocol,
                "port": rule.port,
                "target_address": rule.address,
                "target_port": rule.translated_port,
                "constrained": rule.constrained,
            }
        )
    return lines, details


def _describe_installed(
    installed: tuple[str, list[PortMapping], int],
    wan: str | None,
    selector: tuple[int, str | None] | None,
    en: bool,
) -> tuple[list[str], dict]:
    lines: list[str] = []
    details: dict = {}
    engine, all_mappings, unrecognized = installed
    mappings = [rule for rule in all_mappings if rule.matches(selector)]
    on_wan = [rule for rule in mappings if wan and rule.ingress == wan]
    unbound = [rule for rule in mappings if rule.ingress is None]
    details.update(
        backend=engine,
        wan_interface=wan,
        installed_mappings=len(mappings),
        unrecognized_rules=unrecognized,
        mappings_without_ingress=len(unbound),
    )
    label = (
        "Recognized installed GADNET IPv4 port mappings"
        if en
        else "Rozpoznane przekierowania portów IPv4 w łańcuchu GADNET"
    )
    lines.append(f"{label} ({engine}) — {len(mappings)}.")
    if wan:
        label = "Explicitly on WAN" if en else "Przypięte do WAN"
        lines.append(f"{label} ({wan}) — {len(on_wan)}.")
        details["wan_mappings"] = len(on_wan)
        mapping_lines, details["ports"] = _show_mappings(on_wan, en)
        lines.extend(mapping_lines)
    else:
        lines.append(
            "The current WAN interface is unavailable."
            if en
            else "Brak odczytu bieżącego interfejsu WAN."
        )
    if unbound:
        label = (
            "Mappings with no specified ingress"
            if en
            else "Przekierowania bez wskazanego interfejsu wejściowego"
        )
        lines.append(f"{label} — {len(unbound)}.")
        if selector is not None:
            mapping_lines, details["ports_without_ingress"] = _show_mappings(
                unbound, en
            )
            lines.extend(mapping_lines)
    if unrecognized:
        label = "Other managed DNAT rules" if en else "Pozostałe reguły DNAT GADNET"
        lines.append(f"{label} — {unrecognized}.")
        if selector is not None:
            lines.append(
                "These rules may also match the requested port."
                if en
                else "Te reguły mogą również obejmować wskazany port."
            )
    return lines, details


async def port_forwarding_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...core.config import resolve_wan_interface_optional
    from ...network.nat_observation import (
        installed_port_mappings,
        saved_port_mapping_counts,
    )

    en = language == "en"
    operation = "get_port_forwarding_status"
    selector = parse_forwarding_selector(target) if target is not None else None
    details: dict = {}
    lines = []
    if target is not None and selector is None:
        message = (
            "Specify a port from 1 to 65535, optionally with TCP, UDP or SCTP."
            if en
            else "Podaj port od 1 do 65535, opcjonalnie z protokołem TCP, UDP lub SCTP."
        )
        return _reply(operation, message, {}, success=False)
    if selector is not None:
        port, protocol = selector
        details["query"] = {"port": port, "protocol": protocol}
        lines.append(f"{protocol.upper()} {port}." if protocol else f"Port {port}.")
    installed, saved, wan = await asyncio.gather(
        optional_read(installed_port_mappings(), timeout=1.5),
        optional_read(saved_port_mapping_counts(selector), timeout=1.5),
        optional_read(asyncio.to_thread(resolve_wan_interface_optional), timeout=0.8),
    )
    if installed is None:
        lines.append(
            "The installed GADNET forwarding chain could not be confirmed."
            if en
            else "Brak potwierdzonego odczytu działającego łańcucha przekierowań GADNET."
        )
    else:
        observation_lines, observation = _describe_installed(
            installed, wan, selector, en
        )
        lines.extend(observation_lines)
        details.update(observation)
    if saved is not None:
        enabled, disabled = saved
        label = (
            "Saved IPv4 port mappings" if en else "Zapisane przekierowania portów IPv4"
        )
        breakdown = (
            f"{enabled} enabled, {disabled} disabled"
            if en
            else f"włączone {enabled}, wyłączone {disabled}"
        )
        lines.append(f"{label} — {breakdown}.")
        details["saved"] = {"enabled": enabled, "disabled": disabled}
    lines.append(
        "Reachability from the internet requires separate evidence."
        if en
        else "Dostępność usługi z internetu wymaga osobnego sprawdzenia."
    )
    return _reply(
        operation,
        " ".join(lines),
        details,
        success=installed is not None or saved is not None,
    )
