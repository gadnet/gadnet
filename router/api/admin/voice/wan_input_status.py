import asyncio
import re
import time
from collections import defaultdict
from typing import TypedDict

from ...core.config import resolve_wan_interface_optional
from ...monitoring import nft_state
from ...network.netfilter import names, nft
from ...network.netfilter.backend import recorded_backend
from .api_listener_status import _request_port, admin_wan_listener_snapshot
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_LEGACY_POLICY = re.compile(r":INPUT (ACCEPT|DROP) \[\d+:\d+\]")
_NFT_WAN_MAX_AGE_SECONDS = 2.0


class _InputEvidence(TypedDict):
    default_policy: str
    explicit_accept_rules: int
    explicit_deny_rules: int


def _reachable(root: str, edges: dict[str, set[str]]) -> set[str]:
    visited: set[str] = set()
    remaining = [root]
    while remaining:
        chain = remaining.pop()
        if chain not in visited:
            visited.add(chain)
            remaining.extend(edges.get(chain) or ())
    return visited


def _port_in(selector: object, port: int) -> bool:
    if type(selector) is int:
        return selector == port
    if isinstance(selector, str):
        bounds = selector.split(":")
        if len(bounds) == 1 and selector.isascii() and selector.isdecimal():
            return int(selector) == port
        if len(bounds) == 2 and all(
            value.isascii() and value.isdecimal() for value in bounds
        ):
            return int(bounds[0]) <= port <= int(bounds[1])
    if isinstance(selector, dict):
        if isinstance(members := selector.get("set"), list):
            return any(_port_in(member, port) for member in members)
        if (
            isinstance(bounds := selector.get("range"), list)
            and len(bounds) == 2
            and all(type(value) is int for value in bounds)
        ):
            return bounds[0] <= port <= bounds[1]
    return False


def _nft_explicit_selector(rule: nft.NftRule, selector: dict) -> dict | None:
    matches = [
        match
        for item in rule.expr
        if isinstance(item, dict)
        and isinstance(match := item.get("match"), dict)
        and match.get("left") == selector
    ]
    return (
        matches[0]
        if len(matches) == 1 and matches[0].get("op") in {"==", "in"}
        else None
    )


def _nft_wan(
    view: nft_state.TableView, interface: str, port: int
) -> _InputEvidence | None:
    if view.input_policy is None:
        return None
    edges: dict[str, set[str]] = defaultdict(set)
    candidates: list[tuple[nft.NftRule, str]] = []
    for rule in view.rules:
        if rule.family != names.FAMILY or rule.table != names.TABLE:
            continue
        verdict = rule.verdict
        action, _, target = verdict.partition(" ")
        if action in {"jump", "goto"}:
            edges[rule.chain].add(target)
        elif verdict in {"accept", "drop", "reject"}:
            candidates.append((rule, verdict))
    reachable = _reachable(names.BASE_INPUT, edges)
    accepted = denied = 0
    for rule, verdict in candidates:
        if rule.chain not in reachable:
            continue
        incoming = _nft_explicit_selector(rule, {"meta": {"key": "iifname"}})
        destination = _nft_explicit_selector(
            rule, {"payload": {"protocol": "tcp", "field": "dport"}}
        )
        if not incoming or not destination:
            continue
        selected = incoming.get("right")
        interfaces = selected.get("set") if isinstance(selected, dict) else [selected]
        if (
            not isinstance(interfaces, list)
            or interface not in interfaces
            or not _port_in(destination.get("right"), port)
        ):
            continue
        accepted += verdict == "accept"
        denied += verdict != "accept"
    return {
        "default_policy": view.input_policy,
        "explicit_accept_rules": accepted,
        "explicit_deny_rules": denied,
    }


async def _nft_read(interface: str, port: int) -> tuple[_InputEvidence, float] | None:
    view = await nft_state.read_table(max_age=_NFT_WAN_MAX_AGE_SECONDS)
    if view.observed_at is None:
        return None
    evidence = _nft_wan(view, interface, port)
    return (evidence, view.observed_at) if evidence is not None else None


async def admin_wan_input_snapshot(
    language: str, request=None, *, include_scope_note: bool = True
) -> ExecutionResult:
    operation = "get_admin_wan_input_status"
    en = language == "en"
    interface, engine = await asyncio.gather(
        optional_read(asyncio.to_thread(resolve_wan_interface_optional), timeout=0.25),
        optional_read(asyncio.to_thread(recorded_backend), timeout=0.25),
    )
    port = _request_port(request)
    tables: dict[str, _InputEvidence | None] = {}
    observed_at = generation = None
    if interface and engine == "nftables":
        generation = nft.write_generation()
        if observed := await optional_read(_nft_read(interface, port), timeout=1.2):
            tables["inet"], observed_at = observed

    after_interface, after_engine = await asyncio.gather(
        optional_read(asyncio.to_thread(resolve_wan_interface_optional), timeout=0.25),
        optional_read(asyncio.to_thread(recorded_backend), timeout=0.25),
    )
    age = time.monotonic() - observed_at if observed_at is not None else None
    if (
        not any(tables.values())
        or (after_interface, after_engine) != (interface, engine)
        or (generation is not None and generation != nft.write_generation())
        or (age is not None and age >= _NFT_WAN_MAX_AGE_SECONDS)
    ):
        message = (
            "The live firewall input read is unavailable."
            if en
            else "Odczyt bieżących reguł wejściowych zapory jest niedostępny."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )

    panel = "Admin panel" if en else "Panel administratora"
    lines = [f"{panel} · TCP {port} · WAN {interface} · {engine}."]
    for label, evidence in tables.items():
        if evidence is None:
            lines.append(
                f"{label} — " + ("read unavailable." if en else "odczyt niedostępny.")
            )
            continue
        policy = evidence["default_policy"].upper()
        accept = evidence["explicit_accept_rules"]
        deny = evidence["explicit_deny_rules"]
        lines.append(
            f"{label} — default {policy}. Explicit rules for this WAN and port — {accept} allow, {deny} deny."
            if en
            else f"{label} — domyślnie {policy}. Reguły wskazujące ten WAN i port — {accept} zezwalających, {deny} blokujących."
        )
    if include_scope_note:
        lines.append(
            "A connection also depends on rule order, other conditions and the upstream path."
            if en
            else "Wynik połączenia zależy też od kolejności reguł, dodatkowych warunków i drogi z zewnątrz."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            "wan_interface": interface,
            "admin_tcp_port": port,
            "firewall_backend": engine,
            "input_tables": tables,
            "external_reachability_verified": False,
            **({"observation_age_ms": int(age * 1000)} if age is not None else {}),
        },
    )


def _admin_access_speech(listener: dict, firewall: dict, en: bool) -> str:
    families = [
        family.replace("ipv", "IPv")
        for family, row in listener.get("families", {}).items()
        if row["state"] == "binding_observed"
    ]
    lines = [
        "Test from outside your network." if en else "Sprawdź połączenie spoza sieci."
    ]
    if families:
        joined = (" and " if en else " i ").join(families)
        lines.append(
            f"WAN listener on {joined}." if en else f"Nasłuch WAN na {joined}."
        )
    else:
        lines.append(
            "WAN listener unconfirmed." if en else "Brak potwierdzenia nasłuchu WAN."
        )
    policies = {
        row["default_policy"] if row is not None else None
        for row in firewall.get("input_tables", {}).values()
    }
    if policies == {"drop"}:
        lines.append(
            "The firewall defaults to deny." if en else "Zapora domyślnie blokuje."
        )
    elif policies == {"accept"}:
        lines.append(
            "The firewall defaults to allow."
            if en
            else "Domyślna polityka zapory zezwala."
        )
    return " ".join(lines)


async def admin_wan_access_snapshot(language: str, request=None) -> ExecutionResult:
    listener, firewall = await asyncio.gather(
        admin_wan_listener_snapshot(language, request, include_scope_note=False),
        admin_wan_input_snapshot(language, request, include_scope_note=False),
    )
    operation = "get_admin_wan_access_status"
    en = language == "en"
    details = {"external_reachability_verified": False}
    if (
        listener.details
        and firewall.details
        and any(
            listener.details.get(key) != firewall.details.get(key)
            for key in ("wan_interface", "admin_tcp_port")
        )
    ):
        message = (
            "The listener and firewall reads disagree about the active WAN or panel port. Try again."
            if en
            else "Odczyty nasłuchu i zapory wskazują różny WAN lub port panelu. Spróbuj ponownie."
        )
        return ExecutionResult(
            action=operation,
            success=False,
            message=message,
            speech_text=message,
            details=details,
        )
    scope_note = (
        "Confirming access requires a connection from outside your network."
        if en
        else "Potwierdzenie dostępu wymaga próby połączenia spoza Twojej sieci."
    )
    lines = [scope_note, listener.message, firewall.message]
    return ExecutionResult(
        action=operation,
        success=listener.success or firewall.success,
        message="\n".join(lines),
        speech_text=_admin_access_speech(listener.details, firewall.details, en),
        details={**details, "listener": listener.details, "firewall": firewall.details},
    )
