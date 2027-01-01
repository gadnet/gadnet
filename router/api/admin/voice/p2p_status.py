import asyncio
import re

from ...network.netfilter import names, nft
from ...network.netfilter.expr import port_spec
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_ACTION = "get_p2p_block_status"
_LEGACY_RULE = re.compile(
    r"(?:\[\d+:\d+\] )?-A (\S+) -p (tcp|udp) -m multiport --dports (\S+) -j DROP"
)


def _nft_ports(value) -> list[str]:
    members = (
        value.get("set") if isinstance(value, dict) and "set" in value else [value]
    )
    if not isinstance(members, list):
        return []
    ports = []
    for member in members:
        if type(member) is int:
            ports.append(port_spec(member))
        elif (
            isinstance(member, dict)
            and isinstance(bounds := member.get("range"), list)
            and len(bounds) == 2
            and all(type(bound) is int for bound in bounds)
        ):
            ports.append(port_spec(f"{bounds[0]}-{bounds[1]}"))
        else:
            return []
    return ports


def _observed_nft_ports(rules: list[nft.NftRule]) -> dict[str, list[str]]:
    chain = names.P2P_BLOCK
    hooked = any(
        rule.chain == "forward" and rule.expr == [{"jump": {"target": chain}}]
        for rule in rules
    )
    observed: dict[str, list[str]] = {}
    if not hooked:
        return observed
    for rule in rules:
        if rule.chain != chain or len(rule.expr) != 3:
            continue
        match, counter, verdict = rule.expr
        if not (
            isinstance(match, dict)
            and isinstance(selector := match.get("match"), dict)
            and selector.get("op") in ("==", "in")
            and isinstance(counter, dict)
            and set(counter) == {"counter"}
            and verdict == {"drop": None}
        ):
            continue
        proto = rule.comment.removeprefix("gadnet:p2p:")
        if proto in ("tcp", "udp") and selector.get("left") == {
            "payload": {"protocol": proto, "field": "dport"}
        }:
            if ports := _nft_ports(selector.get("right")):
                observed.setdefault(proto, []).extend(ports)
    return observed


async def _installed_ports(chain: str) -> dict | None:
    from ...network.netfilter.backend import recorded_backend

    backend = await asyncio.to_thread(recorded_backend)
    v4: dict[str, list[str]] | None
    v6: dict[str, list[str]] | None
    if backend == "nftables":
        v4 = v6 = _observed_nft_ports(await nft.table_rules())
    else:
        return None
    return {"backend": backend, "ipv4": v4, "ipv6": v6}


def _ports_text(ports: dict[str, list[str]]) -> str:
    return ", ".join(
        f"{proto.upper()} {', '.join(values)}" for proto, values in ports.items()
    )


async def p2p_snapshot(language: str) -> ExecutionResult:
    from ...core.config import get_config
    from ...network.p2p_block import _parse_ports

    cfg = get_config().network
    en = language == "en"
    try:
        saved = {
            "tcp": _parse_ports(cfg.P2P_BLOCK_TCP_PORTS),
            "udp": _parse_ports(cfg.P2P_BLOCK_UDP_PORTS),
        }
    except ValueError:
        saved = None
    installed = await optional_read(_installed_ports(cfg.P2P_BLOCK_CHAIN), timeout=1.5)
    if cfg.P2P_BLOCK_ENABLED:
        message = (
            "P2P port blocking is enabled in settings."
            if en
            else "Blokada portów P2P jest włączona w ustawieniach."
        )
    else:
        message = (
            "P2P port blocking is disabled in settings."
            if en
            else "Blokada portów P2P jest wyłączona w ustawieniach."
        )
    lines = [message]
    if saved is not None:
        ports_text = _ports_text(
            {proto: ports for proto, ports in saved.items() if ports}
        )
        if ports_text:
            lines.append(
                f"Configured ports — {ports_text}."
                if en
                else f"Skonfigurowane porty — {ports_text}."
            )
    else:
        lines.append(
            "Configured port values are invalid."
            if en
            else "Konfiguracja portów zawiera nieprawidłowe wartości."
        )
    for family, label in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
        ports = installed[family] if installed is not None else None
        if ports is None:
            status = "firewall read unavailable" if en else "odczyt zapory niedostępny"
        elif ports:
            status = _ports_text(ports)
        else:
            status = (
                "no matching rules observed"
                if en
                else "brak zaobserwowanych reguł blokady"
            )
        lines.append(f"{label} — {status}.")
    lines.append(
        "This check covers forwarding rules for specific ports. It does not identify BitTorrent traffic."
        if en
        else "Odczyt dotyczy reguł przekazywania dla konkretnych portów. Nie identyfikuje ruchu BitTorrent."
    )
    message = " ".join(lines)
    return ExecutionResult(
        action=_ACTION,
        success=True,
        message=message,
        speech_text=message,
        details={
            "configured": {"enabled": cfg.P2P_BLOCK_ENABLED, "ports": saved},
            "firewall": installed,
        },
    )
