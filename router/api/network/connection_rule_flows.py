from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.config import _get_system_value
from ..infrastructure.system import run_command_with_timeout
from .connection_rule_scope import address_family, canonical_mac, peer_addresses

if TYPE_CHECKING:
    from .ui.network_map import ConnectionRule


async def cut_connection_flows(rule: ConnectionRule) -> None:
    from .connection_rule_scope import resolve_peer_addresses
    from .ui.network_map import ConnectionType, TrafficDirection

    if rule.rule_type != ConnectionType.ALLOW_COMMUNICATION:
        return
    timeout = max(
        1.0,
        min(
            30.0, float(_get_system_value("CONNECTION_RULE_FLOW_TIMEOUT_SECONDS", "5"))
        ),
    )

    addresses = await resolve_peer_addresses({rule.from_device, rule.to_device})
    for mac, old in rule.scoped_addresses.items():
        key = canonical_mac(mac)
        addresses[key] = list(dict.fromkeys([*addresses.get(key, []), *old]))

    if rule.direction == TrafficDirection.TO_FROM:
        pairs = [(rule.to_device, rule.from_device)]
    else:
        pairs = [(rule.from_device, rule.to_device)]
    for source, destination in pairs:
        for src in peer_addresses(addresses, source):
            for dst in peer_addresses(addresses, destination):
                family = address_family(src)
                if address_family(dst) != family:
                    continue
                for protocol in dict.fromkeys(rule.protocols):
                    ports: list[int | None] = (
                        list(rule.ports)
                        if rule.ports and protocol.value in ("tcp", "udp")
                        else [None]
                    )
                    for port in ports:
                        cmd = [
                            "doas",
                            "/usr/sbin/conntrack",
                            "-D",
                            "-f",
                            family,
                            "-s",
                            src,
                            "-d",
                            dst,
                            "-p",
                            (
                                "icmpv6"
                                if family == "ipv6" and protocol.value == "icmp"
                                else protocol.value
                            ),
                        ]
                        if port is not None:
                            cmd.extend(["--dport", str(port)])
                        rc, _out, err = await run_command_with_timeout(
                            cmd, timeout=timeout
                        )
                        detail = (
                            err.decode(errors="replace")
                            if isinstance(err, bytes)
                            else str(err or "")
                        )
                        empty = rc == 1 and "0 flow entries have been deleted" in detail
                        if rc != 0 and not empty:
                            raise RuntimeError("Could not withdraw connection sessions")
