from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import time
from dataclasses import dataclass

from api.core.config import _get_system_value, get_config
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.system import run_command_with_timeout
from api.network.conntrack_broker import snapshot, wait_for_change
from api.network.netfilter import expr as E
from api.network.netfilter import names, nft

logger = get_module_logger(__name__)


@dataclass(frozen=True, order=True)
class Mapping:
    protocol: str
    internal: str
    port: int
    external: str
    mapped_port: int


def mappings_from_dump(
    raw: str, networks: list[str], wan: set[str], limit: int
) -> list[Mapping]:
    scopes = [ipaddress.IPv4Network(n, strict=False) for n in networks]
    endpoints: dict[tuple[str, str, int], set[Mapping]] = {}
    lines = raw.splitlines()
    if len(lines) > limit:
        raise ValueError("Conntrack snapshot exceeds dynamic hairpin limit")
    for line in lines:
        words = line.split()
        if len(words) < 4 or words[0] != "ipv4" or words[2] not in ("tcp", "udp"):
            continue
        values: dict[str, list[str]] = {}
        for word in words:
            if word.startswith(("src=", "dst=", "sport=", "dport=")):
                key, value = word.split("=", 1)
                values.setdefault(key, []).append(value)
        try:
            src, reply_src = values["src"]
            dst, translated = values["dst"]
            sport, reply_sport = map(int, values["sport"])
            dport, mapped = map(int, values["dport"])
            if translated not in wan:
                continue
            if dst != reply_src or dport != reply_sport or src == translated:
                continue
            if not all(0 < p <= 65535 for p in (sport, mapped, dport)):
                continue
            address = ipaddress.IPv4Address(src)
            if not any(address in net for net in scopes):
                continue
            item = Mapping(
                words[2], src, sport, str(ipaddress.IPv4Address(translated)), mapped
            )
        except (KeyError, ValueError):
            continue
        endpoints.setdefault(
            (item.protocol, item.external, item.mapped_port), set()
        ).add(item)
    return sorted(next(iter(items)) for items in endpoints.values() if len(items) == 1)


def rules_for(
    mappings: list[Mapping], networks: list[str]
) -> tuple[list[list[str]], list[list[str]], list[str], list[str]]:
    pre: list[list[str]] = []
    post: list[list[str]] = []
    npre: list[str] = []
    npost: list[str] = []
    if not mappings or not networks:
        return pre, post, npre, npost
    scopes = [E.cidr(subnet) for subnet in sorted(set(networks))]
    sources: dict[tuple[str, str, int], set[tuple[str, int]]] = {}
    for m in mappings:
        sources.setdefault((m.protocol, m.internal, m.port), set()).add(
            (m.external, m.mapped_port)
        )
        external = E.addr(m.external)
        internal = E.addr(m.internal)
        mapped_port = E.port(m.mapped_port)
        port = E.port(m.port)
        for scope in scopes:
            pre.append(
                [
                    "-s",
                    scope,
                    "-d",
                    m.external,
                    "-p",
                    m.protocol,
                    "--dport",
                    str(m.mapped_port),
                    "-j",
                    "DNAT",
                    "--to-destination",
                    f"{m.internal}:{m.port}",
                ]
            )
            npre.append(
                f"ip saddr {scope} ip daddr {external} meta l4proto {m.protocol} th dport {mapped_port} counter dnat ip to {internal}:{port}"
            )
    for (proto, address, port), targets in sorted(sources.items()):
        if len(targets) != 1:
            continue
        external, mapped = next(iter(targets))
        address_expr = E.addr(address)
        external_expr = E.addr(external)
        port_expr = E.port(port)
        mapped_expr = E.port(mapped)
        for scope in scopes:
            post.append(
                [
                    "-s",
                    address,
                    "-d",
                    scope,
                    "-p",
                    proto,
                    "--sport",
                    str(port),
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "DNAT",
                    "-j",
                    "SNAT",
                    "--to-source",
                    f"{external}:{mapped}",
                ]
            )
            npost.append(
                f"ip saddr {address_expr} ip daddr {scope} meta l4proto {proto} th sport {port_expr} ct status dnat counter snat ip to {external_expr}:{mapped_expr}"
            )
    for external in sorted({m.external for m in mappings}):
        external_expr = E.addr(external)
        for scope in scopes:
            post.append(
                [
                    "-s",
                    scope,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "DNAT",
                    "--ctorigdst",
                    external,
                    "-j",
                    "SNAT",
                    "--to-source",
                    external,
                ]
            )
            npost.append(
                f"ip saddr {scope} ct status dnat ct original ip daddr {external_expr} counter snat ip to {external_expr}"
            )
    return pre, post, npre, npost


def nft_rules_for(
    mappings: list[Mapping], networks: list[str]
) -> tuple[list[str], list[str]]:
    if not mappings or not networks:
        return [], []
    scopes = list(
        ipaddress.collapse_addresses(
            ipaddress.IPv4Network(E.cidr(network), strict=False) for network in networks
        )
    )
    match = (
        str(scopes[0])
        if len(scopes) == 1
        else "{ " + ", ".join(map(str, scopes)) + " }"
    )
    pre: list[str] = []
    post: list[str] = []
    sources: dict[tuple[str, str, int], set[tuple[str, int]]] = {}
    for m in mappings:
        sources.setdefault((m.protocol, m.internal, m.port), set()).add(
            (m.external, m.mapped_port)
        )
        external = E.addr(m.external)
        internal = E.addr(m.internal)
        mapped_port = E.port(m.mapped_port)
        port = E.port(m.port)
        pre.append(
            f"ip saddr {match} ip daddr {external} meta l4proto {m.protocol} th dport {mapped_port} counter dnat ip to {internal}:{port}"
        )
    for (proto, address, port), targets in sorted(sources.items()):
        if len(targets) != 1:
            continue
        external, mapped = next(iter(targets))
        address_expr = E.addr(address)
        external_expr = E.addr(external)
        port_expr = E.port(port)
        mapped_expr = E.port(mapped)
        post.append(
            f"ip saddr {address_expr} ip daddr {match} meta l4proto {proto} th sport {port_expr} ct status dnat counter snat ip to {external_expr}:{mapped_expr}"
        )
    for external in sorted({m.external for m in mappings}):
        external_expr = E.addr(external)
        post.append(
            f"ip saddr {match} ct status dnat ct original ip daddr {external_expr} counter snat ip to {external_expr}"
        )
    return pre, post


def lan_scopes(manager) -> list[str]:
    from api.network.zones.models import NetworkTopology

    if manager._topology != NetworkTopology.FLAT_NETWORK:
        return sorted({z.subnet for z in manager.zones.values()})
    scopes = set()
    for zone in manager.zones.values():
        if zone.flat_mode_ip_start and zone.flat_mode_ip_end:
            scopes.update(
                str(net)
                for net in ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(zone.flat_mode_ip_start),
                    ipaddress.IPv4Address(zone.flat_mode_ip_end),
                )
            )
    return sorted(scopes)


class DynamicHairpin:
    def __init__(self) -> None:
        self._last: tuple | None = None
        self._lock = asyncio.Lock()
        self._applied_at = 0.0
        self._broker_generation: int | None = None

    async def replace(self, mappings: list[Mapping], scopes: list[str]) -> None:
        state = ("nftables", tuple(mappings), tuple(sorted(scopes)))
        async with self._lock:
            if state == self._last and time.monotonic() - self._applied_at < float(
                _get_system_value("NAT_DYNAMIC_HAIRPIN_REFRESH_SECONDS", 30, float)
            ):
                return
            npre, npost = nft_rules_for(mappings, scopes)
            script = nft.NftScript()
            for chain, rules in (
                (names.HAIRPIN_DNAT, npre),
                (names.HAIRPIN_SNAT, npost),
            ):
                script.add_chain(chain).flush_chain(chain)
                for rule in rules:
                    script.add_rule(chain, rule)
            await nft.apply(script)
            self._last = state
            self._applied_at = time.monotonic()

    async def poll_once(self) -> bool:
        self._broker_generation = None
        import psutil

        from api.network.zones import zone_manager

        try:
            manager = zone_manager
            scopes = lan_scopes(manager)
            import socket

            wan = {
                a.address
                for a in psutil.net_if_addrs().get(
                    get_config().network.WAN_INTERFACE, []
                )
                if a.family == socket.AF_INET
            }
            if not _get_system_value("NAT_DYNAMIC_HAIRPIN_ENABLED", True, bool):
                await self.replace([], [])
                return True
            shared = await snapshot("ipv4")
            self._broker_generation = shared.generation if shared is not None else None
            if shared is not None:
                rc, raw = 0, shared.raw
            else:
                rc, raw, _ = await run_command_with_timeout(
                    [
                        "doas",
                        get_config().network.CONNTRACK_BIN,
                        "-L",
                        "-f",
                        "ipv4",
                        "-o",
                        "extended",
                    ],
                    timeout=max(
                        1.0,
                        float(
                            _get_system_value(
                                "NAT_DYNAMIC_HAIRPIN_READ_TIMEOUT_SECONDS", 10, float
                            )
                        ),
                    ),
                )
            if rc not in (0, 1):
                raise RuntimeError("Conntrack read failed")
            mappings = await asyncio.to_thread(
                mappings_from_dump,
                raw.decode(),
                scopes,
                wan,
                int(_get_system_value("NAT_DYNAMIC_HAIRPIN_MAX_FLOWS", 8192, int)),
            )
            await self.replace(mappings, scopes)
            return True
        except Exception:
            logger.exception(
                "Dynamic hairpin reconciliation failed; withdrawing mappings"
            )
            await self.replace([], [])
            return False


dynamic_hairpin = DynamicHairpin()
_task: asyncio.Task | None = None


async def start() -> None:
    global _task
    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT or (_task is not None and not _task.done()):
        return

    async def loop() -> None:
        failures = 0
        while True:
            started = time.monotonic()
            try:
                healthy = await dynamic_hairpin.poll_once()
            except Exception:
                logger.exception("Could not withdraw dynamic hairpin rules")
                healthy = False
            failures = 0 if healthy else min(failures + 1, 16)
            interval = max(
                0.1,
                float(
                    _get_system_value("NAT_DYNAMIC_HAIRPIN_POLL_SECONDS", 1.0, float)
                ),
            )
            retry_max = max(
                interval,
                float(
                    _get_system_value(
                        "NAT_DYNAMIC_HAIRPIN_RETRY_MAX_SECONDS", 30, float
                    )
                ),
            )
            delay = min(retry_max, interval * 2**failures)
            generation = dynamic_hairpin._broker_generation
            if healthy and generation is not None:
                await wait_for_change(generation, delay)
                remaining = delay - (time.monotonic() - started)
                if remaining > 0:
                    await asyncio.sleep(remaining)
            else:
                await asyncio.sleep(delay)

    _task = asyncio.create_task(loop(), name="dynamic-hairpin")


async def stop() -> None:
    global _task
    if _task:
        _task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _task
        _task = None
        await dynamic_hairpin.replace([], [])
