from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Iterable
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system import (
    run_command_with_timeout,
)
from ..netfilter import nft

_logger = get_module_logger(__name__)


def build_chain_name(prefix: str, activation_id: str) -> str:
    suffix = activation_id.replace("-", "")[:8]
    return f"{prefix}{suffix}"


_nft_dispatch_lock = asyncio.Lock()


def _activation_prefixes() -> tuple[str, ...]:
    from ...core.config import DNSConfig

    cfg = DNSConfig()
    return (cfg.DNS_COND_IPTABLES_CHAIN_PREFIX, cfg.DNS_COND_PORT_CHAIN_PREFIX)


def _dispatch_rules(chains: Iterable[str]) -> list[str]:
    from ..netfilter.expr import ident

    return [f"counter jump {ident(c)}" for c in sorted(set(chains))]


async def _nft_dispatched_chains() -> set[str]:
    from ..netfilter import names, nft

    prefixes = _activation_prefixes()
    found: set[str] = set()
    for rule in await nft.list_chain(names.COND_DISPATCH):
        verdict = rule.verdict
        if verdict.startswith("jump "):
            target = verdict[5:].strip()
            if target.startswith(prefixes):
                found.add(target)
    return found


async def _nft_install_chain(
    chain: str, rules: list[str], *, before: Any = None
) -> None:
    from ..netfilter import names, nft

    async with _nft_dispatch_lock:
        chains = await _nft_dispatched_chains() | {chain}
        s = nft.NftScript()
        if before:
            for line in before.render().splitlines():
                s.raw(line)
        s.add_chain(chain).flush_chain(chain)
        for rule in rules:
            s.add_rule(chain, rule)
        s.add_chain(names.COND_DISPATCH).flush_chain(names.COND_DISPATCH)
        for rule in _dispatch_rules(chains):
            s.add_rule(names.COND_DISPATCH, rule)
        await nft.apply(s)


async def _nft_remove_chain(chain: str) -> None:
    from ..netfilter import names, nft

    async with _nft_dispatch_lock:
        remaining = await _nft_dispatched_chains() - {chain}
        s = nft.NftScript().add_chain(names.COND_DISPATCH)
        s.flush_chain(names.COND_DISPATCH)
        for rule in _dispatch_rules(remaining):
            s.add_rule(names.COND_DISPATCH, rule)
        s.add_chain(chain).flush_chain(chain).delete_chain(chain)
        await nft.apply(s)


def _nft_block_rules(
    chain: str,
    src_cidrs_v4: list[str],
    src_cidrs_v6: list[str],
    ipset_v4: str,
    ipset_v6: str,
) -> list[str]:
    from ..netfilter.expr import cidr, comment, ident

    rules: list[str] = []
    for kw, srcs, set_name, version in (
        ("ip", src_cidrs_v4, ipset_v4, 4),
        ("ip6", src_cidrs_v6, ipset_v6, 6),
    ):
        for src in srcs:
            try:
                net = cidr(src)
                if ipaddress.ip_network(net).version != version:
                    raise ValueError(f"not IPv{version}")
                rules.append(
                    f"{kw} saddr {net} {kw} daddr @{ident(set_name)} counter drop "
                    f"{comment(f'gadnet:cond:{chain}')}"
                )
            except ValueError as e:
                _logger.warning(
                    "L3 enforce: source %r skipped for %s: %s", src, chain, e
                )
    return rules


class EmptySourceCIDRError(RuntimeError):
    pass


async def install_block_chain(
    activation_id: str,
    chain_prefix: str,
    src_cidrs_v4: list[str],
    src_cidrs_v6: list[str],
    ipset_v4: str,
    ipset_v6: str,
) -> str:
    chain = build_chain_name(chain_prefix, activation_id)

    if not src_cidrs_v4 and not src_cidrs_v6:
        raise EmptySourceCIDRError(
            f"L3 enforce: empty source CIDR set for chain {chain}"
        )

    from .dnsmasq_ipset_generator import nft_declare_set

    rules = _nft_block_rules(chain, src_cidrs_v4, src_cidrs_v6, ipset_v4, ipset_v6)
    if not rules:
        raise EmptySourceCIDRError(
            f"L3 enforce: no valid source CIDR for chain {chain}"
        )
    sets = nft.NftScript()
    if src_cidrs_v4:
        nft_declare_set(sets, ipset_v4, False)
    if src_cidrs_v6:
        nft_declare_set(sets, ipset_v6, True)
    await _nft_install_chain(chain, rules, before=sets)
    _logger.info(
        "L3 enforce: nft chain %s installed using sets %s, %s",
        chain,
        ipset_v4,
        ipset_v6,
    )
    return chain


async def install_port_block(
    activation_id: str,
    chain_prefix: str,
    src_ips: str | Iterable[str],
    tcp_ports: list[str],
    udp_ports: list[str],
) -> str | None:
    if not tcp_ports and not udp_ports:
        return None
    sources: list[tuple[str, int]] = []
    for src in [src_ips] if isinstance(src_ips, str) else src_ips:
        try:
            net = ipaddress.ip_network(src)
        except ValueError:
            _logger.warning("port-block: invalid source IP %s — skipped", src)
            continue
        sources.append((src, net.version))
    if not sources:
        return None
    src_text = ",".join(src for src, _version in sources)

    chain = build_chain_name(chain_prefix, activation_id)

    from ..netfilter.expr import addr, cidr, comment, ports

    rules: list[str] = []
    for proto, specs in (("tcp", tcp_ports), ("udp", udp_ports)):
        if not specs:
            continue
        try:
            rules.extend(
                f"{'ip6' if version == 6 else 'ip'} saddr "
                f"{cidr(src) if '/' in src else addr(src)} "
                f"{proto} dport {ports(specs)} "
                f"counter drop {comment(f'gadnet:rd:{chain}')}"
                for src, version in sources
            )
        except ValueError as e:
            _logger.warning("port-block: %s ports %s skipped: %s", proto, specs, e)
    if not rules:
        return None
    await _nft_install_chain(chain, rules)
    _logger.info(
        "port-block: nft chain %s installed for %s (tcp=%s udp=%s)",
        chain,
        src_text,
        ",".join(tcp_ports) or "-",
        ",".join(udp_ports) or "-",
    )
    return chain


async def remove_port_block(chain: str) -> bool:
    try:
        await _nft_remove_chain(chain)
        _logger.info("port-block: chain %s removed", chain)
        return True
    except Exception as e:
        _logger.warning("port-block: chain %s teardown raised: %s", chain, e)
        return False


async def list_installed_chains(prefixes: Iterable[str]) -> set[str]:
    wanted = tuple(prefixes)
    if not wanted:
        return set()
    chains = set(await nft.list_chains())
    return {c for c in chains if c.startswith(wanted)}


async def remove_block_chain(chain: str) -> bool:
    try:
        await _nft_remove_chain(chain)
        _logger.info("L3 enforce: chain %s removed", chain)
        return True
    except Exception as e:
        _logger.warning("L3 enforce: chain %s teardown raised: %s", chain, e)
        return False


async def _conntrack_delete(family_flag: str, src: str, dst: str) -> None:
    cmd = [
        "doas",
        "/usr/sbin/conntrack",
        "-D",
        "-f",
        family_flag,
        "-s",
        src,
        "-d",
        dst,
    ]
    try:
        rc, _stdout, _stderr = await run_command_with_timeout(cmd, timeout=5.0)
        if rc not in (0, 1):
            _logger.debug("conntrack -D %s %s -> %s rc=%d", family_flag, src, dst, rc)
    except FileNotFoundError:
        _logger.warning(
            "conntrack binary missing — install conntrack-tools via apk "
            "(image/build-lib/alpine-packages.sh)"
        )
    except Exception as e:
        _logger.debug("conntrack delete %s -> %s failed: %s", src, dst, e)


async def flush_conntrack(
    src_cidrs_v4: Iterable[str],
    src_cidrs_v6: Iterable[str],
    dst_ips_v4: Iterable[str],
    dst_ips_v6: Iterable[str],
) -> None:
    for src in src_cidrs_v4:
        for dst in dst_ips_v4:
            await _conntrack_delete("ipv4", src, dst)
    for src in src_cidrs_v6:
        for dst in dst_ips_v6:
            await _conntrack_delete("ipv6", src, dst)


_TCP_ESTABLISHED_TIMEOUT_PROC = (
    "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established"
)
_TCP_ESTABLISHED_TIMEOUT_DEFAULT = 7440


def _tcp_established_timeout() -> int:
    try:
        with open(_TCP_ESTABLISHED_TIMEOUT_PROC) as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return _TCP_ESTABLISHED_TIMEOUT_DEFAULT


def recent_flow_in(
    conntrack_output: str,
    dst_ips: set[str],
    window_seconds: int,
    established_timeout: int,
) -> bool:
    for line in conntrack_output.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        proto = fields[0]
        try:
            remaining = int(fields[2])
        except ValueError:
            continue
        dst = next((f[4:] for f in fields if f.startswith("dst=")), None)
        if dst is None or dst not in dst_ips:
            continue
        if proto == "udp":
            return True
        if proto == "tcp" and fields[3] == "ESTABLISHED":
            if established_timeout - remaining <= window_seconds:
                return True
    return False


async def has_recent_flow(
    source_ip: str, dst_ips: Iterable[str], window_seconds: int
) -> bool:
    wanted = {ip.split("/", 1)[0] for ip in dst_ips}
    if not wanted:
        return False
    family = "ipv6" if ":" in source_ip else "ipv4"
    cmd = ["doas", "/usr/sbin/conntrack", "-L", "-f", family, "-s", source_ip]
    try:
        rc, stdout, _stderr = await run_command_with_timeout(cmd, timeout=5.0)
    except Exception as e:  # noqa: BLE001
        _logger.debug("conntrack -L for %s failed: %s", source_ip, e)
        return False
    if rc != 0 or not stdout:
        return False
    return recent_flow_in(stdout, wanted, window_seconds, _tcp_established_timeout())


__all__ = [
    "EmptySourceCIDRError",
    "build_chain_name",
    "flush_conntrack",
    "has_recent_flow",
    "recent_flow_in",
    "install_block_chain",
    "install_port_block",
    "list_installed_chains",
    "remove_block_chain",
    "remove_port_block",
]
