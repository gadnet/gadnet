from __future__ import annotations

import hashlib
import ipaddress
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

MAX_DOMAINS = 256
MAX_CIDRS = 256
MAX_PORTS = 32

DNSMASQ_CONF_DEFAULT = "/etc/dnsmasq.d/ipset-internet-access.conf"


def dnsmasq_conf_path() -> str:
    from ...core.config import _get_system_value

    return str(_get_system_value("INTERNET_ACCESS_DNSMASQ_CONF", DNSMASQ_CONF_DEFAULT))


def normalise_domains(values: Iterable[Any] | None) -> list[str]:
    from ..dns_filter.parsers import normalize_domain_list

    items = [str(v) for v in (values or []) if str(v).strip()]
    accepted, rejected = normalize_domain_list(items)
    if rejected:
        shown = ", ".join(repr(r) for r in rejected[:10])
        raise ValueError(f"Invalid domain(s): {shown}")
    if len(accepted) > MAX_DOMAINS:
        raise ValueError(f"At most {MAX_DOMAINS} domains per profile")
    return accepted


def normalise_cidrs(values: Iterable[Any] | None) -> list[str]:
    out: list[str] = []
    for raw in values or []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise ValueError(f"Invalid address or network: {text!r}") from None
        if net.version != 4:
            raise ValueError(
                f"{text!r}: only IPv4 is supported - zones do not forward IPv6 "
                "to the internet"
            )
        if not net.network_address.is_global or net.prefixlen < 8:
            raise ValueError(
                f"{text!r}: must be a public address or network no wider than /8"
            )
        canonical = str(net) if net.prefixlen < 32 else str(net.network_address)
        if canonical not in out:
            out.append(canonical)
    if len(out) > MAX_CIDRS:
        raise ValueError(f"At most {MAX_CIDRS} networks per profile")
    return out


def normalise_ports(values: Iterable[Any] | None) -> list[int]:
    out: list[int] = []
    for raw in values or []:
        for part in str(raw).split(","):
            part = part.strip()
            if not part:
                continue
            try:
                port = int(part)
            except ValueError:
                raise ValueError(f"Invalid port: {part!r}") from None
            if not 1 <= port <= 65535:
                raise ValueError(f"Port out of range: {port}")
            if port not in out:
                out.append(port)
    if len(out) > MAX_PORTS:
        raise ValueError(f"At most {MAX_PORTS} ports per profile")
    return sorted(out)


def set_names(profile_id: str) -> tuple[str, str]:
    digest = hashlib.sha256(profile_id.encode()).hexdigest()[:8]
    return f"G_IAP_V4_{digest}", f"G_IAP_V6_{digest}"


async def ipv4_set_contains(
    profile_id: str, address: ipaddress.IPv4Address
) -> bool | None:
    from ..netfilter import nft

    name, _ = set_names(profile_id)
    try:
        info = await nft.list_set(name)
    except nft.NftError:
        return None
    if info is None:
        return None
    values = nft.element_values(info)

    try:
        for value in values:
            start, separator, end = value.partition("-")
            if separator:
                if (
                    ipaddress.IPv4Address(start)
                    <= address
                    <= ipaddress.IPv4Address(end)
                ):
                    return True
            elif address in ipaddress.IPv4Network(value, strict=False):
                return True
    except ValueError:
        return None
    return False


def render_dnsmasq_conf(profiles: Iterable[Any]) -> str:
    from ..dns_filter.dnsmasq_ipset_generator import _set_lines_multi

    by_domain: dict[str, list[tuple[str, str]]] = {}
    for profile in profiles:
        pair = set_names(profile.profile_id)
        for domain in profile.domains:
            targets = by_domain.setdefault(domain, [])
            if pair not in targets:
                targets.append(pair)

    by_targets: dict[tuple[tuple[str, str], ...], list[str]] = {}
    for domain, targets in by_domain.items():
        by_targets.setdefault(tuple(sorted(targets)), []).append(domain)

    lines = [
        "# Auto-generated for internet access profiles (api/network/internet_access).",
        "# Do not edit manually.",
        "",
    ]
    for targets, domains in sorted(by_targets.items()):
        lines.extend(_set_lines_multi(sorted(domains), list(targets)))
    return "\n".join(lines) + "\n"


async def sync_dnsmasq(profiles: Iterable[Any]) -> bool:
    from ..dns_filter.unbound_utils import atomic_write

    content = render_dnsmasq_conf(list(profiles))
    path = dnsmasq_conf_path()
    try:
        if os.path.exists(path):
            with open(path) as handle:
                if handle.read() == content:
                    return False
        await atomic_write(Path(path), content)
        _logger.info("Wrote dnsmasq internet access profile config")
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.error(f"Failed to write {path}: {exc}")
        return False


async def warm_seed(profile: Any) -> int:
    if not profile.domains:
        return 0
    from ..dns_filter.dnsmasq_ipset_generator import _warm_seed_sets

    v4, v6 = set_names(profile.profile_id)
    return await _warm_seed_sets(
        list(profile.domains), v4=v4, v6=v6, label=f"internet-access:{profile.name}"
    )


async def reload_dnsmasq() -> None:
    from ..zones.manager import zone_manager

    dhcp_svc = getattr(zone_manager, "_dhcp_svc", None)
    if dhcp_svc is not None:
        await dhcp_svc.restart_dnsmasq()
