import ipaddress
import os
from pathlib import Path

from ...infrastructure.logging.logger_factory import get_module_logger
from ..browser.onboarding import (
    WINDOWS_PROBE_SET_V4,
    WINDOWS_PROBE_SET_V6,
    onboarding_probe_hosts,
)
from ..netfilter import names as nft_names
from ..netfilter import nft
from ..netfilter.backend import degraded_reasons
from ..netfilter.expr import addr as nft_addr
from ..netfilter.expr import cidr as nft_cidr
from ..netfilter.expr import ident as nft_ident
from .models import ConditionalRule, ConditionalRuleMode
from .unbound_utils import atomic_write

_logger = get_module_logger(__name__)

DNSMASQ_IPSET_CONF = "/etc/dnsmasq.d/ipset-conditional.conf"

DNSMASQ_IPSET_PUSH_CONF = "/etc/dnsmasq.d/ipset-push.conf"
PUSH_IPSET_V4 = "G_PUSH_V4"
PUSH_IPSET_V6 = "G_PUSH_V6"

DNSMASQ_IPSET_BROWSER_OS_CONF = "/etc/dnsmasq.d/ipset-browser-os.conf"
OS_ALLOW_IPSET_V4 = "G_OSALLOW_V4"
OS_ALLOW_IPSET_V6 = "G_OSALLOW_V6"


TRIGGER_IPSET_V4 = "G_TRIG_V4"
TRIGGER_IPSET_V6 = "G_TRIG_V6"

_IPSET_LINE_MAX_CHARS = 900


def _ipset_lines(domains: list[str], targets: str) -> list[str]:
    if "dnsmasq_no_nftset" in degraded_reasons():
        return []
    lines: list[str] = []
    batch: list[str] = []
    for domain in domains:
        candidate = f"nftset=/{'/'.join([*batch, domain])}/{targets}"
        if batch and len(candidate) > _IPSET_LINE_MAX_CHARS:
            lines.append(f"nftset=/{'/'.join(batch)}/{targets}")
            batch = []
        batch.append(domain)
    if batch:
        lines.append(f"nftset=/{'/'.join(batch)}/{targets}")
    return lines


def _set_lines(domains: list[str], v4: str, v6: str) -> list[str]:
    base = f"{nft_names.FAMILY}#{nft_names.TABLE}"
    targets = f"4#{base}#{nft_ident(v4)},6#{base}#{nft_ident(v6)}"
    return _ipset_lines(domains, targets)


def _set_lines_multi(domains: list[str], pairs: list[tuple[str, str]]) -> list[str]:
    if not pairs:
        return []
    base = f"{nft_names.FAMILY}#{nft_names.TABLE}"
    targets = ",".join(
        f"4#{base}#{nft_ident(v4)},6#{base}#{nft_ident(v6)}" for v4, v6 in pairs
    )
    return _ipset_lines(domains, targets)


def _build_ipset_name(rule_id: str, is_v6: bool = False) -> str:
    suffix = rule_id.replace("-", "")[:8]
    fam = "V6" if is_v6 else "V4"
    return f"G_COND_{fam}_{suffix}"


def nft_set_spec(ipset_name: str, is_v6: bool = False) -> tuple[str, tuple[str, ...]]:
    static = nft_names.STATIC_SETS.get(ipset_name)
    if static is not None:
        return static[0], tuple(static[1])
    return ("ipv6_addr" if is_v6 else "ipv4_addr"), ("interval",)


def nft_declare_set(script: nft.NftScript, ipset_name: str, is_v6: bool) -> None:
    type_, flags = nft_set_spec(ipset_name, is_v6)
    script.add_set(nft_ident(ipset_name), type_, flags=flags)


def _nft_element(value: str) -> str:
    v = str(value).strip()
    return nft_cidr(v) if "/" in v else nft_addr(v)


_NFT_EXPAND_MAX = 256


def _expand_interval(text: str) -> list[str]:
    try:
        if "-" in text and "/" not in text:
            lo_s, hi_s = text.split("-", 1)
            lo, hi = ipaddress.ip_address(lo_s), ipaddress.ip_address(hi_s)
            span = int(hi) - int(lo)
            if lo.version == hi.version and 0 <= span < _NFT_EXPAND_MAX:
                return [
                    str(ipaddress.ip_address(i)) for i in range(int(lo), int(hi) + 1)
                ]
            return [text]
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            if net.num_addresses == 1:
                return [str(net.network_address)]
            if net.num_addresses <= _NFT_EXPAND_MAX:
                return [str(a) for a in net]
            return [str(net)]
    except ValueError:
        pass
    return [text]


async def ensure_ipset_exists(ipset_name: str, is_v6: bool = False) -> None:
    try:
        script = nft.NftScript()
        nft_declare_set(script, ipset_name, is_v6)
        await nft.apply(script)
    except Exception as e:  # noqa: BLE001
        _logger.error(f"Failed to declare nft set {ipset_name}: {e}")


async def get_ipset_members(ipset_name: str) -> list[str]:
    try:
        info = await nft.list_set(nft_ident(ipset_name))
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"Failed to list nft set {ipset_name}: {e}")
        return []
    out: list[str] = []
    for value in nft.element_values(info):
        for item in _expand_interval(value):
            if item not in out:
                out.append(item)
    return out


_WARM_SEED_RESOLVE_TIMEOUT = 3.0


async def add_ipset_member(ipset_name: str, ip: str) -> bool:
    try:
        element = _nft_element(ip)
        script = nft.NftScript()
        nft_declare_set(script, ipset_name, ":" in element)
        script.add_elements(nft_ident(ipset_name), [element])
        await nft.apply(script)
        return True
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"nft add {ip} -> {ipset_name} failed: {e}")
        return False


async def sync_dnsmasq_ipsets(rules: list[ConditionalRule]) -> bool:
    lines = [
        "# Auto-generated by ConditionalBlockManager (F-DNS-COND-L3-IPSET)",
        "# Do not edit manually.",
        "",
    ]

    trigger_domains: set[str] = set()
    for rule in rules:
        if not rule.enabled or not rule.blocked_domains:
            continue

        ipset_v4 = _build_ipset_name(rule.rule_id, is_v6=False)
        ipset_v6 = _build_ipset_name(rule.rule_id, is_v6=True)

        await ensure_ipset_exists(ipset_v4, is_v6=False)
        await ensure_ipset_exists(ipset_v6, is_v6=True)

        lines.extend(_set_lines(list(rule.blocked_domains), ipset_v4, ipset_v6))
        if rule.mode == ConditionalRuleMode.TRIGGERED:
            trigger_domains.update(d.lower().strip(".") for d in rule.trigger_domains)

    blocked = {
        d.lower().strip(".") for r in rules if r.enabled for d in r.blocked_domains
    }
    trigger_list = sorted(d for d in trigger_domains if d and d not in blocked)
    if trigger_list:
        await ensure_ipset_exists(TRIGGER_IPSET_V4, is_v6=False)
        await ensure_ipset_exists(TRIGGER_IPSET_V6, is_v6=True)
        lines.append("")
        lines.append(
            "# Trigger domains: read back to renew a block while the session lasts."
        )
        lines.extend(_set_lines(trigger_list, TRIGGER_IPSET_V4, TRIGGER_IPSET_V6))

    new_content = "\n".join(lines) + "\n"

    try:
        if os.path.exists(DNSMASQ_IPSET_CONF):
            with open(DNSMASQ_IPSET_CONF) as f:
                old_content = f.read()
            if old_content == new_content:
                return False

        await atomic_write(Path(DNSMASQ_IPSET_CONF), new_content)
        _logger.info("Wrote new dnsmasq ipset conditional config.")
        return True
    except Exception as e:
        _logger.error(f"Failed to write {DNSMASQ_IPSET_CONF}: {e}")
        return False


async def sync_push_service_ipsets(domains: list[str]) -> bool:
    lines = [
        "# Auto-generated for the Web Push egress allowlist (WEBPUSH-EGRESS-01).",
        "# Do not edit manually.",
        "",
    ]

    if domains:
        await ensure_ipset_exists(PUSH_IPSET_V4, is_v6=False)
        await ensure_ipset_exists(PUSH_IPSET_V6, is_v6=True)
        lines.extend(_set_lines(list(domains), PUSH_IPSET_V4, PUSH_IPSET_V6))

    new_content = "\n".join(lines) + "\n"

    try:
        if os.path.exists(DNSMASQ_IPSET_PUSH_CONF):
            with open(DNSMASQ_IPSET_PUSH_CONF) as f:
                old_content = f.read()
            if old_content == new_content:
                return False

        await atomic_write(Path(DNSMASQ_IPSET_PUSH_CONF), new_content)
        _logger.info("Wrote new dnsmasq push-service ipset config.")
        return True
    except Exception as e:
        _logger.error(f"Failed to write {DNSMASQ_IPSET_PUSH_CONF}: {e}")
        return False


async def sync_os_allowlist_ipsets(domains: list[str]) -> bool:
    lines = [
        "# Auto-generated for the 'GADNET Browser only' OS allowlist (plan 6.B3).",
        "# Do not edit manually.",
        "",
    ]
    if domains:
        probe_hosts = onboarding_probe_hosts(domains)
        await ensure_ipset_exists(OS_ALLOW_IPSET_V4, is_v6=False)
        await ensure_ipset_exists(OS_ALLOW_IPSET_V6, is_v6=True)
        lines.extend(
            _set_lines(
                [domain for domain in domains if domain not in probe_hosts],
                OS_ALLOW_IPSET_V4,
                OS_ALLOW_IPSET_V6,
            )
        )
        if probe_hosts:
            await ensure_ipset_exists(WINDOWS_PROBE_SET_V4, is_v6=False)
            await ensure_ipset_exists(WINDOWS_PROBE_SET_V6, is_v6=True)
            lines.extend(
                _set_lines_multi(
                    probe_hosts,
                    [
                        (OS_ALLOW_IPSET_V4, OS_ALLOW_IPSET_V6),
                        (WINDOWS_PROBE_SET_V4, WINDOWS_PROBE_SET_V6),
                    ],
                )
            )
    new_content = "\n".join(lines) + "\n"
    try:
        if os.path.exists(DNSMASQ_IPSET_BROWSER_OS_CONF):
            with open(DNSMASQ_IPSET_BROWSER_OS_CONF) as f:
                if f.read() == new_content:
                    return False
        await atomic_write(Path(DNSMASQ_IPSET_BROWSER_OS_CONF), new_content)
        _logger.info("Wrote new dnsmasq browser-only OS allowlist ipset config.")
        return True
    except Exception as e:
        _logger.error(f"Failed to write {DNSMASQ_IPSET_BROWSER_OS_CONF}: {e}")
        return False


async def warm_seed_os_allowlist_ipsets(domains: list[str], cidrs: list[str]) -> int:
    added = 0
    if domains:
        added += await _warm_seed_sets(
            domains, v4=OS_ALLOW_IPSET_V4, v6=OS_ALLOW_IPSET_V6, label="os-allow"
        )
    probe_hosts = onboarding_probe_hosts(domains)
    if probe_hosts:
        added += await _warm_seed_sets(
            probe_hosts,
            v4=WINDOWS_PROBE_SET_V4,
            v6=WINDOWS_PROBE_SET_V6,
            label="onboarding-probe",
        )
    if cidrs:
        by_set: dict[str, list[str]] = {OS_ALLOW_IPSET_V4: [], OS_ALLOW_IPSET_V6: []}
        for cidr in cidrs:
            target = OS_ALLOW_IPSET_V6 if ":" in cidr else OS_ALLOW_IPSET_V4
            by_set[target].append(cidr)
        added += await _nft_add_members(by_set, label="os-allow cidr")
    return added


async def warm_seed_push_ipsets(domains: list[str]) -> int:
    return await _warm_seed_sets(
        domains, v4=PUSH_IPSET_V4, v6=PUSH_IPSET_V6, label="push"
    )


async def _warm_seed_sets(domains: list[str], *, v4: str, v6: str, label: str) -> int:
    if not domains:
        return 0

    import asyncio
    import socket

    await ensure_ipset_exists(v4, is_v6=False)
    await ensure_ipset_exists(v6, is_v6=True)

    loop = asyncio.get_event_loop()

    async def _resolve(domain: str) -> list[str]:
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(
                    domain, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
                ),
                timeout=_WARM_SEED_RESOLVE_TIMEOUT,
            )
        except TimeoutError:
            _logger.debug(
                f"{label} warm-seed: resolve {domain} timed out after "
                f"{_WARM_SEED_RESOLVE_TIMEOUT}s"
            )
            return []
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"{label} warm-seed: resolve {domain} failed: {exc}")
            return []
        return [info[4][0] for info in infos if info[4][0]]

    resolved = await asyncio.gather(*(_resolve(d) for d in domains))

    seen: set[str] = set()
    targets: list[tuple[str, str]] = []
    for ips in resolved:
        for ip in ips:
            if ip in seen:
                continue
            seen.add(ip)
            targets.append((v6 if ":" in ip else v4, ip))

    by_set: dict[str, list[str]] = {v4: [], v6: []}
    for target, ip in targets:
        by_set[target].append(ip)
    seeded_nft = await _nft_add_members(by_set, label=label)
    if seeded_nft:
        _logger.info(f"{label} warm-seed: added {seeded_nft} IP(s) to {v4}/{v6}")
    return seeded_nft


async def _nft_add_members(by_set: dict[str, list[str]], *, label: str) -> int:
    script = nft.NftScript()
    count = 0
    for name, values in by_set.items():
        elements: list[str] = []
        for value in values:
            try:
                elements.append(_nft_element(value))
            except ValueError:
                _logger.warning(
                    f"{label}: skipped malformed address {str(value)[:64]!r}"
                )
        if not elements:
            continue
        nft_declare_set(script, name, ":" in elements[0])
        script.add_elements(nft_ident(name), elements)
        count += len(dict.fromkeys(elements))
    if not count:
        return 0
    try:
        await nft.apply(script)
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"{label}: nft add elements failed: {e}")
        return 0
    return count
