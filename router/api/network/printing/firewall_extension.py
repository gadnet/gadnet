from __future__ import annotations

from typing import TYPE_CHECKING

from ...core.config import get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ..netfilter import nft
from ..netfilter.expr import addr as nft_addr
from ..netfilter.expr import (
    addr_family,
    anon_set,
    comment,
    filter_valid_ports,
    ifname,
    port,
    ports,
)
from ..netfilter.expr import mac as nft_mac
from .models import PrintMode

if TYPE_CHECKING:
    from ..zones.models import NetworkZone
    from ..zones.services.firewall_service import FirewallService

_logger = get_module_logger(__name__)

PRINTER_PINHOLE_CHAIN = "PRINTER_PINHOLE"
PRINTER_LISTENER_CHAIN = "PRINTER_LISTEN"


def pinhole_ports_from_config() -> list[str]:
    return [
        p.strip()
        for p in str(get_config().network.PRINTER_PINHOLE_PORTS).split(",")
        if p.strip()
    ]


def _emit_pinhole_rules_v4(
    *,
    mode: PrintMode,
    targets: list,
    consumers: list,
    pinhole_ports: list[str],
) -> list[list[str]]:
    rules: list[list[str]] = []
    if mode == "privacy":
        consumer_macs = [m for c in consumers if (m := getattr(c, "device_mac", None))]
        for d in targets:
            p_mac = getattr(d, "device_mac", None)
            p_ip = getattr(d, "current_ip", None)
            if not p_mac or not p_ip:
                continue
            if ":" in p_ip:
                continue
            for c_mac in consumer_macs:
                for port in pinhole_ports:
                    rules.append(
                        [
                            "-p",
                            "tcp",
                            "--dport",
                            port,
                            "-d",
                            p_ip,
                            "-m",
                            "mac",
                            "--mac-source",
                            c_mac,
                            "-j",
                            "ACCEPT",
                        ]
                    )
            rules.append(
                [
                    "-s",
                    p_ip,
                    "-m",
                    "mac",
                    "--mac-source",
                    p_mac,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "ACCEPT",
                ]
            )

    rules.append(["-j", "RETURN"])
    return rules


def _valid_macs(devices: list, *, what: str) -> list[str]:
    out: list[str] = []
    for d in devices:
        raw = getattr(d, "device_mac", None)
        if not raw:
            continue
        try:
            m = nft_mac(raw)
        except ValueError:
            _logger.warning(f"{what}: skipped malformed MAC {str(raw)[:32]!r}")
            continue
        if m not in out:
            out.append(m)
    return out


def _emit_pinhole_nft(
    *,
    mode: PrintMode,
    targets: list,
    consumers: list,
    pinhole_ports: list[str],
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    if mode != "privacy":
        return out
    consumer_macs = _valid_macs(consumers, what="printer pinhole consumer")
    good_ports = filter_valid_ports(
        pinhole_ports, logger=_logger, context="printer pinhole"
    )
    tag = comment("gadnet:printer_pinhole")
    for d in targets:
        raw_mac = getattr(d, "device_mac", None)
        raw_ip = getattr(d, "current_ip", None)
        if not raw_mac or not raw_ip:
            continue
        try:
            p_mac = nft_mac(raw_mac)
            p_ip = nft_addr(raw_ip)
        except ValueError:
            _logger.warning(
                f"printer pinhole: skipped target with malformed MAC/IP "
                f"{str(raw_mac)[:32]!r}/{str(raw_ip)[:48]!r}"
            )
            continue
        fam = addr_family(p_ip)
        rules = out["ipv6" if fam == "ip6" else "ipv4"]
        if consumer_macs and good_ports:
            rules.append(
                f"{fam} daddr {p_ip} tcp dport {ports(good_ports)} "
                f"ether saddr {anon_set(consumer_macs)} counter accept {tag}"
            )
        rules.append(
            f"{fam} saddr {p_ip} ether saddr {p_mac} ct state established,related "
            f"counter accept {tag}"
        )
    return out


def _emit_listener_nft(
    *, mode: PrintMode, ipp_port: int, bridges: list[str]
) -> list[str]:
    if mode != "audit":
        return []
    names_ok: list[str] = []
    for b in bridges:
        try:
            names_ok.append(ifname(b))
        except ValueError:
            _logger.warning(
                f"printer listener: skipped malformed bridge {str(b)[:32]!r}"
            )
    if not names_ok:
        return []
    return [
        f"iifname {anon_set(names_ok)} tcp dport {port(ipp_port)} "
        f"ct state new,established counter accept {comment('gadnet:printer_listen')}"
    ]


async def _apply_printer_nft(
    *,
    mode: PrintMode,
    targets: list,
    consumers: list,
    pinhole_ports: list[str],
    ipp_port: int,
    trusted_bridges: list[str],
) -> dict[str, int]:
    pinhole = _emit_pinhole_nft(
        mode=mode, targets=targets, consumers=consumers, pinhole_ports=pinhole_ports
    )
    listener = _emit_listener_nft(mode=mode, ipp_port=ipp_port, bridges=trusted_bridges)
    script = nft.NftScript()
    for chain, rules in (
        (PRINTER_PINHOLE_CHAIN, [*pinhole["ipv4"], *pinhole["ipv6"]]),
        (PRINTER_LISTENER_CHAIN, listener),
    ):
        script.add_chain(chain).flush_chain(chain)
        for rule in rules:
            script.add_rule(chain, rule)
    await nft.apply(script)
    return {
        "ipv4": len(pinhole["ipv4"]) + len(listener),
        "ipv6": len(pinhole["ipv6"]) + len(listener),
    }


async def apply_printer_firewall_rules(
    *,
    firewall_service: FirewallService,
    mode: PrintMode,
    targets: list,
    consumers: list,
    zones: dict[str, NetworkZone],
) -> tuple[bool, str]:
    config = get_config()
    pinhole_ports = pinhole_ports_from_config()
    ipp_port = int(config.network.IPP_LISTEN_PORT)

    trusted_bridges: list[str] = []
    for zone in zones.values():
        ztype = getattr(getattr(zone, "zone_type", None), "value", None)
        if ztype in ("trusted", "admin"):
            bridge = getattr(zone, "bridge_name", None)
            if bridge and bridge not in trusted_bridges:
                trusted_bridges.append(bridge)
    if not trusted_bridges:
        trusted_bridges = [str(config.network.ROUTER_INTERFACE)]

    rule_counts = {"ipv4": 0, "ipv6": 0}
    try:
        rule_counts = await _apply_printer_nft(
            mode=mode,
            targets=targets,
            consumers=consumers,
            pinhole_ports=pinhole_ports,
            ipp_port=ipp_port,
            trusted_bridges=trusted_bridges,
        )
    except Exception as exc:  # noqa: BLE001
        return (False, f"printer firewall apply failed: {exc!r}")

    if mode == "disabled":
        await audit_logger.log_event(
            "printing:firewall_pinhole_removed",
            details={"mode": mode, "ipp_port": ipp_port},
            severity="INFO",
        )
    else:
        await audit_logger.log_event(
            "printing:firewall_pinhole_applied",
            details={
                "mode": mode,
                "v4_rules": rule_counts["ipv4"],
                "v6_rules": rule_counts["ipv6"],
                "pinhole_ports": pinhole_ports,
                "ipp_port": ipp_port,
                "trusted_bridges": trusted_bridges,
                "consumers": len(consumers),
                "targets": len(targets),
            },
            severity="INFO",
        )

    return (
        True,
        (
            f"mode={mode} targets={len(targets)} consumers={len(consumers)} "
            f"pinhole_ports={pinhole_ports} listener_port={ipp_port} "
            f"bridges={trusted_bridges}"
        ),
    )


__all__ = [
    "PRINTER_LISTENER_CHAIN",
    "PRINTER_PINHOLE_CHAIN",
    "apply_printer_firewall_rules",
]
