from __future__ import annotations

import ipaddress

from api.network.ipv6_policy import zone_macs, zone_prefixes
from api.network.netfilter import expr as E
from api.network.netfilter import names, nft


def rules(
    zones, bindings: dict[str, str], *, ready: bool, dns_ports=(53, 5335, 853, 443)
) -> tuple[list[str], list[list[str]]]:
    n: list[str] = []
    ipt: list[list[str]] = []
    for bridge in sorted({z.bridge_name for z in zones}):
        members = [z for z in zones if z.bridge_name == bridge]
        prefixes = sorted({p for z in members for p in zone_prefixes(z)})
        allowed_destinations = ["fe80::/10", "ff00::/8", *prefixes]
        n.append(
            f"meta nfproto ipv6 oifname {E.ifname(bridge)} ip6 daddr != {E.anon_set(allowed_destinations)} counter drop"
        )
        shared = any(getattr(z, "ipv6_shared", False) for z in members)
        base = f"meta nfproto ipv6 iifname {E.ifname(bridge)}"
        args = ["-i", bridge]
        for kind in (133, 135, 136):
            n.append(f"{base} ip6 hoplimit 255 icmpv6 type {kind} counter return")
            ipt.append(
                args
                + [
                    "-p",
                    "ipv6-icmp",
                    "--icmpv6-type",
                    str(kind),
                    "-m",
                    "hl",
                    "--hl-eq",
                    "255",
                    "-j",
                    "RETURN",
                ]
            )
        if ready:
            if shared:
                macs = sorted({m for z in members for m in zone_macs(z)})
                for address, mac in sorted(bindings.items()):
                    if mac not in macs:
                        continue
                    n.append(
                        f"{base} ip6 saddr {E.ipv6(address)} ether saddr {E.mac(mac)} counter return"
                    )
                    n.append(f"{base} ip6 saddr {E.ipv6(address)} counter drop")
                    ipt.extend(
                        [
                            args
                            + [
                                "-s",
                                address,
                                "-m",
                                "mac",
                                "--mac-source",
                                mac,
                                "-j",
                                "RETURN",
                            ],
                            args + ["-s", address, "-j", "DROP"],
                        ]
                    )
            else:
                known = sorted(
                    {
                        address
                        for zone in members
                        for address in getattr(zone, "ipv6_hosts", [])
                        if ipaddress.IPv6Address(address).is_link_local
                    }
                )
                for address in known:
                    n.append(f"{base} ip6 saddr {E.ipv6(address)} counter return")
                    ipt.append(args + ["-s", address, "-j", "RETURN"])
                for proto in ("udp", "tcp"):
                    n.append(
                        f"{base} ip6 saddr fe80::/10 {proto} dport {E.anon_set([str(E.port(p)) for p in dns_ports])} counter drop"
                    )
                    ipt.append(
                        args
                        + [
                            "-s",
                            "fe80::/10",
                            "-p",
                            proto,
                            "-m",
                            "multiport",
                            "--dports",
                            ",".join(str(E.port(p)) for p in dns_ports),
                            "-j",
                            "DROP",
                        ]
                    )
                for prefix in ["fe80::/10", *prefixes]:
                    n.append(f"{base} ip6 saddr {E.cidr(prefix)} counter return")
                    ipt.append(args + ["-s", prefix, "-j", "RETURN"])
        n.append(f"{base} counter reject with icmpv6 type policy-fail")
        ipt.append(args + ["-j", "REJECT", "--reject-with", "icmp6-policy-fail"])
    return n, ipt


async def apply(zones, bindings: dict[str, str], *, ready: bool = True) -> None:
    from api.core.config import get_config

    config = get_config().dns
    dns_port = (
        int(config.UNBOUND_FRONT_PORT) if config.DNS_POLICY_FRONT_ENABLED else None
    )
    dns_ports = {
        53,
        853,
        443,
        int(getattr(config, "DOQ_SERVER_PORT", 853)),
        int(getattr(config, "DOH_SERVER_PORT", 443)),
    }
    if dns_port:
        dns_ports.add(dns_port)
    n, ipt = rules(zones, bindings, ready=ready, dns_ports=tuple(sorted(dns_ports)))
    dns_nft = []
    dns_ipt = []
    if ready and dns_port:
        for bridge in sorted({z.bridge_name for z in zones}):
            for proto in ("udp", "tcp"):
                dns_nft.append(
                    f"meta nfproto ipv6 iifname {E.ifname(bridge)} {proto} dport 53 counter redirect to :{E.port(dns_port)}"
                )
                dns_ipt.append(
                    [
                        "-i",
                        bridge,
                        "-p",
                        proto,
                        "--dport",
                        "53",
                        "-j",
                        "REDIRECT",
                        "--to-ports",
                        str(dns_port),
                    ]
                )
    script = nft.NftScript().add_chain(names.IPV6_CE).flush_chain(names.IPV6_CE)
    for rule in n:
        script.add_rule(names.IPV6_CE, rule)
    script.add_chain(names.IPV6_CE_DNS).flush_chain(names.IPV6_CE_DNS)
    for rule in dns_nft:
        script.add_rule(names.IPV6_CE_DNS, rule)
    await nft.apply(script)
