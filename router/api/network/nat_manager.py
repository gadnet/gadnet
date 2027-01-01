#!/usr/bin/env python3

import ipaddress
import json
import subprocess
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from ..core.config import _get_system_value
from ..core.database import db
from ..core.exceptions import NetworkError
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system.command_executor import CommandExecutor
from .netfilter import expr as nft_expr
from .netfilter import names, nft

_audit_silent_logger = get_module_logger(__name__)


class NATType(Enum):

    SNAT = "SNAT"
    DNAT = "DNAT"
    MASQUERADE = "MASQUERADE"
    REDIRECT = "REDIRECT"
    NETMAP = "NETMAP"


@dataclass
class NATRule:

    name: str
    nat_type: NATType
    source_zone: str | None = None
    source_address: str | None = None
    destination_zone: str | None = None
    destination_address: str | None = None
    destination_port: int | None = None
    translated_address: str | None = None
    translated_port: int | None = None
    out_interface: str | None = None
    in_interface: str | None = None
    protocol: str | None = None
    enabled: bool = True
    logging_enabled: bool = False
    description: str = ""
    created_at: str = ""
    hit_count: int = 0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["nat_type"] = self.nat_type.value
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "NATRule":
        data = data.copy()
        if "nat_type" in data:
            data["nat_type"] = NATType(data["nat_type"])
        return cls(**data)


class NATManager:

    def __init__(self):
        self.rules: dict[str, NATRule] = {}
        self._initialized = False
        self._rules_loaded = False

    async def initialize(self) -> None:
        try:
            get_module_logger(__name__).info("Initializing NAT manager...")

            await self.load_rules()

            await self.setup_nat_chains()

            await self.apply_all_rules()

            await self.enable_connection_tracking()

            self._initialized = True
            get_module_logger(__name__).info("NAT manager initialized successfully")

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to initialize NAT manager: {e}")
            raise NetworkError(f"NAT manager initialization failed: {e}")

    async def setup_nat_chains(self) -> None:
        get_module_logger(__name__).info(
            "NAT chains are rendered by apply_all_rules (nftables)"
        )

    async def enable_connection_tracking(self) -> None:
        try:
            await self._execute_command(["modprobe", "nf_conntrack"], check=False)
            await self._execute_command(["modprobe", "nf_conntrack_ipv4"], check=False)
            await self._execute_command(["modprobe", "nf_nat"], check=False)

            params = {
                "net.netfilter.nf_conntrack_max": str(
                    _get_system_value("CONNTRACK_MAX", 131072, value_type=int)
                ),
                "net.netfilter.nf_conntrack_tcp_timeout_established": str(
                    _get_system_value("CONNTRACK_TCP_TIMEOUT", 7440, value_type=int)
                ),
                "net.netfilter.nf_conntrack_tcp_loose": "0",
                "net.netfilter.nf_conntrack_udp_timeout": str(
                    _get_system_value("CONNTRACK_UDP_TIMEOUT", 120, value_type=int)
                ),
                "net.netfilter.nf_conntrack_udp_timeout_stream": str(
                    _get_system_value(
                        "CONNTRACK_UDP_STREAM_TIMEOUT", 300, value_type=int
                    )
                ),
                "net.netfilter.nf_conntrack_icmp_timeout": str(
                    _get_system_value("CONNTRACK_ICMP_TIMEOUT", 60, value_type=int)
                ),
            }

            for param, value in params.items():
                await self._set_sysctl(param, value)

            get_module_logger(__name__).info("Connection tracking enabled")

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Some connection tracking settings failed: {e}"
            )

    async def add_masquerade_rule(
        self,
        name: str,
        out_interface: str,
        source_zone: str | None = None,
        source_address: str | None = None,
        description: str = "",
    ) -> NATRule:
        try:
            rule = NATRule(
                name=name,
                nat_type=NATType.MASQUERADE,
                source_zone=source_zone,
                source_address=source_address,
                out_interface=out_interface,
                enabled=True,
                description=description or f"Masquerade for {out_interface}",
                created_at=datetime.now(UTC).isoformat(),
            )

            if not self._rules_loaded:
                await self.load_rules()
            previous = self.rules.get(name)
            self.rules[name] = rule
            try:
                await self._nft_render()
            except Exception:
                if previous is None:
                    self.rules.pop(name, None)
                else:
                    self.rules[name] = previous
                raise

            self.rules[name] = rule
            await db.set(f"nat_rules:{name}", json.dumps(rule.to_dict()))

            get_module_logger(__name__).info(f"Added MASQUERADE rule: {name}")
            return rule

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to add MASQUERADE rule: {e}")
            raise NetworkError(f"Could not add MASQUERADE rule: {e}")

    async def remove_rule(self, name: str) -> bool:
        try:
            if not self._rules_loaded:
                await self.load_rules()
            rule = self.rules.get(name)
            if not rule:
                get_module_logger(__name__).warning(f"NAT rule not found: {name}")
                return False

            del self.rules[name]
            try:
                await self._nft_render()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Could not re-render NAT chains: {e}"
                )
            await db.delete(f"nat_rules:{name}")

            get_module_logger(__name__).info(f"Removed NAT rule: {name}")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to remove NAT rule: {e}")
            raise NetworkError(f"Could not remove NAT rule: {e}")

    def _get_internal_subnet_for_ip(self, ip_str: str) -> str:
        from ..core.config import get_config
        from .dynamic_hairpin import lan_scopes
        from .zones import zone_manager

        addr = ipaddress.ip_address(ip_str)
        scopes = lan_scopes(zone_manager)
        config = get_config().network
        for field in (
            "ROUTER_SUBNET",
            "ADMIN_SUBNET",
            "ISOLATION_SUBNET",
            "TRUSTED_SUBNET",
            "GUEST_SUBNET",
            "IOT_SUBNET",
        ):
            value = getattr(config, field, None)
            if value:
                scopes.append(value)
        matches = [
            net
            for value in scopes
            if addr in (net := ipaddress.ip_network(value, strict=False))
        ]
        if matches:
            return str(max(matches, key=lambda net: net.prefixlen))
        return str(ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}"))

    async def load_rules(self) -> None:
        try:
            rule_keys = await db.keys("nat_rules:*")
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to list NAT rule keys: {e}")
            return

        for key in rule_keys:
            try:
                rule_data = await db.get(key)
                if not rule_data:
                    continue
                if not isinstance(rule_data, dict):
                    rule_data = json.loads(rule_data)
                rule = NATRule.from_dict(rule_data)
                self.rules[rule.name] = rule
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Failed to load NAT rule {key!r}: {e}"
                )

        self._rules_loaded = True
        get_module_logger(__name__).info(
            f"Loaded {len(self.rules)} NAT rules from database"
        )

    async def apply_all_rules(self) -> None:
        try:
            await self._nft_render()
            get_module_logger(__name__).info(
                f"Applied {len(self.rules)} NAT rules (nftables)"
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to apply NAT rules: {e}")

    _NFT_DNAT = "GADNET_DNAT"
    _NFT_SNAT = "GADNET_SNAT"
    _NFT_MASQ = "GADNET_MASQUERADE"

    @staticmethod
    def _nft_family(address: str) -> str:
        return nft_expr.addr_family(address)

    @classmethod
    def _nft_port_match(cls, protocol: str | None, port: int | None) -> str:
        if not port:
            return ""
        proto = str(protocol or "").lower()
        if proto not in ("tcp", "udp", "sctp"):
            raise ValueError(f"port match needs tcp/udp/sctp, got {protocol!r}")
        return f"meta l4proto {proto} th dport {nft_expr.port(port)} "

    @classmethod
    def _nft_rule_text(cls, rule: NATRule) -> tuple[str, str] | None:
        tag = nft_expr.comment(f"gadnet:{rule.name}")
        if rule.nat_type == NATType.MASQUERADE:
            parts = []
            if rule.source_address:
                fam = cls._nft_family(rule.source_address)
                parts.append(f"{fam} saddr {nft_expr.cidr(rule.source_address)}")
            if rule.out_interface:
                parts.append(f"oifname {nft_expr.ifname(rule.out_interface)}")
            return cls._NFT_MASQ, " ".join([*parts, "counter masquerade", tag])
        if rule.nat_type == NATType.DNAT:
            if not rule.translated_address:
                raise ValueError("DNAT without translated_address")
            fam = cls._nft_family(rule.translated_address)
            target = nft_expr.addr(rule.translated_address)
            if rule.translated_port:
                port = nft_expr.port(rule.translated_port)
                target = f"[{target}]:{port}" if fam == "ip6" else f"{target}:{port}"
            parts = []
            if rule.source_address:
                parts.append(
                    f"{cls._nft_family(rule.source_address)} saddr {nft_expr.cidr(rule.source_address)}"
                )
            if rule.destination_address:
                dfam = cls._nft_family(rule.destination_address)
                parts.append(f"{dfam} daddr {nft_expr.cidr(rule.destination_address)}")
            if rule.destination_port and rule.protocol:
                parts.append(
                    cls._nft_port_match(rule.protocol, rule.destination_port).strip()
                )
            elif rule.translated_port:
                proto = str(rule.protocol or "").lower()
                if proto not in ("tcp", "udp", "sctp"):
                    raise ValueError("DNAT to a port needs protocol tcp/udp/sctp")
                parts.append(f"meta l4proto {proto}")
            if rule.in_interface:
                parts.append(f"iifname {nft_expr.ifname(rule.in_interface)}")
            return cls._NFT_DNAT, " ".join(
                [*parts, f"counter dnat {fam} to {target}", tag]
            )
        if rule.nat_type == NATType.SNAT:
            if not rule.translated_address:
                raise ValueError("SNAT without translated_address")
            fam = cls._nft_family(rule.translated_address)
            parts = []
            if rule.source_address:
                sfam = cls._nft_family(rule.source_address)
                parts.append(f"{sfam} saddr {nft_expr.cidr(rule.source_address)}")
            if rule.out_interface:
                parts.append(f"oifname {nft_expr.ifname(rule.out_interface)}")
            target = nft_expr.addr(rule.translated_address)
            return cls._NFT_SNAT, " ".join(
                [*parts, f"counter snat {fam} to {target}", tag]
            )
        return None

    def _nft_hairpin_text(self, rule: NATRule) -> str | None:
        if not (
            rule.translated_address
            and rule.destination_port
            and rule.destination_address
        ):
            return None
        subnet = self._get_internal_subnet_for_ip(rule.translated_address)
        fam = self._nft_family(rule.translated_address)
        external = str(ipaddress.IPv4Address(rule.destination_address))
        body = (
            f"{fam} saddr {nft_expr.cidr(subnet)} "
            f"{fam} daddr {nft_expr.addr(rule.translated_address)} "
            f"ct status dnat ct original ip daddr {nft_expr.addr(external)} "
        )
        body += self._nft_port_match(
            rule.protocol, rule.translated_port or rule.destination_port
        )
        body += f"ct original proto-dst {nft_expr.port(rule.destination_port)} "
        return (
            body
            + f"counter snat ip to {nft_expr.addr(external)} "
            + nft_expr.comment(f"gadnet:hairpin_{rule.name}")
        )

    def _nft_chains(self) -> dict[str, list[str]]:
        sub: dict[str, list[str]] = {
            self._NFT_DNAT: [],
            self._NFT_SNAT: [],
            self._NFT_MASQ: [],
        }
        hairpins: list[str] = []
        for rule in self.rules.values():
            if not rule.enabled:
                continue
            try:
                rendered = self._nft_rule_text(rule)
                if rendered:
                    sub[rendered[0]].append(rendered[1])
                if rule.nat_type == NATType.DNAT:
                    hairpin = self._nft_hairpin_text(rule)
                    if hairpin and rule.translated_address:
                        hairpins.append(hairpin)
                        reflected = NATRule.from_dict(rule.to_dict())
                        reflected.name = f"hairpin_dnat_{rule.name}"
                        reflected.in_interface = None
                        reflected.source_address = (
                            rule.source_address
                            or self._get_internal_subnet_for_ip(rule.translated_address)
                        )
                        reflected_rule = self._nft_rule_text(reflected)
                        if reflected_rule:
                            sub[self._NFT_DNAT].append(reflected_rule[1])
            except ValueError as e:
                get_module_logger(__name__).error(
                    f"NAT rule {rule.name!r} skipped (no valid nft form): {e}"
                )
        return {
            **sub,
            names.NAT_PREROUTING: [
                f"counter jump {self._NFT_DNAT}",
                f"counter jump {names.HAIRPIN_DNAT}",
            ],
            names.NAT_POSTROUTING: [
                f"counter jump {names.HAIRPIN_SNAT}",
                f"counter jump {self._NFT_SNAT}",
                f"counter jump {self._NFT_MASQ}",
                *hairpins,
            ],
            names.NAT_OUTPUT: [],
        }

    async def _nft_render(self) -> None:
        if not self._rules_loaded:
            await self.load_rules()
        script = nft.NftScript()
        script.add_chain(names.HAIRPIN_DNAT).add_chain(names.HAIRPIN_SNAT)
        for chain, rules in self._nft_chains().items():
            script.add_chain(chain)
            script.flush_chain(chain)
            for rule in rules:
                script.add_rule(chain, rule)
        await nft.apply(script)

    async def get_statistics(self) -> dict[str, Any]:
        try:
            conntrack_count = 0
            conntrack_max = 0

            try:
                with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
                    conntrack_count = int(f.read().strip())
                with open("/proc/sys/net/netfilter/nf_conntrack_max") as f:
                    conntrack_max = int(f.read().strip())
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            stats = {
                "total_rules": len(self.rules),
                "enabled_rules": sum(1 for r in self.rules.values() if r.enabled),
                "rules_by_type": {},
                "connection_tracking": {
                    "current": conntrack_count,
                    "maximum": conntrack_max,
                    "percentage": (
                        round((conntrack_count / conntrack_max * 100), 2)
                        if conntrack_max > 0
                        else 0
                    ),
                },
            }

            for rule in self.rules.values():
                nat_type = rule.nat_type.value
                if nat_type not in stats["rules_by_type"]:
                    stats["rules_by_type"][nat_type] = 0
                stats["rules_by_type"][nat_type] += 1

            return stats

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get NAT statistics: {e}")
            return {}

    async def _execute_command(
        self, cmd: list[str], check: bool = True, return_output: bool = False
    ) -> str | None:
        try:
            result = await CommandExecutor.execute_validated_command(
                cmd=cmd,
                command_type="network",
                ignore_errors=not check,
                timeout_seconds=30,
            )

            if check and result.return_code != 0:
                raise subprocess.CalledProcessError(
                    result.return_code, cmd, stderr=result.stderr
                )

            if return_output and result.stdout:
                return result.stdout.strip()

            return None

        except Exception as e:
            if check:
                get_module_logger(__name__).error(
                    f"Command failed: {' '.join(cmd)} - {e}"
                )
                raise
            return None

    async def _set_sysctl(self, param: str, value: str) -> None:
        try:
            await self._execute_command(["sysctl", "-w", f"{param}={value}"])
        except Exception:
            proc_path = f"/proc/sys/{param.replace('.', '/')}"
            try:
                with open(proc_path, "w") as f:
                    f.write(value)
            except Exception as e:
                get_module_logger(__name__).warning(f"Could not set {param}: {e}")


nat_manager = NATManager()

_nat_manager_instance = None


def get_nat_manager():
    global _nat_manager_instance
    if _nat_manager_instance is None:
        _nat_manager_instance = NATManager()
        get_module_logger(__name__).info("NAT manager instance created successfully")
    return _nat_manager_instance
