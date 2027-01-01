#!/usr/bin/env python3

import ipaddress
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from ..core.database import db
from ..core.exceptions import NetworkError, ValidationError
from ..infrastructure.logging.logger_factory import get_module_logger

_IFNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_TABLE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_FWMARK_RE = re.compile(r"^(0x[0-9a-fA-F]{1,8}|[0-9]{1,10})(/0x[0-9a-fA-F]{1,8})?$")


@dataclass
class Nexthop:

    gateway: str
    interface: str
    weight: int = 1

    def validate(self) -> None:
        try:
            ipaddress.ip_address(self.gateway)
        except ValueError as exc:
            raise ValidationError(f"Invalid nexthop gateway: {self.gateway}") from exc
        if not _IFNAME_RE.match(self.interface):
            raise ValidationError(f"Invalid nexthop interface: {self.interface}")
        if not 1 <= int(self.weight) <= 256:
            raise ValidationError("Nexthop weight must be between 1 and 256")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Nexthop":
        return cls(
            gateway=str(data["gateway"]),
            interface=str(data["interface"]),
            weight=int(data.get("weight", 1)),
        )


@dataclass
class PolicyRule:

    rule_id: str
    priority: int
    table: str
    source: str | None = None
    destination: str | None = None
    fwmark: str | None = None
    iif: str | None = None
    oif: str | None = None
    enabled: bool = True
    description: str = ""

    def validate(self, valid_tables: set[str] | None = None) -> None:
        if not _TABLE_NAME_RE.match(self.rule_id):
            raise ValidationError(f"Invalid policy rule_id: {self.rule_id}")
        if not 100 <= int(self.priority) <= 32765:
            raise ValidationError("Policy rule priority must be in 100..32765")
        if not _TABLE_NAME_RE.match(self.table):
            raise ValidationError(f"Invalid routing table name: {self.table}")
        if valid_tables is not None and self.table not in valid_tables:
            raise ValidationError(f"Unknown routing table: {self.table}")
        if not any((self.source, self.destination, self.fwmark, self.iif, self.oif)):
            raise ValidationError(
                "Policy rule requires at least one selector (source, destination, fwmark, iif, or oif)"
            )
        if self.source and self.source != "all":
            try:
                ipaddress.ip_network(self.source, strict=False)
            except ValueError as exc:
                raise ValidationError(
                    f"Invalid source selector: {self.source}"
                ) from exc
        if self.destination and self.destination != "all":
            try:
                ipaddress.ip_network(self.destination, strict=False)
            except ValueError as exc:
                raise ValidationError(
                    f"Invalid destination selector: {self.destination}"
                ) from exc
        if self.fwmark and not _FWMARK_RE.match(self.fwmark):
            raise ValidationError(f"Invalid fwmark selector: {self.fwmark}")
        if self.iif and not _IFNAME_RE.match(self.iif):
            raise ValidationError(f"Invalid iif interface: {self.iif}")
        if self.oif and not _IFNAME_RE.match(self.oif):
            raise ValidationError(f"Invalid oif interface: {self.oif}")

    def to_ip_rule_args(self, action: str = "add") -> list[str]:
        cmd = ["ip", "rule", action, "priority", str(self.priority)]
        if self.source:
            cmd.extend(["from", self.source])
        if self.destination:
            cmd.extend(["to", self.destination])
        if self.fwmark:
            cmd.extend(["fwmark", self.fwmark])
        if self.iif:
            cmd.extend(["iif", self.iif])
        if self.oif:
            cmd.extend(["oif", self.oif])
        cmd.extend(["lookup", self.table])
        return cmd

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyRule":
        return cls(**data)


class RouteType(Enum):

    DEFAULT = "default"
    STATIC = "static"
    DYNAMIC = "dynamic"
    POLICY = "policy"
    MULTIPATH = "multipath"
    BLACKHOLE = "blackhole"
    PROHIBIT = "prohibit"
    UNREACHABLE = "unreachable"


class RouteProtocol(Enum):

    KERNEL = "kernel"
    BOOT = "boot"
    STATIC = "static"
    RA = "ra"
    DHCP = "dhcp"
    REDIRECT = "redirect"


@dataclass
class Route:

    destination: str
    gateway: str | None = None
    interface: str | None = None
    metric: int = 100
    route_type: RouteType = RouteType.STATIC
    protocol: RouteProtocol = RouteProtocol.STATIC
    scope: str = "global"
    table: str = "main"
    source: str | None = None
    mtu: int | None = None
    advmss: int | None = None
    window: int | None = None
    rtt: int | None = None
    enabled: bool = True
    description: str = ""
    nexthops: list[Nexthop] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["route_type"] = self.route_type.value
        data["protocol"] = self.protocol.value
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Route":
        data = data.copy()
        if "route_type" in data:
            data["route_type"] = RouteType(data["route_type"])
        if "protocol" in data:
            data["protocol"] = RouteProtocol(data["protocol"])
        if data.get("nexthops"):
            data["nexthops"] = [
                nh if isinstance(nh, Nexthop) else Nexthop.from_dict(nh)
                for nh in data["nexthops"]
            ]
        return cls(**data)


class PacketRouter:

    def __init__(self):
        self.routes: dict[str, Route] = {}
        self.policy_rules: dict[str, PolicyRule] = {}
        self.routing_tables: dict[str, int] = {
            "main": 254,
            "default": 253,
            "local": 255,
            "trusted": 100,
            "dmz": 101,
            "guest": 102,
            "iot": 103,
            "vpn": 104,
            "quarantine": 105,
        }
        self._initialized = False

    async def initialize(self) -> None:
        try:
            get_module_logger(__name__).info("Initializing packet router...")

            await self.enable_ip_forwarding()

            await self.load_routes()

            await self.apply_kernel_optimizations()

            await self.setup_policy_routing_tables()

            await self.setup_default_routes()

            self._initialized = True
            get_module_logger(__name__).info("Packet router initialized successfully")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize packet router: {e}"
            )
            raise NetworkError(f"Packet router initialization failed: {e}")

    async def enable_ip_forwarding(self, ipv6: bool = True) -> None:
        try:
            await self._set_sysctl("net.ipv4.ip_forward", "1")
            await self._set_sysctl("net.ipv4.conf.all.forwarding", "1")

            if ipv6:
                await self._set_sysctl("net.ipv6.conf.all.forwarding", "1")
                await self._set_sysctl("net.ipv6.conf.default.forwarding", "1")

            await self._set_sysctl("net.ipv4.conf.all.rp_filter", "1")
            await self._set_sysctl("net.ipv4.conf.default.rp_filter", "1")

            get_module_logger(__name__).info(f"IP forwarding enabled (IPv6: {ipv6})")

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to enable IP forwarding: {e}")
            raise NetworkError(f"Could not enable IP forwarding: {e}")

    async def apply_kernel_optimizations(self) -> None:
        try:
            optimizations = {
                "net.core.netdev_max_backlog": "5000",
                "net.ipv4.tcp_notsent_lowat": "16384",
                "net.core.rmem_max": "16777216",
                "net.core.wmem_max": "16777216",
                "net.ipv4.tcp_rmem": "4096 87380 16777216",
                "net.ipv4.tcp_wmem": "4096 65536 16777216",
                "net.ipv4.tcp_syncookies": "1",
                "net.ipv4.icmp_echo_ignore_broadcasts": "1",
                "net.ipv4.icmp_ignore_bogus_error_responses": "1",
                "net.ipv6.conf.default.accept_ra": "0",
                "net.ipv6.conf.all.accept_ra": "0",
            }

            for param, value in optimizations.items():
                await self._set_sysctl(param, value)

            try:
                from ..core.config import get_config as _get_config

                wan_iface = _get_config().network.WAN_INTERFACE
                await self._set_sysctl(f"net.ipv6.conf.{wan_iface}.accept_ra", "2")
                get_module_logger(__name__).info(
                    f"IPv6 accept_ra=2 set on WAN interface {wan_iface}"
                )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Could not set accept_ra on WAN interface: {e}"
                )

            get_module_logger(__name__).info("Kernel optimizations applied")

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Some kernel optimizations failed: {e}"
            )

    async def setup_policy_routing_tables(self) -> None:
        try:
            rt_tables_file = "/etc/iproute2/rt_tables"

            existing_tables = set()
            if os.path.exists(rt_tables_file):
                with open(rt_tables_file) as f:
                    for line in f:
                        if not line.startswith("#") and line.strip():
                            parts = line.split()
                            if len(parts) >= 2:
                                existing_tables.add(parts[1])

            tables_to_add = []
            for table_name, table_id in self.routing_tables.items():
                if (
                    table_name not in ["main", "default", "local"]
                    and table_name not in existing_tables
                ):
                    tables_to_add.append(f"{table_id}\t{table_name}")

            if tables_to_add:
                with open(rt_tables_file, "a") as f:
                    f.write("\n# gadnet.pl custom routing tables\n")
                    f.writelines(f"{table}\n" for table in tables_to_add)
                get_module_logger(__name__).info(
                    f"Added {len(tables_to_add)} custom routing tables"
                )

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not setup policy routing tables: {e}"
            )

    async def setup_default_routes(self) -> None:
        try:
            default_gw = await self.get_default_gateway()
            if default_gw:
                await self.add_route(
                    destination="0.0.0.0/0",
                    gateway=default_gw["gateway"],
                    interface=default_gw["interface"],
                    metric=100,
                    description="System default gateway",
                )

            get_module_logger(__name__).info("Default routes configured")

        except Exception as e:
            get_module_logger(__name__).warning(f"Could not setup default routes: {e}")

    async def add_route(
        self,
        destination: str,
        gateway: str | None = None,
        interface: str | None = None,
        metric: int = 100,
        route_type: RouteType = RouteType.STATIC,
        table: str = "main",
        **kwargs,
    ) -> Route:
        try:
            if destination != "default" and destination != "0.0.0.0/0":
                try:
                    ipaddress.ip_network(destination, strict=False)
                except ValueError:
                    raise ValidationError(f"Invalid destination network: {destination}")

            if gateway:
                try:
                    ipaddress.ip_address(gateway)
                except ValueError:
                    raise ValidationError(f"Invalid gateway address: {gateway}")

            route = Route(
                destination=destination,
                gateway=gateway,
                interface=interface,
                metric=metric,
                route_type=route_type,
                table=table,
                **kwargs,
            )

            await self._apply_route(route)

            route_id = f"{table}:{destination}"
            self.routes[route_id] = route
            await db.set(f"routes:{route_id}", json.dumps(route.to_dict()))

            get_module_logger(__name__).info(
                f"Added route: {destination} via {gateway or interface}"
            )
            return route

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to add route: {e}")
            raise NetworkError(f"Could not add route: {e}")

    async def get_default_gateway(self) -> dict[str, str] | None:
        try:
            cmd = ["ip", "route", "show", "default"]
            result = await self._execute_command(cmd)

            if result:
                route = self._parse_route_line(result.split("\n")[0])
                if route and route.get("destination") == "default":
                    gw = route.get("gateway")
                    iface = route.get("interface")
                    if gw and iface:
                        return {"gateway": gw, "interface": iface}

            return None

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get default gateway: {e}")
            return None

    async def load_routes(self) -> None:
        try:
            route_keys = await db.keys("routes:*")

            for key in route_keys:
                route_data = await db.get(key)
                if route_data:
                    route = Route.from_dict(json.loads(route_data))
                    route_id = key.replace("routes:", "")
                    self.routes[route_id] = route

                    if route.enabled:
                        await self._apply_route(route)

            get_module_logger(__name__).info(
                f"Loaded {len(self.routes)} routes from database"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load routes: {e}")

    async def _apply_route(self, route: Route) -> None:
        try:
            if route.route_type == RouteType.MULTIPATH and route.nexthops:
                cmd = [
                    "ip",
                    "route",
                    "replace",
                    route.destination,
                    "scope",
                    route.scope,
                ]
                if route.table != "main":
                    cmd.extend(["table", route.table])
                if route.metric:
                    cmd.extend(["metric", str(route.metric)])
                for nh in route.nexthops:
                    cmd.extend(
                        [
                            "nexthop",
                            "via",
                            nh.gateway,
                            "dev",
                            nh.interface,
                            "weight",
                            str(nh.weight),
                        ]
                    )
                await self._execute_command(cmd)
                return

            if route.route_type in (
                RouteType.BLACKHOLE,
                RouteType.PROHIBIT,
                RouteType.UNREACHABLE,
            ):
                cmd = ["ip", "route", "add", route.route_type.value, route.destination]
                if route.metric:
                    cmd.extend(["metric", str(route.metric)])
                if route.table != "main":
                    cmd.extend(["table", route.table])
                await self._execute_command(cmd)
                return

            cmd = ["ip", "route", "add", route.destination]

            if route.gateway:
                cmd.extend(["via", route.gateway])
            if route.interface:
                cmd.extend(["dev", route.interface])
            if route.metric:
                cmd.extend(["metric", str(route.metric)])
            if route.table != "main":
                cmd.extend(["table", route.table])
            if route.source:
                cmd.extend(["src", route.source])
            if route.mtu:
                cmd.extend(["mtu", str(route.mtu)])

            await self._execute_command(cmd)

        except Exception as e:
            detail = " ".join(
                str(part)
                for part in (e, getattr(e, "stderr", None), getattr(e, "output", None))
                if part
            )
            if "File exists" not in detail:
                raise

    async def add_multipath_route(
        self,
        destination: str,
        nexthops: list[Nexthop | dict[str, Any]],
        table: str = "main",
        metric: int = 100,
        description: str = "",
    ) -> Route:
        try:
            if destination != "default" and destination != "0.0.0.0/0":
                try:
                    ipaddress.ip_network(destination, strict=False)
                except ValueError as exc:
                    raise ValidationError(
                        f"Invalid destination network: {destination}"
                    ) from exc
            if not nexthops or len(nexthops) < 2:
                raise ValidationError(
                    "Multipath route requires at least two nexthop entries"
                )
            parsed_hops: list[Nexthop] = []
            seen_hops: set[tuple[str, str]] = set()
            families: set[int] = set()
            for item in nexthops:
                nh = item if isinstance(item, Nexthop) else Nexthop.from_dict(item)
                nh.validate()
                hop_key = (nh.gateway, nh.interface)
                if hop_key in seen_hops:
                    raise ValidationError(
                        f"Duplicate multipath nexthop ({nh.gateway} via {nh.interface})"
                    )
                seen_hops.add(hop_key)
                families.add(ipaddress.ip_address(nh.gateway).version)
                parsed_hops.append(nh)

            if len(families) > 1:
                raise ValidationError(
                    "Multipath nexthops must share the same IP address family (RFC 2991)"
                )

            route = Route(
                destination=destination,
                route_type=RouteType.MULTIPATH,
                table=table,
                metric=metric,
                nexthops=parsed_hops,
                description=description,
            )
            await self._set_sysctl("net.ipv4.fib_multipath_hash_policy", "1")
            for nh in parsed_hops:
                await self.set_multiwan_rp_filter(nh.interface, loose=True)

            await self._apply_route(route)
            route_id = f"{table}:{destination}"
            self.routes[route_id] = route
            await db.set(f"routes:{route_id}", json.dumps(route.to_dict()))
            return route
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to add multipath route: {e}")
            raise NetworkError(f"Could not add multipath route: {e}") from e

    async def set_multiwan_rp_filter(self, interface: str, loose: bool = True) -> None:
        if not _IFNAME_RE.match(interface):
            raise ValidationError(f"Invalid interface name: {interface}")
        mode = "2" if loose else "1"
        await self._set_sysctl(f"net.ipv4.conf.{interface}.rp_filter", mode)

    async def add_policy_rule(self, rule: PolicyRule | dict[str, Any]) -> PolicyRule:
        try:
            policy = (
                rule if isinstance(rule, PolicyRule) else PolicyRule.from_dict(rule)
            )
            policy.validate(valid_tables=set(self.routing_tables.keys()))
            if policy.enabled:
                await self._apply_policy_rule(policy)
            self.policy_rules[policy.rule_id] = policy
            await db.set(f"policy_rules:{policy.rule_id}", json.dumps(policy.to_dict()))
            return policy
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to add policy rule: {e}")
            raise NetworkError(f"Could not add policy rule: {e}") from e

    async def remove_policy_rule(self, rule_id: str) -> bool:
        policy = self.policy_rules.get(rule_id)
        if not policy:
            raw = await db.get(f"policy_rules:{rule_id}")
            if not raw:
                return False
            policy = PolicyRule.from_dict(json.loads(raw))
        try:
            await self._execute_command(policy.to_ip_rule_args("del"), check=False)
        finally:
            self.policy_rules.pop(rule_id, None)
            await db.delete(f"policy_rules:{rule_id}")
        return True

    async def load_policy_rules(self) -> None:
        try:
            keys = await db.keys("policy_rules:*")
            for key in keys:
                raw = await db.get(key)
                if not raw:
                    continue
                policy = PolicyRule.from_dict(json.loads(raw))
                self.policy_rules[policy.rule_id] = policy
                if policy.enabled:
                    await self._apply_policy_rule(policy)
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load policy rules: {e}")

    async def _apply_policy_rule(self, policy: PolicyRule) -> None:
        try:
            await self._execute_command(policy.to_ip_rule_args("add"))
        except Exception as e:
            detail = " ".join(
                str(part)
                for part in (e, getattr(e, "stderr", None), getattr(e, "output", None))
                if part
            )
            if "File exists" not in detail:
                raise

    async def configure_vpn_kill_switch(
        self,
        wg_interface: str = "wg0",
        table: str = "vpn",
        gateway: str | None = None,
        source_subnet: str | None = None,
        fwmark: str | None = None,
        priority: int = 1100,
    ) -> dict[str, Any]:
        if not _IFNAME_RE.match(wg_interface):
            raise NetworkError(f"Invalid WireGuard interface: {wg_interface}")
        if table not in self.routing_tables or self.routing_tables[table] >= 253:
            raise NetworkError(
                f"VPN protection requires a dedicated routing table: {table}"
            )

        kill_route = await self.add_route(
            destination="0.0.0.0/0",
            metric=9999,
            route_type=RouteType.PROHIBIT,
            table=table,
            description=f"VPN kill-switch fallback for {table}",
        )
        egress_route = await self.add_route(
            destination="default",
            gateway=gateway,
            interface=wg_interface,
            metric=100,
            route_type=RouteType.STATIC,
            table=table,
            description=f"VPN egress via {wg_interface}",
        )
        rule_result = None
        if source_subnet or fwmark:
            rule = await self.add_policy_rule(
                PolicyRule(
                    rule_id=f"vpn_ks_{table}",
                    priority=priority,
                    table=table,
                    source=source_subnet,
                    fwmark=fwmark,
                    description=f"VPN kill-switch policy rule for {wg_interface}",
                )
            )
            rule_result = rule.to_dict()
        return {
            "table": table,
            "wg_interface": wg_interface,
            "egress_route": egress_route.to_dict(),
            "kill_switch_route": kill_route.to_dict(),
            "policy_rule": rule_result,
        }

    def _parse_route_line(self, line: str) -> dict[str, Any] | None:
        try:
            parts = line.split()
            if not parts:
                return None

            route = {"destination": parts[0], "type": "unicast"}

            kv_keywords = {
                "via": "gateway",
                "dev": "interface",
                "metric": "metric",
                "src": "source",
                "proto": "proto",
                "scope": "scope",
                "mtu": "mtu",
                "table": "table",
                "expires": "expires",
                "error": "error",
                "weight": "weight",
                "pervasive": None,
            }

            i = 1
            while i < len(parts):
                keyword = parts[i]
                if keyword in kv_keywords and kv_keywords[keyword] is not None:
                    if i + 1 < len(parts):
                        value = parts[i + 1]
                        mapped_key = kv_keywords[keyword]
                        if mapped_key in ("metric", "mtu", "weight"):
                            try:
                                route[mapped_key] = int(value)
                            except ValueError:
                                route[mapped_key] = value
                        else:
                            route[mapped_key] = value
                    i += 2
                else:
                    i += 1

            return route

        except Exception:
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

    def _resolve_ip_table_args(self, args: list[str]) -> list[str]:
        out = list(args)
        if args[:1] == ["rule"] and len(args) >= 3 and args[-2] == "lookup":
            table = args[-1]
            if table in self.routing_tables:
                out[-1] = str(self.routing_tables[table])
        elif args[:1] == ["route"]:
            for index in range(2, len(args) - 1):
                if args[index] == "table" and args[index + 1] in self.routing_tables:
                    out[index + 1] = str(self.routing_tables[args[index + 1]])
                    break
        return out

    async def _execute_command(self, cmd: list[str], check: bool = True) -> str:
        from api.infrastructure.system.privileged import priv_command_argv
        from api.infrastructure.system.subprocess_manager import (
            run_command_with_timeout,
        )

        exec_cmd = ["doas", *cmd]
        if cmd[0] == "ip":
            exec_cmd = [
                "doas",
                "/opt/gadnet/scripts/security/gadnet-priv.sh",
                "ip",
                *self._resolve_ip_table_args(cmd[1:]),
            ]
        elif cmd[0] == "sysctl":
            exec_cmd = priv_command_argv("sysctl", *cmd[1:])

        try:
            return_code, stdout, stderr = await run_command_with_timeout(
                exec_cmd, timeout=30.0
            )
            if check and return_code != 0:
                error_msg = stderr.decode(errors="replace").strip()
                raise subprocess.CalledProcessError(
                    return_code, cmd, stderr=error_msg or "Command failed"
                )
            return stdout.decode(errors="replace").strip() if stdout else ""
        except Exception as e:
            get_module_logger(__name__).error(f"Command failed: {' '.join(cmd)} - {e}")
            if check:
                raise
            return ""

    async def get_statistics(self) -> dict[str, Any]:
        try:
            stats = {
                "total_routes": len(self.routes),
                "routing_tables": list(self.routing_tables.keys()),
                "ip_forwarding": {
                    "ipv4": await self._get_sysctl("net.ipv4.ip_forward") == "1",
                    "ipv6": await self._get_sysctl("net.ipv6.conf.all.forwarding")
                    == "1",
                },
                "routes_by_table": {},
            }

            for _, route in self.routes.items():
                table = route.table
                if table not in stats["routes_by_table"]:
                    stats["routes_by_table"][table] = 0
                stats["routes_by_table"][table] += 1

            return stats

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get routing statistics: {e}")
            return {}

    async def _get_sysctl(self, param: str) -> str:
        try:
            result = await self._execute_command(["sysctl", "-n", param])
            return result.strip()
        except Exception:
            return ""


_packet_router_instance = None


def get_packet_router():
    global _packet_router_instance
    if _packet_router_instance is None:
        _packet_router_instance = PacketRouter()
        get_module_logger(__name__).info("Packet router instance created successfully")
    return _packet_router_instance
