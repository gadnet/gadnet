#!/usr/bin/env python3

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from ...core.database import db
from ...core.exceptions import NetworkError, ValidationError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system import privileged

_logger = get_module_logger(__name__)

_IFNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_DESC_RE = re.compile(r"^[A-Za-z0-9 ._:-]{0,64}$")
_FORBIDDEN_TRANSIT_PREFIXES = ("br-guest", "br-iot", "br-quarantine", "wlan")
_RESERVED_ASNS = frozenset({0, 23456, 65535, 4_294_967_295})
_REDIS_KEY = "routing:frr_config"
_FRR_CONF_PATH = "/etc/frr/frr.conf"
FrrProtocol = Literal["bgp", "ospf", "bfd"]

RFC6890_BOGON_PREFIXES: tuple[str, ...] = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
)


def _validate_asn(asn: int, field_name: str = "ASN") -> None:
    val = int(asn)
    if val in _RESERVED_ASNS or not 1 <= val <= 4_294_967_294:
        raise ValidationError(
            f"Invalid or RFC-reserved {field_name}: {asn} (RFC 6793 / RFC 7300)"
        )


def _validate_router_id(router_id: str) -> None:
    try:
        rid = ipaddress.IPv4Address(router_id)
    except ValueError as exc:
        raise ValidationError(f"Invalid router_id IPv4: {router_id}") from exc
    if (
        rid.is_unspecified
        or rid.is_multicast
        or rid.is_loopback
        or rid.is_link_local
        or str(rid) == "255.255.255.255"
    ):
        raise ValidationError(
            f"Disallowed router_id per RFC 6286 / RFC 2328: {router_id}"
        )


@dataclass
class BgpNeighbor:

    peer_ip: str
    remote_as: int
    description: str = ""
    bfd_enabled: bool = True
    ebgp_multihop: int | None = None
    ttl_security_hops: int | None = None
    next_hop_self: bool = True
    soft_reconfiguration_inbound: bool = True
    maximum_prefixes: int | None = None

    def validate(self) -> None:
        try:
            addr = ipaddress.IPv4Address(self.peer_ip)
        except ValueError as exc:
            raise ValidationError(f"Invalid BGP neighbor IPv4: {self.peer_ip}") from exc
        if (
            addr.is_multicast
            or addr.is_unspecified
            or addr.is_loopback
            or addr.is_link_local
            or str(addr) == "255.255.255.255"
        ):
            raise ValidationError(
                f"Disallowed BGP neighbor address per RFC 4271: {self.peer_ip}"
            )
        _validate_asn(self.remote_as, "BGP remote_as")
        if not _DESC_RE.match(self.description):
            raise ValidationError(
                "BGP neighbor description contains invalid characters"
            )
        if self.ebgp_multihop is not None and not 1 <= int(self.ebgp_multihop) <= 255:
            raise ValidationError("ebgp_multihop must be in 1..255")
        if (
            self.ttl_security_hops is not None
            and not 1 <= int(self.ttl_security_hops) <= 254
        ):
            raise ValidationError("ttl_security_hops must be in 1..254 (RFC 5082)")
        if self.ebgp_multihop is not None and self.ttl_security_hops is not None:
            raise ValidationError(
                "Cannot enable both ebgp_multihop and ttl_security_hops (RFC 5082 Sec. 3)"
            )
        if (
            self.maximum_prefixes is not None
            and not 1 <= self.maximum_prefixes <= 4_294_967_295
        ):
            raise ValidationError("maximum_prefixes must be in 1..4294967295")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BgpNeighbor:
        return cls(
            peer_ip=str(data["peer_ip"]),
            remote_as=int(data["remote_as"]),
            description=str(data.get("description", "")),
            bfd_enabled=bool(data.get("bfd_enabled", True)),
            ebgp_multihop=(
                int(data["ebgp_multihop"])
                if data.get("ebgp_multihop") is not None
                else None
            ),
            ttl_security_hops=(
                int(data["ttl_security_hops"])
                if data.get("ttl_security_hops") is not None
                else None
            ),
            next_hop_self=bool(data.get("next_hop_self", True)),
            soft_reconfiguration_inbound=bool(
                data.get("soft_reconfiguration_inbound", True)
            ),
            maximum_prefixes=(
                int(data["maximum_prefixes"])
                if data.get("maximum_prefixes") is not None
                else None
            ),
        )


@dataclass
class OspfAreaNetwork:

    prefix: str
    area: str = "0.0.0.0"

    def validate(self) -> None:
        try:
            net = ipaddress.IPv4Network(self.prefix, strict=False)
            if net.prefixlen == 0:
                raise ValidationError("OSPF network prefix cannot be 0.0.0.0/0")
        except ValueError as exc:
            raise ValidationError(
                f"Invalid OSPF network prefix: {self.prefix}"
            ) from exc
        if self.area.isdigit():
            if not 0 <= int(self.area) <= 4_294_967_295:
                raise ValidationError(f"Invalid OSPF area ID: {self.area}")
        else:
            try:
                ipaddress.IPv4Address(self.area)
            except ValueError as exc:
                raise ValidationError(f"Invalid OSPF area format: {self.area}") from exc

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OspfAreaNetwork:
        return cls(
            prefix=str(data["prefix"]),
            area=str(data.get("area", "0.0.0.0")),
        )


@dataclass
class FrrConfig:

    enabled: bool = False
    router_id: str = "192.168.1.1"
    bgp_enabled: bool = False
    bgp_asn: int = 65001
    bgp_neighbors: list[BgpNeighbor] = field(default_factory=list)
    bgp_announced_prefixes: list[str] = field(default_factory=list)
    bgp_blackhole_prefixes: list[str] = field(default_factory=list)
    ospf_enabled: bool = False
    ospf_networks: list[OspfAreaNetwork] = field(default_factory=list)
    ospf_active_interfaces: list[str] = field(default_factory=list)
    bfd_min_rx_ms: int = 300
    bfd_min_tx_ms: int = 300
    bfd_multiplier: int = 3

    def validate(self) -> None:
        _validate_router_id(self.router_id)
        _validate_asn(self.bgp_asn, "bgp_asn")

        seen_peers: set[str] = set()
        for neighbor in self.bgp_neighbors:
            neighbor.validate()
            if neighbor.peer_ip in seen_peers:
                raise ValidationError(f"Duplicate BGP neighbor IP: {neighbor.peer_ip}")
            seen_peers.add(neighbor.peer_ip)

        for prefix in self.bgp_announced_prefixes:
            try:
                net = ipaddress.IPv4Network(prefix, strict=False)
                if net.prefixlen == 0 or net.is_multicast or net.is_loopback:
                    raise ValidationError(f"Disallowed BGP announced prefix: {prefix}")
            except ValueError as exc:
                raise ValidationError(
                    f"Invalid BGP announced prefix: {prefix}"
                ) from exc

        for bh in self.bgp_blackhole_prefixes:
            try:
                net = ipaddress.IPv4Network(bh, strict=False)
                if net.prefixlen < 24:
                    raise ValidationError(
                        f"BGP blackhole prefix must be /24 or more specific (RFC 7999): {bh}"
                    )
            except ValueError as exc:
                raise ValidationError(f"Invalid BGP blackhole prefix: {bh}") from exc

        for ospf_net in self.ospf_networks:
            ospf_net.validate()

        for iface in self.ospf_active_interfaces:
            if not _IFNAME_RE.match(iface):
                raise ValidationError(f"Invalid OSPF active interface: {iface}")
            if iface.startswith(_FORBIDDEN_TRANSIT_PREFIXES) or iface == "br-lan":
                raise ValidationError(
                    f"Zero Trust policy forbids active OSPF adjacencies on client bridge/WLAN interface: {iface}"
                )

        if not 50 <= int(self.bfd_min_rx_ms) <= 10_000:
            raise ValidationError(
                "bfd_min_rx_ms must be between 50 and 10000 (RFC 5880)"
            )
        if not 50 <= int(self.bfd_min_tx_ms) <= 10_000:
            raise ValidationError(
                "bfd_min_tx_ms must be between 50 and 10000 (RFC 5880)"
            )
        if not 2 <= int(self.bfd_multiplier) <= 50:
            raise ValidationError("bfd_multiplier must be between 2 and 50 (RFC 5880)")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FrrConfig:
        neighbors = [
            n if isinstance(n, BgpNeighbor) else BgpNeighbor.from_dict(n)
            for n in data.get("bgp_neighbors", [])
        ]
        ospf_nets = [
            n if isinstance(n, OspfAreaNetwork) else OspfAreaNetwork.from_dict(n)
            for n in data.get("ospf_networks", [])
        ]
        return cls(
            enabled=bool(data.get("enabled", False)),
            router_id=str(data.get("router_id", "192.168.1.1")),
            bgp_enabled=bool(data.get("bgp_enabled", False)),
            bgp_asn=int(data.get("bgp_asn", 65001)),
            bgp_neighbors=neighbors,
            bgp_announced_prefixes=[
                str(p) for p in data.get("bgp_announced_prefixes", [])
            ],
            bgp_blackhole_prefixes=[
                str(p) for p in data.get("bgp_blackhole_prefixes", [])
            ],
            ospf_enabled=bool(data.get("ospf_enabled", False)),
            ospf_networks=ospf_nets,
            ospf_active_interfaces=[
                str(i) for i in data.get("ospf_active_interfaces", [])
            ],
            bfd_min_rx_ms=int(data.get("bfd_min_rx_ms", 300)),
            bfd_min_tx_ms=int(data.get("bfd_min_tx_ms", 300)),
            bfd_multiplier=int(data.get("bfd_multiplier", 3)),
        )


async def read_saved_config() -> FrrConfig:
    (raw,) = await db.mget_confirmed_records([_REDIS_KEY])
    if raw is None:
        return FrrConfig()
    data = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
    if not isinstance(data, dict) or any(
        type(data.get(key, False)) is not bool
        for key in ("enabled", "bgp_enabled", "ospf_enabled")
    ):
        raise ValueError("Invalid FRR settings")
    config = FrrConfig.from_dict(data)
    config.validate()
    return config


class FrrRoutingManager:

    def __init__(self, conf_path: str = _FRR_CONF_PATH) -> None:
        self.conf_path = conf_path
        self._config: FrrConfig | None = None

    def render_config(self, cfg: FrrConfig) -> str:
        cfg.validate()
        lines: list[str] = [
            "! GADNET Zero Trust Router - Deterministic FRRouting Configuration",
            "! Standards: RFC 4271, RFC 8212, RFC 7999, RFC 5082, RFC 5880, RFC 2328",
            "frr defaults traditional",
            "hostname gadnet-router",
            "log syslog informational",
            "no ipv6 forwarding",
            "service integrated-vtysh-config",
            "!",
            f"ip router-id {cfg.router_id}",
            "!",
        ]

        blackholes = self._normalize_frr_prefixes(cfg.bgp_blackhole_prefixes)
        for prefix in blackholes:
            lines.append(f"ip route {prefix} blackhole tag 666")
        if blackholes:
            lines.append("!")

        if cfg.bgp_enabled:
            announced = self._normalize_frr_prefixes(cfg.bgp_announced_prefixes)
            self._render_bgp_policy(lines, announced, blackholes)
            self._render_bgp_bfd(lines, cfg)
            self._render_bgp_routes(lines, cfg, announced, blackholes)
        if cfg.ospf_enabled:
            self._render_ospf_routes(lines, cfg)

        lines.append("line vty")
        lines.append("!")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _normalize_frr_prefixes(prefixes: list[str]) -> list[str]:
        return [
            ipaddress.IPv4Network(prefix, strict=False).with_prefixlen
            for prefix in sorted(set(prefixes))
        ]

    @staticmethod
    def _render_bgp_policy(
        lines: list[str], announced: list[str], blackholes: list[str]
    ) -> None:
        seq = 10
        for bogon in RFC6890_BOGON_PREFIXES:
            lines.append(
                f"ip prefix-list PL-GADNET-BOGONS seq {seq} permit {bogon} le 32"
            )
            seq += 10
        lines.extend(
            [
                "route-map RM-GADNET-EBGP-IN deny 10",
                " match ip address prefix-list PL-GADNET-BOGONS",
                "exit",
                "route-map RM-GADNET-EBGP-IN permit 20",
                "exit",
            ]
        )
        out_seq = 10
        for prefix in announced:
            lines.append(
                f"ip prefix-list PL-GADNET-ANNOUNCED seq {out_seq} permit {prefix}"
            )
            out_seq += 10
        bh_seq = 10
        for prefix in blackholes:
            lines.append(f"ip prefix-list PL-GADNET-RTBH seq {bh_seq} permit {prefix}")
            bh_seq += 10
        if blackholes:
            lines.extend(
                [
                    "route-map RM-GADNET-RTBH permit 10",
                    " match tag 666",
                    " set community 65535:666 no-export",
                    "exit",
                    "route-map RM-GADNET-EBGP-OUT permit 10",
                    " match ip address prefix-list PL-GADNET-RTBH",
                    " set community 65535:666 no-export",
                    "exit",
                ]
            )
        if announced:
            lines.extend(
                [
                    "route-map RM-GADNET-EBGP-OUT permit 20",
                    " match ip address prefix-list PL-GADNET-ANNOUNCED",
                    "exit",
                ]
            )
        lines.extend(
            [
                "route-map RM-GADNET-EBGP-OUT deny 99",
                "exit",
                "!",
            ]
        )

    @staticmethod
    def _render_bgp_bfd(lines: list[str], cfg: FrrConfig) -> None:
        if any(n.bfd_enabled for n in cfg.bgp_neighbors):
            lines.extend(
                [
                    "bfd",
                    " profile gadnet-fast-failover",
                    f"  detect-multiplier {cfg.bfd_multiplier}",
                    f"  transmit-interval {cfg.bfd_min_tx_ms}",
                    f"  receive-interval {cfg.bfd_min_rx_ms}",
                    "  minimum-ttl 254",
                    " exit",
                    "!",
                ]
            )

    @staticmethod
    def _render_bgp_routes(
        lines: list[str], cfg: FrrConfig, announced: list[str], blackholes: list[str]
    ) -> None:
        lines.extend(
            [
                f"router bgp {cfg.bgp_asn}",
                f" bgp router-id {cfg.router_id}",
                " bgp log-neighbor-changes",
                " bgp ebgp-requires-policy",
            ]
        )
        for n in cfg.bgp_neighbors:
            lines.append(f" neighbor {n.peer_ip} remote-as {n.remote_as}")
            if n.description:
                lines.append(f" neighbor {n.peer_ip} description {n.description}")
            if n.ebgp_multihop:
                lines.append(f" neighbor {n.peer_ip} ebgp-multihop {n.ebgp_multihop}")
            if n.ttl_security_hops:
                lines.append(
                    f" neighbor {n.peer_ip} ttl-security hops {n.ttl_security_hops}"
                )
            if n.bfd_enabled:
                lines.append(f" neighbor {n.peer_ip} bfd")
                lines.append(f" neighbor {n.peer_ip} bfd profile gadnet-fast-failover")

        lines.append(" !")
        lines.append(" address-family ipv4 unicast")
        for prefix in announced:
            lines.append(f"  network {prefix}")
        if blackholes:
            lines.append("  redistribute static route-map RM-GADNET-RTBH")
        for prefix in blackholes:
            lines.append(f"  network {prefix}")
        for n in cfg.bgp_neighbors:
            if n.next_hop_self:
                lines.append(f"  neighbor {n.peer_ip} next-hop-self")
            if n.soft_reconfiguration_inbound:
                lines.append(f"  neighbor {n.peer_ip} soft-reconfiguration inbound")
            if n.maximum_prefixes is not None:
                lines.append(
                    f"  neighbor {n.peer_ip} maximum-prefix {n.maximum_prefixes}"
                )
            lines.append(f"  neighbor {n.peer_ip} send-community both")
            lines.append(f"  neighbor {n.peer_ip} route-map RM-GADNET-EBGP-IN in")
            lines.append(f"  neighbor {n.peer_ip} route-map RM-GADNET-EBGP-OUT out")
        lines.append(" exit-address-family")
        lines.append("!")

    @staticmethod
    def _render_ospf_routes(lines: list[str], cfg: FrrConfig) -> None:
        lines.extend(
            [
                "router ospf",
                f" ospf router-id {cfg.router_id}",
                " auto-cost reference-bandwidth 10000",
                " passive-interface default",
            ]
        )
        for iface in sorted(set(cfg.ospf_active_interfaces)):
            lines.append(f" no passive-interface {iface}")
        for ospf_net in cfg.ospf_networks:
            net = ipaddress.IPv4Network(ospf_net.prefix, strict=False)
            lines.append(f" network {net.with_prefixlen} area {ospf_net.area}")
        lines.append("!")

    async def apply_config(self, config: FrrConfig | dict[str, Any]) -> dict[str, Any]:
        cfg = config if isinstance(config, FrrConfig) else FrrConfig.from_dict(config)
        rendered = self.render_config(cfg)
        self._config = cfg
        await db.set(_REDIS_KEY, json.dumps(cfg.to_dict()))

        reloaded = False
        daemon_present = self.is_installed()
        if daemon_present and cfg.enabled:
            await self._write_and_reload(rendered)
            reloaded = True

        return {
            "applied": True,
            "reloaded": reloaded,
            "frr_installed": daemon_present,
            "config": cfg.to_dict(),
            "rendered_preview": rendered,
        }

    async def add_blackhole_prefix(self, prefix: str) -> dict[str, Any]:
        cfg = await self.get_config()
        net = ipaddress.IPv4Network(prefix, strict=False)
        if net.prefixlen < 24:
            raise ValidationError(
                f"BGP blackhole prefix must be /24 or more specific (RFC 7999): {prefix}"
            )
        normalized = net.with_prefixlen
        if normalized not in cfg.bgp_blackhole_prefixes:
            cfg.bgp_blackhole_prefixes.append(normalized)
        return await self.apply_config(cfg)

    async def get_config(self) -> FrrConfig:
        if self._config is not None:
            return self._config
        raw = await db.get(_REDIS_KEY)
        if raw:
            try:
                self._config = FrrConfig.from_dict(json.loads(raw))
                return self._config
            except Exception:
                pass
        self._config = FrrConfig()
        return self._config

    def is_installed(self, root: str = "/") -> bool:
        vtysh = os.path.join(root, "usr", "bin", "vtysh")
        return os.path.exists(vtysh)

    async def get_status(self) -> dict[str, Any]:
        cfg = await self.get_config()
        installed = self.is_installed()
        bgp_summary: dict[str, Any] = {}
        ospf_neighbors: dict[str, Any] = {}
        bfd_peers: list[Any] | dict[str, Any] = []

        if installed and cfg.enabled:
            if cfg.bgp_enabled:
                bgp_summary = await self.read_protocol_status("bgp") or {}
            if cfg.ospf_enabled:
                ospf_neighbors = await self.read_protocol_status("ospf") or {}
            if any(n.bfd_enabled for n in cfg.bgp_neighbors):
                observed = await self.read_protocol_status("bfd")
                bfd_peers = {} if observed is None else observed

        return {
            "frr_installed": installed,
            "config": cfg.to_dict(),
            "bgp_summary": bgp_summary,
            "ospf_neighbors": ospf_neighbors,
            "bfd_peers": bfd_peers,
        }

    async def _write_and_reload(self, rendered: str) -> None:
        parent = os.path.dirname(self.conf_path)
        if os.path.exists(parent):
            tmp_path = f"{self.conf_path}.tmp"
            with open(tmp_path, "w", encoding="ascii", newline="\n") as fh:
                fh.write(rendered)
            os.replace(tmp_path, self.conf_path)
        await self._exec(["vtysh", "--dryrun"])
        await self._exec(["vtysh", "-f", self.conf_path])

    async def read_protocol_status(self, protocol: FrrProtocol) -> Any:
        try:
            out = await privileged.priv_frr_status_async(protocol)
            return json.loads(out)
        except (OSError, ValueError, privileged.PrivilegedOperationError):
            return None

    async def _exec(self, cmd: list[str]) -> str:
        from api.infrastructure.system.subprocess_manager import (
            run_command_with_timeout,
        )

        exec_cmd = ["doas"] + cmd
        rc, stdout, stderr = await run_command_with_timeout(exec_cmd, timeout=15.0)
        if rc != 0:
            err = stderr.decode(errors="replace").strip() if stderr else "vtysh failed"
            raise NetworkError(f"FRR command {' '.join(cmd)} failed: {err}")
        return stdout.decode(errors="replace").strip() if stdout else ""


frr_routing_manager = FrrRoutingManager()
