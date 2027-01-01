from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..infrastructure.logging.logger_factory import get_module_logger
from .dhcp_verification import DHCPDNSCheck
from .firewall_verification import FirewallStructureCheck
from .zones.models import canonical_zone_id, zone_allows_intra_zone_traffic

_logger = get_module_logger(__name__)

INFRASTRUCTURE_ZONE = "infrastructure"

ReachAccess = Literal["full", "limited", "none"]
ReasonCode = Literal[
    "setup_mode",
    "same_zone",
    "zone_matrix_allows",
    "zone_matrix_denies",
    "zone_matrix_undeclared",
    "isolation_zone_peers",
    "isolated_source",
    "isolated_target",
    "browser_only_source",
    "browser_only_target",
    "unzoned_source",
    "unzoned_target",
    "no_address",
    "connection_rule_allows",
    "connection_rule_allows_unscoped",
    "connection_rule_blocks",
    "printer_pinhole",
    "camera_pinhole",
    "zone_internet_allowed",
    "zone_internet_denied",
    "internet_policy_allowlist",
    "internet_policy_blocked",
]
NoteCode = Literal[
    "derived_from_policy_model",
    "zone_pending",
    "unscoped_rules_present",
    "connection_rule_peer_unresolved",
    "isolation_unknown",
    "browser_only_unknown",
    "connection_rules_unknown",
    "printer_pinholes_unknown",
    "camera_pinholes_unknown",
    "zones_unavailable",
    "firewall_structure_matches",
    "firewall_structure_mismatch",
    "firewall_structure_unknown",
    "firewall_structure_unsupported",
    "firewall_records_present",
    "firewall_records_mismatch",
    "firewall_records_unknown",
    "firewall_conditions_matches",
    "firewall_conditions_mismatch",
    "firewall_conditions_unknown",
    "firewall_owner_order_matches",
    "firewall_owner_order_mismatch",
    "firewall_owner_order_unknown",
    "dhcp_host_entry_present",
    "dhcp_host_entry_missing",
    "dhcp_host_entry_unknown",
    "dhcp_lease_matches_zone",
    "dhcp_lease_outside_zone",
    "dhcp_lease_absent",
    "dhcp_lease_unknown",
    "dhcp_lease_after_configuration",
    "dhcp_lease_before_configuration",
    "local_dns_responds",
    "local_dns_unavailable",
    "local_dns_unknown",
]


class ReachabilityReason(BaseModel):

    code: ReasonCode
    rule_id: str | None = Field(
        None, description="Connection rule id, when a rule decided"
    )
    from_zone: str | None = Field(None, description="Source zone the firewall used")
    to_zone: str | None = Field(None, description="Destination zone the firewall used")
    ports: list[str] = Field(
        default_factory=list, description="Affected ports as 'proto/port', '*' = all"
    )
    intended_peer: str | None = Field(
        None,
        description="MAC the rule was written for, when it also reaches other devices",
    )


class ReachabilityPath(BaseModel):

    mac_address: str
    name: str
    ip_address: str | None = None
    zone: str | None = Field(
        None, description="Zone the firewall matches for this peer"
    )
    access: ReachAccess
    allowed_ports: list[str] = Field(
        default_factory=list,
        description="When access is 'limited' through grants: the only ports open",
    )
    blocked_ports: list[str] = Field(
        default_factory=list,
        description="When access is 'limited' through blocks: ports closed on an otherwise open path",
    )
    reasons: list[ReachabilityReason] = Field(default_factory=list)


class ReachabilityInternet(BaseModel):

    allowed: bool
    reasons: list[ReachabilityReason] = Field(default_factory=list)


class DeviceReachabilityResponse(BaseModel):

    mac_address: str
    firewall_structure: FirewallStructureCheck | None = None
    dhcp_dns: DHCPDNSCheck | None = None
    name: str
    ip_address: str | None = None
    recorded_zone: str | None = Field(
        None, description="Zone stored on the device record"
    )
    enforced_zone: str | None = Field(
        None, description="Zone whose firewall chain matches the device's address"
    )
    stage: Literal["setup", "enforced"]
    internet: ReachabilityInternet
    outbound: list[ReachabilityPath] = Field(
        default_factory=list, description="Peers this device can open connections to"
    )
    inbound: list[ReachabilityPath] = Field(
        default_factory=list,
        description="Peers that can open connections to this device",
    )
    peers_considered: int = Field(
        0, description="LAN devices evaluated in each direction"
    )
    notes: list[NoteCode] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


def _mac(value: str | None) -> str:
    return (value or "").strip().upper().replace("-", ":")


def port_label(protocol: str, port: str | None) -> str:
    return f"{protocol.lower()}/{port if port else '*'}"


@dataclass(frozen=True)
class PeerInfo:

    mac: str
    name: str
    ip: str | None
    recorded_zone: str | None
    enforced_zone: str | None
    infrastructure: bool = False


@dataclass(frozen=True)
class ZonePolicy:

    zone_id: str
    internet_access: bool
    inter_zone_access: Mapping[str, bool]


@dataclass(frozen=True)
class MacRule:

    source_mac: str
    action: Literal["accept", "drop"]
    protocol: str
    port: str | None
    rule_id: str
    intended_peer: str
    dest_ip: str | None = None
    source_ip: str | None = None
    browser_override: bool = False


@dataclass(frozen=True)
class PinholeGrant:

    source_mac: str
    dest_ip: str
    protocol: str
    port: str | None
    kind: Literal["printer", "camera"]


@dataclass
class ReachabilityContext:

    enforced: bool
    zones: dict[str, ZonePolicy]
    peers: dict[str, PeerInfo]
    isolated: frozenset[str] = frozenset()
    browser_only: frozenset[str] = frozenset()
    rules: list[MacRule] = field(default_factory=list)
    pinholes: list[PinholeGrant] = field(default_factory=list)
    notes: set[str] = field(default_factory=set)
    unresolved_rule_devices: frozenset[str] = frozenset()
    internet_plan: Any = None

    def __post_init__(self) -> None:
        self.isolated = frozenset(_mac(m) for m in self.isolated)
        self.browser_only = frozenset(_mac(m) for m in self.browser_only)
        self.unresolved_rule_devices = frozenset(
            _mac(m) for m in self.unresolved_rule_devices
        )
        self._rules_by_source: dict[str, list[MacRule]] = {}
        for r in self.rules:
            self._rules_by_source.setdefault(_mac(r.source_mac), []).append(r)
        self._pinholes_by_source: dict[str, list[PinholeGrant]] = {}
        for p in self.pinholes:
            self._pinholes_by_source.setdefault(_mac(p.source_mac), []).append(p)

    def rules_from(self, mac: str) -> list[MacRule]:
        return self._rules_by_source.get(_mac(mac), [])

    def pinholes_from(self, mac: str) -> list[PinholeGrant]:
        return self._pinholes_by_source.get(_mac(mac), [])


def zone_forward_verdict(
    src_zone: str | None, dst_zone: str | None, zones: Mapping[str, ZonePolicy]
) -> tuple[bool, ReachabilityReason]:
    if src_zone is None or src_zone not in zones:
        return False, ReachabilityReason(code="unzoned_source", to_zone=dst_zone)
    if dst_zone is None or dst_zone not in zones:
        return False, ReachabilityReason(code="unzoned_target", from_zone=src_zone)
    if src_zone == dst_zone:
        if zone_allows_intra_zone_traffic(src_zone):
            return True, ReachabilityReason(
                code="same_zone", from_zone=src_zone, to_zone=dst_zone
            )
        return False, ReachabilityReason(
            code="isolation_zone_peers", from_zone=src_zone, to_zone=dst_zone
        )
    declared = zones[src_zone].inter_zone_access
    if dst_zone not in declared:
        return False, ReachabilityReason(
            code="zone_matrix_undeclared", from_zone=src_zone, to_zone=dst_zone
        )
    if declared[dst_zone]:
        return True, ReachabilityReason(
            code="zone_matrix_allows", from_zone=src_zone, to_zone=dst_zone
        )
    return False, ReachabilityReason(
        code="zone_matrix_denies", from_zone=src_zone, to_zone=dst_zone
    )


def _covered(label: str, blocked: set[str]) -> bool:
    proto = label.split("/", 1)[0]
    return label in blocked or f"{proto}/*" in blocked


def evaluate_path(
    src: PeerInfo, dst: PeerInfo, ctx: ReachabilityContext
) -> ReachabilityPath:
    path = ReachabilityPath(
        mac_address=dst.mac,
        name=dst.name,
        ip_address=dst.ip,
        zone=dst.enforced_zone,
        access="none",
    )
    if not ctx.enforced:
        path.access = "full"
        path.reasons.append(ReachabilityReason(code="setup_mode"))
        return path

    source_mac = _mac(src.mac)
    if source_mac in ctx.isolated:
        path.reasons.append(ReachabilityReason(code="isolated_source"))
        return path
    target_mac = _mac(dst.mac)
    if target_mac in ctx.isolated:
        path.reasons.append(ReachabilityReason(code="isolated_target"))
        return path
    if not src.ip or not dst.ip:
        path.reasons.append(ReachabilityReason(code="no_address"))
        return path

    browser_reason: ReasonCode | None = (
        "browser_only_source"
        if source_mac in ctx.browser_only
        else "browser_only_target" if target_mac in ctx.browser_only else None
    )
    blocks: dict[str, set[str]] = {}
    grants: list[tuple[str, ReachabilityReason]] = []
    for rule in ctx.rules_from(src.mac):
        if rule.dest_ip is not None and rule.dest_ip != dst.ip:
            continue
        if rule.source_ip is not None and rule.source_ip != src.ip:
            continue
        label = port_label(rule.protocol, rule.port)
        if rule.action == "drop":
            blocks.setdefault(rule.rule_id, set()).add(label)
        elif bool(browser_reason) != rule.browser_override:
            continue
        elif rule.dest_ip is not None or _mac(rule.intended_peer) == target_mac:
            grants.append(
                (
                    label,
                    ReachabilityReason(
                        code="connection_rule_allows", rule_id=rule.rule_id
                    ),
                )
            )
        else:
            grants.append(
                (
                    label,
                    ReachabilityReason(
                        code="connection_rule_allows_unscoped",
                        rule_id=rule.rule_id,
                        intended_peer=_mac(rule.intended_peer),
                    ),
                )
            )
    for hole in ctx.pinholes_from(src.mac) if browser_reason is None else ():
        if hole.dest_ip == dst.ip:
            code: ReasonCode = (
                "printer_pinhole" if hole.kind == "printer" else "camera_pinhole"
            )
            grants.append(
                (port_label(hole.protocol, hole.port), ReachabilityReason(code=code))
            )

    blocked = {label for labels in blocks.values() for label in labels}
    block_reasons = [
        ReachabilityReason(
            code="connection_rule_blocks", rule_id=rid, ports=sorted(labels)
        )
        for rid, labels in blocks.items()
    ]

    zone_ok, zone_reason = zone_forward_verdict(
        src.enforced_zone, dst.enforced_zone, ctx.zones
    )
    if browser_reason:
        zone_ok, zone_reason = False, ReachabilityReason(code=browser_reason)
    if zone_ok:
        path.reasons.append(zone_reason)
        if blocked:
            path.access = "limited"
            path.blocked_ports = sorted(blocked)
            path.reasons.extend(block_reasons)
        else:
            path.access = "full"
        return path

    open_ports: dict[str, list[ReachabilityReason]] = {}
    for label, reason in grants:
        if _covered(label, blocked):
            continue
        open_ports.setdefault(label, []).append(reason)
    if not open_ports:
        path.reasons.append(zone_reason)
        path.reasons.extend(block_reasons)
        return path

    path.access = "limited"
    path.allowed_ports = sorted(open_ports)
    merged: dict[tuple[str, str | None, str | None], ReachabilityReason] = {}
    for label in path.allowed_ports:
        for reason in open_ports[label]:
            key = (reason.code, reason.rule_id, reason.intended_peer)
            if key not in merged:
                merged[key] = reason.model_copy(update={"ports": []})
            merged[key].ports.append(label)
    path.reasons.extend(merged.values())
    if not browser_reason:
        path.reasons.append(zone_reason)
    return path


def evaluate_internet(src: PeerInfo, ctx: ReachabilityContext) -> ReachabilityInternet:
    if not ctx.enforced:
        return ReachabilityInternet(
            allowed=True, reasons=[ReachabilityReason(code="setup_mode")]
        )
    if _mac(src.mac) in ctx.isolated:
        return ReachabilityInternet(
            allowed=False, reasons=[ReachabilityReason(code="isolated_source")]
        )
    if _mac(src.mac) in ctx.browser_only:
        return ReachabilityInternet(
            allowed=False, reasons=[ReachabilityReason(code="browser_only_source")]
        )
    zone = ctx.zones.get(src.enforced_zone or "")
    if zone is None:
        return ReachabilityInternet(
            allowed=False, reasons=[ReachabilityReason(code="unzoned_source")]
        )
    reasons = [
        ReachabilityReason(
            code=(
                "zone_internet_allowed"
                if zone.internet_access
                else "zone_internet_denied"
            ),
            from_zone=zone.zone_id,
        )
    ]
    blocks: dict[str, list[str]] = {}
    for rule in ctx.rules_from(src.mac):
        if (
            rule.action == "drop"
            and rule.dest_ip is None
            and (rule.source_ip is None or rule.source_ip == src.ip)
        ):
            blocks.setdefault(rule.rule_id, []).append(
                port_label(rule.protocol, rule.port)
            )
    allowed = zone.internet_access
    if allowed and ctx.internet_plan is not None:
        from .internet_access.planner import decide

        mode, rule = decide(ctx.internet_plan, zone_id=zone.zone_id, mac=_mac(src.mac))
        if mode == "block_all":
            allowed = False
            reasons.append(
                ReachabilityReason(
                    code="internet_policy_blocked",
                    rule_id=rule.rule_id if rule else None,
                )
            )
        elif mode == "allowlist":
            reasons.append(
                ReachabilityReason(
                    code="internet_policy_allowlist",
                    rule_id=rule.rule_id if rule else None,
                )
            )
    if allowed:
        reasons.extend(
            ReachabilityReason(
                code="connection_rule_blocks", rule_id=rid, ports=sorted(set(p))
            )
            for rid, p in blocks.items()
        )
    return ReachabilityInternet(allowed=allowed, reasons=reasons)


def compute_device_reachability(
    subject_mac: str, ctx: ReachabilityContext
) -> DeviceReachabilityResponse | None:
    subject = ctx.peers.get(_mac(subject_mac))
    if subject is None:
        return None

    notes = set(ctx.notes)
    if _mac(subject.mac) in ctx.unresolved_rule_devices:
        notes.add("connection_rule_peer_unresolved")
    if (
        subject.enforced_zone
        and subject.recorded_zone
        and canonical_zone_id(subject.recorded_zone) != subject.enforced_zone
    ):
        notes.add("zone_pending")

    response = DeviceReachabilityResponse(
        mac_address=subject.mac,
        name=subject.name,
        ip_address=subject.ip,
        recorded_zone=subject.recorded_zone,
        enforced_zone=subject.enforced_zone,
        stage="enforced" if ctx.enforced else "setup",
        internet=(
            evaluate_internet(subject, ctx)
            if not subject.infrastructure
            else ReachabilityInternet(allowed=True)
        ),
    )
    if subject.infrastructure:
        response.notes = sorted(notes)
        return response

    considered = 0
    for peer in ctx.peers.values():
        if peer.mac == subject.mac or peer.infrastructure:
            continue
        considered += 1
        out_path = evaluate_path(subject, peer, ctx)
        if out_path.access != "none":
            response.outbound.append(out_path)
        in_path = evaluate_path(peer, subject, ctx)
        if in_path.access != "none":
            in_path.mac_address = peer.mac
            in_path.name = peer.name
            in_path.ip_address = peer.ip
            in_path.zone = peer.enforced_zone
            response.inbound.append(in_path)
    response.peers_considered = considered

    if any(
        r.code == "connection_rule_allows_unscoped"
        for p in (*response.outbound, *response.inbound)
        for r in p.reasons
    ):
        notes.add("unscoped_rules_present")
    response.notes = sorted(notes)
    response.outbound.sort(key=lambda p: (p.access != "full", p.name.lower()))
    response.inbound.sort(key=lambda p: (p.access != "full", p.name.lower()))
    return response


def mac_rules_from_firewall_rules(
    firewall_rules: Iterable[Any], *, rule_id: str, intended: Mapping[str, str]
) -> list[MacRule]:
    out: list[MacRule] = []
    for fw in firewall_rules:
        browser_exception = getattr(fw, "browser_exception", None)
        if browser_exception == "reply":
            continue
        action = str(getattr(getattr(fw, "action", None), "value", "")).upper()
        if action not in ("ACCEPT", "DROP"):
            continue
        source = _mac(getattr(fw, "source_mac", None))
        if not source:
            continue
        if getattr(fw, "family", None) == "ipv6":
            continue
        out.append(
            MacRule(
                source_mac=source,
                action="accept" if action == "ACCEPT" else "drop",
                protocol=str(getattr(fw, "protocol", None) or "all"),
                port=getattr(fw, "dest_port", None),
                rule_id=rule_id,
                intended_peer=_mac(intended.get(source, "")),
                dest_ip=getattr(fw, "dest_ip", None) or None,
                source_ip=getattr(fw, "source_ip", None),
                browser_override=browser_exception == "original",
            )
        )
    return out


def pinhole_grants_from_argv(
    rules: Iterable[list[str]], kind: Literal["printer", "camera"]
) -> list[PinholeGrant]:
    grants: list[PinholeGrant] = []
    for argv in rules:
        if "--ctstate" in argv or argv[-2:] != ["-j", "ACCEPT"]:
            continue
        opts: dict[str, str] = {}
        for i, token in enumerate(argv[:-1]):
            if token in ("-d", "--mac-source", "-p", "--dport"):
                opts[token] = argv[i + 1]
        if "-d" not in opts or "--mac-source" not in opts:
            continue
        grants.append(
            PinholeGrant(
                source_mac=_mac(opts["--mac-source"]),
                dest_ip=opts["-d"],
                protocol=opts.get("-p", "all"),
                port=opts.get("--dport"),
                kind=kind,
            )
        )
    return grants


async def _stored_firewall_records(
    fw_rule_ids: Iterable[str], *, primary_only: bool = False
) -> list[Any]:
    from ..core.database import db
    from .firewall import FirewallRule

    records: list[Any] = []
    if primary_only:
        identifiers = list(dict.fromkeys(fw_rule_ids))
        for offset in range(0, len(identifiers), 100):
            batch = identifiers[offset : offset + 100]
            data = await db.mget_primary(
                [f"firewall_rule:{identifier}" for identifier in batch]
            )
            for identifier, raw in zip(batch, data, strict=True):
                if not isinstance(raw, dict):
                    raise ValueError("An installed firewall record is unavailable")
                record = FirewallRule(**raw)
                if record.rule_id != identifier:
                    raise ValueError("Firewall rule identity does not match the key")
                records.append(record)
        return records

    for fw_id in fw_rule_ids:
        try:
            data = await db.get(f"firewall_rule:{fw_id}")
            if isinstance(data, dict):
                records.append(FirewallRule(**data))
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"reachability: firewall record {fw_id}: {exc}")
    return records


async def _gather_rules(
    ctx_notes: set[str], *, primary_only: bool = False
) -> tuple[list[MacRule], set[str]]:
    from .ui.network_map import network_map_service

    try:
        if primary_only:
            conn_rules = await network_map_service.read_saved_active_rules()
        else:
            conn_rules = await network_map_service.get_active_connection_rules()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"reachability: connection rules unavailable: {exc}")
        ctx_notes.add("connection_rules_unknown")
        return [], set()
    out: list[MacRule] = []
    unresolved: set[str] = set()
    for rule in conn_rules:
        if not rule.enforced:
            continue
        if rule.scoped:
            planned = network_map_service.plan_connection_firewall_rules(
                rule, rule.scoped_addresses, warn=False, browser_exceptions=True
            )
            installed = set(rule.firewall_rule_ids)
            effective = []
            for fw in planned:
                exception = getattr(fw, "browser_exception", None)
                prefix, _, suffix = fw.rule_id.rpartition("_browser_o_")
                if not exception or (
                    exception == "original"
                    and fw.rule_id in installed
                    and f"{prefix}_browser_r_{suffix}" in installed
                ):
                    effective.append(fw)
            planned = effective
            if rule.unresolved_peers:
                unresolved.update(_mac(m) for m in (rule.from_device, rule.to_device))
        else:
            try:
                planned = await _stored_firewall_records(
                    rule.firewall_rule_ids, primary_only=primary_only
                )
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"reachability: firewall records unavailable: {exc}")
                ctx_notes.add("connection_rules_unknown")
                continue
        out.extend(
            mac_rules_from_firewall_rules(
                planned,
                rule_id=rule.rule_id,
                intended={
                    _mac(rule.from_device): rule.to_device,
                    _mac(rule.to_device): rule.from_device,
                },
            )
        )
    return out, unresolved


async def _gather_pinholes(zone_manager: Any, notes: set[str]) -> list[PinholeGrant]:
    grants: list[PinholeGrant] = []

    printer_mgr = getattr(zone_manager, "_print_mode_manager", None)
    if printer_mgr is not None:
        try:
            from .printing.firewall_extension import (
                _emit_pinhole_rules_v4 as _emit_printer_v4,
            )
            from .printing.firewall_extension import (
                pinhole_ports_from_config as _printer_ports,
            )

            mode = printer_mgr.current_mode()
            if mode == "privacy":
                targets, consumers = await printer_mgr._collect_printer_devices(
                    extra_pins=printer_mgr.emitted_target_pins()
                )
                grants.extend(
                    pinhole_grants_from_argv(
                        _emit_printer_v4(
                            mode=mode,
                            targets=targets,
                            consumers=consumers,
                            pinhole_ports=_printer_ports(),
                        ),
                        "printer",
                    )
                )
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"reachability: printer pinholes unavailable: {exc}")
            notes.add("printer_pinholes_unknown")

    camera_mgr = getattr(zone_manager, "_camera_mode_manager", None)
    if camera_mgr is not None:
        try:
            from .cameras.firewall_extension import _emit_pinhole_rules as _emit_camera
            from .cameras.firewall_extension import (
                pinhole_ports_from_config as _camera_ports,
            )
            from .cameras.firewall_extension import (
                recorder_discovery_from_config as _camera_discovery,
            )

            mode = camera_mgr.current_mode()
            if mode != "disabled":
                cameras, recorders = await camera_mgr.collect_devices(
                    extra_pins=camera_mgr.emitted_target_pins()
                )
                grants.extend(
                    pinhole_grants_from_argv(
                        _emit_camera(
                            family="ipv4",
                            mode=mode,
                            cameras=cameras,
                            recorders=recorders,
                            pinhole_ports=_camera_ports(),
                            allow_recorder_discovery=_camera_discovery(),
                        ),
                        "camera",
                    )
                )
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"reachability: camera pinholes unavailable: {exc}")
            notes.add("camera_pinholes_unknown")
    return grants


async def _gather_isolation_macs(zone_manager: Any, notes: set[str]) -> set[str]:
    firewall_service = getattr(zone_manager, "firewall_service", None)
    if firewall_service is not None:
        try:
            return set(await firewall_service.collect_isolation_macs())
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"reachability: isolation set unavailable: {exc}")
    notes.add("isolation_unknown")
    return set()


async def build_reachability_context(
    *, peer_macs: frozenset[str] | None = None, wan_only: bool = False
) -> ReachabilityContext:
    from ..core.admin_state import is_admin_configured
    from .ui.network_map import network_map_service
    from .zones.manager import zone_manager

    notes: set[str] = {"derived_from_policy_model"}
    enforced = bool(await is_admin_configured())

    zones: dict[str, ZonePolicy] = {}
    for zone_id, zone in (getattr(zone_manager, "zones", None) or {}).items():
        zones[zone_id] = ZonePolicy(
            zone_id=zone_id,
            internet_access=bool(getattr(zone, "internet_access", True)),
            inter_zone_access=dict(getattr(zone, "inter_zone_access", {}) or {}),
        )
    if enforced and not zones:
        notes.add("zones_unavailable")

    devices = await network_map_service.get_filtered_devices(None, None, True)
    if peer_macs is not None:
        peer_macs = frozenset(_mac(mac) for mac in peer_macs)
    peers: dict[str, PeerInfo] = {}
    for device in devices:
        mac = _mac(device.mac_address)
        if not mac or mac in peers or (peer_macs is not None and mac not in peer_macs):
            continue
        infra = device.zone == INFRASTRUCTURE_ZONE
        enforced_zone: str | None = None
        if device.ip_address and not infra and zones:
            try:
                enforced_zone = await zone_manager.get_zone_for_ip(device.ip_address)
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"reachability: zone lookup failed for {mac}: {exc}")
        peers[mac] = PeerInfo(
            mac=mac,
            name=device.name,
            ip=device.ip_address,
            recorded_zone=device.zone,
            enforced_zone=enforced_zone,
            infrastructure=infra,
        )

    isolated: set[str] = set()
    browser_only: set[str] = set()
    rules: list[MacRule] = []
    unresolved: set[str] = set()
    pinholes: list[PinholeGrant] = []
    if enforced:
        if wan_only:
            async with asyncio.TaskGroup() as reads:
                isolation_read = reads.create_task(
                    _gather_isolation_macs(zone_manager, notes)
                )
                rule_read = reads.create_task(_gather_rules(notes, primary_only=True))
            isolated = isolation_read.result()
            rules, unresolved = rule_read.result()
        else:
            isolated = await _gather_isolation_macs(zone_manager, notes)
        from .browser.mode_manager import get_browser_only_manager

        browser_manager = get_browser_only_manager()
        if browser_manager is not None:
            browser_only = set(browser_manager.enforced_macs())
        else:
            notes.add("browser_only_unknown")
        if not wan_only:
            rules, unresolved = await _gather_rules(notes)
            pinholes = await _gather_pinholes(zone_manager, notes)

    return ReachabilityContext(
        enforced=enforced,
        zones=zones,
        peers=peers,
        isolated=frozenset(isolated),
        browser_only=frozenset(browser_only),
        rules=rules,
        pinholes=pinholes,
        notes=notes,
        unresolved_rule_devices=frozenset(unresolved),
        internet_plan=_internet_plan() if enforced else None,
    )


def _internet_plan() -> Any:
    try:
        from .internet_access.service import last_plan

        plan = last_plan()
        return plan if plan is not None and plan.any_rule else None
    except Exception:  # noqa: BLE001
        return None


__all__ = [
    "DeviceReachabilityResponse",
    "MacRule",
    "PeerInfo",
    "PinholeGrant",
    "ReachabilityContext",
    "ReachabilityInternet",
    "ReachabilityPath",
    "ReachabilityReason",
    "ZonePolicy",
    "build_reachability_context",
    "compute_device_reachability",
    "evaluate_internet",
    "evaluate_path",
    "mac_rules_from_firewall_rules",
    "pinhole_grants_from_argv",
    "zone_forward_verdict",
]
