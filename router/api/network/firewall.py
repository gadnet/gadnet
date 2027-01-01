#!/usr/bin/env python3

import asyncio
import ipaddress
import os
import re
import subprocess
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import uuid4

from api.infrastructure.validation.validators.unified import (
    MAC_PATTERN,
    validate_ip_address,
    validate_mac_address,
)

from ..auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from ..core.config import _get_system_value, get_config
from ..core.database import db
from ..core.exceptions import NetworkError, ValidationError
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from .certificate_grants import (
    GRANT_JOURNAL_PREFIX,
    GRANT_MOVE_PREFIX,
    GRANT_RETIRE_PREFIX,
    certificate_grant_members_confirmed,
    certificate_grant_replay_allowed,
    complete_certificate_retirement,
    grant_journal,
    managed_grant_token,
    parse_certificate_retirement,
    parse_grant_journal,
    prepare_certificate_retirement,
    prune_certificate_grant,
    prune_certificate_retirement,
)
from .certificate_ip_migration import CertificateIPMigration

from .firewall_models import (  # noqa: E402
    _DANGEROUS_RULE_CHARS,
    VALID_CIDR_PATTERN,
    VALID_INTERFACE_PATTERN,
    VALID_IP_PATTERN,
    VALID_PORT_PATTERN,
    VALID_PROTOCOL_PATTERN,
    FirewallAction,
    FirewallChain,
    FirewallRule,
    ZoneConfig,
)
from .firewall_nft import (
    FirewallNftMixin,
    in_batch,
)
from .services.topology_detector import (
    TOPOLOGY_REDIS_KEY,
    TOPOLOGY_RUNTIME_FILE,
    NetworkTopology,
)
from .zones.manager import DEFAULT_ZONE_INTER_ACCESS

_NETWORK_MODES = ("flat", "vlan")
_topology_verdict_cache: dict[str, str | None] = {"mode": None}


def _explicit_network_mode() -> str | None:
    mode = str(_get_system_value("NETWORK_MODE", "auto") or "auto").strip().lower()
    return mode if mode in _NETWORK_MODES else None


def _local_topology_mode() -> str | None:
    from .zones import zone_manager

    topology = getattr(zone_manager, "live_topology", None)
    return topology.value if isinstance(topology, NetworkTopology) else None


def _read_runtime_topology_mode(runtime_file: str | None = None) -> str | None:
    try:
        with open(runtime_file or TOPOLOGY_RUNTIME_FILE, encoding="utf-8") as fh:
            mode = fh.read().strip().lower()
    except (OSError, UnicodeError):
        return None
    return mode if mode in _NETWORK_MODES else None


def read_persisted_topology_verdict(runtime_file: str | None = None) -> str | None:
    return (
        _local_topology_mode()
        or _read_runtime_topology_mode(runtime_file)
        or _topology_verdict_cache["mode"]
    )


def _probe_network_mode_from_bridges() -> str:
    return "flat" if os.path.exists("/sys/class/net/br-lan") else "vlan"


async def resolve_network_mode() -> str:
    explicit = _explicit_network_mode()
    if explicit:
        return explicit
    applied = _local_topology_mode()
    if applied is not None:
        return applied
    runtime = await asyncio.to_thread(_read_runtime_topology_mode)
    applied = _local_topology_mode()
    if applied is not None:
        return applied
    if runtime is not None:
        return runtime
    try:
        data = await db.get(TOPOLOGY_REDIS_KEY)
        applied = _local_topology_mode()
        if applied is not None:
            return applied
        mode = (
            str(data.get("mode", "")).strip().lower() if isinstance(data, dict) else ""
        )
        if mode in _NETWORK_MODES:
            _topology_verdict_cache["mode"] = mode
            return mode
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            "NM-25: topology verdict unavailable from Redis (%s); using fallbacks",
            exc,
        )
    persisted = await asyncio.to_thread(read_persisted_topology_verdict)
    if persisted:
        return persisted
    return _probe_network_mode_from_bridges()


UNZONED_SRC_LOG_PREFIX = "UNZONED_SRC: "
UNZONED_SRC_COMMENT = "gadnet:fw:unzoned"
UNZONED_SRC_EXEMPT_COMMENT = "gadnet:fw:unzoned_exempt"

DNS_COMPAT_TARGET_CHAIN = "GADNET_DNS_TARGET"


def unzoned_source_exempt_rule(ip: str, mac: str) -> list[str] | None:
    validated_ip = validate_ip_address(ip, allow_private=True)
    validated_mac = validate_mac_address(mac) if mac else None
    if not validated_ip or not validated_mac:
        return None
    return [
        "-s",
        validated_ip,
        "-m",
        "mac",
        "--mac-source",
        validated_mac,
        "-m",
        "comment",
        "--comment",
        UNZONED_SRC_EXEMPT_COMMENT,
        "-j",
        "RETURN",
    ]


def compute_unzoned_ranges(
    subnet: str,
    router_ip: str,
    zone_ranges: list[tuple[str, str]],
    setup_pool: tuple[str, str] | None,
) -> list[tuple[str, str]]:
    try:
        net = ipaddress.IPv4Network(subnet, strict=False)
    except ValueError:
        return []
    first = int(net.network_address) + 1
    last = int(net.broadcast_address) - 1
    if last < first:
        return []

    claimed: list[tuple[int, int]] = []

    def _claim(a: str | None, b: str | None) -> None:
        try:
            lo, hi = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
        except (ValueError, TypeError):
            return
        if lo > hi:
            lo, hi = hi, lo
        claimed.append((lo, hi))

    for start, end in zone_ranges:
        _claim(start, end)
    if setup_pool:
        _claim(*setup_pool)
    _claim(router_ip, router_ip)

    claimed.sort()
    gaps: list[tuple[str, str]] = []
    cursor = first
    for lo, hi in claimed:
        if hi < cursor:
            continue
        if lo > cursor:
            gap_end = min(lo - 1, last)
            if gap_end >= cursor:
                gaps.append(
                    (
                        str(ipaddress.IPv4Address(cursor)),
                        str(ipaddress.IPv4Address(gap_end)),
                    )
                )
        cursor = max(cursor, hi + 1)
        if cursor > last:
            break
    if cursor <= last:
        gaps.append(
            (str(ipaddress.IPv4Address(cursor)), str(ipaddress.IPv4Address(last)))
        )
    return gaps


FLAT_MODE_ZONE_CHAIN_RESULT = "zone-chain"


def _internet_policy_active() -> bool:
    try:
        from .internet_access.service import any_rule_rendered

        return any_rule_rendered()
    except Exception:  # noqa: BLE001
        return False


class _IptablesCleanupRejected(NetworkError):
    pass


class FirewallManager(FirewallNftMixin):

    def __init__(self):
        self._zones = None

        self.last_init_error: str | None = None

        self._operation_lock = asyncio.Lock()
        self._rule_locks = {}
        self._rule_locks_lock = asyncio.Lock()

        self.valid_interface_pattern = VALID_INTERFACE_PATTERN
        self.valid_mac_pattern = MAC_PATTERN
        self.valid_protocol_pattern = VALID_PROTOCOL_PATTERN
        self.valid_port_pattern = VALID_PORT_PATTERN
        self.valid_ip_pattern = VALID_IP_PATTERN
        self.valid_cidr_pattern = VALID_CIDR_PATTERN

        self.dangerous_patterns = [
            re.compile(r";\s*rm\s"),
            re.compile(r";\s*dd\s"),
            re.compile(r"`[^`]*`"),
            re.compile(r"\$\([^)]*\)"),
            re.compile(r">\s*/dev/"),
            re.compile(r"<\s*/dev/"),
            re.compile(r"\|\s*nc\s"),
            re.compile(r"\|\s*netcat\s"),
            re.compile(r"--exec"),
            re.compile(r"--system"),
        ]

        self._rule_operation_times = []
        self._max_operations_per_minute = _get_system_value(
            "FW_RULE_OPS_PER_MINUTE", 300, int
        )

    @property
    def enabled(self) -> bool:
        try:
            return get_config().network.ENABLE_DYNAMIC_FIREWALL
        except (RuntimeError, AttributeError):
            return False

    @property
    def zones(self) -> dict[str, ZoneConfig]:
        if self._zones is None:
            self._zones = self._init_zones()
        return self._zones

    @zones.setter
    def zones(self, value: dict[str, ZoneConfig]):
        self._zones = value

    async def _get_rule_lock(self, rule_id: str) -> asyncio.Lock:
        async with self._rule_locks_lock:
            if rule_id not in self._rule_locks:
                self._rule_locks[rule_id] = asyncio.Lock()
            return self._rule_locks[rule_id]

    def _is_flat_mode(self) -> bool:
        explicit = _explicit_network_mode()
        if explicit:
            return explicit == "flat"
        persisted = read_persisted_topology_verdict()
        if persisted:
            return persisted == "flat"
        return _probe_network_mode_from_bridges() == "flat"

    def _init_zones(self) -> dict[str, ZoneConfig]:
        try:
            from api.network.zones.manager import zone_manager

            if zone_manager.zones:
                flat_mode = self._is_flat_mode()
                router_subnet = (
                    _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
                    if flat_mode
                    else None
                )
                zones: dict[str, ZoneConfig] = {}
                for zone_id, nz in zone_manager.zones.items():
                    cfg_kwargs = nz.to_firewall_zone_config(
                        flat_mode=flat_mode, router_subnet=router_subnet
                    )
                    cfg_kwargs["default_action"] = FirewallAction(
                        cfg_kwargs["default_action"]
                    )
                    zones[zone_id] = ZoneConfig(**cfg_kwargs)
                return zones
        except Exception as e:
            get_module_logger(__name__).debug(
                f"ZoneManager not available for firewall zone init ({e}); using defaults"
            )

        try:
            cfg = get_config()
        except RuntimeError:
            get_module_logger(__name__).warning(
                "Configuration not initialized, returning empty zones"
            )
            return {}

        flat_mode = self._is_flat_mode()
        if flat_mode:
            get_module_logger(__name__).info(
                "Flat mode detected: all firewall zones use br-lan interface"
            )

        def _iface(zone: str) -> str:
            default = _get_system_value(f"{zone.upper()}_BRIDGE", f"br-{zone}")
            return "br-lan" if flat_mode else default

        router_subnet = _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")

        def _subnet(zone_default: str) -> str:
            return router_subnet if flat_mode else zone_default

        def _flat_range(
            start_attr: str, end_attr: str
        ) -> tuple[str | None, str | None]:
            if not flat_mode:
                return (None, None)
            return (
                getattr(cfg.network, start_attr, None),
                getattr(cfg.network, end_attr, None),
            )

        return {
            "trusted": ZoneConfig(
                zone_name="trusted",
                interface=_iface("trusted"),
                subnet=_subnet(_get_system_value("TRUSTED_SUBNET", "192.168.20.0/24")),
                vlan_id=cfg.network.TRUSTED_VLAN,
                allowed_protocols=["tcp", "udp", "icmp"],
                default_action=FirewallAction.ACCEPT,
                inter_zone_access=dict(DEFAULT_ZONE_INTER_ACCESS["trusted"]),
                flat_mode_ip_start=_flat_range(
                    "FLAT_TRUSTED_IP_START", "FLAT_TRUSTED_IP_END"
                )[0],
                flat_mode_ip_end=_flat_range(
                    "FLAT_TRUSTED_IP_START", "FLAT_TRUSTED_IP_END"
                )[1],
            ),
            "guest": ZoneConfig(
                zone_name="guest",
                interface=_iface("guest"),
                subnet=_subnet(_get_system_value("GUEST_SUBNET", "192.168.25.0/24")),
                vlan_id=cfg.network.GUEST_VLAN,
                allowed_protocols=["tcp", "udp"],
                default_action=FirewallAction.DROP,
                inter_zone_access=dict(DEFAULT_ZONE_INTER_ACCESS["guest"]),
                flat_mode_ip_start=_flat_range(
                    "FLAT_GUEST_IP_START", "FLAT_GUEST_IP_END"
                )[0],
                flat_mode_ip_end=_flat_range(
                    "FLAT_GUEST_IP_START", "FLAT_GUEST_IP_END"
                )[1],
            ),
            "iot": ZoneConfig(
                zone_name="iot",
                interface=_iface("iot"),
                subnet=_subnet(_get_system_value("IOT_SUBNET", "192.168.30.0/24")),
                vlan_id=cfg.network.IOT_VLAN,
                allowed_protocols=["tcp", "udp"],
                default_action=FirewallAction.DROP,
                inter_zone_access=dict(DEFAULT_ZONE_INTER_ACCESS["iot"]),
                flat_mode_ip_start=_flat_range("FLAT_IOT_IP_START", "FLAT_IOT_IP_END")[
                    0
                ],
                flat_mode_ip_end=_flat_range("FLAT_IOT_IP_START", "FLAT_IOT_IP_END")[1],
            ),
            "isolation": ZoneConfig(
                zone_name="isolation",
                interface=_iface("isolation"),
                subnet=_subnet(
                    _get_system_value("ISOLATION_SUBNET", "192.168.10.0/24")
                ),
                vlan_id=cfg.network.ISOLATED_VLAN,
                allowed_protocols=[],
                default_action=FirewallAction.DROP,
                inter_zone_access=dict(DEFAULT_ZONE_INTER_ACCESS["isolation"]),
                flat_mode_ip_start=_flat_range(
                    "FLAT_ISOLATION_IP_START", "FLAT_ISOLATION_IP_END"
                )[0],
                flat_mode_ip_end=_flat_range(
                    "FLAT_ISOLATION_IP_START", "FLAT_ISOLATION_IP_END"
                )[1],
            ),
            "admin": ZoneConfig(
                zone_name="admin",
                interface=_iface("admin"),
                subnet=_subnet(_get_system_value("ADMIN_SUBNET", "192.168.5.0/24")),
                vlan_id=cfg.network.ADMIN_VLAN,
                allowed_protocols=["tcp", "udp", "icmp"],
                default_action=FirewallAction.ACCEPT,
                inter_zone_access=dict(DEFAULT_ZONE_INTER_ACCESS["admin"]),
                flat_mode_ip_start=_flat_range(
                    "FLAT_ADMIN_IP_START", "FLAT_ADMIN_IP_END"
                )[0],
                flat_mode_ip_end=_flat_range(
                    "FLAT_ADMIN_IP_START", "FLAT_ADMIN_IP_END"
                )[1],
            ),
        }

    def refresh_zones(self) -> None:
        self._zones = None

    async def refresh_dns_zone_inputs(self) -> None:
        if not self.enabled:
            return
        config = get_config()
        network = config.network
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            self.refresh_zones()
            wan = self._validate_interface(network.WAN_INTERFACE)
            await self._apply_dns_policy_front_rules(network.ROUTER_IP, wan)

    def assert_inter_zone_symmetry(self) -> None:
        zones = self.zones
        zone_names = set(zones.keys())
        for zone_name, zone_cfg in zones.items():
            other_names = zone_names - {zone_name}
            access_keys = set(zone_cfg.inter_zone_access.keys())
            missing = other_names - access_keys
            if missing:
                raise RuntimeError(
                    f"inter_zone_access matrix is incomplete for zone "
                    f"{zone_name!r}: missing entries for {sorted(missing)}. "
                    "Every zone must declare a True/False access decision for "
                    "every other zone (defaults are not allowed — they hide "
                    "policy intent)."
                )

    async def _count_installed_rules(self, family: str) -> int:
        return await self._nft_count_rules()

    async def _replay_netmap_rules(self, *, quiet: bool = False) -> int:
        replayed = 0
        scanned = 0
        cursor = 0
        try:
            while True:
                cursor, batch = await db.scan(
                    cursor=cursor, match="firewall_rule:netmap_*", count=100
                )
                for key in batch:
                    scanned += 1
                    try:
                        data = await db.get(key)
                        if not data or not isinstance(data, dict):
                            get_module_logger(__name__).warning(
                                f"Netmap replay: skipping {key} — not a dict"
                            )
                            continue
                        rule = FirewallRule(**data)
                        if rule.action == FirewallAction.ACCEPT and not rule.dest_ip:
                            get_module_logger(__name__).warning(
                                f"Netmap replay: skipping unscoped legacy ACCEPT "
                                f"{key}; it is re-rendered with a destination by "
                                f"the connection-rule scope reconcile"
                            )
                            continue
                        if await self._apply_rule(rule):
                            replayed += 1
                        else:
                            get_module_logger(__name__).warning(
                                f"Netmap replay: _apply_rule returned False for {key}"
                            )
                    except Exception as per_rule_exc:
                        get_module_logger(__name__).error(
                            f"Netmap replay: error replaying {key}: {per_rule_exc}"
                        )
                if cursor == 0:
                    break

            if quiet:
                get_module_logger(__name__).debug(
                    f"Netmap replay (repair): {replayed}/{scanned} rules present"
                )
                return replayed
            get_module_logger(__name__).info(
                f"Netmap replay finished: {replayed}/{scanned} rules reinstalled"
            )
            try:
                await audit_logger.log_security_event(
                    event_type="firewall_netmap_replay",
                    username="system",
                    severity="medium",
                    details={"scanned": scanned, "replayed": replayed},
                )
            except Exception as audit_exc:  # pragma: no cover
                get_module_logger(__name__).debug(
                    f"Netmap replay audit emit failed: {audit_exc}"
                )
        except Exception as e:
            get_module_logger(__name__).error(f"Netmap replay top-level failure: {e}")
        return replayed

    def _is_flat_lan_grant(self, rule: FirewallRule) -> bool:
        return (
            rule.chain == FirewallChain.FORWARD
            and rule.action == FirewallAction.ACCEPT
            and bool(rule.source_mac)
            and rule.interface_out == "br-lan"
            and not rule.dest_ip
            and not rule.dest_port
            and self._is_flat_mode()
        )

    async def _retire_flat_lan_grant(self, key: str, rule: FirewallRule) -> None:
        try:
            await self._remove_rule(rule)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(f"retire {key}: not live ({exc})")
        await db.delete(key)
        get_module_logger(__name__).warning(
            f"Retired flat-mode whole-LAN grant {rule.rule_id} "
            f"(mac {rule.source_mac}); zone chains now decide"
        )

    async def _replay_persisted_rules(self) -> int:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            await self._recover_certificate_grants()
            return await self._replay_persisted_rules_locked()

    async def _recover_certificate_retirements(self) -> None:
        cursor = 0
        try:
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match=f"{GRANT_RETIRE_PREFIX}*", count=100
                )
                for key in keys:
                    try:
                        value = await db.get(key)
                        if (
                            value is None
                            and await db.confirm_durable_value(key, None) is True
                        ):
                            continue
                        rule_id = key.removeprefix(GRANT_RETIRE_PREFIX)
                        rule = parse_certificate_retirement(rule_id, value)
                        if (
                            rule is None
                            or await db.confirm_durable_value(key, value) is not True
                        ):
                            get_module_logger(__name__).warning(
                                "Certificate retirement unconfirmed: %s", key
                            )
                            continue
                        if not await certificate_grant_members_confirmed(db, [rule]):
                            get_module_logger(__name__).warning(
                                "Certificate retirement preserves changed record: %s",
                                key,
                            )
                            continue
                        if in_batch():
                            if await self._remove_rule(rule) is not True:
                                get_module_logger(__name__).warning(
                                    "Certificate staged retirement incomplete: %s", key
                                )
                        else:
                            await self._retire_certificate_rule_locked(rule_id)
                    except Exception as exc:
                        get_module_logger(__name__).error(
                            "Certificate retirement recovery failed for %s: %s",
                            key,
                            exc,
                        )
                if cursor == 0:
                    break
        except Exception as exc:
            get_module_logger(__name__).error(
                "Certificate retirement recovery scan failed: %s", exc
            )

    async def _recover_certificate_ip_moves(self) -> None:
        cursor = 0
        migration = CertificateIPMigration(db, self)
        try:
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match=f"{GRANT_MOVE_PREFIX}*", count=100
                )
                for key in keys:
                    try:
                        plan = await migration.load(key.removeprefix(GRANT_MOVE_PREFIX))
                        if plan is not None:
                            await migration.recover(plan, batch=in_batch())
                    except Exception as exc:
                        get_module_logger(__name__).error(
                            "Certificate IP recovery pending for %s: %s", key, exc
                        )
                if cursor == 0:
                    break
        except Exception as exc:
            get_module_logger(__name__).error(
                "Certificate IP recovery scan failed: %s", exc
            )

    async def _recover_certificate_grants(self) -> None:
        await self._recover_certificate_ip_moves()
        await self._recover_certificate_retirements()
        cursor = 0
        try:
            while True:
                cursor, keys = await db.scan(
                    cursor=cursor, match=f"{GRANT_JOURNAL_PREFIX}*", count=100
                )
                for key in keys:
                    try:
                        token = key.removeprefix(GRANT_JOURNAL_PREFIX)
                        value = await db.get(key)
                        parsed = parse_grant_journal(token, value)
                        if (
                            parsed is None
                            or await db.confirm_durable_value(key, value) is not True
                        ):
                            get_module_logger(__name__).warning(
                                "Certificate grant journal unconfirmed: %s", key
                            )
                            continue
                        state, rules = parsed
                        if state == "active":
                            await prune_certificate_grant(db, rules[0].rule_id)
                            continue
                        if not await certificate_grant_members_confirmed(db, rules):
                            get_module_logger(__name__).warning(
                                "Certificate grant cleanup preserves changed records: %s",
                                key,
                            )
                            continue
                        if in_batch():
                            for rule in rules:
                                await self._remove_rule(rule)
                        elif await self._rollback_certificate_grant(rules):
                            await self._delete_certificate_grant_journal(key)
                    except Exception as exc:
                        get_module_logger(__name__).error(
                            "Certificate grant recovery incomplete for %s: %s", key, exc
                        )
                if cursor == 0:
                    break
        except Exception as exc:
            get_module_logger(__name__).error(
                "Certificate grant recovery scan failed: %s", exc
            )

    async def _replay_persisted_rules_locked(self) -> int:
        replayed = 0
        scanned = 0
        cursor = 0
        try:
            while True:
                cursor, batch = await db.scan(
                    cursor=cursor, match="firewall_rule:*", count=200
                )
                for key in batch:
                    if key.startswith("firewall_rule:netmap_"):
                        continue
                    scanned += 1
                    try:
                        data = await db.get(key)
                        if not data or not isinstance(data, dict):
                            get_module_logger(__name__).warning(
                                f"Persisted-rules replay: skipping {key} — not a dict"
                            )
                            continue
                        rule = FirewallRule(**data)
                        if not await certificate_grant_replay_allowed(db, rule, data):
                            get_module_logger(__name__).warning(
                                "Certificate grant not active or unconfirmed: %s", key
                            )
                            continue
                        if self._is_flat_lan_grant(rule):
                            await self._retire_flat_lan_grant(key, rule)
                            continue
                        if await self._apply_rule(rule):
                            replayed += 1
                            await self._register_replayed_cert_input_grant(rule)
                    except Exception as per_rule_exc:
                        get_module_logger(__name__).error(
                            f"Persisted-rules replay: error on {key}: {per_rule_exc}"
                        )
                if cursor == 0:
                    break

            get_module_logger(__name__).info(
                f"Persisted-rules replay finished: {replayed}/{scanned} reinstalled"
            )
            try:
                await audit_logger.log_security_event(
                    event_type="firewall_persisted_replay",
                    username="system",
                    severity="medium",
                    details={"scanned": scanned, "replayed": replayed},
                )
            except Exception as audit_exc:  # pragma: no cover
                get_module_logger(__name__).debug(
                    f"Persisted-rules replay audit emit failed: {audit_exc}"
                )
        except Exception as e:
            get_module_logger(__name__).error(
                f"Persisted-rules replay top-level failure: {e}"
            )
        return replayed

    async def initialize_firewall(self):
        if not self.enabled:
            get_module_logger(__name__).info("Dynamic firewall disabled")
            return

        async with security_lock(IPS_MUTATION_LOCK_KEY):
            await self._nft_initialize_firewall()
            await self._recover_certificate_grants()

    @staticmethod
    def rule_result_ok(result: object) -> bool:
        return (
            isinstance(result, str)
            and bool(result)
            and result != "disabled"
            and not result.startswith("error:")
        )

    async def add_device_rule(
        self,
        mac_address: str,
        zone: str,
        action: FirewallAction = FirewallAction.ACCEPT,
        duration_hours: float | None = None,
        created_by: str = "system",
    ) -> str:
        try:
            if not self.enabled:
                get_module_logger(__name__).info(
                    "Dynamic firewall disabled, skipping rule addition"
                )
                return "disabled"

            normalized_mac = mac_address.replace("-", ":")
            if not self.valid_mac_pattern.match(normalized_mac):
                raise ValidationError(f"Invalid MAC address format: {mac_address}")

            if any(
                char in mac_address
                for char in [";", "&", "|", "`", "$", "(", ")", "<", ">"]
            ):
                raise ValidationError(
                    f"MAC address contains invalid characters: {mac_address}"
                )

            if zone not in self.zones:
                raise ValidationError(f"Invalid zone: {zone}")

            if action == FirewallAction.ACCEPT and self._is_flat_mode():
                get_module_logger(__name__).info(
                    f"Flat mode: no per-device ACCEPT for {mac_address} -> {zone}; "
                    f"the {zone} zone chain decides by address range"
                )
                return FLAT_MODE_ZONE_CHAIN_RESULT

            rule_id = f"device_{mac_address.replace(':', '')}_{zone}_{int(datetime.now(UTC).timestamp())}"

            expires_at = None
            if duration_hours:
                expires_at = datetime.now(UTC) + timedelta(hours=duration_hours)

            rule = FirewallRule(
                rule_id=rule_id,
                chain=FirewallChain.FORWARD,
                action=action,
                source_mac=mac_address,
                interface_out=self.zones[zone].interface,
                comment=f"Device access to {zone} zone",
                temporary=duration_hours is not None,
                expires_at=expires_at,
                created_at=datetime.now(UTC),
                created_by=created_by,
            )

            success = await self._apply_rule(rule)
            if not success:
                raise NetworkError("Failed to apply firewall rule")

            await db.set(f"firewall_rule:{rule_id}", rule.model_dump())

            get_module_logger(__name__).info(
                f"Added firewall rule for device {mac_address} to {zone} zone"
            )
            await audit_logger.log_security_event(
                event_type="firewall_rule_added",
                username=created_by,
                details={
                    "rule_id": rule_id,
                    "chain": rule.chain.value,
                    "action": rule.action.value,
                    "source_mac": mac_address,
                    "zone": zone,
                    "temporary": rule.temporary,
                    "expires_at": expires_at.isoformat() if expires_at else None,
                },
                severity="medium",
            )
            return rule_id

        except (ValidationError, NetworkError) as e:
            get_module_logger(__name__).error(f"Error adding device rule: {e}")
            return f"error:{e!s}"
        except (OSError, subprocess.SubprocessError) as e:
            get_module_logger(__name__).error(f"System error adding device rule: {e}")
            return f"error:system:{e!s}"
        except Exception as e:
            get_module_logger(__name__).error(
                f"Unexpected error adding device rule ({type(e).__name__}): {e}"
            )
            return f"error:{e!s}"

    async def _supersede_by_reference(self, reference_id: str, rule_id: str) -> None:
        ref_key = f"firewall_ref:{reference_id}"
        try:
            ref_rules = await db.get(ref_key) or []
        except Exception as read_err:
            get_module_logger(__name__).warning(
                f"Could not read {ref_key} for supersede: {read_err}"
            )
            ref_rules = []
        survivors: list[str] = []
        for stale_rule_id in ref_rules:
            if stale_rule_id == rule_id:
                continue
            try:
                if await self.remove_rule_by_id(stale_rule_id):
                    get_module_logger(__name__).info(
                        f"Superseded firewall rule {stale_rule_id} "
                        f"(reference {reference_id})"
                    )
                else:
                    survivors.append(stale_rule_id)
                    get_module_logger(__name__).warning(
                        f"Superseded firewall rule {stale_rule_id} could not "
                        f"be removed; keeping it under reference {reference_id}"
                    )
            except Exception as cleanup_err:
                survivors.append(stale_rule_id)
                get_module_logger(__name__).warning(
                    f"Failed to retire superseded firewall rule "
                    f"{stale_rule_id}: {cleanup_err}"
                )
        try:
            await db.set(ref_key, [*survivors, rule_id])
        except Exception as write_err:
            get_module_logger(__name__).warning(
                f"Could not record {ref_key} -> {rule_id}: {write_err}"
            )

    @staticmethod
    def _cert_input_reference(rule_id: str) -> str | None:
        parts = rule_id.split("_")
        if len(parts) >= 4 and parts[0] == "cert" and parts[1] == "admin":
            return f"cert_admin_input_{parts[2]}"
        return None

    async def _register_replayed_cert_input_grant(self, rule: FirewallRule) -> None:
        reference_id = self._cert_input_reference(rule.rule_id)
        if reference_id is None:
            return
        ref_key = f"firewall_ref:{reference_id}"
        try:
            ref_rules = list(await db.get(ref_key) or [])
            if rule.rule_id in ref_rules:
                return
            await db.set(ref_key, [*ref_rules, rule.rule_id])
            get_module_logger(__name__).info(
                f"Persisted-rules replay: registered {rule.rule_id} "
                f"under {reference_id}"
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"Persisted-rules replay: could not register {rule.rule_id} "
                f"under {reference_id}: {exc}"
            )

    async def _certificate_input_move_template(
        self, candidates: list[str], old_ip: str
    ) -> FirewallRule | None:
        for rule_id in candidates:
            data = await db.get(f"firewall_rule:{rule_id}")
            if (
                isinstance(data, dict)
                and data.get("source_ip") == old_ip
                and data.get("chain") == FirewallChain.INPUT.value
            ):
                candidate = FirewallRule(**data)
                if candidate.rule_id != rule_id:
                    continue
                if await certificate_grant_replay_allowed(db, candidate, data):
                    return candidate
        return None

    async def _move_certificate_input_grant(
        self,
        forward_rule_id: str,
        old_ip: str,
        new_ip: str,
        certificate_serial: str | None = None,
    ) -> str | None:
        parts = forward_rule_id.split("_")
        if len(parts) < 4 or parts[0] != "cert" or parts[1] == "admin":
            return None
        serial16 = parts[1]
        reference_id = f"cert_admin_input_{serial16}"
        cert_rules_key = (
            f"firewall_cert_rules:{certificate_serial}" if certificate_serial else None
        )
        try:
            candidates = list(await db.get(f"firewall_ref:{reference_id}") or [])
            cert_rules: list[str] = []
            if cert_rules_key:
                cert_rules = list(await db.get(cert_rules_key) or [])
                for rid in cert_rules:
                    if rid.startswith("cert_admin_") and rid not in candidates:
                        candidates.append(rid)

            template = await self._certificate_input_move_template(candidates, old_ip)
            if template is None:
                get_module_logger(__name__).debug(
                    f"CERT-FW: no INPUT grant for {old_ip} under {reference_id}"
                )
                return None

            ts = int(datetime.now(UTC).timestamp())
            new_id = f"cert_admin_{serial16}_{ts}"
            while new_id in candidates:
                ts += 1
                new_id = f"cert_admin_{serial16}_{ts}"
            new_rule = template.model_copy(
                update={
                    "rule_id": new_id,
                    "source_ip": new_ip,
                    "comment": (
                        template.comment.replace(old_ip, new_ip)
                        if template.comment
                        else None
                    ),
                    "created_at": datetime.now(UTC),
                }
            )
            if not await self._apply_rule(new_rule):
                get_module_logger(__name__).error(
                    f"CERT-FW: failed to apply INPUT grant for {new_ip} "
                    f"({reference_id}); old grant for {old_ip} left in place"
                )
                return None
            await db.set(f"firewall_rule:{new_id}", new_rule.model_dump())

            if cert_rules_key:
                remaining: int | None = None
                if new_rule.expires_at:
                    remaining = max(
                        int((new_rule.expires_at - datetime.now(UTC)).total_seconds()),
                        60,
                    )
                updated = [rid for rid in cert_rules if rid != template.rule_id]
                updated.append(new_id)
                await db.set(cert_rules_key, updated, expire=remaining)

            await self._supersede_by_reference(reference_id, new_id)
            get_module_logger(__name__).info(
                f"CERT-FW: moved INPUT grant {template.rule_id} -> {new_id}: "
                f"{old_ip} -> {new_ip}"
            )
            return new_id
        except Exception as exc:
            get_module_logger(__name__).error(
                f"CERT-FW: INPUT grant move for {forward_rule_id} failed: {exc}",
                exc_info=True,
            )
            return None

    async def add_ip_based_rule(
        self,
        ip_address: str,
        zone: str,
        action: FirewallAction = FirewallAction.ACCEPT,
        reference_id: str = "",
        duration_hours: int | None = None,
        created_by: str = "system",
        source_mac: str | None = None,
    ) -> bool:
        try:
            if not self.enabled:
                get_module_logger(__name__).info(
                    "Dynamic firewall disabled, skipping IP-based rule"
                )
                return True

            try:
                ipaddress.ip_address(ip_address)
            except ValueError:
                raise ValidationError(f"Invalid IP address: {ip_address}")

            if any(
                char in ip_address
                for char in [";", "&", "|", "`", "$", "(", ")", "<", ">"]
            ):
                raise ValidationError(
                    f"IP address contains invalid characters: {ip_address}"
                )

            if zone not in self.zones:
                raise ValidationError(f"Invalid zone: {zone}")

            safe_ref = reference_id.replace(":", "_").replace("-", "_")
            rule_id = f"ip_{ip_address.replace('.', '_')}_{zone}_{safe_ref}_{int(datetime.now(UTC).timestamp())}"

            expires_at = None
            if duration_hours:
                expires_at = datetime.now(UTC) + timedelta(hours=duration_hours)

            rule = FirewallRule(
                rule_id=rule_id,
                chain=FirewallChain.FORWARD,
                action=action,
                source_ip=ip_address,
                source_mac=source_mac,
                interface_out=None,
                comment=f"IP access zone-{zone} ref-{reference_id}",
                temporary=duration_hours is not None,
                expires_at=expires_at,
                created_at=datetime.now(UTC),
                created_by=created_by,
            )

            success = await self._apply_rule(rule)
            if not success:
                get_module_logger(__name__).error(
                    f"Failed to apply IP-based firewall rule for {ip_address}"
                )
                return False

            await db.set(f"firewall_rule:{rule_id}", rule.model_dump())

            if reference_id:
                await self._supersede_by_reference(reference_id, rule_id)

            get_module_logger(__name__).info(
                f"Added IP-based firewall rule: {ip_address} -> {zone} ({reference_id})"
            )
            await audit_logger.log_security_event(
                event_type="firewall_rule_added",
                username=created_by,
                ip_address=ip_address,
                details={
                    "rule_id": rule_id,
                    "chain": rule.chain.value,
                    "action": rule.action.value,
                    "source_ip": ip_address,
                    "zone": zone,
                    "reference_id": reference_id,
                    "temporary": rule.temporary,
                    "expires_at": expires_at.isoformat() if expires_at else None,
                },
                severity="medium",
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error adding IP-based rule: {e}")
            return False

    async def remove_device_rule(
        self, mac_address: str, zone: str | None = None
    ) -> bool:
        async with self._operation_lock:
            try:
                if not self.enabled:
                    get_module_logger(__name__).info(
                        "Dynamic firewall disabled, skipping rule removal"
                    )
                    return True

                rule_keys = await db.keys("firewall_rule:*", user_context=None)
                removed_count = 0
                all_removed = True

                for key in rule_keys:
                    rule_data = await db.get(key)
                    if rule_data:
                        rule = FirewallRule(**rule_data)
                        if rule.source_mac == mac_address and (
                            zone is None
                            or rule.interface_out
                            == (
                                self.zones[zone].interface
                                if zone in self.zones
                                else None
                            )
                        ):

                            if await self._remove_rule_locked(rule) is not True:
                                all_removed = False
                                get_module_logger(__name__).error(
                                    f"Firewall did not confirm removal of rule "
                                    f"{rule.rule_id} for {mac_address}; "
                                    f"keeping the record"
                                )
                                continue

                            deleted = await db.delete(key)
                            if deleted is not True and await db.get(key) is not None:
                                all_removed = False
                                get_module_logger(__name__).error(
                                    "Firewall record cleanup unconfirmed for %s", key
                                )
                                continue
                            removed_count += 1

                get_module_logger(__name__).info(
                    f"Removed {removed_count} firewall rules for device {mac_address}"
                )
                if removed_count > 0:
                    await audit_logger.log_security_event(
                        event_type="firewall_rule_removed",
                        username="system",
                        details={
                            "source_mac": mac_address,
                            "zone": zone,
                            "removed_count": removed_count,
                            "complete": all_removed,
                        },
                        severity="medium",
                    )
                return all_removed

            except Exception as e:
                get_module_logger(__name__).error(f"Error removing device rule: {e}")
                return False

    async def delete_rule_by_id(self, rule_id: str) -> bool:
        return await self.remove_rule_by_id(rule_id)

    async def add_port_rule(
        self,
        port: int,
        protocol: str = "tcp",
        action: FirewallAction = FirewallAction.ACCEPT,
        source_ip: str | None = None,
        source_mac: str | None = None,
        created_by: str = "admin",
        duration_hours: float | None = None,
        reference_id: str = "",
    ) -> str:
        try:
            if not self.enabled:
                return "disabled"

            if protocol not in ["tcp", "udp"]:
                raise ValidationError("Protocol must be tcp or udp")

            if source_mac:
                normalized_mac = source_mac.replace("-", ":")
                if not self.valid_mac_pattern.match(normalized_mac):
                    raise ValidationError(f"Invalid MAC address format: {source_mac}")
                if _DANGEROUS_RULE_CHARS.intersection(source_mac):
                    raise ValidationError(
                        f"MAC address contains invalid characters: {source_mac}"
                    )
                source_mac = normalized_mac

            mac_suffix = f"_{source_mac.replace(':', '')}" if source_mac else ""
            rule_id = f"port_{protocol}_{port}{mac_suffix}_{time.time_ns()}"

            expires_at = (
                datetime.now(UTC) + timedelta(hours=duration_hours)
                if duration_hours
                else None
            )

            rule = FirewallRule(
                rule_id=rule_id,
                chain=FirewallChain.INPUT,
                action=action,
                source_ip=source_ip,
                source_mac=source_mac,
                protocol=protocol,
                dest_port=str(port),
                comment=f"Port {port}/{protocol} access"
                + (f" for {source_mac}" if source_mac else ""),
                temporary=expires_at is not None,
                expires_at=expires_at,
                created_at=datetime.now(UTC),
                created_by=created_by,
            )

            success = await self._apply_rule(rule)
            if not success:
                raise NetworkError("Failed to apply port rule")

            await db.set(f"firewall_rule:{rule_id}", rule.model_dump())

            if reference_id:
                await self._supersede_by_reference(reference_id, rule_id)

            get_module_logger(__name__).info(f"Added port rule for {port}/{protocol}")
            await audit_logger.log_security_event(
                event_type="firewall_rule_added",
                username=created_by,
                ip_address=source_ip,
                details={
                    "rule_id": rule_id,
                    "chain": rule.chain.value,
                    "action": rule.action.value,
                    "port": port,
                    "protocol": protocol,
                    "source_mac": source_mac,
                    "source_ip": source_ip,
                },
                severity="medium",
            )
            return rule_id

        except Exception as e:
            get_module_logger(__name__).error(f"Error adding port rule: {e}")
            raise NetworkError(f"Failed to add port rule: {e!s}")

    async def _apply_rule(self, rule: FirewallRule) -> bool:
        try:
            async with self._operation_lock:
                return await self._nft_apply_rule(rule)
        except (OSError, subprocess.SubprocessError) as e:
            get_module_logger(__name__).error(
                f"System error applying firewall rule: {e}"
            )
            return False
        except (ValidationError, NetworkError) as e:
            get_module_logger(__name__).error(
                f"Validation error applying firewall rule: {e}"
            )
            return False
        except Exception as e:
            get_module_logger(__name__).error(
                f"Unexpected error applying firewall rule ({type(e).__name__}): {e}"
            )
            return False

    async def _remove_rule(self, rule: FirewallRule) -> bool:
        async with self._operation_lock:
            return await self._remove_rule_locked(rule)

    async def _remove_rule_locked(self, rule: FirewallRule) -> bool:
        return await self._nft_remove_rule(rule)

    _INTERZONE_RULE_TAG = "gadnet:fw:interzone"
    _INTERZONE_DROP_TAG = "gadnet:fw:interzone-implicit-drop"

    def _validate_rule_inputs(self, rule: FirewallRule) -> bool:
        try:

            if rule.browser_exception and not (
                rule.rule_id.startswith("netmap_")
                and rule.chain == FirewallChain.FORWARD
                and rule.action == FirewallAction.ACCEPT
                and rule.family
                and rule.source_ip
                and rule.source_mac
                and rule.dest_ip
            ):
                return False

            if rule.action.value == "ACCEPT":
                if not rule.source_ip and not rule.source_mac and not rule.dest_ip:
                    get_module_logger(__name__).warning(
                        "Attempted to create overly permissive ACCEPT rule"
                    )
                    return False

            if rule.source_ip and not validate_ip_address(
                rule.source_ip, allow_private=True
            ):
                get_module_logger(__name__).warning(
                    f"Invalid source IP: {rule.source_ip}"
                )
                return False

            if rule.dest_ip and not validate_ip_address(
                rule.dest_ip, allow_private=True
            ):
                get_module_logger(__name__).warning(
                    f"Invalid destination IP: {rule.dest_ip}"
                )
                return False

            if rule.source_mac and not validate_mac_address(rule.source_mac):
                get_module_logger(__name__).warning(
                    f"Invalid MAC address: {rule.source_mac}"
                )
                return False

            if rule.protocol and not self._validate_protocol(rule.protocol):
                get_module_logger(__name__).warning(
                    f"Invalid protocol: {rule.protocol}"
                )
                return False

            if rule.source_port and not self._validate_port_range(rule.source_port):
                get_module_logger(__name__).warning(
                    f"Invalid source port: {rule.source_port}"
                )
                return False

            if rule.dest_port and not self._validate_port_range(rule.dest_port):
                get_module_logger(__name__).warning(
                    f"Invalid destination port: {rule.dest_port}"
                )
                return False

            if rule.interface_in and not self._validate_interface(rule.interface_in):
                get_module_logger(__name__).warning(
                    f"Invalid input interface: {rule.interface_in}"
                )
                return False

            if rule.interface_out and not self._validate_interface(rule.interface_out):
                get_module_logger(__name__).warning(
                    f"Invalid output interface: {rule.interface_out}"
                )
                return False

            if rule.comment and self._contains_dangerous_patterns(rule.comment):
                get_module_logger(__name__).warning(
                    f"Dangerous patterns detected in comment: {rule.comment}"
                )
                return False

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Rule validation error: {e}")
            return False

    def _check_rate_limit(self) -> bool:
        current_time = time.time()

        self._rule_operation_times = [
            t for t in self._rule_operation_times if current_time - t < 60
        ]

        if len(self._rule_operation_times) >= self._max_operations_per_minute:
            return False

        self._rule_operation_times.append(current_time)
        return True

    def _validate_port_range(self, port_str: str) -> bool:
        try:
            port_str = port_str.strip()

            if self._contains_dangerous_patterns(port_str):
                return False

            if not self.valid_port_pattern.match(port_str):
                return False

            if ":" in port_str:
                start_port, end_port = port_str.split(":")
                start = int(start_port)
                end = int(end_port)

                if start < 1 or start > 65535 or end < 1 or end > 65535:
                    return False

                if start > end:
                    return False

                if (end - start) > 1000:
                    get_module_logger(__name__).warning(
                        f"Overly broad port range: {start}-{end}"
                    )
                    return False

            else:
                port = int(port_str)
                if port < 1 or port > 65535:
                    return False

                if port < 1024:
                    get_module_logger(__name__).debug(
                        f"Rule targeting system port: {port}"
                    )

            return True

        except Exception as e:
            get_module_logger(__name__).debug(f"Port validation error: {e}")
            return False

    def _contains_dangerous_patterns(self, text: str) -> bool:
        if not text:
            return False

        text_lower = text.lower()

        for pattern in self.dangerous_patterns:
            if pattern.search(text_lower):
                get_module_logger(__name__).warning(
                    f"Dangerous pattern detected: {pattern.pattern}"
                )
                return True

        if _DANGEROUS_RULE_CHARS.intersection(text):
            get_module_logger(__name__).warning(
                f"Dangerous characters detected in: {text}"
            )
            return True

        return False

    def _validate_protocol(self, protocol: str) -> str | None:
        if not self.valid_protocol_pattern.match(protocol.lower()):
            get_module_logger(__name__).warning(f"Invalid protocol: {protocol}")
            return None
        return protocol.lower()

    def _validate_port(self, port_str: str) -> str | None:
        if self._validate_port_range(port_str):
            return port_str.strip()
        return None

    def _zone_bridges(self, wan_iface: str | None) -> list[str]:
        bridges: list[str] = []
        for zone in self.zones.values():
            iface = getattr(zone, "interface", None)
            if (
                isinstance(iface, str)
                and iface.startswith("br-")
                and iface != wan_iface
                and self._validate_interface(iface)
            ):
                bridges.append(iface)
        return bridges

    def _household_ifaces(
        self,
        flat: bool,
        trusted_iface: str,
        admin_iface: str,
        wan_iface: str | None,
    ) -> list[str]:
        ifaces = ["br-lan"]
        if not flat:
            ifaces += [trusted_iface, admin_iface]
            ifaces += self._zone_bridges(wan_iface)
        return list(dict.fromkeys(ifaces))

    async def refresh_zone_wan_accepts(self) -> None:
        try:
            if not self.enabled:
                return
            self.refresh_zones()
            if self._is_flat_mode():
                return
            await self._nft_apply_zone_rules()
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Zone WAN accepts not refreshed: {exc}"
            )

    async def refresh_household_zone_inputs(self) -> int:
        try:
            if not self.enabled:
                return 0
            from api.core.admin_state import is_admin_configured

            self.refresh_zones()
            try:
                admin_exists = await is_admin_configured()
            except Exception:
                admin_exists = False
            flat = self._is_flat_mode()
            return await self._nft_apply_household_inputs(
                admin_exists=admin_exists, flat=flat
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                f"household INPUT refresh failed: {exc}"
            )
            return 0

    def _validate_interface(self, interface: str) -> str | None:
        try:
            if not self.valid_interface_pattern.match(interface):
                get_module_logger(__name__).warning(
                    f"Invalid interface name: {interface}"
                )
                return None

            dangerous_names = ["/", "..", "|", ";", "&", "$", "`", "(", ")"]
            if any(dangerous in interface for dangerous in dangerous_names):
                get_module_logger(__name__).warning(
                    f"Potentially dangerous interface name: {interface}"
                )
                return None

            return interface

        except Exception as e:
            get_module_logger(__name__).warning(f"Interface validation error: {e}")
            return None

    def _sanitize_comment(self, comment: str) -> str:
        try:
            dangerous_keywords = [
                "rm",
                "dd",
                "nc",
                "netcat",
                "bash",
                "sh",
                "exec",
                "eval",
                "system",
                "spawn",
                "fork",
                "kill",
                "chmod",
                "chown",
                "wget",
                "curl",
                "python",
                "perl",
                "ruby",
                "php",
                "sudo",
                "su",
                "root",
                "passwd",
                "shadow",
            ]

            sanitized = comment

            for keyword in dangerous_keywords:
                sanitized = re.sub(
                    r"\b" + keyword + r"\b", "", sanitized, flags=re.IGNORECASE
                )

            sanitized = re.sub(r"[^\w\s\-\.]", "", sanitized)
            sanitized = sanitized.replace("  ", " ").strip()
            return sanitized[:50]

        except Exception as e:
            get_module_logger(__name__).warning(f"Comment sanitization error: {e}")
            return "sanitized_comment"

    async def _vouched_transitional_admins(self) -> list[tuple[str, str]]:
        try:
            keys = await db.keys("cross_bridge_admin:*", user_context=None)
        except Exception as keys_err:
            get_module_logger(__name__).warning(
                f"NS-13: cross_bridge_admin listing failed, no admin exemptions: "
                f"{keys_err}"
            )
            return []
        vouched: list[tuple[str, str]] = []
        for key in keys or []:
            try:
                data = await db.get(key)
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            ip = data.get("ip_address")
            mac = data.get("mac_address")
            if ip and mac:
                vouched.append((str(ip), str(mac)))
            else:
                get_module_logger(__name__).debug(
                    f"NS-13: {key} carries no MAC; not exempting {ip}"
                )
        return vouched

    async def exempt_unzoned_source(self, ip: str, mac: str) -> bool:
        exempt = unzoned_source_exempt_rule(ip, mac)
        if not exempt:
            get_module_logger(__name__).warning(
                f"NS-13: refusing UNZONED_SRC exemption for {ip} / {mac}: "
                "invalid address"
            )
            return False
        return await self._nft_exempt_unzoned_source(ip, mac)

    async def unexempt_unzoned_source(self, ip: str) -> int:
        validated_ip = validate_ip_address(ip, allow_private=True)
        if not validated_ip:
            return 0
        return await self._nft_unexempt_unzoned_source(validated_ip)

    async def _apply_unzoned_source_guard(self, net_cfg: Any) -> None:
        zone_ranges: list[tuple[str, str]] = []
        for zone_cfg in self.zones.values():
            start = getattr(zone_cfg, "flat_mode_ip_start", None)
            end = getattr(zone_cfg, "flat_mode_ip_end", None)
            if start and end:
                zone_ranges.append((str(start), str(end)))
        if not zone_ranges:
            get_module_logger(__name__).warning(
                "NS-13: no zone carries flat-mode ranges; unzoned-source guard "
                "skipped (it would otherwise drop the whole subnet)"
            )
            return

        setup_pool = None
        subnet = str(
            getattr(net_cfg, "ROUTER_SUBNET", None)
            or _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
        )
        router_ip = str(
            getattr(net_cfg, "ROUTER_IP", None)
            or _get_system_value("ROUTER_IP", "192.168.1.1")
        )
        gaps = compute_unzoned_ranges(subnet, router_ip, zone_ranges, setup_pool)

        await self._nft_apply_unzoned_guard(gaps)
        if gaps:
            get_module_logger(__name__).info(
                "NS-13: unzoned-source guard active on br-lan for %s",
                ", ".join(f"{a}-{b}" for a, b in gaps),
            )

    async def _apply_base_rules(self) -> None:
        await self._nft_apply_base_rules()

    @staticmethod
    def _dns_front_port() -> int:
        try:
            return int(get_config().dns.UNBOUND_FRONT_PORT)
        except Exception:
            return 5335

    @staticmethod
    async def _dns_front_listening(router_ip: str, port: int) -> bool:
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(router_ip, port), timeout=2.0
            )
            writer.close()
            return True
        except Exception:
            return False

    async def _dns_policy_front_inactive_reason(self, router_ip: str, port: int) -> str:
        from ..core.admin_state import (
            admin_at_process_start,
            household_surface_active,
            probe_admin_flag,
        )

        try:
            enabled = bool(get_config().dns.DNS_POLICY_FRONT_ENABLED)
        except Exception:
            enabled = True
        if not enabled:
            return "DNS_POLICY_FRONT_ENABLED=false"

        try:
            if admin_at_process_start() is False:
                return "process started before admin setup"
            if not household_surface_active() and await probe_admin_flag() is not True:
                return "admin setup not confirmed"
        except Exception as exc:
            return f"admin state unknown: {exc}"

        if not await self._dns_front_listening(router_ip, port):
            return f"front not answering on {router_ip}:{port}"
        return ""

    async def _apply_dns_policy_front_rules(
        self, router_ip: str, wan_iface: str | None
    ) -> int:
        port = self._dns_front_port()
        reason = await self._dns_policy_front_inactive_reason(router_ip, port)
        return await self._nft_apply_dns_policy_front_rules(
            router_ip, wan_iface, not reason, reason
        )

    async def _apply_dns_force_routing_rules(
        self,
        admin_iface: str,
        router_ip: str,
        wan_iface_for_dns: str | None,
        front_port: int = 53,
    ) -> None:
        try:
            cfg = get_config()
            force_dns = bool(getattr(cfg.dns, "ZT_FORCE_ROUTER_DNS", False))
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DNS routing settings unavailable: %s", exc
            )
            return

        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=(
                    "dns_forced_routing_enabled"
                    if force_dns
                    else "dns_passthrough_enabled"
                ),
                severity="medium",
                details={
                    "force_dns": force_dns,
                    "admin_iface": admin_iface,
                    "wan_iface": wan_iface_for_dns,
                },
            )
        except Exception as _audit_exc:
            get_module_logger(__name__).debug(
                "F16.C1: audit emission for DNS-routing decision failed",
                exc_info=_audit_exc,
            )

        await self._nft_apply_dns_force_routing_rules(
            router_ip, wan_iface_for_dns, front_port, force_dns
        )

    async def _apply_doh_block_rules(self, wan_iface_for_dns: str | None) -> None:
        await self._nft_apply_doh_block_rules()

    async def _resolve_doh_block_zones(
        self,
    ) -> tuple[list[str], list[tuple[str, str]]]:
        try:
            from .dns_filter import dns_filter_manager

            settings = await dns_filter_manager.get_settings()
            requested = list(getattr(settings, "doh_block_zones", []) or [])
        except Exception as e:
            get_module_logger(__name__).debug(
                "FW-HIGH-02 / F-DNS.14.3: dns_filter_manager unavailable "
                "(%s); using global DoH block",
                e,
            )
            return [], []

        if not requested:
            return [], []

        try:
            from .zones.manager import zone_manager
        except Exception as e:
            get_module_logger(__name__).warning(
                "FW-HIGH-02 / F-DNS.14.3: zone_manager unavailable (%s); "
                "falling back to global DoH block",
                e,
            )
            return [], []

        flat_mode = self._is_flat_mode()
        validated_zones: list[str] = []
        ifaces: list[tuple[str, str]] = []
        for zone_id in requested:
            zone = zone_manager.zones.get(zone_id) if zone_manager.zones else None
            if zone is None:
                get_module_logger(__name__).warning(
                    "FW-HIGH-02 / F-DNS.14.3: doh_block_zones references "
                    "unknown zone %r; skipping",
                    zone_id,
                )
                continue
            iface = (
                "br-lan"
                if flat_mode
                else (
                    getattr(zone, "bridge_name", None)
                    or getattr(zone, "interface_name", None)
                    or f"br-{zone_id}"
                )
            )
            validated_zones.append(zone_id)
            ifaces.append((zone_id, iface))
        return validated_zones, ifaces

    async def _apply_zone_rules(self):
        await self._nft_apply_zone_rules()

    async def _apply_inter_zone_rules(self) -> None:
        await self._nft_apply_inter_zone_rules()

    async def _apply_flat_mode_implicit_drops(self) -> None:
        await self._nft_apply_flat_mode_implicit_drops()

    @staticmethod
    def _active_saved_rules(values: list[Any], now: datetime) -> list[FirewallRule]:
        rules = [FirewallRule.model_validate(value) for value in values if value]
        return [
            rule for rule in rules if rule.expires_at is None or rule.expires_at > now
        ]

    async def get_active_rules(
        self, *, primary_only: bool = False
    ) -> list[FirewallRule]:
        if primary_only:
            return await self._read_active_primary_rules()
        try:
            rule_keys = await db.keys("firewall_rule:*", user_context=None)
            if not rule_keys:
                return []

            rule_values = await db.mget(rule_keys)
            return self._active_saved_rules(
                rule_values[: len(rule_keys)], datetime.now(UTC)
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting active rules: {e}")
            return []

    async def _read_active_primary_rules(self) -> list[FirewallRule]:
        cursor = 0
        seen: set[str] = set()
        cursors: set[int] = set()
        rules: list[FirewallRule] = []
        while cursor not in cursors:
            cursors.add(cursor)
            cursor, keys = await db.scan_primary(cursor, "firewall_rule:*", 1000)
            fresh = list(set(keys) - seen)
            seen.update(fresh)
            for offset in range(0, len(fresh), 100):
                batch = fresh[offset : offset + 100]
                values = await db.mget_primary(batch)
                if len(values) != len(batch):
                    raise ValueError("Incomplete primary firewall rule batch")
                rules.extend(self._active_saved_rules(values, datetime.now(UTC)))
            if cursor == 0:
                return rules
        raise ValueError("Primary firewall scan repeated its cursor")

    async def cleanup_expired_rules(self):
        try:
            rule_keys = await db.keys("firewall_rule:*", user_context=None)
            cleaned_count = 0
            for key in rule_keys:
                if await self._expire_firewall_rule(key):
                    cleaned_count += 1
            if cleaned_count > 0:
                get_module_logger(__name__).info(
                    "Cleaned up %s expired firewall rules", cleaned_count
                )
            await self._cleanup_rule_locks(rule_keys)
        except Exception as exc:
            get_module_logger(__name__).error(
                "Error cleaning up expired rules: %s", exc
            )

    async def _expire_firewall_rule(self, key: str) -> bool:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            data = await db.get(key)
            if not data:
                return False
            rule = FirewallRule(**data)
            if key != f"firewall_rule:{rule.rule_id}":
                raise ValidationError("Stored firewall rule identity mismatch")
            if not rule.expires_at or rule.expires_at > datetime.now(UTC):
                return False
            if managed_grant_token(rule.rule_id) is not None:
                return await self._remove_rule_by_id_locked(rule.rule_id)
            if not await self._remove_rule(rule):
                get_module_logger(__name__).error(
                    "Kernel refused to remove expired rule %s; keeping it for retry",
                    rule.rule_id,
                )
                return False
            await db.delete(key)
            return True

    async def _cleanup_rule_locks(self, active_rule_keys: list):
        async with self._rule_locks_lock:
            active_rule_ids = set()
            for key in active_rule_keys:
                if ":" in key:
                    active_rule_ids.add(key.split(":", 1)[1])

            stale_ids = [rid for rid in self._rule_locks if rid not in active_rule_ids]
            for rid in stale_ids:
                del self._rule_locks[rid]

            if stale_ids:
                get_module_logger(__name__).debug(
                    f"Cleaned up {len(stale_ids)} stale rule locks"
                )

    async def add_device_to_zone(
        self,
        mac_address: str,
        zone: str,
        temporary: bool = False,
        duration_hours: float = 24,
    ) -> bool:
        try:
            validated_mac = validate_mac_address(mac_address)
            if not validated_mac:
                get_module_logger(__name__).error(f"Invalid MAC address: {mac_address}")
                return False

            from ..core.config import get_config

            allowed = get_config().network.allowed_zones()
            if zone not in allowed:
                get_module_logger(__name__).error(
                    f"Invalid zone: {zone}. Allowed zones: {', '.join(sorted(allowed))}"
                )
                return False

            if await self.remove_device_from_all_zones(mac_address) is not True:
                get_module_logger(__name__).warning(
                    "Device zone change stopped: cleanup unconfirmed for %s",
                    validated_mac,
                )
                return False

            from ..core.config import get_config

            try:
                allowed_zones = get_config().network.allowed_zones()
            except Exception:
                allowed_zones = {"trusted", "guest", "admin", "iot"}

            if zone in ["isolation", "quarantine"]:
                action = FirewallAction.DROP
            elif zone in allowed_zones or zone in ["trusted", "guest", "admin", "iot"]:
                action = FirewallAction.ACCEPT
            else:
                action = FirewallAction.DROP

            success = await self.add_device_rule(
                mac_address=validated_mac,
                zone=zone,
                action=action,
                duration_hours=duration_hours if temporary else None,
                created_by="zone_assignment",
            )

            if self.rule_result_ok(success):
                get_module_logger(__name__).info(
                    f"Added device {mac_address} to zone {zone} (temporary={temporary})"
                )
            else:
                get_module_logger(__name__).error(
                    f"Failed to add device {mac_address} to zone {zone}"
                )
                return False

            if not temporary:
                from ..infrastructure.system.lbu_debounce import (
                    schedule_lbu_commit_debounced,
                )

                schedule_lbu_commit_debounced("device zone change")

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error adding device to zone: {e}", exc_info=True
            )
            return False

    async def remove_device_from_all_zones(self, mac_address: str) -> bool:
        try:
            validated_mac = validate_mac_address(mac_address)
            if not validated_mac:
                get_module_logger(__name__).error(f"Invalid MAC address: {mac_address}")
                return False

            from ..core.config import get_config

            all_removed = True
            try:
                configured_zones = set(get_config().network.allowed_zones())
            except Exception as config_error:
                configured_zones = set()
                all_removed = False
                get_module_logger(__name__).warning(
                    "Zone inventory unavailable during device cleanup: %s", config_error
                )

            base_zones = {
                "admin",
                "trusted",
                "guest",
                "iot",
                "isolation",
                "quarantine",
                "dmz",
                "management",
                "infrastructure",
            }
            zones = sorted(base_zones | configured_zones)
            removed_count = 0

            for zone in zones:
                try:
                    success = await self.remove_device_rule(validated_mac, zone)
                except Exception as zone_error:
                    all_removed = False
                    get_module_logger(__name__).warning(
                        "Device cleanup failed for %s in zone %s: %s",
                        validated_mac,
                        zone,
                        zone_error,
                    )
                    continue
                if success is True:
                    removed_count += 1
                else:
                    all_removed = False

            get_module_logger(__name__).info(
                f"Removed device {mac_address} from {removed_count} zone(s)"
            )
            return all_removed

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error removing device from all zones: {e}", exc_info=True
            )
            return False

    async def add_ddos_protection(self) -> bool:
        return await self._nft_add_ddos_protection()

    async def restore_rules(self, filepath: str = "/etc/gadnet/nft/gadnet.nft") -> bool:
        return await self._nft_restore_rules(filepath)

    async def get_statistics(self) -> dict[str, Any]:
        return await self._nft_get_statistics()

    async def _execute_command(
        self, cmd: list[str], check: bool = True
    ) -> subprocess.CompletedProcess:
        try:
            from api.infrastructure.system.command_executor import CommandExecutor

            result = await CommandExecutor.execute_validated_command(
                cmd=cmd,
                command_type="firewall",
                ignore_errors=not check,
                timeout_seconds=30,
            )

            return subprocess.CompletedProcess(
                args=cmd,
                returncode=result.return_code,
                stdout=result.stdout,
                stderr=result.stderr,
            )

        except Exception as e:
            if check:
                raise
            return subprocess.CompletedProcess(
                args=cmd, returncode=1, stdout="", stderr=str(e)
            )

    async def add_certificate_rule(
        self,
        certificate_serial: str,
        current_ip: str,
        zone: str = "trusted",
        action: FirewallAction = FirewallAction.ACCEPT,
        duration_hours: int = 8,
    ) -> str:
        try:
            if not self.enabled:
                return f"cert_disabled_{certificate_serial[:16]}"
            validated_ip = validate_ip_address(current_ip, allow_private=True)
            if not validated_ip:
                raise ValidationError(f"Invalid IP address: {current_ip}")
            if zone not in self.zones:
                raise ValidationError(
                    f"Invalid zone: {zone}. Allowed: {', '.join(self.zones.keys())}"
                )
            if in_batch():
                raise NetworkError(
                    "Certificate grants require immediate kernel confirmation"
                )
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._add_certificate_grant_locked(
                    certificate_serial, validated_ip, zone, action, duration_hours
                )
        except (ValidationError, NetworkError):
            raise
        except Exception as exc:
            get_module_logger(__name__).error(
                "Error adding certificate rule: %s", exc, exc_info=True
            )
            raise NetworkError(f"Failed to add certificate rule: {exc}") from exc

    @staticmethod
    def _prepare_certificate_grant(
        certificate_serial: str,
        ip: str,
        zone: str,
        action: FirewallAction,
        duration_hours: int,
    ) -> tuple[str, list[tuple[FirewallRule, str]], int | None]:
        from ..core.config import is_setup_ap_ip

        now = datetime.now(UTC)
        token = "g" + uuid4().hex
        rule_id = f"cert_{certificate_serial[:16]}_{zone}_{token}"
        expires_at = (
            now + timedelta(hours=duration_hours) if duration_hours > 0 else None
        )
        expire_seconds = int(duration_hours * 3600) if duration_hours > 0 else None
        setup_ap = is_setup_ap_ip(ip)
        rules: list[tuple[FirewallRule, str]] = []
        if not setup_ap:
            rules.append(
                (
                    FirewallRule(
                        rule_id=rule_id,
                        chain=FirewallChain.FORWARD,
                        action=action,
                        source_ip=ip,
                        comment=f"Cert auth {certificate_serial[:16]} zone-{zone}",
                        temporary=True,
                        expires_at=expires_at,
                        created_at=now,
                        created_by="certificate_auth",
                    ),
                    f"cert_forward_{certificate_serial[:16]}",
                )
            )
        if zone in ("trusted", "admin"):
            rules.append(
                (
                    FirewallRule(
                        rule_id=f"cert_admin_{certificate_serial[:16]}_{token}",
                        chain=FirewallChain.INPUT,
                        action=FirewallAction.ACCEPT,
                        source_ip=ip,
                        protocol="tcp",
                        dest_port="8443",
                        comment=f"Admin access {certificate_serial[:16]}"
                        + (" Setup-AP" if setup_ap else ""),
                        temporary=True,
                        expires_at=expires_at,
                        created_at=now,
                        created_by="certificate_auth",
                    ),
                    f"cert_admin_input_{certificate_serial[:16]}",
                )
            )
        if not rules:
            raise NetworkError("Certificate grant has no applicable owned rules")
        return rules[0][0].rule_id, rules, expire_seconds

    async def _add_certificate_grant_locked(
        self,
        certificate_serial: str,
        ip: str,
        zone: str,
        action: FirewallAction,
        duration_hours: int,
    ) -> str:
        rule_id, rules, expire_seconds = self._prepare_certificate_grant(
            certificate_serial, ip, zone, action, duration_hours
        )
        cert_rules_key = f"firewall_cert_rules:{certificate_serial}"
        cert_rules = await db.get(cert_rules_key) or []
        if not isinstance(cert_rules, list):
            raise NetworkError("Certificate rule index is invalid")
        await self._apply_certificate_grant(rules)
        for rule, reference in rules:
            await self._supersede_by_reference(reference, rule.rule_id)
        await db.set(
            f"firewall_ip_rule:{ip}",
            {"rule_id": rule_id, "certificate_serial": certificate_serial},
            expire=expire_seconds,
        )
        cert_rules, index_ttl = await self._live_cert_rule_ids(
            [*cert_rules, *(rule.rule_id for rule, _ in rules)]
        )
        if (
            await db.set_durable(cert_rules_key, cert_rules, expire=index_ttl)
            is not True
        ):
            raise NetworkError("Certificate rule index publication unconfirmed")
        get_module_logger(__name__).info(
            "CERT-FW: Added certificate rule: cert:%s... IP:%s -> zone:%s",
            certificate_serial[:16],
            ip,
            zone,
        )
        return rule_id

    async def _apply_certificate_grant(
        self, rules: list[tuple[FirewallRule, str]]
    ) -> None:
        if not rules:
            return
        members = [rule for rule, _ in rules]
        token = managed_grant_token(members[0].rule_id)
        if token is None:
            raise NetworkError("Certificate grant has no versioned identity")
        key = GRANT_JOURNAL_PREFIX + token
        pending = grant_journal(members, "pending")
        attempted: list[FirewallRule] = []
        try:
            if await db.set_durable(key, pending) is not True:
                raise NetworkError("Certificate grant journal persistence unconfirmed")
            for rule in members:
                attempted.append(rule)
                if await self._apply_rule(rule) is not True:
                    attempted.pop()
                    raise NetworkError(
                        f"Certificate {rule.chain.value} rule application failed"
                    )
                if (
                    await db.set_durable(
                        f"firewall_rule:{rule.rule_id}", rule.model_dump()
                    )
                    is not True
                ):
                    raise NetworkError("Certificate rule persistence unconfirmed")
            if await db.set_durable(key, grant_journal(members, "active")) is not True:
                raise NetworkError("Certificate grant activation unconfirmed")
        except (Exception, asyncio.CancelledError):
            try:
                if await db.set_durable(key, pending) is not True:
                    get_module_logger(__name__).error(
                        "Certificate rollback phase unconfirmed: %s", key
                    )
            except Exception as exc:
                get_module_logger(__name__).error(
                    "Certificate rollback phase failed for %s: %s", key, exc
                )
            if await self._rollback_certificate_grant(attempted):
                await self._delete_certificate_grant_journal(key)
            raise

    @staticmethod
    async def _delete_certificate_grant_journal(key: str) -> None:
        try:
            if await db.delete_durable(key) is not True:
                get_module_logger(__name__).error(
                    "Certificate journal deletion unconfirmed: %s", key
                )
        except Exception as exc:
            get_module_logger(__name__).error(
                "Certificate journal deletion failed for %s: %s", key, exc
            )

    async def _rollback_certificate_grant(self, rules: list[FirewallRule]) -> bool:
        complete = True
        for rule in reversed(rules):
            try:
                if await self._remove_rule(rule) is not True:
                    raise NetworkError("Certificate rule rollback unconfirmed")
                if await db.delete_durable(f"firewall_rule:{rule.rule_id}") is not True:
                    raise NetworkError("Certificate rule record deletion unconfirmed")
            except Exception as exc:
                complete = False
                get_module_logger(__name__).error(
                    "Certificate grant rollback incomplete for %s: %s",
                    rule.rule_id,
                    exc,
                )
        return complete

    async def update_ip_rule(self, rule_id: str, old_ip: str, new_ip: str) -> bool:
        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._update_ip_rule_locked(rule_id, old_ip, new_ip)
        except Exception as exc:
            get_module_logger(__name__).error("Error locking IP rule update: %s", exc)
            return False

    async def _ip_update_source(self, rule_id: str, old_ip: str) -> FirewallRule | None:
        data = await db.get(f"firewall_rule:{rule_id}")
        if not isinstance(data, dict) or not data:
            return None
        rule = FirewallRule(**data)
        source = (
            validate_ip_address(rule.source_ip, allow_private=True)
            if rule.source_ip
            else None
        )
        if rule.rule_id != rule_id or source != old_ip:
            get_module_logger(__name__).warning("IP update source changed: %s", rule_id)
            return None
        if not await certificate_grant_replay_allowed(db, rule, data):
            get_module_logger(__name__).warning(
                "IP update grant unconfirmed or retired: %s", rule_id
            )
            return None
        return rule

    async def _update_ip_rule_locked(
        self, rule_id: str, old_ip: str, new_ip: str
    ) -> bool:
        try:
            managed = managed_grant_token(rule_id) is not None
            if not self.enabled:
                return not managed
            if managed and in_batch():
                return False
            previous = validate_ip_address(old_ip, allow_private=True)
            target = validate_ip_address(new_ip, allow_private=True)
            if not previous or not target:
                raise ValidationError("Invalid source or target IP for rule update")
            if managed:
                return await self._update_managed_certificate_ip(
                    rule_id, previous, target
                )
            rule = await self._ip_update_source(rule_id, previous)
            if rule is None:
                return False
            if await self._remove_rule(rule) is not True:
                get_module_logger(__name__).error(
                    "IP update source removal unconfirmed: %s", rule_id
                )
                return False
            updated = rule.model_copy(
                update={
                    "source_ip": target,
                    "comment": (
                        rule.comment.replace(previous, target) if rule.comment else None
                    ),
                }
            )
            if await self._apply_rule(updated) is not True:
                get_module_logger(__name__).error(
                    "IP update target application failed: %s", rule_id
                )
                return False
            await db.set(f"firewall_rule:{rule_id}", updated.model_dump())
            await self._publish_ip_rule_move(updated, previous, target)
            get_module_logger(__name__).info(
                "CERT-FW: Updated rule %s: %s -> %s", rule_id, previous, target
            )
            return True
        except Exception as exc:
            get_module_logger(__name__).error(
                "Error updating IP rule: %s", exc, exc_info=True
            )
            return False

    async def _update_managed_certificate_ip(
        self, rule_id: str, old_ip: str, new_ip: str
    ) -> bool:
        token = managed_grant_token(rule_id)
        if token is None:
            return False
        migration = CertificateIPMigration(db, self)
        pending = await migration.load(token)
        if pending is not None:
            await migration.recover(pending, batch=False)
        if await migration.completed(token, rule_id, old_ip, new_ip):
            return True
        rule = await self._ip_update_source(rule_id, old_ip)
        if rule is None:
            return False
        if old_ip == new_ip:
            return True
        plan = await migration.prepare(rule, old_ip, new_ip)
        return await migration.move(plan)

    async def _publish_ip_rule_move(
        self, rule: FirewallRule, old_ip: str, new_ip: str
    ) -> None:
        key = f"firewall_ip_rule:{old_ip}"
        old_lookup = await db.get(key)
        owned = (
            isinstance(old_lookup, dict) and old_lookup.get("rule_id") == rule.rule_id
        )
        cert_serial = old_lookup.get("certificate_serial") if owned else None
        if owned:
            await db.delete(key)
        if (
            not cert_serial
            and managed_grant_token(rule.rule_id) is None
            and "cert:" in (rule.comment or "")
        ):
            match = re.search(r"([0-9a-fA-F]+)\.\.\.", rule.comment or "")
            if match:
                cert_serial = match.group(1)
        if rule.chain == FirewallChain.FORWARD:
            await self._move_certificate_input_grant(
                rule.rule_id, old_ip, new_ip, certificate_serial=cert_serial
            )
        if cert_serial:
            remaining = None
            if rule.expires_at:
                remaining = max(
                    int((rule.expires_at - datetime.now(UTC)).total_seconds()), 60
                )
            await db.set(
                f"firewall_ip_rule:{new_ip}",
                {"rule_id": rule.rule_id, "certificate_serial": cert_serial},
                expire=remaining,
            )

    async def remove_rule_by_id(self, rule_id: str) -> bool:
        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._remove_rule_by_id_locked(rule_id)
        except Exception as exc:
            get_module_logger(__name__).error("Error locking rule removal: %s", exc)
            return False

    async def _retire_certificate_rule_locked(self, rule_id: str) -> bool:
        if in_batch():
            get_module_logger(__name__).warning(
                "Certificate retirement requires immediate kernel confirmation"
            )
            return False
        rule = await prepare_certificate_retirement(db, rule_id)
        if rule is not None:
            if await self._remove_rule(rule) is not True:
                get_module_logger(__name__).error(
                    "Certificate retirement kernel removal unconfirmed: %s", rule_id
                )
                return False
            if await db.delete_durable(f"firewall_rule:{rule_id}") is not True:
                get_module_logger(__name__).error(
                    "Certificate retirement record deletion unconfirmed: %s", rule_id
                )
                return False
            if not await complete_certificate_retirement(db, rule):
                get_module_logger(__name__).error(
                    "Certificate retirement completion unconfirmed: %s", rule_id
                )
                return False
            if rule.source_ip:
                key = f"firewall_ip_rule:{rule.source_ip}"
                pointer = await db.get(key)
                if isinstance(pointer, dict) and pointer.get("rule_id") == rule_id:
                    await db.delete(key)
        await prune_certificate_grant(db, rule_id)
        await prune_certificate_retirement(db, rule_id)
        return True

    async def _remove_rule_by_id_locked(self, rule_id: str) -> bool:
        try:
            if managed_grant_token(rule_id) is not None:
                return await self._retire_certificate_rule_locked(rule_id)
            rule_data = await db.get(f"firewall_rule:{rule_id}")
            if not rule_data:
                get_module_logger(__name__).debug(f"CERT-FW: Rule not found: {rule_id}")
                return True

            rule = FirewallRule(**rule_data)

            if not self.enabled:
                get_module_logger(__name__).info(
                    "Dynamic firewall disabled, dropping rule record only"
                )
            elif not await self._remove_rule(rule):
                get_module_logger(__name__).error(
                    f"CERT-FW: iptables refused to remove rule {rule_id}; "
                    f"keeping the record so it stays reconcilable"
                )
                return False

            await db.delete(f"firewall_rule:{rule_id}")
            await prune_certificate_grant(db, rule_id)

            if rule.source_ip:
                ip_key = f"firewall_ip_rule:{rule.source_ip}"
                pointer = await db.get(ip_key)
                if not isinstance(pointer, dict) or pointer.get("rule_id") in (
                    None,
                    rule_id,
                ):
                    await db.delete(ip_key)

            get_module_logger(__name__).info(f"CERT-FW: Removed rule: {rule_id}")
            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error removing rule by ID: {e}", exc_info=True
            )
            return False

    @staticmethod
    async def _live_cert_rule_ids(
        rule_ids: list[Any], drop: set[str] | frozenset[str] = frozenset()
    ) -> tuple[list[str], int | None]:
        seen: set[str] = set()
        survivors: list[str] = []
        permanent = False
        longest = 0
        now = datetime.now(UTC)
        for rid in rule_ids or []:
            if not isinstance(rid, str) or rid in seen or rid in drop:
                continue
            seen.add(rid)
            data = await db.get(f"firewall_rule:{rid}")
            if not isinstance(data, dict):
                continue
            survivors.append(rid)
            expires = data.get("expires_at")
            if not expires:
                permanent = True
                continue
            try:
                when = (
                    expires
                    if isinstance(expires, datetime)
                    else datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
                )
                if when.tzinfo is None:
                    when = when.replace(tzinfo=UTC)
                longest = max(longest, int((when - now).total_seconds()))
            except ValueError:
                permanent = True
        if permanent or not survivors:
            return survivors, None
        return survivors, max(longest, 60)

    async def compact_certificate_rule_index(
        self, certificate_serial: str, drop: set[str] | frozenset[str] = frozenset()
    ) -> list[str]:
        key = f"firewall_cert_rules:{certificate_serial}"
        try:
            current = await db.get(key) or []
            survivors, ttl = await self._live_cert_rule_ids(list(current), drop)
            if survivors == current:
                return survivors
            if survivors:
                await db.set(key, survivors, expire=ttl)
            else:
                await db.delete(key)
            get_module_logger(__name__).info(
                f"CERT-FW: rule index for cert:{str(certificate_serial)[:16]}... "
                f"compacted {len(current)} -> {len(survivors)} id(s)"
            )
            return survivors
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"CERT-FW: rule index compaction for "
                f"cert:{str(certificate_serial)[:16]}... failed: {exc}"
            )
            return []

    async def remove_certificate_rules(self, certificate_serial: str) -> int:
        try:
            cert_rules_key = f"firewall_cert_rules:{certificate_serial}"
            rule_ids = await db.get(cert_rules_key) or []

            removed = 0
            for rule_id in rule_ids:
                if await self.remove_rule_by_id(rule_id):
                    removed += 1

            await db.delete(cert_rules_key)

            get_module_logger(__name__).info(
                f"CERT-FW: Removed {removed} rules for cert:{certificate_serial[:16]}..."
            )
            return removed

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error removing certificate rules: {e}", exc_info=True
            )
            return 0

    async def remove_certificate_rules_for_ip(
        self, certificate_serial: str, ip_address: str, *, strict: bool = False
    ) -> int:
        if strict:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._remove_confirmed_certificate_rules_for_ip(
                    certificate_serial, ip_address
                )
        try:
            cert_rules_key = f"firewall_cert_rules:{certificate_serial}"
            rule_ids = await db.get(cert_rules_key) or []

            kept: list[str] = []
            removed = 0
            for rule_id in rule_ids:
                rule_data = await db.get(f"firewall_rule:{rule_id}")
                if not rule_data:
                    continue
                if rule_data.get("source_ip") != ip_address:
                    kept.append(rule_id)
                elif await self.remove_rule_by_id(rule_id):
                    removed += 1
                else:
                    kept.append(rule_id)

            if kept:
                await db.set(cert_rules_key, kept)
            else:
                await db.delete(cert_rules_key)

            get_module_logger(__name__).info(
                f"CERT-FW: Removed {removed} rules for {ip_address} "
                f"of cert:{certificate_serial[:16]}..."
            )
            return removed

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error removing certificate rules for {ip_address}: {e}",
                exc_info=True,
            )
            return 0

    async def _confirmed_certificate_rule_records(
        self, certificate_serial: str
    ) -> list[FirewallRule]:
        key = f"firewall_cert_rules:{certificate_serial}"
        ids = await db.get(key)
        if await db.confirm_durable_value(key, ids) is not True:
            raise NetworkError("Certificate rule inventory unconfirmed")
        if ids is None:
            return []
        if not isinstance(ids, list) or any(
            not isinstance(rid, str) or not rid for rid in ids
        ):
            raise NetworkError("Certificate rule inventory invalid")
        records: list[FirewallRule] = []
        for rid in dict.fromkeys(ids):
            rule_key = f"firewall_rule:{rid}"
            row = await db.get(rule_key)
            if await db.confirm_durable_value(rule_key, row) is not True:
                raise NetworkError("Certificate rule record unconfirmed")
            if row is None:
                continue
            rule = FirewallRule.model_validate(row)
            if rule.rule_id != rid or rule.created_by != "certificate_auth":
                raise NetworkError("Certificate rule identity invalid")
            records.append(rule)
        return records

    async def _remove_confirmed_certificate_rules_for_ip(
        self, certificate_serial: str, ip_address: str
    ) -> int:
        rules = await self._confirmed_certificate_rule_records(certificate_serial)
        removed = 0
        kept: list[str] = []
        for rule in rules:
            if rule.source_ip != ip_address:
                kept.append(rule.rule_id)
                continue
            if await self.remove_rule_by_id(rule.rule_id) is not True:
                raise NetworkError("Certificate rule retirement unconfirmed")
            if (
                await db.confirm_durable_value(f"firewall_rule:{rule.rule_id}", None)
                is not True
            ):
                raise NetworkError("Retired certificate rule remains stored")
            removed += 1
        key = f"firewall_cert_rules:{certificate_serial}"
        if kept:
            survivors, ttl = await self._live_cert_rule_ids(kept)
            if (
                survivors != kept
                or await db.set_durable(key, kept, expire=ttl) is not True
            ):
                raise NetworkError("Retired certificate rule index unconfirmed")
        elif await db.delete_durable(key) is not True:
            raise NetworkError("Empty certificate rule index deletion unconfirmed")
        return removed


firewall_manager = FirewallManager()
