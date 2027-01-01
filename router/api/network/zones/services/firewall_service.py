#!/usr/bin/env python3

import asyncio
import ipaddress
import json
import os
import re
import tempfile
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from api.network.ipv6_policy import (
    zone_macs,
    zone_prefixes,
)

from ....auth.security_lock import security_lock
from ....core.config import (
    IPV4_MULTICAST_NET,
    MDNS_IPV4_MULTICAST_GROUP,
    MDNS_IPV6_MULTICAST_GROUP,
    MDNS_PORT,
    _get_system_value,
    get_config,
    resolve_wan_interface,
)
from ....core.exceptions import NetworkError, ValidationError
from ....infrastructure.logging.logger_factory import get_module_logger
from ...internet_access import firewall as inet_fw
from ...netfilter import expr as nft_expr
from ...netfilter import names, nft
from ..utils import _execute_validated_command, _finish_zone_write, _safe_unlink
from . import firewall_nft as nftz
from .firewall_scope import validate_flat_zone_scopes

if TYPE_CHECKING:
    from ....core.database import UnifiedDatabase
    from ..models import NetworkZone

_MLD_TYPES = ("130", "131", "132", "143")


def _captive_http_port() -> int:
    return int(_get_system_value("CAPTIVE_PORTAL_HTTP_PORT", 80, value_type=int))


def portscan_router_service_ports() -> tuple[list[int], list[int]]:

    def _conf(key: str, default: str) -> int | None:
        try:
            port = int(str(_get_system_value(key, default)).strip())
        except (TypeError, ValueError):
            return None
        return port if 0 < port < 65536 else None

    front = _conf("UNBOUND_FRONT_PORT", "5335")
    tcp_raw = [
        22,
        53,
        80,
        front,
        _captive_http_port(),
        _conf("GADNET_PORT", "8443"),
        _conf("BROWSER_API_PORT", "8445"),
        _conf("BROWSER_GATEWAY_PORT", "8446"),
    ]
    udp_raw = [
        53,
        67,
        123,
        front,
        _conf("DOQ_SERVER_PORT", "853"),
        _conf("BROWSER_TURN_PORT", "3478"),
    ]

    def _dedupe(values: list[int | None]) -> list[int]:
        out: list[int] = []
        for v in values:
            if v is not None and v not in out:
                out.append(v)
        return sorted(out)[:15]

    return _dedupe(tcp_raw), _dedupe(udp_raw)


def _stage1_pool(net_cfg) -> tuple[int, int] | None:
    try:
        start = int(ipaddress.IPv4Address(net_cfg.SETUP_LAN_DHCP_START))
        end = int(ipaddress.IPv4Address(net_cfg.SETUP_LAN_DHCP_END))
    except (AttributeError, ValueError, TypeError):
        return None
    return (start, end) if start <= end else None


def _in_stage1_pool(ip: str, pool: tuple[int, int] | None) -> bool:
    if pool is None:
        return False
    try:
        return pool[0] <= int(ipaddress.IPv4Address(ip)) <= pool[1]
    except ValueError:
        return False


SWITCH_PIN_ZONE = "switch"


async def registered_switches(db: Any) -> list[tuple[str, str | None, str]]:
    from ....infrastructure.validation.validators.unified import MAC_PATTERN

    try:
        from ...switch.orchestrator import SWITCH_REGISTERED_KEY

        data = await db.get(SWITCH_REGISTERED_KEY)
    except Exception:  # noqa: BLE001
        return []
    out: list[tuple[str, str | None, str]] = []
    for key, record in (data.items() if isinstance(data, dict) else ()):
        if not isinstance(record, dict):
            continue
        mac = str(record.get("mac") or key or "").lower()
        pin = str(record.get("pin_mac") or "").lower()
        ip = str(record.get("ip") or "")
        if not MAC_PATTERN.fullmatch(mac):
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        out.append((mac, pin if MAC_PATTERN.fullmatch(pin) else None, ip))
    return out


async def registered_switch_addresses(db: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for mac, pin, ip in await registered_switches(db):
        if pin is None:
            get_module_logger(__name__).info(
                f"Switch {mac} at {ip}: MAC of its address unknown - no pin"
            )
            continue
        out.append((pin, ip))
    return out


async def refresh_infrastructure_pins() -> tuple[bool, str]:
    try:
        from ..manager import zone_manager

        svc = getattr(zone_manager, "_firewall_svc", None)
    except Exception as exc:  # noqa: BLE001
        return (False, f"zone manager unavailable: {exc!r}")
    if svc is None:
        return (False, "firewall service not initialised")
    return await svc.reconcile_mac_ip_pinning()


def _zone_dns_is_router(zone: "NetworkZone") -> bool:
    servers = list(getattr(zone, "dns_servers", None) or [])
    if not servers:
        return True
    sentinels = {"router", "gateway"}
    for entry in servers:
        if entry in sentinels:
            continue
        try:
            ip = ipaddress.ip_address(entry)
        except (ValueError, ipaddress.AddressValueError):
            return False
        if not ip.is_private:
            return False
    return True


def flat_multicast_dropped(zone: Any, flat_mode: bool) -> bool:
    if not flat_mode:
        return False
    raw = str(_get_system_value("FLAT_MULTICAST_DROP_ZONES", "guest"))
    drop = {part.strip() for part in raw.split(",") if part.strip()}
    return getattr(zone, "zone_id", None) in drop


class FirewallService:

    RFC1918_NETWORKS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    SPECIAL_ZONE_TARGETS = ("all", "internet")
    VALID_ZONE_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,20}$")

    def __init__(self, zones_dict: dict[str, "NetworkZone"]):
        self._logger = get_module_logger(__name__)
        self._pinning_lock = asyncio.Lock()
        self._ipv6_input_lock = asyncio.Lock()
        self._ipv6_forward_lock = asyncio.Lock()
        self._ipv6_nat_lock = asyncio.Lock()
        self._rules_persistence_lock = asyncio.Lock()
        self._zones = zones_dict
        self.base_interface = get_config().network.ROUTER_INTERFACE
        self.wan_interface = get_config().network.WAN_INTERFACE
        self._wan_detected = False
        self._nft_flat_mode: bool | None = None
        self._nft_ll_cache: dict[str, str] = {}
        self._bridge_mac_cache: dict[str, str] = {}

    async def reconcile_forward_jumps(
        self, zones: "list[NetworkZone]", *, flat_mode: bool
    ) -> int:
        return await self._nft_reconcile_zones(zones, flat_mode=flat_mode)

    async def _detect_wan_interface(self) -> None:
        if self._wan_detected:
            return

        try:
            resolved = resolve_wan_interface()
            returncode, _, _ = await _execute_validated_command(
                ["ip", "link", "show", resolved], ignore_errors=True
            )
            if returncode == 0:
                self.wan_interface = resolved
                self._wan_detected = True
                self._logger.debug(f"WAN interface detected: {resolved}")
                return

            reprobed = resolve_wan_interface(use_cache=False)
            if reprobed != resolved:
                returncode, _, _ = await _execute_validated_command(
                    ["ip", "link", "show", reprobed], ignore_errors=True
                )
                if returncode == 0:
                    self.wan_interface = reprobed
                    self._wan_detected = True
                    self._logger.debug(f"WAN interface detected: {reprobed}")
                    return

            self._logger.warning(
                f"WAN interface {resolved!r} is not a live link; keeping "
                f"{self.wan_interface!r} for this pass and re-probing on the next"
            )
        except Exception as e:
            self._logger.warning(
                f"WAN interface detection failed: {e}, using default: {self.wan_interface}"
            )

    async def create_firewall_rules_for_zone(
        self, zone: "NetworkZone", flat_mode: bool = False
    ) -> None:
        if flat_mode:
            try:
                validate_flat_zone_scopes(zone, self._zones)
            except ValueError as error:
                raise ValidationError(str(error)) from error
        await self._detect_wan_interface()
        for setting in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"):
            await _execute_validated_command(
                ["sysctl", "-w", setting], ignore_errors=True
            )
        await self._nft_install_zone(zone, flat_mode=flat_mode)

    async def _get_router_link_local(self, bridge: str) -> str | None:
        rc, stdout, _ = await _execute_validated_command(
            ["ip", "-6", "addr", "show", "dev", bridge, "scope", "link"],
            ignore_errors=True,
        )
        if rc == 0 and stdout:
            import re as _re

            ll_match = _re.search(r"inet6\s+(fe80:[^\s/]+)", stdout)
            if ll_match:
                return ll_match.group(1)
        return None

    async def remove_zone_firewall_rules(self, zone: "NetworkZone") -> str:
        return await self._nft_remove_zone(zone)

    async def create_ipv6_firewall_rules_for_zone(
        self, zone: "NetworkZone", flat_mode: bool = False
    ) -> None:
        if flat_mode and not zone.subnet_v6:
            await self._flag_zone_ipv6_unprotected(zone)

    async def _flag_zone_ipv6_unprotected(self, zone: "NetworkZone") -> None:
        try:
            from ....core.database import db as _db

            await _db.set(
                f"zone_ipv6_unprotected:{zone.zone_id}",
                {
                    "zone_id": zone.zone_id,
                    "zone_name": zone.zone_name,
                    "reason": "subnet_v6_unset",
                },
                expire=3600,
            )
            await _db.sadd("zones:ipv6_unprotected:index", zone.zone_id)
            await _db.expire("zones:ipv6_unprotected:index", 3600)
        except Exception as flag_err:
            self._logger.debug(f"Failed to set zone_ipv6_unprotected flag: {flag_err}")

    async def remove_ipv6_firewall_rules(self, zone: "NetworkZone") -> None:
        return

    async def ensure_ra_guard(self, bridge: str = "br-lan") -> None:
        known = bridge in self._nft_ll_cache
        if not known and await self._nft_link_local(bridge):
            try:
                await self.nft_refresh_shared_chains()
            except Exception as e:  # noqa: BLE001
                self._logger.warning(f"Failed to refresh IPv6 RA guard: {e}")

    async def _bridge_mac(self, bridge: str) -> str | None:
        if not bridge or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge):
            return None
        cached = self._bridge_mac_cache.get(bridge)
        if cached:
            return cached
        try:
            rc, stdout, _ = await _execute_validated_command(
                ["ip", "link", "show", "dev", bridge], ignore_errors=True
            )
        except Exception:  # noqa: BLE001
            return None
        match = re.search(r"link/ether\s+([0-9a-fA-F:]{17})", stdout or "")
        if rc != 0 or not match:
            return None
        mac = match.group(1).lower()
        self._bridge_mac_cache[bridge] = mac
        return mac

    ARP_PIN_CHAIN = "GADNET_ARP_PIN"
    MAC_PIN_CHAIN = "MAC_IP_PINNING"
    MAC_PIN_INPUT_CHAIN = "MAC_IP_PINNING_INPUT"
    ADMIN_BRIDGE_CHAIN = "ADMIN_BRIDGE_MACS"
    PORTSCAN_CHAIN = "GADNET_PORTSCAN"
    ADMIN_BRIDGE_INPUT_CHAIN = "ADMIN_BRIDGE_MACS_INPUT"
    BOOT_WINDOW_PERMIT_COMMENTS = (
        "gadnet:post_admin:boot_window_permit",
        "gadnet:iptables_zones:deferred_permissive",
    )

    async def lease_ips_by_mac(
        self, extra_pins: list[tuple[str, str, str | None]] | None = None
    ) -> dict[str, str]:
        out: dict[str, str] = {}
        for ip, (mac, _) in (await self._lease_pin_pairs(extra_pins)).items():
            out.setdefault(mac, ip)
        return out

    async def _collect_lease_pins(
        self, extra_pins: list[tuple[str, str, str | None]] | None = None
    ) -> dict[str, tuple[str, str]]:
        from ....core.database import db
        from ....core.database_keys import DatabaseKeys

        device_zones: dict[str, str] = {}
        pins: dict[str, tuple[str, str]] = {}
        for ip, (mac, zone_id) in (await self._lease_pin_pairs(extra_pins)).items():
            if not zone_id:
                if mac not in device_zones:
                    info = await db.get(DatabaseKeys.device_info_key(mac))
                    device_zones[mac] = str(
                        info.get("zone", "isolation")
                        if isinstance(info, dict)
                        else "isolation"
                    )
                zone_id = device_zones[mac]
            zone = str(zone_id)
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", zone):
                zone = "unknown"
            pins[ip] = (mac, zone)
        return pins

    async def _lease_pin_pairs(
        self, extra_pins: list[tuple[str, str, str | None]] | None
    ) -> dict[str, tuple[str, str | None]]:
        from ....core.config import get_config
        from ....core.database import db
        from ...infrastructure.lease_lookup import read_lease_file

        network = get_config().network
        candidates: list[tuple[str, str, str | None]] = list(extra_pins or [])
        for path in network.DHCP_LEASE_FILES:
            if "gadnet-setup" in os.path.basename(path):
                continue
            entries = await read_lease_file(path, max_age=0.0)
            candidates.extend((entry.mac, entry.ip, None) for entry in entries or [])

        bridge_pins = []
        async for _, data in self._lease_pin_rows(db, "cross_bridge_admin:*"):
            mac = data.get("mac_address")
            ip = data.get("ip_address")
            if mac and ip:
                bridge_pins.append((str(mac), str(ip), "admin"))

        candidates = list(self._valid_lease_candidates(candidates))
        mirror_pins = list(
            self._valid_lease_candidates(
                await self._lease_mirror_pins(db, _stage1_pool(network))
            )
        )
        released = await self._released_lease_pairs(db, candidates + mirror_pins)
        candidates = [pin for pin in candidates if (pin[0], pin[1]) not in released]
        candidates.extend(bridge_pins)
        candidates.extend(
            pin for pin in mirror_pins if (pin[0], pin[1]) not in released
        )
        candidates.extend(await self._cert_binding_pins(db))
        candidates.extend(
            (mac, ip, SWITCH_PIN_ZONE)
            for mac, ip in await registered_switch_addresses(db)
        )
        return self._validated_lease_pairs(candidates)

    async def _released_lease_pairs(
        self,
        db: "UnifiedDatabase",
        candidates: list[tuple[str, str, str | None]],
    ) -> set[tuple[str, str]]:
        from ....core.database_keys import DatabaseKeys
        from ...infrastructure.lease_lookup import (
            has_newer_lease_event,
            lease_indexes_match,
            lease_release_key,
        )

        pairs = list(dict.fromkeys((mac, ip) for mac, ip, _ in candidates))
        released: set[tuple[str, str]] = set()
        for offset in range(0, len(pairs), 50):
            batch = pairs[offset : offset + 50]
            live_markers, saved_markers = await db.mget_durable_copies(
                [lease_release_key(mac, ip) for mac, ip in batch]
            )
            marked = [
                (mac, ip, [marker for marker in (live, saved) if marker is not None])
                for (mac, ip), live, saved in zip(
                    batch, live_markers, saved_markers, strict=True
                )
                if live is not None or saved is not None
            ]
            if not marked:
                continue
            indexes = await db.mget_primary(
                [
                    key
                    for mac, ip, _ in marked
                    for key in (
                        DatabaseKeys.dhcp_lease_key(mac),
                        f"dhcp_lease_by_ip:{ip}",
                    )
                ]
            )
            for (mac, ip, markers), forward, reverse in zip(
                marked, indexes[::2], indexes[1::2], strict=True
            ):
                if not (
                    lease_indexes_match(forward, reverse, mac, ip)
                    and all(
                        isinstance(marker, dict)
                        and isinstance(stamp := marker.get("event_stamp"), str)
                        and has_newer_lease_event(stamp, forward)
                        and has_newer_lease_event(stamp, reverse)
                        for marker in markers
                    )
                ):
                    released.add((mac, ip))
        return released

    @staticmethod
    async def _lease_pin_rows(db: Any, pattern: str) -> AsyncIterator[tuple[str, dict]]:
        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match=pattern, count=500)
            for offset in range(0, len(keys), 100):
                batch = keys[offset : offset + 100]
                rows = await db.mget(batch)
                for key, row in zip(batch, rows, strict=True):
                    if isinstance(row, dict):
                        yield key, row
            if cursor == 0:
                break

    async def _lease_mirror_pins(
        self, db: Any, setup_pool: tuple[int, int] | None
    ) -> list[tuple[str, str, str | None]]:
        pins: list[tuple[str, str, str | None]] = []
        async for key, row in self._lease_pin_rows(db, "dhcp_lease:*"):
            ip = str(row.get("ip_address") or "")
            if ip and not _in_stage1_pool(ip, setup_pool):
                pins.append((key.split(":", 1)[1], ip, None))
        return pins

    @staticmethod
    def _valid_lease_candidates(
        candidates: list[tuple[str, str, str | None]],
    ) -> Iterator[tuple[str, str, str | None]]:
        from ....infrastructure.validation.validators.unified import MAC_PATTERN

        for mac, ip, zone_id in candidates:
            mac_l = str(mac).lower()
            if not MAC_PATTERN.fullmatch(mac_l):
                continue
            try:
                ipaddress.IPv4Address(ip)
            except (ValueError, TypeError):
                continue
            yield mac_l, ip, zone_id

    @classmethod
    def _validated_lease_pairs(
        cls, candidates: list[tuple[str, str, str | None]]
    ) -> dict[str, tuple[str, str | None]]:
        pins: dict[str, tuple[str, str | None]] = {}
        for mac, ip, zone_id in cls._valid_lease_candidates(candidates):
            pins.setdefault(ip, (mac, zone_id))
        return pins

    async def _cert_binding_pins(self, db: Any) -> list[tuple[str, str, str | None]]:
        from ....core.db_utils.cert_macs import newest_mac_per_cert

        pins: list[tuple[str, str, str | None]] = []
        try:
            newest = await newest_mac_per_cert(db, primary_only=True)
            if not newest:
                return pins
            async for key, data in self._lease_pin_rows(db, "ip_cert_binding:*"):
                serial = str(data.get("certificate_serial") or "")
                entry = newest.get(serial)
                if not entry:
                    continue
                key_str = key.decode() if isinstance(key, bytes) else str(key)
                ip = str(data.get("ip_address") or key_str.rsplit(":", 1)[-1])
                pins.append((entry[0], ip, "admin"))
        except Exception as e:
            self._logger.debug(f"cert-binding pins skipped: {e}")
        return pins

    def _vlan_segments(self, net: Any) -> list[tuple[str, str, str]]:
        segments: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        for zone in list((self._zones or {}).values()):
            bridge = str(getattr(zone, "bridge_name", "") or "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge):
                continue
            try:
                network = ipaddress.IPv4Network(
                    str(getattr(zone, "subnet", "") or ""), strict=False
                )
                gateway = str(
                    getattr(zone, "default_gateway", None)
                    or next(iter(network.hosts()))
                )
                ipaddress.IPv4Address(gateway)
            except (ValueError, TypeError, StopIteration):
                continue
            if (bridge, str(network)) in seen:
                continue
            seen.add((bridge, str(network)))
            segments.append((bridge, str(network), gateway))
        if segments:
            return segments
        for zone in ("ADMIN", "TRUSTED", "GUEST", "IOT", "ISOLATION"):
            bridge = str(getattr(net, f"{zone}_BRIDGE", "") or "")
            subnet = str(getattr(net, f"{zone}_SUBNET", "") or "")
            gateway = str(getattr(net, f"{zone}_GATEWAY", "") or "")
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge):
                continue
            try:
                network = ipaddress.IPv4Network(subnet, strict=False)
                ipaddress.IPv4Address(gateway)
            except (ValueError, TypeError):
                continue
            segments.append((bridge, str(network), gateway))
        return segments

    @staticmethod
    def _lease_only_dns_ports(net: Any) -> list[tuple[str, str]]:
        if not getattr(net, "LEASE_ALLOWLIST_DNS_ENFORCED", True):
            return []
        dns = get_config().dns
        ports = ["53", str(int(dns.UNBOUND_FRONT_PORT)), str(int(dns.DOQ_SERVER_PORT))]
        if "853" not in ports:
            ports.append("853")
        if dns.DOH_ENABLED:
            ports.append(str(int(dns.DOH_SERVER_PORT)))
        out: list[tuple[str, str]] = []
        for port in dict.fromkeys(ports):
            out += [("udp", port), ("tcp", port)]
        return out

    async def _ipv6_prefix_owners(
        self, db: Any, pins: dict[str, tuple[str, str]], net: Any, *, vlan: bool
    ) -> list[tuple[str, str, list[str]]]:
        from ....infrastructure.validation.validators.unified import MAC_PATTERN

        if vlan or not getattr(net, "IPV6_ENABLED", False):
            return []
        by_zone: dict[str, set[str]] = {}
        for mac, zone_id in pins.values():
            by_zone.setdefault(str(zone_id), set()).add(str(mac).lower())
        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match="zone_assignment:*", count=100)
            for key in keys:
                data = await db.get(key)
                if not isinstance(data, dict) or not data.get("is_active", True):
                    continue
                mac, zone_id = data.get("device_mac"), data.get("zone_id")
                if mac and zone_id:
                    by_zone.setdefault(str(zone_id), set()).add(str(mac).lower())
            if cursor == 0:
                break
        owners: list[tuple[str, str, list[str]]] = []
        for zone_id, zone in sorted((self._zones or {}).items()):
            identities = set(by_zone.get(str(zone_id), ()))
            if getattr(zone, "ipv6_shared", False):
                identities.update(zone_macs(zone))
            macs = sorted(m for m in identities if MAC_PATTERN.fullmatch(m))
            try:
                valid_prefixes = zone_prefixes(zone)
            except ValueError:
                self._logger.warning("Invalid IPv6 prefix skipped for zone %s", zone_id)
                continue
            for prefix in valid_prefixes:
                owners.append((str(zone_id), prefix, macs))
        return owners

    def _ipv6_pin_input_ports(self, net: Any) -> list[tuple[str, str]]:
        ports = [("tcp", "22"), ("tcp", str(int(net.GADNET_PORT)))]
        dns = self._lease_only_dns_ports(net)
        if not dns:
            dns = [(proto, "53") for proto in ("udp", "tcp")]
        return ports + dns

    async def _admin_bridge_macs(
        self, db: Any, pins: dict[str, tuple[str, str]]
    ) -> set[str]:
        from ....core.db_utils.cert_macs import newest_mac_per_cert
        from ....infrastructure.validation.validators.unified import MAC_PATTERN

        macs: set[str] = set()
        try:
            newest = await newest_mac_per_cert(db) or {}
            macs.update(str(entry[0]).lower() for entry in newest.values() if entry)
        except Exception as exc:  # noqa: BLE001
            self._logger.debug(f"admin MACs: certificate MACs unreadable: {exc}")
        for pattern in (
            "zone_assignment:*",
            "ip_cert_binding:*",
            "cross_bridge_admin:*",
        ):
            cursor = 0
            while True:
                cursor, keys = await db.scan(cursor, match=pattern, count=100)
                for key in keys:
                    data = await db.get(key)
                    if not isinstance(data, dict):
                        continue
                    if pattern.startswith("cross_bridge_admin"):
                        if data.get("mac_address"):
                            macs.add(str(data["mac_address"]).lower())
                        continue
                    if pattern.startswith("zone_assignment"):
                        if data.get("zone_id") != "admin" or not data.get(
                            "is_active", True
                        ):
                            continue
                        if data.get("device_mac"):
                            macs.add(str(data["device_mac"]).lower())
                        ip = data.get("current_ip") or data.get("ip_address")
                    else:
                        key_str = key.decode() if isinstance(key, bytes) else str(key)
                        ip = data.get("ip_address") or key_str.rsplit(":", 1)[-1]
                    if ip and str(ip) in pins:
                        macs.add(pins[str(ip)][0])
                if cursor == 0:
                    break
        return {m for m in macs if MAC_PATTERN.fullmatch(m)}

    async def reconcile_portscan_chain(self) -> tuple[bool, str]:
        from ....core.admin_state import is_admin_configured
        from ....core.config import get_config

        mon = get_config().monitoring
        tcp_ports, udp_ports = (
            portscan_router_service_ports()
            if getattr(mon, "PORTSCAN_SKIP_ROUTER_SERVICES", True)
            else ([], [])
        )
        return await self._nft_reconcile_portscan(
            enabled=bool(
                await is_admin_configured() and mon.PORTSCAN_DETECTION_ENABLED
            ),
            window_seconds=max(10, int(mon.PORTSCAN_WINDOW_SECONDS)),
            per_min=max(1, int(mon.PORTSCAN_LOG_RATE_PER_MIN)),
            tcp_ports=tcp_ports,
            udp_ports=udp_ports,
        )

    async def reconcile_mac_ip_pinning(
        self,
        extra_pins: list[tuple[str, str, str | None]] | None = None,
        *,
        dhcp_lease: tuple[str, str, str | None] | None = None,
    ) -> tuple[bool, str]:
        async with self._pinning_lock:
            return await self._reconcile_mac_ip_pinning_unlocked(
                extra_pins, dhcp_lease=dhcp_lease
            )

    async def _reconcile_mac_ip_pinning_unlocked(
        self,
        extra_pins: list[tuple[str, str, str | None]] | None,
        *,
        dhcp_lease: tuple[str, str, str | None] | None,
    ) -> tuple[bool, str]:
        from ....core.admin_state import is_admin_configured
        from ....core.config import get_config
        from ....core.database import db

        admin_configured = await is_admin_configured()
        if not admin_configured and dhcp_lease is None:
            return (True, "stage-1 noop")
        topology = await db.get("system:network_topology")
        mode = topology.get("mode") if isinstance(topology, dict) else None
        if not admin_configured:
            return (True, "stage-1 noop")
        if mode not in ("flat", "vlan"):
            return (True, "topology unknown noop")
        vlan = mode == "vlan"
        if vlan and not get_config().network.VLAN_PINNING_ENABLED:
            return (True, "vlan pinning disabled")

        try:
            candidates = extra_pins
            if dhcp_lease is not None:
                candidates = [dhcp_lease, *(extra_pins or [])]
            pins = await self._collect_lease_pins(candidates)
            if dhcp_lease is not None:
                mac, ip, _ = dhcp_lease
                if not await self._dhcp_pin_is_current(db, mac.lower(), ip):
                    return (True, "DHCP lease no longer current")
        except Exception as exc:  # noqa: BLE001
            return (False, f"lease collection failed: {exc!r}")

        return await _finish_zone_write(
            self._write_pinning_rules(pins, get_config().network, vlan=vlan, db=db)
        )

    @staticmethod
    async def _dhcp_pin_is_current(db: "UnifiedDatabase", mac: str, ip: str) -> bool:
        from ....core.database_keys import DatabaseKeys
        from ...infrastructure.lease_lookup import lease_indexes_match

        forward, reverse = await db.mget_primary(
            [DatabaseKeys.dhcp_lease_key(mac), f"dhcp_lease_by_ip:{ip}"]
        )
        return lease_indexes_match(forward, reverse, mac, ip)

    async def _write_pinning_rules(
        self, pins: dict[str, tuple[str, str]], net: Any, *, vlan: bool, db: Any
    ) -> tuple[bool, str]:
        try:
            ok, detail = await self._nft_reconcile_pinning(pins, net, vlan=vlan, db=db)
        except Exception as exc:  # noqa: BLE001
            return (False, f"{self.MAC_PIN_CHAIN} rebuild failed: {exc!r}")
        if not ok:
            return (False, detail)

        if net.ARP_PINNING_ENABLED:
            try:
                await self._rebuild_arp_pin_chain(pins)
            except Exception as exc:  # noqa: BLE001
                return (False, f"{self.ARP_PIN_CHAIN} rebuild failed: {exc!r}")
        return (True, f"{len(pins)} lease pin(s)")

    async def _rebuild_arp_pin_chain(self, pins: dict[str, tuple[str, str]]) -> None:
        from ....infrastructure.system.privileged import (
            PrivilegedOperationError,
            priv_arp_pin_sync_async,
        )

        await nft.replace_chain(
            names.ARP_PIN,
            nftz.arp_pin_rules(pins),
            family=names.ARP_FAMILY,
            table=names.ARP_TABLE,
        )

        try:
            summary = await priv_arp_pin_sync_async(
                {ip: mac for ip, (mac, _zone) in pins.items()}
            )
        except PrivilegedOperationError as exc:
            self._logger.warning(
                f"ebtables: {self.ARP_PIN_CHAIN} FORWARD sync refused: "
                f"rc={exc.returncode} {exc.stderr.strip()[:160]!r}"
            )
            raise NetworkError(
                f"ARP FORWARD sync refused (rc={exc.returncode})"
            ) from exc
        else:
            self._logger.debug(f"ebtables: {self.ARP_PIN_CHAIN} FORWARD sync {summary}")

    async def reconcile_boot_window_permit(
        self, zones: "list[NetworkZone]", *, flat_mode: bool
    ) -> None:
        if not zones:
            return
        try:
            confirmed = await self._confirm_nft_boot_window_dispatch(zones, flat_mode)
            if confirmed:
                await self.remove_boot_window_permit()
        except Exception as exc:
            self._logger.warning("Boot-window permit reconcile unconfirmed: %s", exc)

    async def _confirm_nft_boot_window_dispatch(
        self, zones: "list[NetworkZone]", flat_mode: bool
    ) -> bool:
        rules = await nft.table_rules()
        if not any(
            rule.chain in self._NFT_BOOT_WINDOW_CHAINS
            and rule.comment in self.BOOT_WINDOW_PERMIT_COMMENTS
            for rule in rules
        ):
            return False
        if not any(
            rule.chain == names.BASE_FORWARD
            and rule.expr == [{"jump": {"target": names.ZONE_DISPATCH}}]
            for rule in rules
        ):
            return False

        dispatch = [rule for rule in rules if rule.chain == names.ZONE_DISPATCH]
        populated = {rule.chain for rule in rules}
        for zone in zones:
            chain = nftz.zone_chain_name(zone.zone_id)
            if chain not in populated:
                return False
            jumps = [rule for rule in dispatch if rule.verdict == f"jump {chain}"]
            if not self._nft_zone_dispatch_scopes_confirmed(zone, flat_mode, jumps):
                return False
        return True

    @staticmethod
    def _nft_zone_dispatch_scopes_confirmed(
        zone: "NetworkZone", flat_mode: bool, jumps: list[nft.NftRule]
    ) -> bool:
        if flat_mode and zone.flat_mode_ip_start and zone.flat_mode_ip_end:
            scope: Any = {
                "range": [str(zone.flat_mode_ip_start), str(zone.flat_mode_ip_end)]
            }
            left = [
                {"payload": {"protocol": "ip", "field": field}}
                for field in ("saddr", "daddr")
            ]
        else:
            scope = zone.bridge_name
            left = [{"meta": {"key": field}} for field in ("iifname", "oifname")]
        conditions = [
            [expr for expr in rule.expr if "counter" not in expr and "jump" not in expr]
            for rule in jumps
        ]
        return all(
            [{"match": {"op": "==", "left": key, "right": scope}}] in conditions
            for key in left
        )

    async def remove_boot_window_permit(self) -> int:
        return await self._nft_remove_boot_window_permit()

    MDNS_FILTER_CHAIN = "MDNS_FILTER"
    MDNS_INPUT_CHAIN = "MDNS_INPUT"
    MDNS_MULTICAST_V4 = MDNS_IPV4_MULTICAST_GROUP
    MDNS_MULTICAST_V6 = MDNS_IPV6_MULTICAST_GROUP
    _MDNS_PORT = MDNS_PORT

    @staticmethod
    def _mdns_usable_devices(devices: list) -> list:
        from ...smart_home.participants import has_mac, is_mdns_participant

        return [d for d in devices if is_mdns_participant(d) and has_mac(d)]

    def _mdns_accepts(
        self, devices: list, zone_id_to_bridge: dict[str, str]
    ) -> list[tuple[str, str]]:
        accepts: list[tuple[str, str]] = []
        for device in self._mdns_usable_devices(devices):
            bridge = zone_id_to_bridge.get(device.zone_id)
            if not bridge:
                self._logger.debug(
                    f"MDNS: skipping device {device.device_mac} "
                    f"(no bridge for zone {device.zone_id})"
                )
                continue
            accepts.append((bridge, device.device_mac))
        return accepts

    async def apply_smart_home_firewall_rules(
        self,
        devices: list,
    ) -> tuple[bool, str]:
        from ....core.admin_state import is_admin_configured

        if not await is_admin_configured():
            self._logger.info(
                "MDNS_FILTER: Stage 1 (no admin) — skipping firewall apply"
            )
            return (True, "stage-1 noop")

        from ....network.smart_home.knobs import mdns_filter_drop_log_limit

        log_limit = mdns_filter_drop_log_limit()
        zone_id_to_bridge = {
            zone_id: zone.bridge_name
            for zone_id, zone in self._zones.items()
            if zone.bridge_name
        }
        return await self._nft_apply_mdns_filter(devices, log_limit, zone_id_to_bridge)

    async def tear_down_smart_home_firewall_rules(self) -> tuple[bool, str]:
        script = nft.NftScript()
        for chain in (names.MDNS_FILTER, names.MDNS_INPUT):
            script.add_chain(chain).flush_chain(chain)
        try:
            await nft.apply(script)
        except nft.NftError as exc:
            return (False, f"MDNS_FILTER flush failed: {exc}")
        return (True, "torn down")

    ISOLATION_CHAIN = "GADNET_ISOLATION"

    async def apply_isolation_firewall_rules(self, macs: list[str]) -> tuple[bool, str]:
        return await self._apply_isolation(macs)

    @staticmethod
    def _read_isolation_request(path: Path) -> str | None:
        try:
            return path.read_text(encoding="ascii")
        except FileNotFoundError:
            return None

    @staticmethod
    def _write_isolation_request(path: Path, request: str) -> None:
        staged = None
        try:
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
                staged = stream.name
                stream.write(request.encode("ascii"))
            os.chmod(staged, 0o660)
            os.replace(staged, path)
            staged = None
        finally:
            _safe_unlink(staged)

    def _pending_isolation_request(
        self, requested: Path, acknowledged: Path
    ) -> str | None:
        request = self._read_isolation_request(requested)
        if request and request != self._read_isolation_request(acknowledged):
            return request
        return None

    async def _apply_isolation(
        self, macs: list[str] | None = None, *, pending_only: bool = False
    ) -> tuple[bool, str]:
        from ....auth.security_lock import _lock_directory
        from ....core.admin_state import is_admin_configured

        try:
            directory = _lock_directory()
            requested = directory / "isolation-firewall.requested"
            acknowledged = directory / "isolation-firewall.applied"
            if pending_only:
                if self._pending_isolation_request(requested, acknowledged) is None:
                    return (True, "no pending rebuild")
            elif macs is None:
                self._write_isolation_request(requested, uuid4().hex)
            async with security_lock("isolation-firewall:apply"):
                if not await is_admin_configured():
                    return (True, "stage-1 noop")
                request = None
                if macs is None:
                    request = self._pending_isolation_request(requested, acknowledged)
                    if request is None:
                        return (True, "no pending rebuild")
                    macs = sorted(await self.collect_isolation_macs())
                result = await _finish_zone_write(self._write_isolation_rules(macs))
                if request and result[0]:
                    self._write_isolation_request(acknowledged, request)
        except (OSError, TimeoutError) as error:
            self._logger.warning(f"GADNET_ISOLATION: reconcile failed: {error}")
            raise
        if not result[0]:
            self._logger.warning("%s", result[1])
        return result

    async def _write_isolation_rules(self, macs: list[str]) -> tuple[bool, str]:
        log_limit = get_config().network.ISOLATION_DROP_LOG_LIMIT
        return await self._nft_apply_isolation(macs, log_limit)

    async def reconcile_isolation_rules(
        self, *, pending_only: bool = False
    ) -> tuple[bool, str]:
        return await self._apply_isolation(pending_only=pending_only)

    async def collect_isolation_macs(self) -> set[str]:
        from ....core.database import db

        macs: set[str] = set()
        async for row in self._isolation_rows(
            db,
            "zone_assignment:*",
            exclude_prefixes=("zone_assignment:cert:", "zone_assignment:device:"),
        ):
            if (
                isinstance(row, dict)
                and row.get("zone_id") == "isolation"
                and row.get("is_active", True)
            ):
                mac = row.get("device_mac")
                if isinstance(mac, str) and mac:
                    macs.add(mac)
        async for row in self._isolation_rows(db, "device_isolation_fp_mac:*"):
            mac = row.get("mac") if isinstance(row, dict) else row
            if isinstance(mac, str) and mac:
                macs.add(mac)
        return macs

    @staticmethod
    async def _isolation_rows(
        db: Any, pattern: str, *, exclude_prefixes: tuple[str, ...] = ()
    ) -> AsyncIterator[Any]:
        from ....core.exceptions import StorageError

        cursor = 0
        while True:
            cursor, keys = await db.scan_primary(cursor, match=pattern, count=1000)
            keys = [key for key in keys if not key.startswith(exclude_prefixes)]
            for offset in range(0, len(keys), 100):
                batch = keys[offset : offset + 100]
                rows = await db.mget_primary(batch)
                if len(rows) != len(batch) or any(row is None for row in rows):
                    raise StorageError("Isolation records changed or could not be read")
                for row in rows:
                    yield row
            if cursor == 0:
                break

    def _nft_zone_list(
        self,
        *,
        include: "NetworkZone | None" = None,
        exclude: str | None = None,
    ) -> list["NetworkZone"]:
        zones: dict[str, Any] = dict(self._zones)
        if include is not None:
            zones[include.zone_id] = include
        if exclude is not None:
            zones.pop(exclude, None)
        out = []
        for zone in zones.values():
            if not self.VALID_ZONE_ID_PATTERN.match(str(getattr(zone, "zone_id", ""))):
                self._logger.warning(
                    f"nft: zone id {getattr(zone, 'zone_id', None)!r} cannot name a "
                    "chain - zone not dispatched"
                )
                continue
            out.append(zone)
        return out

    async def _nft_resolve_flat(self, flat_mode: bool | None) -> bool:
        if flat_mode is not None:
            self._nft_flat_mode = bool(flat_mode)
            return self._nft_flat_mode
        if self._nft_flat_mode is not None:
            return self._nft_flat_mode
        try:
            from ....core.database import db

            topology = await db.get("system:network_topology")
            mode = topology.get("mode") if isinstance(topology, dict) else None
        except Exception:  # noqa: BLE001
            mode = None
        return mode == "flat"

    async def _nft_link_local(self, bridge: str) -> str | None:
        if not bridge:
            return None
        cached = self._nft_ll_cache.get(bridge)
        if cached:
            return cached
        try:
            ll = await self._get_router_link_local(bridge)
        except Exception:  # noqa: BLE001
            ll = None
        if ll:
            self._nft_ll_cache[bridge] = ll
        return ll

    async def _nft_gateway_v6(self, zone: "NetworkZone", flat_mode: bool) -> str | None:
        subnet_v6 = getattr(zone, "subnet_v6", None)
        if subnet_v6:
            try:
                return str(
                    next(iter(ipaddress.IPv6Network(subnet_v6, strict=False).hosts()))
                )
            except (ValueError, StopIteration):
                pass
        if not flat_mode:
            return await self._nft_link_local(zone.bridge_name)
        return None

    async def _nft_shared_chains(
        self, zones: list["NetworkZone"], flat_mode: bool
    ) -> dict[str, list[str]]:
        from ....core.admin_state import pre_admin_access_confirmed

        await self._detect_wan_interface()
        net = get_config().network
        router_ip = net.ROUTER_IP
        lls: list[str] = []
        bridge_macs: list[str] = []
        for bridge in sorted({z.bridge_name for z in zones if z.bridge_name}):
            ll = await self._nft_link_local(bridge)
            if ll:
                lls.append(ll)
            mac = await self._bridge_mac(bridge)
            if mac:
                bridge_macs.append(mac)
        gateways_v6 = {
            z.zone_id: await self._nft_gateway_v6(z, flat_mode)
            for z in zones
            if not z.internet_access
        }
        first_boot_iface = (
            self.base_interface if await pre_admin_access_confirmed() else None
        )
        return {
            names.ZONE_DISPATCH: nftz.zone_dispatch_rules(
                zones,
                flat_mode=flat_mode,
                router_ip=router_ip,
                first_boot_iface=first_boot_iface,
                ra_guard_lls=lls,
                ra_guard_macs=bridge_macs,
            ),
            names.ZONE_INPUT_DISPATCH: nftz.zone_input_dispatch_rules(
                zones, flat_mode=flat_mode, flat_interface=self.base_interface
            ),
            names.CAPTIVE_DNAT: nftz.captive_dnat_rules(
                zones,
                flat_mode=flat_mode,
                router_ip=router_ip,
                http_port=_captive_http_port(),
                https_port=int(net.GADNET_PORT),
                gateways_v6=gateways_v6,
            ),
            names.ZONE_MASQ: nftz.zone_masq_rules(
                zones,
                flat_mode=flat_mode,
                wan=self.wan_interface,
                ula_nat=net.IPV6_MODE == "ula-nat",
            ),
        }

    @staticmethod
    def _nft_script_chains(
        script: "nft.NftScript", chains: dict[str, list[str]]
    ) -> None:
        for chain, rules in chains.items():
            script.add_chain(chain)
            script.flush_chain(chain)
            for rule in rules:
                script.add_rule(chain, rule)

    async def _nft_shared_script(
        self, zones: list["NetworkZone"], flat_mode: bool, script: "nft.NftScript"
    ) -> dict[str, list[str]]:
        from ...browser.onboarding import (
            BROWSER_ONLY_MAC_SET,
            WINDOWS_PROBE_SET_V4,
            WINDOWS_PROBE_SET_V6,
        )

        for zone in zones:
            script.add_chain(nftz.zone_chain_name(zone.zone_id))
            script.add_chain(nftz.zone_input_chain_name(zone.zone_id))
        script.add_set(nftz.ISOLATION_MAC_SET, "ether_addr")
        script.add_set(BROWSER_ONLY_MAC_SET, "ether_addr")
        script.add_set(WINDOWS_PROBE_SET_V4, "ipv4_addr", flags=("interval",))
        script.add_set(WINDOWS_PROBE_SET_V6, "ipv6_addr", flags=("interval",))
        chains = await self._nft_shared_chains(zones, flat_mode)
        self._nft_script_chains(script, chains)
        return chains

    _NFT_BOOT_WINDOW_CHAINS = (
        names.BASE_RULES_FORWARD_PRE,
        names.BASE_RULES_FORWARD,
        names.ZONES_FORWARD,
        names.ZONES_FORWARD_LATE,
    )

    async def _nft_remove_boot_window_permit(self) -> int:
        wanted = set(self.BOOT_WINDOW_PERMIT_COMMENTS)
        for attempt in (1, 2):
            script = nft.NftScript()
            count = 0
            for chain in self._NFT_BOOT_WINDOW_CHAINS:
                try:
                    rules = await nft.list_chain(chain)
                except nft.NftError as exc:
                    self._logger.warning(
                        f"boot-window permit: cannot read {chain}: {exc}"
                    )
                    continue
                for rule in rules:
                    if rule.comment in wanted:
                        script.delete_rule(chain, rule.handle)
                        count += 1
            if not count:
                return 0
            try:
                await nft.apply(script)
            except nft.NftError as exc:
                if attempt == 2:
                    self._logger.warning(f"boot-window permit not deletable: {exc}")
                    return 0
                continue
            self._logger.warning(
                f"Removed {count} boot-window FORWARD permit(s) - the zone "
                "matrix is in place, so a blanket LAN ACCEPT ahead of the "
                "implicit drops was a policy bypass for as long as it stood"
            )
            return count
        return 0

    async def nft_refresh_shared_chains(self, flat_mode: bool | None = None) -> None:
        fm = await self._nft_resolve_flat(flat_mode)
        script = nft.NftScript()
        await self._nft_shared_script(self._nft_zone_list(), fm, script)
        try:
            await nft.apply(script)
        except nft.NftError as exc:
            raise NetworkError(f"nft: zone dispatch rewrite failed: {exc}") from exc

    async def _nft_install_zone(self, zone: "NetworkZone", *, flat_mode: bool) -> None:
        from ..models import ZoneType

        if not self.VALID_ZONE_ID_PATTERN.match(zone.zone_id):
            raise ValidationError(f"Invalid zone_id for nft chain: {zone.zone_id}")
        fm = await self._nft_resolve_flat(flat_mode)
        net = get_config().network
        zones = self._nft_zone_list(include=zone)
        try:
            from ...doh_blocklist import DOH_IPV4_BLOCKLIST

            forward = nftz.zone_forward_rules(
                zone,
                {z.zone_id: z for z in zones},
                flat_mode=fm,
                router_ip=net.ROUTER_IP,
                router_ll=await self._nft_link_local(zone.bridge_name),
                dot_reject=bool(
                    _get_system_value(
                        "DOT_EGRESS_REJECT_FROM_INTERNET_ZONES", True, value_type=bool
                    )
                    and _zone_dns_is_router(zone)
                ),
                doh_reject=bool(
                    _get_system_value(
                        "DOH_EGRESS_REJECT_FROM_INTERNET_ZONES", True, value_type=bool
                    )
                    and _zone_dns_is_router(zone)
                ),
                doh_ips=DOH_IPV4_BLOCKLIST,
                private_nets=self.RFC1918_NETWORKS,
                drop_multicast=flat_multicast_dropped(zone, fm),
                multicast_net=IPV4_MULTICAST_NET,
                wan_interface=self.wan_interface,
            )
            inbound = nftz.zone_input_rules(
                zone,
                admin_port=int(net.GADNET_PORT),
                privileged_types=(ZoneType.ADMIN,),
                isolated_type=ZoneType.ISOLATED,
                dns_front_port=(
                    int(get_config().dns.UNBOUND_FRONT_PORT)
                    if get_config().dns.DNS_POLICY_FRONT_ENABLED
                    else None
                ),
            )
        except ValueError as exc:
            raise NetworkError(
                f"Zone isolation failed - firewall rules not created: {exc}"
            ) from exc

        script = nft.NftScript()
        inet_fw.nft_declare(script, zone.zone_id)
        self._nft_script_chains(
            script,
            {
                nftz.zone_chain_name(zone.zone_id): forward,
                nftz.zone_input_chain_name(zone.zone_id): inbound,
            },
        )
        await self._nft_shared_script(zones, fm, script)
        try:
            await nft.apply(script)
        except nft.NftError as exc:
            self._logger.error(
                f"CRITICAL: nft refused the firewall of zone {zone.zone_name}: {exc}"
            )
            raise NetworkError(
                f"Zone isolation failed - firewall rules not created: {exc}"
            ) from exc
        self._logger.info(
            f"nft: zone {zone.zone_name} installed ({len(forward)} forward, "
            f"{len(inbound)} IPv6 input rules); nothing persisted to rules-save - "
            "zone chains are re-rendered from zone state on every start"
        )

    async def _nft_remove_zone(self, zone: "NetworkZone") -> str:
        snapshot = await self.nft_snapshot_text()
        fm = await self._nft_resolve_flat(None)
        script = nft.NftScript()
        await self._nft_shared_script(
            self._nft_zone_list(exclude=zone.zone_id), fm, script
        )
        for chain in (
            nftz.zone_chain_name(zone.zone_id),
            nftz.zone_input_chain_name(zone.zone_id),
        ):
            script.add_chain(chain)
            script.flush_chain(chain)
            script.delete_chain(chain)
        try:
            await nft.apply(script)
        except nft.NftError as exc:
            self._logger.error(f"Error removing nft rules for {zone.zone_id}: {exc}")
            raise NetworkError(f"Failed to remove firewall rules: {exc}") from exc
        self._logger.info(f"Removed firewall rules for zone {zone.zone_id} (nft)")
        return snapshot

    @staticmethod
    async def nft_snapshot_text() -> str:
        try:
            doc = await nft.list_table(terse=True)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(f"nft snapshot unavailable: {exc}")
            doc = {"nftables": []}
        return json.dumps(
            {"backend": "nftables", "nft": nftz.owned_snapshot(doc)},
            sort_keys=True,
        )

    async def _nft_reconcile_zones(
        self, zones: "list[NetworkZone]", *, flat_mode: bool
    ) -> int:
        fm = await self._nft_resolve_flat(flat_mode)
        try:
            doc = await nft.list_table(terse=True)
        except Exception as exc:  # noqa: BLE001
            self._logger.warning(f"nft zone reconcile: table unreadable: {exc}")
            return 0
        counts: dict[str, int] = {}
        for item in doc.get("nftables", []):
            rule = item.get("rule") if isinstance(item, dict) else None
            if rule:
                counts[rule.get("chain", "")] = counts.get(rule.get("chain", ""), 0) + 1
        restored = 0
        for zone in zones:
            if not self.VALID_ZONE_ID_PATTERN.match(str(zone.zone_id)):
                continue
            if counts.get(nftz.zone_chain_name(zone.zone_id), 0):
                continue
            try:
                await self._nft_install_zone(zone, flat_mode=fm)
                restored += 1
            except Exception as exc:  # noqa: BLE001
                self._logger.error(f"nft zone reconcile: {zone.zone_id}: {exc}")
        if restored:
            self._logger.error(
                f"nft zone reconcile: re-installed {restored} zone chain(s) that "
                "read empty - their zone policy was not enforced until now"
            )
            return restored
        expected = await self._nft_shared_chains(self._nft_zone_list(), fm)
        if all(counts.get(chain, 0) == len(rules) for chain, rules in expected.items()):
            return 0
        script = nft.NftScript()
        await self._nft_shared_script(self._nft_zone_list(), fm, script)
        try:
            await nft.apply(script)
        except nft.NftError as exc:
            self._logger.warning(f"nft zone reconcile: dispatch rewrite failed: {exc}")
        return 0

    def _nft_allowlist_tails(
        self, net: Any, *, vlan: bool
    ) -> tuple[list[str], list[str]]:
        segments: list[tuple[str | None, str, str]]
        if vlan:
            segments = [(b, sn, gw) for b, sn, gw in self._vlan_segments(net)]
        else:
            segments = [(None, net.ROUTER_SUBNET, net.ROUTER_IP)]
        admin_source: str | None
        try:
            if vlan:
                admin = [
                    s for s in self._vlan_segments(net) if s[0] == net.ADMIN_BRIDGE
                ]
                admin_source = (
                    f"iifname {nft_expr.ifname(admin[0][0])} "
                    f"ip saddr {nft_expr.cidr(admin[0][1])}"
                    if admin
                    else None
                )
            else:
                admin_source = "ip saddr " + nft_expr.ip_range(
                    net.FLAT_ADMIN_IP_START, net.FLAT_ADMIN_IP_END
                )
        except ValueError as exc:
            self._logger.warning(f"nft pinning: admin source unusable: {exc}")
            admin_source = None
        return nftz.allowlist_tail_rules(
            segments,
            admin_source,
            (22, int(net.GADNET_PORT)),
            dns_ports=self._lease_only_dns_ports(net),
        )

    async def _nft_admin_bridge_script(
        self,
        net: Any,
        db: Any,
        pins: dict[str, tuple[str, str]],
        script: "nft.NftScript",
    ) -> None:
        bridge = str(net.ADMIN_BRIDGE)
        chains = (self.ADMIN_BRIDGE_CHAIN, self.ADMIN_BRIDGE_INPUT_CHAIN)
        macs = (
            sorted(await self._admin_bridge_macs(db, pins))
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge)
            else []
        )
        if not macs:
            self._logger.warning(
                f"{self.ADMIN_BRIDGE_CHAIN}: no admin MAC known - left open"
            )
            self._nft_script_chains(script, {c: [] for c in chains})
            return
        services = [("udp", "67-68")]
        front = int(get_config().dns.UNBOUND_FRONT_PORT)
        for port in ("53", str(front)):
            services += [("udp", port), ("tcp", port)]
        services.append(("tcp", str(net.GADNET_PORT)))
        self._nft_script_chains(
            script,
            {
                self.ADMIN_BRIDGE_CHAIN: nftz.admin_bridge_rules(
                    bridge, macs, input_chain=False
                ),
                self.ADMIN_BRIDGE_INPUT_CHAIN: nftz.admin_bridge_rules(
                    bridge, macs, input_chain=True, service_ports=services
                ),
            },
        )

    async def _nft_reconcile_pinning(
        self,
        pins: dict[str, tuple[str, str]],
        net: Any,
        *,
        vlan: bool,
        db: Any,
    ) -> tuple[bool, str]:
        forward = nftz.pinning_rules(pins, input_chain=False)
        inbound = nftz.pinning_rules(pins, input_chain=True)
        if net.LEASE_ALLOWLIST_ENFORCED:
            f_tail, i_tail = self._nft_allowlist_tails(net, vlan=vlan)
            forward += f_tail
            inbound += i_tail
        owners = await self._ipv6_prefix_owners(db, pins, net, vlan=vlan)
        forward += nftz.ipv6_prefix_pin_rules(owners)
        inbound += nftz.ipv6_prefix_pin_rules(
            owners, input_ports=self._ipv6_pin_input_ports(net)
        )
        script = nft.NftScript()
        self._nft_script_chains(
            script,
            {self.MAC_PIN_CHAIN: forward, self.MAC_PIN_INPUT_CHAIN: inbound},
        )
        admin_error: str | None = None
        if vlan and net.ADMIN_BRIDGE_MAC_ALLOWLIST:
            try:
                await self._nft_admin_bridge_script(net, db, pins, script)
            except Exception as exc:  # noqa: BLE001
                admin_error = f"{self.ADMIN_BRIDGE_CHAIN} rebuild failed: {exc!r}"
        else:
            self._nft_script_chains(
                script,
                {self.ADMIN_BRIDGE_CHAIN: [], self.ADMIN_BRIDGE_INPUT_CHAIN: []},
            )
        await nft.apply(script)
        if admin_error:
            return (False, admin_error)
        return (True, "")

    async def _nft_reconcile_portscan(
        self,
        *,
        enabled: bool,
        window_seconds: int,
        per_min: int,
        tcp_ports: list[int] | None = None,
        udp_ports: list[int] | None = None,
    ) -> tuple[bool, str]:
        chain = self.PORTSCAN_CHAIN
        try:
            if not enabled:
                await nft.flush_chain(chain)
                return (True, "portscan chain off")
            rules, sets = nftz.portscan_rules(
                per_min,
                self.RFC1918_NETWORKS,
                router_tcp_ports=tcp_ports or (),
                router_udp_ports=udp_ports or (),
            )
            before = nft.NftScript()
            for set_name, set_type in sets:
                before.add_set(
                    set_name,
                    set_type,
                    flags=("dynamic", "timeout"),
                    timeout=window_seconds,
                )
            await nft.replace_chain(chain, rules, before=before)
        except Exception as exc:  # noqa: BLE001
            return (False, f"{chain} rebuild failed: {exc!r}")
        logs = sum(1 for r in rules if " log prefix " in r)
        return (True, f"{chain}: {logs} log rule(s)")

    async def _nft_apply_mdns_filter(
        self,
        devices: list,
        log_limit: str,
        zone_id_to_bridge: dict[str, str],
    ) -> tuple[bool, str]:
        if not self._mdns_usable_devices(devices):
            ok, msg = await self.tear_down_smart_home_firewall_rules()
            if not ok:
                return (False, f"MDNS_FILTER tear-down failed: {msg}")
            return (True, "no capability-flagged devices (chain cleared)")
        accepts = self._mdns_accepts(devices, zone_id_to_bridge)
        try:
            forward_rules = nftz.mdns_filter_rules(
                accepts,
                list(zone_id_to_bridge.values()),
                log_limit=log_limit,
                mcast_v4=self.MDNS_MULTICAST_V4,
                mcast_v6=self.MDNS_MULTICAST_V6,
                port=int(self._MDNS_PORT),
            )
            input_rules = nftz.mdns_input_rules(
                accepts,
                mcast_v4=self.MDNS_MULTICAST_V4,
                mcast_v6=self.MDNS_MULTICAST_V6,
                port=int(self._MDNS_PORT),
            )
            script = nft.NftScript()
            for chain, rules in (
                (self.MDNS_FILTER_CHAIN, forward_rules),
                (self.MDNS_INPUT_CHAIN, input_rules),
            ):
                script.add_chain(chain).flush_chain(chain)
                for rule in rules:
                    script.add_rule(chain, rule)
            await nft.apply(script)
        except Exception as exc:  # noqa: BLE001
            return (False, f"MDNS_FILTER apply failed: {exc!r}")
        return (
            True,
            f"{len(forward_rules)} forward + {len(input_rules)} input rules "
            "applied (inet, both families)",
        )

    async def _nft_apply_isolation(
        self, macs: list[str], log_limit: str
    ) -> tuple[bool, str]:
        from ....infrastructure.validation.validators.unified import (
            validate_mac_address,
        )

        members: list[str] = []
        for mac in macs:
            norm = validate_mac_address(mac) if mac else None
            if not norm:
                continue
            try:
                members.append(nft_expr.mac(norm))
            except ValueError:
                continue
        members = list(dict.fromkeys(members))
        try:
            script = (
                nft.NftScript()
                .add_set(nftz.ISOLATION_MAC_SET, "ether_addr")
                .flush_set(nftz.ISOLATION_MAC_SET)
                .add_elements(nftz.ISOLATION_MAC_SET, members)
                .add_set(
                    nftz.ISOLATION_LOG_SET,
                    "ether_addr",
                    flags=("dynamic", "timeout"),
                    timeout=nftz.ISOLATION_LOG_SET_TIMEOUT,
                )
            )
            self._nft_script_chains(
                script, {self.ISOLATION_CHAIN: nftz.isolation_rules(log_limit)}
            )
            await nft.apply(script)
        except Exception as exc:  # noqa: BLE001
            return (False, f"GADNET_ISOLATION apply failed: {exc!r}")
        return (True, f"{len(members)} isolated MAC(s)")


__all__ = [
    "FirewallService",
    "SWITCH_PIN_ZONE",
    "refresh_infrastructure_pins",
    "registered_switch_addresses",
    "registered_switches",
]
