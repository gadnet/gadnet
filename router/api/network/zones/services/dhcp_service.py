#!/usr/bin/env python3

import asyncio
import contextlib
import ipaddress
import os
import re
import tempfile
import time
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from ....auth.security_lock import security_lock_revision
from ....core.config import _get_system_value
from ....core.db_utils.constants import (
    mac_cert_binding_key,
    mac_from_cert_binding_key,
)
from ....core.exceptions import NetworkError
from ....infrastructure.logging.logger_factory import get_module_logger
from ....infrastructure.persistence.atomic_config import write_override_atomic
from ....infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ....infrastructure.system.privileged import (
    PrivilegedOperationError,
    priv_command_argv,
    priv_read_async,
    priv_write_async,
)
from ....infrastructure.system.subprocess_manager import run_command_with_timeout
from ....infrastructure.validation.validators.unified import validate_mac_address
from ...infrastructure.dnsmasq_lock import (
    dnsmasq_service_lock,
    note_dnsmasq_restarted,
)
from ..utils import (
    FLAT_HOSTS_RECONCILE_PENDING,
    _execute_validated_command,
    _finish_zone_write,
    _safe_unlink,
    flat_hosts_reconcile_key,
    ip_in_range,
)

_CLEAR_RELEASED_LEASE = """
local raw = redis.call('GET', KEYS[1])
if not raw then return 1 end
local ok, row = pcall(cjson.decode, raw)
if not ok or type(row) ~= 'table' then return 0 end
if row.ip_address ~= ARGV[1] then return 2 end
return redis.call('DEL', KEYS[1])
"""

_audit_silent_logger = get_module_logger(__name__)
_FLAT_HOST_BATCH_SIZE = 100

if TYPE_CHECKING:
    from ..models import NetworkZone


@dataclass
class _FlatHostsContext:

    zone_id: str
    tag: str
    lines: list[str]
    seen_macs: set[str]
    entry_count: int
    zone_range_start: str | None
    zone_range_end: str | None
    cert_newest_mac: dict[str, tuple[str, str]]
    all_bindings: list[tuple[str, dict[str, Any]]]
    binding_certificates: dict[str, str]
    reservation_ips: dict[str, str | None]
    pinned_ips: dict[str, str]
    superseded: list[tuple[str, str, str]]


@dataclass(frozen=True)
class _LeaseReleaseSnapshot:
    lease_ip: str | None
    retained: list[str]
    conflict: bool


@dataclass
class BaseDnsmasqSnapshot:

    path: Path
    original: bytes = field(repr=False)
    prepared: bytes | None = field(default=None, repr=False)


async def disassociate_station(mac_address: str) -> bool:
    from ....infrastructure.system.command_executor import CommandExecutor

    mac = validate_mac_address(mac_address)
    if not mac:
        _audit_silent_logger.warning(
            f"disassociate_station: invalid MAC {mac_address!r}, not sent"
        )
        return False
    iface = _get_system_value("WLAN_INTERFACE", "wlan0")
    cmd = ["hostapd_cli", "-i", iface, "disassociate", mac]
    from ...wireless.router_disassoc import mark_router_disassociation

    await mark_router_disassociation(mac, reason="disassociate_station")
    try:
        result = await CommandExecutor.execute_validated_command(
            cmd=cmd,
            command_type="network",
            ignore_errors=True,
            timeout_seconds=5,
        )
    except Exception as exc:
        _audit_silent_logger.warning(
            f"disassociate_station: hostapd_cli unavailable for {mac}: {exc}"
        )
        return False
    stdout = (getattr(result, "stdout", "") or "").strip()
    if result.return_code == 0 and "OK" in stdout.split():
        _audit_silent_logger.info(
            f"disassociate_station: hostapd dropped {mac} on {iface} — "
            "it will re-associate and re-DHCP"
        )
        return True
    stderr = (getattr(result, "stderr", "") or "").strip()
    hint = (
        f"hostapd_cli could not reach hostapd — check /var/run/hostapd/{iface}"
        if result.return_code != 0 and not stdout
        else "wired client, unknown STA, or hostapd answered FAIL"
    )
    _audit_silent_logger.warning(
        f"disassociate_station: hostapd did not drop {mac} on {iface} "
        f"(rc={result.return_code}, reply={stdout[:80]!r}, "
        f"stderr={stderr[:120]!r}); {hint}"
    )
    return False


class DHCPService:

    DHCP_CONFIG_DIR = "/etc/dhcp/zones"
    DHCP_HOSTS_DIR = "/etc/dhcp/hosts"
    DHCP_LEASE_FILE_DEFAULT = "/var/lib/dhcp/dhcpd.leases"
    MIN_LEASE_FIELDS = 4
    _DHCP_HOSTNAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
    _DHCP_HOSTNAME_MAX_LEN = 63

    _reload_lock = asyncio.Lock()
    _reload_pending = False
    _last_reload_time: float = 0.0
    _last_reload_started_at: float = 0.0
    RELOAD_DEBOUNCE_SECONDS = 1.0

    def __init__(self) -> None:
        self._logger = get_module_logger(__name__)
        self.DHCP_LEASE_FILE = self._resolve_lease_file()

    @classmethod
    def _resolve_lease_file(cls) -> str:
        raw = _get_system_value("DHCP_LEASE_FILES", cls.DHCP_LEASE_FILE_DEFAULT)
        for candidate in str(raw or "").split(","):
            candidate = candidate.strip()
            if candidate:
                return candidate
        return cls.DHCP_LEASE_FILE_DEFAULT

    @classmethod
    def sanitize_dhcp_hostname(cls, name: object) -> str:
        if name is None:
            return ""
        safe = cls._DHCP_HOSTNAME_SAFE_RE.sub("", str(name))
        return safe[: cls._DHCP_HOSTNAME_MAX_LEN]

    @staticmethod
    def _captive_api_trusted() -> bool:
        return _get_system_value("CAPTIVE_PORTAL_API_TRUSTED", False, bool)

    @staticmethod
    def _captive_portal_url() -> str:
        hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        port = _get_system_value("GADNET_PORT", "8443")
        return f"https://admin.{hostname}:{port}/.well-known/captive-portal"

    @staticmethod
    def _lease_time_to_seconds(lease_time: str) -> int | None:
        if not lease_time or lease_time.lower() == "infinite":
            return None
        try:
            s = lease_time.strip().lower()
            if s[-1].isdigit():
                return int(s)
            unit = s[-1]
            value = int(s[:-1])
            multiplier = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}.get(unit)
            if multiplier is None:
                return None
            return value * multiplier
        except (ValueError, IndexError):
            return None

    def _renewal_rebind_options(self, lease_time: str, *tags: str) -> str:
        seconds = self._lease_time_to_seconds(lease_time)
        if seconds is None:
            return ""
        t1 = seconds // 2
        t2 = (seconds * 7) // 8
        prefix = "".join(f"tag:{tag}," for tag in tags)
        return (
            f"# RFC 2131 §3.3: T1 renewal + T2 rebinding times (audit T2.1).\n"
            f"dhcp-option={prefix}58,{t1}\n"
            f"dhcp-option={prefix}59,{t2}\n"
        )

    def _get_zone_ipv6_subnet(self, zone_id: str) -> str:
        try:
            from ....core.config import get_config

            config = get_config()
            if not config.network.IPV6_ENABLED:
                return ""
            return config.network.get_zone_ipv6_subnet(zone_id)
        except Exception:
            return ""

    def _ce_ra_config(self, zone, *, flat: bool = False) -> str:
        from api.network.ipv6_ce import flat_ra_owner, ra_lifetime

        if flat and zone.zone_id != flat_ra_owner:
            return "# Shared-link RA is emitted by the CE link owner.\n"
        interval, lifetime = ra_lifetime(zone.zone_id)
        bridge = zone.bridge_name
        config = (
            "\n# DHCPv6 CE / SLAAC; kernel lifetimes are authoritative\n"
            "enable-ra\n"
            f"dhcp-range=::,constructor:{bridge},ra-stateless,64\n"
            f"ra-param={bridge},{interval},{lifetime}\n"
            f"dhcp-option=tag:{bridge},option6:dns-server,[fe80::]\n"
            f"dhcp-option=tag:{bridge},option6:domain-search,{zone.dhcp_domain_name}\n"
        )
        if not flat and zone.zone_id == "isolation" and self._captive_api_trusted():
            config += self._captive_dhcpv6_option(bridge)
        return config

    def _captive_dhcpv6_option(self, bridge: str) -> str:
        return f'dhcp-option=tag:{bridge},option6:103,"{self._captive_portal_url()}"\n'

    def generate_dhcp_config(
        self,
        zone: "NetworkZone",
        flat_mode: bool = False,
        admin_configured: bool = True,
    ) -> str:
        if flat_mode:
            return self._generate_flat_dhcp_config(
                zone, admin_configured=admin_configured
            )
        return self._generate_vlan_dhcp_config(zone)

    def _generate_vlan_dhcp_config(self, zone: "NetworkZone") -> str:
        network = ipaddress.IPv4Network(zone.subnet, strict=False)
        netmask = str(network.netmask)
        gateway_ip = zone.default_gateway or str(next(iter(network.hosts())))
        dns_servers = ",".join(zone.dns_servers) if zone.dns_servers else gateway_ip
        lease_time = zone.dhcp_lease_time
        domain_name = zone.dhcp_domain_name
        tag = f"zone_{zone.zone_id}"

        range_end = zone.dhcp_range_end
        if zone.dhcp_max_leases is not None:
            try:
                start = ipaddress.IPv4Address(zone.dhcp_range_start)
                capped = start + (int(zone.dhcp_max_leases) - 1)
                if capped < ipaddress.IPv4Address(zone.dhcp_range_end):
                    range_end = str(capped)
            except (ValueError, TypeError):
                range_end = zone.dhcp_range_end

        option_scope = f"tag:{tag},tag:{zone.bridge_name}"
        config = f"""# DHCP configuration for zone: {zone.zone_name}
# Generated by gadnet zones.py - DO NOT EDIT MANUALLY

interface={zone.bridge_name}
dhcp-range=set:{tag},{zone.dhcp_range_start},{range_end},{netmask},{lease_time}
dhcp-option={option_scope},option:router,{gateway_ip}
dhcp-option={option_scope},option:dns-server,{dns_servers}
dhcp-option={option_scope},option:domain-name,{domain_name}
# Note: DHCP option 54 (server-identifier) is auto-managed by dnsmasq
# from the bind-interface IP and MUST NOT be set via dhcp-option -
# dnsmasq rejects any such directive with "bad dhcp-option".
{self._renewal_rebind_options(lease_time, tag, zone.bridge_name)}"""

        if zone.zone_id == "isolation" and self._captive_api_trusted():
            captive_url = self._captive_portal_url()
            config += "# RFC 8910: Captive Portal Identification\n"
            config += f"dhcp-option-force={option_scope},114,{captive_url}\n"

        config += """
dhcp-authoritative
"""

        return config + self._vlan_ipv6_config(zone, tag, lease_time)

    def _vlan_ipv6_config(self, zone: "NetworkZone", tag: str, lease_time: str) -> str:
        config = ""
        ipv6_subnet = self._get_zone_ipv6_subnet(zone.zone_id)
        from api.core.config import get_config

        routed_pd = (
            get_config().network.IPV6_ENABLED
            and get_config().network.IPV6_MODE == "routed-pd"
        )
        if routed_pd:
            return config + self._ce_ra_config(zone)
        if ipv6_subnet:
            try:
                v6_net = ipaddress.IPv6Network(ipv6_subnet, strict=False)
                v6_dns = str(v6_net.network_address + 1)
            except (ValueError, TypeError):
                v6_dns = None

            is_captive_zone = (
                zone.zone_id == "isolation" and self._captive_api_trusted()
            )
            ra_mode = "ra-stateless" if is_captive_zone else "ra-only"
            config += f"""
# IPv6 SLAAC (RFC 4862) via Router Advertisement
# Devices auto-configure IPv6 addresses from ULA prefix
enable-ra
dhcp-range=set:{tag},::,constructor:{zone.bridge_name},{ra_mode},64,{lease_time}
"""
            v6_tag = f"tag:{zone.bridge_name}"
            if v6_dns:
                config += f"dhcp-option={v6_tag},option6:dns-server,[{v6_dns}]\n"

            if is_captive_zone:
                config += self._captive_dhcpv6_option(zone.bridge_name)

        return config

    def _generate_flat_dhcp_config(
        self, zone: "NetworkZone", admin_configured: bool = True
    ) -> str:
        from ....core.config import _get_system_value

        router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
        dns_servers = ",".join(zone.dns_servers) if zone.dns_servers else router_ip
        lease_time = zone.dhcp_lease_time
        domain_name = zone.dhcp_domain_name
        tag = f"zone_{zone.zone_id}"

        ip_start, ip_end = self._flat_ipv4_range(zone)

        if not ip_start or not ip_end:
            self._logger.warning(
                f"No IP range for flat mode zone {zone.zone_id}, skipping DHCP"
            )
            return f"# Zone {zone.zone_name} - no flat mode IP range configured\n"

        config = f"""# DHCP configuration for zone: {zone.zone_name} (FLAT MODE)
# Generated by gadnet - DO NOT EDIT MANUALLY
# Tag-based zone on shared br-lan interface
# Device-to-tag mapping via dhcp-host entries in {self.DHCP_HOSTS_DIR}/

"""
        if zone.zone_id == "isolation" and not admin_configured:
            config += (
                "# Pre-admin: isolation tag-if and captive portal hint "
                "deferred until an admin user exists.\n"
                "# Re-generated with tag-if active once "
                "setup_ap_manager.is_admin_configured() returns True.\n"
            )
            return config

        config += self._flat_range_directive(zone, tag, ip_start, ip_end, lease_time)

        config += f"""dhcp-option=tag:{tag},option:router,{router_ip}
dhcp-option=tag:{tag},option:dns-server,{dns_servers}
dhcp-option=tag:{tag},option:domain-name,{domain_name}
{self._renewal_rebind_options(lease_time, tag)}"""

        if zone.zone_id == "isolation" and self._captive_api_trusted():
            captive_url = self._captive_portal_url()
            config += "# RFC 8910: Captive Portal Identification\n"
            config += f"dhcp-option-force=tag:{tag},114,{captive_url}\n"

        config += """
# Note: Per-zone dhcp-lease-max not supported by dnsmasq in flat mode.
# Aggregate limit set in update_base_dnsmasq_for_flat_mode().
# dhcp-hostsdir and dhcp-authoritative are set in base dnsmasq.conf.
"""

        from api.core.config import get_config

        net = get_config().network
        if net.IPV6_ENABLED and net.IPV6_MODE == "routed-pd":
            return config + self._ce_ra_config(zone, flat=True)

        config += (
            "# IPv6 SLAAC disabled in flat mode (zone prefix leakage risk)\n"
            "# Enable VLAN mode for IPv6 support with proper zone isolation\n"
        )

        return config

    @staticmethod
    def _flat_range_directive(
        zone: "NetworkZone", tag: str, ip_start: str, ip_end: str, lease_time: str
    ) -> str:
        if zone.zone_id == "isolation":
            return f"""# dhcp-range for isolation is in base dnsmasq.conf (update_base_dnsmasq_for_flat_mode)
# Tag devices that have no explicit zone assignment with zone_isolation.
# Devices with dhcp-host=set:zone_admin (or other zone tags) are excluded.
tag-if=set:{tag},tag:!zone_admin,tag:!zone_trusted,tag:!zone_guest,tag:!zone_iot
"""
        return f"""dhcp-range=tag:{tag},{ip_start},{ip_end},255.255.255.0,{lease_time}
"""

    @classmethod
    def _dhcp_host_line(
        cls, tag: str, mac: str, static_ip: str, device_name: object, lt_suffix: str
    ) -> str:
        safe_name = cls.sanitize_dhcp_hostname(device_name)
        comment = f"  # {safe_name}" if safe_name else ""
        if static_ip:
            return f"set:{tag},{mac},{static_ip}{lt_suffix}{comment}\n"
        return f"set:{tag},{mac}{comment}\n"

    @staticmethod
    def _flat_ipv4_range(zone: "NetworkZone") -> tuple[str | None, str | None]:
        return (
            zone.flat_mode_ip_start or zone.dhcp_range_start,
            zone.flat_mode_ip_end or zone.dhcp_range_end,
        )

    async def generate_flat_mode_hosts(
        self,
        zone_id: str,
        *,
        raise_on_error: bool = False,
        zone_range: tuple[str | None, str | None] | None = None,
        lease_changes: Literal["apply", "defer", "skip"] = "apply",
    ) -> bool:
        hosts_file = f"{self.DHCP_HOSTS_DIR}/{zone_id}.conf"
        lock_key = f"dhcp-hosts:{zone_id}"

        try:
            await _execute_validated_command(
                ["mkdir", "-p", self.DHCP_HOSTS_DIR], ignore_errors=True
            )

            for _ in range(2):
                async with security_lock_revision(lock_key) as revision:
                    generation = revision.read()
                file_revision = await asyncio.to_thread(
                    self._flat_host_file_revision, hosts_file
                )
                state = await self._render_flat_hosts(zone_id, zone_range)

                async with security_lock_revision(lock_key) as revision:
                    if revision.read() != generation:
                        continue
                    current_revision = await asyncio.to_thread(
                        self._flat_host_file_revision, hosts_file
                    )
                    if current_revision != file_revision:
                        continue
                    if lease_changes == "defer" and state.superseded:
                        await self._mark_flat_hosts_pending(zone_id)
                    revision.advance()
                    changed = await self._write_flat_host_file(
                        zone_id, hosts_file, "".join(state.lines), state.entry_count
                    )
                    if lease_changes == "apply":
                        await self._release_superseded_leases(
                            state.superseded, state.pinned_ips
                        )
                        await self._reconcile_reservation_macs(state.cert_newest_mac)
                    return changed
            raise NetworkError("DHCP hosts changed during both generation attempts")

        except Exception as e:
            self._logger.error(f"Error generating flat mode hosts for {zone_id}: {e}")
            if raise_on_error:
                raise NetworkError(
                    f"DHCP host configuration failed for {zone_id}: {e}"
                ) from e
            return False

    @staticmethod
    async def _mark_flat_hosts_pending(zone_id: str) -> None:
        from ....core.database import db

        if not await db.set(
            flat_hosts_reconcile_key(zone_id),
            FLAT_HOSTS_RECONCILE_PENDING,
            expire=86400,
        ):
            raise NetworkError(
                f"Could not schedule DHCP reservation reconciliation for {zone_id}"
            )

    async def _render_flat_hosts(
        self, zone_id: str, zone_range: tuple[str | None, str | None] | None
    ) -> _FlatHostsContext:
        from ....core.database import db

        tag = f"zone_{zone_id}"

        lines = [
            f"# DHCP host entries for zone: {zone_id} (FLAT MODE)\n",
            "# Generated by gadnet - DO NOT EDIT MANUALLY\n",
            f"# Maps device MACs to dnsmasq tag '{tag}'\n\n",
        ]

        if zone_range is None:
            zone_range = (None, None)
            zone_info = await db.get(f"network_zone:{zone_id}")
            if isinstance(zone_info, dict):
                zone_range = (
                    zone_info.get("flat_mode_ip_start")
                    or zone_info.get("dhcp_range_start"),
                    zone_info.get("flat_mode_ip_end")
                    or zone_info.get("dhcp_range_end"),
                )
        zone_range_start, zone_range_end = zone_range

        cert_newest_mac, all_bindings, binding_certificates = (
            await self._flat_host_bindings(db, zone_id)
        )

        pinned_ips: dict[str, str] = {}
        superseded: list[tuple[str, str, str]] = []
        state = _FlatHostsContext(
            zone_id=zone_id,
            tag=tag,
            lines=lines,
            seen_macs=set(),
            entry_count=0,
            zone_range_start=zone_range_start,
            zone_range_end=zone_range_end,
            cert_newest_mac=cert_newest_mac,
            all_bindings=all_bindings,
            binding_certificates=binding_certificates,
            reservation_ips={},
            pinned_ips=pinned_ips,
            superseded=superseded,
        )

        all_assignment_keys = await self._flat_assignment_keys(db)
        await self._append_mac_hosts(db, state, all_assignment_keys)

        await self._append_cert_hosts(db, state, all_assignment_keys)

        await self._append_binding_hosts(state)

        await self._append_session_hosts(db, state)
        return state

    async def _flat_host_bindings(
        self, db: Any, zone_id: str | None
    ) -> tuple[
        dict[str, tuple[str, str]], list[tuple[str, dict[str, Any]]], dict[str, str]
    ]:
        mac_by_key = {
            key: mac
            for key in await db.keys("mac_cert_binding:*", user_context=None)
            if (mac := mac_from_cert_binding_key(key))
        }
        cert_newest_mac: dict[str, tuple[str, str]] = {}
        all_bindings: list[tuple[str, dict]] = []
        binding_certificates: dict[str, str] = {}
        async for key, binding in self._flat_host_rows(db, list(mac_by_key)):
            if not isinstance(binding, dict):
                continue
            mac = mac_by_key[key]
            serial = binding.get("certificate_serial")
            if isinstance(serial, str) and serial:
                binding_certificates[mac] = serial
                created_at = str(binding.get("created_at") or "")
                existing = cert_newest_mac.get(serial)
                if not existing or created_at > existing[1]:
                    cert_newest_mac[serial] = (mac, created_at)
            if zone_id is not None and binding.get("zone") == zone_id:
                all_bindings.append((mac, binding))
        return cert_newest_mac, all_bindings, binding_certificates

    @staticmethod
    async def _flat_host_rows(
        db: Any, keys: list[str]
    ) -> AsyncIterator[tuple[str, Any]]:
        for offset in range(0, len(keys), _FLAT_HOST_BATCH_SIZE):
            batch = keys[offset : offset + _FLAT_HOST_BATCH_SIZE]
            rows = await db.mget(batch)
            if len(rows) != len(batch):
                raise NetworkError("Incomplete DHCP host record batch")
            for key, row in zip(batch, rows):
                if row is None:
                    row = await db.get(key)
                    if row is None and await db.exists(
                        key, include_fallback_on_miss=True
                    ):
                        raise NetworkError("Indexed DHCP host record could not be read")
                yield key, row

    @staticmethod
    def _flat_mac(mac: str) -> str:
        return mac.strip().replace("-", ":").lower()

    async def _explicit_pin_certificate(
        self, db: Any, state: _FlatHostsContext, mac: str, static_ip: str
    ) -> str:
        serial = state.binding_certificates.get(self._flat_mac(mac), "")
        if not serial:
            return ""
        if serial not in state.reservation_ips:
            row = await db.get(f"admin_static_ip:{serial}")
            if row is None:
                state.reservation_ips[serial] = None
            elif (
                not isinstance(row, dict)
                or not isinstance(row.get("ip_address"), str)
                or not row["ip_address"]
            ):
                raise NetworkError("Certificate reservation address unconfirmed")
            else:
                try:
                    state.reservation_ips[serial] = str(
                        ipaddress.IPv4Address(row["ip_address"])
                    )
                except ipaddress.AddressValueError as exc:
                    raise NetworkError(
                        "Certificate reservation address unconfirmed"
                    ) from exc
        return serial if state.reservation_ips[serial] == static_ip else ""

    def _pin_flat_host_ip(
        self, state: _FlatHostsContext, mac: str, static_ip: str, cert_serial: str
    ) -> str:
        if static_ip and cert_serial and cert_serial in state.cert_newest_mac:
            newest_mac, _ = state.cert_newest_mac[cert_serial]
            if self._flat_mac(mac) != self._flat_mac(newest_mac):
                self._logger.info(
                    f"DHCP-HOSTS: {mac} is not the newest MAC for cert "
                    f"{cert_serial[:16]}.. (newest: {newest_mac}) - "
                    f"leaving {static_ip} to the newest, tag-only entry"
                )
                state.superseded.append((mac, static_ip, newest_mac))
                return ""
        if static_ip:
            holder = state.pinned_ips.get(static_ip)
            if holder and self._flat_mac(holder) != self._flat_mac(mac):
                self._logger.warning(
                    f"DHCP-HOSTS: {static_ip} already pinned to {holder}; "
                    f"downgrading {mac} to a tag-only entry (dnsmasq would "
                    f"reject the duplicate dhcp-host IP)"
                )
                return ""
            state.pinned_ips[static_ip] = mac
        return static_ip

    async def _flat_assignment_keys(self, db: Any) -> list[str]:
        all_assignment_keys = await db.smembers("index:zone_assignment")
        if all_assignment_keys:
            all_assignment_keys = [
                k.decode() if isinstance(k, bytes) else k for k in all_assignment_keys
            ]
        else:
            all_assignment_keys = await db.keys("zone_assignment:*", user_context=None)
            if all_assignment_keys:
                await db.sadd("index:zone_assignment", *all_assignment_keys)
        return all_assignment_keys

    async def _append_mac_hosts(
        self, db: Any, state: _FlatHostsContext, all_assignment_keys: list[str]
    ) -> None:
        assignment_keys = [key for key in all_assignment_keys if ":cert:" not in key]
        dangling: list[str] = []
        async for key, assignment in self._flat_host_rows(db, assignment_keys):
            if assignment is None:
                dangling.append(key)
            elif isinstance(assignment, dict):
                await self._append_mac_host(db, state, assignment)

        if dangling:
            with contextlib.suppress(Exception):
                await db.srem("index:zone_assignment", *dangling)
            self._logger.info(
                f"DHCP-HOSTS: dropped {len(dangling)} dangling "
                f"index:zone_assignment member(s): {', '.join(dangling)}"
            )

    async def _append_mac_host(
        self, db: Any, state: _FlatHostsContext, assignment: dict[str, Any]
    ) -> None:
        if assignment.get("zone_id") != state.zone_id:
            return
        if not assignment.get("is_active", True):
            return

        mac = assignment.get("device_mac")
        if not mac or self._flat_mac(mac) in state.seen_macs:
            return

        state.seen_macs.add(self._flat_mac(mac))
        device_name = assignment.get("device_name", "unknown")
        static_ip = assignment.get("static_ip", "")

        cert_serial = ""
        if not static_ip:
            mac_binding = await db.get(mac_cert_binding_key(mac))
            if mac_binding:
                cert_serial = mac_binding.get("certificate_serial", "")
                if cert_serial:
                    static_ip = await self._get_reserved_ip_for_cert(cert_serial) or ""

        if (
            static_ip
            and state.zone_range_start
            and state.zone_range_end
            and not ip_in_range(static_ip, state.zone_range_start, state.zone_range_end)
        ):
            self._logger.warning(
                f"DHCP-HOSTS: Static IP {static_ip} for {mac} is outside "
                f"zone '{state.zone_id}' range {state.zone_range_start}-{state.zone_range_end} "
                f"- using tag-only entry"
            )
            static_ip = ""

        pin_serial = cert_serial
        if static_ip and not pin_serial:
            pin_serial = await self._explicit_pin_certificate(db, state, mac, static_ip)
        static_ip = self._pin_flat_host_ip(state, mac, static_ip, pin_serial)
        if static_ip:
            lt = (
                await self._get_lease_time_for_cert(cert_serial)
                if cert_serial
                else None
            )
            lt_suffix = f",{lt}s" if lt else ""
            state.lines.append(
                self._dhcp_host_line(state.tag, mac, static_ip, device_name, lt_suffix)
            )
        else:
            state.lines.append(
                self._dhcp_host_line(state.tag, mac, "", device_name, "")
            )
        state.entry_count += 1

    async def _append_cert_hosts(
        self, db: Any, state: _FlatHostsContext, all_assignment_keys: list[str]
    ) -> None:
        from ..certificate_assignment import active_zone_certificate_assignments

        assignments = await active_zone_certificate_assignments(
            db, all_assignment_keys, state.zone_id
        )
        for assignment in assignments:
            cert_serial = assignment.get("certificate_serial", "")
            if not cert_serial:
                continue

            mac = await self._find_mac_for_cert(
                cert_serial, newest_bindings=state.cert_newest_mac
            )
            if not mac or self._flat_mac(mac) in state.seen_macs:
                continue

            state.seen_macs.add(self._flat_mac(mac))
            device_name = assignment.get("device_name", "unknown")

            static_ip = await self._get_reserved_ip_for_cert(cert_serial)
            if (
                static_ip
                and state.zone_range_start
                and state.zone_range_end
                and not ip_in_range(
                    static_ip, state.zone_range_start, state.zone_range_end
                )
            ):
                self._logger.warning(
                    f"DHCP-HOSTS: Static IP {static_ip} for cert:{cert_serial[:16]}.. "
                    f"is outside zone '{state.zone_id}' range "
                    f"{state.zone_range_start}-{state.zone_range_end} - using tag-only entry"
                )
                static_ip = None
            static_ip = self._pin_flat_host_ip(state, mac, static_ip or "", cert_serial)
            if static_ip:
                lt = await self._get_lease_time_for_cert(cert_serial)
                lt_suffix = f",{lt}s" if lt else ""
                state.lines.append(
                    self._dhcp_host_line(
                        state.tag, mac, static_ip, device_name, lt_suffix
                    )
                )
            else:
                state.lines.append(
                    self._dhcp_host_line(state.tag, mac, "", device_name, "")
                )
            state.entry_count += 1

    async def _append_binding_hosts(self, state: _FlatHostsContext) -> None:
        for mac, binding in state.all_bindings:
            if self._flat_mac(mac) in state.seen_macs:
                continue
            cert_serial_b = binding.get("certificate_serial", "")
            if cert_serial_b and cert_serial_b in state.cert_newest_mac:
                newest_mac, _ = state.cert_newest_mac[cert_serial_b]
                if mac != newest_mac:
                    self._logger.debug(
                        f"DHCP-HOSTS: Skipping stale MAC {mac} for cert "
                        f"{cert_serial_b[:16]}.. (newer: {newest_mac})"
                    )
                    continue
            state.seen_macs.add(self._flat_mac(mac))
            cert_serial = binding.get("certificate_serial", "")
            device_name = binding.get("username", "unknown") + "-device"
            static_ip = ""
            if cert_serial:
                static_ip = await self._get_reserved_ip_for_cert(cert_serial) or ""
            if (
                static_ip
                and state.zone_range_start
                and state.zone_range_end
                and not ip_in_range(
                    static_ip, state.zone_range_start, state.zone_range_end
                )
            ):
                self._logger.warning(
                    f"DHCP-HOSTS: Static IP {static_ip} for binding {mac} "
                    f"is outside zone '{state.zone_id}' range "
                    f"{state.zone_range_start}-{state.zone_range_end} - using tag-only entry"
                )
                static_ip = ""
            static_ip = self._pin_flat_host_ip(state, mac, static_ip, cert_serial)
            if static_ip:
                lt = await self._get_lease_time_for_cert(cert_serial)
                lt_suffix = f",{lt}s" if lt else ""
                state.lines.append(
                    self._dhcp_host_line(
                        state.tag, mac, static_ip, device_name, lt_suffix
                    )
                )
            else:
                state.lines.append(
                    self._dhcp_host_line(state.tag, mac, "", device_name, "")
                )
            state.entry_count += 1

    async def _append_session_hosts(self, db: Any, state: _FlatHostsContext) -> None:
        session_keys = await db.keys("device_session:*", user_context=None)
        async for _, session in self._flat_host_rows(db, session_keys):
            if not isinstance(session, dict):
                continue
            if session.get("zone") != state.zone_id:
                continue

            expires_at_str = session.get("expires_at")
            if expires_at_str:
                try:
                    expires_dt = datetime.fromisoformat(
                        expires_at_str.replace("Z", "+00:00")
                    )
                    if expires_dt < datetime.now(UTC):
                        continue
                except ValueError:
                    pass

            mac = session.get("mac_address")
            if not mac or self._flat_mac(mac) in state.seen_macs:
                continue

            state.seen_macs.add(self._flat_mac(mac))
            device_name = session.get("username", "unknown") + "-session"
            state.lines.append(
                self._dhcp_host_line(state.tag, mac, "", device_name, "")
            )
            state.entry_count += 1

    @staticmethod
    def _flat_host_file_revision(
        hosts_file: str,
    ) -> tuple[int, int, int, int, int] | None:
        try:
            stat = os.stat(hosts_file)
        except FileNotFoundError:
            return None
        return (
            stat.st_dev,
            stat.st_ino,
            stat.st_mtime_ns,
            stat.st_ctime_ns,
            stat.st_size,
        )

    async def _write_flat_host_file(
        self, zone_id: str, hosts_file: str, new_content: str, entry_count: int
    ) -> bool:

        def _read_current() -> str | None:
            try:
                with open(hosts_file, encoding="utf-8") as fh:
                    return fh.read()
            except FileNotFoundError:
                return None

        current_content = await asyncio.to_thread(_read_current)
        if current_content == new_content:
            self._logger.debug(
                f"DHCP hosts for zone {zone_id} unchanged "
                f"({entry_count} entries) - skipping write"
            )
            return False

        def _write_atomic() -> None:
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    prefix=".",
                    suffix=".tmp",
                    delete=False,
                    dir=self.DHCP_HOSTS_DIR,
                ) as tmp:
                    tmp_path = tmp.name
                    tmp.write(new_content)
                os.chmod(tmp_path, 0o644)
                os.replace(tmp_path, hosts_file)
                tmp_path = None
            finally:
                _safe_unlink(tmp_path)

        await _finish_zone_write(asyncio.to_thread(_write_atomic))

        self._logger.info(
            f"Generated {entry_count} dhcp-host entries for zone {zone_id}"
        )
        return True

    async def _lease_file_ip_for_mac(self, mac_address: str) -> str | None:
        lease_file = getattr(self, "DHCP_LEASE_FILE", None)
        if not lease_file:
            return None
        try:
            content = await priv_read_async(lease_file)
        except (FileNotFoundError, PrivilegedOperationError):
            return None
        mac_lower = mac_address.lower()
        for line in content.decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= self.MIN_LEASE_FIELDS and parts[1].lower() == mac_lower:
                return parts[2]
        return None

    async def lease_file_holders(self) -> dict[str, str]:
        lease_file = getattr(self, "DHCP_LEASE_FILE", None)
        if not lease_file:
            return {}
        try:
            content = await priv_read_async(lease_file)
        except (FileNotFoundError, PrivilegedOperationError):
            return {}
        holders: dict[str, str] = {}
        for line in content.decode("utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= self.MIN_LEASE_FIELDS and "." in parts[2]:
                holders[parts[2]] = parts[1].lower()
        return holders

    async def current_lease_ip(self, mac_address: str) -> str | None:
        file_ip = await self._lease_file_ip_for_mac(mac_address)
        mirror_ip: str | None = None
        try:
            from ....core.database import db as _db

            lease = await _db.get(f"dhcp_lease:{mac_address}")
            if isinstance(lease, dict) and lease.get("ip_address"):
                mirror_ip = str(lease["ip_address"])
        except Exception as e:
            self._logger.debug(f"lease mirror lookup skipped for {mac_address}: {e}")
        if file_ip:
            if mirror_ip and mirror_ip != file_ip:
                self._logger.info(
                    f"DHCP lease mirror stale for {mac_address}: "
                    f"redis={mirror_ip} file={file_ip} - using the file"
                )
            return file_ip
        return mirror_ip

    async def _lease_ip_for_mac(self, mac_address: str) -> str | None:
        return await self.current_lease_ip(mac_address)

    async def _release_superseded_leases(
        self, superseded: list[tuple[str, str, str]], pinned_ips: dict[str, str]
    ) -> None:
        candidates: list[tuple[str, str, str]] = []
        for old_mac, static_ip, newest_mac in superseded:
            if self._flat_mac(pinned_ips.get(static_ip, "")) != self._flat_mac(
                newest_mac
            ):
                continue
            try:
                if await self._lease_ip_for_mac(old_mac) == static_ip:
                    candidates.append((old_mac, static_ip, newest_mac))
            except Exception as error:
                self._logger.warning(
                    f"DHCP-HOSTS: lookup failed for old MAC {old_mac}: {error}"
                )
        if not candidates:
            return

        from ...wireless.setup_ap import is_pre_admin_dnsmasq_active

        if is_pre_admin_dnsmasq_active():
            return
        if await self.reload_dnsmasq(allow_pre_admin_skip=False) is not True:
            raise NetworkError("DHCP reservation reload failed before lease release")

        for old_mac, static_ip, newest_mac in candidates:
            try:
                if await self.release_and_remove_lease(
                    old_mac, lease_ip_hint=static_ip
                ):
                    self._logger.info(
                        f"DHCP-HOSTS: released {static_ip} from {old_mac} for {newest_mac}"
                    )
                else:
                    self._logger.warning(
                        f"DHCP-HOSTS: lease release unconfirmed for {old_mac} at {static_ip}"
                    )
            except Exception as error:
                self._logger.warning(
                    f"DHCP-HOSTS: could not release {static_ip} from {old_mac}: {error}"
                )

    async def _reconcile_reservation_macs(
        self, cert_newest_mac: dict[str, tuple[str, str]]
    ) -> None:
        from ....core.database import db

        for cert_serial, (newest_mac, _created) in cert_newest_mac.items():
            try:
                key = f"admin_static_ip:{cert_serial}"
                record = await db.get(key)
                if not record or not isinstance(record, dict):
                    continue
                recorded = (record.get("mac_address") or "").lower()
                if recorded == newest_mac.lower():
                    continue
                record["mac_address"] = newest_mac
                record["mac_reconciled_at"] = datetime.now(UTC).isoformat()
                await db.set(key, record)
                self._logger.info(
                    f"DHCP-HOSTS: re-pointed reservation "
                    f"{record.get('ip_address', '?')} of cert "
                    f"{cert_serial[:16]}.. from {recorded or '(unset)'} to the "
                    f"newest MAC {newest_mac} — the ARP scan reads this record "
                    f"to decide who legitimately answers for the address"
                )
            except Exception as e:
                self._logger.warning(
                    f"DHCP-HOSTS: could not reconcile reservation MAC for cert "
                    f"{cert_serial[:16]}..: {e}"
                )

    async def verify_admin_pin_present(
        self, mac_address: str, zone_id: str = "admin"
    ) -> bool:
        if not mac_address:
            return False

        mac_lc = mac_address.strip().lower()
        if not mac_lc:
            return False

        hosts_file = f"{self.DHCP_HOSTS_DIR}/{zone_id}.conf"
        tag = f"zone_{zone_id}"

        try:
            with open(hosts_file, encoding="utf-8") as fh:
                content = fh.read()
        except FileNotFoundError:
            self._logger.debug(f"verify_admin_pin_present: {hosts_file} not found")
            return False
        except OSError as e:
            self._logger.warning(
                f"verify_admin_pin_present: cannot read {hosts_file}: {e}"
            )
            return False

        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if not line.lower().startswith(f"set:{tag},"):
                continue
            try:
                rest = line.split(",", 1)[1]
                first_field = rest.split(",", 1)[0].strip().lower()
            except IndexError:
                continue
            if first_field == mac_lc:
                return True

        return False

    async def ensure_admin_pin(self, mac_address: str) -> bool:
        if not mac_address:
            return False
        try:
            await self.generate_flat_mode_hosts("admin")
        except Exception as e:
            self._logger.warning(f"ensure_admin_pin: admin.conf regen failed: {e}")
        return await self.verify_admin_pin_present(mac_address, "admin")

    async def nudge_client_redhcp(self, mac_address: str, ip_address: str) -> str:
        from api.core.config import get_config
        from api.infrastructure.system.command_executor import CommandExecutor

        method = "none"
        if await disassociate_station(mac_address):
            self._logger.info(
                f"nudge_client_redhcp: disassociated WiFi client {mac_address} "
                f"— will reconnect and re-DHCP"
            )
            return "wifi"

        try:
            net = get_config().network
            router_ip = net.ROUTER_IP
            lan_bridge = net.ROUTER_INTERFACE
            await CommandExecutor.execute_validated_command(
                cmd=[
                    "arping",
                    "-s",
                    router_ip,
                    "-U",
                    "-c",
                    "3",
                    "-I",
                    lan_bridge,
                    ip_address,
                ],
                command_type="network",
                ignore_errors=True,
                timeout_seconds=10,
            )
            method = "arp"
            self._logger.info(
                f"nudge_client_redhcp: sent ARP conflict for {ip_address} "
                f"on {lan_bridge}"
            )
        except Exception as arp_err:
            self._logger.warning(f"nudge_client_redhcp: ARP conflict failed: {arp_err}")
        return method

    async def _find_mac_for_cert(
        self,
        cert_serial: str,
        *,
        newest_bindings: dict[str, tuple[str, str]] | None = None,
    ) -> str | None:
        from ....core.database import db

        try:
            if newest_bindings is None:
                newest_bindings, _, _ = await self._flat_host_bindings(db, None)
            if newest := newest_bindings.get(cert_serial):
                return newest[0]

            if reserved_ip := await self._get_reserved_ip_for_cert(cert_serial):
                for key in await db.keys("dhcp_reservation:*", user_context=None):
                    reservation = await db.get(key)
                    if (
                        isinstance(reservation, dict)
                        and reservation.get("ip_address") == reserved_ip
                    ):
                        if mac := reservation.get("mac_address"):
                            return mac

            from ....certificates.network.ip_binding import cert_ip_binding_manager

            binding = await cert_ip_binding_manager.get_binding(
                cert_serial, identifier_type="cert"
            )
            if binding and binding.ip_address:
                if getattr(binding, "mac_address", None):
                    return binding.mac_address
                lease_keys = await db.keys("dhcp_lease:*", user_context=None)
                for key in lease_keys:
                    lease = await db.get(key)
                    if lease and lease.get("ip_address") == binding.ip_address:
                        mac = key.split(":", 1)[1] if ":" in key else None
                        if mac:
                            return mac

        except Exception as e:
            self._logger.debug(f"Error finding MAC for cert {cert_serial[:16]}...: {e}")

        return None

    async def _get_reserved_ip_for_cert(self, cert_serial: str) -> str | None:
        from ....core.database import db

        try:
            data = await db.get(f"admin_static_ip:{cert_serial}")
            if data:
                return data.get("ip_address")
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return None

    async def _get_lease_time_for_cert(self, cert_serial: str) -> int | None:
        from ....core.database import db

        try:
            data = await db.get(f"admin_static_ip:{cert_serial}")
            if data:
                return data.get("lease_time")
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return None

    async def update_base_dnsmasq_for_flat_mode(
        self,
        admin_configured: bool | None = None,
        *,
        apply: bool = True,
        snapshot: BaseDnsmasqSnapshot | None = None,
        zones: list["NetworkZone"] | None = None,
    ) -> bool:
        try:
            configured = await self._base_admin_configured(admin_configured)
            pool_start, pool_end, pool_tag, pool_lease = self._base_flat_pool(
                configured
            )
            if snapshot is None:
                snapshot = await self.snapshot_base_dnsmasq()
            content = snapshot.original.decode("utf-8")
            new_content = await self._prepare_base_flat_profile(
                content, pool_start, pool_end, pool_tag, pool_lease, zones=zones
            )
            if new_content is None:
                return False
            if await self._stage_base_dnsmasq(snapshot, new_content.encode()):
                self._logger.info("Updated base dnsmasq flat-mode profile")
            if not apply:
                return True
            return await self.restart_dnsmasq() is True
        except Exception as exc:
            self._logger.error(f"Error updating base dnsmasq for flat mode: {exc}")
            return False

    async def prepare_base_dnsmasq_for_vlan_mode(
        self, snapshot: BaseDnsmasqSnapshot
    ) -> None:
        bridge = _get_system_value("BRIDGE_LAN", "br-lan")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", bridge):
            raise NetworkError("Invalid management bridge for base DHCP profile")
        original = snapshot.original.decode("utf-8")
        flat_range = (
            r"(?m)^([ \t]*dhcp-range=)tag:zone_(?:isolation|trusted),"
            r"(?=[\d.]+,[\d.]+,255\.255\.255\.0,\S+)"
        )
        content, changed = re.subn(flat_range, rf"\g<1>tag:{bridge},", original)
        if changed > 1:
            raise NetworkError("Multiple flat DHCP pools found in the base profile")
        if changed:
            content = re.sub(r"(?m)^[ \t]*dhcp-lease-max=[^\r\n]*\r?\n?", "", content)
        if await self._stage_base_dnsmasq(snapshot, content.encode()):
            self._logger.info("Updated base dnsmasq VLAN-mode profile")

    @staticmethod
    async def _stage_base_dnsmasq(
        snapshot: BaseDnsmasqSnapshot, content: bytes
    ) -> bool:
        if await asyncio.to_thread(snapshot.path.read_bytes) != snapshot.original:
            raise NetworkError("Base dnsmasq configuration changed during preparation")
        if content == snapshot.original:
            return False
        snapshot.prepared = content
        await priv_write_async(
            str(snapshot.path), content, timeout=5.0, wait_for_exit_on_timeout=True
        )
        return True

    async def snapshot_base_dnsmasq(self) -> BaseDnsmasqSnapshot:
        from ....core.config import _get_system_value

        path = Path(_get_system_value("DNSMASQ_CONFIG", "/etc/dnsmasq.conf"))
        return BaseDnsmasqSnapshot(path, await asyncio.to_thread(path.read_bytes))

    async def restore_base_dnsmasq(self, snapshot: BaseDnsmasqSnapshot) -> None:
        if snapshot.prepared is None:
            return
        current = await asyncio.to_thread(snapshot.path.read_bytes)
        if current == snapshot.original:
            return
        if current != snapshot.prepared:
            raise NetworkError("Base dnsmasq configuration changed after preparation")
        await priv_write_async(
            str(snapshot.path),
            snapshot.original,
            timeout=5.0,
            wait_for_exit_on_timeout=True,
        )
        if await asyncio.to_thread(snapshot.path.read_bytes) != snapshot.original:
            raise NetworkError("Base dnsmasq profile restore was not confirmed")

    async def _base_admin_configured(self, configured: bool | None) -> bool:
        if configured is not None:
            return configured is not False
        try:
            from ...wireless.setup_ap import setup_ap_manager

            return await setup_ap_manager.is_admin_configured() is not False
        except Exception as exc:
            self._logger.warning(
                f"Admin-state lookup failed, assuming configured: {exc}"
            )
            return True

    @staticmethod
    def _base_flat_pool(configured: bool) -> tuple[str, str, str | None, str]:
        from ....core.config import _get_system_value

        if configured:
            return (
                _get_system_value("FLAT_ISOLATION_IP_START", "192.168.1.151"),
                _get_system_value("FLAT_ISOLATION_IP_END", "192.168.1.250"),
                "zone_isolation",
                _get_system_value("DHCP_LEASE_TIME", "12h"),
            )
        return (
            _get_system_value("FLAT_TRUSTED_IP_START", "192.168.1.11"),
            _get_system_value("FLAT_TRUSTED_IP_END", "192.168.1.50"),
            None,
            _get_system_value("DHCP_LEASE_TIME_PREADMIN", "2m"),
        )

    async def _prepare_base_flat_profile(
        self,
        content: str,
        pool_start: str,
        pool_end: str,
        pool_tag: str | None,
        pool_lease: str,
        *,
        zones: list["NetworkZone"] | None = None,
    ) -> str | None:
        from ....core.config import _get_system_value

        bridge = _get_system_value("BRIDGE_LAN", "br-lan")
        pattern = re.compile(
            r"^[ \t]*dhcp-range="
            r"(?:interface:" + re.escape(bridge) + r","
            r"|tag:" + re.escape(bridge) + r",|tag:zone_isolation,|tag:zone_trusted,)?"
            r"(?!tag:)[\d.]+,[\d.]+,255\.255\.255\.0,\S+",
            re.MULTILINE,
        )
        match = pattern.search(content)
        if not match:
            self._logger.info("No base dhcp-range found in dnsmasq.conf")
            return None
        prefix = f"tag:{pool_tag}," if pool_tag else ""
        line = f"dhcp-range={prefix}{pool_start},{pool_end},255.255.255.0,{pool_lease}"
        content = content[: match.start()] + line + content[match.end() :]
        if zones is None:
            limit = await self._calculate_flat_mode_aggregate_limit()
        else:
            limit = self._flat_pool_capacity(
                self._flat_ipv4_range(zone) for zone in zones if zone.dhcp_enabled
            )
        return self._base_flat_options(content, bridge, limit)

    def _base_flat_options(self, content: str, bridge: str, limit: int) -> str:
        lines = []
        found_limit = False
        for line in content.splitlines(keepends=True):
            directive = line.lstrip()
            if directive.startswith(f"dhcp-limit={bridge},"):
                continue
            if directive.startswith("dhcp-lease-max="):
                if found_limit:
                    continue
                line = f"dhcp-lease-max={limit}\n"
                found_limit = True
            lines.append(line)
        result = "".join(lines)
        if not found_limit:
            result = result.rstrip("\n") + f"\ndhcp-lease-max={limit}\n"
        if not re.search(r"(?m)^\s*dhcp-authoritative\s*(?:#.*)?$", result):
            result = result.rstrip("\n") + "\ndhcp-authoritative\n"
        hosts = f"dhcp-hostsdir={self.DHCP_HOSTS_DIR}"
        if not re.search(r"(?m)^\s*" + re.escape(hosts) + r"\s*(?:#.*)?$", result):
            result = result.rstrip("\n") + f"\n{hosts}\n"
        return result

    async def _calculate_flat_mode_aggregate_limit(self) -> int:
        from ....core.database import db

        ranges = []
        try:
            zone_keys = await db.smembers("index:network_zone")
            if not zone_keys:
                zone_keys = await db.keys("network_zone:*")
            else:
                zone_keys = list(
                    {
                        k.decode("utf-8") if isinstance(k, bytes) else k
                        for k in zone_keys
                    }
                )
            for key in zone_keys:
                zone_data = await db.get(key)
                if not isinstance(zone_data, dict) or not zone_data.get(
                    "dhcp_enabled", True
                ):
                    continue
                ip_start = zone_data.get("flat_mode_ip_start") or zone_data.get(
                    "dhcp_range_start"
                )
                ip_end = zone_data.get("flat_mode_ip_end") or zone_data.get(
                    "dhcp_range_end"
                )
                ranges.append((ip_start, ip_end))
        except Exception as e:
            self._logger.warning(
                f"Failed to calculate aggregate DHCP limit: {e}, using default"
            )
            return 200

        return self._flat_pool_capacity(ranges)

    @staticmethod
    def _flat_pool_capacity(ranges: Iterable[tuple[str | None, str | None]]) -> int:
        total = 0
        for first, last in ranges:
            if not first or not last:
                continue
            try:
                size = (
                    int(ipaddress.IPv4Address(last))
                    - int(ipaddress.IPv4Address(first))
                    + 1
                )
                total += max(0, min(size, 200))
            except (ValueError, TypeError) as error:
                _audit_silent_logger.debug(f"Invalid DHCP pool ignored: {error}")
        return min(total, 250) if total > 0 else 200

    async def release_and_remove_lease(
        self,
        mac_address: str,
        lease_ip_hint: str | None = None,
        expected_ip: str | None = None,
    ) -> bool:
        mac = validate_mac_address(mac_address)
        if not mac:
            return False
        try:
            selected = await self._release_lease_snapshot(
                mac, expected_ip or lease_ip_hint
            )
            if selected.conflict:
                return False
            lease_ip = selected.lease_ip
            if not lease_ip:
                lease_ip = await self._missing_release_candidate(
                    mac, expected_ip or lease_ip_hint, selected.retained
                )
            if not lease_ip:
                return False
            del selected
            if not await self._send_lease_release(mac, lease_ip):
                return False
            current = await self._release_lease_snapshot(mac, lease_ip)
            if current.conflict:
                return False
            if current.lease_ip:
                await priv_write_async(self.DHCP_LEASE_FILE, "".join(current.retained))
            return await self._clear_released_lease_mirror(mac, lease_ip)
        except FileNotFoundError:
            self._logger.debug(f"Lease file not found: {self.DHCP_LEASE_FILE}")
            return False
        except Exception as exc:
            self._logger.error(f"Error releasing lease for MAC {mac}: {exc}")
            return False

    async def _release_lease_snapshot(
        self, mac: str, expected_ip: str | None
    ) -> _LeaseReleaseSnapshot:
        raw = await priv_read_async(self.DHCP_LEASE_FILE)
        lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
        retained = []
        lease_ip = None
        for line in lines:
            parts = line.strip().split()
            if (
                len(parts) >= self.MIN_LEASE_FIELDS
                and validate_mac_address(parts[1]) == mac
            ):
                if expected_ip and parts[2] != expected_ip:
                    return _LeaseReleaseSnapshot(None, lines, True)
                if lease_ip and parts[2] != lease_ip:
                    return _LeaseReleaseSnapshot(None, lines, True)
                try:
                    ipaddress.IPv4Address(parts[2])
                except ipaddress.AddressValueError:
                    return _LeaseReleaseSnapshot(None, lines, True)
                lease_ip = parts[2]
                continue
            retained.append(line)
        return _LeaseReleaseSnapshot(lease_ip, retained, False)

    async def _send_lease_release(self, mac: str, lease_ip: str) -> bool:
        bridge = _get_system_value("BRIDGE_LAN", "br-lan")
        result, _, stderr = await _execute_validated_command(
            ["dhcp_release", bridge, lease_ip, mac], ignore_errors=True
        )
        if type(result) is not int or result != 0:
            self._logger.warning(
                f"dhcp_release failed for {mac} ({lease_ip}): {stderr}"
            )
            return False
        return True

    @staticmethod
    async def _missing_release_candidate(
        mac: str, hint: str | None, lines: list[str]
    ) -> str | None:
        from ....core.database import db

        if not hint:
            return None
        try:
            ipaddress.IPv4Address(hint)
        except ipaddress.AddressValueError:
            return None
        for line in lines:
            parts = line.split()
            if len(parts) >= DHCPService.MIN_LEASE_FIELDS and parts[2] == hint:
                return None
        mirror = await db.get(f"dhcp_lease:{mac}")
        return (
            hint
            if isinstance(mirror, dict) and mirror.get("ip_address") == hint
            else None
        )

    @staticmethod
    async def _clear_released_lease_mirror(mac: str, lease_ip: str) -> bool:
        from ....core.database import db

        key = f"dhcp_lease:{mac}"
        current = await db.get(key)
        if current is None:
            return True
        if not isinstance(current, dict) or not isinstance(
            current.get("ip_address"), str
        ):
            return False
        if current["ip_address"] != lease_ip:
            return True
        result = await db.execute_lua(_CLEAR_RELEASED_LEASE, [key], [lease_ip])
        return type(result) is int and result in (1, 2)

    async def reload_dnsmasq(self, *, allow_pre_admin_skip: bool = True) -> bool:
        try:
            from ...wireless.setup_ap import is_pre_admin_dnsmasq_active

            if is_pre_admin_dnsmasq_active():
                self._logger.info(
                    "Pre-admin: skipping dnsmasq SIGHUP - unified pre-admin "
                    "dnsmasq owns DHCP/DNS until admin registration"
                )
                return allow_pre_admin_skip

            returncode, _, _ = await _execute_validated_command(
                ["killall", "-HUP", "dnsmasq"], ignore_errors=True
            )

            if returncode == 0:
                self._logger.info("dnsmasq reloaded successfully (SIGHUP via killall)")
                return True

            returncode, _, _ = await _execute_validated_command(
                ["rc-service", "dnsmasq", "reload"], ignore_errors=True
            )

            if returncode == 0:
                self._logger.info("dnsmasq reloaded via rc-service")
                return True

            self._logger.warning("Failed to reload dnsmasq via all methods")
            return False

        except Exception as e:
            self._logger.error(f"Error reloading dnsmasq: {e}")
            return False

    async def reload_dnsmasq_debounced(self) -> bool:
        requested_at = time.monotonic()
        async with DHCPService._reload_lock:
            if requested_at <= DHCPService._last_reload_started_at:
                return True
            now = time.monotonic()
            elapsed = now - DHCPService._last_reload_time
            if elapsed < self.RELOAD_DEBOUNCE_SECONDS:
                await asyncio.sleep(self.RELOAD_DEBOUNCE_SECONDS - elapsed)

            started_at = time.monotonic()
            result = await self.reload_dnsmasq()
            if result:
                DHCPService._last_reload_started_at = started_at
                DHCPService._last_reload_time = time.monotonic()
            return result

    async def _validate_dnsmasq_config(self) -> tuple[bool, str]:
        try:
            returncode, _, stderr = await run_command_with_timeout(
                priv_command_argv("dnsmasq_check"), timeout=15.0
            )
        except Exception as exc:
            return False, f"dnsmasq --test invocation failed: {exc}"
        return returncode == 0, stderr.decode(errors="replace").strip()

    async def restart_dnsmasq(self) -> bool:
        try:
            from ...wireless.setup_ap import is_pre_admin_dnsmasq_active

            if is_pre_admin_dnsmasq_active():
                self._logger.info(
                    "Pre-admin: skipping dnsmasq restart - unified pre-admin "
                    "dnsmasq is authoritative on 192.168.1.1:53"
                )
                return True

            valid, test_output = await self._validate_dnsmasq_config()
            if not valid:
                self._logger.error(
                    "dnsmasq config INVALID - refusing to restart: %s",
                    test_output,
                )
                return False

            async with dnsmasq_service_lock():
                returncode, _, stderr = await _execute_validated_command(
                    ["rc-service", "dnsmasq", "restart"], ignore_errors=True
                )
                if returncode == 0:
                    note_dnsmasq_restarted()
                    self._logger.info("dnsmasq restarted successfully (full restart)")
                else:
                    self._logger.warning(
                        f"dnsmasq restart returned {returncode}: {stderr}, "
                        "running zap then start"
                    )
                    await _execute_validated_command(
                        ["rc-service", "dnsmasq", "zap"], ignore_errors=True
                    )
                    returncode, _, stderr = await _execute_validated_command(
                        ["rc-service", "dnsmasq", "start"], ignore_errors=True
                    )
                    if returncode != 0:
                        self._logger.warning(f"dnsmasq start unconfirmed: {stderr}")
                        return False
                    else:
                        self._logger.info(
                            "dnsmasq started successfully (fallback from failed restart)"
                        )

            if await self._verify_dnsmasq_dns() is not True:
                return False
            return True

        except Exception as e:
            self._logger.error(f"Error restarting dnsmasq: {e}")
            return False

    @staticmethod
    def _dnsmasq_dns_responds() -> bool:
        import secrets
        import socket

        transaction = secrets.token_bytes(2)
        question = b"\x09localhost\x00\x00\x01\x00\x01"
        query = transaction + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1)
            sock.connect(("127.0.0.1", 53))
            sock.send(query)
            response = sock.recv(4096)
        return (
            len(response) >= 12 + len(question)
            and response[:2] == transaction
            and response[2] & 0x80 != 0
            and response[2] & 0x7A == 0
            and response[3] & 0x0F in (0, 3)
            and response[4:6] == b"\x00\x01"
            and response[12 : 12 + len(question)] == question
        )

    async def _verify_dnsmasq_dns(self) -> bool:
        for attempt in range(3):
            try:
                if await asyncio.to_thread(self._dnsmasq_dns_responds):
                    self._logger.info("dnsmasq DNS response verified (127.0.0.1:53)")
                    return True
            except OSError:
                pass
            if attempt < 2:
                await asyncio.sleep(1)

        self._logger.warning(
            "dnsmasq DNS response not verified after restart - "
            "DNS resolution may fail for LAN clients"
        )
        return False

    async def configure_dhcp(
        self,
        zone: "NetworkZone",
        flat_mode: bool = False,
        skip_restart: bool = False,
        admin_configured: bool | None = None,
        *,
        schedule_lease_reconcile: bool = True,
    ) -> None:
        try:
            if not zone.dhcp_enabled:
                self._logger.debug(f"DHCP disabled for zone: {zone.zone_name}")
                return

            if flat_mode and admin_configured is None:
                try:
                    from ...wireless.setup_ap import setup_ap_manager

                    admin_configured = await setup_ap_manager.is_admin_configured()
                except Exception as e:
                    self._logger.warning(
                        f"Admin-state lookup failed, assuming configured "
                        f"(fail-closed to Zero-Trust): {e}"
                    )
                    admin_configured = True

            dhcp_config = self.generate_dhcp_config(
                zone,
                flat_mode=flat_mode,
                admin_configured=(
                    admin_configured if admin_configured is not None else True
                ),
            )

            await self._write_zone_dhcp_config(zone.zone_id, dhcp_config)

            if flat_mode:
                lease_changes: Literal["apply", "defer", "skip"] = "apply"
                if skip_restart:
                    lease_changes = "defer" if schedule_lease_reconcile else "skip"
                await self.generate_flat_mode_hosts(
                    zone.zone_id,
                    raise_on_error=True,
                    zone_range=self._flat_ipv4_range(zone),
                    lease_changes=lease_changes,
                )

            if skip_restart:
                self._logger.debug(
                    f"DHCP config written for zone {zone.zone_name} "
                    f"(restart deferred)"
                )
            elif await self.restart_dnsmasq() is not True:
                msg = (
                    f"DHCP configuration written but service restart failed"
                    f" for zone {zone.zone_name}"
                )
                raise NetworkError(msg)

            schedule_lbu_commit_debounced("DHCP zone config write")
            self._logger.debug(f"Configured DHCP for zone: {zone.zone_name}")

        except NetworkError:
            raise
        except Exception as e:
            self._logger.error(f"Error configuring DHCP: {e}")
            msg = f"DHCP configuration failed for zone {zone.zone_name}: {e}"
            raise NetworkError(msg) from e

    def _zone_dhcp_config_path(self, zone_id: str) -> Path:
        return Path(self.DHCP_CONFIG_DIR) / f"{zone_id}.conf"

    async def read_zone_dhcp_config(self, zone_id: str) -> str | None:
        try:
            path = self._zone_dhcp_config_path(zone_id)
            return await asyncio.to_thread(path.read_text, encoding="utf-8")
        except FileNotFoundError:
            return None

    async def _write_zone_dhcp_config(self, zone_id: str, content: str) -> None:
        path = self._zone_dhcp_config_path(zone_id)
        await _finish_zone_write(
            asyncio.to_thread(write_override_atomic, path, content)
        )

    async def update_zone_dhcp(
        self,
        zone: "NetworkZone",
        flat_mode: bool | None = None,
        admin_configured: bool | None = None,
    ) -> None:
        try:
            if not zone.dhcp_enabled:
                await self.remove_zone_dhcp(zone.zone_id)
                return

            if flat_mode is None:
                try:
                    from ....core.database import db

                    topology_data = await db.get("system:network_topology")
                    flat_mode = (
                        topology_data is not None
                        and topology_data.get("mode") == "flat"
                    )
                except Exception:
                    flat_mode = False

            if flat_mode and admin_configured is None:
                try:
                    from ...wireless.setup_ap import setup_ap_manager

                    admin_configured = await setup_ap_manager.is_admin_configured()
                except Exception as e:
                    self._logger.warning(
                        f"Admin-state lookup failed, assuming configured "
                        f"(fail-closed to Zero-Trust): {e}"
                    )
                    admin_configured = True

            dhcp_config = self.generate_dhcp_config(
                zone,
                flat_mode=flat_mode,
                admin_configured=(
                    admin_configured if admin_configured is not None else True
                ),
            )

            await self._write_zone_dhcp_config(zone.zone_id, dhcp_config)

            self._logger.info(
                f"Updated DHCP config for zone {zone.zone_id} (flat_mode={flat_mode})"
            )

            if await self.restart_dnsmasq() is False:
                raise NetworkError(
                    "dnsmasq did not restart; DHCP configuration was not applied"
                )

        except Exception as e:
            self._logger.error(f"Error updating DHCP for zone {zone.zone_id}: {e}")
            raise

    async def remove_zone_dhcp(
        self, zone_id: str, *, skip_restart: bool = False
    ) -> str | None:
        try:
            dhcp_backup = await self.read_zone_dhcp_config(zone_id)
            if dhcp_backup is not None:
                if skip_restart:
                    await self._unlink_zone_dhcp_fragment(zone_id)
                else:
                    await self.restore_dhcp_config(zone_id, None)
            return dhcp_backup

        except Exception as e:
            self._logger.error(f"Error removing DHCP config for {zone_id}: {e}")
            msg = f"Failed to remove DHCP config: {e}"
            raise NetworkError(msg) from e

    async def restore_dhcp_config(self, zone_id: str, dhcp_config: str | None) -> None:
        if dhcp_config is None:
            await self._unlink_zone_dhcp_fragment(zone_id)
            if await self.restart_dnsmasq() is not True:
                raise NetworkError(
                    "dnsmasq did not restart after removing the zone DHCP configuration"
                )
            return

        await self._write_zone_dhcp_config(zone_id, dhcp_config)
        if await self.restart_dnsmasq() is not True:
            raise NetworkError(
                f"Restored DHCP configuration for {zone_id} was not applied"
            )
        self._logger.info(f"Restored DHCP config for {zone_id}")

    async def _unlink_zone_dhcp_fragment(self, zone_id: str) -> None:
        path = self._zone_dhcp_config_path(zone_id)
        await _finish_zone_write(asyncio.to_thread(path.unlink, missing_ok=True))


__all__ = ["DHCPService"]
