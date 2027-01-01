#!/usr/bin/env python3

import asyncio
import ipaddress
import logging
import os
import re
import socket
from collections.abc import Awaitable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from typing import Any

from api.infrastructure.logging.security import security_logger

from ...auth.security_lock import ADDRESS_RECONCILIATION_LOCK_KEY, security_lock
from ...core.config import (
    _get_system_value,
    _set_system_value,
    get_config,
    vlan_subif_name,
)
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import NetworkError, ValidationError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ..services.topology_detector import TopologyDetector
from .bridge_zone import PortFixedZoneError
from .models import (
    RESERVED_ZONE_VLAN_IDS,
    DeviceZoneAssignment,
    NetworkTopology,
    NetworkZone,
    ZoneBackup,
    ZoneDeletionBackup,
    ZoneStatus,
    ZoneType,
    ZoneUpdateRequest,
    refuse_reserved_vlan_id,
)
from .services import (
    BackupService,
    DeviceService,
    DHCPService,
    FirewallService,
    InterfaceService,
    PersistenceService,
    QoSService,
)
from .services.device_service import zone_count_key, zone_devices_index_key
from .services.dhcp_service import BaseDnsmasqSnapshot
from .services.interface_service import VLANProbeStateError
from .utils import _finish_zone_write

_audit_silent_logger = get_module_logger(__name__)

_LEASE_TIME_RE = re.compile(r"(?:infinite|[0-9]{1,8}[smhdw]?)", re.ASCII)

__all__ = [
    "DEFAULT_ZONE_INTER_ACCESS",
    "TopologyModeConflictError",
    "ZoneManager",
    "unknown_inter_zone_targets",
    "zone_bridge_name",
    "zone_manager",
]

SPECIAL_INTER_ZONE_TARGETS = frozenset({"all", "internet"})

_FOLLOWER_TASKS: set[asyncio.Task[None]] = set()


def _wan_ipv4_networks() -> list[str]:
    try:
        import psutil

        from ...core.config import read_interface_roles

        roles = read_interface_roles()
        name = roles.get("WAN_L3_IFACE") or roles.get("WAN_IFACE")
        if not name:
            return []
        out: list[str] = []
        for addr in psutil.net_if_addrs().get(name, []):
            if addr.family == socket.AF_INET and addr.address and addr.netmask:
                out.append(f"{addr.address}/{addr.netmask}")
        return out
    except Exception:  # noqa: BLE001
        return []


def zone_bridge_name(zone_id: str) -> str:
    return str(_get_system_value(f"{zone_id.upper()}_BRIDGE", f"br-{zone_id}"))


def unknown_inter_zone_targets(
    access_keys: set[str], known_zone_ids: set[str]
) -> set[str]:
    known = (
        known_zone_ids | set(ZoneManager.DEFAULT_ZONE_IDS) | SPECIAL_INTER_ZONE_TARGETS
    )
    return access_keys - known


DEFAULT_ZONE_INTER_ACCESS: dict[str, dict[str, bool]] = {
    "isolation": {"admin": False, "trusted": False, "guest": False, "iot": False},
    "guest": {"admin": False, "trusted": False, "iot": False, "isolation": False},
    "iot": {"admin": False, "trusted": False, "guest": False, "isolation": False},
    "trusted": {"admin": False, "iot": True, "guest": True, "isolation": False},
    "admin": {"trusted": True, "guest": True, "iot": True, "isolation": True},
}


class TopologyModeConflictError(NetworkError):

    def __init__(self, current_mode: str):
        self.current_mode = current_mode
        super().__init__(f"The current topology mode is {current_mode}")


@dataclass
class _ZoneCreation:
    is_flat: bool
    skip_dnsmasq_restart: bool
    links_created: list[str] = dataclass_field(default_factory=list)
    matrix_added_to: list[str] = dataclass_field(default_factory=list)
    dhcp_touched: bool = False
    qos_touched: bool = False
    firewall_touched: bool = False
    persistence_touched: bool = False


@dataclass
class _ZoneUpdate:
    previous: NetworkZone
    proposed: NetworkZone
    is_flat: bool
    subnet_changed: bool
    flat_ip_changed: bool
    ipv6_changed: bool
    dhcp_changed: bool
    firewall_changed: bool
    peer_rules_changed: bool
    dhcp_touched: bool = False
    qos_touched: bool = False


class ZoneManager:

    DEFAULT_ZONE_IDS = ("admin", "trusted", "guest", "iot", "isolation")
    MAX_ZONE_ID_LENGTH = 10

    def __init__(self):
        try:
            from ...core.config import get_config

            self.base_interface = get_config().network.ROUTER_INTERFACE
            self.vlan_base_interface = get_config().network.VLAN_BASE_INTERFACE
            self.router_ip = get_config().network.ROUTER_IP
        except Exception:
            self.base_interface = "eth0"
            self.vlan_base_interface = "eth1"
            self.router_ip = "192.168.1.1"

        self.zones: dict[str, NetworkZone] = {}
        self._initialized = False
        self._zone_set_live = False
        self.topology_recovery_required = False
        self.startup_network_ready = False
        self._read_only = False
        self.last_init_error: str | None = None
        self._topology: NetworkTopology = (
            NetworkTopology.VLAN_MANAGED
        )
        self._topology_before_switch: NetworkTopology | None = None

        self._persistence_svc = PersistenceService()
        self._dhcp_svc = DHCPService()
        self._qos_svc = QoSService(base_interface=self.base_interface)
        self._interface_svc = InterfaceService()
        self._firewall_svc: FirewallService | None = (
            None
        )
        self._device_svc: DeviceService | None = None
        self._backup_svc: BackupService | None = None
        self._zone_jump_reconciler_task: asyncio.Task[None] | None = None
        self._zone_jump_reconcile_pass = None
        self._firewall_reset_subscription: str | None = None
        self._crud_lock = asyncio.Lock()

    async def _start_zone_jump_reconciler(self) -> None:
        if self._firewall_svc is None:
            return
        run_pass = self._reconcile_zone_jump_pass
        self._zone_jump_reconcile_pass = run_pass

        try:
            await run_pass()
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Zone jump reconcile: startup pass failed: {exc}"
            )

        await self._subscribe_firewall_reset(run_pass)

        interval_minutes = get_config().network.ZONE_JUMP_RECONCILE_INTERVAL_MINUTES
        if interval_minutes <= 0:
            get_module_logger(__name__).info(
                "Zone jump reconciler: periodic pass disabled "
                "(ZONE_JUMP_RECONCILE_INTERVAL_MINUTES=0)"
            )
            return
        if (
            self._zone_jump_reconciler_task
            and not self._zone_jump_reconciler_task.done()
        ):
            return

        async def _loop() -> None:
            while True:
                await asyncio.sleep(interval_minutes * 60)
                try:
                    await run_pass()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    get_module_logger(__name__).warning(
                        f"Zone jump reconcile pass failed: {exc}"
                    )

        self._zone_jump_reconciler_task = asyncio.create_task(
            _loop(), name="zone-jump-reconciler"
        )
        get_module_logger(__name__).info(
            f"Zone jump reconciler started (every {interval_minutes} min)"
        )

    async def _reconcile_zone_jump_pass(self) -> None:
        async with self._crud_lock:
            firewall = self._firewall_svc
            if firewall is None:
                return
            zones = list(self.zones.values())
            is_flat = self._topology == NetworkTopology.FLAT_NETWORK
            await firewall.reconcile_forward_jumps(zones, flat_mode=is_flat)
            if zones and all(zone.status == ZoneStatus.ACTIVE for zone in zones):
                await firewall.reconcile_boot_window_permit(zones, flat_mode=is_flat)
            await self._reconcile_zone_auxiliary_rules(firewall)

    async def _reconcile_zone_auxiliary_rules(self, firewall: FirewallService) -> None:
        ok, msg = await firewall.reconcile_mac_ip_pinning()
        if not ok:
            get_module_logger(__name__).warning(f"MAC/ARP pin reconcile: {msg}")
        try:
            ok, msg = await firewall.reconcile_portscan_chain()
            if not ok:
                get_module_logger(__name__).warning(f"Port-scan chain: {msg}")
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(f"Port-scan chain failed: {exc}")
        try:
            from ..firewall import firewall_manager

            if firewall_manager.enabled:
                await firewall_manager._replay_netmap_rules(quiet=True)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Network Map rule replay failed: {exc}"
            )
        try:
            from ...est.firewall import reconcile_est_firewall_rules

            is_flat = self._topology == NetworkTopology.FLAT_NETWORK
            await reconcile_est_firewall_rules(
                zones_map=self.zones,
                is_flat=is_flat,
                firewall_service=firewall,
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(f"EST firewall reconcile failed: {exc}")

    FIREWALL_RESET_EVENT = "firewall.base.reset"

    async def _subscribe_firewall_reset(self, run_pass) -> None:
        if self._firewall_reset_subscription is not None:
            return
        try:
            from ...infrastructure.system.system_events import get_event_bus
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"firewall reset subscribe skipped: {exc}"
            )
            return

        async def _on_reset(_event) -> None:
            get_module_logger(__name__).warning(
                f"{self.FIREWALL_RESET_EVENT}: iptables-base reset the built-ins "
                "- re-attaching zone dispatches and tearing down the boot permit now"
            )
            try:
                await run_pass()
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).warning(
                    f"reconcile pass on {self.FIREWALL_RESET_EVENT} failed: {exc}"
                )

        try:
            self._firewall_reset_subscription = await get_event_bus().subscribe(
                self.FIREWALL_RESET_EVENT, _on_reset
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"could not subscribe to {self.FIREWALL_RESET_EVENT}: {exc}"
            )

    def _init_services_with_zones(self):
        if self._firewall_svc is None:
            self._firewall_svc = FirewallService(self.zones)
        if self._device_svc is None:
            self._device_svc = DeviceService(
                self.zones, firewall_svc=self._firewall_svc
            )
        if self._backup_svc is None:
            self._backup_svc = BackupService(
                self.zones,
                self._persistence_svc,
                self._dhcp_svc,
                firewall_svc=self._firewall_svc,
                interface_svc=self._interface_svc,
                qos_svc=self._qos_svc,
            )

    @property
    def firewall_service(self) -> "FirewallService | None":
        return self._firewall_svc

    @property
    def device_service(self) -> "DeviceService | None":
        return self._device_svc

    @property
    def is_initialized(self) -> bool:
        return self._initialized

    def _ensure_initialized(self) -> None:
        if not self._initialized:
            raise NetworkError(
                "ZoneManager not initialized. Call await zone_manager.initialize() first."
            )

    def _get_zone_or_raise(self, zone_id: str) -> NetworkZone:
        if zone_id not in self.zones:
            raise ValidationError(f"Zone '{zone_id}' not found")
        return self.zones[zone_id]

    @staticmethod
    def _assert_inter_zone_symmetry(zones: dict[str, NetworkZone]) -> None:
        zone_names = set(zones.keys())
        for zone_name, zone_cfg in zones.items():
            access_keys = set(zone_cfg.inter_zone_access.keys())
            unknown = unknown_inter_zone_targets(access_keys, zone_names)
            if unknown:
                get_module_logger(__name__).warning(
                    f"inter_zone_access for zone {zone_name!r} names unknown "
                    f"zones {sorted(unknown)}; those entries will be skipped "
                    "when firewall rules are emitted"
                )
            if zone_name in access_keys:
                raise ValidationError(
                    f"inter_zone_access for zone {zone_name!r} must not "
                    "reference itself"
                )
        for zone_name, zone_cfg in zones.items():
            other_names = zone_names - {zone_name}
            access_keys = set(zone_cfg.inter_zone_access.keys())
            missing = other_names - access_keys
            if missing:
                raise ValidationError(
                    f"inter_zone_access matrix is incomplete for zone "
                    f"{zone_name!r}: missing entries for {sorted(missing)}. "
                    "Every zone must declare a True/False access decision "
                    "for every other zone."
                )

    def _invalidate_firewall_zone_cache(self) -> None:
        try:
            from api.network.firewall import firewall_manager

            firewall_manager.refresh_zones()
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Firewall zone cache invalidation skipped: {e}"
            )

    @staticmethod
    async def _refresh_dns_firewall_scope() -> None:
        try:
            from ..firewall import firewall_manager

            await firewall_manager.refresh_dns_zone_inputs()
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DNS firewall scope refresh failed: %s", exc
            )

    async def _refresh_zone_set_consumers(self, reason: str) -> None:
        if not getattr(self, "_zone_set_live", False):
            return
        await self._refresh_dns_firewall_scope()
        try:
            from ..firewall import firewall_manager

            if firewall_manager.enabled:
                await firewall_manager.refresh_household_zone_inputs()
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Household ports not refreshed after {reason}: {exc}"
            )
        try:
            from ...auth.roles.store import schedule_dns_reapply

            schedule_dns_reapply(reason)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"DNS re-apply not scheduled after {reason}: {exc}"
            )

    def _schedule_policy_followers(
        self,
        reason: str,
        deleted_zone: str | None = None,
        username: str | None = None,
    ) -> asyncio.Task[None] | None:
        if deleted_zone is None and not getattr(self, "_zone_set_live", False):
            return None

        async def _run() -> None:
            log = get_module_logger(__name__)
            try:
                from ..internet_access import service as inet

                if deleted_zone is not None:
                    await inet.forget_zone(deleted_zone, username)
                else:
                    await inet.reconcile(force=True)
            except Exception as exc:  # noqa: BLE001
                log.warning(f"Internet access not re-applied after {reason}: {exc}")
            if deleted_zone is None:
                return
            try:
                from ..ai_access.service import forget_target

                await forget_target("zone", deleted_zone, username)
            except Exception as exc:  # noqa: BLE001
                log.warning(f"AI access rules of zone {deleted_zone} kept: {exc}")

        try:
            task = asyncio.get_running_loop().create_task(
                _run(), name=f"zone_policy_followers:{reason}"
            )
        except RuntimeError:
            return None
        _FOLLOWER_TASKS.add(task)
        task.add_done_callback(_FOLLOWER_TASKS.discard)
        return task

    async def _notify_zone_change(
        self, action: str, zone_id: str, zone_name: str | None = None
    ) -> None:
        try:
            from api.admin.routes.websocket import notify_zone_change

            await notify_zone_change(
                "zone_changed",
                {"action": action, "zone_id": zone_id, "zone_name": zone_name},
            )
        except Exception as e:
            get_module_logger(__name__).debug(f"Zone change broadcast skipped: {e}")
        try:
            from api.cache.advanced_cache import advanced_cache

            await advanced_cache.invalidate_by_tags(["config", "ui"])
        except Exception as e:
            get_module_logger(__name__).debug(
                f"ui-options cache invalidation skipped: {e}"
            )

    async def initialize(self) -> None:
        if self._initialized:
            if self._topology == NetworkTopology.FLAT_NETWORK:
                try:
                    if (
                        await self._dhcp_svc.update_base_dnsmasq_for_flat_mode()
                        is not True
                    ):
                        raise NetworkError("Base DHCP profile application unconfirmed")
                except Exception:
                    self.startup_network_ready = False
                    raise
            return

        self.startup_network_ready = False
        try:
            get_module_logger(__name__).info("Initializing network zone management")
            try:
                self.topology_recovery_required = (
                    await self._persistence_svc.topology_recovery_pending()
                )
            except OSError as error:
                self.topology_recovery_required = True
                get_module_logger(__name__).warning(
                    f"Topology recovery state could not be read: {error}"
                )
            await self._load_startup_zone_records()
            await self._prepare_startup_zone_topology()
            self._initialized = True
            firewall_restored = await self._restore_startup_zone_firewall()
            defaults_applied = await self._create_default_zones()
            zones_verified = await self._start_zone_runtime_services()
            self.startup_network_ready = (
                firewall_restored
                and defaults_applied is True
                and zones_verified is True
            )
            self._zone_set_live = True
            await self._refresh_dns_firewall_scope()
            get_module_logger(__name__).info("Zone management initialized successfully")
        except Exception as exc:
            self._initialized = False
            get_module_logger(__name__).error(
                "Zone management initialization failed: %s", exc
            )
            raise NetworkError(
                f"Failed to initialize zone management: {exc!s}"
            ) from exc

    async def _load_startup_zone_records(self) -> None:
        self._init_services_with_zones()

        await self._device_svc.migrate_certificate_assignments()

        file_zones = await self._persistence_svc.load_zone_configs()

        if file_zones:
            get_module_logger(__name__).info(
                f"Loaded {len(file_zones)} zone(s) from config files"
            )
            self.zones.update(file_zones)

            for zone_id, zone in file_zones.items():
                zone_key = f"network_zone:{zone_id}"
                await db.set(zone_key, zone.model_dump())
                await db.sadd("index:network_zone", zone_key)
                get_module_logger(__name__).debug(
                    f"Synced {zone_id} from file to Redis"
                )
        else:
            get_module_logger(__name__).info(
                "No config files found, loading zones from Redis"
            )
            await self._load_zones()

    async def _prepare_startup_zone_topology(self) -> None:
        await self._interface_svc.ensure_base_interface()

        self._topology = await TopologyDetector.detect()
        get_module_logger(__name__).info(
            f"Network topology detected: {self._topology.value}"
        )

        if self._topology == NetworkTopology.FLAT_NETWORK:
            if (
                await self._dhcp_svc.update_base_dnsmasq_for_flat_mode(apply=False)
                is not True
            ):
                raise NetworkError("Base DHCP profile preparation unconfirmed")

        await self._renumber_reserved_vlan_zones()

        await self._adapt_zones_to_topology()

        if get_config().network.IPV6_MODE == "routed-pd":
            for zone in self.zones.values():
                await self._firewall_svc.remove_ipv6_firewall_rules(zone)
                zone.subnet_v6 = None
                zone.gateway_v6 = None
                zone.ipv6_prefixes = []
                zone.ipv6_hosts = []
                zone.ipv6_macs = []
                zone.ipv6_shared = False
                zone.ipv6_enabled = False
        await self._restore_vlan_zone_links()

    async def _restore_startup_zone_firewall(self) -> bool:
        async with self._crud_lock:
            restored = True
            is_flat = self._topology == NetworkTopology.FLAT_NETWORK
            for zone in list(self.zones.values()):
                try:
                    await self._firewall_svc.remove_zone_firewall_rules(zone)
                    await self._firewall_svc.create_firewall_rules_for_zone(
                        zone, flat_mode=is_flat
                    )
                    await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                        zone, flat_mode=is_flat
                    )
                except Exception as exc:
                    restored = False
                    get_module_logger(__name__).warning(
                        "Zone %s firewall restore failed: %s", zone.zone_id, exc
                    )
            return restored

    async def _start_zone_runtime_services(self) -> bool:
        from ..services.topology_detector import TopologyMonitor

        try:
            await self._qos_svc.reapply_all(
                list(self.zones.values()),
                flat_mode=self._topology == NetworkTopology.FLAT_NETWORK,
                base_interface=self.base_interface,
            )
        except Exception as qos_err:
            get_module_logger(__name__).warning(
                f"Zone bandwidth limits not reapplied on init: {qos_err}"
            )

        verified = await self._verify_zones()

        try:
            from ..dns_filter import dns_filter_manager

            if dns_filter_manager._initialized:
                zone_ids = list(self.zones.keys())
                await dns_filter_manager.sync_zones(zone_ids)
                get_module_logger(__name__).info(
                    f"DNS filter synced with {len(zone_ids)} zones"
                )
            else:
                get_module_logger(__name__).warning(
                    "DNS filter not yet initialized — zone sync deferred to post-init"
                )
        except Exception as dns_error:
            get_module_logger(__name__).warning(
                f"Failed to sync DNS filter with zones: {dns_error}"
            )

        try:
            self._topology_monitor = TopologyMonitor()
            await self._topology_monitor.start(self._topology)
        except Exception as monitor_error:
            get_module_logger(__name__).warning(
                f"Topology monitor failed to start: {monitor_error}"
            )

        await self._start_zone_jump_reconciler()
        return verified

    async def soft_initialize(self, *, read_only: bool = False) -> None:
        if self._initialized:
            return
        self._init_services_with_zones()
        await self._load_zones()
        self._read_only = read_only
        self._initialized = True
        get_module_logger(__name__).info(
            f"Zone manager soft-initialized ({len(self.zones)} zones, "
            f"read_only={read_only})"
        )

    async def dev_soft_initialize(self) -> None:
        await self.soft_initialize()

    async def _refresh_if_read_only(self) -> None:
        if getattr(self, "_read_only", False):
            try:
                await self._load_zones()
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"read-only zone refresh failed, serving last snapshot: {e}"
                )

    async def _load_zones(self):
        try:
            zone_keys = await db.smembers("index:network_zone")
            if not zone_keys:
                zone_keys = await db.keys("network_zone:*", user_context=None)
            else:
                zone_keys = list(
                    {
                        k.decode("utf-8") if isinstance(k, bytes) else k
                        for k in zone_keys
                    }
                )

            for key in zone_keys:
                zone_data = await db.get(key)
                if zone_data:
                    zone = NetworkZone(**zone_data)
                    self.zones[zone.zone_id] = zone

            changed = getattr(self, "_logged_zone_count", None) != len(self.zones)
            self._logged_zone_count = len(self.zones)
            get_module_logger(__name__).log(
                logging.INFO if changed else logging.DEBUG,
                "Loaded %d network zones",
                len(self.zones),
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error loading zones: {e}")

    @staticmethod
    def _default_zone_settings() -> dict[str, Any]:
        settings: dict[str, Any] = {}
        try:
            settings["trusted_vlan"] = get_config().network.TRUSTED_VLAN
            settings["iot_vlan"] = get_config().network.IOT_VLAN
            settings["isolated_vlan"] = get_config().network.ISOLATED_VLAN
        except (AttributeError, NameError) as e:
            get_module_logger(__name__).warning(
                f"Config values not available, using defaults: {e}"
            )
            settings["trusted_vlan"] = 10
            settings["iot_vlan"] = 30
            settings["isolated_vlan"] = 99
        settings["isolation_subnet"] = _get_system_value(
            "ISOLATION_SUBNET", "192.168.10.0/24"
        )
        settings["isolation_dhcp_start"] = _get_system_value(
            "ISOLATION_DHCP_START", "192.168.10.100"
        )
        settings["isolation_dhcp_end"] = _get_system_value(
            "ISOLATION_DHCP_END", "192.168.10.200"
        )
        settings["trusted_subnet"] = _get_system_value(
            "TRUSTED_SUBNET", "192.168.20.0/24"
        )
        settings["trusted_dhcp_start"] = _get_system_value(
            "TRUSTED_DHCP_START", "192.168.20.100"
        )
        settings["trusted_dhcp_end"] = _get_system_value(
            "TRUSTED_DHCP_END", "192.168.20.200"
        )
        settings["iot_subnet"] = _get_system_value("IOT_SUBNET", "192.168.30.0/24")
        settings["iot_dhcp_start"] = _get_system_value(
            "IOT_DHCP_START", "192.168.30.100"
        )
        settings["iot_dhcp_end"] = _get_system_value("IOT_DHCP_END", "192.168.30.200")
        try:
            settings["guest_vlan"] = get_config().network.GUEST_VLAN
        except (AttributeError, NameError):
            settings["guest_vlan"] = 20
        settings["guest_subnet"] = _get_system_value("GUEST_SUBNET", "192.168.25.0/24")
        settings["guest_dhcp_start"] = _get_system_value(
            "GUEST_DHCP_START", "192.168.25.100"
        )
        settings["guest_dhcp_end"] = _get_system_value(
            "GUEST_DHCP_END", "192.168.25.200"
        )
        try:
            settings["admin_vlan"] = get_config().network.ADMIN_VLAN
        except (AttributeError, NameError):
            settings["admin_vlan"] = 5
        settings["admin_subnet"] = _get_system_value("ADMIN_SUBNET", "192.168.5.0/24")
        settings["admin_dhcp_start"] = _get_system_value(
            "ADMIN_DHCP_START", "192.168.5.10"
        )
        settings["admin_dhcp_end"] = _get_system_value("ADMIN_DHCP_END", "192.168.5.50")
        ZoneManager._load_default_flat_ranges(settings)
        return settings

    @staticmethod
    def _load_default_flat_ranges(settings: dict[str, Any]) -> None:
        settings["flat_admin_start"] = _get_system_value(
            "FLAT_ADMIN_IP_START", "192.168.1.2"
        )
        settings["flat_admin_end"] = _get_system_value(
            "FLAT_ADMIN_IP_END", "192.168.1.10"
        )
        settings["flat_trusted_start"] = _get_system_value(
            "FLAT_TRUSTED_IP_START", "192.168.1.11"
        )
        settings["flat_trusted_end"] = _get_system_value(
            "FLAT_TRUSTED_IP_END", "192.168.1.50"
        )
        settings["flat_guest_start"] = _get_system_value(
            "FLAT_GUEST_IP_START", "192.168.1.51"
        )
        settings["flat_guest_end"] = _get_system_value(
            "FLAT_GUEST_IP_END", "192.168.1.100"
        )
        settings["flat_iot_start"] = _get_system_value(
            "FLAT_IOT_IP_START", "192.168.1.101"
        )
        settings["flat_iot_end"] = _get_system_value("FLAT_IOT_IP_END", "192.168.1.150")
        settings["flat_isolation_start"] = _get_system_value(
            "FLAT_ISOLATION_IP_START", "192.168.1.151"
        )
        settings["flat_isolation_end"] = _get_system_value(
            "FLAT_ISOLATION_IP_END", "192.168.1.250"
        )

    @staticmethod
    def _isolation_zone_defaults(settings: dict[str, Any]) -> dict[str, Any]:
        return {
            "zone_id": "isolation",
            "zone_name": "Isolation/Quarantine",
            "zone_type": ZoneType.ISOLATED,
            "vlan_id": settings["isolated_vlan"],
            "subnet": settings["isolation_subnet"],
            "dhcp_range_start": settings["isolation_dhcp_start"],
            "dhcp_range_end": settings["isolation_dhcp_end"],
            "internet_access": False,
            "inter_zone_access": dict(DEFAULT_ZONE_INTER_ACCESS["isolation"]),
            "qos_priority": 1,
            "flat_mode_ip_start": settings["flat_isolation_start"],
            "flat_mode_ip_end": settings["flat_isolation_end"],
            "ipv6_enabled": True,
        }

    @staticmethod
    def _guest_zone_defaults(settings: dict[str, Any]) -> dict[str, Any]:
        return {
            "zone_id": "guest",
            "zone_name": "Guest Devices",
            "zone_type": ZoneType.GUEST,
            "vlan_id": settings["guest_vlan"],
            "subnet": settings["guest_subnet"],
            "dhcp_range_start": settings["guest_dhcp_start"],
            "dhcp_range_end": settings["guest_dhcp_end"],
            "internet_access": True,
            "inter_zone_access": dict(DEFAULT_ZONE_INTER_ACCESS["guest"]),
            "qos_priority": 3,
            "bandwidth_limit_mbps": 50,
            "flat_mode_ip_start": settings["flat_guest_start"],
            "flat_mode_ip_end": settings["flat_guest_end"],
            "ipv6_enabled": True,
        }

    @staticmethod
    def _iot_zone_defaults(settings: dict[str, Any]) -> dict[str, Any]:
        return {
            "zone_id": "iot",
            "zone_name": "IoT Devices",
            "zone_type": ZoneType.IOT,
            "vlan_id": settings["iot_vlan"],
            "subnet": settings["iot_subnet"],
            "dhcp_range_start": settings["iot_dhcp_start"],
            "dhcp_range_end": settings["iot_dhcp_end"],
            "internet_access": True,
            "inter_zone_access": dict(DEFAULT_ZONE_INTER_ACCESS["iot"]),
            "qos_priority": 2,
            "bandwidth_limit_mbps": 20,
            "flat_mode_ip_start": settings["flat_iot_start"],
            "flat_mode_ip_end": settings["flat_iot_end"],
            "ipv6_enabled": True,
        }

    @staticmethod
    def _trusted_zone_defaults(settings: dict[str, Any]) -> dict[str, Any]:
        return {
            "zone_id": "trusted",
            "zone_name": "Trusted Devices",
            "zone_type": ZoneType.TRUSTED,
            "vlan_id": settings["trusted_vlan"],
            "subnet": settings["trusted_subnet"],
            "dhcp_range_start": settings["trusted_dhcp_start"],
            "dhcp_range_end": settings["trusted_dhcp_end"],
            "internet_access": True,
            "inter_zone_access": dict(DEFAULT_ZONE_INTER_ACCESS["trusted"]),
            "qos_priority": 7,
            "flat_mode_ip_start": settings["flat_trusted_start"],
            "flat_mode_ip_end": settings["flat_trusted_end"],
            "ipv6_enabled": True,
        }

    @staticmethod
    def _admin_zone_defaults(settings: dict[str, Any]) -> dict[str, Any]:
        return {
            "zone_id": "admin",
            "zone_name": "Admin",
            "zone_type": ZoneType.ADMIN,
            "vlan_id": settings["admin_vlan"],
            "subnet": settings["admin_subnet"],
            "dhcp_range_start": settings["admin_dhcp_start"],
            "dhcp_range_end": settings["admin_dhcp_end"],
            "internet_access": True,
            "inter_zone_access": dict(DEFAULT_ZONE_INTER_ACCESS["admin"]),
            "qos_priority": 7,
            "flat_mode_ip_start": settings["flat_admin_start"],
            "flat_mode_ip_end": settings["flat_admin_end"],
            "ipv6_enabled": True,
        }

    def _default_zone_configurations(self) -> list[dict[str, Any]]:
        settings = self._default_zone_settings()
        return [
            self._isolation_zone_defaults(settings),
            self._guest_zone_defaults(settings),
            self._iot_zone_defaults(settings),
            self._trusted_zone_defaults(settings),
            self._admin_zone_defaults(settings),
        ]

    def _default_zone_model(
        self, zone_id: str, zone_config: dict[str, Any]
    ) -> NetworkZone:
        if self._topology == NetworkTopology.FLAT_NETWORK:
            router_subnet = _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
            zone_interface = self.base_interface
            zone_bridge = self.base_interface
            zone_subnet = router_subnet
            zone_dhcp_start = zone_config.get("flat_mode_ip_start")
            zone_dhcp_end = zone_config.get("flat_mode_ip_end")
        else:
            zone_interface = vlan_subif_name(
                self.vlan_base_interface, zone_config["vlan_id"]
            )
            zone_bridge = zone_bridge_name(zone_id)
            zone_subnet = zone_config["subnet"]
            zone_dhcp_start = zone_config["dhcp_range_start"]
            zone_dhcp_end = zone_config["dhcp_range_end"]
        zone = NetworkZone(
            zone_id=zone_id,
            zone_name=zone_config["zone_name"],
            zone_type=zone_config["zone_type"],
            vlan_id=zone_config["vlan_id"],
            subnet=zone_subnet,
            interface_name=zone_interface,
            bridge_name=zone_bridge,
            dhcp_range_start=zone_dhcp_start,
            dhcp_range_end=zone_dhcp_end,
            internet_access=zone_config["internet_access"],
            inter_zone_access=zone_config["inter_zone_access"],
            qos_priority=zone_config["qos_priority"],
            bandwidth_limit_mbps=zone_config.get("bandwidth_limit_mbps"),
            upload_bandwidth_limit_mbps=zone_config.get("upload_bandwidth_limit_mbps"),
            flat_mode_ip_start=zone_config.get("flat_mode_ip_start"),
            flat_mode_ip_end=zone_config.get("flat_mode_ip_end"),
            ipv6_enabled=zone_config.get("ipv6_enabled", True),
            created_at=datetime.now(UTC),
            last_modified=datetime.now(UTC),
        )
        return zone

    async def _ensure_default_zone(self, zone_config: dict[str, Any]) -> None:
        zone_id = zone_config["zone_id"]
        if zone_id in self.zones:
            return
        existing_zone_data = await db.get(f"network_zone:{zone_id}")
        if existing_zone_data:
            try:
                zone = NetworkZone(**existing_zone_data)
                self.zones[zone_id] = zone
                get_module_logger(__name__).info(
                    f"Loaded existing zone from database: {zone.zone_name}"
                )
                return
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to load existing zone {zone_id}: {e}, will recreate"
                )
        try:
            zone = self._default_zone_model(zone_id, zone_config)
            get_module_logger(__name__).info(f"Creating new zone: {zone.zone_name}")
            zone_created = await self.create_zone(
                zone, skip_dnsmasq_restart=True, check_subnet_overlap=False
            )
            if not zone_created:
                get_module_logger(__name__).warning(
                    f"Zone creation failed for {zone_id}, adding minimal entry"
                )
                self.zones[zone_id] = zone
                zone.status = ZoneStatus.PENDING
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create zone {zone_id}: {e}")
            self._create_minimal_zone_entry(zone_id, zone_config)

    async def _generate_default_flat_hosts(self) -> bool:
        generated = True
        if self._topology == NetworkTopology.FLAT_NETWORK:
            for zone_id in self.zones:
                try:
                    await self._dhcp_svc.generate_flat_mode_hosts(zone_id)
                except Exception as e:
                    generated = False
                    get_module_logger(__name__).warning(
                        f"Failed to generate hosts for zone {zone_id}: {e}"
                    )
        return generated

    async def _restart_default_zone_dnsmasq(self, *, required: bool = False) -> bool:
        if os.path.exists("/etc/gadnet/.setup-complete"):
            if await self._dhcp_svc.restart_dnsmasq() is True:
                get_module_logger(__name__).info(
                    "dnsmasq restarted once after batch zone creation"
                )
                return True
            else:
                raise NetworkError("dnsmasq restart failed after batch zone creation")
        elif required:
            raise NetworkError("Setup completion marker missing before dnsmasq restart")
        else:
            get_module_logger(__name__).info(
                "Pre-admin: skipping dnsmasq restart — unified pre-admin dnsmasq owns 192.168.1.1:53 + 192.168.100.1:53 until admin registration"
            )
        return False

    async def _ensure_first_boot_zone_access(self) -> None:
        from ...core.admin_state import pre_admin_access_confirmed

        try:
            if not await pre_admin_access_confirmed(db):
                return
            if self._firewall_svc is not None:
                await self._firewall_svc.nft_refresh_shared_chains(
                    self._topology == NetworkTopology.FLAT_NETWORK
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to add first-boot gateway ACCEPT rules: {e}"
            )

    async def _create_default_zones(
        self, *, require_dnsmasq_restart: bool = False
    ) -> bool:
        defaults_applied = True
        configurations = self._default_zone_configurations()
        for zone_config in configurations:
            await self._ensure_default_zone(zone_config)
            zone = self.zones.get(zone_config["zone_id"])
            if zone is None or zone.status in (ZoneStatus.PENDING, ZoneStatus.ERROR):
                defaults_applied = False
        hosts_applied = await self._generate_default_flat_hosts()
        dnsmasq_applied = await self._restart_default_zone_dnsmasq(
            required=require_dnsmasq_restart
        )
        await self._ensure_first_boot_zone_access()
        return defaults_applied and hosts_applied and dnsmasq_applied

    def _create_minimal_zone_entry(self, zone_id: str, zone_config: dict):
        try:
            if self._topology == NetworkTopology.FLAT_NETWORK:
                router_subnet = _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
                zone_interface = self.base_interface
                zone_bridge = self.base_interface
                zone_subnet = router_subnet
                dhcp_start = zone_config.get(
                    "flat_mode_ip_start", zone_config["dhcp_range_start"]
                )
                dhcp_end = zone_config.get(
                    "flat_mode_ip_end", zone_config["dhcp_range_end"]
                )
            else:
                zone_interface = vlan_subif_name(
                    self.vlan_base_interface, zone_config["vlan_id"]
                )
                zone_bridge = zone_bridge_name(zone_id)
                zone_subnet = zone_config["subnet"]
                dhcp_start = zone_config["dhcp_range_start"]
                dhcp_end = zone_config["dhcp_range_end"]

            minimal_zone = NetworkZone(
                zone_id=zone_id,
                zone_name=zone_config["zone_name"],
                zone_type=zone_config["zone_type"],
                vlan_id=zone_config["vlan_id"],
                subnet=zone_subnet,
                interface_name=zone_interface,
                bridge_name=zone_bridge,
                dhcp_range_start=dhcp_start,
                dhcp_range_end=dhcp_end,
                internet_access=zone_config["internet_access"],
                inter_zone_access=zone_config["inter_zone_access"],
                qos_priority=zone_config["qos_priority"],
                bandwidth_limit_mbps=zone_config.get("bandwidth_limit_mbps"),
                upload_bandwidth_limit_mbps=zone_config.get(
                    "upload_bandwidth_limit_mbps"
                ),
                flat_mode_ip_start=zone_config.get("flat_mode_ip_start"),
                flat_mode_ip_end=zone_config.get("flat_mode_ip_end"),
                status=ZoneStatus.PENDING,
                created_at=datetime.now(UTC),
                last_modified=datetime.now(UTC),
            )
            self.zones[zone_id] = minimal_zone
            get_module_logger(__name__).info(f"Added minimal zone entry for {zone_id}")
        except Exception as inner_e:
            get_module_logger(__name__).critical(
                f"Failed to create minimal zone entry for {zone_id}: {inner_e}"
            )

    async def create_zone(
        self,
        zone: NetworkZone,
        skip_dnsmasq_restart: bool = False,
        *,
        check_subnet_overlap: bool = False,
    ) -> bool:
        self._ensure_initialized()
        async with self._crud_lock:
            return await self._create_zone_locked(
                zone, skip_dnsmasq_restart, check_subnet_overlap
            )

    async def _create_zone_locked(
        self,
        zone: NetworkZone,
        skip_dnsmasq_restart: bool,
        check_subnet_overlap: bool = False,
    ) -> bool:
        if zone.zone_id in self.zones:
            raise ValidationError(f"Zone {zone.zone_id} already exists")
        creation = _ZoneCreation(
            self._topology == NetworkTopology.FLAT_NETWORK, skip_dnsmasq_restart
        )
        committed = False

        async def publish() -> None:
            nonlocal committed
            zone.status = ZoneStatus.ACTIVE
            creation.persistence_touched = True
            await self._persistence_svc.sync_zone_to_file_and_redis(zone)
            self.zones[zone.zone_id] = zone
            committed = True
            await self._after_zone_created(zone, creation)

        try:
            await self._validate_new_zone(zone, creation.is_flat, check_subnet_overlap)
            self._fill_new_zone_ula(zone)
            creation.matrix_added_to = self._complete_inter_zone_matrix(zone)

            hypothetical_zones = {**self.zones, zone.zone_id: zone}
            self._assert_inter_zone_symmetry(hypothetical_zones)
            await self._configure_new_zone(zone, creation)
            await _finish_zone_write(publish())
            return True
        except (Exception, asyncio.CancelledError) as error:
            if committed:
                if isinstance(error, asyncio.CancelledError):
                    raise
                get_module_logger(__name__).warning(
                    f"Zone {zone.zone_id} was committed but a follow-up failed: {error}"
                )
                return True
            await _finish_zone_write(self._cleanup_failed_zone_creation(zone, creation))
            if creation.persistence_touched:
                zone.status = ZoneStatus.ERROR
            if isinstance(error, (ValidationError, asyncio.CancelledError)):
                raise
            zone.status = ZoneStatus.ERROR
            get_module_logger(__name__).error(
                f"Error creating zone {zone.zone_name}: {error}"
            )
            await security_logger.log_admin_action(
                action="zone_creation_failed",
                admin_id="system",
                client_ip="127.0.0.1",
                target=zone.zone_id,
                details={"error": str(error)},
            )
            return False

    async def _validate_new_zone(
        self, zone: NetworkZone, is_flat: bool, check_subnet_overlap: bool
    ) -> None:
        if is_flat and not (zone.flat_mode_ip_start and zone.flat_mode_ip_end):
            raise ValidationError(
                "flat_mode_ip_start and flat_mode_ip_end are required to "
                "create a zone in flat network mode"
            )

        await self._validate_zone_config(
            zone,
            check_subnet_overlap=check_subnet_overlap,
            check_trunk_vlans=check_subnet_overlap,
        )

    @staticmethod
    def _fill_new_zone_ula(zone: NetworkZone) -> None:
        if not zone.subnet_v6:
            try:
                derived_v6 = get_config().network.get_zone_ipv6_subnet(zone.zone_id)
                if derived_v6:
                    zone.subnet_v6 = derived_v6
                    get_module_logger(__name__).info(
                        f"Zone {zone.zone_id}: auto-assigned IPv6 ULA "
                        f"subnet {derived_v6}"
                    )
            except Exception as ula_err:
                get_module_logger(__name__).debug(
                    f"Zone {zone.zone_id}: ULA auto-fill skipped: {ula_err}"
                )

    async def _configure_new_zone(
        self, zone: NetworkZone, creation: _ZoneCreation
    ) -> None:
        is_flat = creation.is_flat
        if is_flat:
            await self._interface_svc.configure_flat_zone(zone)
        else:
            for name in (zone.interface_name, zone.bridge_name):
                if not await self._interface_svc.check_interface_exists(name):
                    creation.links_created.append(name)
            try:
                await self._interface_svc.create_vlan_interface(zone)
            except Exception as vlan_error:
                get_module_logger(__name__).warning(
                    f"VLAN interface creation failed for {zone.zone_name}: {vlan_error}"
                )

            await self._interface_svc.create_bridge(zone)

        if zone.dhcp_enabled:
            creation.dhcp_touched = True
            await self._dhcp_svc.configure_dhcp(
                zone, flat_mode=is_flat, skip_restart=creation.skip_dnsmasq_restart
            )

        if zone.bandwidth_limit_mbps:
            creation.qos_touched = True
            await self._qos_svc.configure_qos(zone, flat_mode=is_flat)

        creation.firewall_touched = True
        await self._firewall_svc.create_firewall_rules_for_zone(zone, flat_mode=is_flat)

        await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
            zone, flat_mode=is_flat
        )

        await self._firewall_svc.ensure_ra_guard(zone.bridge_name)

        if not is_flat:
            await self._verify_gateway_ip(zone)
            await self._verify_gateway_ipv6(zone)

    async def _after_zone_created(
        self, zone: NetworkZone, creation: _ZoneCreation
    ) -> None:
        await self._persist_inter_zone_references(
            creation.matrix_added_to, creation.is_flat
        )
        self._invalidate_firewall_zone_cache()
        await self._refresh_zone_set_consumers(f"zone-created:{zone.zone_id}")
        self._schedule_policy_followers(f"zone-created:{zone.zone_id}")
        await self._notify_zone_change("created", zone.zone_id, zone.zone_name)

        await security_logger.log_admin_action(
            action="zone_created",
            admin_id="system",
            client_ip="127.0.0.1",
            target=zone.zone_id,
            details={
                "zone_name": zone.zone_name,
                "vlan_id": zone.vlan_id,
                "subnet": zone.subnet,
                "internet_access": zone.internet_access,
            },
        )

        get_module_logger(__name__).info(
            f"Network zone {zone.zone_name} created successfully"
        )

        try:
            from ..dns_filter import dns_filter_manager

            if dns_filter_manager._initialized:
                await dns_filter_manager.initialize_zone(zone.zone_id)
                get_module_logger(__name__).info(
                    f"DNS filter initialized for zone {zone.zone_id}"
                )
        except Exception as dns_error:
            get_module_logger(__name__).warning(
                f"Failed to initialize DNS filter for zone: {dns_error}"
            )

        if not creation.is_flat and zone.vlan_id:
            try:
                from ..switch.orchestrator import switch_orchestrator

                if switch_orchestrator.has_managed_switch:
                    await switch_orchestrator.on_zone_created(
                        zone.zone_id, zone.vlan_id, zone.zone_name
                    )
                    get_module_logger(__name__).info(
                        f"Switch VLAN {zone.vlan_id} synced for zone " f"{zone.zone_id}"
                    )
            except Exception as switch_error:
                get_module_logger(__name__).warning(
                    f"Failed to sync VLAN to switch for zone: " f"{switch_error}"
                )

    async def _cleanup_failed_zone_creation(
        self, zone: NetworkZone, creation: _ZoneCreation
    ) -> None:
        self._revert_inter_zone_references(zone.zone_id, creation.matrix_added_to)

        async def attempt(resource: str, operation: Awaitable[object]) -> None:
            try:
                await operation
            except Exception as error:
                get_module_logger(__name__).error(
                    f"Zone {zone.zone_id}: failed to clean up {resource}: {error}"
                )

        if creation.persistence_touched:
            key = f"network_zone:{zone.zone_id}"
            await attempt(
                "zone config", self._persistence_svc.delete_zone_config(zone.zone_id)
            )
            await attempt("zone database", self._delete_failed_zone_record(key))
            await attempt("zone index", db.srem("index:network_zone", key))
        if creation.firewall_touched:
            await attempt(
                "firewall", self._firewall_svc.remove_zone_firewall_rules(zone)
            )
            await attempt(
                "IPv6 firewall", self._firewall_svc.remove_ipv6_firewall_rules(zone)
            )
        if creation.dhcp_touched:
            if creation.skip_dnsmasq_restart:
                await attempt(
                    "DHCP",
                    self._dhcp_svc.remove_zone_dhcp(zone.zone_id, skip_restart=True),
                )
            else:
                await attempt("DHCP", self._dhcp_svc.remove_zone_dhcp(zone.zone_id))
        if creation.qos_touched:
            if creation.is_flat:
                await attempt("QoS", self._qos_svc.remove_zone_class(zone, strict=True))
            else:
                await attempt(
                    "QoS", self._qos_svc.remove_tc_rules(zone.bridge_name, strict=True)
                )
        for name in reversed(creation.links_created):
            await attempt(name, self._interface_svc.delete_interface(name))

    @staticmethod
    async def _delete_failed_zone_record(key: str) -> None:
        if await db.delete_durable(key) is not True:
            raise NetworkError("Zone database removal unconfirmed")

    async def delete_zone(
        self,
        zone_id: str,
        target_zone_id: str | None = None,
        force: bool = False,
        admin_username: str = "admin",
    ) -> tuple[bool, str]:
        self._ensure_initialized()
        async with self._crud_lock:
            return await self._delete_zone_locked(
                zone_id, target_zone_id, force, admin_username
            )

    async def _delete_zone_locked(
        self,
        zone_id: str,
        target_zone_id: str | None,
        force: bool,
        admin_username: str,
    ) -> tuple[bool, str]:
        backup = None
        committed = False
        message = f"Successfully deleted zone '{zone_id}'"
        is_flat = self._topology == NetworkTopology.FLAT_NETWORK

        try:
            await self._validate_zone_deletion(zone_id, force)
            zone = self.zones[zone_id]
            devices = await self._device_svc.get_zone_devices(zone_id)
            self._validate_zone_deletion_target(zone_id, target_zone_id, len(devices))

            peers = {peer.zone_id: peer for peer in self._zones_referencing(zone_id)}
            backup = await self._backup_svc.backup_zone_for_deletion(
                zone, devices, peers
            )
            if devices and target_zone_id:
                try:
                    await self._device_svc.migrate_zone_devices(
                        devices, target_zone_id, admin_username, source_zone_id=zone_id
                    )
                except PortFixedZoneError:
                    backup = None
                    raise

            affected_zones = await self._remove_inter_zone_references(zone_id)
            if devices:
                message += f" (migrated {len(devices)} devices to '{target_zone_id}')"
            if affected_zones:
                message += f" (updated {len(affected_zones)} zones: {affected_zones})"

            async def publish_deletion() -> None:
                nonlocal committed
                await self._persist_zone_deletion(zone_id)
                await self._dhcp_svc.remove_zone_dhcp(zone_id)
                await self._remove_zone_links(zone, is_flat)
                await self._firewall_svc.remove_zone_firewall_rules(zone)
                await self._firewall_svc.remove_ipv6_firewall_rules(zone)
                del self.zones[zone_id]
                committed = True
                await self._after_zone_deleted(
                    zone, target_zone_id, admin_username, len(devices), affected_zones
                )

            await _finish_zone_write(publish_deletion())
            get_module_logger(__name__).info(message)
            return True, message
        except (Exception, asyncio.CancelledError) as error:
            if committed:
                if isinstance(error, asyncio.CancelledError):
                    raise
                get_module_logger(__name__).warning(
                    f"Zone {zone_id} was deleted but a follow-up failed: {error}"
                )
                return True, message
            error_message = await _finish_zone_write(
                self._handle_failed_zone_deletion(
                    zone_id, backup, target_zone_id, admin_username, is_flat, error
                )
            )
            if isinstance(error, (ValidationError, asyncio.CancelledError)):
                raise
            raise NetworkError(error_message) from error

    @staticmethod
    def _validate_zone_deletion_target(
        zone_id: str, target_zone_id: str | None, device_count: int
    ) -> None:
        if device_count and not target_zone_id:
            raise ValidationError(
                f"Zone '{zone_id}' has {device_count} active devices. "
                "Provide target_zone_id for device migration."
            )
        if target_zone_id == zone_id:
            raise ValidationError("Target zone must differ from the zone being deleted")

    async def _remove_zone_links(self, zone: NetworkZone, is_flat: bool) -> None:
        if is_flat:
            await self._qos_svc.remove_zone_class(zone)
        elif zone.bridge_name != self.base_interface:
            await self._interface_svc.destroy_zone_bridge(zone, self._qos_svc)

    async def _persist_zone_deletion(self, zone_id: str) -> None:
        key = f"network_zone:{zone_id}"
        if await db.delete_durable(key) is not True:
            raise NetworkError(f"Zone record deletion unconfirmed for {zone_id}")
        await self._persistence_svc.delete_zone_config(zone_id)
        await db.srem("index:network_zone", key)

    async def _after_zone_deleted(
        self,
        zone: NetworkZone,
        target_zone_id: str | None,
        admin_username: str,
        device_count: int,
        affected_zones: list[str],
    ) -> None:
        zone_id = zone.zone_id
        for leftover in (
            zone_count_key(zone_id),
            zone_devices_index_key(zone_id),
            f"zone_certificates:{zone_id}",
        ):
            await db.delete(leftover)
        self._invalidate_firewall_zone_cache()
        await self._refresh_zone_set_consumers(f"zone-deleted:{zone_id}")
        self._schedule_policy_followers(
            f"zone-deleted:{zone_id}",
            deleted_zone=zone_id,
            username=admin_username,
        )
        await self._notify_zone_change("deleted", zone_id, zone.zone_name)

        try:
            from ..dns_filter import dns_filter_manager

            if dns_filter_manager._initialized:
                await dns_filter_manager.cleanup_zone(zone_id)
                get_module_logger(__name__).info(
                    f"DNS filter cleaned up for zone {zone_id}"
                )
        except Exception as dns_error:
            get_module_logger(__name__).warning(
                f"Failed to cleanup DNS filter for zone: {dns_error}"
            )

        if zone.vlan_id:
            try:
                from ..switch.orchestrator import switch_orchestrator

                if switch_orchestrator.has_managed_switch:
                    await switch_orchestrator.on_zone_deleted(zone_id, zone.vlan_id)
                    get_module_logger(__name__).info(
                        f"Switch VLAN {zone.vlan_id} removed for zone " f"{zone_id}"
                    )
            except Exception as switch_error:
                get_module_logger(__name__).warning(
                    f"Failed to remove VLAN from switch: {switch_error}"
                )
        await security_logger.log_admin_action(
            action="zone_deleted",
            admin_id=admin_username,
            client_ip="127.0.0.1",
            target=zone_id,
            details={
                "device_count": device_count,
                "target_zone": target_zone_id,
                "affected_zones": affected_zones,
            },
        )

    async def _handle_failed_zone_deletion(
        self,
        zone_id: str,
        backup: ZoneDeletionBackup | None,
        target_zone_id: str | None,
        admin_username: str,
        is_flat: bool,
        error: Exception | asyncio.CancelledError,
    ) -> str:
        logger = get_module_logger(__name__)
        if backup is None and isinstance(
            error, (ValidationError, asyncio.CancelledError)
        ):
            return str(error)
        logger.error(f"Zone deletion failed: {error}")
        message = f"Zone deletion failed during validation: {error}"
        if backup is not None:
            try:
                restored = await self._backup_svc.rollback_zone_deletion(
                    zone_id,
                    backup,
                    target_zone_id=target_zone_id,
                    flat_mode=is_flat,
                )
                if restored is not True:
                    raise NetworkError("Zone deletion rollback was incomplete")
                message = (
                    f"Zone deletion failed: {error}. Changes have been rolled back."
                )
            except Exception as rollback_error:
                logger.critical(f"Rollback failed: {rollback_error}")
                message = (
                    f"Zone deletion failed: {error}. "
                    "ROLLBACK ALSO FAILED - manual intervention required!"
                )

        try:
            await security_logger.log_admin_action(
                action="zone_deletion_failed",
                admin_id=admin_username,
                client_ip="127.0.0.1",
                target=zone_id,
                details={"error": str(error)},
            )
        except Exception as audit_error:
            logger.warning(f"Failed to audit zone deletion {zone_id}: {audit_error}")
        return message

    _UPDATABLE_FIELDS = frozenset(
        {
            "zone_name",
            "dhcp_enabled",
            "dhcp_max_leases",
            "subnet",
            "dhcp_range_start",
            "dhcp_range_end",
            "dhcp_lease_time",
            "dhcp_domain_name",
            "flat_mode_ip_start",
            "flat_mode_ip_end",
            "internet_access",
            "inter_zone_access",
            "qos_priority",
            "bandwidth_limit_mbps",
            "upload_bandwidth_limit_mbps",
            "dns_servers",
            "subnet_v6",
            "gateway_v6",
            "ipv6_prefixes",
            "ipv6_shared",
            "ipv6_macs",
            "ipv6_hosts",
            "ipv6_enabled",
        }
    )
    _IMMUTABLE_UPDATE_FIELDS = frozenset({"zone_type"})
    _DHCP_REGEN_FIELDS = (
        "zone_name",
        "dhcp_enabled",
        "dhcp_max_leases",
        "dns_servers",
        "dhcp_range_start",
        "dhcp_range_end",
        "dhcp_lease_time",
        "dhcp_domain_name",
    )
    _IPV6_FIELDS = (
        "subnet_v6",
        "gateway_v6",
        "ipv6_enabled",
        "ipv6_prefixes",
        "ipv6_shared",
        "ipv6_macs",
        "ipv6_hosts",
    )

    async def update_zone(
        self, zone_id: str, updates: dict[str, Any] | ZoneUpdateRequest
    ) -> bool:
        self._ensure_initialized()
        if isinstance(updates, ZoneUpdateRequest):
            updates = updates.model_dump(exclude_unset=True)
        async with self._crud_lock:
            return await self._update_zone_locked(zone_id, dict(updates))

    async def _plan_zone_update(
        self, zone: NetworkZone, updates: dict[str, Any], is_flat: bool
    ) -> NetworkZone:
        self._validate_zone_update_fields(updates)
        if is_flat:
            self._validate_flat_zone_update(zone, updates)
        self._validate_zone_update_dhcp(updates)
        self._validate_zone_update_ipv6(updates)
        proposed = self._build_zone_update_candidate(zone, updates)
        if "inter_zone_access" in updates:
            self._assert_inter_zone_symmetry({**self.zones, zone.zone_id: proposed})
        self._validate_zone_update_pairs(proposed)

        await self._validate_zone_config(
            proposed,
            check_subnet_overlap=proposed.subnet != zone.subnet,
            check_reserved_vlan=proposed.vlan_id != zone.vlan_id,
        )
        return proposed

    def _validate_zone_update_fields(self, updates: dict[str, Any]) -> None:
        unknown = set(updates) - self._UPDATABLE_FIELDS - self._IMMUTABLE_UPDATE_FIELDS
        if unknown:
            raise ValidationError(
                f"Unsupported zone update fields: {', '.join(sorted(unknown))}"
            )
        immutable = set(updates) & self._IMMUTABLE_UPDATE_FIELDS
        if immutable:
            raise ValidationError(
                f"{', '.join(sorted(immutable))} cannot be changed after creation"
            )

    @staticmethod
    def _validate_flat_zone_update(zone: NetworkZone, updates: dict[str, Any]) -> None:
        if "subnet" in updates and updates["subnet"] != zone.subnet:
            raise ValidationError(
                "Cannot change subnet in flat network mode. "
                "Use flat_mode_ip_start/end to change the zone's IP range."
            )

        if zone.zone_id == "isolation" and updates.get("dhcp_enabled") is False:
            raise ValidationError(
                "Isolation DHCP is required for onboarding on the shared flat network."
            )
        if (
            "dhcp_max_leases" in updates
            and updates["dhcp_max_leases"] != zone.dhcp_max_leases
        ):
            raise ValidationError(
                "Per-zone DHCP lease limits apply only in VLAN mode; flat mode uses a shared limit."
            )

    @staticmethod
    def _validate_zone_update_dhcp(updates: dict[str, Any]) -> None:
        lease_time = updates.get("dhcp_lease_time")
        if lease_time is not None:
            if not isinstance(lease_time, str) or not _LEASE_TIME_RE.fullmatch(
                lease_time
            ):
                raise ValidationError(
                    "dhcp_lease_time must be a dnsmasq lease time "
                    "(e.g. 12h, 30m, 86400, infinite)"
                )

        domain = updates.get("dhcp_domain_name")
        if domain is not None:
            if (
                not isinstance(domain, str)
                or not 0 < len(domain) <= 253
                or not domain.isascii()
                or not all(ch.isalnum() or ch in ".-" for ch in domain)
            ):
                raise ValidationError(
                    "dhcp_domain_name must be a hostname (letters, digits, '.', '-')"
                )

        dns_servers = updates.get("dns_servers")
        if dns_servers is not None:
            if not isinstance(dns_servers, list):
                raise ValidationError("dns_servers must be a list of IP addresses")
            for server in dns_servers:
                try:
                    ipaddress.ip_address(server)
                except ValueError as e:
                    raise ValidationError(
                        f"Invalid DNS server address: {server}"
                    ) from e

    def _validate_zone_update_ipv6(self, updates: dict[str, Any]) -> None:
        if updates.get("subnet_v6") is not None:
            try:
                ipaddress.IPv6Network(updates["subnet_v6"], strict=True)
            except ValueError as e:
                raise ValidationError(f"Invalid IPv6 subnet: {e}") from e
        self._validate_ipv6_update_addresses(updates)
        if "ipv6_macs" in updates:
            from types import SimpleNamespace

            from ..ipv6_policy import zone_macs

            values = updates["ipv6_macs"]
            if not isinstance(values, list):
                raise ValidationError("Invalid IPv6 MAC set")
            try:
                zone_macs(SimpleNamespace(ipv6_macs=values))
            except (ValueError, TypeError) as error:
                raise ValidationError("Invalid IPv6 MAC set") from error
        if "ipv6_shared" in updates and type(updates["ipv6_shared"]) is not bool:
            raise ValidationError("Invalid shared IPv6 link flag")
        if updates.get("gateway_v6") is not None:
            try:
                ipaddress.IPv6Address(updates["gateway_v6"])
            except ValueError as e:
                raise ValidationError(f"Invalid IPv6 gateway: {e}") from e

    @staticmethod
    def _validate_ipv6_update_addresses(updates: dict[str, Any]) -> None:
        address_sets = (
            ("ipv6_prefixes", 128, ipaddress.IPv6Network, "Invalid IPv6 prefix set"),
            ("ipv6_hosts", 8192, ipaddress.IPv6Address, "Invalid IPv6 host set"),
        )
        for field, limit, parse, message in address_sets:
            if field not in updates:
                continue
            values = updates[field]
            if not isinstance(values, list) or len(values) > limit:
                raise ValidationError(message)
            for value in values:
                if not isinstance(value, str):
                    raise ValidationError(message)
                try:
                    address = parse(value)
                except ValueError as error:
                    raise ValidationError(message) from error
                if (
                    isinstance(address, ipaddress.IPv6Network)
                    and address.prefixlen != 64
                ):
                    raise ValidationError("CE prefixes must be /64")

    @staticmethod
    def _build_zone_update_candidate(
        zone: NetworkZone, updates: dict[str, Any]
    ) -> NetworkZone:
        proposed = zone.model_copy(deep=True)
        upload_limit = updates.get("upload_bandwidth_limit_mbps")
        if upload_limit is not None and (
            type(upload_limit) is not int or not 1 <= upload_limit <= 10000
        ):
            raise ValidationError(
                "Upload limit must be an integer between 1 and 10000 Mbps"
            )
        if (
            "bandwidth_limit_mbps" in updates
            and updates["bandwidth_limit_mbps"] is None
        ):
            updates.setdefault("upload_bandwidth_limit_mbps", None)
        for field, value in updates.items():
            setattr(proposed, field, value)
        if (
            proposed.upload_bandwidth_limit_mbps is not None
            and proposed.bandwidth_limit_mbps is None
        ):
            raise ValidationError("An upload limit requires a download limit")
        return proposed

    @staticmethod
    def _validate_zone_update_pairs(proposed: NetworkZone) -> None:
        if bool(proposed.dhcp_range_start) != bool(proposed.dhcp_range_end):
            raise ValidationError(
                "dhcp_range_start and dhcp_range_end must be set together"
            )
        if bool(proposed.flat_mode_ip_start) != bool(proposed.flat_mode_ip_end):
            raise ValidationError(
                "flat_mode_ip_start and flat_mode_ip_end must be set together"
            )

    async def _regenerate_peer_zone_rules(self, zone_id: str, is_flat: bool) -> None:
        for other_zone in self._zones_referencing(zone_id):
            await self._firewall_svc.create_firewall_rules_for_zone(
                other_zone, flat_mode=is_flat
            )
            await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                other_zone, flat_mode=is_flat
            )

    def _zones_referencing(self, zone_id: str) -> list[NetworkZone]:
        return [
            zone
            for other_id, zone in self.zones.items()
            if other_id != zone_id and zone_id in zone.inter_zone_access
        ]

    async def _update_zone_locked(self, zone_id: str, updates: dict[str, Any]) -> bool:
        zone = self._get_zone_or_raise(zone_id)
        is_flat = self._topology == NetworkTopology.FLAT_NETWORK
        get_module_logger(__name__).info(
            f"Updating zone {zone_id} with changes: {list(updates.keys())}"
        )

        proposed = await self._plan_zone_update(zone, updates, is_flat)

        plan = self._zone_update_effects(zone, proposed, updates, is_flat)
        backup = await self._backup_svc.backup_zone_state(
            zone_id, capture_bridge=plan.subnet_changed, capture_dhcp=plan.dhcp_changed
        )
        if plan.subnet_changed and backup.bridge_ips is None:
            raise NetworkError(
                "Cannot update zone subnet without a bridge address snapshot"
            )
        committed = False

        async def commit_update() -> None:
            nonlocal committed
            zone.last_modified = datetime.now(UTC)
            await self._persistence_svc.sync_zone_to_file_and_redis(zone)
            self.zones[zone_id] = zone
            committed = True
            await self._after_zone_update(zone, updates, plan)

        try:
            await self._apply_zone_update(zone, updates, plan)
            await self._apply_zone_update_qos(zone, updates, plan)
            await _finish_zone_write(commit_update())
            return True

        except (Exception, asyncio.CancelledError) as e:
            if committed:
                if isinstance(e, asyncio.CancelledError):
                    raise
                get_module_logger(__name__).warning(
                    f"Zone {zone_id} was committed but a follow-up action failed: {e}"
                )
                return True
            get_module_logger(__name__).error(f"Failed to update zone {zone_id}: {e}")

            rollback_complete = await _finish_zone_write(
                self._rollback_zone_update(
                    plan.previous,
                    backup,
                    restore_bridge_ips=plan.subnet_changed,
                    restore_dhcp=plan.dhcp_touched,
                    restore_firewall=plan.firewall_changed,
                    restore_peers=plan.peer_rules_changed,
                    is_flat=is_flat,
                    restore_qos=plan.qos_touched,
                )
            )

            if isinstance(e, (ValidationError, asyncio.CancelledError)):
                raise
            message = f"Zone update failed: {e}"
            if not rollback_complete:
                message += ". Rollback incomplete."
            raise NetworkError(message) from e

    def _zone_update_effects(
        self,
        zone: NetworkZone,
        proposed: NetworkZone,
        updates: dict[str, Any],
        is_flat: bool,
    ) -> _ZoneUpdate:
        subnet_changed = "subnet" in updates and updates["subnet"] != zone.subnet
        flat_ip_changed = (
            proposed.flat_mode_ip_start,
            proposed.flat_mode_ip_end,
        ) != (zone.flat_mode_ip_start, zone.flat_mode_ip_end)
        ipv6_changed = any(field in updates for field in self._IPV6_FIELDS)
        dhcp_changed = (
            ipv6_changed
            or subnet_changed
            or flat_ip_changed
            or any(field in updates for field in self._DHCP_REGEN_FIELDS)
        )
        firewall_changed = (
            ipv6_changed
            or subnet_changed
            or flat_ip_changed
            or "internet_access" in updates
            or "inter_zone_access" in updates
        )
        peer_rules_changed = (
            ipv6_changed
            or (flat_ip_changed and is_flat)
            or (subnet_changed and not is_flat)
        )
        return _ZoneUpdate(
            previous=zone.model_copy(deep=True),
            proposed=proposed,
            is_flat=is_flat,
            subnet_changed=subnet_changed,
            flat_ip_changed=flat_ip_changed,
            ipv6_changed=ipv6_changed,
            dhcp_changed=dhcp_changed,
            firewall_changed=firewall_changed,
            peer_rules_changed=peer_rules_changed,
        )

    async def _apply_zone_update(
        self, zone: NetworkZone, updates: dict[str, Any], plan: _ZoneUpdate
    ) -> None:
        zone_id = zone.zone_id
        if plan.subnet_changed:
            await _finish_zone_write(self._update_zone_subnet(zone, updates["subnet"]))

        if plan.flat_ip_changed and plan.is_flat:
            await self._firewall_svc.remove_zone_firewall_rules(plan.previous)
        if plan.ipv6_changed:
            await self._firewall_svc.remove_ipv6_firewall_rules(plan.previous)

        for field in self._UPDATABLE_FIELDS - {
            "subnet",
            "bandwidth_limit_mbps",
            "upload_bandwidth_limit_mbps",
        }:
            if field in updates:
                setattr(zone, field, updates[field])

        if plan.dhcp_changed:
            plan.dhcp_touched = True
            await self._dhcp_svc.update_zone_dhcp(zone, flat_mode=plan.is_flat)

        if plan.firewall_changed:
            get_module_logger(__name__).info(
                f"Updating firewall rules for zone {zone_id}"
            )
            await self._firewall_svc.create_firewall_rules_for_zone(
                zone, flat_mode=plan.is_flat
            )
            await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                zone, flat_mode=plan.is_flat
            )
            if plan.peer_rules_changed:
                await self._regenerate_peer_zone_rules(zone_id, plan.is_flat)

    async def _apply_zone_update_qos(
        self, zone: NetworkZone, updates: dict[str, Any], plan: _ZoneUpdate
    ) -> None:
        if {"bandwidth_limit_mbps", "upload_bandwidth_limit_mbps"} & updates.keys():
            zone.bandwidth_limit_mbps = plan.proposed.bandwidth_limit_mbps
            zone.upload_bandwidth_limit_mbps = plan.proposed.upload_bandwidth_limit_mbps
        old_limit = plan.previous.bandwidth_limit_mbps
        limit_changed = zone.bandwidth_limit_mbps != old_limit
        upload_changed = (
            zone.upload_bandwidth_limit_mbps
            != plan.previous.upload_bandwidth_limit_mbps
        )
        refresh_filters = plan.is_flat and (plan.flat_ip_changed or plan.ipv6_changed)
        reapply_qos = refresh_filters or (upload_changed and not limit_changed)
        if zone.bandwidth_limit_mbps and reapply_qos:
            plan.qos_touched = True
            await self._qos_svc.configure_qos(
                zone,
                flat_mode=plan.is_flat,
                strict=limit_changed or upload_changed or plan.ipv6_changed,
            )
        elif limit_changed:
            plan.qos_touched = True
            await self._qos_svc.update_bandwidth_limit(
                zone, old_limit, flat_mode=plan.is_flat
            )

    async def _after_zone_update(
        self, zone: NetworkZone, updates: dict[str, Any], plan: _ZoneUpdate
    ) -> None:
        zone_id = zone.zone_id
        self._invalidate_firewall_zone_cache()
        if plan.firewall_changed:
            self._schedule_policy_followers(f"zone-updated:{zone_id}")
        if plan.subnet_changed or plan.ipv6_changed:
            await self._refresh_zone_set_consumers(f"zone-subnet:{zone_id}")
            get_module_logger(__name__).info(
                f"Zone {zone_id}: subnet changed; the shell-owned zone NAT "
                "rules (iptables-zones) pick it up at the next firewall "
                "restart or reboot"
            )
        await self._notify_zone_change("updated", zone_id, zone.zone_name)
        await security_logger.log_admin_action(
            action="zone_updated",
            admin_id="system",
            client_ip="127.0.0.1",
            target=zone_id,
            details={"updates": {k: str(v) for k, v in updates.items()}},
        )
        get_module_logger(__name__).info(f"Successfully updated zone {zone_id}")

    async def _rollback_zone_update(
        self,
        previous_zone: NetworkZone,
        backup: ZoneBackup,
        *,
        restore_bridge_ips: bool,
        restore_dhcp: bool,
        restore_firewall: bool,
        restore_peers: bool,
        is_flat: bool,
        restore_qos: bool,
    ) -> bool:
        logger = get_module_logger(__name__)
        zone_id = previous_zone.zone_id
        try:
            complete = await self._backup_svc.rollback_zone_state(
                zone_id,
                backup,
                restore_bridge_ips=restore_bridge_ips,
                restore_dhcp=restore_dhcp,
            )
        except Exception as error:
            logger.critical(f"ROLLBACK FAILED for zone {zone_id}: {error}")
            complete = False

        self.zones[zone_id] = previous_zone
        if restore_firewall and not await self._restore_zone_update_firewall(
            previous_zone, restore_peers=restore_peers, is_flat=is_flat
        ):
            complete = False

        if restore_qos:
            try:
                if previous_zone.bandwidth_limit_mbps:
                    await self._qos_svc.configure_qos(
                        previous_zone, flat_mode=is_flat, strict=True
                    )
                elif is_flat:
                    await self._qos_svc.remove_zone_class(previous_zone, strict=True)
                elif previous_zone.bridge_name != self.base_interface:
                    await self._qos_svc.remove_tc_rules(
                        previous_zone.bridge_name, strict=True
                    )
            except Exception as error:
                logger.critical(f"QoS rollback failed for zone {zone_id}: {error}")
                complete = False

        if complete is not True:
            logger.critical(f"ROLLBACK FAILED for zone {zone_id}: incomplete restore")
            return False
        logger.info(f"Zone {zone_id} rolled back successfully")
        return True

    async def _restore_zone_update_firewall(
        self, zone: NetworkZone, *, restore_peers: bool, is_flat: bool
    ) -> bool:
        firewall = self._firewall_svc
        rebuilds = (
            ("zone policy", firewall.create_firewall_rules_for_zone),
            ("IPv6 policy", firewall.create_ipv6_firewall_rules_for_zone),
        )
        zones = [zone]
        if restore_peers:
            zones.extend(self._zones_referencing(zone.zone_id))
        complete = True
        for target in zones:
            for policy, rebuild in rebuilds:
                try:
                    await rebuild(target, flat_mode=is_flat)
                except Exception as error:
                    get_module_logger(__name__).critical(
                        f"Failed to restore {policy} for {target.zone_id}: {error}"
                    )
                    complete = False
        return complete

    async def _update_zone_subnet(self, zone: NetworkZone, new_subnet: str) -> None:
        old_subnet = zone.subnet

        get_module_logger(__name__).info(
            f"Changing subnet: {old_subnet} -> {new_subnet}"
        )

        try:
            new_network = ipaddress.IPv4Network(new_subnet)
        except ValueError as error:
            raise ValidationError(f"Invalid subnet: {error}") from error
        if new_network.num_addresses < 4:
            raise ValidationError("Subnet too small")

        old_network = ipaddress.IPv4Network(old_subnet)
        old_gateway = next(iter(old_network.hosts()))
        new_gateway = next(iter(new_network.hosts()))

        old_ip_with_prefix = f"{old_gateway}/{old_network.prefixlen}"
        await self._interface_svc.remove_bridge_ip(zone.bridge_name, old_ip_with_prefix)

        new_ip_with_prefix = f"{new_gateway}/{new_network.prefixlen}"
        await self._interface_svc.add_bridge_ip(zone.bridge_name, new_ip_with_prefix)

        zone.subnet = new_subnet
        zone.default_gateway = str(new_gateway)

    async def assign_device_to_zone(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        skip_lease_release: bool = False,
        status_reporter: Any = None,
    ) -> DeviceZoneAssignment:
        self._ensure_initialized()
        return await self._device_svc.assign_device_to_zone(
            device_mac,
            device_name,
            zone_id,
            assigned_by,
            expires_at,
            skip_lease_release,
            status_reporter=status_reporter,
        )

    async def begin_zone_change(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        expires_at: datetime | None = None,
    ) -> "tuple[DeviceZoneAssignment, list[str]]":
        self._ensure_initialized()
        return await self._device_svc.begin_zone_change(
            device_mac,
            device_name,
            zone_id,
            assigned_by,
            expires_at,
        )

    async def apply_zone_network_effects(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        old_zone_ids: list[str] | None = None,
        skip_lease_release: bool = False,
        status_reporter: Any = None,
    ) -> None:
        self._ensure_initialized()
        await self._device_svc.apply_zone_network_effects(
            device_mac=device_mac,
            device_name=device_name,
            zone_id=zone_id,
            assigned_by=assigned_by,
            old_zone_ids=old_zone_ids,
            skip_lease_release=skip_lease_release,
            status_reporter=status_reporter,
        )

    async def assign_device_by_certificate(
        self,
        certificate_serial: str,
        zone_id: str,
        device_name: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        current_ip: str | None = None,
        create_firewall_rule: bool = True,
    ) -> dict[str, Any]:
        self._ensure_initialized()
        return await self._device_svc.assign_device_by_certificate(
            certificate_serial,
            zone_id,
            device_name,
            assigned_by,
            expires_at,
            current_ip,
            create_firewall_rule,
        )

    async def get_zone_by_certificate(self, certificate_serial: str) -> str | None:
        return await self._device_svc.get_zone_by_certificate(certificate_serial)

    async def get_zone_devices(self, zone_id: str) -> list[DeviceZoneAssignment]:
        self._ensure_initialized()
        await self._refresh_if_read_only()
        return await self._device_svc.get_zone_devices(zone_id)

    async def get_device_zone(self, device_id: str) -> str | None:
        self._ensure_initialized()
        return await self._device_svc.get_device_zone(device_id)

    async def move_device_to_zone(
        self,
        device_id: str,
        target_zone_id: str,
        admin_username: str,
    ) -> dict[str, Any]:
        self._ensure_initialized()
        return await self._device_svc.move_device_to_zone(
            device_id, target_zone_id, admin_username
        )

    async def save_zone_config(self, zone: NetworkZone) -> None:
        await self._persistence_svc.save_zone_config(zone)

    async def load_zone_configs(self) -> dict[str, NetworkZone]:
        return await self._persistence_svc.load_zone_configs()

    async def delete_zone_config(self, zone_id: str) -> None:
        await self._persistence_svc.delete_zone_config(zone_id)

    async def sync_zone_to_file_and_redis(self, zone: NetworkZone) -> None:
        await self._persistence_svc.sync_zone_to_file_and_redis(zone)

    async def ensure_base_interface(self) -> bool:
        return await self._interface_svc.ensure_base_interface()

    @property
    def topology(self) -> NetworkTopology:
        return self._topology_before_switch or self._topology

    @property
    def live_topology(self) -> NetworkTopology | None:
        if (
            self._initialized
            and self._zone_set_live
            and not self._read_only
            and not self.topology_recovery_required
        ):
            return self.topology
        return None

    _TOPOLOGY_MODES = ("auto", "vlan", "flat")

    async def apply_topology_mode(
        self, mode: str, *, expected_current_mode: str | None = None
    ) -> dict[str, Any]:
        self._ensure_initialized()
        if mode not in self._TOPOLOGY_MODES:
            raise ValidationError(
                f"Unknown topology mode {mode!r}; expected one of "
                f"{', '.join(self._TOPOLOGY_MODES)}"
            )
        async with self._crud_lock:
            if (
                expected_current_mode is not None
                and expected_current_mode != self._topology.value
            ):
                raise TopologyModeConflictError(self._topology.value)
            return await self._apply_topology_mode_locked(mode)

    async def _resolve_target_topology(self, mode: str) -> NetworkTopology:
        if mode == "vlan":
            return NetworkTopology.VLAN_MANAGED
        if mode == "flat":
            return NetworkTopology.FLAT_NETWORK

        logger = get_module_logger(__name__)
        base = self.vlan_base_interface
        if not await self._interface_svc.check_interface_exists(base):
            logger.info(f"auto: VLAN base interface {base} missing -> flat")
            return NetworkTopology.FLAT_NETWORK
        try:
            await self._interface_svc.probe_vlan_capability()
        except VLANProbeStateError as error:
            raise ValidationError(
                f"Cannot determine automatic topology: {error}"
            ) from error
        except NetworkError as e:
            logger.info(f"auto: VLAN probe failed ({e}) -> flat")
            return NetworkTopology.FLAT_NETWORK

        try:
            if await TopologyDetector._check_tagged_traffic(base):
                logger.info(f"auto: tagged traffic on {base} -> vlan")
                return NetworkTopology.VLAN_MANAGED
        except Exception as e:
            logger.debug(f"auto: tagged-traffic probe unavailable: {e}")
        try:
            from ..switch.models import SwitchCapability
            from ..switch.orchestrator import switch_orchestrator

            managed = await switch_orchestrator.get_managed_switch()
            if managed and SwitchCapability.VLAN_802_1Q in managed.capabilities:
                logger.info("auto: managed 802.1Q switch found -> vlan")
                return NetworkTopology.VLAN_MANAGED
        except Exception as e:
            logger.debug(f"auto: switch orchestrator unavailable: {e}")
        return NetworkTopology.FLAT_NETWORK

    async def _preflight_topology(self, target: NetworkTopology) -> None:
        if target == NetworkTopology.VLAN_MANAGED:
            base = self.vlan_base_interface
            if not await self._interface_svc.check_interface_exists(base):
                raise ValidationError(
                    f"Cannot switch to VLAN mode: base interface {base} does "
                    "not exist (VLAN_BASE_INTERFACE in system.conf)"
                )
            try:
                await self._interface_svc.probe_vlan_capability()
            except NetworkError as e:
                raise ValidationError(
                    f"Cannot switch to VLAN mode: this host cannot create a "
                    f"VLAN + bridge pair on {base} ({e})"
                ) from e
        elif not await self._interface_svc.check_interface_exists(self.base_interface):
            raise ValidationError(
                f"Cannot switch to flat mode: {self.base_interface} does not "
                "exist (bridge-interfaces service)"
            )

    async def _create_zone_links(self, zone: NetworkZone, created: list[str]) -> None:
        for name in (zone.interface_name, zone.bridge_name):
            if not await self._interface_svc.check_interface_exists(name):
                created.append(name)
        await self._interface_svc.create_vlan_interface(zone)
        await self._interface_svc.create_bridge(zone, strict=True)

    def _used_vlan_ids(self) -> set[int]:
        used = {int(z.vlan_id) for z in self.zones.values() if z.vlan_id}
        try:
            from ..ports import store as port_store
            from ..ports import zones as port_zones

            for cfg in port_zones.parse_all(
                port_store.read_conf(port_zones.TRUNK_KEY)
            ).values():
                used.update(cfg.tagged.values())
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).debug(f"Trunk VLAN ids not read: {e}")
        return used

    async def _renumber_reserved_vlan_zones(
        self, persist: bool = True, *, flat: bool | None = None
    ) -> list[str]:
        logger = get_module_logger(__name__)
        stuck = [z for z in self.zones.values() if z.vlan_id in RESERVED_ZONE_VLAN_IDS]
        if not stuck:
            return []
        if flat is None:
            flat = self._topology == NetworkTopology.FLAT_NETWORK
        if not flat:
            for zone in stuck:
                logger.warning(
                    f"Zone {zone.zone_id} uses VLAN {zone.vlan_id}, the switch's "
                    "untagged LAN; not renumbered in VLAN mode - change its "
                    "VLAN id on the Zones page and on the switch"
                )
            return []
        used = self._used_vlan_ids()
        moved: list[str] = []
        for zone in stuck:
            new_id = next((v for v in range(2, 4095) if v not in used), None)
            if new_id is None:
                logger.warning(f"Zone {zone.zone_id}: no free VLAN id left")
                continue
            used.add(new_id)
            logger.info(f"Zone {zone.zone_id}: VLAN {zone.vlan_id} -> {new_id}")
            zone.vlan_id = new_id
            moved.append(zone.zone_id)
            if persist:
                try:
                    await self._persistence_svc.sync_zone_to_file_and_redis(zone)
                except Exception as e:  # noqa: BLE001
                    logger.warning(f"Zone {zone.zone_id}: new VLAN not saved: {e}")
        return moved

    async def _teardown_vlan_links(self, names: list[str]) -> list[str]:
        logger = get_module_logger(__name__)
        keep = {self.base_interface, getattr(self, "vlan_base_interface", None)}
        gone: list[str] = []
        for name in dict.fromkeys(names):
            if not name or name in keep:
                continue
            try:
                if await self._interface_svc.delete_interface(name):
                    gone.append(name)
            except Exception as e:  # noqa: BLE001
                logger.warning(f"Zone link {name} not removed: {e}")
        if gone:
            logger.info(f"Zone links of VLAN mode removed: {', '.join(gone)}")
        return gone

    @staticmethod
    def _vlan_links_of(zone: NetworkZone) -> list[str]:
        return [zone.bridge_name, zone.interface_name]

    async def _restore_vlan_zone_links(self) -> list[str]:
        if self._topology == NetworkTopology.FLAT_NETWORK:
            return []
        logger = get_module_logger(__name__)
        self._refresh_vlan_base()
        missing: list[str] = []
        for zone in list(self.zones.values()):
            if zone.bridge_name == self.base_interface:
                continue
            if zone.vlan_id in RESERVED_ZONE_VLAN_IDS:
                logger.warning(
                    f"Zone {zone.zone_id} uses VLAN {zone.vlan_id}, the switch's "
                    "untagged LAN: its link is not built; give the zone another "
                    "VLAN id"
                )
                continue
            try:
                for name in (zone.interface_name, zone.bridge_name):
                    if not await self._interface_svc.check_interface_exists(name):
                        missing.append(name)
                try:
                    await self._interface_svc.create_vlan_interface(zone)
                except Exception as vlan_err:  # noqa: BLE001
                    logger.warning(
                        f"Zone {zone.zone_id}: VLAN interface "
                        f"{zone.interface_name} not restored: {vlan_err}"
                    )
                await self._interface_svc.create_bridge(zone)
                await self._verify_gateway_ipv6(zone)
                await self._firewall_svc.ensure_ra_guard(zone.bridge_name)
            except Exception as e:  # noqa: BLE001
                logger.warning(
                    f"Zone {zone.zone_id}: bridge {zone.bridge_name} not "
                    f"restored at start: {e}"
                )
        if missing:
            logger.info(f"Zone links missing at start, rebuilt: {', '.join(missing)}")
            try:
                await self._regenerate_all_zone_dhcp(False)
            except Exception as e:  # noqa: BLE001
                logger.warning(f"Zone DHCP not regenerated after link restore: {e}")
        return missing

    async def _regenerate_all_zone_dhcp(
        self, is_flat: bool, *, schedule_lease_reconcile: bool = True
    ) -> None:
        for zone in self.zones.values():
            if not zone.dhcp_enabled:
                await self._dhcp_svc.remove_zone_dhcp(zone.zone_id, skip_restart=True)
                continue
            await self._dhcp_svc.configure_dhcp(
                zone,
                flat_mode=is_flat,
                skip_restart=True,
                schedule_lease_reconcile=schedule_lease_reconcile,
            )
        if await self._dhcp_svc.restart_dnsmasq() is not True:
            raise NetworkError("dnsmasq rejected the regenerated zone configuration")

    async def _rollback_topology_switch(
        self,
        snapshot: dict[str, NetworkZone],
        previous_topology: NetworkTopology,
        created_links: list[str],
        dhcp_touched: bool,
        base_snapshot: BaseDnsmasqSnapshot | None = None,
    ) -> tuple[bool, list[str]]:
        logger = get_module_logger(__name__)
        self._topology = previous_topology
        self.zones.clear()
        self.zones.update(snapshot)

        restored = True
        removed_links = []
        for name in reversed(created_links):
            try:
                if await self._interface_svc.delete_interface(name) is True:
                    removed_links.append(name)
                else:
                    restored = False
                    logger.warning(f"Rollback: removal of {name} unconfirmed")
            except Exception as e:
                restored = False
                logger.warning(f"Rollback: could not delete {name}: {e}")

        old_is_flat = previous_topology == NetworkTopology.FLAT_NETWORK
        for zone in self.zones.values():
            try:
                await self._firewall_svc.create_firewall_rules_for_zone(
                    zone, flat_mode=old_is_flat
                )
                await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                    zone, flat_mode=old_is_flat
                )
            except Exception as e:
                restored = False
                logger.error(f"Rollback: firewall rules for {zone.zone_id}: {e}")
        base_restored = True
        base_changed = base_snapshot is not None and base_snapshot.prepared is not None
        if base_changed and base_snapshot is not None:
            try:
                await self._dhcp_svc.restore_base_dnsmasq(base_snapshot)
            except Exception as e:
                base_restored = restored = False
                logger.error(f"Rollback: base DHCP profile restore failed: {e}")
        if base_restored and (dhcp_touched or base_changed):
            try:
                if dhcp_touched:
                    await self._regenerate_all_zone_dhcp(
                        old_is_flat, schedule_lease_reconcile=False
                    )
                elif await self._dhcp_svc.restart_dnsmasq() is not True:
                    raise NetworkError(
                        "dnsmasq restart after base DHCP restore unconfirmed"
                    )
            except Exception as e:
                restored = False
                logger.error(f"Rollback: DHCP regeneration failed: {e}")
        for zone in self.zones.values():
            try:
                await self._persistence_svc.sync_zone_to_file_and_redis(zone)
            except Exception as e:
                restored = False
                logger.error(f"Rollback: persist {zone.zone_id}: {e}")
        self._invalidate_firewall_zone_cache()
        return restored, removed_links

    async def _apply_topology_mode_locked(self, mode: str) -> dict[str, Any]:
        target = await self._resolve_target_topology(mode)
        await self._preflight_topology(target)
        return await _finish_zone_write(self._switch_topology(mode, target))

    async def _switch_topology(
        self, mode: str, target: NetworkTopology
    ) -> dict[str, Any]:
        previous_topology = self._topology
        async with AsyncExitStack() as guard:
            try:
                await guard.enter_async_context(
                    security_lock(ADDRESS_RECONCILIATION_LOCK_KEY)
                )
            except TimeoutError as error:
                raise NetworkError(
                    "Address reconciliation is busy; retry the topology switch"
                ) from error
            self._topology_before_switch = previous_topology
            try:
                created_links = await self._commit_topology_with_recovery_marker(
                    mode, target
                )
            finally:
                self._topology_before_switch = None
        return await self._finish_topology_switch(
            mode, previous_topology, created_links
        )

    async def _commit_topology_with_recovery_marker(
        self, mode: str, target: NetworkTopology
    ) -> list[str]:
        try:
            await self._persistence_svc.write_topology_recovery(True)
        except OSError as error:
            raise NetworkError("Could not persist topology recovery marker") from error
        try:
            return await self._commit_topology_switch(mode, target)
        finally:
            if not self.topology_recovery_required:
                await self._clear_topology_recovery_marker()

    async def _clear_topology_recovery_marker(self) -> None:
        try:
            await self._persistence_svc.write_topology_recovery(False)
        except OSError as error:
            self.topology_recovery_required = True
            get_module_logger(__name__).warning(
                f"Topology recovery marker could not be removed: {error}"
            )

    async def _prepare_topology_dhcp_base(
        self, is_flat: bool, snapshot: BaseDnsmasqSnapshot
    ) -> None:
        if not is_flat:
            await self._dhcp_svc.prepare_base_dnsmasq_for_vlan_mode(snapshot)
            return
        if (
            await self._dhcp_svc.update_base_dnsmasq_for_flat_mode(
                apply=False, snapshot=snapshot, zones=list(self.zones.values())
            )
            is not True
        ):
            raise NetworkError("Base DHCP profile preparation unconfirmed")

    async def _prepare_topology_vlan_links(self, created_links: list[str]) -> None:
        logger = get_module_logger(__name__)
        for zone in self.zones.values():
            if zone.bridge_name == self.base_interface:
                logger.warning(
                    f"Zone {zone.zone_id} has no dedicated bridge; "
                    f"leaving it on {self.base_interface}"
                )
                continue
            await self._create_zone_links(zone, created_links)

    @staticmethod
    async def _persist_topology_mode(mode: str) -> None:
        await asyncio.to_thread(_set_system_value, "NETWORK_MODE", mode)
        try:
            schedule_lbu_commit_debounced("system.conf write (NETWORK_MODE)")
        except Exception as error:
            get_module_logger(__name__).warning(
                f"Could not schedule topology mode overlay commit: {error}"
            )

    async def _commit_topology_switch(
        self, mode: str, target: NetworkTopology
    ) -> list[str]:
        logger = get_module_logger(__name__)
        previous_topology = self._topology
        previous_mode = previous_topology.value
        is_flat = target == NetworkTopology.FLAT_NETWORK
        recovery_required = self.topology_recovery_required

        snapshot = {zid: z.model_copy(deep=True) for zid, z in self.zones.items()}
        created_links: list[str] = []
        dhcp_touched = False
        base_snapshot = None
        step = "start"
        try:
            self._topology = target

            step = "adapt_zone_records"
            if not is_flat:
                await self._renumber_reserved_vlan_zones(
                    persist=False,
                    flat=previous_topology == NetworkTopology.FLAT_NETWORK,
                )
            await self._adapt_zones_to_topology(persist=False)

            step = "interfaces"
            if not is_flat:
                await self._prepare_topology_vlan_links(created_links)

            step = "firewall"
            for zone in self.zones.values():
                await self._firewall_svc.create_firewall_rules_for_zone(
                    zone, flat_mode=is_flat
                )
                await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                    zone, flat_mode=is_flat
                )

            step = "base_dnsmasq"
            base_snapshot = await self._dhcp_svc.snapshot_base_dnsmasq()
            await self._prepare_topology_dhcp_base(is_flat, base_snapshot)

            step = "dhcp"
            dhcp_touched = True
            await self._regenerate_all_zone_dhcp(is_flat)

            step = "persist"
            for zone in self.zones.values():
                await self._persistence_svc.sync_zone_to_file_and_redis(zone)

            step = "commit"
            persisted_mode = "vlan" if not is_flat else mode
            await self._persist_topology_mode(persisted_mode)
            logger.info(f"NETWORK_MODE set to '{persisted_mode}' in system.conf")

        except Exception as e:
            logger.error(
                f"Topology switch {previous_mode} -> {mode} failed at step "
                f"'{step}': {e}; rolling back"
            )
            self.topology_recovery_required = True
            restored, removed_links = await self._rollback_topology_switch(
                snapshot, previous_topology, created_links, dhcp_touched, base_snapshot
            )
            self.topology_recovery_required = recovery_required or not restored
            await security_logger.log_admin_action(
                action="topology_mode_apply_failed",
                admin_id="system",
                client_ip="127.0.0.1",
                target=mode,
                details={
                    "previous_mode": previous_mode,
                    "step": step,
                    "error": str(e),
                    "links_removed": removed_links,
                    "rollback_complete": restored,
                    "topology_recovery_required": self.topology_recovery_required,
                },
            )
            outcome = "Previous mode restored." if restored else "Rollback incomplete."
            if restored and recovery_required:
                outcome = "Previous topology still requires recovery."
            raise NetworkError(
                f"Topology switch to '{mode}' failed at step '{step}': {e}. {outcome}"
            ) from e

        if is_flat:
            try:
                await self._teardown_vlan_links(
                    [n for z in snapshot.values() for n in self._vlan_links_of(z)]
                )
            except Exception as error:
                logger.warning(f"Previous VLAN links not removed: {error}")
        await TopologyDetector.publish_applied_topology(target, f"admin_apply:{mode}")
        self._invalidate_firewall_zone_cache()
        self.topology_recovery_required = False
        return created_links

    async def _finish_topology_switch(
        self,
        mode: str,
        previous_topology: NetworkTopology,
        created_links: list[str],
    ) -> dict[str, Any]:
        logger = get_module_logger(__name__)
        await self._refresh_dns_firewall_scope()
        previous_mode = previous_topology.value
        is_flat = self._topology == NetworkTopology.FLAT_NETWORK
        try:
            await self._qos_svc.reapply_all(
                list(self.zones.values()),
                flat_mode=is_flat,
                base_interface=self.base_interface,
            )
        except Exception as error:
            logger.warning(f"Zone bandwidth limits not reapplied: {error}")

        await self._verify_zones()

        from ..services.topology_detector import TopologyMonitor

        if hasattr(self, "_topology_monitor") and self._topology_monitor:
            try:
                await self._topology_monitor.stop()
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
        try:
            self._topology_monitor = TopologyMonitor()
            await self._topology_monitor.start(self._topology)
        except Exception as e:
            logger.warning(f"Topology monitor restart failed: {e}")

        try:
            await db.delete("system:topology_upgrade_available")
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        switch_released: dict[str, Any] | None = None
        if is_flat and previous_topology == NetworkTopology.VLAN_MANAGED:
            switch_released = await self._release_switch_zone_ports()

        switch_synced = False
        if self._topology == NetworkTopology.VLAN_MANAGED:
            try:
                from ..switch.orchestrator import switch_orchestrator

                if not switch_orchestrator._initialized:
                    await switch_orchestrator.initialize()
                if switch_orchestrator.has_managed_switch:
                    results = await switch_orchestrator.sync_zones_to_switch()
                    switch_synced = any(results.values())
                    logger.info(f"Switch VLAN sync after mode change: {results}")
            except Exception as switch_error:
                logger.warning(
                    f"Switch VLAN sync failed after mode change: {switch_error}"
                )

        await security_logger.log_admin_action(
            action="topology_mode_applied",
            admin_id="system",
            client_ip="127.0.0.1",
            target=mode,
            details={
                "previous_mode": previous_mode,
                "new_mode": self._topology.value,
                "zones_adapted": len(self.zones),
                "links_created": created_links,
            },
        )
        logger.info(f"Topology mode applied: {previous_mode} -> {self._topology.value}")

        result: dict[str, Any] = {
            "previous_mode": previous_mode,
            "new_mode": self._topology.value,
            "zones_adapted": len(self.zones),
            "switch_synced": switch_synced,
        }
        if switch_released is not None:
            result["switch_ports_released"] = switch_released
        return result

    async def get_zone_info(self, zone_id: str) -> NetworkZone | None:
        self._ensure_initialized()
        if zone_id in self.zones:
            zone = self.zones[zone_id]
            zone.device_count = await self._device_svc.get_zone_device_count(zone_id)
            return zone
        return None

    async def get_zone_for_ip(self, ip: str) -> str | None:
        self._ensure_initialized()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.version == 6:
            from ..ipv6_policy import contains

            matches = [
                zone.zone_id
                for zone in self.zones.values()
                if contains(zone, str(addr))
            ]
            return matches[0] if len(matches) == 1 else None
        flat_mode = self._is_flat_mode()
        for zone in self.zones.values():
            if flat_mode and zone.flat_mode_ip_start and zone.flat_mode_ip_end:
                try:
                    lo = ipaddress.ip_address(zone.flat_mode_ip_start)
                    hi = ipaddress.ip_address(zone.flat_mode_ip_end)
                except ValueError:
                    continue
                if lo.version == addr.version and int(lo) <= int(addr) <= int(hi):
                    return zone.zone_id
                continue
            subnet = zone.subnet if addr.version == 4 else zone.subnet_v6
            if not subnet:
                continue
            try:
                if addr in ipaddress.ip_network(subnet):
                    return zone.zone_id
            except ValueError:
                continue
        return None

    def _is_flat_mode(self) -> bool:
        mode = _get_system_value("NETWORK_MODE", "auto")
        if mode == "flat":
            return True
        if mode == "vlan":
            return False
        from ..firewall import read_persisted_topology_verdict

        verdict = read_persisted_topology_verdict()
        if verdict in ("flat", "vlan"):
            return verdict == "flat"
        return os.path.exists("/sys/class/net/br-lan")

    async def list_zone_definitions(self) -> list[NetworkZone]:
        self._ensure_initialized()
        await self._refresh_if_read_only()
        return list(self.zones.values())

    @staticmethod
    async def list_primary_zone_definitions() -> list[NetworkZone]:
        prefix = DatabaseKeys.NETWORK_ZONE_PREFIX
        primary_keys = await db.smembers_confirmed(
            "index:network_zone", primary_only=True
        )
        if not primary_keys:
            cursor = 0
            visited: set[int] = set()
            while cursor not in visited:
                visited.add(cursor)
                cursor, page = await db.scan_primary(
                    cursor, match=f"{prefix}*", count=2000
                )
                primary_keys.update(page)
                if cursor == 0:
                    break
            else:
                raise ValueError("Zone configuration scan repeated a cursor")
        keys = sorted(
            {key.decode() if isinstance(key, bytes) else key for key in primary_keys}
        )
        zones = []
        for offset in range(0, len(keys), 100):
            batch = keys[offset : offset + 100]
            for key, row in zip(batch, await db.mget_primary(batch), strict=True):
                if row is None:
                    if not await db.absence_confirmed_primary(key):
                        raise ValueError("Zone configuration absence is unconfirmed")
                    continue
                zone = NetworkZone.model_validate(row)
                if key != DatabaseKeys.network_zone_key(zone.zone_id):
                    raise ValueError("Zone configuration does not match its stored ID")
                zones.append(zone)
        return zones

    async def list_zones(self) -> list[NetworkZone]:
        zones = await self.list_zone_definitions()
        if not zones:
            return zones

        counter_keys = [zone_count_key(zone.zone_id) for zone in zones]
        try:
            counter_values = await db.mget(counter_keys)
        except Exception:
            counter_values = [None] * len(counter_keys)

        for zone, raw in zip(zones, counter_values, strict=False):
            try:
                zone.device_count = max(0, int(raw)) if raw is not None else 0
            except (TypeError, ValueError):
                zone.device_count = 0

        return zones

    async def get_zone_statistics(
        self, *, primary_only: bool = False
    ) -> dict[str, Any]:
        try:
            if primary_only:
                zones = await self.list_primary_zone_definitions()
                counts = await self._primary_zone_counts(zones)
            else:
                zones = await self.list_zones()
                counts = {zone.zone_id: zone.device_count for zone in zones}

            stats = {
                "total_zones": len(zones),
                "active_zones": sum(1 for z in zones if z.status == ZoneStatus.ACTIVE),
                "total_devices": (
                    sum(count for count in counts.values() if count is not None)
                    if None not in counts.values()
                    else None
                ),
                "zones_by_type": {},
                "bandwidth_usage": {},
                "zone_details": {},
            }

            for zone in zones:
                zone_type = zone.zone_type.value
                stats["zones_by_type"][zone_type] = (
                    stats["zones_by_type"].get(zone_type, 0) + 1
                )

                stats["zone_details"][zone.zone_id] = {
                    "name": zone.zone_name,
                    "device_count": counts[zone.zone_id],
                    "status": zone.status.value,
                    "subnet": zone.subnet,
                    "internet_access": zone.internet_access,
                }

            return stats

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting zone statistics: {e}")
            return {}

    @staticmethod
    async def _primary_zone_counts(
        zones: list[NetworkZone],
    ) -> dict[str, int | None]:
        keys = [zone_count_key(zone.zone_id) for zone in zones]
        try:
            values = await db.mget_primary(keys) if keys else []
            if len(values) != len(keys):
                raise ValueError("Incomplete primary zone counters")
        except Exception:
            values = [None] * len(keys)
        counts: dict[str, int | None] = {}
        for zone, raw in zip(zones, values, strict=True):
            try:
                count = int(raw) if type(raw) in (str, int) else -1
            except ValueError:
                count = -1
            counts[zone.zone_id] = count if count >= 0 else None
        return counts

    async def _validate_zone_config(
        self,
        zone: NetworkZone,
        *,
        check_subnet_overlap: bool = True,
        check_trunk_vlans: bool = False,
        check_reserved_vlan: bool = True,
    ) -> None:
        if len(zone.zone_id) > self.MAX_ZONE_ID_LENGTH:
            raise ValidationError(
                f"Zone ID '{zone.zone_id}' is longer than "
                f"{self.MAX_ZONE_ID_LENGTH} characters"
            )

        is_flat = self._topology == NetworkTopology.FLAT_NETWORK
        if not is_flat:
            self._validate_zone_vlan_id(zone, check_reserved_vlan=check_reserved_vlan)
            if check_trunk_vlans:
                self._check_trunk_vlan_ids(zone)

        try:
            network = ipaddress.IPv4Network(zone.subnet)
        except ValueError as error:
            raise ValidationError(f"Invalid subnet: {error}") from error
        if network.num_addresses < 4:
            raise ValidationError("Subnet too small")

        self._validate_zone_dhcp_range(zone, network)
        if is_flat:
            self._validate_zone_flat_range(zone, network)

        self._check_ip_range_overlap(zone)
        if check_subnet_overlap:
            await self._check_subnet_overlap(zone)

    def _validate_zone_vlan_id(
        self, zone: NetworkZone, *, check_reserved_vlan: bool
    ) -> None:
        if check_reserved_vlan:
            try:
                refuse_reserved_vlan_id(zone.vlan_id)
            except ValueError as error:
                raise ValidationError(str(error)) from error
        for existing in self.zones.values():
            if existing.vlan_id == zone.vlan_id and existing.zone_id != zone.zone_id:
                raise ValidationError(f"VLAN ID {zone.vlan_id} already in use")

    @staticmethod
    def _validate_zone_dhcp_range(
        zone: NetworkZone, network: ipaddress.IPv4Network
    ) -> None:
        if not (zone.dhcp_enabled and zone.dhcp_range_start and zone.dhcp_range_end):
            return
        try:
            start = ipaddress.IPv4Address(zone.dhcp_range_start)
            end = ipaddress.IPv4Address(zone.dhcp_range_end)
        except ValueError as error:
            raise ValidationError(f"Invalid DHCP range: {error}") from error

        if start not in network or end not in network:
            raise ValidationError("DHCP range outside subnet")
        if start >= end:
            raise ValidationError("Invalid DHCP range")

    def _validate_zone_flat_range(
        self, zone: NetworkZone, network: ipaddress.IPv4Network
    ) -> None:
        if not zone.flat_mode_ip_start or not zone.flat_mode_ip_end:
            get_module_logger(__name__).warning(
                f"Zone {zone.zone_id}: flat_mode_ip_start/end not set in flat mode"
            )
            return

        try:
            start = ipaddress.IPv4Address(zone.flat_mode_ip_start)
            end = ipaddress.IPv4Address(zone.flat_mode_ip_end)
        except ValueError as error:
            raise ValidationError(f"Invalid flat mode IP range: {error}") from error
        if start not in network or end not in network:
            raise ValidationError(
                f"Flat mode IP range {zone.flat_mode_ip_start}-{zone.flat_mode_ip_end} "
                f"outside subnet {zone.subnet}"
            )
        if start >= end:
            raise ValidationError("Flat mode IP start must be less than end")
        self._check_flat_range_reserved(zone.zone_id, start, end, network)

    @staticmethod
    def _check_trunk_vlan_ids(zone: "NetworkZone") -> None:
        vid = zone.vlan_id
        if not isinstance(vid, int):
            return
        try:
            from ..ports.zones import TRUNK_KEY, parse_all

            trunks = parse_all(str(_get_system_value(TRUNK_KEY, "") or ""))
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(f"trunk VLAN ids not read: {exc}")
            return
        for mac, cfg in sorted(trunks.items()):
            for other_zone, other_vid in cfg.tagged.items():
                if other_vid == vid and other_zone != zone.zone_id:
                    raise ValidationError(
                        f"VLAN ID {vid} already in use on the trunk port {mac} "
                        f"(zone '{other_zone}')"
                    )

    async def _check_subnet_overlap(self, zone: "NetworkZone") -> None:
        if self._topology == NetworkTopology.FLAT_NETWORK:
            return
        try:
            new_net = ipaddress.IPv4Network(zone.subnet, strict=False)
        except ValueError:
            return
        others: list[tuple[str, str]] = [
            (f"zone '{z.zone_id}'", z.subnet)
            for z in self.zones.values()
            if z.zone_id != zone.zone_id and z.subnet
        ]
        for key, what in (
            ("ROUTER_SUBNET", "the LAN"),
            ("SETUP_AP_SUBNET", "the Setup AP"),
        ):
            value = str(_get_system_value(key, "") or "").strip()
            if value:
                others.append((what, value))
        self._reject_overlapping_networks(new_net, others)
        wan_networks = await asyncio.to_thread(_wan_ipv4_networks)
        self._reject_overlapping_networks(
            new_net, [("the WAN", network) for network in wan_networks]
        )

    @staticmethod
    def _reject_overlapping_networks(
        network: ipaddress.IPv4Network, candidates: list[tuple[str, str]]
    ) -> None:
        for name, raw in candidates:
            try:
                other = ipaddress.IPv4Network(raw, strict=False)
            except ValueError:
                continue
            if network.overlaps(other):
                raise ValidationError(f"Subnet {network} overlaps {name} ({other})")

    def _router_ip_address(self) -> ipaddress.IPv4Address | None:
        try:
            return ipaddress.IPv4Address(_get_system_value("ROUTER_IP", self.router_ip))
        except ValueError:
            return None

    @staticmethod
    def _stage1_pool_bounds() -> tuple[int, int] | None:
        try:
            net_cfg = get_config().network
            start = int(ipaddress.IPv4Address(net_cfg.SETUP_LAN_DHCP_START))
            end = int(ipaddress.IPv4Address(net_cfg.SETUP_LAN_DHCP_END))
        except (AttributeError, ValueError, TypeError):
            return None
        return (start, end) if start <= end else None

    @staticmethod
    def _stage1_pool_is_dedicated(pool: tuple[int, int]) -> bool:
        defaults = (
            ("FLAT_ADMIN_IP_START", "192.168.1.2", "FLAT_ADMIN_IP_END", "192.168.1.10"),
            (
                "FLAT_TRUSTED_IP_START",
                "192.168.1.11",
                "FLAT_TRUSTED_IP_END",
                "192.168.1.50",
            ),
            (
                "FLAT_GUEST_IP_START",
                "192.168.1.51",
                "FLAT_GUEST_IP_END",
                "192.168.1.100",
            ),
            ("FLAT_IOT_IP_START", "192.168.1.101", "FLAT_IOT_IP_END", "192.168.1.150"),
            (
                "FLAT_ISOLATION_IP_START",
                "192.168.1.151",
                "FLAT_ISOLATION_IP_END",
                "192.168.1.250",
            ),
        )
        for start_key, start_default, end_key, end_default in defaults:
            try:
                start = int(
                    ipaddress.IPv4Address(_get_system_value(start_key, start_default))
                )
                end = int(
                    ipaddress.IPv4Address(_get_system_value(end_key, end_default))
                )
            except (ValueError, TypeError):
                continue
            if start <= pool[1] and end >= pool[0]:
                return False
        return True

    def _check_flat_range_reserved(
        self,
        zone_id: str,
        start: ipaddress.IPv4Address,
        end: ipaddress.IPv4Address,
        network: ipaddress.IPv4Network,
    ) -> None:
        reserved: list[tuple[ipaddress.IPv4Address, str]] = [
            (network.network_address, "network address"),
            (network.broadcast_address, "broadcast address"),
        ]
        router_ip = self._router_ip_address()
        if router_ip is not None:
            reserved.append((router_ip, "router IP"))
        for address, what in reserved:
            if start <= address <= end:
                raise ValidationError(
                    f"Flat mode IP range {start}-{end} of zone '{zone_id}' "
                    f"includes the {what} {address}"
                )

        pool = self._stage1_pool_bounds()
        if pool and self._stage1_pool_is_dedicated(pool):
            if int(start) <= pool[1] and int(end) >= pool[0]:
                raise ValidationError(
                    f"Flat mode IP range {start}-{end} of zone '{zone_id}' "
                    f"overlaps the Stage-1 setup DHCP pool "
                    f"{ipaddress.IPv4Address(pool[0])}-"
                    f"{ipaddress.IPv4Address(pool[1])}"
                )

    def _check_ip_range_overlap(self, zone: "NetworkZone") -> None:
        if self._topology == NetworkTopology.FLAT_NETWORK:
            new_start_str = zone.flat_mode_ip_start
            new_end_str = zone.flat_mode_ip_end
        else:
            new_start_str = zone.dhcp_range_start
            new_end_str = zone.dhcp_range_end

        if not new_start_str or not new_end_str:
            return

        try:
            new_start = int(ipaddress.IPv4Address(new_start_str))
            new_end = int(ipaddress.IPv4Address(new_end_str))
        except (ValueError, TypeError):
            return

        for existing_zone in self.zones.values():
            if existing_zone.zone_id == zone.zone_id:
                continue

            if self._topology == NetworkTopology.FLAT_NETWORK:
                ex_start_str = existing_zone.flat_mode_ip_start
                ex_end_str = existing_zone.flat_mode_ip_end
            else:
                ex_start_str = existing_zone.dhcp_range_start
                ex_end_str = existing_zone.dhcp_range_end

            if not ex_start_str or not ex_end_str:
                continue

            try:
                ex_start = int(ipaddress.IPv4Address(ex_start_str))
                ex_end = int(ipaddress.IPv4Address(ex_end_str))
            except (ValueError, TypeError):
                continue

            if new_start <= ex_end and new_end >= ex_start:
                raise ValidationError(
                    f"IP range {new_start_str}-{new_end_str} overlaps with "
                    f"zone '{existing_zone.zone_id}' ({ex_start_str}-{ex_end_str})"
                )

    async def _validate_zone_deletion(self, zone_id: str, force: bool = False) -> None:
        self._get_zone_or_raise(zone_id)

        from ..ports.zones import ports_using_zone

        ports = ports_using_zone(zone_id)
        if ports:
            raise ValidationError(
                f"Zone '{zone_id}' is still assigned to network ports "
                f"({', '.join(ports)}). Give those ports another role on the "
                f"Ports page first."
            )

        switch_ports = await self._switch_ports_using_zone(zone_id)
        if switch_ports:
            raise ValidationError(
                f"Zone '{zone_id}' is still assigned to managed switch ports "
                f"({', '.join(switch_ports)}). Move those switch ports to "
                f"another zone on the Ports page first."
            )

        if zone_id in self.DEFAULT_ZONE_IDS and not force:
            raise ValidationError(
                f"Cannot delete default zone '{zone_id}'. "
                f"Default zones ({', '.join(self.DEFAULT_ZONE_IDS)}) are required for system operation. "
                f"Use force=true to override (not recommended)."
            )

        get_module_logger(__name__).info(
            f"Zone deletion validation passed for: {zone_id}"
        )

    @staticmethod
    async def _switch_ports_using_zone(zone_id: str) -> list[str]:
        try:
            from ..switch.assignments import switch_ports_using_zone
        except ImportError:
            return []
        try:
            return list(await switch_ports_using_zone(zone_id))
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Switch port assignments of zone {zone_id} not checked: {exc}"
            )
            return []

    async def _release_switch_zone_ports(self) -> dict[str, Any] | None:
        try:
            from ..switch.orchestrator import switch_orchestrator

            if not switch_orchestrator.has_managed_switch:
                return None
            result = await switch_orchestrator.release_zone_ports()
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Managed switch ports not returned to VLAN 1: {exc}"
            )
            return {"error": str(exc)}
        get_module_logger(__name__).info(
            f"Managed switch ports returned to VLAN 1: {result}"
        )
        return result if isinstance(result, dict) else {"result": result}

    def _refresh_vlan_base(self) -> str:
        try:
            from ...core.config import resolve_vlan_base_interface

            base = str(resolve_vlan_base_interface() or "").strip()
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(f"VLAN base not re-read: {exc}")
            base = ""
        if base and base != self.vlan_base_interface:
            get_module_logger(__name__).info(
                f"VLAN base port is now {base} (was {self.vlan_base_interface})"
            )
            self.vlan_base_interface = base
            svc = getattr(self, "_interface_svc", None)
            if svc is not None:
                svc.vlan_base_interface = base
        return self.vlan_base_interface

    def _renamed_base_subif(self, zone: NetworkZone) -> bool:
        base = self.vlan_base_interface
        vid = zone.vlan_id
        name = str(zone.interface_name or "")
        if not base or not isinstance(vid, int) or not name:
            return False
        expected = vlan_subif_name(base, vid)
        if name == expected or not name.endswith(f".{vid}"):
            return False
        if re.fullmatch(r"p[0-9a-f]{6}\.\d{1,4}", name):
            return False
        get_module_logger(__name__).info(
            f"Zone {zone.zone_id}: VLAN interface {name} -> {expected} "
            f"(base port {base})"
        )
        zone.interface_name = expected
        return True

    async def reconcile_vlan_base_names(self) -> list[str]:
        if self._topology == NetworkTopology.FLAT_NETWORK:
            return []
        self._refresh_vlan_base()
        changed: list[str] = []
        for zone_id, zone in self.zones.items():
            if self._renamed_base_subif(zone):
                await self._persistence_svc.sync_zone_to_file_and_redis(zone)
                changed.append(zone_id)
        return changed

    async def _adapt_zones_to_topology(self, persist: bool = True) -> None:
        if not self.zones:
            return

        router_subnet = (
            _get_system_value("ROUTER_SUBNET", "192.168.1.0/24")
            if self._topology == NetworkTopology.FLAT_NETWORK
            else None
        )
        if router_subnet is None:
            self._refresh_vlan_base()
        stale_links: list[str] = []
        for zone in self.zones.values():
            if router_subnet is not None:
                changed = self._adapt_zone_to_flat(zone, router_subnet, stale_links)
            else:
                try:
                    changed = self._adapt_zone_to_vlan(zone)
                except Exception as error:
                    if not persist:
                        raise
                    get_module_logger(__name__).warning(
                        f"Failed to adapt zone {zone.zone_id} to VLAN: {error}"
                    )
                    continue
            if changed and persist:
                await self._persistence_svc.sync_zone_to_file_and_redis(zone)

        if stale_links and persist:
            await self._teardown_vlan_links(stale_links)

    def _adapt_zone_to_flat(
        self, zone: NetworkZone, router_subnet: str, stale_links: list[str]
    ) -> bool:
        needs_range = not zone.flat_mode_ip_start or not zone.flat_mode_ip_end
        flat_range = self._configured_flat_range(zone.zone_id) if needs_range else None
        moved = zone.bridge_name != self.base_interface
        if moved:
            get_module_logger(__name__).info(
                f"Adapting zone {zone.zone_id}: bridge {zone.bridge_name} -> {self.base_interface}"
            )
            stale_links.extend(self._vlan_links_of(zone))
            zone.vlan_subnet = zone.subnet
            zone.vlan_bridge_name = zone.bridge_name
            zone.vlan_dhcp_range_start = zone.dhcp_range_start
            zone.vlan_dhcp_range_end = zone.dhcp_range_end
            zone.bridge_name = self.base_interface
            zone.interface_name = self.base_interface
            zone.subnet = router_subnet
            if zone.flat_mode_ip_start and zone.flat_mode_ip_end:
                zone.dhcp_range_start = zone.flat_mode_ip_start
                zone.dhcp_range_end = zone.flat_mode_ip_end

        if flat_range is not None:
            zone.flat_mode_ip_start, zone.flat_mode_ip_end = flat_range
        return moved or flat_range is not None

    @staticmethod
    def _configured_flat_range(zone_id: str) -> tuple[str, str] | None:
        prefix = f"FLAT_{zone_id.upper()}_IP"
        start = _get_system_value(f"{prefix}_START", None)
        end = _get_system_value(f"{prefix}_END", None)
        if start and end:
            return start, end
        defaults = {
            "admin": ("192.168.1.2", "192.168.1.10"),
            "trusted": ("192.168.1.11", "192.168.1.50"),
            "guest": ("192.168.1.51", "192.168.1.100"),
            "iot": ("192.168.1.101", "192.168.1.150"),
            "isolation": ("192.168.1.151", "192.168.1.250"),
        }
        return defaults.get(zone_id)

    def _adapt_zone_to_vlan(self, zone: NetworkZone) -> bool:
        zone_id = zone.zone_id
        is_default = zone_id in self.DEFAULT_ZONE_IDS
        if zone.bridge_name != self.base_interface or not (
            is_default or zone.vlan_subnet
        ):
            return self._renamed_base_subif(zone)

        bridge = zone.vlan_bridge_name or zone_bridge_name(zone_id)
        interface = vlan_subif_name(self.vlan_base_interface, zone.vlan_id)
        prefix = zone_id.upper()
        subnet = zone.vlan_subnet or (
            _get_system_value(f"{prefix}_SUBNET", zone.subnet)
            if is_default
            else zone.subnet
        )
        dhcp_start, dhcp_end = zone.vlan_dhcp_range_start, zone.vlan_dhcp_range_end
        if is_default and not (dhcp_start and dhcp_end):
            dhcp_start = _get_system_value(f"{prefix}_DHCP_START", None)
            dhcp_end = _get_system_value(f"{prefix}_DHCP_END", None)

        get_module_logger(__name__).info(
            f"Adapting zone {zone_id}: bridge {zone.bridge_name} -> {bridge}"
        )
        zone.bridge_name = bridge
        zone.interface_name = interface
        zone.subnet = subnet
        if dhcp_start and dhcp_end:
            zone.dhcp_range_start = dhcp_start
            zone.dhcp_range_end = dhcp_end
        return True

    async def _verify_zones(self) -> bool:
        try:
            is_flat = self._topology == NetworkTopology.FLAT_NETWORK

            flat_base_exists = (
                is_flat
                and await self._interface_svc.check_interface_exists(
                    self.base_interface
                )
            )
            for zone in self.zones.values():
                if zone.status == ZoneStatus.PENDING:
                    continue
                if is_flat:
                    if not flat_base_exists:
                        zone.status = ZoneStatus.ERROR
                        get_module_logger(__name__).warning(
                            f"Zone {zone.zone_name}: base interface "
                            f"{self.base_interface} missing"
                        )
                    elif not zone.flat_mode_ip_start or not zone.flat_mode_ip_end:
                        zone.status = ZoneStatus.ERROR
                        get_module_logger(__name__).warning(
                            f"Zone {zone.zone_name}: flat_mode_ip_start/end not configured"
                        )
                    else:
                        zone.status = ZoneStatus.ACTIVE
                else:
                    interface_exists = await self._interface_svc.check_interface_exists(
                        zone.interface_name
                    )
                    bridge_exists = await self._interface_svc.check_interface_exists(
                        zone.bridge_name
                    )

                    if interface_exists and bridge_exists:
                        zone.status = ZoneStatus.ACTIVE
                    else:
                        zone.status = ZoneStatus.ERROR
                        get_module_logger(__name__).warning(
                            f"Zone {zone.zone_name} has missing interfaces"
                        )

                zone.device_count = await self._device_svc.get_zone_device_count(
                    zone.zone_id
                )
                zone_key = f"network_zone:{zone.zone_id}"
                await db.set(zone_key, zone.model_dump())
                await db.sadd("index:network_zone", zone_key)

            return bool(self.zones) and all(
                zone.status == ZoneStatus.ACTIVE for zone in self.zones.values()
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Error verifying zones: {e}")
            return False

    async def _verify_gateway_ip(self, zone: "NetworkZone") -> None:
        from .utils import _execute_validated_command

        bridge = zone.bridge_name
        gateway = zone.default_gateway
        subnet = zone.subnet

        if not gateway or not bridge:
            return

        try:
            returncode, stdout, _ = await _execute_validated_command(
                ["ip", "addr", "show", bridge], ignore_errors=True
            )

            if returncode != 0:
                get_module_logger(__name__).warning(
                    f"Gateway verification: Bridge {bridge} not found for zone {zone.zone_id}"
                )
                return

            prefix_len = subnet.split("/")[1] if "/" in subnet else "24"

            if gateway not in stdout:
                get_module_logger(__name__).warning(
                    f"Gateway verification: {gateway} not bound to {bridge}, auto-assigning"
                )
                await _execute_validated_command(
                    ["ip", "addr", "add", f"{gateway}/{prefix_len}", "dev", bridge],
                    ignore_errors=True,
                )
                get_module_logger(__name__).info(
                    f"Gateway verification: Assigned {gateway}/{prefix_len} to {bridge}"
                )
            else:
                get_module_logger(__name__).debug(
                    f"Gateway verification: {gateway} confirmed on {bridge}"
                )

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Gateway IP verification failed for zone {zone.zone_id}: {e}"
            )

    async def _verify_gateway_ipv6(self, zone: "NetworkZone") -> None:
        from .utils import _execute_validated_command

        if get_config().network.IPV6_MODE == "routed-pd":
            return
        if not zone.ipv6_enabled or not zone.gateway_v6 or not zone.bridge_name:
            return

        bridge = zone.bridge_name
        gateway_v6 = zone.gateway_v6

        try:
            returncode, stdout, _ = await _execute_validated_command(
                ["ip", "-6", "addr", "show", "dev", bridge], ignore_errors=True
            )

            if returncode != 0:
                get_module_logger(__name__).warning(
                    f"IPv6 gateway verification: Bridge {bridge} not found "
                    f"for zone {zone.zone_id}"
                )
                return

            if gateway_v6 not in (stdout or ""):
                get_module_logger(__name__).warning(
                    f"IPv6 gateway verification: {gateway_v6} not bound to "
                    f"{bridge}, auto-assigning"
                )
                await _execute_validated_command(
                    ["ip", "-6", "addr", "add", f"{gateway_v6}/64", "dev", bridge],
                    ignore_errors=True,
                )
                get_module_logger(__name__).info(
                    f"IPv6 gateway verification: Assigned {gateway_v6}/64 to {bridge}"
                )
            else:
                get_module_logger(__name__).debug(
                    f"IPv6 gateway verification: {gateway_v6} confirmed on {bridge}"
                )

        except Exception as e:
            get_module_logger(__name__).warning(
                f"IPv6 gateway verification failed for zone {zone.zone_id}: {e}"
            )

    def _complete_inter_zone_matrix(self, zone: NetworkZone) -> list[str]:
        for other_id in self.zones:
            if other_id != zone.zone_id:
                zone.inter_zone_access.setdefault(other_id, False)
        added_to: list[str] = []
        for other_id, other in self.zones.items():
            if other_id == zone.zone_id:
                continue
            if zone.zone_id not in other.inter_zone_access:
                other.inter_zone_access[zone.zone_id] = False
                added_to.append(other_id)
        return added_to

    def _revert_inter_zone_references(self, zone_id: str, added_to: list[str]) -> None:
        for other_id in added_to:
            other = self.zones.get(other_id)
            if other is not None:
                other.inter_zone_access.pop(zone_id, None)

    async def _persist_inter_zone_references(
        self, added_to: list[str], is_flat: bool
    ) -> None:
        for other_id in added_to:
            other = self.zones.get(other_id)
            if other is None:
                continue
            try:
                await self._persistence_svc.sync_zone_to_file_and_redis(other)
                await self._firewall_svc.create_firewall_rules_for_zone(
                    other, flat_mode=is_flat
                )
                await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                    other, flat_mode=is_flat
                )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Zone {other_id}: could not persist/re-emit rules after "
                    f"gaining a matrix entry for a new zone: {e}"
                )

    async def _remove_inter_zone_references(self, zone_id: str) -> list[str]:
        try:
            affected_zones = []

            for other_zone_id, other_zone in self.zones.items():
                if other_zone_id == zone_id:
                    continue

                if zone_id in other_zone.inter_zone_access:
                    get_module_logger(__name__).info(
                        f"Removing {zone_id} reference from {other_zone_id}"
                    )

                    del other_zone.inter_zone_access[zone_id]
                    await self._persistence_svc.sync_zone_to_file_and_redis(other_zone)
                    is_flat = self._topology == NetworkTopology.FLAT_NETWORK
                    await self._firewall_svc.create_firewall_rules_for_zone(
                        other_zone, flat_mode=is_flat
                    )
                    await self._firewall_svc.create_ipv6_firewall_rules_for_zone(
                        other_zone, flat_mode=is_flat
                    )

                    affected_zones.append(other_zone_id)

            if affected_zones:
                get_module_logger(__name__).info(
                    f"Removed references from {len(affected_zones)} zones: {affected_zones}"
                )
            else:
                get_module_logger(__name__).info("No inter-zone references to remove")

            return affected_zones

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error removing inter-zone references: {e}"
            )
            raise NetworkError(f"Failed to clean inter-zone references: {e}")


try:
    zone_manager = ZoneManager()
except Exception as e:
    get_module_logger(__name__).warning(
        f"Failed to initialize zone manager global instance: {e}"
    )
    zone_manager = None
