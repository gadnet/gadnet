#!/usr/bin/env python3

import ipaddress
from collections.abc import Awaitable
from typing import TYPE_CHECKING

from ....core.database import db
from ....core.exceptions import NetworkError, ValidationError
from ....infrastructure.logging.logger_factory import get_module_logger
from ..utils import IP_COMMAND_PATH, _execute_validated_command

if TYPE_CHECKING:
    from ..models import (
        DeviceZoneAssignment,
        NetworkZone,
        ZoneBackup,
        ZoneDeletionBackup,
    )
    from .dhcp_service import DHCPService
    from .firewall_service import FirewallService
    from .interface_service import InterfaceService
    from .persistence_service import PersistenceService
    from .qos_service import QoSService

_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")


def parse_bridge_addresses(ip_addr_output: str) -> list[str]:
    addresses: list[str] = []
    for raw in ip_addr_output.split("\n"):
        tokens = raw.strip().split()
        if len(tokens) < 2 or tokens[0] not in ("inet", "inet6"):
            continue
        addr_with_prefix = tokens[1]
        if tokens[0] == "inet6":
            try:
                if ipaddress.IPv6Address(addr_with_prefix.split("/")[0]) in (
                    _LINK_LOCAL_V6
                ):
                    continue
            except ValueError:
                continue
        entry = addr_with_prefix
        if "brd" in tokens:
            brd_index = tokens.index("brd")
            if brd_index + 1 < len(tokens):
                entry = f"{addr_with_prefix} brd {tokens[brd_index + 1]}"
        addresses.append(entry)
    return addresses


def _address_key(entry: str) -> str:
    return entry.split(maxsplit=1)[0]


class BackupService:

    def __init__(
        self,
        zones_dict: dict[str, "NetworkZone"],
        persistence_svc: "PersistenceService",
        dhcp_svc: "DHCPService",
        firewall_svc: "FirewallService | None" = None,
        *,
        interface_svc: "InterfaceService | None" = None,
        qos_svc: "QoSService | None" = None,
    ):
        self._logger = get_module_logger(__name__)
        self._zones = zones_dict
        self._persistence_svc = persistence_svc
        self._dhcp_svc = dhcp_svc
        self._firewall_svc = firewall_svc
        self._interface_svc = interface_svc
        self._qos_svc = qos_svc
        self.ip_path = IP_COMMAND_PATH

    async def _current_bridge_addresses(self, bridge_name: str) -> list[str] | None:
        cmd = [self.ip_path, "addr", "show", "dev", bridge_name]
        returncode, stdout, _ = await _execute_validated_command(
            cmd, ignore_errors=True
        )
        if returncode != 0:
            return None
        return parse_bridge_addresses(stdout)

    async def backup_zone_state(
        self, zone_id: str, *, capture_bridge: bool = True, capture_dhcp: bool = True
    ) -> "ZoneBackup":
        from ..models import ZoneBackup

        zone = self._zones.get(zone_id)
        if zone is None:
            raise ValidationError(f"Zone {zone_id} not found")
        backup = ZoneBackup(zone_data=zone.model_dump())
        if capture_bridge:
            backup.bridge_ips = await self._current_bridge_addresses(zone.bridge_name)
        if capture_dhcp:
            backup.dhcp_config = await self._dhcp_svc.read_zone_dhcp_config(zone_id)
        return backup

    async def restore_bridge_addresses(
        self, bridge_name: str, backup_addresses: list[str]
    ) -> bool:
        current = await self._current_bridge_addresses(bridge_name)
        if current is None:
            self._logger.error(
                f"Cannot diff addresses on {bridge_name} - leaving them untouched"
            )
            return False

        wanted = {_address_key(entry): entry for entry in backup_addresses}
        present = {_address_key(entry) for entry in current}

        complete = True
        for key in present - wanted.keys():
            rc, _, _ = await _execute_validated_command(
                [self.ip_path, "addr", "del", key, "dev", bridge_name],
                ignore_errors=True,
            )
            if rc:
                complete = False
        for key, entry in wanted.items():
            if key in present:
                continue
            cmd = [self.ip_path, "addr", "add", *entry.split(), "dev", bridge_name]
            rc, _, _ = await _execute_validated_command(cmd, ignore_errors=True)
            if rc:
                complete = False
        return complete

    async def rollback_zone_state(
        self,
        zone_id: str,
        backup: "ZoneBackup",
        restore_bridge_ips: bool = False,
        *,
        restore_dhcp: bool = True,
    ) -> bool:
        from ..models import NetworkZone

        try:
            self._logger.warning(f"Rolling back zone {zone_id} to previous state")

            zone = self._zones.get(zone_id)
            if not zone:
                self._logger.error(f"Cannot rollback - zone {zone_id} not found")
                return False

            restored_zone = NetworkZone(**backup.zone_data)
            self._zones[zone_id] = restored_zone
            complete = True
            if restore_bridge_ips:
                complete = await self._restore_bridge_backup(restored_zone, backup)
            if restore_dhcp and not await self._restore_dhcp_backup(
                zone_id, backup.dhcp_config
            ):
                complete = False

            try:
                await self._persistence_svc.save_zone_config(restored_zone)
                self._logger.debug(f"Config file restored for zone {zone_id}")
            except Exception as file_error:
                complete = False
                self._logger.warning(
                    f"Failed to restore config file for {zone_id}: {file_error}"
                )

            zone_key = f"network_zone:{zone_id}"
            if await db.set(zone_key, backup.zone_data) is not True:
                complete = False
                self._logger.error(f"Zone database rollback unconfirmed for {zone_id}")
            await db.sadd("index:network_zone", zone_key)

            return complete

        except Exception as e:
            self._logger.error(f"Error during rollback of zone {zone_id}: {e}")
            return False

    async def _restore_bridge_backup(
        self, zone: "NetworkZone", backup: "ZoneBackup"
    ) -> bool:
        if backup.bridge_ips is None:
            self._logger.error(f"No bridge address backup for {zone.zone_id}")
            return False
        try:
            return await self.restore_bridge_addresses(
                zone.bridge_name, backup.bridge_ips
            )
        except Exception as error:
            self._logger.error(
                f"Failed to restore bridge addresses for {zone.zone_id}: {error}"
            )
            return False

    async def _restore_dhcp_backup(self, zone_id: str, config: str | None) -> bool:
        try:
            await self._dhcp_svc.restore_dhcp_config(zone_id, config)
        except Exception as error:
            self._logger.error(f"Failed to restore DHCP for {zone_id}: {error}")
            return False
        return True

    async def backup_zone_for_deletion(
        self,
        zone: "NetworkZone",
        devices: list["DeviceZoneAssignment"],
        affected_zones: dict[str, "NetworkZone"],
    ) -> "ZoneDeletionBackup":
        from ..models import ZoneDeletionBackup

        try:
            zone_data = zone.model_dump()

            device_data = [d.model_dump() for d in devices]

            from .firewall_service import FirewallService

            iptables_backup = await FirewallService.nft_snapshot_text()

            dhcp_config = await self._dhcp_svc.read_zone_dhcp_config(zone.zone_id)

            affected_data = {zid: z.model_dump() for zid, z in affected_zones.items()}

            backup = ZoneDeletionBackup(
                zone_data=zone_data,
                device_assignments=device_data,
                firewall_rules=iptables_backup,
                dhcp_config=dhcp_config,
                affected_zones=affected_data,
            )

            self._logger.info(f"Created deletion backup for zone {zone.zone_id}")
            return backup

        except Exception as e:
            self._logger.error(f"Failed to create deletion backup: {e}")
            raise NetworkError(f"Backup creation failed: {e}")

    async def _restore_device_assignments(
        self,
        zone_id: str,
        device_assignments: list[dict],
        target_zone_id: str | None,
    ) -> bool:
        from ..models import DeviceZoneAssignment
        from .device_service import zone_count_key, zone_devices_index_key

        restored = 0
        removed_from_target = 0
        complete = True
        for device_data in device_assignments:
            try:
                device = DeviceZoneAssignment(**device_data)
                is_cert = bool(device.certificate_serial) or (
                    device.assignment_type == "certificate"
                )

                if is_cert and device.certificate_serial:
                    original_key = f"zone_assignment:cert:{device.certificate_serial}"
                    migrated_key = original_key
                else:
                    original_key = f"zone_assignment:{device.assignment_id}"
                    mac_clean = (device.device_mac or "").replace(":", "").lower()
                    migrated_key = (
                        f"zone_assignment:{mac_clean}_{target_zone_id}"
                        if target_zone_id and mac_clean
                        else None
                    )

                migrated = await db.get(migrated_key) if migrated_key else None
                if not await db.set(original_key, device.model_dump()):
                    raise NetworkError("Original assignment write unconfirmed")
                await db.sadd("index:zone_assignment", original_key)
                await db.sadd(zone_devices_index_key(zone_id), original_key)
                restored += 1

                if (
                    migrated_key
                    and target_zone_id
                    and migrated
                    and migrated.get("zone_id") == target_zone_id
                ):
                    if migrated_key != original_key:
                        if not await db.delete(migrated_key):
                            raise NetworkError(
                                "Migrated assignment deletion unconfirmed"
                            )
                        await db.srem("index:zone_assignment", migrated_key)
                    await db.srem(zone_devices_index_key(target_zone_id), migrated_key)
                    removed_from_target += 1
                    if is_cert and device.certificate_serial:
                        certs_key = f"zone_certificates:{target_zone_id}"
                        certs = await db.get(certs_key) or []
                        if device.certificate_serial in certs:
                            certs.remove(device.certificate_serial)
                            if not await db.set(certs_key, certs):
                                complete = False

                if device.device_mac:
                    from ....core.database_keys import DatabaseKeys

                    info_key = DatabaseKeys.device_info_key(device.device_mac)
                    device_info = await db.get(info_key)
                    if isinstance(device_info, dict):
                        device_info["zone"] = zone_id
                        if not await db.set(info_key, device_info):
                            complete = False
            except Exception as dev_error:
                self._logger.error(f"Failed to restore device assignment: {dev_error}")
                complete = False

        try:
            if not await db.set(zone_count_key(zone_id), restored):
                complete = False
            if target_zone_id and removed_from_target:
                target_count = await db.incr(
                    zone_count_key(target_zone_id), amount=-removed_from_target
                )
                if target_count is None:
                    complete = False
        except Exception as counter_error:
            self._logger.debug(f"Zone counter restore skipped: {counter_error}")
            complete = False
        return complete

    async def rollback_zone_deletion(
        self,
        zone_id: str,
        backup: "ZoneDeletionBackup",
        target_zone_id: str | None = None,
        flat_mode: bool = False,
    ) -> bool:
        from ..models import NetworkZone

        try:
            zone = NetworkZone(**backup.zone_data)
        except Exception as error:
            self._logger.error(f"Cannot restore zone {zone_id}: {error}")
            return False

        zones, complete = self._restore_deleted_zone_models(zone, backup)
        if not flat_mode and not await self._restore_deleted_zone_links(zone):
            complete = False

        for restored in zones:
            if not await self._attempt_deletion_restore(
                restored.zone_id,
                "configuration",
                self._persistence_svc.sync_zone_to_file_and_redis(restored),
            ):
                complete = False

        if not await self._restore_deleted_zone_firewall(zones, flat_mode):
            complete = False
        if backup.dhcp_config is not None and not await self._restore_dhcp_backup(
            zone_id, backup.dhcp_config
        ):
            complete = False
        if self._qos_svc is not None and zone.bandwidth_limit_mbps:
            if not await self._attempt_deletion_restore(
                zone_id,
                "QoS",
                self._qos_svc.configure_qos(zone, flat_mode=flat_mode, strict=True),
            ):
                complete = False
        if not await self._attempt_deletion_restore(
            zone_id,
            "device assignments",
            self._restore_device_assignments(
                zone_id, backup.device_assignments, target_zone_id
            ),
        ):
            complete = False
        return complete

    def _restore_deleted_zone_models(
        self, zone: "NetworkZone", backup: "ZoneDeletionBackup"
    ) -> tuple[list["NetworkZone"], bool]:
        from ..models import NetworkZone

        zones = [zone]
        complete = True
        for zone_id, data in backup.affected_zones.items():
            try:
                zones.append(NetworkZone(**data))
            except Exception as error:
                self._logger.error(f"Cannot restore affected zone {zone_id}: {error}")
                complete = False
        self._zones.update((restored.zone_id, restored) for restored in zones)
        return zones, complete

    async def _restore_deleted_zone_links(self, zone: "NetworkZone") -> bool:
        interface = self._interface_svc
        if interface is None:
            self._logger.error(f"No interface service to restore zone {zone.zone_id}")
            return False
        if zone.bridge_name == interface.base_interface:
            return True
        try:
            if not await interface.check_interface_exists(zone.interface_name):
                await interface.create_vlan_interface(zone)
            await interface.create_bridge(zone, strict=True)
        except Exception as error:
            self._logger.error(
                f"Failed to restore links for zone {zone.zone_id}: {error}"
            )
            return False
        return True

    async def _restore_deleted_zone_firewall(
        self, zones: list["NetworkZone"], flat_mode: bool
    ) -> bool:
        firewall = self._firewall_svc
        if firewall is None:
            self._logger.error("No firewall service to restore deleted zone rules")
            return False
        complete = True
        for zone in zones:
            if not await self._attempt_deletion_restore(
                zone.zone_id,
                "firewall",
                firewall.create_firewall_rules_for_zone(zone, flat_mode=flat_mode),
            ):
                complete = False
            if not await self._attempt_deletion_restore(
                zone.zone_id,
                "IPv6 firewall",
                firewall.create_ipv6_firewall_rules_for_zone(zone, flat_mode=flat_mode),
            ):
                complete = False
        return complete

    async def _attempt_deletion_restore(
        self, zone_id: str, resource: str, operation: Awaitable[object]
    ) -> bool:
        try:
            if await operation is not False:
                return True
        except Exception as error:
            self._logger.error(
                f"Failed to restore {resource} for zone {zone_id}: {error}"
            )
            return False
        self._logger.error(f"Restore of {resource} was unconfirmed for zone {zone_id}")
        return False


__all__ = ["BackupService", "parse_bridge_addresses"]
