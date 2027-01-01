#!/usr/bin/env python3

import ipaddress
import re
from typing import TYPE_CHECKING

from ....core.config import get_config, vlan_subif_name
from ....core.exceptions import NetworkError, ValidationError
from ....infrastructure.logging.logger_factory import get_module_logger
from ....infrastructure.system.command_executor import CommandExecutor
from ..utils import IP_COMMAND_PATH, _execute_validated_command, _finish_zone_write

if TYPE_CHECKING:
    from ..models import NetworkZone


_IFNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{0,14}$")

PROBE_VLAN_ID = 4094
PROBE_BRIDGE_NAME = "br-zprobe"


class VLANProbeStateError(NetworkError):
    pass


def validate_interface_name(name: object, what: str = "interface") -> str:
    if not isinstance(name, str) or not _IFNAME_RE.fullmatch(name):
        raise ValidationError(
            f"Invalid {what} name {name!r}: expected ^[a-z][a-z0-9._-]{{0,14}}$"
        )
    return name


class InterfaceService:

    def __init__(self):
        self._logger = get_module_logger(__name__)
        self.base_interface = get_config().network.ROUTER_INTERFACE
        self.vlan_base_interface = get_config().network.VLAN_BASE_INTERFACE
        self.ip_path = IP_COMMAND_PATH

    async def check_interface_exists(self, interface_name: str) -> bool:
        try:
            cmd = ["ip", "link", "show", interface_name]
            result = await CommandExecutor.execute_validated_command(
                cmd=cmd, command_type="network", ignore_errors=True, timeout_seconds=10
            )
            return result.return_code == 0

        except Exception:
            return False

    async def ensure_base_interface(self) -> bool:
        self._logger.info(f"Checking if base interface {self.base_interface} exists...")

        if await self.check_interface_exists(self.base_interface):
            self._logger.info(
                f"Base interface {self.base_interface} exists (created by bridge-interfaces service)"
            )
            return True

        error_msg = (
            f"Base interface {self.base_interface} not found! "
            f"The bridge-interfaces service should have created it during system startup. "
            f"Check: rc-service bridge-interfaces status, /var/log/messages for errors, "
            f"ensure bridge-interfaces is enabled in default runlevel (rc-update show)"
        )
        self._logger.error(error_msg)
        raise NetworkError(error_msg)

    async def create_vlan_interface(self, zone: "NetworkZone") -> None:
        try:
            validate_interface_name(zone.interface_name, "VLAN interface")
            validate_interface_name(self.vlan_base_interface, "VLAN base interface")

            if not await self.check_interface_exists(self.vlan_base_interface):
                raise NetworkError(
                    f"VLAN base interface {self.vlan_base_interface} does not exist. "
                    f"Cannot create VLAN interface {zone.interface_name}. "
                    f"Check that the physical LAN interface exists (VLAN_BASE_INTERFACE in system.conf)."
                )

            cmd = [
                self.ip_path,
                "link",
                "add",
                "link",
                self.vlan_base_interface,
                "name",
                zone.interface_name,
                "type",
                "vlan",
                "id",
                str(zone.vlan_id),
            ]

            returncode, _, stderr = await _execute_validated_command(
                cmd, ignore_errors=True
            )

            if returncode != 0 and "File exists" not in stderr:
                raise NetworkError(f"Failed to create VLAN interface: {stderr}")

            cmd = [self.ip_path, "link", "set", "dev", zone.interface_name, "up"]
            returncode, _, stderr = await _execute_validated_command(
                cmd, ignore_errors=True
            )
            if returncode != 0:
                raise NetworkError(
                    f"Failed to bring up VLAN interface {zone.interface_name}: {stderr}"
                )

            self._logger.debug(f"Created VLAN interface: {zone.interface_name}")

        except Exception as e:
            self._logger.error(f"Error creating VLAN interface: {e}")
            raise

    async def create_bridge(self, zone: "NetworkZone", *, strict: bool = False) -> None:
        bridge = validate_interface_name(zone.bridge_name, "bridge")
        vlan = validate_interface_name(zone.interface_name, "VLAN interface")
        try:
            await self._ensure_bridge_link(bridge)
            await self._attach_bridge_vlan(bridge, vlan, strict=strict)
            await self._configure_bridge_gateway(zone, strict=strict)
            returncode, _, stderr = await _execute_validated_command(
                [self.ip_path, "link", "set", "dev", bridge, "up"], ignore_errors=True
            )
            if returncode != 0:
                raise NetworkError(f"Failed to bring up bridge {bridge}: {stderr}")
        except Exception as error:
            self._logger.error(f"Error configuring bridge {bridge}: {error}")
            raise

    async def _ensure_bridge_link(self, bridge: str) -> None:
        check_cmd = [self.ip_path, "link", "show", bridge]
        returncode, stdout, _ = await _execute_validated_command(
            check_cmd, ignore_errors=True
        )
        if returncode == 0 and bridge in stdout:
            return

        await CommandExecutor.execute_validated_command(
            cmd=["modprobe", "bridge"], command_type="system", ignore_errors=True
        )
        returncode, _, stderr = await _execute_validated_command(
            [self.ip_path, "link", "add", "name", bridge, "type", "bridge"],
            ignore_errors=True,
        )
        if returncode != 0 and "file exists" not in stderr.lower():
            raise NetworkError(f"Failed to create bridge {bridge}: {stderr}")
        if not await self.check_interface_exists(bridge):
            raise NetworkError(f"Bridge {bridge} does not exist after creation")

    async def _attach_bridge_vlan(
        self, bridge: str, vlan: str, *, strict: bool
    ) -> None:
        returncode, _, stderr = await _execute_validated_command(
            [self.ip_path, "link", "set", "dev", vlan, "master", bridge],
            ignore_errors=True,
        )
        if returncode == 0:
            return
        message = f"Could not add VLAN {vlan} to bridge {bridge}: {stderr}"
        if strict:
            raise NetworkError(message)
        if "already a member" not in stderr.lower():
            self._logger.warning(message)

    async def _configure_bridge_gateway(
        self, zone: "NetworkZone", *, strict: bool
    ) -> None:
        bridge = zone.bridge_name
        network = ipaddress.IPv4Network(zone.subnet)
        gateway = next(iter(network.hosts()))
        address = f"{gateway}/{network.prefixlen}"
        if not await self._bridge_address_present(bridge, address):
            returncode, _, stderr = await _execute_validated_command(
                [self.ip_path, "addr", "add", address, "dev", bridge],
                ignore_errors=True,
            )
            if returncode != 0:
                message = f"Could not add IP {address} to bridge {bridge}: {stderr}"
                if "file exists" in stderr.lower():
                    if strict and not await self._bridge_address_present(
                        bridge, address
                    ):
                        raise NetworkError(message)
                elif strict:
                    raise NetworkError(message)
                else:
                    self._logger.warning(message)
        zone.default_gateway = str(gateway)

    async def _bridge_address_present(self, bridge: str, address: str) -> bool | None:
        returncode, output, _ = await _execute_validated_command(
            [self.ip_path, "addr", "show", "dev", bridge], ignore_errors=True
        )
        if returncode != 0:
            return None
        for line in output.splitlines():
            tokens = line.split()
            if (
                len(tokens) >= 2
                and tokens[0] in {"inet", "inet6"}
                and tokens[1] == address
            ):
                return True
        return False

    async def configure_flat_zone(self, zone: "NetworkZone") -> None:
        zone.bridge_name = self.base_interface
        zone.interface_name = self.base_interface
        self._logger.info(
            f"Flat mode: zone {zone.zone_id} using {self.base_interface} "
            f"(IP range: {zone.flat_mode_ip_start}-{zone.flat_mode_ip_end})"
        )

    async def destroy_zone_bridge(self, zone: "NetworkZone", qos_service=None) -> None:
        try:
            bridge = validate_interface_name(zone.bridge_name, "bridge")
            vlan = validate_interface_name(zone.interface_name, "VLAN interface")
        except ValidationError as error:
            raise NetworkError(
                f"Invalid links for zone {zone.zone_id}: {error}"
            ) from error
        shared_links = {self.base_interface, self.vlan_base_interface}
        if bridge in shared_links or vlan in shared_links:
            raise NetworkError(f"Cannot destroy shared links for zone {zone.zone_id}")

        if zone.bandwidth_limit_mbps and qos_service:
            try:
                await qos_service.remove_tc_rules(bridge)
            except Exception as error:
                self._logger.warning(
                    f"Failed to remove tc rules from {bridge}: {error}"
                )

        for name in (bridge, vlan):
            await self._delete_kernel_link(name)
        self._logger.info(f"Destroyed bridge {bridge} and VLAN {vlan}")

    async def _delete_kernel_link(self, name: str) -> None:
        returncode, _, stderr = await _execute_validated_command(
            [self.ip_path, "link", "del", name], ignore_errors=True
        )
        if returncode != 0 and "cannot find device" not in stderr.lower():
            raise NetworkError(f"Could not delete interface {name}: {stderr}")

    async def delete_interface(self, name: str) -> bool:
        validate_interface_name(name)
        try:
            await _execute_validated_command(
                [self.ip_path, "link", "set", "dev", name, "down"],
                ignore_errors=True,
            )
            await self._delete_kernel_link(name)
        except Exception as error:
            self._logger.warning(f"Interface cleanup failed for {name}: {error}")
            return False
        return True

    async def probe_vlan_capability(self) -> None:
        base = validate_interface_name(self.vlan_base_interface, "VLAN base interface")
        vlan = vlan_subif_name(base, PROBE_VLAN_ID)
        if not await self.check_interface_exists(base):
            raise NetworkError(
                f"VLAN base interface {base} does not exist "
                f"(VLAN_BASE_INTERFACE in system.conf)"
            )

        await _finish_zone_write(self._probe_vlan_links(base, vlan))

    async def _probe_vlan_links(self, base: str, vlan: str) -> None:
        bridge = PROBE_BRIDGE_NAME
        created: list[str] = []
        try:
            await self._create_probe_link(
                vlan,
                ["link", base, "name", vlan, "type", "vlan", "id", str(PROBE_VLAN_ID)],
                f"Cannot create VLAN on {base}",
            )
            created.append(vlan)
            await self._create_probe_link(
                bridge, ["name", bridge, "type", "bridge"], "Cannot create bridge"
            )
            created.append(bridge)
            rc, _, stderr = await _execute_validated_command(
                [self.ip_path, "link", "set", "dev", vlan, "master", bridge],
                ignore_errors=True,
            )
            if rc:
                raise NetworkError(f"Cannot attach {vlan} to {bridge}: {stderr}")
        finally:
            await self._cleanup_probe_links(created)

    async def _create_probe_link(
        self, name: str, arguments: list[str], failure: str
    ) -> None:
        rc, _, stderr = await _execute_validated_command(
            [self.ip_path, "link", "add", *arguments], ignore_errors=True
        )
        if rc:
            if "file exists" in stderr.lower():
                raise VLANProbeStateError(
                    f"VLAN probe could not create {name}: {stderr}"
                )
            raise NetworkError(f"{failure}: {stderr}")

    async def _cleanup_probe_links(self, created: list[str]) -> None:
        failed = []
        for name in reversed(created):
            try:
                await self._delete_kernel_link(name)
            except Exception as error:
                failed.append(name)
                self._logger.error(f"VLAN probe cleanup failed for {name}: {error}")
        if failed:
            raise VLANProbeStateError(
                f"VLAN probe cleanup could not remove {', '.join(failed)}"
            )

    async def remove_bridge_ip(self, bridge_name: str, ip_with_prefix: str) -> None:
        cmd = [self.ip_path, "addr", "del", ip_with_prefix, "dev", bridge_name]
        returncode, _, stderr = await _execute_validated_command(
            cmd, ignore_errors=True
        )
        if (
            returncode
            and await self._bridge_address_present(bridge_name, ip_with_prefix)
            is not False
        ):
            raise NetworkError(
                f"Could not remove IP {ip_with_prefix} from {bridge_name}: {stderr}"
            )

    async def add_bridge_ip(self, bridge_name: str, ip_with_prefix: str) -> None:
        if await self._bridge_address_present(bridge_name, ip_with_prefix):
            return
        cmd = [self.ip_path, "addr", "add", ip_with_prefix, "dev", bridge_name]
        returncode, _, stderr = await _execute_validated_command(
            cmd, ignore_errors=True
        )
        if returncode == 0:
            return
        if "file exists" in stderr.lower() and await self._bridge_address_present(
            bridge_name, ip_with_prefix
        ):
            return
        raise NetworkError(
            f"Could not add IP {ip_with_prefix} to {bridge_name}: {stderr}"
        )


__all__ = ["InterfaceService", "VLANProbeStateError", "validate_interface_name"]
