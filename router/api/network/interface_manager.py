#!/usr/bin/env python3

import asyncio
import ipaddress
import json
import os
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from api.network import (
    netifaces_compat as netifaces,
)

from ..core.database import db
from ..core.exceptions import NetworkError, ValidationError
from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)


class InterfaceType(Enum):

    PHYSICAL = "physical"
    BRIDGE = "bridge"
    VLAN = "vlan"
    BOND = "bond"
    TUNNEL = "tunnel"
    VIRTUAL = "virtual"
    WIRELESS = "wireless"
    LOOPBACK = "loopback"


class InterfaceState(Enum):

    UP = "up"
    DOWN = "down"
    UNKNOWN = "unknown"
    DORMANT = "dormant"
    NOT_PRESENT = "notpresent"
    LOWER_LAYER_DOWN = "lowerlayerdown"


MIN_MTU = (
    1280
)
MAX_MTU = 9000


@dataclass
class InterfaceConfig:

    name: str
    type: InterfaceType
    state: InterfaceState = InterfaceState.DOWN
    mtu: int = 1500
    mac_address: str | None = None

    ipv4_address: str | None = None
    ipv4_netmask: str | None = None
    ipv4_gateway: str | None = None
    ipv6_address: str | None = None
    ipv6_prefix: int | None = None
    ipv6_gateway: str | None = None

    vlan_id: int | None = None
    vlan_parent: str | None = None

    bridge_members: list[str] = field(default_factory=list)
    stp_enabled: bool = False

    bond_mode: str | None = None
    bond_slaves: list[str] = field(default_factory=list)

    ssid: str | None = None
    channel: int | None = None

    description: str = ""
    zone: str | None = None
    enabled: bool = True
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self):
        if not (MIN_MTU <= self.mtu <= MAX_MTU):
            raise ValidationError(
                f"MTU must be between {MIN_MTU} and {MAX_MTU}, got {self.mtu}"
            )

    def to_dict(self) -> dict:
        data = asdict(self)
        data["type"] = self.type.value
        data["state"] = self.state.value
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "InterfaceConfig":
        data = data.copy()
        if "type" in data:
            data["type"] = InterfaceType(data["type"])
        if "state" in data:
            data["state"] = InterfaceState(data["state"])
        return cls(**data)


class InterfaceManager:

    def __init__(self):
        self.interfaces: dict[str, InterfaceConfig] = {}
        self._initialized = False
        self._monitor_task: asyncio.Task | None = None

        self.ip_cmd = self._detect_ip_command()

    async def initialize(self) -> None:
        try:
            get_module_logger(__name__).info("Initializing interface manager...")

            await self.discover_interfaces()

            await self.load_configurations()

            await self.apply_configurations()

            self._monitor_task = asyncio.create_task(self._monitor_interfaces())

            self._initialized = True
            get_module_logger(__name__).info(
                "Interface manager initialized successfully"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to initialize interface manager: {e}"
            )
            raise NetworkError(f"Interface manager initialization failed: {e}")

    async def discover_interfaces(self) -> dict[str, InterfaceConfig]:
        max_retries = 5
        retry_delay = 2
        min_expected_wired = 1

        for attempt in range(max_retries):
            try:
                discovered = {}
                wired_count = 0
                wireless_count = 0

                for iface_name in netifaces.interfaces():
                    try:
                        iface_config = await self._get_interface_info(iface_name)
                        if iface_config:
                            discovered[iface_name] = iface_config

                            self.interfaces[iface_name] = iface_config

                            if iface_config.type == InterfaceType.PHYSICAL:
                                if iface_name.startswith("eth"):
                                    wired_count += 1
                                elif iface_name.startswith("wl"):
                                    wireless_count += 1

                    except Exception as e:
                        get_module_logger(__name__).warning(
                            f"Could not get info for interface {iface_name}: {e}"
                        )

                get_module_logger(__name__).info(
                    f"Discovery attempt {attempt + 1}/{max_retries}: Found {len(discovered)} interfaces "
                    f"({wired_count} wired, {wireless_count} wireless)"
                )

                if wired_count >= min_expected_wired:
                    get_module_logger(__name__).info(
                        f"✅ Successfully discovered {len(discovered)} network interfaces"
                    )
                    if wired_count >= 2:
                        get_module_logger(__name__).info(
                            f"   Wired interfaces: {wired_count} (sufficient for routing)"
                        )
                    if wireless_count > 0:
                        get_module_logger(__name__).info(
                            f"   Wireless interfaces: {wireless_count}"
                        )
                    return discovered

                if attempt < max_retries - 1:
                    get_module_logger(__name__).warning(
                        f"⚠️ Only {wired_count} wired interface(s) found, expected at least {min_expected_wired}"
                    )
                    get_module_logger(__name__).warning(
                        f"   Drivers may still be loading, retrying in {retry_delay} seconds..."
                    )
                    await asyncio.sleep(retry_delay)
                else:
                    get_module_logger(__name__).warning(
                        f"⚠️ FINAL ATTEMPT: Only {wired_count} wired interface(s) detected!"
                    )
                    get_module_logger(__name__).warning(
                        "   Expected interfaces: eth0, eth1, wlan0, (optional: eth2)"
                    )
                    get_module_logger(__name__).warning("   Check: dmesg | grep -i eth")
                    get_module_logger(__name__).warning(
                        "   Check: lsmod | grep -i driver_name"
                    )
                    return discovered

            except Exception as e:
                get_module_logger(__name__).error(
                    f"Failed to discover interfaces (attempt {attempt + 1}): {e}"
                )
                if attempt < max_retries - 1:
                    await asyncio.sleep(retry_delay)
                else:
                    return {}

        return {}

    async def _get_interface_info(self, name: str) -> InterfaceConfig | None:
        try:
            addrs = netifaces.ifaddresses(name)

            iface_type = await self._detect_interface_type(name)

            state = await self._get_interface_state(name)

            config = InterfaceConfig(
                name=name,
                type=iface_type,
                state=state,
                created_at=datetime.now(UTC).isoformat(),
            )

            if netifaces.AF_LINK in addrs:
                link_info = addrs[netifaces.AF_LINK][0]
                config.mac_address = link_info.get("addr")

            if netifaces.AF_INET in addrs:
                ipv4_info = addrs[netifaces.AF_INET][0]
                config.ipv4_address = ipv4_info.get("addr")
                config.ipv4_netmask = ipv4_info.get("netmask")

                try:
                    default_gw = netifaces.default_gateway(netifaces.AF_INET)
                    if default_gw and len(default_gw) >= 2 and default_gw[1] == name:
                        config.ipv4_gateway = default_gw[0]
                except (KeyError, IndexError, TypeError, AttributeError) as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

            if netifaces.AF_INET6 in addrs:
                ipv6_info = addrs[netifaces.AF_INET6][0]
                ipv6_full = ipv6_info.get("addr", "").split("%")[0]
                if ipv6_full and not ipv6_full.startswith("fe80"):
                    config.ipv6_address = ipv6_full

            config.mtu = await self._get_interface_mtu(name)

            if config.type == InterfaceType.VLAN:
                config.vlan_id, config.vlan_parent = await self._get_vlan_info(name)

            if config.type == InterfaceType.BRIDGE:
                config.bridge_members = await self._get_bridge_members(name)

            return config

        except Exception as e:
            get_module_logger(__name__).debug(
                f"Could not get full info for {name}: {e}"
            )
            return None

    async def _detect_interface_type(self, name: str) -> InterfaceType:
        try:
            if name == "lo":
                return InterfaceType.LOOPBACK

            bridge_path = f"/sys/class/net/{name}/bridge"
            if os.path.exists(bridge_path):
                return InterfaceType.BRIDGE

            if "." in name or name.startswith("vlan"):
                return InterfaceType.VLAN

            bonding_path = f"/sys/class/net/{name}/bonding"
            if os.path.exists(bonding_path):
                return InterfaceType.BOND

            if name.startswith(("tun", "tap", "gre", "sit")):
                return InterfaceType.TUNNEL

            wireless_path = f"/sys/class/net/{name}/wireless"
            if os.path.exists(wireless_path):
                return InterfaceType.WIRELESS

            device_path = f"/sys/class/net/{name}/device"
            if not os.path.exists(device_path):
                return InterfaceType.VIRTUAL

            return InterfaceType.PHYSICAL

        except Exception:
            return InterfaceType.PHYSICAL

    async def _get_interface_state(self, name: str) -> InterfaceState:
        try:
            operstate_file = f"/sys/class/net/{name}/operstate"
            if os.path.exists(operstate_file):
                state_str = await asyncio.to_thread(self._read_sysfs, operstate_file)
                state_str = state_str.strip().lower()

                state_map = {
                    "up": InterfaceState.UP,
                    "down": InterfaceState.DOWN,
                    "unknown": InterfaceState.UNKNOWN,
                    "dormant": InterfaceState.DORMANT,
                    "notpresent": InterfaceState.NOT_PRESENT,
                    "lowerlayerdown": InterfaceState.LOWER_LAYER_DOWN,
                }
                return state_map.get(state_str, InterfaceState.UNKNOWN)

            return InterfaceState.UNKNOWN

        except Exception:
            return InterfaceState.UNKNOWN

    @staticmethod
    def _read_sysfs(path: str) -> str:
        with open(path) as f:
            return f.read()

    async def _get_interface_mtu(self, name: str) -> int:
        try:
            mtu_file = f"/sys/class/net/{name}/mtu"
            if os.path.exists(mtu_file):
                content = await asyncio.to_thread(self._read_sysfs, mtu_file)
                return int(content.strip())
            return 1500
        except Exception:
            return 1500

    async def _get_vlan_info(self, name: str) -> tuple[int | None, str | None]:
        try:
            vlan_config_file = "/proc/net/vlan/config"
            if os.path.exists(vlan_config_file):
                with open(vlan_config_file) as f:
                    for line in f:
                        parts = line.split()
                        if len(parts) >= 3 and parts[0] == name:
                            return int(parts[1]), parts[2]

            if "." in name:
                parent, vlan_id = name.rsplit(".", 1)
                try:
                    return int(vlan_id), parent
                except ValueError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

            return None, None

        except Exception:
            return None, None

    async def _get_bridge_members(self, name: str) -> list[str]:
        try:
            members = []
            brif_path = f"/sys/class/net/{name}/brif"

            if os.path.exists(brif_path):
                for member in os.listdir(brif_path):
                    members.append(member)

            return members

        except Exception:
            return []

    async def create_bridge(
        self,
        name: str,
        members: list[str] | None = None,
        stp: bool = False,
        zone: str | None = None,
        forward_delay: int = 15,
        hello_time: int = 2,
        max_age: int = 20,
    ) -> InterfaceConfig:
        try:
            get_module_logger(__name__).info(f"Creating bridge interface: {name}")

            cmd = [self.ip_cmd, "link", "add", "name", name, "type", "bridge"]
            await self._execute_command(cmd)

            stp_val = "1" if stp else "0"
            with open(f"/sys/class/net/{name}/bridge/stp_state", "w") as f:
                f.write(stp_val)

            if stp:
                for param, value in [
                    ("forward_delay", forward_delay * 100),
                    ("hello_time", hello_time * 100),
                    ("max_age", max_age * 100),
                ]:
                    try:
                        with open(f"/sys/class/net/{name}/bridge/{param}", "w") as f:
                            f.write(str(value))
                    except OSError as e:
                        get_module_logger(__name__).warning(
                            f"Could not set bridge {name} {param}: {e}"
                        )

            for mc_param in ("multicast_snooping", "multicast_querier"):
                try:
                    with open(f"/sys/class/net/{name}/bridge/{mc_param}", "w") as f:
                        f.write("1")
                except OSError as e:
                    get_module_logger(__name__).debug(
                        f"Could not set bridge {name} {mc_param}: {e}"
                    )

            if members:
                for member in members:
                    await self.add_to_bridge(member, name)

            await self.set_interface_state(name, "up")

            config = InterfaceConfig(
                name=name,
                type=InterfaceType.BRIDGE,
                state=InterfaceState.UP,
                bridge_members=members or [],
                stp_enabled=stp,
                zone=zone,
                created_at=datetime.now(UTC).isoformat(),
            )

            self.interfaces[name] = config
            await self._save_interface_config(config)

            get_module_logger(__name__).info(f"Bridge {name} created successfully")
            return config

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create bridge {name}: {e}")
            raise NetworkError(f"Could not create bridge: {e}")

    async def create_vlan(
        self,
        parent: str,
        vlan_id: int,
        name: str | None = None,
        zone: str | None = None,
    ) -> InterfaceConfig:
        try:
            if not 1 <= vlan_id <= 4094:
                raise ValidationError(f"Invalid VLAN ID: {vlan_id} (must be 1-4094)")

            if parent not in self.interfaces:
                raise ValidationError(f"Parent interface {parent} not found")

            if not name:
                from ..core.config import vlan_subif_name

                name = vlan_subif_name(parent, vlan_id)

            get_module_logger(__name__).info(
                f"Creating VLAN interface: {name} (VLAN {vlan_id} on {parent})"
            )

            await self._execute_command(["modprobe", "8021q"], check=False)

            cmd = [
                self.ip_cmd,
                "link",
                "add",
                "link",
                parent,
                "name",
                name,
                "type",
                "vlan",
                "id",
                str(vlan_id),
            ]
            await self._execute_command(cmd)

            await self.set_interface_state(name, "up")

            config = InterfaceConfig(
                name=name,
                type=InterfaceType.VLAN,
                state=InterfaceState.UP,
                vlan_id=vlan_id,
                vlan_parent=parent,
                zone=zone,
                created_at=datetime.now(UTC).isoformat(),
            )

            self.interfaces[name] = config
            await self._save_interface_config(config)

            get_module_logger(__name__).info(f"VLAN {name} created successfully")
            return config

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to create VLAN {name}: {e}")
            raise NetworkError(f"Could not create VLAN: {e}")

    async def set_ip_address(
        self,
        interface: str,
        ip_address: str,
        netmask: str | None = None,
        gateway: str | None = None,
    ) -> bool:
        try:
            if interface not in self.interfaces:
                raise ValidationError(f"Interface {interface} not found")

            if "/" in ip_address:
                iface = ipaddress.ip_interface(ip_address)
                addr = str(iface.ip)
                prefix = iface.network.prefixlen
            else:
                addr = ip_address
                if netmask:
                    prefix = ipaddress.ip_network(f"0.0.0.0/{netmask}").prefixlen
                else:
                    prefix = 24
                    get_module_logger(__name__).warning(
                        f"No netmask or CIDR provided for {interface}, defaulting to /24"
                    )

            get_module_logger(__name__).info(
                f"Setting IP {addr}/{prefix} on {interface}"
            )

            await self._execute_command(
                [self.ip_cmd, "-4", "addr", "flush", "dev", interface], check=False
            )

            cmd = [self.ip_cmd, "addr", "add", f"{addr}/{prefix}", "dev", interface]
            await self._execute_command(cmd)

            if gateway:
                await self._execute_command(
                    [self.ip_cmd, "route", "del", "default"], check=False
                )

                cmd = [
                    self.ip_cmd,
                    "route",
                    "add",
                    "default",
                    "via",
                    gateway,
                    "dev",
                    interface,
                ]
                await self._execute_command(cmd)

            config = self.interfaces[interface]
            config.ipv4_address = addr
            config.ipv4_netmask = str(ipaddress.ip_network(f"0.0.0.0/{prefix}").netmask)
            config.ipv4_gateway = gateway
            config.updated_at = datetime.now(UTC).isoformat()

            await self._save_interface_config(config)

            get_module_logger(__name__).info(
                f"IP configuration updated for {interface}"
            )
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to set IP on {interface}: {e}")
            return False

    async def set_interface_state(self, interface: str, state: str) -> bool:
        try:
            if interface not in self.interfaces:
                raise ValidationError(f"Interface {interface} not found")

            get_module_logger(__name__).info(
                f"Setting interface {interface} to {state}"
            )

            cmd = [self.ip_cmd, "link", "set", interface, state]
            await self._execute_command(cmd)

            config = self.interfaces[interface]
            config.state = InterfaceState.UP if state == "up" else InterfaceState.DOWN
            config.updated_at = datetime.now(UTC).isoformat()

            await self._save_interface_config(config)

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to set {interface} to {state}: {e}"
            )
            return False

    async def add_to_bridge(self, interface: str, bridge: str) -> bool:
        try:
            get_module_logger(__name__).info(f"Adding {interface} to bridge {bridge}")

            await self.set_interface_state(interface, "down")

            cmd = [self.ip_cmd, "link", "set", interface, "master", bridge]
            await self._execute_command(cmd)

            await self.set_interface_state(interface, "up")

            if bridge in self.interfaces:
                bridge_config = self.interfaces[bridge]
                if interface not in bridge_config.bridge_members:
                    bridge_config.bridge_members.append(interface)
                    await self._save_interface_config(bridge_config)

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to add {interface} to bridge {bridge}: {e}"
            )
            return False

    async def load_configurations(self) -> None:
        try:
            keys = await db.keys("interfaces:*", user_context=None)

            for key in keys:
                data = await db.get(key)
                if data:
                    config = InterfaceConfig.from_dict(json.loads(data))
                    self.interfaces[config.name] = config

            get_module_logger(__name__).info(
                f"Loaded {len(keys)} interface configurations"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to load configurations: {e}")

    async def apply_configurations(self) -> None:
        try:
            applied = 0

            for name, config in self.interfaces.items():
                if not config.enabled:
                    continue

                try:
                    if name not in netifaces.interfaces():
                        if config.type == InterfaceType.BRIDGE:
                            await self.create_bridge(
                                name,
                                config.bridge_members,
                                config.stp_enabled,
                                config.zone,
                            )
                        elif config.type == InterfaceType.VLAN:
                            if config.vlan_parent and config.vlan_id:
                                await self.create_vlan(
                                    config.vlan_parent,
                                    config.vlan_id,
                                    name,
                                    config.zone,
                                )
                        continue

                    if config.ipv4_address:
                        await self.set_ip_address(
                            name,
                            config.ipv4_address,
                            config.ipv4_netmask,
                            config.ipv4_gateway,
                        )

                    if config.state == InterfaceState.UP:
                        await self.set_interface_state(name, "up")

                    applied += 1

                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Failed to apply config for {name}: {e}"
                    )

            get_module_logger(__name__).info(
                f"Applied {applied} interface configurations"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to apply configurations: {e}")

    async def _save_interface_config(self, config: InterfaceConfig) -> None:
        try:
            await db.set(f"interfaces:{config.name}", json.dumps(config.to_dict()))
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to save config for {config.name}: {e}"
            )

    async def _monitor_interfaces(self) -> None:
        while True:
            try:
                await asyncio.sleep(30)

                current = set(netifaces.interfaces())
                known = set(self.interfaces.keys())

                new_ifaces = current - known
                for iface in new_ifaces:
                    get_module_logger(__name__).debug(
                        f"New interface detected: {iface}"
                    )
                    config = await self._get_interface_info(iface)
                    if config:
                        self.interfaces[iface] = config

                removed = known - current
                for iface in removed:
                    get_module_logger(__name__).debug(f"Interface removed: {iface}")
                    if iface in self.interfaces:
                        del self.interfaces[iface]

                for iface in current & known:
                    state = await self._get_interface_state(iface)
                    if self.interfaces[iface].state != state:
                        get_module_logger(__name__).debug(
                            f"Interface {iface} state changed to {state.value}"
                        )
                        self.interfaces[iface].state = state

            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(f"Error monitoring interfaces: {e}")

    async def get_statistics(self) -> dict[str, Any]:
        try:
            stats = {
                "total_interfaces": len(self.interfaces),
                "interfaces_up": 0,
                "interfaces_down": 0,
                "by_type": {},
                "by_zone": {},
                "traffic": {},
            }

            for name, config in self.interfaces.items():
                if config.state == InterfaceState.UP:
                    stats["interfaces_up"] += 1
                else:
                    stats["interfaces_down"] += 1

                type_str = config.type.value
                if type_str not in stats["by_type"]:
                    stats["by_type"][type_str] = 0
                stats["by_type"][type_str] += 1

                if config.zone:
                    if config.zone not in stats["by_zone"]:
                        stats["by_zone"][config.zone] = 0
                    stats["by_zone"][config.zone] += 1

                try:
                    rx_file = f"/sys/class/net/{name}/statistics/rx_bytes"
                    tx_file = f"/sys/class/net/{name}/statistics/tx_bytes"

                    if os.path.exists(rx_file) and os.path.exists(tx_file):
                        with open(rx_file) as f:
                            rx_bytes = int(f.read().strip())
                        with open(tx_file) as f:
                            tx_bytes = int(f.read().strip())

                        stats["traffic"][name] = {
                            "rx_bytes": rx_bytes,
                            "tx_bytes": tx_bytes,
                        }
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )

            return stats

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get statistics: {e}")
            return {}

    def _detect_ip_command(self) -> str:
        import shutil

        return shutil.which("ip") or "ip"

    async def _execute_command(
        self, cmd: list[str], check: bool = True
    ) -> subprocess.CompletedProcess:
        try:
            from api.infrastructure.system.command_executor import CommandExecutor

            result = await CommandExecutor.execute_validated_command(
                cmd=cmd,
                command_type="network",
                ignore_errors=not check,
                timeout_seconds=30,
            )

            if check and result.return_code != 0:
                raise subprocess.CalledProcessError(
                    result.return_code,
                    cmd,
                    output=result.stdout.encode(),
                    stderr=result.stderr.encode(),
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

    async def shutdown(self):
        get_module_logger(__name__).info("Shutting down interface manager...")

        if self._monitor_task is not None:
            try:
                self._monitor_task.cancel()
                try:
                    await self._monitor_task
                except asyncio.CancelledError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                get_module_logger(__name__).info("✅ Interface monitor task cancelled")
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Error cancelling monitor task: {e}"
                )

        self._initialized = False
        get_module_logger(__name__).info("✅ Interface manager shut down")


_interface_manager_instance = None


def get_interface_manager():
    global _interface_manager_instance
    if _interface_manager_instance is None:
        _interface_manager_instance = InterfaceManager()
        get_module_logger(__name__).info(
            "Interface manager instance created successfully"
        )
    return _interface_manager_instance
