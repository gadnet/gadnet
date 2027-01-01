#!/usr/bin/env python3

import hashlib
import ipaddress
import os
import re
from typing import TYPE_CHECKING

from ....core.config import _get_system_value
from ....core.exceptions import NetworkError
from ....infrastructure.logging.logger_factory import get_module_logger
from ...ipv6_policy import zone_sources
from ..utils import IP_COMMAND_PATH, _execute_validated_command, _finish_zone_write

if TYPE_CHECKING:
    from ..models import NetworkZone

_ROOT_CLASS = "1:fffe"
_DEFAULT_MINOR = "9999"
_IPV6_PRIO_OFFSET = 4096
_DEFAULT_CLASS_RATE_MBPS = 1
_HTB_QUANTUM = "60000"
_REDIRECT_PRIO = "100"
_REDIRECT_FILTER_PATTERN = (
    rf"filter protocol all(?: pref {_REDIRECT_PRIO})? matchall chain 0"
)
_REDIRECT_FILTER_HEADER = re.compile(_REDIRECT_FILTER_PATTERN)
_REDIRECT_FILTER_ENTRY = re.compile(rf"{_REDIRECT_FILTER_PATTERN} handle 0x[0-9a-f]+")
_QDISC_EXISTS_MARKERS = ("File exists", "Exclusivity flag on")
_MISSING_TC_OBJECT = (
    "Cannot find specified filter chain",
    "Filter with specified priority/protocol not found",
    "No such file or directory",
    "Cannot find device",
    "Cannot find specified qdisc",
    "Cannot delete qdisc with handle of zero",
)


def _qdisc_already_present(stderr: str) -> bool:
    return any(marker in stderr for marker in _QDISC_EXISTS_MARKERS)


_QOS_ROOT_RATE_DEFAULT_MBPS = 10000
_IFNAMSIZ = 15
_SYSFS_NET = "/sys/class/net"
_IFNAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_INGRESS_QDISC_RE = re.compile(r"^qdisc ingress ffff: dev (\S+)", re.MULTILINE)
_HTB_ROOT_RE = re.compile(
    r"^qdisc htb 1: root\b.*?\bdefault (?:0x)?([0-9a-fA-F]+)(?=\s|$)",
    re.MULTILINE,
)
_TC_RATE_RE = re.compile(r"\b(?:rate|ceil) (\d+(?:\.\d+)?)([KMGT]?)bit\b")


class QoSService:

    def __init__(self, base_interface: str | None = None) -> None:
        self._logger = get_module_logger(__name__)
        self.base_interface = base_interface

    @staticmethod
    def root_rate_mbps() -> int:
        value = _get_system_value(
            "QOS_ROOT_RATE_MBPS", _QOS_ROOT_RATE_DEFAULT_MBPS, int
        )
        try:
            rate = int(value)
        except (TypeError, ValueError):
            rate = _QOS_ROOT_RATE_DEFAULT_MBPS
        return rate if rate > 0 else _QOS_ROOT_RATE_DEFAULT_MBPS

    @staticmethod
    def ifb_device_name(bridge: str) -> str:
        suffix = bridge.removeprefix("br-")
        name = f"ifb-{suffix}"
        if len(name) <= _IFNAMSIZ:
            return name
        digest = hashlib.sha256(bridge.encode("utf-8")).hexdigest()[:8]
        return f"ifb-{digest}"

    @staticmethod
    def _zone_minor(zone: "NetworkZone") -> str:
        return str(zone.vlan_id)

    def _zone_class_id(self, zone: "NetworkZone") -> str:
        return f"1:{self._zone_minor(zone)}"

    @staticmethod
    def _zone_cidrs(zone: "NetworkZone") -> list[str]:
        if not (zone.flat_mode_ip_start and zone.flat_mode_ip_end):
            return []
        start = ipaddress.IPv4Address(zone.flat_mode_ip_start)
        end = ipaddress.IPv4Address(zone.flat_mode_ip_end)
        return [str(net) for net in ipaddress.summarize_address_range(start, end)]

    @staticmethod
    async def _tc(*args: str, ignore_errors: bool = True) -> tuple[int, str, str]:
        return await _execute_validated_command(
            ["tc", *args], ignore_errors=ignore_errors
        )

    @staticmethod
    async def _ip(*args: str) -> tuple[int, str, str]:
        return await _execute_validated_command(
            [IP_COMMAND_PATH, *args], ignore_errors=True
        )

    async def _htb_class(
        self,
        dev: str,
        parent: str,
        classid: str,
        mbps: int,
        ceil_mbps: int | None = None,
    ) -> None:
        ceil = ceil_mbps if ceil_mbps is not None else mbps
        rc, _, stderr = await self._tc(
            "class",
            "replace",
            "dev",
            dev,
            "parent",
            parent,
            "classid",
            classid,
            "htb",
            "rate",
            f"{mbps}mbit",
            "ceil",
            f"{ceil}mbit",
            "quantum",
            _HTB_QUANTUM,
        )
        if rc != 0:
            raise NetworkError(f"Failed to set HTB class {classid} on {dev}: {stderr}")
        rc, _, stderr = await self._tc(
            "qdisc", "replace", "dev", dev, "parent", classid, "fq_codel"
        )
        if rc != 0:
            self._logger.warning(
                f"fq_codel leaf under {classid} on {dev} not installed: {stderr}"
            )

    async def _htb_root(self, dev: str, default_minor: str) -> None:
        rc, stdout, stderr = await self._tc("qdisc", "show", "dev", dev, "root")
        if rc != 0 or stderr.strip():
            raise NetworkError(f"Cannot inspect root QoS qdisc on {dev}: {stderr}")
        current = _HTB_ROOT_RE.search(stdout)
        if current is None:
            if any(line.startswith("qdisc htb ") for line in stdout.splitlines()):
                raise NetworkError(f"Unrecognized root HTB qdisc on {dev}")
            await self._set_htb_root(dev, default_minor, rebuild=False)
        elif int(current.group(1), 16) != int(default_minor, 16):
            await _finish_zone_write(
                self._set_htb_root(dev, default_minor, rebuild=True)
            )

    async def _set_htb_root(
        self, dev: str, default_minor: str, *, rebuild: bool
    ) -> None:
        if rebuild:
            rc, _, stderr = await self._tc("qdisc", "del", "dev", dev, "root")
            if rc != 0:
                raise NetworkError(
                    f"Cannot remove old root HTB qdisc on {dev}: {stderr}"
                )
        rc, _, stderr = await self._tc(
            "qdisc",
            "add" if rebuild else "replace",
            "dev",
            dev,
            "root",
            "handle",
            "1:",
            "htb",
            "default",
            default_minor,
        )
        if rc != 0:
            raise NetworkError(f"Failed to set root HTB qdisc on {dev}: {stderr}")

    @staticmethod
    def _bridge_ports(bridge: str) -> list[str]:
        try:
            names = os.listdir(os.path.join(_SYSFS_NET, bridge, "brif"))
        except OSError:
            return []
        return sorted(n for n in names if _IFNAME_RE.fullmatch(n))

    async def _redirect_ingress(self, dev: str, ifb: str) -> bool:
        rc, _, stderr = await self._tc(
            "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"
        )
        previous = None
        if rc != 0:
            if not _qdisc_already_present(stderr):
                self._logger.warning(f"Cannot add ingress qdisc on {dev}: {stderr}")
                return False
            previous = await self._read_ingress_redirect(dev)
            if previous == ifb:
                return True
        if previous is not None:
            return await _finish_zone_write(
                self._replace_ingress_redirect(dev, ifb, previous)
            )
        return await self._replace_ingress_redirect(dev, ifb, None)

    async def _replace_ingress_redirect(
        self, dev: str, ifb: str, previous: str | None
    ) -> bool:
        rc, _, stderr = await self._tc(
            "filter", "del", "dev", dev, "parent", "ffff:", "prio", _REDIRECT_PRIO
        )
        if rc != 0 and not any(marker in stderr for marker in _MISSING_TC_OBJECT):
            raise NetworkError(f"Cannot clear the ingress redirect on {dev}: {stderr}")
        try:
            rc, _, stderr = await self._add_ingress_redirect(dev, ifb)
            if rc == 0:
                return True
            if previous is None:
                self._logger.warning(
                    f"Cannot redirect {dev} ingress to {ifb}: {stderr}"
                )
                return False
            raise NetworkError(f"Cannot redirect {dev} ingress to {ifb}: {stderr}")
        except Exception as error:
            if previous is None:
                raise
            try:
                rc, _, stderr = await self._add_ingress_redirect(dev, previous)
                if rc != 0:
                    raise NetworkError(stderr)
            except Exception as restore_error:
                raise NetworkError(
                    f"Cannot redirect {dev} ingress to {ifb}: {error}. "
                    f"Restoring {previous} also failed: {restore_error}"
                ) from error
            raise NetworkError(
                f"Cannot redirect {dev} ingress to {ifb}: {error}. Restored {previous}."
            ) from error

    async def _add_ingress_redirect(self, dev: str, ifb: str) -> tuple[int, str, str]:
        return await self._tc(
            "filter",
            "add",
            "dev",
            dev,
            "parent",
            "ffff:",
            "protocol",
            "all",
            "prio",
            _REDIRECT_PRIO,
            "matchall",
            "action",
            "mirred",
            "egress",
            "redirect",
            "dev",
            ifb,
        )

    async def _read_ingress_redirect(self, dev: str) -> str | None:
        rc, stdout, stderr = await self._tc(
            "filter", "show", "dev", dev, "parent", "ffff:", "prio", _REDIRECT_PRIO
        )
        if rc != 0 and any(marker in stderr for marker in _MISSING_TC_OBJECT):
            return None
        if rc != 0 or stderr.strip():
            raise NetworkError(f"Cannot inspect ingress filters on {dev}: {stderr}")
        if not stdout.strip():
            return None

        lines = [" ".join(line.split()) for line in stdout.splitlines()]
        filters = [line for line in lines if line.startswith("filter ")]
        if filters and _REDIRECT_FILTER_HEADER.fullmatch(filters[0]):
            filters = filters[1:]
        actions = [line for line in lines if line.startswith("action ")]
        if (
            len(filters) == 1
            and _REDIRECT_FILTER_ENTRY.fullmatch(filters[0])
            and not {"skip_sw", "skip_hw"}.intersection(stdout.split())
            and len(actions) == 1
        ):
            match = re.fullmatch(
                rf"action order 1: mirred \(Egress Redirect to device ({_IFNAME_RE.pattern})\) stolen",
                actions[0],
            )
            if match:
                return match.group(1)
        raise NetworkError(f"Unrecognized ingress filter configuration on {dev}")

    async def _devices_redirecting_to(self, ifb: str) -> list[str]:
        rc, stdout, stderr = await self._tc("qdisc", "show")
        if rc != 0:
            raise NetworkError(f"Cannot inspect ingress qdiscs: {stderr}")
        found: list[str] = []
        for match in _INGRESS_QDISC_RE.finditer(stdout):
            dev = match.group(1)
            if not _IFNAME_RE.fullmatch(dev):
                raise NetworkError(f"Cannot inspect ingress filters for {dev!r}")
            rc, out, stderr = await self._tc(
                "filter", "show", "dev", dev, "parent", "ffff:"
            )
            if rc != 0 and not any(marker in stderr for marker in _MISSING_TC_OBJECT):
                raise NetworkError(f"Cannot inspect ingress filters on {dev}: {stderr}")
            if rc == 0 and f"to device {ifb})" in out:
                found.append(dev)
        return found

    async def _ensure_ifb(self, bridge: str) -> tuple[str, list[str]] | None:
        rc, _, stderr = await self._tc("qdisc", "del", "dev", bridge, "ingress")
        if rc != 0 and not any(marker in stderr for marker in _MISSING_TC_OBJECT):
            raise NetworkError(f"Cannot clear ingress QoS on {bridge}: {stderr}")

        ports = self._bridge_ports(bridge)
        if not ports:
            self._logger.warning(
                f"{bridge} has no member ports - upload will NOT be shaped"
            )
            return None

        ifb = self.ifb_device_name(bridge)
        rc, _, stderr = await self._ip("link", "add", ifb, "type", "ifb")
        if rc != 0 and "File exists" not in stderr:
            self._logger.warning(
                f"Cannot create {ifb} (ifb module missing?): {stderr} - "
                f"upload on {bridge} will NOT be shaped"
            )
            return None
        rc, _, stderr = await self._ip("link", "set", "dev", ifb, "up")
        if rc != 0:
            self._logger.warning(f"Cannot bring {ifb} up: {stderr}")
            return None
        return ifb, ports

    async def _attach_ifb_ports(self, bridge: str, ifb: str, ports: list[str]) -> None:
        missed = [port for port in ports if not await self._redirect_ingress(port, ifb)]
        if missed:
            self._logger.warning(
                f"Upload from {', '.join(missed)} on {bridge} will NOT be shaped"
            )

    async def configure_qos(
        self, zone: "NetworkZone", flat_mode: bool = False, *, strict: bool = False
    ) -> None:
        try:
            if not zone.bandwidth_limit_mbps:
                return

            bridge = zone.bridge_name
            rate_mbps = zone.bandwidth_limit_mbps
            self._logger.info(
                f"Configuring QoS bandwidth limit: {rate_mbps} Mbps on {bridge} "
                f"for zone {zone.zone_name}"
            )

            if flat_mode:
                await self._configure_flat_qos(zone, bridge, rate_mbps, strict=strict)
            else:
                await self._configure_vlan_qos(zone, bridge, rate_mbps)

            self._logger.info(
                f"QoS configured for zone {zone.zone_name} ({rate_mbps} Mbps)"
            )
        except Exception as e:
            if strict:
                raise
            self._logger.error(f"Error configuring QoS for zone {zone.zone_name}: {e}")
            self._logger.warning(
                f"Zone {zone.zone_name} is running without QoS bandwidth limits"
            )

    async def _configure_vlan_qos(
        self, zone: "NetworkZone", bridge: str, rate_mbps: int
    ) -> None:
        if self.base_interface and bridge == self.base_interface:
            self._logger.warning(
                f"Zone {zone.zone_id} has no dedicated bridge in VLAN mode "
                f"({bridge}); bandwidth limit not applied"
            )
            return
        minor = self._zone_minor(zone)
        class_id = f"1:{minor}"
        upload_rate = getattr(zone, "upload_bandwidth_limit_mbps", None) or rate_mbps

        await self._htb_root(bridge, minor)
        await self._htb_class(bridge, "1:", class_id, rate_mbps)

        upload = await self._ensure_ifb(bridge)
        if upload is not None:
            ifb, ports = upload
            await self._htb_root(ifb, minor)
            await self._htb_class(ifb, "1:", class_id, upload_rate)
            await self._attach_ifb_ports(bridge, ifb, ports)
            await self.verify_tc_config(ifb, upload_rate)

        await self.verify_tc_config(bridge, rate_mbps)

    async def _ensure_flat_tree(self, dev: str) -> None:
        root_rate = self.root_rate_mbps()
        await self._htb_root(dev, _DEFAULT_MINOR)
        rc, _, stderr = await self._tc(
            "class",
            "replace",
            "dev",
            dev,
            "parent",
            "1:",
            "classid",
            _ROOT_CLASS,
            "htb",
            "rate",
            f"{root_rate}mbit",
            "ceil",
            f"{root_rate}mbit",
            "quantum",
            _HTB_QUANTUM,
        )
        if rc != 0:
            raise NetworkError(f"Failed to set HTB root class on {dev}: {stderr}")
        await self._htb_class(
            dev,
            _ROOT_CLASS,
            f"1:{_DEFAULT_MINOR}",
            _DEFAULT_CLASS_RATE_MBPS,
            ceil_mbps=root_rate,
        )

    async def _set_zone_filters(
        self,
        dev: str,
        zone: "NetworkZone",
        direction: str,
        cidrs: list[str],
        *,
        ipv6: bool = False,
        strict: bool = False,
    ) -> None:
        prio = str(zone.vlan_id + _IPV6_PRIO_OFFSET) if ipv6 else self._zone_minor(zone)
        protocol, selector = ("ipv6", "ip6") if ipv6 else ("ip", "ip")
        class_id = self._zone_class_id(zone)
        rc, _, stderr = await self._tc(
            "filter",
            "del",
            "dev",
            dev,
            "parent",
            "1:",
            "protocol",
            protocol,
            "prio",
            prio,
        )
        if (
            (ipv6 or strict)
            and rc != 0
            and not any(text in stderr for text in _MISSING_TC_OBJECT)
        ):
            family = "IPv6" if ipv6 else "IPv4"
            raise NetworkError(f"Cannot clear {family} QoS filters on {dev}: {stderr}")
        for cidr in cidrs:
            rc, _, stderr = await self._tc(
                "filter",
                "add",
                "dev",
                dev,
                "parent",
                "1:",
                "protocol",
                protocol,
                "prio",
                prio,
                "u32",
                "match",
                selector,
                direction,
                cidr,
                "flowid",
                class_id,
            )
            if rc != 0:
                if ipv6 or strict:
                    family = "IPv6" if ipv6 else "IPv4"
                    raise NetworkError(
                        f"{family} QoS filter {direction} {cidr} on {dev} failed: {stderr}"
                    )
                self._logger.warning(
                    f"tc filter {direction} {cidr} -> {class_id} on {dev} failed: "
                    f"{stderr}"
                )

    async def _configure_flat_qos(
        self, zone: "NetworkZone", bridge: str, rate_mbps: int, *, strict: bool = False
    ) -> None:
        cidrs = self._zone_cidrs(zone)
        cidrs_v6 = zone_sources(zone) if zone.ipv6_enabled else []
        if not cidrs and not cidrs_v6:
            if strict:
                raise NetworkError(f"No addresses for flat QoS in zone {zone.zone_id}")
            self._logger.warning(
                f"Zone {zone.zone_id} has no flat-mode IP range; its bandwidth "
                f"limit cannot be classified and is not applied"
            )
            return
        class_id = self._zone_class_id(zone)

        upload_rate = getattr(zone, "upload_bandwidth_limit_mbps", None) or rate_mbps

        await self._ensure_flat_tree(bridge)
        await self._htb_class(bridge, _ROOT_CLASS, class_id, rate_mbps)
        await self._set_zone_filters(bridge, zone, "dst", cidrs, strict=strict)
        await self._set_zone_filters(bridge, zone, "dst", cidrs_v6, ipv6=True)

        upload = await self._ensure_ifb(bridge)
        if upload is not None:
            ifb, ports = upload
            await self._ensure_flat_tree(ifb)
            await self._htb_class(ifb, _ROOT_CLASS, class_id, upload_rate)
            await self._set_zone_filters(ifb, zone, "src", cidrs, strict=True)
            await self._set_zone_filters(ifb, zone, "src", cidrs_v6, ipv6=True)
            await self._attach_ifb_ports(bridge, ifb, ports)
            await self.verify_tc_config(ifb, upload_rate)

        await self.verify_tc_config(bridge, rate_mbps)

    async def reapply_all(
        self,
        zones: "list[NetworkZone]",
        flat_mode: bool,
        base_interface: str,
    ) -> int:
        return await _finish_zone_write(
            self._rebuild_zone_limits(zones, flat_mode, base_interface)
        )

    async def _rebuild_zone_limits(
        self,
        zones: "list[NetworkZone]",
        flat_mode: bool,
        base_interface: str,
    ) -> int:
        self.base_interface = base_interface
        await self.remove_tc_rules(base_interface, strict=True)
        configured = 0
        failures = []
        for zone in zones:
            if not zone.bandwidth_limit_mbps:
                continue
            if not flat_mode and zone.bridge_name == base_interface:
                continue
            try:
                await self.configure_qos(zone, flat_mode=flat_mode, strict=True)
            except Exception as error:
                failures.append(f"{zone.zone_id}: {error}")
                continue
            configured += 1
        if failures:
            raise NetworkError(
                f"QoS rebuild configured {configured} zones and failed for "
                + ", ".join(failures)
            )
        return configured

    async def remove_tc_rules(self, bridge_name: str, *, strict: bool = False) -> None:
        ifb = self.ifb_device_name(bridge_name)
        try:
            self._logger.info(f"Removing tc rules from {bridge_name} and {ifb}")
            redirecting = await self._devices_redirecting_to(ifb)
            ingress_devs = sorted(
                {bridge_name, *self._bridge_ports(bridge_name), *redirecting}
            )
            failures = []
            for args in (
                ("qdisc", "del", "dev", bridge_name, "root"),
                *(("qdisc", "del", "dev", dev, "ingress") for dev in ingress_devs),
            ):
                rc, _, stderr = await self._tc(*args)
                if rc != 0 and not any(
                    marker in stderr for marker in _MISSING_TC_OBJECT
                ):
                    failures.append(f"{args[-1]} on {args[3]}: {stderr}")

            if failures:
                raise NetworkError(f"Cannot remove QoS qdiscs: {', '.join(failures)}")
            rc, _, stderr = await self._ip("link", "del", ifb)
            if rc != 0 and not any(marker in stderr for marker in _MISSING_TC_OBJECT):
                raise NetworkError(f"Failed to delete {ifb}: {stderr}")
        except Exception as e:
            if strict:
                raise
            self._logger.warning(f"Error removing tc rules from {bridge_name}: {e}")

    async def remove_zone_class(
        self, zone: "NetworkZone", *, strict: bool = False
    ) -> None:
        bridge = zone.bridge_name
        priorities = (
            ("ip", self._zone_minor(zone)),
            ("ipv6", str(zone.vlan_id + _IPV6_PRIO_OFFSET)),
        )
        class_id = self._zone_class_id(zone)
        failures = []
        for dev in (bridge, self.ifb_device_name(bridge)):
            try:
                commands = [
                    (
                        "filter",
                        "del",
                        "dev",
                        dev,
                        "parent",
                        "1:",
                        "protocol",
                        protocol,
                        "prio",
                        priority,
                    )
                    for protocol, priority in priorities
                ]
                commands.append(("class", "del", "dev", dev, "classid", class_id))
                for args in commands:
                    rc, _, stderr = await self._tc(*args)
                    if rc != 0 and not any(
                        marker in stderr for marker in _MISSING_TC_OBJECT
                    ):
                        failures.append(f"{args[0]} on {dev}: {stderr}")
            except Exception as error:
                failures.append(f"{dev}: {error}")

        if failures:
            message = f"Could not remove QoS for {zone.zone_id}: " + ", ".join(failures)
            if strict:
                raise NetworkError(message)
            self._logger.warning(message)

        try:
            rc, stdout, _ = await self._tc(
                "filter", "show", "dev", bridge, "parent", "1:"
            )
            if rc == 0 and "flowid" not in stdout:
                self._logger.info(
                    f"No limited zone left on {bridge}; removing the shaper"
                )
                await self.remove_tc_rules(bridge, strict=strict)
        except Exception as e:
            if strict:
                raise
            self._logger.debug(f"Shaper teardown check on {bridge} skipped: {e}")

    @staticmethod
    def _rate_in_tc_output(stdout: str, expected_mbps: int) -> bool:
        scale = {"": 1e-6, "K": 1e-3, "M": 1.0, "G": 1e3, "T": 1e6}
        for value, unit in _TC_RATE_RE.findall(stdout):
            mbps = float(value) * scale[unit]
            if abs(mbps - expected_mbps) <= max(expected_mbps * 0.005, 1e-3):
                return True
        return False

    async def verify_tc_config(self, bridge_name: str, expected_rate_mbps: int) -> None:
        try:
            rc, stdout, _ = await self._tc("qdisc", "show", "dev", bridge_name)
            if rc != 0 or "htb" not in stdout:
                self._logger.warning(f"HTB qdisc not found on {bridge_name}")
                return
            rc, stdout, _ = await self._tc("class", "show", "dev", bridge_name)
            if rc != 0:
                self._logger.warning(f"Cannot list tc classes on {bridge_name}")
                return
            if not self._rate_in_tc_output(stdout, expected_rate_mbps):
                self._logger.warning(
                    f"Expected rate {expected_rate_mbps}Mbit not found in tc "
                    f"output for {bridge_name}"
                )
        except Exception as e:
            self._logger.warning(f"tc verification failed for {bridge_name}: {e}")

    async def update_bandwidth_limit(
        self, zone: "NetworkZone", old_limit: int | None, flat_mode: bool = False
    ) -> None:
        bridge = zone.bridge_name
        new_limit = zone.bandwidth_limit_mbps

        try:
            if new_limit is None and old_limit is not None:
                self._logger.info(
                    f"Removing bandwidth limit from zone {zone.zone_name}"
                )
                if flat_mode:
                    await self.remove_zone_class(zone, strict=True)
                else:
                    await self.remove_tc_rules(bridge, strict=True)
                return

            if new_limit is not None and new_limit != old_limit:
                self._logger.info(
                    f"Setting bandwidth limit for zone {zone.zone_name}: "
                    f"{old_limit} -> {new_limit} Mbps"
                )
                if flat_mode:
                    await self._configure_flat_qos(zone, bridge, new_limit)
                else:
                    await self._configure_vlan_qos(zone, bridge, new_limit)
                return

            self._logger.debug(f"Bandwidth limit unchanged for zone {zone.zone_name}")
        except Exception as e:
            self._logger.error(
                f"Failed to update bandwidth limit for zone {zone.zone_name}: {e}"
            )
            raise NetworkError(f"Bandwidth limit update failed: {e}") from e


__all__ = ["QoSService"]
