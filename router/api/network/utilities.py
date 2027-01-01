#!/usr/bin/env python3

from collections.abc import Iterator
from typing import TYPE_CHECKING

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.validation.validators.unified import (
    validate_ip_address,
    validate_mac_address,
)
from ..monitoring.metrics import time_subprocess

if TYPE_CHECKING:
    from fastapi import Request

from ..infrastructure.http.client_ip import (  # noqa: F401
    _TRUSTED_PROXIES,
    _get_trusted_proxies,
    get_client_ip,
)


def _proc_arp_lines(payload: bytes) -> list[str]:
    return payload.decode("utf-8", errors="replace").strip().splitlines()[1:]


def _iter_proc_arp_fields(lines: list[str]) -> Iterator[tuple[str, str, str | None]]:
    for line in lines:
        fields = line.split()
        if len(fields) >= 4 and fields[3] != "00:00:00:00:00:00":
            yield fields[0], fields[3], fields[5] if len(fields) >= 6 else None


async def get_mac_from_ip(
    ip_address: str, *, allow_subprocess: bool = True
) -> str | None:
    validated_ip = validate_ip_address(ip_address, allow_private=True)
    if not validated_ip:
        get_module_logger(__name__).warning(
            f"NETWORK-UTILS: Invalid IP address: {ip_address}"
        )
        return None

    try:
        from ..core.database import db

        arp_data = await db.get("snapshot:arp")
        if arp_data and isinstance(arp_data, dict):
            entries = arp_data.get("entries", {})
            if validated_ip in entries:
                mac = entries[validated_ip].get("mac")
                if mac:
                    validated_mac = validate_mac_address(mac)
                    if validated_mac:
                        get_module_logger(__name__).debug(
                            f"NETWORK-UTILS: Found MAC {validated_mac} for IP {validated_ip} from Redis snapshot"
                        )
                        return validated_mac
    except Exception as e:
        get_module_logger(__name__).debug(
            f"NETWORK-UTILS: Redis ARP snapshot lookup failed: {e}"
        )

    if not allow_subprocess:
        get_module_logger(__name__).debug(
            f"NETWORK-UTILS: No snapshot MAC for {validated_ip}; subprocess disabled"
        )
        return None

    try:
        from ..infrastructure.system.subprocess_manager import run_command_with_timeout

        with time_subprocess(tool="proc_arp"):
            rc, out, err = await run_command_with_timeout(
                ["cat", "/proc/net/arp"], timeout=5.0
            )

        if rc != 0:
            get_module_logger(__name__).warning(
                f"NETWORK-UTILS: ARP table read failed rc={rc} "
                f"for {validated_ip}: "
                f"{err.decode('utf-8', errors='replace').strip()}"
            )
            return None

        arp_lines = _proc_arp_lines(out)
        for ip, raw_mac, _iface in _iter_proc_arp_fields(arp_lines):
            if ip != validated_ip:
                continue
            validated_mac = validate_mac_address(raw_mac)
            if validated_mac:
                get_module_logger(__name__).debug(
                    f"NETWORK-UTILS: Found MAC {validated_mac} for IP {validated_ip}"
                )
                return validated_mac

        get_module_logger(__name__).debug(
            f"NETWORK-UTILS: No MAC in ARP table for {validated_ip} "
            f"({len(arp_lines)} entries read)"
        )
        return None

    except Exception as e:
        get_module_logger(__name__).warning(
            f"NETWORK-UTILS: MAC lookup failed for {ip_address}: "
            f"{type(e).__name__}: {e}"
        )
        return None


async def get_mac_vendor(mac_address: str) -> str | None:
    validated_mac = validate_mac_address(mac_address)
    if not validated_mac:
        return None

    oui = validated_mac[:8].upper()

    COMMON_OUIS = {
        "00:1A:2B": "Cisco Systems",
        "00:50:56": "VMware",
        "08:00:27": "Oracle VirtualBox",
        "B8:27:EB": "Raspberry Pi Foundation",
        "DC:A6:32": "Raspberry Pi Trading Ltd",
        "E4:5F:01": "Raspberry Pi Trading Ltd",
        "28:CD:C1": "Raspberry Pi Trading Ltd",
        "00:0C:29": "VMware",
        "00:15:5D": "Microsoft Hyper-V",
        "52:54:00": "QEMU/KVM",
        "AA:BB:CC": "Private/Local",
    }

    return COMMON_OUIS.get(oui.upper())


async def refresh_arp_entry(ip_address: str) -> bool:
    validated_ip = validate_ip_address(ip_address, allow_private=True)
    if not validated_ip:
        return False

    try:
        from ..infrastructure.system.subprocess_manager import run_command_with_timeout

        await run_command_with_timeout(
            ["ping", "-c", "1", "-W", "1", validated_ip], timeout=3.0
        )
        return True

    except Exception as e:
        get_module_logger(__name__).debug(
            f"NETWORK-UTILS: ARP refresh failed for {ip_address}: {e}"
        )
        return False


async def get_all_arp_entries(
    exclude_devices: set[str] | frozenset[str] = frozenset(),
) -> dict:
    entries = {}

    try:
        from ..infrastructure.system.subprocess_manager import run_command_with_timeout

        with time_subprocess(tool="proc_arp"):
            rc, out, _err = await run_command_with_timeout(
                ["cat", "/proc/net/arp"], timeout=5.0
            )

        if rc != 0:
            return entries

        for ip, raw_mac, iface in _iter_proc_arp_fields(_proc_arp_lines(out)):
            if iface in exclude_devices:
                continue
            validated_mac = validate_mac_address(raw_mac)
            if validated_mac:
                entries[ip] = validated_mac

    except Exception as e:
        get_module_logger(__name__).debug(
            f"NETWORK-UTILS: Failed to read ARP table: {e}"
        )

    return entries
