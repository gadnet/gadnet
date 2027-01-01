#!/usr/bin/env python3

import logging as _audit_logging
import platform
import socket
import subprocess
from collections.abc import Callable
from typing import Any

_audit_silent_logger = _audit_logging.getLogger(__name__)
AF_INET = socket.AF_INET
AF_INET6 = socket.AF_INET6
AF_LINK = 17

_USING_FALLBACK = False
_GATEWAYS_FALLBACK = False


def _parse_windows_route() -> dict[str, Any]:
    import psutil

    gw_info: dict[str, Any] = {"default": {}}
    try:
        result = subprocess.run(
            ["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            for line in result.stdout.split("\n"):
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gateway = parts[2]
                    interface_ip = parts[3] if len(parts) > 3 else ""
                    for iface_name, addrs in psutil.net_if_addrs().items():
                        for addr in addrs:
                            if (
                                addr.family == socket.AF_INET
                                and addr.address == interface_ip
                            ):
                                gw_info["default"][AF_INET] = (gateway, iface_name)
                                break
                    break
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )
    return gw_info


def _parse_linux_route() -> dict[str, Any]:
    gw_info: dict[str, Any] = {"default": {}}
    try:
        result = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            for line in result.stdout.split("\n"):
                if line.startswith("default"):
                    parts = line.split()
                    gateway = None
                    interface = None
                    for i, part in enumerate(parts):
                        if part == "via" and i + 1 < len(parts):
                            gateway = parts[i + 1]
                        elif part == "dev" and i + 1 < len(parts):
                            interface = parts[i + 1]
                    if gateway and interface:
                        gw_info["default"][AF_INET] = (gateway, interface)
                        break
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )

    try:
        result = subprocess.run(
            ["ip", "-6", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            for line in result.stdout.split("\n"):
                if line.startswith("default"):
                    parts = line.split()
                    gateway = None
                    interface = None
                    for i, part in enumerate(parts):
                        if part == "via" and i + 1 < len(parts):
                            gateway = parts[i + 1]
                        elif part == "dev" and i + 1 < len(parts):
                            interface = parts[i + 1]
                    if gateway and interface:
                        gw_info["default"][AF_INET6] = (gateway, interface)
                        break
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )

    return gw_info


def _fallback_gateways() -> dict[str, Any]:
    if platform.system() == "Windows":
        return _parse_windows_route()
    return _parse_linux_route()


def _fallback_default_gateway(family: int | None = None) -> tuple[str, str] | None:
    gw = _fallback_gateways()
    if "default" not in gw:
        return None

    if family is not None:
        return gw["default"].get(family)

    for fam in (AF_INET, AF_INET6):
        if fam in gw["default"]:
            return gw["default"][fam]

    return None


interfaces: Callable[[], list[str]]
ifaddresses: Callable[[str], dict[int, list[dict[str, str]]]]
gateways: Callable[[], dict[Any, Any]]
default_gateway: Callable[[int | None], tuple[str, str] | None]

try:
    import netifaces as _netifaces

    AF_INET = getattr(_netifaces, "AF_INET", AF_INET)
    AF_INET6 = getattr(_netifaces, "AF_INET6", AF_INET6)
    AF_LINK = getattr(_netifaces, "AF_LINK", AF_LINK)

    interfaces = _netifaces.interfaces
    ifaddresses = _netifaces.ifaddresses

    _gateways_native_works = False
    try:
        _test_gw = _netifaces.gateways()
        _gateways_native_works = True
    except (NotImplementedError, AttributeError, Exception):
        _gateways_native_works = False

    if _gateways_native_works:
        gateways = _netifaces.gateways

        if hasattr(_netifaces, "default_gateway"):
            default_gateway = _netifaces.default_gateway
        else:
            def _netifaces_default_gateway(
                family: int | None = None,
            ) -> tuple[str, str] | None:
                try:
                    gw = _netifaces.gateways()
                    if "default" in gw:
                        if family is not None and family in gw["default"]:
                            return gw["default"][family][:2]
                        for fam in (AF_INET, AF_INET6):
                            if fam in gw["default"]:
                                return gw["default"][fam][:2]
                    return None
                except Exception:
                    return None

            default_gateway = _netifaces_default_gateway

    else:
        _GATEWAYS_FALLBACK = True
        gateways = _fallback_gateways
        default_gateway = _fallback_default_gateway

except ImportError:
    import psutil

    _USING_FALLBACK = True

    _PSUTIL_AF_LINK = -1 if platform.system() == "Windows" else 17

    def _psutil_interfaces() -> list[str]:
        return list(psutil.net_if_addrs().keys())

    def _psutil_ifaddresses(ifname: str) -> dict[int, list[dict[str, str]]]:
        result: dict[int, list[dict[str, str]]] = {}
        addrs = psutil.net_if_addrs().get(ifname, [])

        for addr in addrs:
            if addr.family == socket.AF_INET:
                family = AF_INET
            elif addr.family == socket.AF_INET6:
                family = AF_INET6
            elif addr.family == _PSUTIL_AF_LINK or addr.family == psutil.AF_LINK:
                family = AF_LINK
            else:
                continue

            entry: dict[str, str] = {"addr": addr.address}
            if addr.netmask:
                entry["netmask"] = addr.netmask
            if addr.broadcast:
                entry["broadcast"] = addr.broadcast

            if family not in result:
                result[family] = []
            result[family].append(entry)

        return result

    interfaces = _psutil_interfaces
    ifaddresses = _psutil_ifaddresses
    gateways = _fallback_gateways
    default_gateway = _fallback_default_gateway
