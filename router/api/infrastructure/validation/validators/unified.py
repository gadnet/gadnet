#!/usr/bin/env python3

import html
import ipaddress
import re

from ....infrastructure.logging.logger_factory import get_logger

logger = get_logger(__name__)

MAC_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
HOSTNAME_PATTERN = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
PORT_PATTERN = re.compile(
    r"^([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$"
)
VLAN_PATTERN = re.compile(
    r"^([1-9]|[1-9][0-9]|[1-9][0-9]{2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])$"
)


def validate_ip_address(
    ip: str, allow_private: bool = False, allow_cidr: bool = False
) -> str | None:
    if not ip or not isinstance(ip, str):
        return None

    try:
        ip = ip.strip()

        if "/" in ip:
            if not allow_cidr:
                logger.debug(f"CIDR notation not allowed: {ip}")
                return None

            try:
                network = ipaddress.ip_network(ip, strict=True)
            except ValueError as e:
                logger.warning(f"Invalid CIDR notation (host bits set): {ip} - {e}")
                return None

            if not allow_private and network.is_private:
                logger.debug(f"Private network not allowed: {ip}")
                return None

            return str(network)

        ip_obj = ipaddress.ip_address(ip)

        if not allow_private and ip_obj.is_private:
            logger.debug(f"Private IP not allowed: {ip}")
            return None

        return str(ip_obj)

    except (ValueError, ipaddress.AddressValueError) as e:
        logger.debug(f"Invalid IP address '{ip}': {e}")
        return None


def validate_mac_address(
    mac: str, allow_broadcast: bool = False, allow_multicast: bool = False
) -> str | None:
    if not mac or not isinstance(mac, str):
        return None

    mac = mac.strip()

    if MAC_PATTERN.match(mac):
        normalized_mac = mac.replace("-", ":").upper()
    elif re.match(r"^([0-9A-Fa-f]{4}\.){2}([0-9A-Fa-f]{4})$", mac):
        mac_no_dots = mac.replace(".", "")
        normalized_mac = ":".join(
            [mac_no_dots[i : i + 2] for i in range(0, 12, 2)]
        ).upper()
    elif re.match(r"^[0-9A-Fa-f]{12}$", mac):
        normalized_mac = ":".join([mac[i : i + 2] for i in range(0, 12, 2)]).upper()
    else:
        logger.debug(f"Invalid MAC address format: {mac}")
        return None

    if normalized_mac in ["00:00:00:00:00:00", ""]:
        logger.debug(f"Null MAC address rejected: {mac}")
        return None

    if not allow_broadcast and normalized_mac == "FF:FF:FF:FF:FF:FF":
        logger.debug(f"Broadcast MAC address rejected: {mac}")
        return None

    first_octet = int(normalized_mac.split(":")[0], 16)
    if not allow_multicast and (first_octet & 0x01):
        logger.debug(f"Multicast MAC address rejected: {mac}")
        return None

    invalid_prefixes = [
        "00:00:5E",
        "01:00:5E",
        "33:33",
        "01:80:C2",
    ]
    for prefix in invalid_prefixes:
        if normalized_mac.startswith(prefix):
            logger.debug(f"Reserved MAC prefix rejected: {mac}")
            return None

    return normalized_mac.lower()


def validate_zone(
    zone: str, allowed_zones: list[str] | None = None, *, allow_admin: bool = False
) -> str | None:
    if allowed_zones is None:
        allowed_zones = [
            "isolation",
            "trusted",
            "iot",
            "dmz",
            "guest",
            "management",
            "quarantine",
            "external",
        ]

    if allow_admin:
        allowed_zones = [*allowed_zones, "admin"]

    if not zone or not isinstance(zone, str):
        return None

    zone = zone.lower().strip()

    if zone not in allowed_zones:
        logger.debug(f"Invalid zone '{zone}', allowed: {allowed_zones}")
        return None

    return zone


def validate_port(port: int | str, allow_range: bool = False) -> str | None:
    if port is None:
        return None

    port_str = str(port).strip()

    if "-" in port_str:
        if not allow_range:
            logger.debug(f"Port range not allowed: {port_str}")
            return None

        parts = port_str.split("-")
        if len(parts) != 2:
            logger.debug(f"Invalid port range format: {port_str}")
            return None

        try:
            start_port = int(parts[0])
            end_port = int(parts[1])

            if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
                logger.debug(f"Port range out of bounds: {port_str}")
                return None

            if start_port >= end_port:
                logger.debug(f"Invalid port range (start >= end): {port_str}")
                return None

            return port_str

        except ValueError:
            logger.debug(f"Invalid port range values: {port_str}")
            return None

    try:
        port_num = int(port_str)
        if not (1 <= port_num <= 65535):
            logger.debug(f"Port number out of range: {port_num}")
            return None
        return port_str

    except ValueError:
        logger.debug(f"Invalid port number: {port_str}")
        return None


def validate_hostname(hostname: str, allow_fqdn: bool = True) -> str | None:
    if not hostname or not isinstance(hostname, str):
        return None

    hostname = hostname.strip().lower()

    if len(hostname) > 253:
        logger.debug(f"Hostname too long: {len(hostname)} chars")
        return None

    if "." in hostname:
        if not allow_fqdn:
            logger.debug(f"FQDN not allowed: {hostname}")
            return None

        labels = hostname.split(".")

        for label in labels:
            if not label or len(label) > 63:
                logger.debug(f"Invalid label in hostname: {label}")
                return None

            if not HOSTNAME_PATTERN.match(label):
                logger.debug(f"Invalid label format in hostname: {label}")
                return None
    elif not HOSTNAME_PATTERN.match(hostname):
        logger.debug(f"Invalid hostname format: {hostname}")
        return None

    return hostname


def validate_vlan_id(vlan_id: int | str) -> int | None:
    if vlan_id is None:
        return None

    try:
        vlan = int(str(vlan_id).strip())

        if not (1 <= vlan <= 4094):
            logger.debug(f"VLAN ID out of range: {vlan}")
            return None

        return vlan

    except ValueError:
        logger.debug(f"Invalid VLAN ID: {vlan_id}")
        return None


def validate_protocol(protocol: str) -> str | None:
    if not protocol:
        return None

    protocol = str(protocol).strip().lower()

    valid_protocols = {
        "tcp",
        "udp",
        "icmp",
        "esp",
        "ah",
        "sctp",
        "dccp",
        "gre",
        "ipip",
        "igmp",
        "pim",
        "ospf",
        "vrrp",
    }

    if protocol in valid_protocols:
        return protocol

    try:
        proto_num = int(protocol)
        if 0 <= proto_num <= 255:
            return str(proto_num)
        logger.debug(f"Protocol number out of range: {proto_num}")
        return None
    except ValueError:
        logger.debug(f"Unknown protocol: {protocol}")
        return None


def validate_interface_name(interface: str) -> str | None:
    if not interface or not isinstance(interface, str):
        return None

    interface = interface.strip()

    if len(interface) > 15:
        logger.debug(f"Interface name too long: {interface}")
        return None

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9._-]*$", interface):
        logger.debug(f"Invalid interface name format: {interface}")
        return None

    common_prefixes = [
        "eth",
        "wlan",
        "wl",
        "en",
        "ww",
        "lo",
        "br",
        "docker",
        "veth",
        "tap",
        "tun",
        "bond",
        "vlan",
    ]

    if not any(interface.startswith(prefix) for prefix in common_prefixes):
        logger.warning(f"Unusual interface name: {interface}")

    return interface


def validate_subnet(subnet: str) -> str | None:
    if not subnet or not isinstance(subnet, str):
        return None

    try:
        network = ipaddress.ip_network(subnet, strict=True)

        return str(network)

    except ipaddress.AddressValueError as e:
        logger.debug(f"Invalid subnet format: {subnet} - {e}")
        return None
    except ValueError as e:
        logger.warning(f"Invalid subnet (host bits set): {subnet} - {e}")
        return None


def validate_health_check_response(response: dict) -> tuple[bool, str | None]:
    if not response:
        return False, "Empty health check response"

    required_fields = ["status", "timestamp"]
    for field in required_fields:
        if field not in response:
            return False, f"Missing required field: {field}"

    if response["status"] not in ["healthy", "degraded", "unhealthy"]:
        return False, f"Invalid status: {response['status']}"

    if response["status"] == "unhealthy" and "error" not in response:
        return False, "Unhealthy status requires error message"

    return response["status"] == "healthy", response.get("error")


def validate_device_name(name: str, max_length: int = 64) -> str | None:
    if not name or not isinstance(name, str):
        return None

    sanitized = re.sub(r'[<>"\']', "", name.strip())

    if len(sanitized) < 1 or len(sanitized) > max_length:
        logger.debug(
            f"Device name invalid length: {len(sanitized)} (max: {max_length})"
        )
        return None

    return html.escape(sanitized)


def validate_username(
    username: str, min_length: int = 3, max_length: int = 64
) -> str | None:
    if not username or not isinstance(username, str):
        return None

    normalized = username.strip().lower()

    if len(normalized) < min_length or len(normalized) > max_length:
        logger.debug(
            f"Username invalid length: {len(normalized)} (min: {min_length}, max: {max_length})"
        )
        return None

    if not re.match(r"^[a-z0-9_-]+$", normalized):
        logger.debug(f"Username contains invalid characters: {username}")
        return None

    return normalized


__all__ = [
    "validate_ip_address",
    "validate_mac_address",
    "validate_zone",
    "validate_port",
    "validate_hostname",
    "validate_vlan_id",
    "validate_protocol",
    "validate_interface_name",
    "validate_subnet",
    "validate_health_check_response",
    "validate_device_name",
    "validate_username",
    "MAC_PATTERN",
    "HOSTNAME_PATTERN",
    "PORT_PATTERN",
    "VLAN_PATTERN",
]
