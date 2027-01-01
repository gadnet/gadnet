#!/usr/bin/env python3

from collections.abc import Mapping
from typing import Any

from api.i18n import _

from ....core.config import _get_system_value
from ....infrastructure.logging.logger_factory import get_module_logger


def _get_network_names() -> dict[str, str]:
    from ....core.config import _get_system_value
    from ....network.wireless.setup_ap_identity import get_setup_ssid_label

    hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    setup_ssid = get_setup_ssid_label()
    return {
        "setup_ssid": setup_ssid,
        "admin_hostname": f"admin.{hostname}",
    }


def _zone_field(zone: Any, name: str) -> str | None:
    value = getattr(zone, name, None)
    if value is None and isinstance(zone, Mapping):
        value = zone.get(name)
    return str(value) if value else None


def _admin_range_bounds() -> tuple[str, str] | None:
    try:
        from ....network.zones.manager import zone_manager

        admin_zone = zone_manager.zones.get("admin")
        if not admin_zone:
            return None
        start = _zone_field(admin_zone, "flat_mode_ip_start") or _zone_field(
            admin_zone, "dhcp_range_start"
        )
        end = _zone_field(admin_zone, "flat_mode_ip_end") or _zone_field(
            admin_zone, "dhcp_range_end"
        )
        if start and end:
            return start, end
    except Exception:
        return None
    return None


def _get_admin_ip_range() -> str | None:
    bounds = _admin_range_bounds()
    return f"{bounds[0]}-{bounds[1]}" if bounds else None


def _client_ip_in_admin_range(client_ip: str) -> bool:
    bounds = _admin_range_bounds()
    if not bounds:
        return False
    from ....network.zones.utils import ip_in_range

    return ip_in_range(client_ip, bounds[0], bounds[1])


async def _lookup_reserved_static_ip(
    certificate_serial: str, flow_label: str
) -> str | None:
    try:
        from ....certificates.network import cert_ip_binding_manager

        return await cert_ip_binding_manager.get_reserved_static_ip(certificate_serial)
    except Exception as ip_err:
        get_module_logger(__name__).debug(
            f"FLOW[{flow_label}]: Could not look up reserved IP: {ip_err}"
        )
        return None


async def build_admin_migration_descriptor(flow_label: str) -> dict[str, Any]:
    network_names = _get_network_names()
    descriptor: dict[str, Any] = {
        "required": False,
        "target_zone": "admin",
        "target_ssid": "GADNET-Main",
        "setup_ssid": network_names["setup_ssid"],
        "admin_hostname": network_names["admin_hostname"],
        "target_subnet": _get_system_value("ADMIN_SUBNET", "192.168.5.0/24"),
        "admin_migration_pending": True,
    }
    admin_ip_range = _get_admin_ip_range()
    if admin_ip_range:
        descriptor["admin_ip_range"] = admin_ip_range
    return descriptor


async def execute_vlan_transition_side_effects(
    client_ip: str, reserved_ip: str | None, flow_label: str
) -> None:
    if not (reserved_ip and reserved_ip != client_ip):
        return

    if _client_ip_in_admin_range(client_ip):
        get_module_logger(__name__).info(
            f"FLOW[{flow_label}]: current={client_ip} already inside the admin "
            f"range {_get_admin_ip_range()} — keeping the lease (reserved "
            f"{reserved_ip} applies on the client's own renewal)"
        )
        return

    get_module_logger(__name__).info(
        f"FLOW[{flow_label}]: Device on main network but IP mismatch "
        f"(current={client_ip}, reserved={reserved_ip}). Triggering DHCP renewal."
    )
    try:
        from ....infrastructure.system.command_executor import CommandExecutor

        await CommandExecutor.execute_validated_command(
            cmd=["killall", "-HUP", "dnsmasq"],
            command_type="system",
            ignore_errors=True,
            timeout_seconds=5,
        )

        from ....core.database import db

        mac: str | None = None
        lease_present = False
        lease_keys = await db.keys("dhcp_lease:*", user_context=None)
        for key in lease_keys:
            lease_data = await db.get(key)
            if lease_data and lease_data.get("ip_address") == client_ip:
                mac = key.split(":", 1)[1] if ":" in key else None
                lease_present = bool(mac)
                break

        if not mac:
            try:
                from ....auth.services.zone_assigner import zone_assigner

                mac = await zone_assigner._get_mac_from_ip(
                    client_ip, retries=2, delay=0.5
                )
            except Exception as mac_err:
                get_module_logger(__name__).warning(
                    f"FLOW[{flow_label}]: MAC lookup for {client_ip} failed: {mac_err}"
                )
                mac = None
            if not mac:
                get_module_logger(__name__).warning(
                    f"FLOW[{flow_label}]: no MAC known for {client_ip} — cannot "
                    "nudge the client to re-DHCP; it will renew on its own T1"
                )
                return

        if lease_present:
            await CommandExecutor.execute_validated_command(
                cmd=["dhcp_release", "br-lan", client_ip, mac],
                command_type="network",
                ignore_errors=True,
                timeout_seconds=5,
            )
            get_module_logger(__name__).info(
                f"FLOW[{flow_label}]: Sent dhcp_release for MAC:{mac} IP:{client_ip}"
            )
        try:
            from ....network.zones.services.dhcp_service import DHCPService

            nudge = await DHCPService().nudge_client_redhcp(mac, client_ip)
            get_module_logger(__name__).info(
                f"FLOW[{flow_label}]: re-DHCP nudge for MAC:{mac} IP:{client_ip}"
                f" (lease_present={lease_present}): {nudge}"
            )
        except Exception as nudge_err:
            get_module_logger(__name__).warning(
                f"FLOW[{flow_label}]: re-DHCP nudge for {client_ip} failed: {nudge_err}"
            )
    except Exception as renew_err:
        get_module_logger(__name__).warning(
            f"FLOW[{flow_label}]: DHCP renewal trigger failed: {renew_err}"
        )


async def handle_vlan_transition(
    client_ip: str,
    certificate_serial: str,
    username: str,
    flow_label: str,
) -> dict[str, Any] | None:
    from ....core.config import is_setup_ap_ip

    on_setup_ap = is_setup_ap_ip(client_ip)
    network_names = _get_network_names()

    if on_setup_ap:
        try:
            from ....network.infrastructure.vlan_transition import (
                vlan_transition_manager,
            )

            transition_result = await vlan_transition_manager.initiate_transition(
                certificate_serial=certificate_serial,
                username=username,
                current_ip=client_ip,
                target_zone="admin",
            )

            if transition_result.success:
                get_module_logger(__name__).info(
                    f"FLOW[{flow_label}]: VLAN transition initiated, reserved IP: {transition_result.reserved_ip}"
                )
                return {
                    "required": True,
                    "token_id": transition_result.token_id,
                    "target_zone": transition_result.target_zone,
                    "target_ssid": transition_result.target_ssid,
                    "setup_ssid": network_names["setup_ssid"],
                    "admin_hostname": network_names["admin_hostname"],
                    "reserved_ip": transition_result.reserved_ip,
                    "target_subnet": _get_system_value(
                        "ADMIN_SUBNET", "192.168.5.0/24"
                    ),
                    "instructions": transition_result.instructions,
                    "expires_in_seconds": transition_result.expires_in_seconds,
                }

        except Exception as transition_error:
            get_module_logger(__name__).warning(
                f"FLOW[{flow_label}]: VLAN transition error: {transition_error}"
            )
        return None

    reserved_ip = await _lookup_reserved_static_ip(certificate_serial, flow_label)

    if (
        reserved_ip
        and reserved_ip != client_ip
        and not _client_ip_in_admin_range(client_ip)
    ):
        await execute_vlan_transition_side_effects(client_ip, reserved_ip, flow_label)

        result = {
            "required": False,
            "target_zone": "admin",
            "target_ssid": "GADNET-Main",
            "setup_ssid": network_names["setup_ssid"],
            "admin_hostname": network_names["admin_hostname"],
            "target_subnet": _get_system_value("ADMIN_SUBNET", "192.168.5.0/24"),
            "reserved_ip": reserved_ip,
            "dhcp_renewal_required": True,
            "transition_needed": True,
            "message": (
                _(
                    "DHCP renewal initiated. Your device should receive IP %(reserved_ip)s shortly."
                )
                % {"reserved_ip": reserved_ip}
            ),
        }
        return result

    get_module_logger(__name__).info(
        f"FLOW[{flow_label}]: User on main network, informational VLAN data returned"
        + (f" (reserved_ip={reserved_ip})" if reserved_ip else "")
    )

    result = {
        "required": False,
        "target_zone": "admin",
        "target_ssid": "GADNET-Main",
        "setup_ssid": network_names["setup_ssid"],
        "admin_hostname": network_names["admin_hostname"],
        "target_subnet": _get_system_value("ADMIN_SUBNET", "192.168.5.0/24"),
        "message": _("You are already on the admin network. No transition required."),
    }
    return result
