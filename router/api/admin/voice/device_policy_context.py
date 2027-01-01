import asyncio
from dataclasses import dataclass


@dataclass(frozen=True)
class DevicePolicyContext:
    zone: str
    device_id: str
    alias: str | None
    owner: str | None


async def read_device_policy_context(
    identifier: str, mac: str
) -> DevicePolicyContext | None:
    from ...certificates.network.ip_binding import cert_ip_binding_manager
    from ...devices.ownership import device_ownership_manager
    from ...network.dns_filter.device_keys import normalize_device_key
    from ...network.zones.manager import zone_manager

    key = normalize_device_key(mac)
    if (
        not key
        or not zone_manager.is_initialized
        or zone_manager.device_service is None
    ):
        return None
    (assignment, _), owners = await asyncio.gather(
        zone_manager.device_service._resolve_assignment(key),
        device_ownership_manager.get_device_owner_usernames(
            [key], require_complete=True
        ),
    )
    if (
        not assignment
        or not isinstance(zone := assignment.get("zone_id"), str)
        or not zone
    ):
        return None
    device_id = normalize_device_key(identifier) or key
    if isinstance(serial := assignment.get("certificate_serial"), str) and serial:
        mapped = await cert_ip_binding_manager.get_device_uuids_for_certs(
            [serial], require_complete=True
        )
        cert_id = normalize_device_key(mapped.get(serial))
        if cert_id and device_id not in {key, cert_id}:
            return None
        device_id = cert_id or device_id
    return DevicePolicyContext(
        zone, device_id, key if key != device_id else None, owners.get(key)
    )
