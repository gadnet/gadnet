from hashlib import sha256


async def device_serial_for(
    serial: str, username: str, client_ip: str, *, enroll: bool
) -> str | None:
    from api.core.database import db
    from api.network.infrastructure.lease_lookup import resolve_mac_from_ip

    reservation = await db.get(f"admin_static_ip:{serial}")
    if not isinstance(reservation, dict) or not reservation.get("mac_address"):
        return serial
    mac = await resolve_mac_from_ip(client_ip)
    if not mac:
        from api.network.utilities import get_mac_from_ip

        mac = await get_mac_from_ip(client_ip)
    if not mac:
        return None
    mac = mac.lower()
    if mac == str(reservation["mac_address"]).lower():
        return serial

    digest = sha256(f"{serial}\0{mac}".encode()).hexdigest()
    device_serial = f"webauthn:{digest}"
    parent = await db.get(f"cert_pin:{serial}")
    if not isinstance(parent, dict) or (
        parent.get("username") != username
        or parent.get("two_fa_method") != "passkey"
        or parent.get("status", "active") != "active"
    ):
        return None
    pin = await db.get(f"cert_pin:{device_serial}")
    if isinstance(pin, dict):
        if pin.get("username") == username and pin.get("status", "active") == "active":
            return device_serial
        return None
    if not enroll:
        return None
    created = await db.set_nx(
        f"cert_pin:{device_serial}",
        {
            "username": username,
            "device_uuid": device_serial,
            "certificate_serial": device_serial,
            "two_fa_method": "passkey",
            "status": "active",
            "parent_credential_id": serial,
            "mac_address": mac,
        },
    )
    if not created:
        pin = await db.get(f"cert_pin:{device_serial}")
        if (
            not isinstance(pin, dict)
            or pin.get("username") != username
            or pin.get("status", "active") != "active"
        ):
            return None
    return device_serial
