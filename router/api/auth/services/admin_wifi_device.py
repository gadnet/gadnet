from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.tasks import spawn_bg

CERTIFICATE_TYPE = "admin_wifi_device"
REGISTRY_PREFIX = "admin_wifi_device:"
USER_INDEX_PREFIX = "admin_wifi_devices:"
REBIND_CLAIM_PREFIX = "admin_wifi_device_rebind:"
REBIND_DEDUPE_TTL_SECONDS = 300
REBIND_DELAY_SECONDS = 2.0
_CHALLENGE_SECONDS_DEFAULT = 1800

_BACKGROUND_TASKS: set[asyncio.Task] = set()


def recognize_origin() -> str:
    from ...core.config import _get_system_value, router_hostname

    port = int(str(_get_system_value("BROWSER_API_PORT", "8445")))
    return f"https://{router_hostname()}:{port}"


def recognize_url() -> str:
    from ...browser.listener import ADMIN_DEVICE_RECOGNIZE_PATH

    return recognize_origin() + ADMIN_DEVICE_RECOGNIZE_PATH


def challenge_validity_seconds() -> int:
    from ...core.config import _get_system_value

    return int(
        _get_system_value(
            "ADMIN_WIFI_DEVICE_CHALLENGE_SECONDS", _CHALLENGE_SECONDS_DEFAULT, int
        )
    )


async def reservation_serial_for(client_ip: str) -> str | None:
    from ...certificates.network import cert_ip_binding_manager

    ids = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip) or {}
    serial = ids.get("certificate_serial")
    if not serial:
        return None
    reserved = await cert_ip_binding_manager.get_reserved_static_ip(serial)
    return str(serial) if reserved == client_ip else None


async def register_issued(
    serial: str,
    username: str,
    user_uuid: str,
    reservation_serial: str,
    not_after: datetime,
) -> None:
    from ...core.database import db

    ttl = max(int((not_after - datetime.now(UTC)).total_seconds()), 1)
    await db.set(
        REGISTRY_PREFIX + serial,
        {
            "username": username,
            "user_uuid": user_uuid,
            "reservation_serial": reservation_serial,
            "issued_at": datetime.now(UTC).isoformat(),
        },
        expire=ttl,
    )
    await db.sadd(USER_INDEX_PREFIX + username, serial)


async def _registry_entry(serial: str) -> dict[str, Any] | None:
    from ...core.database import db

    entry = await db.get(REGISTRY_PREFIX + serial)
    return entry if isinstance(entry, dict) else None


async def _active_admin(username: str, user_uuid: str) -> bool:
    from ..dependencies import get_user_by_username
    from ..models import User

    record = await get_user_by_username(username)
    if not record:
        return False
    user = User.model_validate(record)
    return bool(user.is_active and user.is_admin() and user.uuid == user_uuid)


async def recognize(peer_pem: str | None, client_ip: str) -> bool:
    logger = get_module_logger(__name__)
    if not peer_pem or not client_ip:
        return False
    try:
        from cryptography import x509

        serial = str(x509.load_pem_x509_certificate(peer_pem.encode()).serial_number)
    except ValueError:
        return False
    entry = await _registry_entry(serial)
    if entry is None:
        return False
    username = str(entry.get("username") or "")
    reservation_serial = str(entry.get("reservation_serial") or "")
    if not username or not reservation_serial:
        return False

    from ...certificates.tls_peer import verify_peer_cert_for

    ok, reason = await verify_peer_cert_for(peer_pem, serial, username)
    if not ok:
        logger.warning(
            f"ADMIN-WIFI-DEVICE: certificate {serial[:12]} from {client_ip} "
            f"refused ({reason})"
        )
        return False
    if not await _active_admin(username, str(entry.get("user_uuid") or "")):
        logger.warning(
            f"ADMIN-WIFI-DEVICE: {username} is no longer an active administrator"
        )
        return False

    from .passkey_rebind import provisioning_for

    target = await provisioning_for(reservation_serial, username, client_ip)
    if target is None:
        return False

    from ...core.database import db

    if not await db.set_nx(
        REBIND_CLAIM_PREFIX + client_ip, serial, expire=REBIND_DEDUPE_TTL_SECONDS
    ):
        return False
    target["user_uuid"] = entry.get("user_uuid") or None
    spawn_bg(
        _run_rebind(target, serial),
        name="admin_wifi_device_rebind",
        registry=_BACKGROUND_TASKS,
        module_name=__name__,
    )
    return True


async def _run_rebind(target: dict[str, Any], serial: str) -> None:
    await asyncio.sleep(REBIND_DELAY_SECONDS)
    from ...infrastructure.logging.security import log_security_event
    from ...registration.certificate.verification_routes import (
        _run_admin_provisioning,
    )

    get_module_logger(__name__).info(
        f"ADMIN-WIFI-DEVICE: {target['username']}'s device certificate "
        f"{serial[:12]} seen from {target['client_ip']} - moving the reserved "
        "admin IP to this device"
    )
    await log_security_event(
        "admin_device_recognized",
        level="WARNING",
        client_ip=target["client_ip"],
        user_id=target["username"],
        details={"certificate_serial": serial[:12]},
    )
    await _run_admin_provisioning(
        **target, is_on_setup_ap=False, vlan_lookup_key=target["cert_serial"]
    )


async def revoke_for_user(
    username: str, reason: str = "privilege_withdrawn", *, strict: bool = False
) -> int:
    from ...certificates.internal_ca import get_internal_ca_manager
    from ...core.database import db

    serials = await db.smembers(USER_INDEX_PREFIX + username) or set()
    revoked = 0
    failed: list[str] = []
    for raw in serials:
        serial = raw.decode() if isinstance(raw, bytes) else str(raw)
        try:
            result = await get_internal_ca_manager().revoke_certificate(
                int(serial), reason=reason, actor="system"
            )
            if isinstance(result, dict) and result.get("success") is False:
                raise RuntimeError(str(result.get("error") or "not revoked"))
            revoked += 1
        except Exception as err:  # noqa: BLE001
            failed.append(serial)
            get_module_logger(__name__).warning(
                f"ADMIN-WIFI-DEVICE: revoking {serial[:12]} failed: {err}"
            )
            continue
        await db.delete(REGISTRY_PREFIX + serial)
        await db.srem(USER_INDEX_PREFIX + username, serial)
    if failed and strict:
        raise RuntimeError(f"{len(failed)} device certificate(s) not revoked")
    for serial in failed:
        await db.delete(REGISTRY_PREFIX + serial)
    return revoked
