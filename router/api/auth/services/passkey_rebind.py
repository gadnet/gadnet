from __future__ import annotations

import asyncio
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.tasks import spawn_bg

_BACKGROUND_TASKS: set[asyncio.Task] = set()

SESSION_REBIND_DELAY_SECONDS = 3.0
SESSION_REBIND_DEDUPE_TTL_SECONDS = 300


async def provisioning_for(
    serial: str,
    username: str,
    client_ip: str,
    device_uuid: str | None = None,
    *,
    enroll_if_missing: bool = False,
) -> dict[str, Any] | None:
    from ...certificates.network import cert_ip_binding_manager

    reserved = await cert_ip_binding_manager.get_reserved_static_ip(serial)
    if reserved == client_ip or (not reserved and not enroll_if_missing):
        return None
    return {
        "device_uuid": device_uuid or serial,
        "cert_serial": serial,
        "username": username,
        "client_ip": client_ip,
    }


async def _session_rebind_target(
    username: str, client_ip: str, credential_id: str | None = None
) -> dict[str, Any] | None:
    from .. import webauthn_manager

    if webauthn_manager is None:
        return None
    creds = await webauthn_manager.get_user_credentials(username) or []
    if credential_id:
        creds = [c for c in creds if c.credential_id == credential_id]
    elif len(creds) != 1:
        return None
    for cred in creds:
        from .passkey_device_identity import device_serial_for

        serial = await device_serial_for(
            cred.credential_id, username, client_ip, enroll=False
        )
        if serial is None:
            continue
        target = await provisioning_for(serial, username, client_ip)
        if target is not None:
            return target
    return None


async def _run_session_rebind(
    username: str, client_ip: str, credential_id: str | None = None
) -> None:
    await asyncio.sleep(SESSION_REBIND_DELAY_SECONDS)
    target = await _session_rebind_target(username, client_ip, credential_id)
    if target is None:
        return
    from ...registration.certificate.verification_routes import (
        _run_admin_provisioning,
    )

    get_module_logger(__name__).info(
        f"PASSKEY-REBIND: {username} reached the panel from unbound "
        f"{client_ip} on a passkey session - moving the reserved admin IP to "
        "this device"
    )
    await _run_admin_provisioning(
        **target, is_on_setup_ap=False, vlan_lookup_key=target["cert_serial"]
    )


async def schedule_session_rebind(
    username: str, client_ip: str, credential_id: str | None = None
) -> None:
    from ...core.database import db

    try:
        claimed = await db.set_nx(
            f"passkey_rebind:{client_ip}",
            username,
            expire=SESSION_REBIND_DEDUPE_TTL_SECONDS,
        )
    except Exception as err:  # noqa: BLE001
        get_module_logger(__name__).debug(f"passkey rebind claim failed: {err}")
        return
    if not claimed:
        return
    spawn_bg(
        _run_session_rebind(username, client_ip, credential_id),
        name="passkey_session_rebind",
        registry=_BACKGROUND_TASKS,
        module_name=__name__,
    )
