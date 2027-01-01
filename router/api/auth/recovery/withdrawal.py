from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass, field
from typing import Any

from api.core.config import _get_system_value
from api.core.database import db
from api.infrastructure.logging.logger_factory import get_module_logger

_PREFIX = "recovery_withdrawal:"
_CHANNELS = ("certificates", "browser", "ssh", "enrolment", "admin_devices")
_lock = asyncio.Lock()
_logger = get_module_logger(__name__)


@dataclass
class WithdrawalResult:

    cert_bindings_revoked: int = 0
    pending_channels: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.pending_channels


def _key(username: str) -> str:
    return _PREFIX + hashlib.sha256(username.encode()).hexdigest()


async def prepare_withdrawal(username: str, *, database: Any = None) -> None:
    database = database if database is not None else db
    async with _lock:
        key = _key(username)
        if isinstance(await database.get(key), dict):
            return
        if not await database.set(
            key, {"username": username, "completed": [], "cert_bindings_revoked": 0}
        ):
            raise RuntimeError("Cannot persist recovery withdrawal")


async def revoke_certificate_bindings() -> tuple[int, bool]:
    from api.certificates.network.ip_binding import cert_ip_binding_manager

    revoked = 0
    complete = True
    serials: set[str] = set()
    try:
        cursor = 0
        while True:
            bindings, cursor = await cert_ip_binding_manager.get_all_bindings(
                limit=100, cursor=cursor
            )
            serials.update(binding.certificate_serial for binding in bindings)
            if cursor == 0:
                break
    except Exception:
        complete = False
        _logger.warning("Recovery certificate enumeration incomplete")
    for serial in sorted(serials):
        try:
            if await cert_ip_binding_manager.unbind(serial):
                revoked += 1
            else:
                complete = False
        except Exception:
            complete = False
            _logger.warning("Recovery certificate withdrawal incomplete")
    return revoked, complete


async def _withdraw_channel(channel: str, username: str) -> tuple[int, bool]:
    if channel == "certificates":
        return await revoke_certificate_bindings()
    if channel == "browser":
        from api.browser.store import revoke_all_for_user

        await revoke_all_for_user(username, reason="emergency recovery", strict=True)
        from api.wp_agent.plugin_host import withdraw_sessions_for_user

        await withdraw_sessions_for_user(username)
    elif channel == "ssh":
        from api.admin.ssh.service import withdraw_all

        if not await withdraw_all("emergency recovery"):
            raise RuntimeError("SSH withdrawal incomplete")
    elif channel == "enrolment":
        from api.auth.services.member_enrolment import revoke_admin_device_link

        await revoke_admin_device_link(username, strict=True)
    elif channel == "admin_devices":
        from api.auth.services.admin_wifi_device import revoke_for_user

        await revoke_for_user(username, "key_compromise", strict=True)
    return 0, True


async def run_withdrawal(username: str, *, database: Any = None) -> WithdrawalResult:
    database = database if database is not None else db
    async with _lock:
        key = _key(username)
        record = await database.get(key)
        if not isinstance(record, dict):
            raise RuntimeError("Recovery withdrawal journal unavailable")
        completed = set(record.get("completed", []))
        result = WithdrawalResult(int(record.get("cert_bindings_revoked", 0)))
        for channel in _CHANNELS:
            if channel in completed:
                continue
            try:
                count, confirmed = await _withdraw_channel(channel, username)
                if confirmed:
                    completed.add(channel)
                else:
                    result.pending_channels.append(channel)
                result.cert_bindings_revoked += count
                record.update(
                    completed=sorted(completed),
                    cert_bindings_revoked=result.cert_bindings_revoked,
                )
                if not await database.set(key, record):
                    raise RuntimeError("Cannot persist recovery progress")
            except Exception as exc:
                result.pending_channels.append(channel)
                _logger.warning(
                    "Recovery %s withdrawal pending: %s", channel, type(exc).__name__
                )
        if result.complete:
            await database.delete(key)
        return result


async def retry_pending_withdrawals() -> None:
    async for key in db.scan_iter(match=_PREFIX + "*", count=100):
        record = await db.get(key)
        if isinstance(record, dict) and isinstance(record.get("username"), str):
            result = await run_withdrawal(record["username"])
            if result.complete:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="admin_emergency_recovery_withdrawal_completed",
                    username=record["username"],
                    details={"cert_bindings_revoked": result.cert_bindings_revoked},
                    severity="critical",
                )


async def withdrawal_retry_loop() -> None:
    interval = max(
        5, int(_get_system_value("RECOVERY_WITHDRAWAL_RETRY_SECONDS", 60, int))
    )
    while True:
        try:
            await retry_pending_withdrawals()
        except Exception as exc:
            _logger.error("Recovery withdrawal retry failed: %s", type(exc).__name__)
        await asyncio.sleep(interval)
