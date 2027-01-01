#!/usr/bin/env python3

import logging as _audit_logging
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_logger

_audit_silent_logger = _audit_logging.getLogger(__name__)


class TwoFAMethod(str, Enum):

    PIN = "pin"
    PASSKEY = "passkey"


@dataclass
class TwoFAStatus:

    is_configured: bool
    method: TwoFAMethod | None = None
    is_verified: bool = False
    verified_at: datetime | None = None
    username: str | None = None


class TwoFANotConfiguredError(Exception):
    pass


class TwoFAManager:

    def __init__(self):
        self._logger = get_logger(__name__)

    async def get_2fa_status(
        self, identifier: str, identifier_type: str = "auto"
    ) -> TwoFAStatus:
        config_data = None

        if identifier_type == "uuid":
            config_data = await db.get(f"cert_2fa_config:device:{identifier}")
        elif identifier_type == "cert":
            config_data = await db.get(f"cert_2fa_config:{identifier}")
        else:
            if "-" in identifier and len(identifier) == 36:
                config_data = await db.get(f"cert_2fa_config:device:{identifier}")
            if not config_data:
                config_data = await db.get(f"cert_2fa_config:{identifier}")

        if config_data:
            return TwoFAStatus(
                is_configured=True,
                method=TwoFAMethod(config_data.get("method", "pin")),
                username=config_data.get("username"),
            )

        pin_data = None
        if identifier_type == "uuid":
            pin_data = await db.get(f"cert_pin:device:{identifier}")
        elif identifier_type == "cert":
            pin_data = await db.get(f"cert_pin:{identifier}")
        else:
            if "-" in identifier and len(identifier) == 36:
                pin_data = await db.get(f"cert_pin:device:{identifier}")
            if not pin_data:
                pin_data = await db.get(f"cert_pin:{identifier}")

        if pin_data:
            return TwoFAStatus(
                is_configured=True,
                method=TwoFAMethod.PIN,
                username=pin_data.get("username"),
            )

        return TwoFAStatus(is_configured=False)

    async def verify_2fa_required(
        self, identifier: str, identifier_type: str = "auto"
    ) -> bool:
        status = await self.get_2fa_status(identifier, identifier_type)

        if not status.is_configured:
            self._logger.critical(
                f"2FA-VERIFY: 2FA NOT configured for identifier:{identifier[:16]}... "
                f"Admin access DENIED"
            )
            raise TwoFANotConfiguredError(
                f"2FA must be configured for admin access. "
                f"Identifier {identifier[:16]}... has no 2FA configured."
            )

        self._logger.debug(
            f"2FA-VERIFY: 2FA configured for identifier:{identifier[:16]}... "
            f"method: {status.method.value if status.method else 'unknown'}"
        )

        return True

    async def mark_2fa_verified(
        self,
        identifier: str,
        method: str,
        client_ip: str | None = None,
        identifier_type: str = "auto",
    ) -> bool:
        try:
            from api.certificates.network import cert_ip_binding_manager

            confirmed = await cert_ip_binding_manager.mark_2fa_verified(
                identifier, method, identifier_type
            )
            if confirmed is not True:
                return False

            self._logger.info(
                f"2FA-VERIFY: Marked as verified for identifier:{identifier[:16]}... "
                f"method: {method}"
            )

            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="cert_2fa_verified",
                    ip_address=client_ip,
                    details={
                        "identifier": identifier,
                        "identifier_type": identifier_type,
                        "method": method,
                    },
                    severity="medium",
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (audit_logger emit non-fatal)",
                    exc_info=_audit_exc,
                )

            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="2fa_verified",
                    username="unknown",
                    ip_address=client_ip or "unknown",
                    details={
                        "success": True,
                        "method": f"2fa_{method}",
                        "identifier": identifier[:16],
                    },
                    severity="low",
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (audit_logger emit non-fatal)",
                    exc_info=_audit_exc,
                )

            return True

        except Exception as e:
            self._logger.error(f"2FA-VERIFY: Failed to mark verified: {e}")
            return False


two_fa_manager = TwoFAManager()
