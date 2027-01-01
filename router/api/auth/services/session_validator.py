#!/usr/bin/env python3

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from api.infrastructure.logging.logger_factory import get_module_logger

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_logger

_audit_silent_logger = get_module_logger(__name__)


@dataclass
class SessionValidationResult:

    is_valid: bool
    error_message: str | None = None
    session_data: dict[str, Any] | None = None
    username: str | None = None
    setup_data: dict[str, Any] | None = None


class SessionTokenValidator:

    DEFAULT_TIMEOUT_WEBAUTHN = 5
    DEFAULT_TIMEOUT_CERTIFICATE = 10

    def __init__(self):
        self._logger = get_logger(__name__)

    async def validate_session_token(
        self,
        setup_id: str,
        session_token: str,
        client_ip: str,
        session_timeout_minutes: int = 10,
        verify_ip: bool = False,
        load_setup_data: bool = False,
    ) -> SessionValidationResult:
        from api.infrastructure.setup import setup_pin_manager

        validation_session = await setup_pin_manager.get_validation_session(setup_id)

        if not validation_session:
            self._logger.warning(
                f"SESSION-VALID: Session not found for setup {setup_id} from {client_ip}"
            )
            return SessionValidationResult(
                is_valid=False, error_message="Session expired or invalid"
            )

        stored_token = validation_session.get("session_token", "")

        if not stored_token or not secrets.compare_digest(session_token, stored_token):
            self._logger.warning(
                f"SESSION-VALID: Invalid session token for setup {setup_id} from {client_ip}"
            )
            return SessionValidationResult(
                is_valid=False, error_message="Invalid session token"
            )

        validated_at = validation_session.get("validated_at")
        if validated_at:
            try:
                validated_time = datetime.fromisoformat(validated_at)
                if datetime.now(UTC) > validated_time + timedelta(
                    minutes=session_timeout_minutes
                ):
                    self._logger.warning(
                        f"SESSION-VALID: Session expired for setup {setup_id} "
                        f"(validated {session_timeout_minutes}+ min ago)"
                    )
                    return SessionValidationResult(
                        is_valid=False, error_message="Session expired"
                    )
            except (ValueError, TypeError) as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        if verify_ip:
            validated_ip = validation_session.get("validated_ip")
            if validated_ip:
                compare_ip = client_ip
                if (
                    validation_session.get("source") == "file"
                    or len(validated_ip) == 64
                ):
                    compare_ip = hashlib.sha256(client_ip.encode()).hexdigest()
                if validated_ip != compare_ip:
                    self._logger.warning(
                        f"SESSION-VALID: IP mismatch for setup {setup_id}: "
                        f"expected {validated_ip}, got {compare_ip}"
                    )

        username = validation_session.get("username")

        setup_data = None
        if load_setup_data:
            setup_data = await db.get(f"setup_challenge:{setup_id}")
            if setup_data:
                if not username:
                    username = setup_data.get("admin_username")

        self._logger.debug(
            f"SESSION-VALID: Session validated for setup {setup_id}, "
            f"user: {username}, IP: {client_ip}"
        )

        return SessionValidationResult(
            is_valid=True,
            session_data=validation_session,
            username=username,
            setup_data=setup_data,
        )

    async def validate_for_webauthn(
        self, setup_id: str, session_token: str, client_ip: str
    ) -> SessionValidationResult:
        return await self.validate_session_token(
            setup_id=setup_id,
            session_token=session_token,
            client_ip=client_ip,
            session_timeout_minutes=self.DEFAULT_TIMEOUT_WEBAUTHN,
            verify_ip=False,
            load_setup_data=True,
        )

    async def validate_for_certificate(
        self, setup_id: str, session_token: str, client_ip: str
    ) -> SessionValidationResult:
        return await self.validate_session_token(
            setup_id=setup_id,
            session_token=session_token,
            client_ip=client_ip,
            session_timeout_minutes=self.DEFAULT_TIMEOUT_CERTIFICATE,
            verify_ip=False,
            load_setup_data=True,
        )


session_validator = SessionTokenValidator()
