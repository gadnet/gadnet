#!/usr/bin/env python3

import asyncio
import hashlib
import secrets
import weakref
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ...core.database import db
from ...core.db_utils.bytes_json import sync_values_equal
from ...infrastructure.logging.logger_factory import get_logger

_PIN_LOCKS: "weakref.WeakValueDictionary[str, asyncio.Lock]" = (
    weakref.WeakValueDictionary()
)


@dataclass
class PINValidationResult:

    is_valid: bool
    error_message: str | None = None
    attempts: int = 0
    is_locked: bool = False
    locked_until: datetime | None = None
    remaining_seconds: int = 0
    username: str | None = None
    is_revoked: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class _PINAttemptContext:

    pin_key: str
    identifier: str
    client_ip: str
    caller_bound: bool
    event_prefix: str
    bruteforce_event: str
    username: str | None
    legacy_sha256: bool


class PINValidator:

    LOCKOUT_THRESHOLD_MINOR = 3
    LOCKOUT_THRESHOLD_MAJOR = 7
    LOCKOUT_THRESHOLD_REVOKE = 10

    LOCKOUT_MINOR_MINUTES = 5
    LOCKOUT_MAJOR_MINUTES = 30
    LOCKOUT_REVOKE_DAYS = 365
    LOCKOUT_UNBOUND_HOURS = 24

    def __init__(self):
        self._logger = get_logger(__name__)

    async def validate_certificate_pin(
        self,
        identifier: str,
        entered_pin: str,
        client_ip: str,
        identifier_type: str = "auto",
        correlation_id: str | None = None,
        caller_bound: bool = True,
    ) -> PINValidationResult:
        del correlation_id

        pin_data = None
        pin_key = None

        if identifier_type == "uuid":
            pin_key = f"cert_pin:device:{identifier}"
            pin_data = await db.get(pin_key)
        elif identifier_type == "cert":
            pin_key = f"cert_pin:{identifier}"
            pin_data = await db.get(pin_key)
        else:
            if "-" in identifier and len(identifier) == 36:
                pin_key = f"cert_pin:device:{identifier}"
                pin_data = await db.get(pin_key)

            if not pin_data:
                pin_key = f"cert_pin:{identifier}"
                pin_data = await db.get(pin_key)

        return await self._validate_pin_record(
            pin_key=pin_key,
            pin_data=pin_data,
            identifier=identifier,
            entered_pin=entered_pin,
            client_ip=client_ip,
            caller_bound=caller_bound,
        )

    async def validate_member_certificate_pin(
        self,
        serial: str,
        entered_pin: str,
        client_ip: str,
        correlation_id: str | None = None,
    ) -> PINValidationResult:
        del correlation_id
        pin_key = f"member_cert_pin:{serial}"
        pin_data = await db.get(pin_key) if serial else None
        return await self._validate_pin_record(
            pin_key=pin_key,
            pin_data=pin_data if isinstance(pin_data, dict) else None,
            identifier=serial,
            entered_pin=entered_pin,
            client_ip=client_ip,
            caller_bound=False,
            event_prefix="member_certificate_pin",
            bruteforce_event="member_certificate_pin_bruteforce",
        )

    async def _validate_pin_record(
        self,
        *,
        pin_key: str,
        pin_data: dict | None,
        identifier: str,
        entered_pin: str,
        client_ip: str,
        caller_bound: bool,
        event_prefix: str = "certificate_pin",
        bruteforce_event: str = "certificate_pin_bruteforce_unbound",
    ) -> PINValidationResult:
        lock = _PIN_LOCKS.get(pin_key)
        if lock is None:
            lock = asyncio.Lock()
            _PIN_LOCKS[pin_key] = lock
        async with lock:
            if pin_key and pin_data:
                pin_data = await self._read_confirmed_pin_state(pin_key)
                if pin_data is None:
                    return PINValidationResult(
                        is_valid=False, error_message="PIN state unavailable"
                    )
            return await self._validate_pin_record_locked(
                pin_key=pin_key,
                pin_data=pin_data,
                identifier=identifier,
                entered_pin=entered_pin,
                client_ip=client_ip,
                caller_bound=caller_bound,
                event_prefix=event_prefix,
                bruteforce_event=bruteforce_event,
            )

    async def _read_confirmed_pin_state(self, pin_key: str) -> dict | None:
        try:
            records = await db.read_durable_records(pin_key)
            if not isinstance(records, tuple) or len(records) != 2:
                return None
            live, saved = records
            if (
                not isinstance(live, dict)
                or not live
                or not isinstance(saved, dict)
                or not sync_values_equal(live, saved)
            ):
                return None
            return deepcopy(live)
        except Exception as exc:
            self._logger.error(
                "PIN-VALID: PIN state read failed (%s)", type(exc).__name__
            )
            return None

    async def _persist_pin_state(
        self, pin_key: str, pin_data: dict, expected_state: dict
    ) -> bool:
        try:
            if (
                await db.replace_matching_durable(pin_key, expected_state, pin_data)
                is True
            ):
                return True
        except Exception as exc:
            self._logger.error(
                "PIN-VALID: PIN state persistence failed (%s)", type(exc).__name__
            )
            return False
        self._logger.error("PIN-VALID: PIN state persistence unconfirmed")
        return False

    def _check_pin_lockout(
        self, pin_data: dict, identifier: str
    ) -> PINValidationResult | None:
        username = pin_data.get("username")
        attempts = pin_data.get("attempts", 0)
        locked_until = pin_data.get("locked_until")
        try:
            if type(attempts) is not int or attempts < 0:
                raise ValueError("Invalid PIN attempt counter")
            if locked_until is None:
                return None
            if not isinstance(locked_until, str):
                raise ValueError("Invalid PIN lockout timestamp")
            locked_time = datetime.fromisoformat(locked_until)
            if locked_time.utcoffset() is None:
                raise ValueError("PIN lockout timestamp requires a timezone")
        except (ValueError, TypeError):
            self._logger.error("PIN-VALID: Invalid PIN lockout metadata")
            return PINValidationResult(
                is_valid=False,
                error_message="PIN configuration error",
                username=username,
            )

        now = datetime.now(UTC)
        if now < locked_time:
            self._logger.warning(
                "PIN-VALID: Certificate %s... is locked until %s",
                identifier[:16],
                locked_until,
            )
            return PINValidationResult(
                is_valid=False,
                error_message="Too many failed attempts",
                is_locked=True,
                locked_until=locked_time,
                remaining_seconds=int((locked_time - now).total_seconds()),
                attempts=attempts,
                username=username,
            )
        pin_data["locked_until"] = None
        return None

    async def _prepare_pin_record(
        self, pin_data: dict | None, identifier: str, client_ip: str
    ) -> tuple[dict, dict] | PINValidationResult:
        cert_serial = identifier
        if not pin_data:
            self._logger.warning(
                f"PIN-VALID: PIN data not found for certificate {cert_serial[:16]}... from {client_ip}"
            )
            await asyncio.sleep(0.1)
            return PINValidationResult(
                is_valid=False,
                error_message="Certificate not found or PIN not configured",
            )
        username = pin_data.get("username")
        if pin_data.get("status") == "revoked":
            self._logger.warning(
                f"PIN-VALID: Attempt to use revoked certificate {cert_serial[:16]}... from {client_ip}"
            )
            return PINValidationResult(
                is_valid=False,
                error_message="Certificate has been revoked",
                is_revoked=True,
                username=username,
            )
        expected_state = deepcopy(pin_data)
        lockout = self._check_pin_lockout(pin_data, identifier)
        if lockout is not None:
            return lockout
        return (pin_data, expected_state)

    async def _record_failed_pin(
        self, context: _PINAttemptContext, pin_data: dict, expected_state: dict
    ) -> PINValidationResult:
        attempts = pin_data.get("attempts", 0) + 1
        pin_data["attempts"] = attempts
        if attempts >= self.LOCKOUT_THRESHOLD_REVOKE and (not context.caller_bound):
            pin_data["locked_until"] = (
                datetime.now(UTC) + timedelta(hours=self.LOCKOUT_UNBOUND_HOURS)
            ).isoformat()
        elif attempts >= self.LOCKOUT_THRESHOLD_REVOKE:
            pin_data["locked_until"] = (
                datetime.now(UTC) + timedelta(days=self.LOCKOUT_REVOKE_DAYS)
            ).isoformat()
            pin_data["status"] = "revoked"
        elif attempts >= self.LOCKOUT_THRESHOLD_MAJOR:
            pin_data["locked_until"] = (
                datetime.now(UTC) + timedelta(minutes=self.LOCKOUT_MAJOR_MINUTES)
            ).isoformat()
        elif attempts >= self.LOCKOUT_THRESHOLD_MINOR:
            pin_data["locked_until"] = (
                datetime.now(UTC) + timedelta(minutes=self.LOCKOUT_MINOR_MINUTES)
            ).isoformat()
        if not await self._persist_pin_state(context.pin_key, pin_data, expected_state):
            return PINValidationResult(
                is_valid=False,
                error_message="PIN state persistence unavailable",
                username=context.username,
            )
        await self._publish_pin_failure(context, pin_data, attempts)
        return PINValidationResult(
            is_valid=False,
            error_message="Invalid PIN",
            attempts=attempts,
            username=context.username,
            is_revoked=pin_data.get("status") == "revoked",
        )

    async def _publish_pin_failure(
        self, context: _PINAttemptContext, pin_data: dict, attempts: int
    ) -> None:
        if attempts >= self.LOCKOUT_THRESHOLD_REVOKE and (not context.caller_bound):
            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type=context.bruteforce_event,
                    username=context.username or "unknown",
                    ip_address=context.client_ip,
                    details={
                        "serial": context.identifier[:16],
                        "attempts": attempts,
                        "locked_hours": self.LOCKOUT_UNBOUND_HOURS,
                    },
                    severity="high",
                )
            except Exception as log_err:
                self._logger.debug(f"Failed to log security event: {log_err}")
        log_state = (
            self._logger.critical
            if attempts >= self.LOCKOUT_THRESHOLD_REVOKE
            else self._logger.warning
        )
        log_state(
            "PIN-VALID: Failed PIN state persisted (attempt %s, revoked %s, locked %s)",
            attempts,
            pin_data.get("status") == "revoked",
            bool(pin_data.get("locked_until")),
        )
        self._logger.warning(
            f"PIN-VALID: Invalid PIN for identifier {context.identifier[:16]}... from {context.client_ip} (attempt {attempts})"
        )
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=(
                    "certificate_pin_failed"
                    if context.event_prefix == "certificate_pin"
                    else f"{context.event_prefix}_failed"
                ),
                username=context.username or "unknown",
                ip_address=context.client_ip,
                details={
                    "serial": context.identifier[:16],
                    "attempts": attempts,
                    "method": context.event_prefix,
                    "success": False,
                },
                severity="medium",
            )
        except Exception as log_err:
            self._logger.debug(f"Failed to log security event: {log_err}")
        await self._notify_admin_pin_failure(context, pin_data, attempts)

    async def _notify_admin_pin_failure(
        self, context: _PINAttemptContext, pin_data: dict, attempts: int
    ) -> None:
        if context.event_prefix == "certificate_pin":
            from api.auth.services.admin_alerts import announce_admin_auth_failure

            if pin_data.get("status") == "revoked":
                outcome = "the certificate was revoked"
            elif pin_data.get("locked_until"):
                outcome = "the certificate PIN is locked for a while"
            else:
                outcome = "not locked yet"
            await announce_admin_auth_failure(
                context.username,
                client_ip=context.client_ip,
                reason=f"Wrong certificate PIN, attempt {attempts}: {outcome}"
                + ("" if context.caller_bound else " - from an unbound address"),
            )

    async def _publish_verified_pin(
        self, context: _PINAttemptContext, pin_data: dict, expected_state: dict
    ) -> PINValidationResult:
        if not await self._persist_pin_state(context.pin_key, pin_data, expected_state):
            return PINValidationResult(
                is_valid=False,
                error_message="PIN state persistence unavailable",
                username=context.username,
            )
        if context.legacy_sha256:
            self._logger.info(
                f"PIN-VALID: upgraded PIN hash to Argon2id for {context.identifier[:16]}..."
            )
        self._logger.info(
            f"PIN-VALID: PIN verified for identifier {context.identifier[:16]}... from {context.client_ip}"
        )
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=(
                    "certificate_pin_success"
                    if context.event_prefix == "certificate_pin"
                    else f"{context.event_prefix}_success"
                ),
                username=context.username or "unknown",
                ip_address=context.client_ip,
                details={
                    "serial": context.identifier[:16],
                    "method": context.event_prefix,
                    "success": True,
                },
                severity="low",
            )
        except Exception as log_err:
            self._logger.debug(f"Failed to log security event: {log_err}")
        return PINValidationResult(is_valid=True, username=context.username)

    async def _validate_pin_record_locked(
        self,
        *,
        pin_key: str,
        pin_data: dict | None,
        identifier: str,
        entered_pin: str,
        client_ip: str,
        caller_bound: bool,
        event_prefix: str,
        bruteforce_event: str,
    ) -> PINValidationResult:
        prepared = await self._prepare_pin_record(pin_data, identifier, client_ip)
        if isinstance(prepared, PINValidationResult):
            return prepared
        pin_data, expected_state = prepared
        username = pin_data.get("username")
        cert_serial = identifier
        from ...infrastructure.security.crypto_utils import (
            hash_password_async,
            verify_password_async,
        )

        stored_hash = pin_data.get("pin_hash", "")
        stored_salt = pin_data.get("pin_salt", "")
        pin_is_legacy_sha256 = bool(stored_hash) and (
            not stored_hash.startswith("$argon2")
        )
        if not stored_hash or (pin_is_legacy_sha256 and (not stored_salt)):
            self._logger.error(
                f"PIN-VALID: Invalid PIN data for certificate {cert_serial[:16]}..."
            )
            return PINValidationResult(
                is_valid=False,
                error_message="PIN configuration error",
                username=username,
            )
        if pin_is_legacy_sha256:
            entered_hash = hashlib.sha256(
                (entered_pin + stored_salt).encode()
            ).hexdigest()
            pin_ok = secrets.compare_digest(entered_hash, stored_hash)
        else:
            pin_ok = await verify_password_async(entered_pin, stored_hash)
        context = _PINAttemptContext(
            pin_key=pin_key,
            identifier=identifier,
            client_ip=client_ip,
            caller_bound=caller_bound,
            event_prefix=event_prefix,
            bruteforce_event=bruteforce_event,
            username=username,
            legacy_sha256=pin_is_legacy_sha256,
        )
        if not pin_ok:
            return await self._record_failed_pin(context, pin_data, expected_state)
        pin_data["attempts"] = 0
        pin_data["locked_until"] = None
        pin_data["last_verified"] = datetime.now(UTC).isoformat()
        pin_data["last_verified_ip"] = client_ip
        if pin_is_legacy_sha256:
            pin_data["pin_hash"] = await hash_password_async(entered_pin)
            pin_data.pop("pin_salt", None)
        return await self._publish_verified_pin(context, pin_data, expected_state)

    async def get_pin_status(
        self, identifier: str, identifier_type: str = "auto"
    ) -> dict | None:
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

        if not pin_data:
            return None

        return {
            "configured": True,
            "username": pin_data.get("username"),
            "created_at": pin_data.get("created_at"),
            "attempts": pin_data.get("attempts", 0),
            "is_locked": pin_data.get("locked_until") is not None,
            "is_revoked": pin_data.get("status") == "revoked",
        }


pin_validator = PINValidator()
