#!/usr/bin/env python3

import asyncio
import errno
import hashlib
import hmac
import os
import secrets
import sys
import time

if sys.platform != "win32":
    import syslog
else:
    syslog = None
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ...auth.constants import KEY_PREFIX_PIN_VALIDATION_SESSION, KEY_PREFIX_SETUP_PIN
from ...core.config import get_config
from ...core.database import db
from ...core.db_utils.constants import TTL_SETUP_PIN, TTL_SETUP_PIN_PREV
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

GENERIC_AUTH_ERROR = "Authentication failed"

PIN_FILE_PATH = Path("/etc/gadnet/setup-pin.txt")


@dataclass
class RateLimitResult:

    is_locked: bool
    message: str
    retry_after: int | None = None
    attempts: int = 0


@dataclass
class PinData:

    pin_hash: str
    generation_id: str
    pin_signature: str
    created_at: str
    expires_at: str


class SetupPINManager:

    PIN_KEY_PREFIX = KEY_PREFIX_SETUP_PIN
    PIN_ATTEMPT_KEY_PREFIX = "setup_pin_attempt:"
    GENERATION_ID_KEY_PREFIX = (
        f"{KEY_PREFIX_SETUP_PIN}generation_id:"
    )

    PIN_LENGTH = 6
    PIN_VALIDITY_SECONDS = TTL_SETUP_PIN
    PIN_RENEWAL_BUFFER = 10
    CLOCK_STEP_SECONDS = 2.0
    MAX_ATTEMPTS = 3
    LOCKOUT_SECONDS = 300

    def __init__(self):
        self._rotation_task: asyncio.Task | None = None
        self._current_setup_id: str | None = None
        self._is_active = False

        self._cached_config = None
        self._config_cache_time: float = 0.0

    @property
    def _config(self):
        now = time.monotonic()
        if self._cached_config is None or (now - self._config_cache_time) > 60:
            self._cached_config = get_config()
            self._config_cache_time = now
        return self._cached_config

    @property
    def _server_secret(self) -> bytes:
        return self._config.security.PIN_HMAC_SECRET.encode(
            "utf-8"
        )  # pylint: disable=no-member

    async def start_pin_rotation(self, setup_id: str) -> None:
        self._current_setup_id = setup_id
        self._is_active = True

        get_module_logger(__name__).info(f"Starting PIN rotation for setup: {setup_id}")

        try:
            while self._is_active and await self._is_setup_active(setup_id):
                pin = await self._generate_new_pin(setup_id)

                self._display_pin_header(pin)

                deadline = time.monotonic() + self.PIN_VALIDITY_SECONDS
                clock_offset = time.time() - time.monotonic()
                while self._is_active:
                    if (
                        abs(time.time() - time.monotonic() - clock_offset)
                        > self.CLOCK_STEP_SECONDS
                    ):
                        get_module_logger(__name__).info(
                            "System clock stepped - issuing a new setup PIN"
                        )
                        break

                    remaining = deadline - time.monotonic()
                    if remaining <= self.PIN_RENEWAL_BUFFER:
                        break

                    if not await self._is_setup_active(setup_id):
                        get_module_logger(__name__).info(
                            "Admin configured detected in PIN rotation — stopping"
                        )
                        return

                    await asyncio.sleep(min(1.0, remaining - self.PIN_RENEWAL_BUFFER))

        except asyncio.CancelledError:
            get_module_logger(__name__).info(
                f"PIN rotation cancelled for setup: {setup_id}"
            )
        except Exception as e:
            get_module_logger(__name__).error(f"PIN rotation error: {e}")
            if self._is_active:
                get_module_logger(__name__).info(
                    "Restarting PIN rotation after error..."
                )
                await asyncio.sleep(5)
                await self.start_pin_rotation(setup_id)
                return
        finally:
            self._is_active = False

    async def stop_pin_rotation(self) -> None:
        self._is_active = False
        if self._rotation_task and not self._rotation_task.done():
            self._rotation_task.cancel()
            try:
                await self._rotation_task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
        self._cleanup_pin_file()
        get_module_logger(__name__).info("PIN rotation stopped")

    async def _is_setup_active(self, setup_id: str) -> bool:
        try:
            from api.network.wireless.setup_ap import setup_ap_manager

            try:
                if await setup_ap_manager.is_admin_configured():
                    return False
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            ap_is_running = setup_ap_manager.ap_info is not None
            if not ap_is_running:
                try:
                    from api.core.database import db as _db

                    stored = await _db.get(setup_ap_manager.setup_ap_info_key)
                    ap_is_running = stored is not None
                except Exception:
                    ap_is_running = True

            return ap_is_running
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to check setup status for {setup_id}: {e} "
                "-- continuing rotation",
                exc_info=True,
            )
            return True

    async def _generate_new_pin(self, setup_id: str) -> str:
        try:
            old_pin_data = await db.get(f"{self.PIN_KEY_PREFIX}{setup_id}")
            old_gen_data = await db.get(f"{self.GENERATION_ID_KEY_PREFIX}{setup_id}")
            if old_pin_data:
                await db.set(
                    f"{self.PIN_KEY_PREFIX}prev:{setup_id}",
                    old_pin_data,
                    expire=TTL_SETUP_PIN_PREV,
                )
            if old_gen_data:
                await db.set(
                    f"{self.GENERATION_ID_KEY_PREFIX}prev:{setup_id}",
                    old_gen_data,
                    expire=TTL_SETUP_PIN_PREV,
                )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        pin_number = secrets.randbelow(10**self.PIN_LENGTH)
        pin = str(pin_number).zfill(self.PIN_LENGTH)

        generation_id = secrets.token_hex(16)

        await db.set(
            f"{self.GENERATION_ID_KEY_PREFIX}{setup_id}",
            {
                "generation_id": generation_id,
                "created_at": datetime.now(UTC).isoformat(),
            },
            expire=self.PIN_VALIDITY_SECONDS + 10,
        )

        signature_data = f"{pin}:{setup_id}:{generation_id}".encode()
        pin_signature = hmac.new(
            self._server_secret, signature_data, hashlib.sha256
        ).hexdigest()

        pepper = self._config.security.PIN_PEPPER
        pin_with_pepper = f"{pin}:{pepper}"
        hmac_secret = (
            os.getenv("ZT_PIN_HMAC_SECRET", "").encode() or self._server_secret
        )
        pin_data = {
            "pin_hash": hmac.new(
                hmac_secret, pin_with_pepper.encode(), hashlib.sha256
            ).hexdigest(),
            "generation_id": generation_id,
            "pin_signature": pin_signature,
            "created_at": datetime.now(UTC).isoformat(),
            "expires_at": (
                datetime.now(UTC) + timedelta(seconds=self.PIN_VALIDITY_SECONDS)
            ).isoformat(),
        }

        await db.set(
            f"{self.PIN_KEY_PREFIX}{setup_id}",
            pin_data,
            expire=self.PIN_VALIDITY_SECONDS,
        )

        get_module_logger(__name__).debug(
            f"Generated new PIN for setup: {setup_id} (gen: {generation_id[:8]}...)"
        )

        await self._write_pin_to_file(pin, self.PIN_VALIDITY_SECONDS)

        return pin

    async def _write_pin_to_file(self, pin: str, validity_seconds: int) -> None:
        try:
            PIN_FILE_PATH.parent.mkdir(parents=True, exist_ok=True)

            hmac_secret = (
                os.getenv("ZT_PIN_HMAC_SECRET", "").encode() or self._server_secret
            )
            pin_hmac = hmac.new(hmac_secret, pin.encode(), hashlib.sha256).hexdigest()

            expires_at = datetime.now(UTC) + timedelta(seconds=validity_seconds)
            formatted_pin = self._format_pin_display(pin)
            content = (
                f"{formatted_pin}\n"
                f"{pin_hmac}\n"
                f"{validity_seconds}\n"
                f"{expires_at.isoformat()}\n"
            )

            def _sync_write_file():
                import shutil

                prev_file = PIN_FILE_PATH.with_name("setup-pin-prev.txt")
                if PIN_FILE_PATH.exists():
                    shutil.copy2(str(PIN_FILE_PATH), str(prev_file))

                temp_file = PIN_FILE_PATH.with_suffix(".tmp")
                fd = os.open(
                    str(temp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
                )
                try:
                    os.write(fd, content.encode("utf-8"))
                finally:
                    os.close(fd)
                os.rename(temp_file, PIN_FILE_PATH)

            await asyncio.to_thread(_sync_write_file)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to write PIN file: {e}", exc_info=True
            )

    def _cleanup_pin_file(self) -> None:
        try:
            if PIN_FILE_PATH.exists():
                PIN_FILE_PATH.unlink()
            prev_file = PIN_FILE_PATH.with_name("setup-pin-prev.txt")
            if prev_file.exists():
                prev_file.unlink()
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to cleanup PIN file: {e}", exc_info=True
            )

    def _format_pin_display(self, pin: str) -> str:
        if len(pin) == 6:
            return f"{pin[:3]} {pin[3:]}"
        return pin

    def _log_pin_to_file(self, formatted_pin: str, seconds_remaining: int) -> None:
        try:
            from ...core.config import _get_system_value

            run_dir = _get_system_value("GADNET_RUN_DIR", "/var/run/gadnet")
            pin_log_path = Path(run_dir) / "setup-pin-display.log"
            pin_log_path.parent.mkdir(parents=True, exist_ok=True)

            timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
            log_content = (
                f"========================================\n"
                f"  SETUP PIN: {formatted_pin}\n"
                f"  Time remaining: {seconds_remaining}s\n"
                f"  Generated: {timestamp}\n"
                f"========================================\n"
            )

            temp_path = pin_log_path.with_suffix(".tmp")
            fd = os.open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, log_content.encode("utf-8"))
            finally:
                os.close(fd)
            os.rename(temp_path, pin_log_path)

        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to write PIN display log: {e}", exc_info=True
            )

    def _display_pin_header(self, pin: str) -> None:
        formatted_pin = self._format_pin_display(pin)

        self._log_pin_to_file(formatted_pin, self.PIN_VALIDITY_SECONDS)

        if syslog is not None:
            syslog.openlog("gadnet", syslog.LOG_PID, syslog.LOG_DAEMON)
            syslog.syslog(
                syslog.LOG_INFO,
                f"[SETUP-PIN] new PIN issued (valid {self.PIN_VALIDITY_SECONDS}s)"
                " - shown on the console",
            )

    async def _display_admin_registered_message(self) -> None:
        if syslog is not None:
            syslog.openlog("gadnet", syslog.LOG_PID, syslog.LOG_DAEMON)
            syslog.syslog(
                syslog.LOG_INFO, "[SETUP] Admin registered - closing PIN display"
            )

        self._log_pin_to_file("REGISTERED", 0)

        _sentinel_path = "/run/gadnet/admin-registered"
        try:
            Path(_sentinel_path).write_text(
                datetime.now(UTC).isoformat() + "\n",
                encoding="utf-8",
            )
        except OSError:
            get_module_logger(__name__).warning(
                "Failed to write admin-registered sentinel: %s",
                _sentinel_path,
                exc_info=True,
            )

        _fifo_path = "/run/gadnet/boot-display.fifo"
        if os.path.exists(_fifo_path):
            for _attempt in range(5):
                try:
                    fd = os.open(_fifo_path, os.O_WRONLY | os.O_NONBLOCK)
                    try:
                        os.write(fd, b"ADMIN_REGISTERED\n")
                    finally:
                        os.close(fd)
                    break
                except OSError as _exc:
                    if _exc.errno == errno.EACCES:
                        get_module_logger(__name__).warning(
                            "boot-display FIFO permission denied — "
                            "check /run/gadnet/ ownership (gadnet group needed)"
                        )
                        break
                    if _exc.errno == errno.ENXIO and _attempt < 4:
                        await asyncio.sleep(0.1 * (2**_attempt))
                    else:
                        get_module_logger(__name__).warning(
                            f"boot-display FIFO write failed (attempt {_attempt + 1}/5): {_exc}"
                        )
        else:
            get_module_logger(__name__).warning(
                "boot-display FIFO not found at %s — ADMIN_REGISTERED not sent",
                _fifo_path,
            )

    async def get_pin_status(self, setup_id: str) -> dict[str, Any] | None:
        try:
            pin_data = await db.get(f"{self.PIN_KEY_PREFIX}{setup_id}")
            if not pin_data:
                return None

            expires_at = datetime.fromisoformat(pin_data["expires_at"])
            remaining = (expires_at - datetime.now(UTC)).total_seconds()

            return {
                "expires_at": expires_at,
                "remaining_seconds": max(0, int(remaining)),
            }
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to get PIN status for setup {setup_id}: {e}", exc_info=True
            )
            return None

    async def _check_rate_limit(self, client_ip: str) -> RateLimitResult:
        attempt_key = f"{self.PIN_ATTEMPT_KEY_PREFIX}{client_ip}"

        try:
            attempt_data = await db.get(attempt_key)
        except Exception as redis_error:
            get_module_logger(__name__).error(
                f"Redis unavailable during rate limit check: {redis_error}",
                exc_info=True,
            )
            return RateLimitResult(
                is_locked=True,
                message="Service temporarily unavailable. Please try again in a moment.",
                retry_after=None,
                attempts=0,
            )

        if not attempt_data:
            return RateLimitResult(is_locked=False, message="", attempts=0)

        attempts = attempt_data.get("attempts", 0)
        locked_until = attempt_data.get("locked_until")

        if locked_until:
            locked_until_dt = datetime.fromisoformat(locked_until)
            if datetime.now(UTC) < locked_until_dt:
                remaining = int((locked_until_dt - datetime.now(UTC)).total_seconds())
                get_module_logger(__name__).warning(
                    f"PIN validation blocked for IP: {client_ip}"
                )
                return RateLimitResult(
                    is_locked=True,
                    message=f"Too many attempts. Please wait {remaining} seconds.",
                    retry_after=remaining,
                    attempts=attempts,
                )

        return RateLimitResult(is_locked=False, message="", attempts=attempts)

    async def _get_and_validate_pin_data(self, setup_id: str) -> PinData | None:
        try:
            pin_data = await db.get(f"{self.PIN_KEY_PREFIX}{setup_id}")
        except Exception as redis_error:
            get_module_logger(__name__).error(
                f"Redis unavailable during PIN validation: {redis_error}", exc_info=True
            )
            return None

        if not pin_data:
            get_module_logger(__name__).warning(f"PIN not found for setup: {setup_id}")
            return None

        expires_at = datetime.fromisoformat(pin_data["expires_at"])
        if datetime.now(UTC) > expires_at:
            get_module_logger(__name__).warning(f"PIN expired for setup: {setup_id}")
            return None

        return PinData(
            pin_hash=pin_data["pin_hash"],
            generation_id=pin_data.get("generation_id", ""),
            pin_signature=pin_data.get("pin_signature", ""),
            created_at=pin_data["created_at"],
            expires_at=pin_data["expires_at"],
        )

    async def _get_prev_pin_data(self, setup_id: str) -> PinData | None:
        try:
            prev_data = await db.get(f"{self.PIN_KEY_PREFIX}prev:{setup_id}")
            prev_gen = await db.get(f"{self.GENERATION_ID_KEY_PREFIX}prev:{setup_id}")
            if not prev_data or not prev_gen:
                return None
            stored_gen = prev_data.get("generation_id", "")
            current_gen = prev_gen.get("generation_id", "")
            if not stored_gen or not current_gen:
                return None
            if not secrets.compare_digest(stored_gen, current_gen):
                return None
            expires_at = datetime.fromisoformat(prev_data["expires_at"])
            if datetime.now(UTC) > expires_at:
                return None
            return PinData(
                pin_hash=prev_data["pin_hash"],
                generation_id=stored_gen,
                pin_signature=prev_data.get("pin_signature", ""),
                created_at=prev_data.get("created_at", ""),
                expires_at=prev_data.get("expires_at", ""),
            )
        except Exception:
            return None

    async def _verify_generation_id(self, setup_id: str, stored_gen_id: str) -> bool:
        try:
            current_gen_data = await db.get(
                f"{self.GENERATION_ID_KEY_PREFIX}{setup_id}"
            )
            current_gen_id = (
                current_gen_data.get("generation_id", "") if current_gen_data else ""
            )
        except Exception as redis_error:
            get_module_logger(__name__).error(
                f"Redis unavailable during generation_id check: {redis_error}",
                exc_info=True,
            )
            return False

        dummy_value = secrets.token_hex(16)
        compare_stored = stored_gen_id or dummy_value
        compare_current = current_gen_id or dummy_value

        ids_match = secrets.compare_digest(str(compare_stored), str(compare_current))

        if not stored_gen_id or not current_gen_id or not ids_match:
            return False

        return True

    def _verify_pin_hash(self, entered_pin: str, stored_hash: str) -> bool:
        pepper = self._config.security.PIN_PEPPER
        entered_with_pepper = f"{entered_pin}:{pepper}"
        hmac_secret = (
            os.getenv("ZT_PIN_HMAC_SECRET", "").encode() or self._server_secret
        )
        entered_hash = hmac.new(
            hmac_secret, entered_with_pepper.encode(), hashlib.sha256
        ).hexdigest()

        return secrets.compare_digest(entered_hash, stored_hash)

    def _verify_hmac_signature(
        self, entered_pin: str, setup_id: str, pin_data: PinData
    ) -> bool:
        stored_signature = pin_data.pin_signature
        if not stored_signature:
            get_module_logger(__name__).critical(
                f"SECURITY: PIN data missing signature for setup {setup_id} - "
                f"possible data corruption or tampering"
            )
            return False

        expected_signature_data = (
            f"{entered_pin}:{setup_id}:{pin_data.generation_id}".encode()
        )
        expected_signature = hmac.new(
            self._server_secret, expected_signature_data, hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(expected_signature, stored_signature):
            get_module_logger(__name__).critical(
                f"SECURITY CRITICAL: PIN signature mismatch for setup {setup_id} - "
                f"POSSIBLE REDIS TAMPERING ATTACK!"
            )
            return False

        return True

    async def _handle_failed_attempt(
        self, client_ip: str
    ) -> tuple[bool, str, int | None]:
        attempt_key = f"{self.PIN_ATTEMPT_KEY_PREFIX}{client_ip}"

        attempts = await db.incr(attempt_key)

        if attempts is None:
            get_module_logger(__name__).warning(
                f"Atomic incr failed for {attempt_key} - using conservative rate limit"
            )
            attempts = self.MAX_ATTEMPTS

        if attempts == 1:
            await db.expire(attempt_key, self.LOCKOUT_SECONDS)

        if attempts >= self.MAX_ATTEMPTS:
            locked_until = (
                datetime.now(UTC) + timedelta(seconds=self.LOCKOUT_SECONDS)
            ).isoformat()
            await db.set(
                attempt_key,
                {"attempts": attempts, "locked_until": locked_until},
                expire=self.LOCKOUT_SECONDS,
            )
            get_module_logger(__name__).warning(
                f"PIN locked for IP {client_ip} - max attempts exceeded"
            )
            return (
                False,
                "Too many failed attempts. Locked for 5 minutes.",
                self.LOCKOUT_SECONDS,
            )

        remaining = self.MAX_ATTEMPTS - attempts
        get_module_logger(__name__).warning(
            f"Invalid PIN from {client_ip} - {remaining} attempts remaining"
        )
        return False, GENERIC_AUTH_ERROR, None

    async def _create_validation_session(
        self, setup_id: str, client_ip: str
    ) -> tuple[bool, str, None]:
        attempt_key = f"{self.PIN_ATTEMPT_KEY_PREFIX}{client_ip}"
        await db.delete(attempt_key)

        get_module_logger(__name__).info(
            f"PIN validated successfully for setup: {setup_id} (verified signature)"
        )

        session_token = secrets.token_urlsafe(32)

        validation_session = {
            "setup_id": setup_id,
            "validated": True,
            "validated_at": datetime.now(UTC).isoformat(),
            "validated_ip": client_ip,
            "session_token": session_token,
        }

        await db.set(
            f"{KEY_PREFIX_PIN_VALIDATION_SESSION}{setup_id}",
            validation_session,
            expire=self._config.security.SETUP_VALIDATION_SESSION_TTL_SECONDS,
        )

        await db.delete(f"{self.PIN_KEY_PREFIX}{setup_id}")
        await db.delete(f"{self.GENERATION_ID_KEY_PREFIX}{setup_id}")

        get_module_logger(__name__).info(
            f"PIN consumed and session created for setup: {setup_id}"
        )

        return True, "PIN verified successfully", None

    async def validate_pin(
        self, setup_id: str, entered_pin: str, client_ip: str
    ) -> tuple[bool, str, int | None]:
        rate_result = await self._check_rate_limit(client_ip)
        if rate_result.is_locked:
            return False, rate_result.message, rate_result.retry_after

        pin_data = await self._get_and_validate_pin_data(setup_id)
        if not pin_data:
            return False, GENERIC_AUTH_ERROR, None

        gen_valid = await self._verify_generation_id(setup_id, pin_data.generation_id)
        if not gen_valid:
            prev_pin_data = await self._get_prev_pin_data(setup_id)
            if prev_pin_data:
                pin_data = prev_pin_data
                gen_valid = True

        if not gen_valid:
            get_module_logger(__name__).warning(
                f"PIN generation mismatch for setup {setup_id} from {client_ip} - "
                f"possible replay attack or old PIN"
            )
            return False, GENERIC_AUTH_ERROR, None

        if (
            not entered_pin
            or not entered_pin.isdigit()
            or len(entered_pin) != self.PIN_LENGTH
        ):
            get_module_logger(__name__).warning(
                f"Invalid PIN format for setup: {setup_id}"
            )
            return await self._handle_failed_attempt(client_ip)

        if not self._verify_pin_hash(entered_pin, pin_data.pin_hash):
            return await self._handle_failed_attempt(client_ip)

        if not self._verify_hmac_signature(entered_pin, setup_id, pin_data):
            return False, GENERIC_AUTH_ERROR, None

        return await self._create_validation_session(setup_id, client_ip)

    async def is_pin_validated(self, setup_id: str) -> bool:
        session_data = await db.get(f"{KEY_PREFIX_PIN_VALIDATION_SESSION}{setup_id}")
        if not session_data:
            return False

        if not session_data.get("validated", False):
            return False

        validated_at = session_data.get("validated_at")
        if validated_at:
            try:
                validated_time = datetime.fromisoformat(validated_at)
                if datetime.now(UTC) > validated_time + timedelta(minutes=5):
                    get_module_logger(__name__).warning(
                        f"PIN validation session expired for setup: {setup_id}"
                    )
                    return False
            except (ValueError, TypeError) as e:
                get_module_logger(__name__).warning(
                    f"Invalid validated_at format for setup {setup_id}: {e}"
                )
                return False

        return True

    async def get_validated_ip(self, setup_id: str) -> str | None:
        session_data = await self.get_validation_session(setup_id)
        if not session_data:
            return None
        return session_data.get("validated_ip")

    async def get_validation_session(self, setup_id: str) -> dict[str, Any] | None:
        try:
            session_data = await db.get(
                f"{KEY_PREFIX_PIN_VALIDATION_SESSION}{setup_id}"
            )
            if session_data:
                return session_data
        except Exception as e:
            get_module_logger(__name__).debug(f"Redis session lookup failed: {e}")

        from ...network.captive_portal.pin_storage import is_valid_setup_id

        if not is_valid_setup_id(setup_id):
            return None
        try:
            session_file = Path("/etc/gadnet/pin-sessions") / f"{setup_id}.txt"
            if session_file.exists():
                content = session_file.read_text().strip().split("\n")
                if len(content) >= 3:
                    session_token = content[0].strip()
                    validated_at = content[1].strip()
                    validated_ip = content[2].strip()

                    try:
                        validated_time = datetime.fromisoformat(validated_at)
                        _ttl = (
                            self._config.security.SETUP_VALIDATION_SESSION_TTL_SECONDS
                        )
                        if datetime.now(UTC) > validated_time + timedelta(seconds=_ttl):
                            get_module_logger(__name__).warning(
                                f"File-based session expired for {setup_id}"
                            )
                            session_file.unlink()
                            return None
                    except (ValueError, TypeError):
                        get_module_logger(__name__).warning(
                            f"Invalid validated_at in file session for {setup_id}"
                        )
                        return None

                    return {
                        "setup_id": setup_id,
                        "validated": True,
                        "session_token": session_token,
                        "validated_at": validated_at,
                        "validated_ip": validated_ip,
                        "source": "file",
                    }
        except Exception as e:
            get_module_logger(__name__).debug(f"File session lookup failed: {e}")

        return None

    @staticmethod
    def build_validation_response(
        success: bool,
        message: str,
        setup_id: str,
        retry_after: int | None = None,
        redirect_url_template: str = "/admin/setup/{setup_id}?pin_validated=1",
    ) -> tuple[dict, int]:
        if success:
            return {
                "success": True,
                "message": message,
                "redirect_url": redirect_url_template.format(setup_id=setup_id),
            }, 200
        response_data = {"success": False, "message": message}
        if retry_after:
            response_data["retry_after"] = retry_after
        status_code = 429 if retry_after else 400
        return response_data, status_code

    async def cleanup(self, setup_id: str) -> None:
        await db.delete(f"{self.PIN_KEY_PREFIX}{setup_id}")
        await db.delete(f"{self.GENERATION_ID_KEY_PREFIX}{setup_id}")

        from ...network.captive_portal.pin_storage import is_valid_setup_id

        if not is_valid_setup_id(setup_id):
            return
        try:
            session_file = Path("/etc/gadnet/pin-sessions") / f"{setup_id}.txt"
            if session_file.exists():
                session_file.unlink()
                get_module_logger(__name__).debug(
                    f"Deleted file-based session for setup: {setup_id}"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to delete file session: {e}", exc_info=True
            )

        get_module_logger(__name__).info(
            f"Cleaned up PIN data and generation_id for setup: {setup_id}"
        )


setup_pin_manager = SetupPINManager()
