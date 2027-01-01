import hashlib
import hmac as hmac_mod
import os
import re
import secrets
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from ...i18n import _
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

try:
    import fcntl

    HAS_FCNTL = True
except ImportError:
    HAS_FCNTL = False

logger = get_module_logger(__name__)

PIN_FILE_PATH = Path("/etc/gadnet/setup-pin.txt")
PIN_ATTEMPTS_DIR = Path("/etc/gadnet/pin-attempts")
PIN_VALIDATION_SESSION_DIR = Path("/etc/gadnet/pin-sessions")
from api.core.config import _get_system_value

MAX_PIN_ATTEMPTS = _get_system_value("CAPTIVE_PIN_MAX_ATTEMPTS", 3, int)
PIN_LOCKOUT_SECONDS = _get_system_value("CAPTIVE_PIN_LOCKOUT_SECONDS", 300, int)
SESSION_EXPIRY_SECONDS = _get_system_value(
    "CAPTIVE_PIN_SESSION_EXPIRY_SECONDS", 3600, int
)
VALIDATED_IPS_DIR = Path("/etc/gadnet/validated-ips")
VALIDATED_IP_TTL_SECONDS = 3600
CAPTIVE_RELEASED_IPS_DIR = Path("/etc/gadnet/captive-released-ips")
CAPTIVE_RELEASED_IP_TTL_SECONDS = 3600

SETUP_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{16,64}")


def is_valid_setup_id(setup_id: object) -> bool:
    return (
        isinstance(setup_id, str) and SETUP_ID_PATTERN.fullmatch(setup_id) is not None
    )


def _active_setup_id() -> str | None:
    try:
        from ..wireless.setup_ap import setup_ap_manager

        info = setup_ap_manager.ap_info
        return str(info.setup_id) if info and info.setup_id else None
    except Exception:
        return None


def setup_id_is_acceptable(setup_id: object) -> bool:
    if not is_valid_setup_id(setup_id):
        return False
    active = _active_setup_id()
    if active is None:
        return True
    return secrets.compare_digest(active.encode(), str(setup_id).encode())


_last_cleanup_time: float = 0.0
_CLEANUP_INTERVAL_SECONDS: int = 60
_cleanup_lock = threading.Lock()


def _write_file_secure(file_path: Path, content: str) -> None:
    temp_file = file_path.with_suffix(".tmp")
    fd = os.open(str(temp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    os.rename(temp_file, file_path)


def _cleanup_expired_files() -> None:
    global _last_cleanup_time
    now = time.time()

    with _cleanup_lock:
        if now - _last_cleanup_time < _CLEANUP_INTERVAL_SECONDS:
            return
        _last_cleanup_time = now

    try:
        if PIN_ATTEMPTS_DIR.exists():
            for attempt_file in PIN_ATTEMPTS_DIR.glob("*.txt"):
                try:
                    content = attempt_file.read_text().strip().split("\n")
                    if len(content) >= 2:
                        locked_until = float(content[1])
                        if locked_until > 0 and locked_until <= now:
                            attempt_file.unlink()
                    else:
                        attempt_file.unlink()
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )
    except Exception as e:
        logger.debug(f"Attempts cleanup error: {e}")

    try:
        if PIN_VALIDATION_SESSION_DIR.exists():
            for session_file in PIN_VALIDATION_SESSION_DIR.glob("*.txt"):
                try:
                    content = session_file.read_text().strip().split("\n")
                    if len(content) >= 2:
                        validated_at_str = content[1].strip()
                        validated_at = datetime.fromisoformat(validated_at_str)
                        age_seconds = (datetime.now(UTC) - validated_at).total_seconds()
                        if age_seconds > SESSION_EXPIRY_SECONDS:
                            session_file.unlink()
                            logger.debug(
                                f"Cleaned up expired session: {session_file.name}"
                            )
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )
    except Exception as e:
        logger.debug(f"Sessions cleanup error: {e}")

    try:
        if VALIDATED_IPS_DIR.exists():
            for ip_file in VALIDATED_IPS_DIR.glob("*.txt"):
                try:
                    content = ip_file.read_text().strip().splitlines()
                    if not content:
                        ip_file.unlink()
                        continue
                    validated_at = datetime.fromisoformat(content[0].strip())
                    age_seconds = (datetime.now(UTC) - validated_at).total_seconds()
                    if age_seconds > VALIDATED_IP_TTL_SECONDS:
                        ip_file.unlink()
                        logger.debug(f"Cleaned up expired validated IP: {ip_file.name}")
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )
    except Exception as e:
        logger.debug(f"Validated IPs cleanup error: {e}")

    try:
        if CAPTIVE_RELEASED_IPS_DIR.exists():
            for ip_file in CAPTIVE_RELEASED_IPS_DIR.glob("*.txt"):
                try:
                    content = ip_file.read_text().strip().splitlines()
                    if not content:
                        ip_file.unlink()
                        continue
                    released_at = datetime.fromisoformat(content[0].strip())
                    age_seconds = (datetime.now(UTC) - released_at).total_seconds()
                    if age_seconds > CAPTIVE_RELEASED_IP_TTL_SECONDS:
                        ip_file.unlink()
                        logger.debug(
                            f"Cleaned up expired captive-released IP: {ip_file.name}"
                        )
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )
    except Exception as e:
        logger.debug(f"Captive-released IPs cleanup error: {e}")


def _is_ip_validated(client_ip: str) -> bool:
    ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
    ip_file = VALIDATED_IPS_DIR / f"{ip_hash}.txt"

    try:
        content = ip_file.read_text().strip().split("\n")
        timestamp_str = content[0].strip()
        validated_at = datetime.fromisoformat(timestamp_str)
        age_seconds = (datetime.now(UTC) - validated_at).total_seconds()
        if age_seconds < VALIDATED_IP_TTL_SECONDS:
            logger.debug(
                f"IP validated (hash: {ip_hash[:8]}..., age: {age_seconds:.0f}s)"
            )
            return True
        ip_file.unlink(missing_ok=True)
        logger.debug(f"IP validation expired (hash: {ip_hash[:8]}...)")
    except FileNotFoundError:
        return False
    except Exception as e:
        logger.debug(f"Error checking validated IP (hash: {ip_hash[:8]}...): {e}")

    return False


def _get_ip_captive_release_state(client_ip: str) -> tuple[bool, bool]:
    if not client_ip:
        return False, False
    ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
    ip_file = CAPTIVE_RELEASED_IPS_DIR / f"{ip_hash}.txt"
    try:
        lines = ip_file.read_text().strip().splitlines()
        if not lines:
            return False, False
        released_at = datetime.fromisoformat(lines[0].strip())
        age_seconds = (datetime.now(UTC) - released_at).total_seconds()
        if age_seconds < CAPTIVE_RELEASED_IP_TTL_SECONDS:
            ca_downloaded = len(lines) >= 2 and lines[1].strip() == "ca_downloaded=1"
            return True, ca_downloaded
        ip_file.unlink(missing_ok=True)
    except FileNotFoundError:
        return False, False
    except Exception as e:
        logger.debug(
            f"Error checking captive-released IP (hash: {ip_hash[:8]}...): {e}"
        )
    return False, False


def _is_ip_captive_released(client_ip: str) -> bool:
    return _get_ip_captive_release_state(client_ip)[0]


def _has_ip_downloaded_ca(client_ip: str) -> bool:
    return _get_ip_captive_release_state(client_ip)[1]


def _mark_ip_captive_released(client_ip: str, *, ca_downloaded: bool = False) -> bool:
    if not client_ip:
        return False
    ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
    ip_file = CAPTIVE_RELEASED_IPS_DIR / f"{ip_hash}.txt"
    try:
        CAPTIVE_RELEASED_IPS_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        _already_released, existing_ca = _get_ip_captive_release_state(client_ip)
        effective_ca = ca_downloaded or existing_ca
        content = (
            f"{datetime.now(UTC).isoformat()}\n"
            f"ca_downloaded={'1' if effective_ca else '0'}\n"
        )
        _write_file_secure(ip_file, content)
        logger.info(
            f"Stage-1 captive released for IP (hash: {ip_hash[:8]}..., "
            f"ca_downloaded={effective_ca})"
        )
        return True
    except OSError as exc:
        logger.warning(
            f"Failed to record Stage-1 captive release (hash: {ip_hash[:8]}...): {exc}"
        )
        return False


def _get_validated_ip_session(client_ip: str) -> dict | None:
    ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
    ip_file = VALIDATED_IPS_DIR / f"{ip_hash}.txt"

    try:
        content = ip_file.read_text().strip().split("\n")

        if len(content) < 3:
            logger.debug(
                f"Old format validated IP file (hash: {ip_hash[:8]}...) - no session data"
            )
            return None

        validated_at = datetime.fromisoformat(content[0])
        age_seconds = (datetime.now(UTC) - validated_at).total_seconds()

        if age_seconds >= VALIDATED_IP_TTL_SECONDS:
            ip_file.unlink(missing_ok=True)
            logger.debug(f"Validated IP session expired (hash: {ip_hash[:8]}...)")
            return None

        session_token = content[1].strip()
        setup_id = content[2].strip()

        if not session_token or not setup_id:
            logger.debug(
                f"Missing session data in validated IP file (hash: {ip_hash[:8]}...)"
            )
            return None

        logger.debug(
            f"Retrieved session data for validated IP (hash: {ip_hash[:8]}..., age: {age_seconds:.0f}s)"
        )
        return {
            "validated_at": content[0],
            "session_token": session_token,
            "setup_id": setup_id,
        }
    except FileNotFoundError:
        return None
    except Exception as e:
        logger.debug(
            f"Error getting validated IP session (hash: {ip_hash[:8]}...): {e}"
        )
        return None


def _mark_ip_validated(
    client_ip: str, session_token: str = "", setup_id: str = ""
) -> None:
    try:
        VALIDATED_IPS_DIR.mkdir(parents=True, exist_ok=True)
        ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
        ip_file = VALIDATED_IPS_DIR / f"{ip_hash}.txt"
        content = (
            f"{datetime.now(UTC).isoformat()}\n" f"{session_token}\n" f"{setup_id}\n"
        )
        _write_file_secure(ip_file, content)
        logger.info(
            f"IP marked as validated (hash: {ip_hash[:8]}...) for {VALIDATED_IP_TTL_SECONDS}s with session data"
        )
    except Exception as e:
        logger.error(f"Failed to mark IP as validated: {e}")


async def _check_file_rate_limit(client_ip: str) -> tuple[bool, int]:
    try:
        PIN_ATTEMPTS_DIR.mkdir(parents=True, exist_ok=True)

        ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
        attempt_file = PIN_ATTEMPTS_DIR / f"{ip_hash}.txt"

        if not attempt_file.exists():
            return True, 0

        fd = os.open(str(attempt_file), os.O_RDONLY)
        try:
            if HAS_FCNTL:
                fcntl.flock(fd, fcntl.LOCK_SH)
            content = os.read(fd, 4096).decode("utf-8").strip().split("\n")
        finally:
            if HAS_FCNTL:
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        if len(content) < 2:
            return True, 0

        attempts = int(content[0])
        locked_until = float(content[1])

        now = time.time()
        if attempts >= MAX_PIN_ATTEMPTS and locked_until > now:
            retry_after = int(locked_until - now)
            return False, retry_after

        if locked_until > 0 and locked_until <= now:
            attempt_file.unlink(missing_ok=True)
            return True, 0

        return True, 0

    except Exception as e:
        logger.warning(f"Rate limit check error: {e}")
        return False, 60


async def _record_failed_attempt(client_ip: str) -> tuple[int, int]:
    try:
        PIN_ATTEMPTS_DIR.mkdir(parents=True, exist_ok=True)

        ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
        attempt_file = PIN_ATTEMPTS_DIR / f"{ip_hash}.txt"

        attempts = 1
        locked_until = 0.0

        if attempt_file.exists():
            fd = os.open(str(attempt_file), os.O_RDONLY)
            try:
                if HAS_FCNTL:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                content = os.read(fd, 4096).decode("utf-8").strip().split("\n")
                if len(content) >= 1:
                    attempts = int(content[0]) + 1
            finally:
                if HAS_FCNTL:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

        if attempts >= MAX_PIN_ATTEMPTS:
            locked_until = time.time() + PIN_LOCKOUT_SECONDS

        _write_file_secure(attempt_file, f"{attempts}\n{locked_until}\n")

        if locked_until > 0:
            return attempts, PIN_LOCKOUT_SECONDS
        return attempts, 0

    except Exception as e:
        logger.warning(f"Failed attempt recording error: {e}")
        return 1, 0


async def _clear_failed_attempts(client_ip: str) -> None:
    try:
        ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
        attempt_file = PIN_ATTEMPTS_DIR / f"{ip_hash}.txt"
        if attempt_file.exists():
            attempt_file.unlink()
    except Exception as e:
        logger.warning(f"Failed to clear attempts: {e}")


async def _validate_pin_from_file(
    entered_pin: str, setup_id: str, client_ip: str
) -> tuple[bool, str, int | None, str]:
    GENERIC_AUTH_ERROR = _("Authentication failed")

    if not setup_id_is_acceptable(setup_id):
        logger.warning("PIN validation refused: setup id malformed or not active")
        return False, GENERIC_AUTH_ERROR, None, ""

    try:
        _cleanup_expired_files()

        is_allowed, retry_after = await _check_file_rate_limit(client_ip)
        if not is_allowed:
            return (
                False,
                _("Too many attempts. Please wait %(seconds)s seconds.")
                % {"seconds": retry_after},
                retry_after,
                "",
            )

        if not PIN_FILE_PATH.exists():
            logger.warning("PIN file not found")
            return False, GENERIC_AUTH_ERROR, None, ""

        content = PIN_FILE_PATH.read_text().strip().split("\n")
        if len(content) < 4:
            logger.warning("PIN file has invalid format")
            return False, GENERIC_AUTH_ERROR, None, ""

        stored_pin_hash = content[1].strip()
        expires_at_str = content[3].strip()

        try:
            expires_at = datetime.fromisoformat(expires_at_str)
            if datetime.now(UTC) > expires_at:
                logger.warning("PIN expired")
                return False, GENERIC_AUTH_ERROR, None, ""
        except ValueError:
            logger.warning(f"Invalid expires_at format: {expires_at_str}")
            return False, GENERIC_AUTH_ERROR, None, ""

        if not entered_pin or not entered_pin.isdigit() or len(entered_pin) != 6:
            return False, GENERIC_AUTH_ERROR, None, ""

        hmac_secret = os.getenv("ZT_PIN_HMAC_SECRET", "").encode()
        if not hmac_secret:
            logger.error("ZT_PIN_HMAC_SECRET not set - PIN validation unavailable")
            return False, GENERIC_AUTH_ERROR, None, ""
        entered_pin_hash = hmac_mod.new(
            hmac_secret, entered_pin.encode(), hashlib.sha256
        ).hexdigest()
        if not secrets.compare_digest(entered_pin_hash, stored_pin_hash):
            prev_file = PIN_FILE_PATH.with_name("setup-pin-prev.txt")
            prev_matched = False
            if prev_file.exists():
                try:
                    prev_content = prev_file.read_text().strip().split("\n")
                    if len(prev_content) >= 4:
                        prev_hash = prev_content[1].strip()
                        prev_expires = prev_content[3].strip()
                        prev_exp = datetime.fromisoformat(prev_expires)
                        if datetime.now(UTC) <= prev_exp:
                            if secrets.compare_digest(entered_pin_hash, prev_hash):
                                prev_matched = True
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )

            if not prev_matched:
                attempts, retry_after = await _record_failed_attempt(client_ip)
                if retry_after:
                    return (
                        False,
                        _("Too many failed attempts. Locked for 5 minutes."),
                        retry_after,
                        "",
                    )
                return False, GENERIC_AUTH_ERROR, None, ""

        await _clear_failed_attempts(client_ip)

        session_token = secrets.token_urlsafe(32)

        try:
            PIN_VALIDATION_SESSION_DIR.mkdir(parents=True, exist_ok=True)
            session_file = PIN_VALIDATION_SESSION_DIR / f"{setup_id}.txt"
            if session_file.resolve().parent != PIN_VALIDATION_SESSION_DIR.resolve():
                raise ValueError("session file escapes the session directory")
            client_ip_hash = hashlib.sha256(client_ip.encode()).hexdigest()
            session_data = (
                f"{session_token}\n"
                f"{datetime.now(UTC).isoformat()}\n"
                f"{client_ip_hash}\n"
            )
            _write_file_secure(session_file, session_data)
        except Exception as e:
            logger.error(f"Failed to save session token: {e}")

        logger.info(
            f"PIN validated successfully via file-based method (IP hash: {client_ip_hash[:8]}...)"
        )

        _mark_ip_validated(client_ip, session_token, setup_id)

        from .setup_https_grant import grant_setup_https

        await grant_setup_https(client_ip)

        return True, _("PIN verified successfully"), None, session_token

    except Exception as e:
        logger.error(f"File-based PIN validation error: {e}")
        return False, GENERIC_AUTH_ERROR, None, ""
