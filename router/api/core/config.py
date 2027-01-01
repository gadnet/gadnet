#!/usr/bin/env python3

import functools
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import threading
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from api.project_paths import PROJECT_ROOT

from ..infrastructure.logging.logger_factory import (
    get_logger,
)

def _get_environment() -> str:
    _default_env = "development" if platform.system() == "Windows" else "production"
    env = os.getenv("ZT_ENVIRONMENT", _default_env).lower().strip()

    valid_environments = {"production", "development", "testing", "staging"}
    if env not in valid_environments:
        logger = get_logger(__name__)
        logger.warning(
            f"Invalid ZT_ENVIRONMENT value: '{env}'. "
            f"Must be one of: {valid_environments}. Defaulting to 'production'."
        )
        return "production"

    return env


ENVIRONMENT = _get_environment()
IS_PRODUCTION = ENVIRONMENT == "production"
IS_DEVELOPMENT = ENVIRONMENT == "development"
IS_TESTING = ENVIRONMENT == "testing"
IS_STAGING = ENVIRONMENT == "staging"

IS_WINDOWS = platform.system() == "Windows"

GADNET_LOG_DIR = "/var/log/gadnet"
GADNET_CONFIG_DIR = "/etc/gadnet"
FIRST_BOOT_MARKER = os.path.join(GADNET_CONFIG_DIR, ".first-boot-completed")
STARTUP_LOG_PATH = os.path.join(GADNET_LOG_DIR, "startup.log")


def _resolve_env_file() -> str:
    dev_override = os.environ.get("GADNET_DEV_ENV_FILE")
    if dev_override:
        return dev_override
    if os.path.exists("/opt/gadnet/.env"):
        return "/opt/gadnet/.env"
    return ".env"


_ENV_FILE = _resolve_env_file()

def _read_system_conf(config_path: str) -> dict[str, str]:
    system_config: dict[str, str] = {}
    with open(config_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if "=" in line:
                key, value = line.split("=", 1)
                key = key.strip()
                key = key.removeprefix("export ")
                value = value.strip()

                if value.startswith('"'):
                    end_quote = value.find('"', 1)
                    if end_quote != -1:
                        value = value[1:end_quote]
                    else:
                        value = value[1:]
                elif value.startswith("'"):
                    end_quote = value.find("'", 1)
                    if end_quote != -1:
                        value = value[1:end_quote]
                    else:
                        value = value[1:]
                else:
                    comment_pos = value.find(" #")
                    if comment_pos != -1:
                        value = value[:comment_pos].strip()

                system_config[key] = value
    return system_config


def _load_system_conf() -> dict[str, str]:
    _repo_root = PROJECT_ROOT

    config_paths = [
        "/etc/gadnet/system.conf",
        "/opt/gadnet/config/system.conf",
        os.path.join(
            _repo_root, "config", "system.conf"
        ),
        "./config/system.conf",
    ]

    system_config = {}

    for config_path in config_paths:
        if os.path.exists(config_path):
            try:
                system_config = _read_system_conf(config_path)

                import sys

                if os.environ.get("GADNET_SYSTEM_CONF_VERBOSE") == "1":
                    print(
                        f"[SYSTEM_CONF] Loaded {len(system_config)} settings from: {config_path}",
                        file=sys.stderr,
                    )
                break

            except Exception as e:
                import sys

                print(
                    f"[SYSTEM_CONF] Error loading {config_path}: {e}", file=sys.stderr
                )
                continue

    if not system_config:
        import sys

        print(
            f"[SYSTEM_CONF] WARNING: No config loaded! Searched paths: {config_paths}",
            file=sys.stderr,
        )

    return system_config


SYSTEM_CONFIG = _load_system_conf()


def _get_system_value(key: str, default: Any = None, value_type: type = str) -> Any:
    value = SYSTEM_CONFIG.get(key, default)

    if value is None:
        return default

    if value_type == bool:
        if isinstance(value, str):
            return value.lower() in ("true", "1", "yes", "on")
        return bool(value)
    if value_type == int:
        try:
            return int(value)
        except (ValueError, TypeError):
            return default
    elif value_type == float:
        try:
            return float(value)
        except (ValueError, TypeError):
            return default
    else:
        return str(value)


MAIN_HTTPS_PORT = 8443


def router_hostname() -> str:
    return str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan") or "gadnet.lan")


def legacy_router_hostname() -> str:
    legacy = str(_get_system_value("LEGACY_HOSTNAME", "") or "").strip().lower()
    return "" if legacy == router_hostname().lower() else legacy


ROUTER_HOST_LABELS: tuple[str, ...] = ("admin", "setup", "pki", "www", "user")


def router_host_names(include_legacy: bool = True) -> list[str]:
    labels = [
        *ROUTER_HOST_LABELS,
        _get_system_value("ONBOARDING_HOST_LABEL", "onboarding"),
    ]
    bases = [router_hostname()]
    legacy = legacy_router_hostname()
    if include_legacy and legacy:
        bases.append(legacy)
    names: list[str] = []
    for base in bases:
        for name in [base, *(f"{label}.{base}" for label in labels)]:
            if name not in names:
                names.append(name)
    return names


def _get_system_json_dict(key: str, default: dict | None = None) -> dict:
    import json

    raw = SYSTEM_CONFIG.get(key)
    if not raw:
        return dict(default or {})
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return dict(default or {})
    return parsed if isinstance(parsed, dict) else dict(default or {})


_WEBPUSH_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]{0,255}$")
_WEBPUSH_PAGE_PATH_DEFAULT = "/notifications"
LEGACY_WEBPUSH_PAGE_PATHS = ("/onboarding",)
_FAQ_PAGE_PATH_DEFAULT = "/faq"
_RESERVED_PAGE_PREFIXES = (
    "/api",
    "/admin",
    "/static",
    "/captive-portal",
    "/metrics",
    "/health",
    "/sw.js",
    "/browser",
    "/browser-install",
    "/auth",
    "/member",
    "/registration",
    "/internal",
    "/pki",
    "/scep",
    "/.well-known",
)


def _resolve_page_path(key: str, default: str, taken: tuple[str, ...] = ()) -> str:
    raw = _get_system_value(key, default)
    candidate = str(raw or "").strip()

    if len(candidate) > 1:
        candidate = candidate.rstrip("/")

    reason = None
    if not candidate or candidate == "/":
        reason = "must be a non-root absolute path"
    elif not _WEBPUSH_PATH_PATTERN.match(candidate):
        reason = "must start with '/' and exclude '?', '#' and whitespace"
    else:
        lowered = candidate.lower()
        for prefix in _RESERVED_PAGE_PREFIXES:
            if lowered == prefix or lowered.startswith(prefix + "/"):
                reason = f"collides with the reserved prefix {prefix!r}"
                break
        else:
            for other in taken:
                other_lowered = other.lower()
                if lowered == other_lowered or lowered.startswith(other_lowered + "/"):
                    reason = f"collides with {other!r}, already served by another page"
                    break

    if reason:
        get_logger(__name__).warning(
            "Invalid %s %r in system.conf (%s) - falling back to %s",
            key,
            raw,
            reason,
            default,
        )
        return default

    return candidate


def get_webpush_page_path() -> str:
    return _resolve_page_path("WEBPUSH_PAGE_PATH", _WEBPUSH_PAGE_PATH_DEFAULT)


def get_faq_page_path() -> str:
    return _resolve_page_path(
        "FAQ_PAGE_PATH", _FAQ_PAGE_PATH_DEFAULT, taken=(get_webpush_page_path(),)
    )


def _resolve_data_dir() -> str:
    env_override = os.environ.get("ZT_DATA_DIR")
    if env_override:
        return env_override
    if IS_WINDOWS:
        return "./data"
    return _get_system_value("GADNET_LIB_DIR", "/var/lib/gadnet")


def _data_subpath(name: str) -> str:
    return os.path.join(_resolve_data_dir(), name)


def _resolve_log_dir() -> str:
    env_override = os.environ.get("ZT_LOG_DIR")
    if env_override:
        return env_override
    if IS_WINDOWS:
        return "./logs"
    return _get_system_value("GADNET_LOG_DIR", "/var/log/gadnet")


def _log_subpath(name: str) -> str:
    return os.path.join(_resolve_log_dir(), name)


def _find_system_conf_path() -> str | None:
    _repo_root = PROJECT_ROOT

    config_paths = [
        "/etc/gadnet/system.conf",
        "/opt/gadnet/config/system.conf",
        os.path.join(_repo_root, "config", "system.conf"),
        "./config/system.conf",
    ]

    for path in config_paths:
        if os.path.exists(path):
            return path
    return None


_CONF_VALUE_FORBIDDEN_CHARS = frozenset('"$`\\\n\r\0')
_CONF_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*\Z")


def _assert_safe_conf_value(key: str, value: str) -> None:
    if not isinstance(key, str) or not _CONF_KEY_RE.match(key):
        raise ValueError(f"system.conf key must match ^[A-Z][A-Z0-9_]*$: {key!r}")
    if not isinstance(value, str):
        raise ValueError(f"system.conf value for {key} must be a string")
    bad = sorted(set(value) & _CONF_VALUE_FORBIDDEN_CHARS)
    if bad:
        raise ValueError(
            f"system.conf value for {key} contains forbidden character(s): "
            + ", ".join(repr(c) for c in bad)
        )


def _write_system_conf_atomic(conf_path: str, payload: bytes) -> None:
    import tempfile

    try:
        mode = os.stat(conf_path).st_mode & 0o777
    except OSError:
        mode = 0o644

    def _unlink_quiet(path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            pass

    def _stage(stage_dir: str) -> str:
        fd, tmp = tempfile.mkstemp(prefix=".system.conf.", suffix=".tmp", dir=stage_dir)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, mode)
        except BaseException:
            _unlink_quiet(tmp)
            raise
        return tmp

    if not (IS_WINDOWS or IS_DEVELOPMENT):
        try:
            from ..infrastructure.system.privileged import priv_chown, priv_move

            tmp = _stage("/var/tmp")
            try:
                priv_move(tmp, conf_path)
            except BaseException:
                _unlink_quiet(tmp)
                raise
            try:
                priv_chown("root:gadnet", conf_path)
            except Exception as exc:
                get_logger(__name__).warning(
                    "system.conf: ownership not restored after atomic write: %s", exc
                )
            return
        except Exception as exc:
            get_logger(__name__).debug(
                "system.conf: privileged atomic write unavailable (%s), "
                "falling back to a direct rename",
                exc,
            )

    conf_dir = os.path.dirname(os.path.abspath(conf_path))
    tmp = _stage(conf_dir)
    try:
        os.replace(tmp, conf_path)
    except BaseException:
        _unlink_quiet(tmp)
        raise


_SYSTEM_CONF_WRITE_LOCK = threading.Lock()


@contextmanager
def _system_conf_write_lock(conf_path: str):
    import stat
    import tempfile

    identity = hashlib.sha256(os.path.realpath(conf_path).encode()).hexdigest()
    lock_path = os.path.join(tempfile.gettempdir(), f"gadnet-conf-{identity}.lock")
    with _SYSTEM_CONF_WRITE_LOCK:
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (
                hasattr(os, "geteuid") and info.st_uid != os.geteuid()
            ):
                raise OSError("Unsafe system.conf lock file")
            if os.name == "nt":
                import msvcrt

                if not info.st_size:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _set_system_value(key: str, value: str) -> None:
    _set_system_values({key: value})


class SystemConfigConflictError(ValueError):

    def __init__(self, keys: list[str]):
        self.keys = keys
        super().__init__(
            "Settings changed since this form was loaded: " + ", ".join(keys)
        )


TRAFFIC_ACCT_MODE_EPOCH_KEY = "TRAFFIC_ACCT_MODE_EPOCH"


def _system_conf_assignments(
    lines: list[str],
    pattern: re.Pattern[str],
    keys: set[str],
) -> dict[str, str]:
    actual: dict[str, str] = {}
    for line in lines:
        match = pattern.match(line)
        if not match or match[2] not in keys:
            continue
        raw = line[match.end() :].strip()
        if raw.startswith(('"', "'")):
            raw = raw[1:].split(raw[0], 1)[0]
        else:
            raw = raw.split(" #", 1)[0].strip()
        actual[match[2]] = raw
    return actual


def _check_system_config_expectations(
    actual: dict[str, str],
    expected_values: dict[str, Any],
    default_values: dict[str, Any],
    normalize_value: Callable[[str, Any], Any] | None,
) -> None:
    conflicts = []
    for key, expected in expected_values.items():
        if key not in actual and key not in default_values:
            conflicts.append(key)
            continue
        current = actual.get(key, default_values.get(key))
        try:
            if normalize_value is not None:
                matches = normalize_value(key, current) == expected
            elif isinstance(expected, bool):
                matches = (
                    str(current).lower() in {"true", "1", "yes", "on"}
                ) == expected
            elif isinstance(expected, int):
                matches = int(current) == expected
            else:
                matches = current == str(expected)
        except (TypeError, ValueError):
            matches = False
        if not matches:
            conflicts.append(key)
    if conflicts:
        raise SystemConfigConflictError(conflicts)


def _set_system_values(
    values: dict[str, str],
    *,
    expected_values: dict[str, Any] | None = None,
    default_values: dict[str, Any] | None = None,
    normalize_value: Callable[[str, Any], Any] | None = None,
) -> None:
    if not values and not expected_values:
        return
    for key, value in values.items():
        _assert_safe_conf_value(key, value)

    conf_path = _find_system_conf_path()
    if not conf_path:
        raise FileNotFoundError("No system.conf found in any search path")

    with _system_conf_write_lock(conf_path):
        with open(conf_path, encoding="utf-8") as f:
            lines = f.readlines()
        pattern = re.compile(r"^(\s*(?:export\s+)?)([A-Z][A-Z0-9_]*)\s*=")
        mode = values.get("TRAFFIC_ACCT_MODE")
        keys = set(expected_values or {})
        if mode is not None:
            keys.add("TRAFFIC_ACCT_MODE")
        actual = _system_conf_assignments(lines, pattern, keys) if keys else {}
        if expected_values:
            _check_system_config_expectations(
                actual, expected_values, default_values or {}, normalize_value
            )
        if not values:
            return
        if mode is not None and mode != actual.get("TRAFFIC_ACCT_MODE"):
            values = {**values, TRAFFIC_ACCT_MODE_EPOCH_KEY: secrets.token_hex(16)}
        found: set[str] = set()
        for i, line in enumerate(lines):
            match = pattern.match(line)
            if match and match[2] in values:
                key = match[2]
                lines[i] = f'{match[1]}{key}="{values[key]}"\n'
                found.add(key)
        for key, value in values.items():
            if key not in found:
                if lines and not lines[-1].endswith("\n"):
                    lines[-1] += "\n"
                lines.append(f'export {key}="{value}"\n')
        _write_system_conf_atomic(conf_path, "".join(lines).encode("utf-8"))
        SYSTEM_CONFIG.update(values)

    try:
        from ..infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

        schedule_lbu_commit_debounced(f"system.conf write ({', '.join(values)})")
    except Exception as exc:  # pragma: no cover
        get_logger(__name__).debug(
            "system.conf write (%s): lbu commit not scheduled: %s",
            ", ".join(values),
            exc,
        )


def _generate_secure_key(length: int = 32) -> str:
    special_chars = "!@#$%^&*"
    base = secrets.token_urlsafe(length)
    key_chars = list(base)
    positions = secrets.SystemRandom().sample(
        range(len(key_chars)), min(4, len(key_chars))
    )
    for i, pos in enumerate(positions):
        key_chars[pos] = special_chars[i % len(special_chars)]
    return "".join(key_chars)


def _calculate_entropy(data: str) -> float:
    from ..infrastructure.security.crypto_utils import CryptoUtils

    return CryptoUtils.calculate_entropy(data)


def _validate_key_strength(key: str, min_entropy: float = 4.0) -> bool:
    if len(key) < 32:
        return False

    entropy = _calculate_entropy(key)
    if entropy < min_entropy:
        return False

    has_upper = any(c.isupper() for c in key)
    has_lower = any(c.islower() for c in key)
    has_digit = any(c.isdigit() for c in key)
    has_special = any(not c.isalnum() for c in key)

    complexity_score = sum([has_upper, has_lower, has_digit, has_special])
    return complexity_score >= 3


_persistent_key_cache = {}


def _get_persistent_jwt_key() -> str:
    from .startup_state import assert_env_ready

    assert_env_ready()

    if "jwt_key" in _persistent_key_cache:
        return _persistent_key_cache["jwt_key"]

    env_key = os.getenv("JWT_SECRET_KEY")
    if env_key:
        if len(env_key) < 32:
            raise ValueError(
                "JWT_SECRET_KEY environment variable must be at least 32 characters"
            )

        if IS_PRODUCTION and not _validate_key_strength(env_key):
            raise ValueError(
                "JWT_SECRET_KEY has insufficient entropy or complexity for production use. "
                "Key must have high entropy (>4.0 bits) and contain at least 3 character types "
                "(uppercase, lowercase, digits, special characters)."
            )
        _persistent_key_cache["jwt_key"] = env_key
        return env_key

    from .first_boot import is_first_boot

    if is_first_boot():
        import logging

        logger = logging.getLogger(__name__)
        logger.info("First boot detected: Auto-generating JWT_SECRET_KEY")

        try:
            from api.infrastructure.persistence.secret_persistence import (
                persist_secret_to_env,
            )

            key = _generate_secure_key(32)
            persist_secret_to_env("JWT_SECRET_KEY", key)
            _persistent_key_cache["jwt_key"] = key
            logger.info("JWT_SECRET_KEY generated and persisted to .env")
            return key
        except Exception as e:
            logger.error(f"Failed to persist JWT_SECRET_KEY on first boot: {e}")
            raise RuntimeError(
                f"FIRST BOOT ERROR: Failed to generate and persist JWT_SECRET_KEY: {e}"
            ) from e
    else:
        raise ValueError(
            "SECURITY ERROR: JWT_SECRET_KEY is missing from .env file. "
            "This is a subsequent boot (not first boot), so auto-generation is disabled. "
            "Please run: python scripts/setup/generate-secure-env.py --regenerate-secrets"
        )


def _get_persistent_encryption_key() -> str:
    from .startup_state import assert_env_ready

    assert_env_ready()

    if "encryption_key" in _persistent_key_cache:
        return _persistent_key_cache["encryption_key"]

    env_key = os.getenv("ENCRYPTION_KEY")
    if env_key:
        if len(env_key) < 32:
            raise ValueError(
                "ENCRYPTION_KEY environment variable must be at least 32 characters"
            )

        if IS_PRODUCTION and not _validate_key_strength(env_key):
            raise ValueError(
                "ENCRYPTION_KEY has insufficient entropy or complexity for production use. "
                "Key must have high entropy (>4.0 bits) and contain at least 3 character types "
                "(uppercase, lowercase, digits, special characters)."
            )
        _persistent_key_cache["encryption_key"] = env_key
        return env_key

    from .first_boot import is_first_boot

    if is_first_boot():
        import logging

        logger = logging.getLogger(__name__)
        logger.info("First boot detected: Auto-generating ENCRYPTION_KEY")

        try:
            from api.infrastructure.persistence.secret_persistence import (
                persist_secret_to_env,
            )

            key = _generate_secure_key(32)
            persist_secret_to_env("ENCRYPTION_KEY", key)
            _persistent_key_cache["encryption_key"] = key
            logger.info("ENCRYPTION_KEY generated and persisted to .env")
            return key
        except Exception as e:
            logger.error(f"Failed to persist ENCRYPTION_KEY on first boot: {e}")
            raise RuntimeError(
                f"FIRST BOOT ERROR: Failed to generate and persist ENCRYPTION_KEY: {e}"
            ) from e
    else:
        raise ValueError(
            "SECURITY ERROR: ENCRYPTION_KEY is missing from .env file. "
            "This is a subsequent boot (not first boot), so auto-generation is disabled. "
            "Please run: python scripts/setup/generate-secure-env.py --regenerate-secrets"
        )


def _get_persistent_pin_pepper() -> str:
    from .startup_state import assert_env_ready

    assert_env_ready()

    if "pin_pepper" in _persistent_key_cache:
        return _persistent_key_cache["pin_pepper"]

    env_pepper = os.getenv("ZT_PIN_PEPPER")
    if env_pepper:
        if len(env_pepper) < 16:
            raise ValueError("ZT_PIN_PEPPER must be at least 16 characters")
        _persistent_key_cache["pin_pepper"] = env_pepper
        return env_pepper

    from .first_boot import is_first_boot

    if is_first_boot():
        import logging

        logger = logging.getLogger(__name__)
        logger.info("First boot detected: Auto-generating ZT_PIN_PEPPER")

        try:
            from api.infrastructure.persistence.secret_persistence import (
                persist_secret_to_env,
            )

            pepper = secrets.token_urlsafe(
                32
            )
            persist_secret_to_env("ZT_PIN_PEPPER", pepper)
            _persistent_key_cache["pin_pepper"] = pepper
            logger.info("ZT_PIN_PEPPER generated and persisted to .env")
            return pepper
        except Exception as e:
            logger.error(f"Failed to persist ZT_PIN_PEPPER on first boot: {e}")
            raise RuntimeError(
                f"FIRST BOOT ERROR: Failed to generate and persist ZT_PIN_PEPPER: {e}"
            ) from e
    else:
        raise ValueError(
            "SECURITY ERROR: ZT_PIN_PEPPER is missing from .env file. "
            "This is a subsequent boot, so auto-generation is disabled. "
            "Please run: python scripts/setup/generate-secure-env.py --regenerate-secrets"
        )


def _get_persistent_pin_hmac_secret() -> str:
    from .startup_state import assert_env_ready

    assert_env_ready()

    if "pin_hmac_secret" in _persistent_key_cache:
        return _persistent_key_cache["pin_hmac_secret"]

    env_secret = os.getenv("ZT_PIN_HMAC_SECRET")
    if env_secret:
        if len(env_secret) < 32:
            raise ValueError("ZT_PIN_HMAC_SECRET must be at least 32 characters")
        _persistent_key_cache["pin_hmac_secret"] = env_secret
        return env_secret

    from .first_boot import is_first_boot

    if is_first_boot():
        import logging

        logger = logging.getLogger(__name__)
        logger.info("First boot detected: Auto-generating ZT_PIN_HMAC_SECRET")

        try:
            from api.infrastructure.persistence.secret_persistence import (
                persist_secret_to_env,
            )

            secret = _generate_secure_key(32)
            persist_secret_to_env("ZT_PIN_HMAC_SECRET", secret)
            _persistent_key_cache["pin_hmac_secret"] = secret
            logger.info("ZT_PIN_HMAC_SECRET generated and persisted to .env")
            return secret
        except Exception as e:
            logger.error(f"Failed to persist ZT_PIN_HMAC_SECRET on first boot: {e}")
            raise RuntimeError(
                f"FIRST BOOT ERROR: Failed to generate and persist ZT_PIN_HMAC_SECRET: {e}"
            ) from e
    else:
        raise ValueError(
            "SECURITY ERROR: ZT_PIN_HMAC_SECRET is missing from .env file. "
            "This is a subsequent boot, so auto-generation is disabled. "
            "Please run: python scripts/setup/generate-secure-env.py --regenerate-secrets"
        )


def _get_redis_password() -> str:
    env_password = os.getenv("REDIS_PASSWORD", "")

    if IS_PRODUCTION:
        import logging

        logger = logging.getLogger(__name__)

        if not env_password:
            logger.critical(
                "CRITICAL SECURITY ERROR: REDIS_PASSWORD environment variable is required in production"
            )
            raise ValueError("REDIS_PASSWORD must be set in production environment")
        if env_password.lower() in [
            "password",
            "redis",
            "admin",
            "root",
            "test",
            "123456",
        ]:
            logger.critical(
                "SECURITY CRITICAL: Redis password is too common and easily guessable!"
            )
            raise ValueError(
                "SECURITY ERROR: Redis password is too common. "
                "Please set a strong Redis password for production deployment."
            )
        if len(env_password) < 16:
            logger.warning(
                f"SECURITY WARNING: Redis password is too short ({len(env_password)} chars). Minimum 16 characters recommended."
            )

    return env_password


def _get_pq_listener_override_path() -> str:
    if IS_WINDOWS or IS_DEVELOPMENT:
        _repo_root = PROJECT_ROOT
        return os.path.join(_repo_root, "config", "pq_listener_enabled")
    return "/etc/gadnet/config/pq_listener_enabled"


def _resolve_pq_listener_enabled() -> bool:
    override_path = _get_pq_listener_override_path()
    try:
        if os.path.exists(override_path):
            with open(override_path, encoding="utf-8") as fh:
                value = fh.read().strip().lower()
            if value in ("1", "true", "yes", "on"):
                return True
            if value in ("0", "false", "no", "off", ""):
                return False
    except OSError:
        pass
    return (
        str(_get_system_value("PQ_LISTENER_ENABLED", "false")).strip().lower() == "true"
    )


def get_est_override_path() -> Path:
    if IS_WINDOWS or IS_DEVELOPMENT:
        return Path(PROJECT_ROOT) / "config" / "est_config.json"
    return Path("/etc/gadnet/config/est_config.json")


def load_est_override() -> dict[str, Any]:
    path = get_est_override_path()
    try:
        if path.exists():
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                return parsed
    except (OSError, ValueError):
        pass
    return {}


def save_est_override(data: dict[str, Any]) -> None:
    from ..infrastructure.persistence.atomic_config import write_override_atomic

    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    write_override_atomic(get_est_override_path(), payload)


def _resolve_sni_mode() -> Literal["off", "monitor", "hide"]:
    value = str(_get_system_value("SNI_MODE", "off")).strip().lower()
    if value in ("off", "monitor", "hide"):
        return value  # type: ignore[return-value]
    return "off"


def _get_mdns_reflector_override_path() -> str:
    if IS_WINDOWS or IS_DEVELOPMENT:
        _repo_root = PROJECT_ROOT
        return os.path.join(_repo_root, "config", "mdns_reflector_enabled")
    return "/etc/gadnet/config/mdns_reflector_enabled"


def _resolve_mdns_reflector_enabled() -> bool:
    override_path = _get_mdns_reflector_override_path()
    try:
        if os.path.exists(override_path):
            with open(override_path, encoding="utf-8") as fh:
                value = fh.read().strip().lower()
            if value in ("1", "true", "yes", "on"):
                return True
            if value in ("0", "false", "no", "off", ""):
                return False
    except OSError:
        pass
    return (
        str(_get_system_value("MDNS_REFLECTOR_ENABLED", "false")).strip().lower()
        == "true"
    )


def _printing_overlay_path(name: str) -> str:
    if IS_WINDOWS or IS_DEVELOPMENT:
        _repo_root = PROJECT_ROOT
        return os.path.join(_repo_root, "config", name)
    return f"/etc/gadnet/config/{name}"


def _read_overlay_text(name: str) -> str | None:
    try:
        path = _printing_overlay_path(name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip()
    except OSError:
        pass
    return None


def _resolve_print_mode() -> Literal["disabled", "privacy", "audit"]:
    overlay = _read_overlay_text("print_mode")
    if overlay is not None:
        candidate = overlay.lower()
        if candidate in ("disabled", "privacy", "audit"):
            return candidate  # type: ignore[return-value]
    value = str(_get_system_value("PRINT_MODE", "disabled")).strip().lower()
    if value in ("disabled", "privacy", "audit"):
        return value  # type: ignore[return-value]
    return "disabled"


def _resolve_camera_mode() -> Literal["disabled", "discover", "preview"]:
    overlay = _read_overlay_text("camera_mode")
    if overlay is not None:
        candidate = overlay.lower()
        if candidate in ("disabled", "discover", "preview"):
            return candidate  # type: ignore[return-value]
    value = str(_get_system_value("CAMERA_MODE", "disabled")).strip().lower()
    if value in ("disabled", "discover", "preview"):
        return value  # type: ignore[return-value]
    return "disabled"


def _resolve_printing_int(
    overlay_name: str, env_name: str, default: int, *, lo: int, hi: int
) -> int:
    overlay = _read_overlay_text(overlay_name)
    raw = overlay if overlay is not None else str(_get_system_value(env_name, default))
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def _resolve_printer_job_retention_hours() -> int:
    return _resolve_printing_int(
        "printer_job_retention_hours",
        "PRINTER_JOB_RETENTION_HOURS",
        72,
        lo=1,
        hi=168,
    )


def _resolve_printer_daily_page_quota() -> int:
    return _resolve_printing_int(
        "printer_daily_page_quota",
        "PRINTER_DAILY_PAGE_QUOTA",
        100,
        lo=0,
        hi=100_000,
    )


def _resolve_printer_daily_bytes_quota() -> int:
    return _resolve_printing_int(
        "printer_daily_bytes_quota",
        "PRINTER_DAILY_BYTES_QUOTA",
        52_428_800,
        lo=0,
        hi=5_368_709_120,
    )


def _resolve_printer_drain_timeout_sec() -> int:
    return _resolve_printing_int(
        "printer_drain_timeout_sec",
        "PRINTER_DRAIN_TIMEOUT_SEC",
        60,
        lo=5,
        hi=300,
    )


def _resolve_printer_forward_timeout_sec() -> int:
    return _resolve_printing_int(
        "printer_forward_timeout_sec",
        "PRINTER_FORWARD_TIMEOUT_SEC",
        30,
        lo=5,
        hi=300,
    )


def _resolve_printer_upstream_protocol() -> (
    Literal["ipps", "ipps_verify", "ipp_unsafe"]
):
    overlay = _read_overlay_text("printer_upstream_protocol")
    if overlay is not None:
        candidate = overlay.lower()
        if candidate in ("ipps", "ipps_verify", "ipp_unsafe"):
            return candidate  # type: ignore[return-value]
    value = (
        str(_get_system_value("PRINTER_UPSTREAM_PROTOCOL", "ipps_verify"))
        .strip()
        .lower()
    )
    if value in ("ipps", "ipps_verify", "ipp_unsafe"):
        return value  # type: ignore[return-value]
    return "ipps_verify"


def _resolve_airprint_uuid_stable() -> bool:
    overlay = _read_overlay_text("airprint_uuid_stable")
    raw = (
        overlay
        if overlay is not None
        else _get_system_value("AIRPRINT_UUID_STABLE", "false")
    )
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _resolve_airprint_note() -> str:
    overlay = _read_overlay_text("airprint_note")
    if overlay is not None:
        return overlay.strip()
    return str(_get_system_value("AIRPRINT_NOTE", "")).strip()


def _resolve_airprint_advertised_name() -> str:
    overlay = _read_overlay_text("airprint_advertised_name")
    if overlay:
        return overlay
    value = str(_get_system_value("AIRPRINT_ADVERTISED_NAME", "GADNET-Printer")).strip()
    return value or "GADNET-Printer"


def _resolve_pki_fqdn() -> str:
    env = os.getenv("ZT_PKI_FQDN")
    if env:
        return env.strip()
    configured = str(_get_system_value("PKI_FQDN", "")).strip()
    if configured:
        return configured
    hostname = str(router_hostname()).strip()
    return f"pki.{hostname}"


class SecurityConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._enforce_production_security()

    JWT_SECRET_KEY: Annotated[
        str, Field(description="JWT signing secret key", min_length=32)
    ] = Field(
        default_factory=lambda: os.getenv("JWT_SECRET_KEY") or _get_persistent_jwt_key()
    )
    JWT_ALGORITHM: Annotated[
        Literal["HS256", "HS384", "HS512"],
        Field(description="JWT signing algorithm"),
    ] = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: Annotated[
        int, Field(description="Access token expiration time in minutes", ge=1, le=1440)
    ] = 15
    REFRESH_TOKEN_EXPIRE_DAYS: Annotated[
        int, Field(description="Refresh token expiration time in days", ge=1, le=365)
    ] = 7
    REFRESH_REPLAY_GRACE_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "REFRESH_REPLAY_GRACE_SECONDS", 20, int
        ),
        ge=0,
        le=120,
        description=(
            "Window during which the immediately-previous refresh token is still "
            "honoured (idempotent rotation): a concurrent/retried refresh carrying "
            "the just-rotated token gets the same new pair back instead of revoking "
            "the session. 0 disables the grace path."
        ),
    )
    REFRESH_SOFT_DESYNC_RECOVERY: bool = Field(
        default_factory=lambda: _get_system_value(
            "REFRESH_SOFT_DESYNC_RECOVERY", True, bool
        ),
        description=(
            "Allow a bounded, immediate-successor retry only with a validated "
            "access token for the same session, source subnet and stored "
            "fingerprint. Outside that fixed window reject without minting. "
            "Without independent proof, reuse revokes the session family. "
            "False enforces strict revocation for every consumed token."
        ),
    )
    REFRESH_REPLAY_GRACE_GENERATIONS: int = Field(
        default_factory=lambda: _get_system_value(
            "REFRESH_REPLAY_GRACE_GENERATIONS", 1, int
        ),
        ge=1,
        le=10,
        description="Deprecated compatibility setting; retries cover only the current successor and never extend their deadline.",
    )
    REFRESH_CORROBORATION_PREFIX_V4: int = Field(
        default_factory=lambda: _get_system_value(
            "REFRESH_CORROBORATION_PREFIX_V4", 24, int
        ),
        ge=0,
        le=32,
        description=(
            "IPv4 prefix length the soft-desync recovery gate uses to corroborate "
            "a stale refresh: the caller's source IP must fall in the SAME /N as "
            "the session's recorded IP (not be byte-identical). Default 24 so a "
            "DHCP lease change WITHIN the admin LAN (e.g. 192.168.1.76 -> "
            "192.168.1.8) no longer forces a re-login, while an attacker is still "
            "constrained to the same subnet AND must present a valid access token "
            "for the same session AND a matching device fingerprint. Set to 32 to "
            "restore strict byte-exact IP binding."
        ),
    )
    REFRESH_CORROBORATION_PREFIX_V6: int = Field(
        default_factory=lambda: _get_system_value(
            "REFRESH_CORROBORATION_PREFIX_V6", 64, int
        ),
        ge=0,
        le=128,
        description=(
            "IPv6 counterpart of REFRESH_CORROBORATION_PREFIX_V4. Default 64 (the "
            "standard SLAAC subnet) so privacy-extension address rotation within "
            "the same /64 does not force a re-login. Set to 128 for strict binding."
        ),
    )

    JWT_AUDIENCE: Annotated[
        str,
        Field(
            description="JWT audience claim (aud) - identifies the intended recipient"
        ),
    ] = Field(default_factory=lambda: os.getenv("JWT_AUDIENCE", "gadnet-api"))
    JWT_ISSUER: Annotated[
        str,
        Field(description="JWT issuer claim (iss) - identifies who minted the token"),
    ] = Field(default_factory=lambda: os.getenv("JWT_ISSUER", "gadnet-router"))
    BOOTSTRAP_JWT_TTL_MINUTES: Annotated[
        int,
        Field(
            description=(
                "TTL minutes for the admin bootstrap JWT minted by "
                "/finalize-setup (TAC-MED-04). Default 30, max 480."
            ),
            ge=5,
            le=480,
        ),
    ] = Field(
        default_factory=lambda: int(os.getenv("GADNET_BOOTSTRAP_JWT_TTL_MINUTES", "30"))
    )

    ENHANCED_WEBAUTHN_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_ENHANCED_WEBAUTHN", "true").lower()
        == "true"
    )
    STRICT_VALIDATION_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_STRICT_VALIDATION", "true").lower()
        == "true"
    )
    CRYPTO_SIGNATURE_VERIFICATION: bool = Field(
        default_factory=lambda: os.getenv("ZT_CRYPTO_VERIFICATION", "true").lower()
        == "true"
    )
    ANTI_REPLAY_PROTECTION: bool = Field(
        default_factory=lambda: os.getenv("ZT_ANTI_REPLAY", "true").lower() == "true"
    )
    REQUEST_INTEGRITY_CHECK: bool = Field(
        default_factory=lambda: os.getenv("ZT_REQUEST_INTEGRITY", "true").lower()
        == "true"
    )
    ENHANCED_AUDIT_LOGGING: bool = Field(
        default_factory=lambda: os.getenv("ZT_ENHANCED_LOGGING", "true").lower()
        == "true"
    )
    STRUCTURED_LOGGING_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_STRUCTURED_LOGGING", "true").lower()
        == "true"
    )
    REAL_TIME_ALERTING_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_REAL_TIME_ALERTING", "true").lower()
        == "true"
    )

    REQUIRE_ENV_SECRETS_IN_PRODUCTION: bool = Field(
        default_factory=lambda: os.getenv("ZT_REQUIRE_ENV_SECRETS", "true").lower()
        == "true"
    )
    DISABLE_DEBUG_IN_PRODUCTION: bool = Field(
        default_factory=lambda: os.getenv("ZT_DISABLE_DEBUG_PRODUCTION", "true").lower()
        == "true"
    )

    SESSION_BINDING_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_SESSION_BINDING", "true").lower()
        == "true"
    )
    DEVICE_FINGERPRINTING_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_DEVICE_FINGERPRINTING", "true").lower()
        == "true"
    )

    FAIL_SECURE_ON_ERROR: bool = Field(
        default_factory=lambda: os.getenv("ZT_FAIL_SECURE_ON_ERROR", "true").lower()
        == "true"
    )

    CSRF_PROTECTION_ENABLED: bool = Field(
        default_factory=lambda: os.getenv("ZT_CSRF_PROTECTION", "true").lower()
        == "true"
    )
    CSRF_TOKEN_TIMEOUT: int = Field(
        default_factory=lambda: int(os.getenv("ZT_CSRF_TIMEOUT", "3600"))
    )

    ENCRYPTION_KEY: Annotated[
        str,
        Field(description="Master encryption key for sensitive data", min_length=32),
    ] = Field(
        default_factory=lambda: os.getenv("ENCRYPTION_KEY")
        or _get_persistent_encryption_key()
    )
    ENCRYPT_REDIS_DATA: bool = Field(
        default_factory=lambda: os.getenv("ZT_ENCRYPT_REDIS", "true").lower() == "true"
    )

    DISABLE_LEGACY_ENCRYPTION: bool = Field(
        default_factory=lambda: os.getenv(
            "ZT_DISABLE_LEGACY_ENCRYPTION", "true"
        ).lower()
        == "true"
    )
    FORCE_ENCRYPTION_MIGRATION: bool = Field(
        default_factory=lambda: os.getenv(
            "ZT_FORCE_ENCRYPTION_MIGRATION", "true"
        ).lower()
        == "true"
    )

    PIN_PEPPER: Annotated[
        str,
        Field(
            description="Secret pepper for PIN hashing (adds extra security layer)",
            min_length=16,
        ),
    ] = Field(
        default_factory=lambda: os.getenv("ZT_PIN_PEPPER")
        or _get_persistent_pin_pepper()
    )

    PIN_HMAC_SECRET: Annotated[
        str,
        Field(
            description="Shared HMAC secret for PIN signature verification (multi-worker safe)",
            min_length=32,
        ),
    ] = Field(
        default_factory=lambda: os.getenv("ZT_PIN_HMAC_SECRET")
        or _get_persistent_pin_hmac_secret()
    )

    WEBAUTHN_MAX_CREDENTIAL_AGE: int = Field(
        default_factory=lambda: _get_system_value(
            "WEBAUTHN_MAX_CREDENTIAL_AGE", 0, int
        ),
        ge=0,
        description=(
            "Maximum age (in SECONDS) of a WebAuthn passkey before it is force-"
            "expired at authentication time. Default 0 = passkeys NEVER expire, "
            "which is correct for a permanent hardware credential: a FIDO2 passkey "
            "is not a short-lived token, and expiring it by registration date "
            "locks out the sole appliance admin (there is no second factor to fall "
            "back on). Set to a positive value ONLY to force deliberate credential "
            "rotation; when > 0 the scheduler emits escalating expiry reminders "
            "(api/scheduling/scheduler.py check_passkey_expiration) so the admin can "
            "rotate before losing access. The reactive gate lives at "
            "api/auth/webauthn/manager.py verify path. Operator-tunable via "
            "config/system.conf (rule 50) or the ZT_ env override."
        ),
    )
    WEBAUTHN_REQUIRE_USER_VERIFICATION: bool = True
    WEBAUTHN_ALLOW_CREDENTIAL_CLONING: bool = False
    WEBAUTHN_CHALLENGE_TIMEOUT: int = (
        120
    )
    WEBAUTHN_REGISTRATION_TIMEOUT: int = Field(
        default_factory=lambda: _get_system_value(
            "WEBAUTHN_REGISTRATION_TIMEOUT", 300, int
        )
    )
    WEBAUTHN_AUTH_TIMEOUT: int = 0

    @property
    def webauthn_registration_timeout_effective(self) -> int:
        return self.WEBAUTHN_REGISTRATION_TIMEOUT or self.WEBAUTHN_CHALLENGE_TIMEOUT

    WEBAUTHN_MAX_RESIDENT_KEYS: int = 5
    WEBAUTHN_PASSKEY_ONLY_MODE: bool = True

    WEBAUTHN_ACCEPTED_ATTESTATION_FORMATS: list[str] = Field(
        default_factory=lambda: [
            fmt.strip()
            for fmt in os.getenv(
                "ZT_WEBAUTHN_ACCEPTED_ATTESTATION_FORMATS",
                "packed,fido-u2f,tpm,none",
            ).split(",")
            if fmt.strip()
        ],
        description=(
            "WebAuthn attestation formats the dispatcher is allowed to accept. "
            "Formats outside this list are rejected to prevent forged "
            "attestations bypassing signature validation."
        ),
    )

    MAX_REQUEST_BODY_SIZE: int = Field(
        default_factory=lambda: int(
            os.getenv("ZT_MAX_REQUEST_BODY_SIZE", "10485760")
        ),
        description="Maximum size of any request body to prevent buffer overflow (bytes)",
    )
    MAX_JSON_BODY_SIZE: int = Field(
        default_factory=lambda: int(
            os.getenv("ZT_MAX_JSON_BODY_SIZE", "1048576")
        ),
        description="Maximum size of JSON request body to prevent buffer overflow (bytes)",
    )

    WEBAUTHN_MAX_CLIENT_DATA_SIZE: int = Field(
        default_factory=lambda: int(
            os.getenv("ZT_WEBAUTHN_MAX_CLIENT_DATA", "10240")
        ),
        description="Maximum size of clientDataJSON to prevent DoS attacks (bytes)",
    )
    WEBAUTHN_MAX_JSON_RECURSION_DEPTH: int = Field(
        default_factory=lambda: int(os.getenv("ZT_WEBAUTHN_MAX_JSON_DEPTH", "100")),
        description="Maximum JSON recursion depth to prevent deeply nested JSON attacks",
    )

    WEBAUTHN_AAGUID_BLACKLIST: list[str] = Field(
        default_factory=lambda: [
            guid.strip()
            for guid in str(
                _get_system_value(
                    "WEBAUTHN_AAGUID_BLACKLIST",
                    os.getenv(
                        "ZT_WEBAUTHN_AAGUID_BLACKLIST",
                        "00000000-0000-0000-0000-000000000000",
                    ),
                )
            ).split(",")
            if guid.strip()
        ],
        description="List of blacklisted authenticator AAGUIDs (known vulnerabilities)",
    )
    WEBAUTHN_AAGUID_WHITELIST: list[str] = Field(
        default_factory=lambda: [
            guid.strip()
            for guid in str(
                _get_system_value(
                    "WEBAUTHN_AAGUID_WHITELIST",
                    os.getenv("ZT_WEBAUTHN_AAGUID_WHITELIST", ""),
                )
            ).split(",")
            if guid.strip()
        ],
        description="List of whitelisted authenticator AAGUIDs (empty = allow all except blacklist)",
    )
    WEBAUTHN_ENFORCE_AAGUID_VALIDATION: bool = Field(
        default_factory=lambda: _get_system_value(
            "WEBAUTHN_ENFORCE_AAGUID_VALIDATION",
            os.getenv("ZT_WEBAUTHN_ENFORCE_AAGUID", "false").lower() == "true",
            bool,
        ),
        description="Enforce strict AAGUID validation (reject if whitelist defined and AAGUID not in it)",
    )

    @functools.cached_property
    def WEBAUTHN_AAGUID_BLACKLIST_SET(self) -> set:
        return {g.lower() for g in self.WEBAUTHN_AAGUID_BLACKLIST}

    @functools.cached_property
    def WEBAUTHN_AAGUID_WHITELIST_SET(self) -> set:
        return {g.lower() for g in self.WEBAUTHN_AAGUID_WHITELIST}

    WEBAUTHN_STRICT_CERTIFICATE_VALIDATION: bool = Field(
        default_factory=lambda: os.getenv("ZT_WEBAUTHN_STRICT_CERT", "true").lower()
        == "true",
        description="Enforce strict certificate chain validation for WebAuthn attestations",
    )
    WEBAUTHN_ATTESTATION_ROOTS_DIR: str = Field(
        default_factory=lambda: _get_system_value(
            "WEBAUTHN_ATTESTATION_ROOTS_DIR",
            os.getenv("ZT_WEBAUTHN_ATTESTATION_ROOTS_DIR", ""),
        ),
        description=(
            "Directory of trusted attestation root certificates (PEM or DER). "
            "Empty disables anchoring; x5c chains are then only self-consistency checked."
        ),
    )
    WEBAUTHN_ALLOWED_ORIGINS: list[str] = Field(
        default_factory=lambda: [
            origin.strip()
            for origin in os.getenv(
                "ZT_WEBAUTHN_ORIGINS",
                ",".join(
                    [
                        f"https://{router_hostname()}",
                        f"https://{router_hostname()}:8443",
                        f"https://admin.{router_hostname()}",
                        f"https://admin.{router_hostname()}:8443",
                        f"https://setup.{router_hostname()}",
                        f"https://setup.{router_hostname()}:8443",
                        f'https://{router_hostname()}:{_get_system_value("BROWSER_API_PORT", "8445")}',
                    ]
                ),
            ).split(",")
            if origin.strip()
        ],
        description="List of allowed origins for WebAuthn authentication (comma-separated in env)",
    )
    WEBAUTHN_ALLOW_CROSS_ORIGIN_IFRAME: bool = Field(
        default_factory=lambda: os.getenv(
            "ZT_WEBAUTHN_CROSS_ORIGIN_IFRAME", "false"
        ).lower()
        == "true",
        description="Allow WebAuthn from cross-origin iframes (Level 3 feature, disabled by default)",
    )
    WEBAUTHN_SUSPICIOUS_DOMAINS: list[str] = Field(
        default_factory=lambda: [
            domain.strip().lower()
            for domain in os.getenv(
                "ZT_WEBAUTHN_SUSPICIOUS_DOMAINS",
                "localhost,127.0.0.1,0.0.0.0,example.com,test.com",
            ).split(",")
            if domain.strip()
        ],
        description="List of suspicious domain names/IPs to reject in production (comma-separated in env)",
    )

    def _enforce_production_security(self):
        if IS_PRODUCTION:
            production_overrides = {
                "ENHANCED_WEBAUTHN_ENABLED": True,
                "STRICT_VALIDATION_ENABLED": True,
                "CRYPTO_SIGNATURE_VERIFICATION": True,
                "ANTI_REPLAY_PROTECTION": True,
                "REQUEST_INTEGRITY_CHECK": True,
                "ENHANCED_AUDIT_LOGGING": True,
                "SESSION_BINDING_ENABLED": True,
                "DEVICE_FINGERPRINTING_ENABLED": True,
                "CSRF_PROTECTION_ENABLED": True,
                "ENCRYPT_REDIS_DATA": True,
                "DISABLE_LEGACY_ENCRYPTION": True,
                "FORCE_ENCRYPTION_MIGRATION": True,
                "WEBAUTHN_REQUIRE_USER_VERIFICATION": True,
                "WEBAUTHN_ALLOW_CREDENTIAL_CLONING": False,
                "WEBAUTHN_PASSKEY_ONLY_MODE": True,
                "WEBAUTHN_STRICT_CERTIFICATE_VALIDATION": True,
                "PROGRESSIVE_RATE_LIMITING": True,
                "SECURITY_MONITORING_ENABLED": True,
                "REQUIRE_ENV_SECRETS_IN_PRODUCTION": True,
                "DISABLE_DEBUG_IN_PRODUCTION": True,
                "FAIL_SECURE_ON_ERROR": True,
            }

            for attr, value in production_overrides.items():
                if hasattr(self, attr):
                    current_value = getattr(self, attr)
                    if current_value != value:
                        import logging

                        logger = logging.getLogger(__name__)
                        logger.warning(
                            f"PRODUCTION SECURITY OVERRIDE: {attr} changed from {current_value} to {value}"
                        )
                        setattr(self, attr, value)

            if os.getenv("ZT_CRYPTO_VERIFICATION", "true").lower() == "false":
                import logging

                logger = logging.getLogger(__name__)
                logger.critical(
                    "SECURITY CRITICAL: Attempt to disable CRYPTO_SIGNATURE_VERIFICATION in production!"
                )
                raise ValueError(
                    "SECURITY ERROR: CRYPTO_SIGNATURE_VERIFICATION cannot be disabled in production. "
                    "This setting is required for WebAuthn signature verification. "
                    "Remove ZT_CRYPTO_VERIFICATION=false from environment."
                )

            if self.ACCESS_TOKEN_EXPIRE_MINUTES > 60:
                self.ACCESS_TOKEN_EXPIRE_MINUTES = 60
                import logging

                logger = logging.getLogger(__name__)
                logger.info("PRODUCTION: Access token expiration capped at 60 minutes")

            if self.REFRESH_TOKEN_EXPIRE_DAYS > 7:
                self.REFRESH_TOKEN_EXPIRE_DAYS = 7
                import logging

                logger = logging.getLogger(__name__)
                logger.info(
                    "PRODUCTION: Refresh token expiration reduced to 7 days for security"
                )

            if self.MAX_FAILED_ATTEMPTS > 10:
                self.MAX_FAILED_ATTEMPTS = 10
                import logging

                logger = logging.getLogger(__name__)
                logger.info("PRODUCTION: Max failed attempts capped to 10 for security")

            if self.LOCKOUT_DURATION_MINUTES < 10:
                self.LOCKOUT_DURATION_MINUTES = 10
                import logging

                logger = logging.getLogger(__name__)
                logger.info(
                    "PRODUCTION: Lockout duration floored to 10 minutes for security"
                )

            if self.MIN_PASSWORD_LENGTH < 12:
                self.MIN_PASSWORD_LENGTH = 12
                import logging

                logger = logging.getLogger(__name__)
                logger.info("PRODUCTION: Min password length enforced at 12 characters")

    @field_validator("JWT_SECRET_KEY", "ENCRYPTION_KEY", mode="before")
    @classmethod
    def validate_secret_keys(cls, v: str) -> str:
        if not isinstance(v, str):
            raise ValueError("Secret keys must be strings")
        byte_len = len(v.encode("utf-8"))
        if byte_len < 32:
            raise ValueError(
                f"Secret keys must be at least 32 bytes (256 bits); "
                f"got {byte_len} bytes"
            )
        return v

    CA_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_CERT_PATH", "/etc/gadnet/ca/root_ca.crt"
        )
    )
    CA_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_KEY_PATH", "/etc/gadnet/ca/root_ca.key"
        )
    )
    CA_BUNDLE_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_BUNDLE_PATH", "/etc/gadnet/ca/ca-bundle.crt"
        )
    )
    SERVER_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "SERVER_CERT_PATH", "/etc/gadnet/certs/server.pem"
        )
    )
    SERVER_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "SERVER_KEY_PATH", "/etc/gadnet/certs/server.key"
        )
    )

    CA_KEY_ALGO: str = Field(
        default_factory=lambda: _get_system_value("CA_KEY_ALGO", "EC-P384")
    )
    SERVER_KEY_ALGO: str = Field(
        default_factory=lambda: _get_system_value("SERVER_KEY_ALGO", "EC-P256")
    )

    CA_PQ_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("CA_PQ_ENABLED", "true").lower()
        == "true"
    )
    CA_PQ_DIR: str = Field(
        default_factory=lambda: _get_system_value("CA_PQ_DIR", "/etc/gadnet/ca/pq")
    )
    CA_PQ_ROOT_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_ROOT_CERT_PATH", "/etc/gadnet/ca/pq/root_ca_pq.crt"
        )
    )
    CA_PQ_ROOT_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_ROOT_KEY_PATH", "/etc/gadnet/ca/pq/root_ca_pq.key"
        )
    )
    CA_PQ_INTERMEDIATE_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_INTERMEDIATE_CERT_PATH",
            "/etc/gadnet/ca/pq/intermediate_ca_pq.crt",
        )
    )
    CA_PQ_INTERMEDIATE_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_INTERMEDIATE_KEY_PATH",
            "/etc/gadnet/ca/pq/intermediate_ca_pq.key",
        )
    )
    CA_PQ_INTERMEDIATE_CRL_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_INTERMEDIATE_CRL_PATH",
            "/etc/gadnet/ca/pq/intermediate_ca_pq.crl",
        )
    )
    CA_PQ_ROOT_CRL_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_ROOT_CRL_PATH",
            "/etc/gadnet/ca/pq/root_ca_pq.crl",
        )
    )
    CA_PQ_KEY_ALGO: str = Field(
        default_factory=lambda: _get_system_value("CA_PQ_KEY_ALGO", "ML-DSA-65")
    )

    CA_PQ_SERVER_HOSTNAME: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_SERVER_HOSTNAME", "admin-pq.gadnet"
        )
    )
    CA_PQ_SERVER_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_SERVER_CERT_PATH", "/etc/gadnet/ca/pq/server_leaf_pq.crt"
        )
    )
    CA_PQ_SERVER_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "CA_PQ_SERVER_KEY_PATH", "/etc/gadnet/ca/pq/server_leaf_pq.key"
        )
    )
    CA_PQ_SERVER_VALIDITY_DAYS: int = Field(
        default_factory=lambda: int(
            _get_system_value("CA_PQ_SERVER_VALIDITY_DAYS", "100")
        )
    )
    CA_PQ_OCSP_VALIDITY_DAYS: int = Field(
        default_factory=lambda: int(_get_system_value("CA_PQ_OCSP_VALIDITY_DAYS", "1"))
    )
    PQ_LISTENER_ENABLED: bool = Field(default_factory=_resolve_pq_listener_enabled)

    COMMS_MLKEM_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("COMMS_MLKEM_ENABLED", "true").lower()
        == "true"
    )
    COMMS_MLKEM_DIR: str = Field(
        default_factory=lambda: _get_system_value(
            "COMMS_MLKEM_DIR", "/data/encrypted/mlkem"
        )
    )
    COMMS_MLKEM_KEY_FILENAME: str = Field(
        default_factory=lambda: _get_system_value(
            "COMMS_MLKEM_KEY_FILENAME", "x3dh-identity.key"
        )
    )

    SNI_MODE: Literal["off", "monitor", "hide"] = Field(
        default_factory=lambda: _resolve_sni_mode()
    )
    SNI_MONITOR_RETENTION_HOURS: int = Field(
        default_factory=lambda: int(
            _get_system_value("SNI_MONITOR_RETENTION_HOURS", "72")
        )
    )
    SNI_MONITOR_THROTTLE_PER_HOUR: int = Field(
        default_factory=lambda: int(
            _get_system_value("SNI_MONITOR_THROTTLE_PER_HOUR", "1")
        )
    )
    SNI_HIDE_VERIFY_INTERVAL_HOURS: int = Field(
        default_factory=lambda: int(
            _get_system_value("SNI_HIDE_VERIFY_INTERVAL_HOURS", "24")
        )
    )
    SNI_HIDE_VERIFY_PROBE_HOSTNAME: str = Field(
        default_factory=lambda: _get_system_value(
            "SNI_HIDE_VERIFY_PROBE_HOSTNAME", "crypto.cloudflare.com"
        )
    )
    FRAUD_SNI_DETECTION_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "FRAUD_SNI_DETECTION_ENABLED", "true", bool
        )
    )
    TLS_FP_OBSERVED_FLUSH_SEC: int = Field(
        default_factory=lambda: _get_system_value("TLS_FP_OBSERVED_FLUSH_SEC", "5", int)
    )
    TLS_FP_BLOCK_DURATION_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "TLS_FP_BLOCK_DURATION_SEC", "300", int
        )
    )
    TLS_FP_BLOCK_RECONCILE_INTERVAL_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "TLS_FP_BLOCK_RECONCILE_INTERVAL_SEC", "60", int
        )
    )

    CRL_URL: str | None = Field(default_factory=lambda: os.getenv("ZT_CRL_URL"))
    OCSP_URL: str | None = Field(default_factory=lambda: os.getenv("ZT_OCSP_URL"))
    REVOCATION_LIST_FILE: str = Field(
        default_factory=lambda: _get_system_value("CERT_DIR", "/etc/gadnet/certs")
        + "/revoked.txt"
    )
    ALLOW_REVOCATION_CHECK_FAILURE: bool = Field(
        default_factory=lambda: os.getenv(
            "ZT_ALLOW_REVOCATION_FAILURE", "false"
        ).lower()
        == "true"
    )
    CRL_CACHE_TIMEOUT: int = 3600
    OCSP_TIMEOUT: int = 10

    PKI_FQDN: str = Field(
        default_factory=lambda: _resolve_pki_fqdn(),
        description="FQDN for PKI distribution point (CDP/AIA)",
    )
    PKI_BASE_URL: str = Field(
        default_factory=lambda: f"http://{_resolve_pki_fqdn()}/pki",
        description="Base URL for PKI files (certificates, CRLs)",
    )
    CRL_VALIDITY_DAYS: int = Field(
        default_factory=lambda: _get_system_value("CRL_VALIDITY_DAYS", 1, int),
        description="CRL validity period in days",
    )
    ADMIN_CLIENT_CERT_VALIDITY_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "ADMIN_CLIENT_CERT_VALIDITY_DAYS", 365, int
        ),
        description="Validity of admin client certificates issued by the setup wizard",
    )
    CRL_REFRESH_HOURS: int = Field(
        default_factory=lambda: _get_system_value("CRL_REFRESH_HOURS", 12, int),
        description="How often to regenerate CRL (in hours)",
    )
    OCSP_ENABLED: bool = Field(
        default_factory=lambda: (
            os.getenv("ZT_OCSP_ENABLED")
            or str(_get_system_value("OCSP_ENABLED", "true"))
        ).lower()
        == "true",
        description="Enable OCSP responder endpoint",
    )
    CRL_CHECK_ENABLED: bool = Field(
        default_factory=lambda: (
            os.getenv("ZT_CRL_CHECK_ENABLED")
            or str(_get_system_value("CRL_CHECK_ENABLED", "true"))
        ).lower()
        == "true",
        description="Enable CRL checking for client certificates",
    )
    CA_DIR: str = Field(
        default_factory=lambda: _get_system_value("CA_DIR", "/etc/gadnet/ca"),
        description="Directory for CA certificates and CRLs",
    )
    INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES: list[str] = Field(
        default_factory=lambda: [
            s.strip().lstrip(".")
            for s in str(
                _get_system_value("INTERMEDIATE_CA_PERMITTED_DNS_SUFFIXES", "")
            ).split(",")
            if s.strip()
        ],
        description="Comma-separated DNS suffixes permitted by the Intermediate CA",
    )
    INTERMEDIATE_CA_PERMITTED_IP_NETWORKS: list[str] = Field(
        default_factory=lambda: [
            s.strip()
            for s in str(
                _get_system_value("INTERMEDIATE_CA_PERMITTED_IP_NETWORKS", "")
            ).split(",")
            if s.strip()
        ],
        description="Comma-separated CIDR networks permitted by the Intermediate CA",
    )

    MIN_PASSWORD_LENGTH: int = Field(
        default_factory=lambda: _get_system_value("MIN_PASSWORD_LENGTH", 12, int)
    )
    MAX_PASSWORD_LENGTH: int = Field(
        default_factory=lambda: _get_system_value("MAX_PASSWORD_LENGTH", 128, int)
    )
    PASSWORD_REQUIRE_UPPER: bool = Field(
        default_factory=lambda: _get_system_value("PASSWORD_REQUIRE_UPPER", True, bool)
    )
    PASSWORD_REQUIRE_LOWER: bool = Field(
        default_factory=lambda: _get_system_value("PASSWORD_REQUIRE_LOWER", True, bool)
    )
    PASSWORD_REQUIRE_DIGIT: bool = Field(
        default_factory=lambda: _get_system_value("PASSWORD_REQUIRE_DIGIT", True, bool)
    )
    PASSWORD_REQUIRE_SPECIAL: bool = Field(
        default_factory=lambda: _get_system_value(
            "PASSWORD_REQUIRE_SPECIAL", True, bool
        )
    )

    RATE_LIMIT_PER_MINUTE: str = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_API", "100/minute")
    )
    AUTH_RATE_LIMIT: str = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_LOGIN", "5/minute")
    )
    REFRESH_RATE_LIMIT: str = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_REFRESH", "60/minute")
    )
    RATE_LIMIT_WIFI_CONFIG: str = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_WIFI_CONFIG", "3/hour")
    )
    WIFI_WPA3_SAE_AP_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "WIFI_WPA3_SAE_AP_ENABLED", False, bool
        ),
        description=(
            "Advertise WPA3-SAE on the AP. Keep False on the Pi 5 built-in "
            "FullMAC radio (SAE AP mode unsupported → associate/disassociate "
            "loop). Enable only with an external mac80211 adapter."
        ),
    )
    RATE_LIMIT_API_PER_MINUTE: int = Field(
        default_factory=lambda: _get_system_value(
            "RATE_LIMIT_API_PER_MINUTE", 2000, int
        )
    )
    RATE_LIMIT_AUTH_RECOVERY_PER_MINUTE: int = Field(
        default_factory=lambda: _get_system_value(
            "RATE_LIMIT_AUTH_RECOVERY_PER_MINUTE", 240, int
        )
    )
    RATE_LIMIT_AUTH_REFRESH_PER_MINUTE: int = Field(
        default_factory=lambda: _get_system_value(
            "RATE_LIMIT_AUTH_REFRESH_PER_MINUTE", 120, int
        )
    )
    RATE_LIMIT_WINDOW: int = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_WINDOW", 60, int)
    )
    RATE_LIMIT_REQUESTS: int = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_REQUESTS", 100, int)
    )
    RATE_LIMIT_BLOCK_DURATION: int = Field(
        default_factory=lambda: _get_system_value("RATE_LIMIT_BLOCK_DURATION", 300, int)
    )
    MAX_RATE_VIOLATIONS: int = Field(
        default_factory=lambda: _get_system_value("MAX_RATE_VIOLATIONS", 5, int)
    )
    PROGRESSIVE_RATE_LIMITING: bool = Field(
        default_factory=lambda: os.getenv("ZT_PROGRESSIVE_RATE_LIMIT", "true").lower()
        == "true"
    )
    RATE_LIMIT_FAIL_SECURE: bool = Field(
        default_factory=lambda: os.getenv("ZT_RATE_LIMIT_FAIL_SECURE", "false").lower()
        == "true"
    )
    MAX_FAILED_ATTEMPTS: int = Field(
        default_factory=lambda: _get_system_value("MAX_FAILED_ATTEMPTS", 5, int)
    )
    LOCKOUT_DURATION_MINUTES: int = Field(
        default_factory=lambda: _get_system_value("LOCKOUT_DURATION_MINUTES", 15, int)
    )

    AUTH_FAILURE_THRESHOLD_ELEVATED: int = Field(
        default_factory=lambda: _get_system_value(
            "AUTH_FAILURE_THRESHOLD_ELEVATED", 3, int
        )
    )
    AUTH_FAILURE_THRESHOLD_HIGH: int = Field(
        default_factory=lambda: _get_system_value("AUTH_FAILURE_THRESHOLD_HIGH", 5, int)
    )
    AUTH_FAILURE_THRESHOLD_CRITICAL: int = Field(
        default_factory=lambda: _get_system_value(
            "AUTH_FAILURE_THRESHOLD_CRITICAL", 10, int
        )
    )
    AUTH_FAILURE_THRESHOLD_BLOCKED: int = Field(
        default_factory=lambda: _get_system_value(
            "AUTH_FAILURE_THRESHOLD_BLOCKED", 20, int
        )
    )
    AUTH_BLOCK_TEMPORARY: int = Field(
        default_factory=lambda: _get_system_value("AUTH_BLOCK_TEMPORARY", 300, int)
    )
    AUTH_BLOCK_SHORT: int = Field(
        default_factory=lambda: _get_system_value("AUTH_BLOCK_SHORT", 1800, int)
    )
    AUTH_BLOCK_MEDIUM: int = Field(
        default_factory=lambda: _get_system_value("AUTH_BLOCK_MEDIUM", 7200, int)
    )
    AUTH_BLOCK_LONG: int = Field(
        default_factory=lambda: _get_system_value("AUTH_BLOCK_LONG", 86400, int)
    )
    AUTH_BLOCK_PERMANENT: int = Field(
        default_factory=lambda: _get_system_value("AUTH_BLOCK_PERMANENT", 2592000, int)
    )

    REPLAY_PROTECTION_MAX_AGE_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "REPLAY_PROTECTION_MAX_AGE_SECONDS", 300, int
        )
    )

    CAPTIVE_PIN_MAX_ATTEMPTS: int = Field(
        default_factory=lambda: _get_system_value("CAPTIVE_PIN_MAX_ATTEMPTS", 3, int)
    )
    CAPTIVE_PIN_LOCKOUT_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "CAPTIVE_PIN_LOCKOUT_SECONDS", 300, int
        )
    )
    CAPTIVE_PIN_SESSION_EXPIRY_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "CAPTIVE_PIN_SESSION_EXPIRY_SECONDS", 3600, int
        )
    )
    SETUP_VALIDATION_SESSION_TTL_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "SETUP_VALIDATION_SESSION_TTL_SECONDS", 900, int
        )
    )

    ROOT_CA_WARNING_DAYS: int = Field(
        default_factory=lambda: _get_system_value("ROOT_CA_WARNING_DAYS", 90, int)
    )
    INTERMEDIATE_CA_WARNING_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "INTERMEDIATE_CA_WARNING_DAYS", 60, int
        )
    )
    REVOKE_RATE_LIMIT_SECONDS: int = Field(
        default_factory=lambda: _get_system_value("REVOKE_RATE_LIMIT_SECONDS", 5, int)
    )
    MAX_CERT_FILE_SIZE: int = Field(
        default_factory=lambda: _get_system_value("MAX_CERT_FILE_SIZE_KB", 64, int)
        * 1024
    )
    MAX_CERT_LEDGER_SIZE: int = Field(
        default_factory=lambda: _get_system_value("MAX_CERT_LEDGER_SIZE_KB", 1024, int)
        * 1024
    )
    CERT_LEDGER_RETENTION_DAYS: int = Field(
        default_factory=lambda: _get_system_value("CERT_LEDGER_RETENTION_DAYS", 30, int)
    )

    MAX_SSE_CONNECTIONS: int = Field(
        default_factory=lambda: _get_system_value("MAX_SSE_CONNECTIONS", 100, int)
    )
    GEOIP_MAX_UPLOAD_SIZE: int = Field(
        default_factory=lambda: _get_system_value("GEOIP_MAX_UPLOAD_SIZE_MB", 10, int)
        * 1024
        * 1024
    )
    RECOVERY_CODES_COUNT: int = Field(
        default_factory=lambda: _get_system_value("RECOVERY_CODES_COUNT", 10, int)
    )
    DNS_APPLY_RATE_LIMIT_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "DNS_APPLY_RATE_LIMIT_SECONDS", 60, int
        )
    )
    DNS_BULK_RATE_LIMIT_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "DNS_BULK_RATE_LIMIT_SECONDS", 10, int
        )
    )

    SESSION_TIMEOUT_MINUTES: int = Field(
        default_factory=lambda: _get_system_value("SESSION_TIMEOUT_MINUTES", 30, int)
    )
    SESSION_REFRESH_MINUTES: int = Field(
        default_factory=lambda: _get_system_value("SESSION_REFRESH_MINUTES", 5, int)
    )

    SESSION_LIMIT_ADMIN: int = Field(
        default_factory=lambda: _get_system_value("SESSION_LIMIT_ADMIN", 3, int)
    )
    SESSION_LIMIT_USER: int = Field(
        default_factory=lambda: _get_system_value("SESSION_LIMIT_USER", 5, int)
    )
    SESSION_LIMIT_OPERATOR: int = Field(
        default_factory=lambda: _get_system_value("SESSION_LIMIT_OPERATOR", 4, int)
    )
    SESSION_LIMIT_VIEWER: int = Field(
        default_factory=lambda: _get_system_value("SESSION_LIMIT_VIEWER", 2, int)
    )

    SESSION_ABSOLUTE_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            os.getenv(
                "ZT_SESSION_ABSOLUTE_TIMEOUT",
                str(_get_system_value("SESSION_ABSOLUTE_TIMEOUT_SECONDS", 28800, int)),
            )
        )
    )
    SESSION_HIGH_RISK_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            os.getenv(
                "ZT_HIGH_RISK_TIMEOUT",
                str(_get_system_value("SESSION_HIGH_RISK_TIMEOUT_SECONDS", 300, int)),
            )
        )
    )
    SESSION_CRITICAL_RISK_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            os.getenv(
                "ZT_CRITICAL_RISK_TIMEOUT",
                str(
                    _get_system_value("SESSION_CRITICAL_RISK_TIMEOUT_SECONDS", 60, int)
                ),
            )
        )
    )

    LOCK_SCREEN_TIMEOUT_MINUTES: int = Field(
        default_factory=lambda: _get_system_value(
            "LOCK_SCREEN_TIMEOUT_MINUTES", 10, int
        )
    )
    LOCK_SCREEN_MAX_ATTEMPTS: int = Field(
        default_factory=lambda: _get_system_value("LOCK_SCREEN_MAX_ATTEMPTS", 3, int)
    )

    ALLOWED_NETWORKS: list[str] = Field(
        default_factory=lambda: (
            os.getenv(
                "ZT_ALLOWED_NETWORKS",
                f'{_get_system_value("ADMIN_SUBNET", "192.168.5.0/24")},{_get_system_value("TRUSTED_SUBNET", "192.168.20.0/24")},127.0.0.1/32,{_get_system_value("SETUP_AP_SUBNET", "192.168.100.0/24")},{_get_system_value("ROUTER_SUBNET", "192.168.1.0/24")}',
            ).split(",")
            if os.getenv("ZT_ALLOWED_NETWORKS")
            else [
                f'{_get_system_value("ADMIN_SUBNET", "192.168.5.0/24")}',
                f'{_get_system_value("TRUSTED_SUBNET", "192.168.20.0/24")}',
                "127.0.0.1/32",
                f'{_get_system_value("SETUP_AP_SUBNET", "192.168.100.0/24")}',
                f'{_get_system_value("ROUTER_SUBNET", "192.168.1.0/24")}',
            ]
        )
    )
    ALLOW_ALL_HOSTS: bool = Field(
        default_factory=lambda: os.getenv("ZT_ALLOW_ALL_HOSTS", "false").lower()
        == "true"
    )
    TRUSTED_HOSTS: list[str] = Field(
        default_factory=lambda: (
            os.getenv("ZT_TRUSTED_HOSTS", "").split(",")
            if os.getenv("ZT_TRUSTED_HOSTS")
            else [
                *router_host_names(),
                f"admin-pq.{router_hostname().split('.')[0]}",
                f"pki.{router_hostname()}.local",
                "gadnet.local",
                "admin.gadnet.local",
                "pki.gadnet.local",
                "setup.gadnet.local",
                "localhost",
                "127.0.0.1",
                f'{_get_system_value("ROUTER_IP", "192.168.1.1")}',
                f'{_get_system_value("SETUP_AP_IP", "192.168.100.1")}',
                "captive.apple.com",
                "www.apple.com",
                "connectivitycheck.gstatic.com",
                "connectivitycheck.android.com",
                "clients3.google.com",
                "www.msftconnecttest.com",
                "www.msftncsi.com",
                "detectportal.firefox.com",
                "testserver",
            ]
        )
    )

    CORS_ORIGINS: list[str] = Field(
        default_factory=lambda: (
            os.getenv("ZT_CORS_ORIGINS", "").split(",")
            if os.getenv("ZT_CORS_ORIGINS")
            else [
                *(
                    origin
                    for host in router_host_names()
                    if host in (router_hostname(), legacy_router_hostname())
                    or host.split(".")[0] in ("admin", "setup", "www")
                    for origin in (
                        f"https://{host}",
                        f'https://{host}:{_get_system_value("GADNET_PORT", 8443, value_type=int)}',
                    )
                ),
                f'https://{_get_system_value("ROUTER_IP", "192.168.1.1")}:8443',
                f'https://{_get_system_value("SETUP_AP_IP", "192.168.100.1")}:8443',
                "http://localhost:7070",
                "http://127.0.0.1:7070",
            ]
        )
    )

    @functools.cached_property
    def COOKIE_DOMAIN(self) -> str | None:
        explicit = str(_get_system_value("COOKIE_DOMAIN", "") or "").strip()
        if explicit:
            return explicit
        return None

    SECURITY_MONITORING_ENABLED: bool = True
    REAL_TIME_THREAT_DETECTION: bool = False
    BEHAVIORAL_ANALYTICS: bool = False

    IPS_ENFORCEMENT_MODE: Annotated[
        Literal["off", "dry_run", "auto"],
        Field(
            description=(
                "Global IPS posture: 'off' disables enforcement entirely, "
                "'dry_run' logs would-block events without applying, 'auto' "
                "enforces every alert. Default 'dry_run' for safety."
            ),
            default_factory=lambda: _get_system_value(
                "IPS_ENFORCEMENT_MODE", "dry_run"
            ),
        ),
    ]
    IPS_ENFORCEMENT_ZONES: str = Field(
        default_factory=lambda: _get_system_value("IPS_ENFORCEMENT_ZONES", "*")
    )
    IPS_AUTO_TYPES: Annotated[
        str,
        Field(
            description=(
                "Comma-separated AnomalyType values elevated to AUTO when "
                "the global mode is dry_run. Example: "
                "'security_threat,tls_fingerprint_blocked'."
            ),
            default_factory=lambda: _get_system_value("IPS_AUTO_TYPES", ""),
        ),
    ]
    IPS_AUTO_CRITICAL: Annotated[
        bool,
        Field(
            description=(
                "When True (default), CRITICAL-severity alerts are enforced "
                "regardless of per-type opt-in, as long as IPS_ENFORCEMENT_MODE "
                "is not 'off'."
            ),
            default_factory=lambda: _get_system_value("IPS_AUTO_CRITICAL", True, bool),
        ),
    ]
    IPS_AUTO_EXPIRE_HOURS: Annotated[
        int,
        Field(
            description="Auto-applied DROP rule TTL in hours.",
            ge=1,
            le=168,
            default_factory=lambda: _get_system_value("IPS_AUTO_EXPIRE_HOURS", 1, int),
        ),
    ]
    IPS_ADMIN_AUTHORIZE_GRACE_MINUTES: Annotated[
        int,
        Field(
            description="Minutes an admin's zone decision outranks auto-isolation.",
            ge=0,
            le=1440,
            default_factory=lambda: _get_system_value(
                "IPS_ADMIN_AUTHORIZE_GRACE_MINUTES", 60, int
            ),
        ),
    ]
    IPS_REQUIRE_TIER_AGREEMENT: Annotated[
        bool,
        Field(
            description=(
                "When True (default), non-CRITICAL alerts require Tier-1 "
                "corroboration (metadata['tier1_confirmation']==True) before "
                "auto-enforcement; soft Tier-2 ML signals alone stay dry-run."
            ),
            default_factory=lambda: _get_system_value(
                "IPS_REQUIRE_TIER_AGREEMENT", True, bool
            ),
        ),
    ]
    IPS_RECONCILE_INTERVAL_SEC: Annotated[
        int,
        Field(
            description=(
                "Seconds between IPS isolation reconcile sweeps; 0 disables "
                "automatic release."
            ),
            ge=0,
            default_factory=lambda: _get_system_value(
                "IPS_RECONCILE_INTERVAL_SEC", 60, int
            ),
        ),
    ]
    IPS_RELEASE_FALLBACK_ZONE: Annotated[
        str,
        Field(
            description=(
                "Zone used when releasing an IPS-isolated device whose prior zone "
                "is no longer recorded."
            ),
            default_factory=lambda: _get_system_value(
                "IPS_RELEASE_FALLBACK_ZONE", "guest"
            ),
        ),
    ]

    @field_validator("IPS_AUTO_TYPES", mode="after")
    @classmethod
    def _validate_ips_auto_types(cls, v: str) -> str:
        raw = v or ""
        candidates = {t.strip() for t in raw.split(",") if t.strip()}
        if not candidates:
            return v
        try:
            from .anomaly_types import AnomalyType

            known = {t.value for t in AnomalyType}
        except Exception:
            return v
        unknown = sorted(candidates - known)
        if not unknown:
            return v
        try:
            import logging

            logging.getLogger(__name__).warning(
                f"IPS_AUTO_TYPES contains unknown AnomalyType value(s) "
                f"{unknown}; they will never match an alert and are "
                f"effectively ignored. Known values: {sorted(known)}"
            )
        except Exception:
            pass
        try:
            import asyncio

            from ..infrastructure.logging.audit_logger import audit_logger

            async def _emit() -> None:
                try:
                    await audit_logger.log_security_event(
                        event_type="ips_config_validation",
                        details={
                            "unknown_types": unknown,
                            "known_types": sorted(known),
                            "ignored": True,
                        },
                        severity="low",
                    )
                except Exception:
                    pass

            loop = asyncio.get_event_loop_policy().get_event_loop()
            if loop.is_running():
                loop.create_task(_emit())
        except Exception:
            pass
        return v


class MonitoringConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_MON_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    HEALTH_CHECK_INTERVAL: int = Field(
        default_factory=lambda: _get_system_value("HEALTH_CHECK_INTERVAL", 60, int)
    )
    ANOMALY_DETECTION_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ANOMALY_DETECTION_ENABLED", True, bool
        )
    )

    ML_ALERT_GROUP_WINDOW_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ALERT_GROUP_WINDOW_SECONDS", 600, int
        )
    )
    ML_ALERT_RESOURCE_SUSTAIN_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ALERT_RESOURCE_SUSTAIN_SECONDS", 120, int
        )
    )
    ML_ALERT_CONNECTIONS_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ML_ALERT_CONNECTIONS_ENABLED", True, bool
        )
    )
    ML_ALERT_BANDWIDTH_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ML_ALERT_BANDWIDTH_ENABLED", True, bool
        )
    )
    ML_ALERT_RESOURCES_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ML_ALERT_RESOURCES_ENABLED", True, bool
        )
    )
    ML_ALERT_UPLOAD_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("ML_ALERT_UPLOAD_ENABLED", True, bool)
    )

    ML_ANOMALY_MODEL_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_MODEL_PATH", _data_subpath("ml/anomaly_model.joblib")
        )
    )
    ML_ANOMALY_BEHAVIORAL_PATH: str = Field(
        default_factory=lambda: _data_subpath("ml/tier3_behavioral.json")
    )
    ML_BEHAVIORAL_SAVE_INTERVAL_CYCLES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_BEHAVIORAL_SAVE_INTERVAL_CYCLES", 20, int
        ),
        ge=0,
    )
    ML_ANOMALY_SCORE_THRESHOLD: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_SCORE_THRESHOLD", 0.0, float
        )
    )
    ML_ANOMALY_MIN_TRAINING_SAMPLES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_MIN_TRAINING_SAMPLES", 200, int
        )
    )
    ML_ANOMALY_RETRAIN_INTERVAL_MINUTES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_RETRAIN_INTERVAL_MINUTES", 30, int
        )
    )
    ML_ANOMALY_CONTAMINATION: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_CONTAMINATION", 0.02, float
        )
    )
    ML_ANOMALY_DRIFT_PSI_THRESHOLD: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_DRIFT_PSI_THRESHOLD", 0.2, float
        )
    )
    ML_ANOMALY_STALENESS_HOURS: int = Field(
        default_factory=lambda: _get_system_value("ML_ANOMALY_STALENESS_HOURS", 48, int)
    )
    ML_TIER1_ZONE_OVERRIDES: dict = Field(
        default_factory=lambda: _get_system_json_dict("ML_TIER1_ZONE_OVERRIDES", {})
    )
    ML_TIER1_DEVICE_TYPE_OVERRIDES: dict = Field(
        default_factory=lambda: _get_system_json_dict(
            "ML_TIER1_DEVICE_TYPE_OVERRIDES", {}
        )
    )
    DDOS_ANOMALY_SIGNAL_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "DDOS_ANOMALY_SIGNAL_ENABLED", False, bool
        )
    )
    DDOS_ANOMALY_NEW_CONN_RATE: float = Field(
        default_factory=lambda: _get_system_value(
            "DDOS_ANOMALY_NEW_CONN_RATE", 50.0, float
        )
    )
    DDOS_ANOMALY_BYTES_RATE: float = Field(
        default_factory=lambda: _get_system_value(
            "DDOS_ANOMALY_BYTES_RATE", 52_428_800.0, float
        )
    )
    ML_TIER1_TIME_OVERRIDES: dict = Field(
        default_factory=lambda: _get_system_json_dict("ML_TIER1_TIME_OVERRIDES", {})
    )
    ML_ANOMALY_SCORE_HISTORY_SIZE: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_SCORE_HISTORY_SIZE", 500, int
        )
    )
    ML_ANOMALY_PRE_SERVE_DRIFT_MULTIPLE: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_PRE_SERVE_DRIFT_MULTIPLE", 2.0, float
        )
    )
    ML_ANOMALY_BASELINE_BLEND: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_BASELINE_BLEND", 0.5, float
        )
    )
    ML_ANOMALY_DRIFT_PSI_BINS: int = Field(
        default_factory=lambda: _get_system_value("ML_ANOMALY_DRIFT_PSI_BINS", 10, int)
    )
    ML_ANOMALY_MAX_CONSECUTIVE_DRIFT_REFUSALS: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_MAX_CONSECUTIVE_DRIFT_REFUSALS", 6, int
        )
    )
    ML_TIER1_ZSCORE_THRESHOLD: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_ZSCORE_THRESHOLD", 3.0, float
        )
    )
    ML_TIER1_ZSCORE_MIN_SAMPLES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_ZSCORE_MIN_SAMPLES", 10, int
        )
    )
    ML_TIER1_UNIQUE_PORTS_THRESHOLD: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_UNIQUE_PORTS_THRESHOLD", 20, int
        )
    )
    PORTSCAN_DETECTION_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "PORTSCAN_DETECTION_ENABLED", True, bool
        )
    )
    PORTSCAN_WINDOW_SECONDS: int = Field(
        default_factory=lambda: _get_system_value("PORTSCAN_WINDOW_SECONDS", 60, int)
    )
    PORTSCAN_COOLDOWN_SECONDS: int = Field(
        default_factory=lambda: _get_system_value("PORTSCAN_COOLDOWN_SECONDS", 600, int)
    )
    PORTSCAN_LOG_RATE_PER_MIN: int = Field(
        default_factory=lambda: _get_system_value("PORTSCAN_LOG_RATE_PER_MIN", 120, int)
    )
    PORTSCAN_ALLOW_SOURCES: str = Field(
        default_factory=lambda: str(_get_system_value("PORTSCAN_ALLOW_SOURCES", ""))
    )
    PORTSCAN_SKIP_ROUTER_SERVICES: bool = Field(
        default_factory=lambda: _get_system_value(
            "PORTSCAN_SKIP_ROUTER_SERVICES", True, bool
        )
    )
    SPOOF_ALERT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("SPOOF_ALERT_ENABLED", True, bool)
    )
    SPOOF_ALERT_GRACE_SECONDS: int = Field(
        default_factory=lambda: _get_system_value("SPOOF_ALERT_GRACE_SECONDS", 120, int)
    )
    SPOOF_ALERT_COOLDOWN_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "SPOOF_ALERT_COOLDOWN_SECONDS", 3600, int
        )
    )
    BRUTE_FORCE_DETECTION_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "BRUTE_FORCE_DETECTION_ENABLED", True, bool
        )
    )
    BRUTE_FORCE_POLL_SECONDS: int = Field(
        default_factory=lambda: _get_system_value("BRUTE_FORCE_POLL_SECONDS", 5, int)
    )
    KERNEL_LOG_PATH: str = Field(
        default_factory=lambda: str(
            _get_system_value("KERNEL_LOG_PATH", "/var/log/messages")
        )
    )
    ML_TIER1_BRUTE_FORCE_WINDOW_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_BRUTE_FORCE_WINDOW_SECONDS", 60, int
        )
    )
    ML_TIER1_CRITICAL_MULTIPLIER: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_CRITICAL_MULTIPLIER", 10, int
        )
    )
    ML_TIER1_CPU_USAGE_THRESHOLD: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_CPU_USAGE_THRESHOLD", 0.98, float
        )
    )
    ML_TIER1_MEMORY_USAGE_THRESHOLD: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_MEMORY_USAGE_THRESHOLD", 0.98, float
        )
    )
    ML_TIER1_EXFIL_UPLOAD_FLOOR_MIBPS: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_TIER1_EXFIL_UPLOAD_FLOOR_MIBPS", 4.0, float
        )
    )
    ML_ANOMALY_HIGH_SEVERITY_MARGIN: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_HIGH_SEVERITY_MARGIN", 0.1, float
        )
    )
    ML_ANOMALY_MAX_COHORTS: int = Field(
        default_factory=lambda: _get_system_value("ML_ANOMALY_MAX_COHORTS", 64, int),
        ge=1,
        le=256,
    )
    ML_ANOMALY_NORMAL_BUFFER_SIZE: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_ANOMALY_NORMAL_BUFFER_SIZE", 2000, int
        )
    )
    ML_DEVICE_EVENTS_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEVICE_EVENTS_ENABLED", True, bool
        )
    )
    ML_DEST_NOVELTY_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("ML_DEST_NOVELTY_ENABLED", True, bool)
    )
    ML_DEST_NOVELTY_BASELINE_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEST_NOVELTY_BASELINE_DAYS", 14, int
        )
    )
    ML_DEST_NOVELTY_WARMUP_DAYS: int = Field(
        default_factory=lambda: _get_system_value("ML_DEST_NOVELTY_WARMUP_DAYS", 3, int)
    )
    ML_DEST_NOVELTY_MAX_PER_DEVICE: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEST_NOVELTY_MAX_PER_DEVICE", 2000, int
        )
    )
    ML_DEST_NOVELTY_PREFIX_V4: int = Field(
        default_factory=lambda: _get_system_value("ML_DEST_NOVELTY_PREFIX_V4", 24, int)
    )
    ML_DEST_NOVELTY_PREFIX_V6: int = Field(
        default_factory=lambda: _get_system_value("ML_DEST_NOVELTY_PREFIX_V6", 48, int)
    )
    ML_DEST_NOVELTY_SESSION_MINUTES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEST_NOVELTY_SESSION_MINUTES", 30, int
        )
    )
    ML_DEST_NOVELTY_MAX_BYTES_PER_SECOND: float = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEST_NOVELTY_MAX_BYTES_PER_SECOND", 2048.0, float
        )
    )
    ML_DEST_NOVELTY_HIGH_SESSION_MINUTES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEST_NOVELTY_HIGH_SESSION_MINUTES", 120, int
        )
    )
    ML_DEST_NOVELTY_ALERT_COOLDOWN_MINUTES: int = Field(
        default_factory=lambda: _get_system_value(
            "ML_DEST_NOVELTY_ALERT_COOLDOWN_MINUTES", 60, int
        )
    )
    ZT_C2_BEACON_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("ZT_C2_BEACON_ENABLED", True, bool)
    )

    ADMIN_SERVER_TIMING_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ADMIN_SERVER_TIMING_ENABLED", True, bool
        )
    )
    ADMIN_SLOWLOG_MS: int = Field(
        default_factory=lambda: _get_system_value("ADMIN_SLOWLOG_MS", 400, int)
    )
    ADMIN_SLOWLOG_AUDIT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "ADMIN_SLOWLOG_AUDIT_ENABLED", True, bool
        )
    )
    ADMIN_SLOWLOG_MIN_GAP_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "ADMIN_SLOWLOG_MIN_GAP_SECONDS", 10, int
        )
    )
    ROUTER_HISTORY_RETENTION_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "ROUTER_HISTORY_RETENTION_DAYS", 2, int
        )
    )
    REDIS_OP_SLOWLOG_MS: int = Field(
        default_factory=lambda: _get_system_value("REDIS_OP_SLOWLOG_MS", 30, int)
    )
    NETWORK_MAP_INFRA_PERSIST_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "NETWORK_MAP_INFRA_PERSIST_SEC", 300, int
        )
    )

    TRAFFIC_ACCT_MODE: Literal["off", "aggregate", "per-device"] = Field(
        default_factory=lambda: _get_system_value("TRAFFIC_ACCT_MODE", "")
        or (
            "per-device"
            if _get_system_value("TRAFFIC_ACCT_ENABLED", True, bool)
            else "aggregate"
        )
    )
    _traffic_acct_mode_revision: int = PrivateAttr(default=0)
    _traffic_acct_mode_epoch: str = PrivateAttr(
        default_factory=lambda: str(_get_system_value(TRAFFIC_ACCT_MODE_EPOCH_KEY, ""))
    )
    TRAFFIC_ACCT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("TRAFFIC_ACCT_ENABLED", False, bool)
    )
    TRAFFIC_ACCT_POLL_INTERVAL_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_POLL_INTERVAL_SECONDS", 15, int
        ),
        ge=5,
    )
    TRAFFIC_ACCT_RETENTION_HOURS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_RETENTION_HOURS", 72, int
        ),
        ge=1,
    )
    TRAFFIC_ACCT_BUCKET_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_BUCKET_SECONDS", 900, int
        ),
        ge=60,
        le=3600,
    )
    TRAFFIC_ACCT_HISTORY_DAYS: int = Field(
        default_factory=lambda: _get_system_value("TRAFFIC_ACCT_HISTORY_DAYS", 30, int),
        ge=0,
        le=30,
    )
    TRAFFIC_ACCT_TOP_N: int = Field(
        default_factory=lambda: _get_system_value("TRAFFIC_ACCT_TOP_N", 50, int),
        ge=1,
    )
    TRAFFIC_ACCT_MAX_TRACKED_FLOWS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_MAX_TRACKED_FLOWS", 131072, int
        ),
        ge=1024,
    )
    TRAFFIC_ACCT_CACHE_TTL_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_CACHE_TTL_SECONDS", 30, int
        ),
        ge=5,
    )
    TRAFFIC_ACCT_RDNS_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_RDNS_ENABLED", True, bool
        )
    )
    TRAFFIC_ACCT_RDNS_TTL_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_RDNS_TTL_SECONDS", 21600, int
        ),
        ge=60,
    )
    TRAFFIC_ACCT_VIEW_RATE_PER_MIN: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_VIEW_RATE_PER_MIN", 240, int
        ),
        ge=10,
    )

    TRAFFIC_ACCT_PRESET: Annotated[
        Literal["tightened", "standard", "forensic"],
        Field(
            description=(
                "Retention preset: 'tightened' shortens aggregate TTL, "
                "'standard' keeps 72h (default), 'forensic' adds per-flow "
                "records with timestamp for incident-response audit."
            ),
            default_factory=lambda: _get_system_value(
                "TRAFFIC_ACCT_PRESET", "standard"
            ),
        ),
    ]
    TRAFFIC_ACCT_TIGHTENED_HOURS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_TIGHTENED_HOURS", 24, int
        ),
        ge=1,
        le=72,
    )
    TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS", 30, int
        ),
        ge=1,
        le=90,
    )
    TRAFFIC_ACCT_FORENSIC_REDIS_KEY_CAP: int = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_FORENSIC_REDIS_KEY_CAP", 2_000_000, int
        ),
        ge=10_000,
    )
    TRAFFIC_ACCT_FORENSIC_CONSENT_TS: str = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_FORENSIC_CONSENT_TS", ""
        )
    )
    TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN: str = Field(
        default_factory=lambda: _get_system_value(
            "TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN", ""
        )
    )

    METRICS_HISTORY_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("METRICS_HISTORY_ENABLED", True, bool)
    )
    METRICS_HISTORY_SAMPLE_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "METRICS_HISTORY_SAMPLE_SEC", 30, int
        ),
        ge=5,
    )
    METRICS_HISTORY_WINDOW_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "METRICS_HISTORY_WINDOW_SEC", 86400, int
        ),
        ge=60,
    )
    METRICS_HISTORY_MAX_POINTS: int = Field(
        default_factory=lambda: _get_system_value(
            "METRICS_HISTORY_MAX_POINTS", 120, int
        ),
        ge=10,
    )
    DASHBOARD_TTL_DNS_STATS_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DASHBOARD_TTL_DNS_STATS_SEC", 30, int
        ),
        ge=1,
    )
    DASHBOARD_TTL_AI_SUMMARY_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DASHBOARD_TTL_AI_SUMMARY_SEC", 60, int
        ),
        ge=1,
    )
    DASHBOARD_TTL_SECURITY_SUMMARY_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DASHBOARD_TTL_SECURITY_SUMMARY_SEC", 30, int
        ),
        ge=1,
    )

    @model_validator(mode="after")
    def _validate_preset_consistency(self) -> "MonitoringConfig":
        object.__setattr__(
            self, "TRAFFIC_ACCT_ENABLED", self.TRAFFIC_ACCT_MODE != "off"
        )
        if self.TRAFFIC_ACCT_PRESET == "forensic" and not self.TRAFFIC_ACCT_ENABLED:
            import logging as _l

            _l.getLogger(__name__).warning(
                "TRAFFIC_ACCT_PRESET='forensic' but TRAFFIC_ACCT_ENABLED is "
                "False - flow records will not be written until accounting is "
                "enabled."
            )
        return self

    def apply_traffic_acct_mode(self, mode: str, *, epoch: str | None = None) -> bool:
        if mode not in ("off", "aggregate", "per-device"):
            return False
        if epoch is None:
            epoch = self._traffic_acct_mode_epoch
        if mode != self.TRAFFIC_ACCT_MODE or epoch != self._traffic_acct_mode_epoch:
            self._traffic_acct_mode_revision += 1
        self._traffic_acct_mode_epoch = epoch
        object.__setattr__(self, "TRAFFIC_ACCT_MODE", mode)
        object.__setattr__(self, "TRAFFIC_ACCT_ENABLED", mode != "off")
        return True

    @property
    def traffic_acct_mode_revision(self) -> int:
        return self._traffic_acct_mode_revision

    @property
    def traffic_acct_mode_epoch(self) -> str:
        return self._traffic_acct_mode_epoch

    def effective_aggregate_ttl_seconds(self) -> int:
        if self.TRAFFIC_ACCT_PRESET == "tightened":
            hours = int(self.TRAFFIC_ACCT_TIGHTENED_HOURS)
        else:
            hours = int(self.TRAFFIC_ACCT_RETENTION_HOURS)
        return max(60, hours * 3600)

    def effective_retention_hours(self) -> int:
        return max(1, self.effective_aggregate_ttl_seconds() // 3600)

    def effective_flow_ttl_seconds(self) -> int:
        days = int(self.TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS)
        return max(86400, days * 86400 + 3600)

    @property
    def flow_enabled(self) -> bool:
        return (
            self.TRAFFIC_ACCT_MODE == "per-device"
            and self.TRAFFIC_ACCT_PRESET == "forensic"
        )


class DatabaseConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    REDIS_HOST: Annotated[str, Field(description="Redis server hostname")] = Field(
        default_factory=lambda: _get_system_value("REDIS_HOST", "127.0.0.1")
    )
    REDIS_PORT: Annotated[
        int, Field(description="Redis server port", ge=1, le=65535)
    ] = Field(default_factory=lambda: int(_get_system_value("REDIS_PORT", "6379")))
    REDIS_DB: Annotated[
        int, Field(description="Redis database number", ge=0, le=15)
    ] = Field(default_factory=lambda: int(_get_system_value("REDIS_DATABASE", "0")))
    REDIS_PASSWORD: Annotated[
        str, Field(description="Redis authentication password (default user)")
    ] = Field(default_factory=lambda: _get_redis_password())
    REDIS_APP_PASSWORD: Annotated[
        str,
        Field(description="Redis password for the least-privilege gadnet-app ACL user"),
    ] = Field(default_factory=lambda: _get_system_value("REDIS_APP_PASSWORD", ""))
    REDIS_DECODE_RESPONSES: Annotated[
        bool, Field(description="Automatically decode Redis responses")
    ] = True

    REDIS_MAX_CONNECTIONS: Annotated[
        int, Field(description="Maximum Redis connections in pool", ge=1, le=1000)
    ] = Field(
        default_factory=lambda: int(_get_system_value("REDIS_MAX_CONNECTIONS", "50"))
    )
    REDIS_HEALTH_CHECK_INTERVAL: Annotated[
        int, Field(description="Health check interval in seconds", ge=1, le=3600)
    ] = 30

    DATA_DIR: str = Field(default_factory=lambda: _resolve_data_dir())
    USERS_FILE: str = Field(default_factory=lambda: _data_subpath("users.json"))
    DEVICES_FILE: str = Field(default_factory=lambda: _data_subpath("devices.json"))
    SESSIONS_FILE: str = Field(default_factory=lambda: _data_subpath("sessions.json"))
    POLICIES_FILE: str = Field(default_factory=lambda: _data_subpath("policies.json"))

    BACKUP_DIR: str = Field(default_factory=lambda: _data_subpath("backups"))
    BACKUP_RETENTION_DAYS: int = 30
    BACKUP_LIFECYCLE_MIN_INTERVAL_HOURS: int = Field(
        ge=1,
        le=24,
        default_factory=lambda: int(
            _get_system_value("BACKUP_LIFECYCLE_MIN_INTERVAL_HOURS", "24")
        ),
    )


class DNSConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="", env_file=_ENV_FILE, env_file_encoding="utf-8", extra="ignore"
    )

    UNBOUND_CONF_DIR: str = Field(
        default_factory=lambda: _get_system_value(
            "UNBOUND_CONF_DIR", "/etc/unbound/conf.d"
        )
    )
    UNBOUND_TLS_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UNBOUND_TLS_KEY_PATH", "/etc/unbound/tls/server.key"
        )
    )
    UNBOUND_TLS_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UNBOUND_TLS_CERT_PATH", "/etc/unbound/tls/server.pem"
        )
    )
    UNBOUND_TRUST_ANCHOR_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UNBOUND_TRUST_ANCHOR_PATH", "/var/lib/unbound/root.key"
        )
    )

    DNS_POLICY_FRONT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "DNS_POLICY_FRONT_ENABLED", True, bool
        )
    )
    UNBOUND_FRONT_PORT: int = Field(
        default_factory=lambda: _get_system_value("UNBOUND_FRONT_PORT", 5335, int)
    )
    UNBOUND_RESOLVER_PORT: int = Field(
        default_factory=lambda: _get_system_value("UNBOUND_RESOLVER_PORT", 5354, int)
    )
    UNBOUND_RESOLVER_CONF_DIR: str = Field(
        default_factory=lambda: _get_system_value(
            "UNBOUND_RESOLVER_CONF_DIR", "/etc/unbound/resolver.d"
        )
    )

    DNS_QUERY_LOG_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "DNS_QUERY_LOG_PATH", "/var/log/unbound/unbound.log"
        )
    )
    DHCP_LOG_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "DHCP_LOG_PATH", "/var/log/dnsmasq.log"
        )
    )

    DNS_HEALTH_CHECK_TIMEOUT: float = Field(
        default_factory=lambda: _get_system_value(
            "DNS_HEALTH_CHECK_TIMEOUT", "5", float
        )
    )

    DOH_SERVER_PORT: int = Field(
        default_factory=lambda: _get_system_value("DOH_SERVER_PORT", "443", int)
    )
    DOH_SERVER_ENDPOINT: str = Field(
        default_factory=lambda: _get_system_value("DOH_SERVER_ENDPOINT", "/dns-query")
    )
    DOH_RESPONSE_PADDING_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "DOH_RESPONSE_PADDING_ENABLED", "true", bool
        )
    )
    DOH_DISCOVERY_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("DOH_DISCOVERY_ENABLED", "true", bool)
    )

    DOT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("DOT_ENABLED", "true", bool)
    )
    DOT_PRIMARY_SERVER: str = Field(
        default_factory=lambda: _get_system_value("DOT_PRIMARY_SERVER", "1.1.1.1")
    )
    DOT_PRIMARY_HOSTNAME: str = Field(
        default_factory=lambda: _get_system_value(
            "DOT_PRIMARY_HOSTNAME", "cloudflare-dns.com"
        )
    )
    DOT_SECONDARY_SERVER: str = Field(
        default_factory=lambda: _get_system_value("DOT_SECONDARY_SERVER", "8.8.8.8")
    )
    DOT_SECONDARY_HOSTNAME: str = Field(
        default_factory=lambda: _get_system_value(
            "DOT_SECONDARY_HOSTNAME", "dns.google"
        )
    )

    DOT_TLS_IDLE_TIMEOUT_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DOT_TLS_IDLE_TIMEOUT_SEC", "10", int
        ),
        ge=1,
        le=3600,
    )

    DOT_HEALTH_PROBE_NAME: str = Field(
        default_factory=lambda: _get_system_value(
            "DOT_HEALTH_PROBE_NAME", "dns.quad9.net"
        )
    )

    DOH_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("DOH_ENABLED", "false", bool)
    )

    DOQ_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("DOQ_ENABLED", "false", bool)
    )
    DOQ_SERVER_PORT: int = Field(
        default_factory=lambda: _get_system_value("DOQ_SERVER_PORT", "853", int)
    )

    DNSSEC_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("DNSSEC_ENABLED", "true", bool)
    )
    DNSSEC_PERMISSIVE: bool = Field(
        default_factory=lambda: _get_system_value("DNSSEC_PERMISSIVE", "false", bool)
    )
    DNSSEC_INSECURE_DOMAINS: str = Field(
        default_factory=lambda: _get_system_value(
            "DNSSEC_INSECURE_DOMAINS", router_hostname()
        )
    )

    ZT_FORCE_ROUTER_DNS: bool = Field(
        default_factory=lambda: _get_system_value("ZT_FORCE_ROUTER_DNS", "true", bool),
        description=(
            "F16.C1 / firewall-verify FW-HIGH-03: redirect all port-53 "
            "traffic to local Unbound at iptables level (DNAT to router). "
            "Default flipped to true (2026-04-26) - Zero-Trust posture "
            "requires the router to be the authoritative DNS path, "
            "otherwise plain DNS to 8.8.8.8 silently bypasses RPZ rules. "
            "Set ZT_FORCE_ROUTER_DNS=false to opt out (e.g. when running "
            "behind an upstream NAT64 / DoH-aware proxy)."
        ),
    )

    ZT_BLOCK_PUBLIC_DOH: bool = Field(
        default_factory=lambda: _get_system_value("ZT_BLOCK_PUBLIC_DOH", "true", bool),
        description=(
            "firewall-verify FW-HIGH-02: REJECT egress TCP/443 to known "
            "public DoH endpoints (Cloudflare, Google, Quad9, AdGuard, "
            "OpenDNS, NextDNS, ControlD, Mullvad, etc.). The blocklist "
            "is curated to resolver-only IPs - adding a webhost is a UX "
            "regression. Default true: without this, browsers' built-in "
            "Trusted Recursive Resolver (Firefox / Edge) tunnels every "
            "DNS query inside HTTPS and bypasses RPZ entirely. See "
            "api/network/doh_blocklist.py for the curated list."
        ),
    )

    ZT_BLOCK_PUBLIC_DOQ: bool = Field(
        default_factory=lambda: _get_system_value("ZT_BLOCK_PUBLIC_DOQ", "true", bool),
        description=(
            "DoQ analog of ZT_BLOCK_PUBLIC_DOH. REJECT egress UDP/853 to the "
            "same curated resolver IPs (the providers anycast DoH/DoT/DoQ "
            "from a single host). Default true: without this, Android 11+ "
            "and ad-blocker apps could speak DNS-over-QUIC straight to "
            "Cloudflare/Google/Quad9/AdGuard and bypass RPZ via UDP/853. "
            "Reuses api/network/doh_blocklist.py - the IP set is identical."
        ),
    )

    DNS_COND_L3_ENFORCEMENT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_L3_ENFORCEMENT_ENABLED", "true", bool
        )
    )
    DNS_COND_FLUSH_UNBOUND_CACHE: bool = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_FLUSH_UNBOUND_CACHE", "true", bool
        )
    )
    DNS_COND_FLUSH_CONNTRACK: bool = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_FLUSH_CONNTRACK", "true", bool
        )
    )
    DNS_COND_RENEW_ON_TRAFFIC: bool = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_RENEW_ON_TRAFFIC", "true", bool
        )
    )
    DNS_COND_RENEW_MAX_MINUTES: int = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_RENEW_MAX_MINUTES", "120", int
        ),
        ge=0,
        le=1440,
    )
    DNS_COND_RECONCILE_INTERVAL_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_RECONCILE_INTERVAL_SEC", "60", int
        )
    )
    DNS_SCHEDULE_TICK_SEC: int = Field(
        default_factory=lambda: _get_system_value("DNS_SCHEDULE_TICK_SEC", "60", int)
    )
    DNS_RPZ_REGEN_INTERVAL_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DNS_RPZ_REGEN_INTERVAL_SEC", "3600", int
        )
    )
    DNS_SOURCE_SYNC_INTERVAL_SEC: int = Field(
        default_factory=lambda: _get_system_value(
            "DNS_SOURCE_SYNC_INTERVAL_SEC", "600", int
        )
    )
    DNS_COND_IPTABLES_CHAIN_PREFIX: str = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_IPTABLES_CHAIN_PREFIX", "GADNET_COND_BLOCK_"
        )
    )
    DNS_COND_PORT_CHAIN_PREFIX: str = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_PORT_CHAIN_PREFIX", "GADNET_RD_BLOCK_"
        )
    )
    FRAUD_REMOTE_DESKTOP_TCP_PORTS: str = Field(
        default_factory=lambda: _get_system_value(
            "FRAUD_REMOTE_DESKTOP_TCP_PORTS", "3389,5900:5906,5938,7070"
        )
    )
    FRAUD_REMOTE_DESKTOP_UDP_PORTS: str = Field(
        default_factory=lambda: _get_system_value(
            "FRAUD_REMOTE_DESKTOP_UDP_PORTS", "3389"
        )
    )
    DNS_COND_ACTIVATION_TIMEOUT_SEC: float = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_ACTIVATION_TIMEOUT_SEC", "120", float
        )
    )
    DNS_COND_LOCK_WAIT_SEC: float = Field(
        default_factory=lambda: _get_system_value("DNS_COND_LOCK_WAIT_SEC", "30", float)
    )
    DNS_COND_REMOTE_CONFIRM_SEC: float = Field(
        default_factory=lambda: _get_system_value(
            "DNS_COND_REMOTE_CONFIRM_SEC", "8", float
        )
    )


MDNS_IPV4_MULTICAST_GROUP = "224.0.0.251"
MDNS_IPV6_MULTICAST_GROUP = "ff02::fb"
MDNS_PORT = 5353
IPV4_MULTICAST_NET = "224.0.0.0/4"


WAN_INTERFACES_CONF_PATH = "/etc/gadnet/network-interfaces.conf"
SYSFS_NET_ROOT = "/sys/class/net"
WAN_PROBE_CANDIDATES: tuple[str, ...] = ("end0", "eth0", "eth1", "usb0")
WAN_INTERFACE_FALLBACK = "eth0"
_WAN_EXCLUDED_PREFIXES = (
    "lo",
    "br-",
    "bridge",
    "veth",
    "docker",
    "tun",
    "tap",
    "dummy",
    "bond",
    "sit",
    "ip6tnl",
    "gre",
    "ppp",
    "wanv",
    "ifb",
    "wlan",
    "wlp",
)
_WAN_INTERFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,15}$")
_VLAN_CHILD_RE = re.compile(r"\.[0-9]{1,4}$")
_wan_interface_cache: dict[str, str | None] = {"name": None}


def _read_wan_iface_from_interfaces_conf(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export ") :].lstrip()
                if not line.startswith("WAN_IFACE="):
                    continue
                value = line[len("WAN_IFACE=") :].strip().strip('"').strip("'")
                return value or None
    except OSError:
        return None
    return None


def _wan_sort_key(name: str) -> tuple[int, str, int, str]:
    bus_rank = 3
    try:
        device = os.path.realpath(os.path.join(SYSFS_NET_ROOT, name, "device"))
    except OSError:
        device = ""
    if device:
        if "usb" in device:
            bus_rank = 2
        elif "pci" in device:
            bus_rank = 1
        else:
            bus_rank = 0
    trailing = re.search(r"\d+$", name)
    digits = trailing.group(0) if trailing else ""
    base = name[: len(name) - len(digits)]
    index = int(digits) if digits and len(digits) <= 9 else 0
    return (bus_rank, base, index, name)


def _enumerate_wired_from_sysfs(sysfs_root: str) -> list[str]:
    try:
        names = os.listdir(sysfs_root)
    except OSError:
        return []

    wired: list[str] = []
    for name in names:
        if name.startswith(_WAN_EXCLUDED_PREFIXES):
            continue
        if _VLAN_CHILD_RE.search(name):
            continue
        path = os.path.join(sysfs_root, name)
        if os.path.isdir(os.path.join(path, "wireless")) or os.path.exists(
            os.path.join(path, "phy80211")
        ):
            continue
        try:
            with open(os.path.join(path, "type"), encoding="utf-8") as fh:
                if fh.read().strip() != "1":
                    continue
        except OSError:
            continue
        wired.append(name)

    preferred = [n for n in WAN_PROBE_CANDIDATES if n in wired]
    rest = sorted((n for n in wired if n not in preferred), key=_wan_sort_key)
    return preferred + rest


def _probe_wan_iface_from_sysfs(sysfs_root: str) -> str | None:
    candidates = _enumerate_wired_from_sysfs(sysfs_root)
    return candidates[0] if candidates else None


def read_interface_roles(
    path: str = WAN_INTERFACES_CONF_PATH,
) -> dict[str, str]:
    roles: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[len("export ") :].lstrip()
                key, _, value = line.partition("=")
                key = key.strip()
                if not key.isidentifier():
                    continue
                roles[key] = value.strip().strip('"').strip("'")
    except OSError:
        return {}
    if roles and "IFACE_DETECT_STATUS" not in roles:
        roles["IFACE_DETECT_STATUS"] = "partial"
        roles.setdefault("IFACE_TOPOLOGY", "unknown")
    return roles


def resolve_wan_interface_optional(
    *,
    interfaces_conf: str = WAN_INTERFACES_CONF_PATH,
) -> str | None:
    roles = read_interface_roles(interfaces_conf)
    if roles.get("IFACE_DETECT_STATUS") == "ok" and not roles.get("WAN_IFACE"):
        return None
    active = roles.get("WAN_L3_IFACE", "")
    if _WAN_INTERFACE_NAME_RE.fullmatch(active):
        return active
    return resolve_wan_interface(interfaces_conf=interfaces_conf)


def resolve_lan_interfaces(
    *,
    interfaces_conf: str = WAN_INTERFACES_CONF_PATH,
) -> list[str]:
    return read_interface_roles(interfaces_conf).get("LAN_INTERFACES", "").split()


IFNAMSIZ_MAX = 15


def vlan_subif_name(base: str, vlan_id: int | str) -> str:
    suffix = f".{vlan_id}"
    name = f"{base}{suffix}"
    if len(name) <= IFNAMSIZ_MAX:
        return name
    return f"{base[: IFNAMSIZ_MAX - len(suffix)]}{suffix}"


def resolve_vlan_base_interface(
    *,
    interfaces_conf: str = WAN_INTERFACES_CONF_PATH,
    roles: dict[str, str] | None = None,
) -> str:
    pinned = str(_get_system_value("VLAN_BASE_INTERFACE", "") or "").strip()
    if pinned:
        return pinned
    if roles is None:
        roles = read_interface_roles(interfaces_conf)
    trunk = roles.get("TRUNK_INTERFACE", "").strip()
    if trunk:
        return trunk
    lan = roles.get("LAN_INTERFACES", "").split()
    return lan[0] if lan else ""


def invalidate_wan_interface_cache() -> None:
    _wan_interface_cache["name"] = None


def resolve_wan_interface(
    *,
    interfaces_conf: str = WAN_INTERFACES_CONF_PATH,
    sysfs_root: str = SYSFS_NET_ROOT,
    use_cache: bool = True,
) -> str:
    cached = _wan_interface_cache["name"] if use_cache else None
    if cached:
        if not os.path.isdir(sysfs_root) or os.path.isdir(
            os.path.join(sysfs_root, cached)
        ):
            return cached

    pinned = str(_get_system_value("WAN_INTERFACE", "") or "").strip()
    l3 = read_interface_roles(interfaces_conf).get("WAN_L3_IFACE", "").strip()
    if l3 and _WAN_INTERFACE_NAME_RE.match(l3):
        resolved, source = l3, f"{interfaces_conf} WAN_L3_IFACE"
    elif pinned and _WAN_INTERFACE_NAME_RE.match(pinned):
        resolved, source = pinned, "system.conf WAN_INTERFACE"
    else:
        from_conf = _read_wan_iface_from_interfaces_conf(interfaces_conf)
        if from_conf and _WAN_INTERFACE_NAME_RE.match(from_conf):
            resolved, source = from_conf, interfaces_conf
        else:
            probed = _probe_wan_iface_from_sysfs(sysfs_root)
            if probed:
                resolved, source = probed, "sysfs probe"
            else:
                resolved, source = WAN_INTERFACE_FALLBACK, "fallback"
                roles = read_interface_roles(interfaces_conf)
                if roles.get("IFACE_DETECT_STATUS") == "ok":
                    get_logger(__name__).info(
                        "No WAN interface on this hardware (topology %r); "
                        "callers that can handle it should use "
                        "resolve_wan_interface_optional()",
                        roles.get("IFACE_TOPOLOGY", "unknown"),
                    )
                else:
                    get_logger(__name__).warning(
                        "WAN interface could not be resolved (no WAN_INTERFACE "
                        "in system.conf, no %s, no wired port under %s); "
                        "falling back to %r",
                        interfaces_conf,
                        sysfs_root,
                        WAN_INTERFACE_FALLBACK,
                    )
    get_logger(__name__).debug("WAN interface resolved to %r via %s", resolved, source)
    if use_cache:
        _wan_interface_cache["name"] = resolved
    return resolved


class NetworkConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_NET_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ROUTER_IP: Annotated[
        str,
        Field(
            description="Router IP address",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value("ROUTER_IP", "192.168.1.1"),
        ),
    ]
    ROUTER_SUBNET: Annotated[
        str,
        Field(
            description="Router LAN subnet (CIDR)",
            default_factory=lambda: _get_system_value(
                "ROUTER_SUBNET", "192.168.1.0/24"
            ),
        ),
    ]
    SETUP_AP_IP: Annotated[
        str,
        Field(
            description="Setup AP IP address for initial configuration",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value("SETUP_AP_IP", "192.168.100.1"),
        ),
    ]

    GEOBLOCK_ENABLED: Annotated[
        bool,
        Field(
            description="Master switch for country-level geo-blocking",
            default_factory=lambda: _get_system_value(
                "GEOBLOCK_ENABLED", "false", bool
            ),
        ),
    ]
    GEOBLOCK_COUNTRIES: Annotated[
        str,
        Field(
            description="CSV of ISO-3166-1 alpha-2 country codes to block (e.g. RU,KP,IR)",
            default_factory=lambda: _get_system_value("GEOBLOCK_COUNTRIES", ""),
        ),
    ]
    GEOBLOCK_DIRECTION: Annotated[
        str,
        Field(
            description="Which flow direction to drop: 'dst' (outbound to country), 'src' (inbound), or 'both'",
            default_factory=lambda: _get_system_value("GEOBLOCK_DIRECTION", "both"),
        ),
    ]
    GEOBLOCK_CHAIN: Annotated[
        str,
        Field(
            description="iptables chain name for geo-block DROP rules",
            default_factory=lambda: _get_system_value(
                "GEOBLOCK_CHAIN", "GADNET_GEOBLOCK"
            ),
        ),
    ]
    GEOBLOCK_BLOCKS_V4_CSV_PATH: Annotated[
        str,
        Field(
            description="Path to GeoLite2-Country-Blocks-IPv4.csv",
            default_factory=lambda: _get_system_value(
                "GEOBLOCK_BLOCKS_V4_CSV_PATH",
                "data/geoip/GeoLite2-Country-Blocks-IPv4.csv",
            ),
        ),
    ]
    GEOBLOCK_BLOCKS_V6_CSV_PATH: Annotated[
        str,
        Field(
            description="Path to GeoLite2-Country-Blocks-IPv6.csv",
            default_factory=lambda: _get_system_value(
                "GEOBLOCK_BLOCKS_V6_CSV_PATH",
                "data/geoip/GeoLite2-Country-Blocks-IPv6.csv",
            ),
        ),
    ]
    GEOBLOCK_LOCATIONS_CSV_PATH: Annotated[
        str,
        Field(
            description="Path to GeoLite2-Country-Locations-en.csv",
            default_factory=lambda: _get_system_value(
                "GEOBLOCK_LOCATIONS_CSV_PATH",
                "data/geoip/GeoLite2-Country-Locations-en.csv",
            ),
        ),
    ]

    P2P_BLOCK_ENABLED: Annotated[
        bool,
        Field(
            description="Master switch for firewall P2P/BitTorrent port blocking",
            default_factory=lambda: _get_system_value(
                "P2P_BLOCK_ENABLED", "false", bool
            ),
        ),
    ]
    P2P_BLOCK_TCP_PORTS: Annotated[
        str,
        Field(
            description="CSV of TCP ports/ranges to drop for P2P (default BitTorrent 6881-6889)",
            default_factory=lambda: _get_system_value(
                "P2P_BLOCK_TCP_PORTS", "6881:6889"
            ),
        ),
    ]
    P2P_BLOCK_UDP_PORTS: Annotated[
        str,
        Field(
            description="CSV of UDP ports/ranges to drop for P2P (default DHT 6881 + tracker 6969)",
            default_factory=lambda: _get_system_value(
                "P2P_BLOCK_UDP_PORTS", "6881,6969"
            ),
        ),
    ]
    P2P_BLOCK_CHAIN: Annotated[
        str,
        Field(
            description="iptables chain name for P2P port DROP rules",
            default_factory=lambda: _get_system_value(
                "P2P_BLOCK_CHAIN", "GADNET_P2P_BLOCK"
            ),
        ),
    ]
    CONNTRACK_BIN: Annotated[
        str,
        Field(
            description="Path to the userspace conntrack binary",
            default_factory=lambda: _get_system_value(
                "CONNTRACK_BIN", "/usr/sbin/conntrack"
            ),
        ),
    ]
    SETUP_AP_SUBNET: Annotated[
        str,
        Field(
            description="Setup AP subnet (CIDR) - used in isolated SETUP_AP_MODE",
            default_factory=lambda: _get_system_value(
                "SETUP_AP_SUBNET", "192.168.100.0/24"
            ),
        ),
    ]
    SETUP_AP_MODE: Annotated[
        Literal["bridged", "isolated"],
        Field(
            description=(
                "How wlan0 is attached during Setup AP. 'bridged' makes wlan0 "
                "a port of br-lan so WiFi + wired clients share 192.168.1.0/24 "
                "and see 192.168.1.1 as captive portal gateway. 'isolated' "
                "keeps wlan0 on its own SETUP_AP_SUBNET (legacy post-admin "
                "onboarding)."
            ),
            default_factory=lambda: _get_system_value("SETUP_AP_MODE", "bridged"),
        ),
    ]
    ROUTER_INTERFACE: Annotated[
        str,
        Field(
            description="Network interface name",
            min_length=1,
            max_length=15,
            default_factory=lambda: _get_system_value("BRIDGE_LAN", "br-lan"),
        ),
    ]
    WAN_INTERFACE: Annotated[
        str,
        Field(
            description=(
                "WAN interface for NAT/MASQUERADE. Resolved by "
                "resolve_wan_interface(): system.conf WAN_INTERFACE pin -> "
                "/etc/gadnet/network-interfaces.conf -> sysfs probe "
                "(end0/eth0/eth1/usb0) -> eth0 (NM-11)"
            ),
            min_length=1,
            max_length=15,
            default_factory=resolve_wan_interface,
        ),
    ]
    VLAN_BASE_INTERFACE: Annotated[
        str,
        Field(
            description=(
                "Physical interface for VLAN subinterfaces (VLANs cannot be "
                "created on bridges). Empty means this topology has no wired "
                "LAN port to hang VLANs on - a bare Raspberry Pi whose clients "
                "arrive over the Setup AP - so VLAN mode is unavailable and "
                "the topology detector falls back to flat. min_length is 0 for "
                "exactly that reason: requiring a name here made AppConfig "
                "refuse to construct on single-NIC hardware, i.e. the app "
                "never started at all."
            ),
            min_length=0,
            max_length=15,
            default_factory=lambda: resolve_vlan_base_interface(),
        ),
    ]

    GADNET_PORT: Annotated[
        int,
        Field(
            description="GADNET API HTTPS port",
            ge=1,
            le=65535,
            default_factory=lambda: int(_get_system_value("GADNET_PORT", "8443")),
        ),
    ]

    CERT_PROBE_PORT: Annotated[
        int,
        Field(
            description="HTTPS port of the setup-time client-certificate probe",
            ge=1,
            le=65535,
            default_factory=lambda: int(_get_system_value("CERT_PROBE_PORT", "8444")),
        ),
    ]

    DEV_HTTP_PORT: Annotated[
        int,
        Field(
            description="Dev launcher uvicorn plain-HTTP port (run-dev*.{ps1,sh})",
            ge=1,
            le=65535,
            default_factory=lambda: int(_get_system_value("DEV_HTTP_PORT", "8080")),
        ),
    ]

    API_HOST: Annotated[
        str,
        Field(
            description="API server bind address (0.0.0.0 for all interfaces)",
            default_factory=lambda: _get_system_value("API_HOST", "0.0.0.0"),
        ),
    ]

    DNS_SERVERS: Annotated[
        list[str],
        Field(
            description="Default DNS servers for zones",
            default_factory=lambda: _get_system_value(
                "DEFAULT_DNS_SERVERS", "8.8.8.8,8.8.4.4"
            ).split(","),
        ),
    ]

    NETWORK_MODE: Annotated[
        str,
        Field(
            description="Network topology mode: auto (detect), vlan (managed switch), flat (IP-based isolation of traffic through the router only)",
            default_factory=lambda: _get_system_value("NETWORK_MODE", "auto"),
        ),
    ]

    FLAT_ADMIN_IP_START: str = Field(
        default_factory=lambda: _get_system_value("FLAT_ADMIN_IP_START", "192.168.1.2")
    )
    FLAT_ADMIN_IP_END: str = Field(
        default_factory=lambda: _get_system_value("FLAT_ADMIN_IP_END", "192.168.1.10")
    )
    SETUP_LAN_DHCP_START: str = Field(
        default_factory=lambda: _get_system_value(
            "SETUP_LAN_DHCP_START", "192.168.1.11"
        )
    )
    SETUP_LAN_DHCP_END: str = Field(
        default_factory=lambda: _get_system_value("SETUP_LAN_DHCP_END", "192.168.1.199")
    )
    FLAT_TRUSTED_IP_START: str = Field(
        default_factory=lambda: _get_system_value(
            "FLAT_TRUSTED_IP_START", "192.168.1.11"
        )
    )
    FLAT_TRUSTED_IP_END: str = Field(
        default_factory=lambda: _get_system_value("FLAT_TRUSTED_IP_END", "192.168.1.50")
    )
    FLAT_GUEST_IP_START: str = Field(
        default_factory=lambda: _get_system_value("FLAT_GUEST_IP_START", "192.168.1.51")
    )
    FLAT_GUEST_IP_END: str = Field(
        default_factory=lambda: _get_system_value("FLAT_GUEST_IP_END", "192.168.1.100")
    )
    FLAT_IOT_IP_START: str = Field(
        default_factory=lambda: _get_system_value("FLAT_IOT_IP_START", "192.168.1.101")
    )
    FLAT_IOT_IP_END: str = Field(
        default_factory=lambda: _get_system_value("FLAT_IOT_IP_END", "192.168.1.150")
    )
    FLAT_ISOLATION_IP_START: str = Field(
        default_factory=lambda: _get_system_value(
            "FLAT_ISOLATION_IP_START", "192.168.1.151"
        )
    )
    FLAT_ISOLATION_IP_END: str = Field(
        default_factory=lambda: _get_system_value(
            "FLAT_ISOLATION_IP_END", "192.168.1.250"
        )
    )

    DHCP_LEASE_TIME_PREADMIN: str = Field(
        default_factory=lambda: _get_system_value("DHCP_LEASE_TIME_PREADMIN", "2m")
    )
    DHCP_LEASE_TIME: str = Field(
        default_factory=lambda: _get_system_value("DHCP_LEASE_TIME", "12h")
    )

    DHCP_LEASE_CACHE_SECONDS: float = Field(
        default_factory=lambda: _get_system_value(
            "DHCP_LEASE_CACHE_SECONDS", 15.0, float
        )
    )

    DHCP_LEASE_FILES: list[str] = Field(
        default_factory=lambda: [
            p.strip()
            for p in _get_system_value(
                "DHCP_LEASE_FILES",
                "/var/lib/dhcp/dhcpd.leases,/var/lib/dhcp/dhcpd-gadnet-setup.leases",
            ).split(",")
            if p.strip()
        ]
    )

    SETUP_AP_SSID: str = Field(
        default_factory=lambda: _get_system_value("SETUP_AP_SSID", "GADNET-Setup")
    )

    ADMIN_VLAN: Annotated[int, Field(ge=1, le=4094)] = Field(
        default_factory=lambda: int(_get_system_value("ADMIN_VLAN", "5"))
    )
    TRUSTED_VLAN: Annotated[int, Field(ge=1, le=4094)] = Field(
        default_factory=lambda: int(_get_system_value("TRUSTED_VLAN", "10"))
    )
    GUEST_VLAN: Annotated[int, Field(ge=1, le=4094)] = Field(
        default_factory=lambda: int(_get_system_value("GUEST_VLAN", "20"))
    )
    IOT_VLAN: Annotated[int, Field(ge=1, le=4094)] = Field(
        default_factory=lambda: int(_get_system_value("IOT_VLAN", "30"))
    )
    ISOLATED_VLAN: Annotated[int, Field(ge=1, le=4094)] = Field(
        default_factory=lambda: int(_get_system_value("ISOLATION_VLAN", "99"))
    )

    ADMIN_STATIC_IP_START: Annotated[
        str,
        Field(
            description="Start of admin static IP range",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value(
                "ADMIN_STATIC_IP_START", "192.168.5.10"
            ),
        ),
    ]
    ADMIN_STATIC_IP_END: Annotated[
        str,
        Field(
            description="End of admin static IP range",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value(
                "ADMIN_STATIC_IP_END", "192.168.5.50"
            ),
        ),
    ]

    IP_RECONCILER_INTERVAL_MINUTES: Annotated[
        int,
        Field(
            description="Interval in minutes for IP zone reconciliation job",
            ge=1,
            le=60,
            default_factory=lambda: int(
                _get_system_value("IP_RECONCILER_INTERVAL_MINUTES", "3")
            ),
        ),
    ]

    ZONE_JUMP_RECONCILE_INTERVAL_MINUTES: Annotated[
        int,
        Field(
            description=(
                "Interval in minutes between passes that verify every "
                "FORWARD -> ZONE_<id> dispatch is still installed. An "
                "iptables-base restart resets the filter built-ins and orphans "
                "the zone chains at '0 references', which silently disables "
                "zone isolation with no error anywhere (device forensics "
                "2026-08-05: 5 h 26 min unenforced). The pass is a handful of "
                "'iptables -C' probes, so a short interval is cheap. Set to 0 "
                "to disable the periodic pass; the startup pass always runs."
            ),
            ge=0,
            le=60,
            default_factory=lambda: int(
                _get_system_value("ZONE_JUMP_RECONCILE_INTERVAL_MINUTES", "5")
            ),
        ),
    ]

    IP_RECONCILER_MAX_PASS_SECONDS: Annotated[
        int,
        Field(
            description=(
                "Hard ceiling on a single IP-reconciler pass. The pass is "
                "checked between phases and aborted once this budget is spent, "
                "so a pathological phase (e.g. an unresolvable admin-IP ARP "
                "conflict that churns dnsmasq) can never monopolise the single "
                "asyncio event loop and starve the request path. Must stay "
                "well below IP_RECONCILER_INTERVAL_MINUTES*60 so passes never "
                "pile up (APScheduler 'maximum number of running instances "
                "reached')."
            ),
            ge=10,
            le=600,
            default_factory=lambda: int(
                _get_system_value("IP_RECONCILER_MAX_PASS_SECONDS", "60")
            ),
        ),
    ]

    GATEWAY_REFRESH_INTERVAL_SECONDS: Annotated[
        int,
        Field(
            description=(
                "Minimum spacing between full gateway re-detections "
                "(subprocess battery: ip route/ip neigh/ping/ip link) in the "
                "network monitoring loop. Other monitor ticks read the "
                "Redis-cached gateway info. Admin-IP ARP-spoof detection is "
                "covered separately by the 60s arp-conflict scan."
            ),
            ge=30,
            le=3600,
            default_factory=lambda: int(
                _get_system_value("GATEWAY_REFRESH_INTERVAL_SECONDS", "300")
            ),
        ),
    ]

    IP_RECONCILER_MIN_GAP_SECONDS: Annotated[
        int,
        Field(
            description=(
                "Minimum spacing between consecutive reconciler passes across "
                "ALL trigger paths (interval job + ARP-conflict trigger). The "
                "advisory lock only prevents overlap; without this gap the two "
                "independent triggers produced back-to-back multi-second "
                "passes that starved admin requests. The boot pass bypasses "
                "it (force=True)."
            ),
            ge=0,
            le=3600,
            default_factory=lambda: int(
                _get_system_value("IP_RECONCILER_MIN_GAP_SECONDS", "120")
            ),
        ),
    ]

    DEVICE_ONLINE_FRESHNESS_MINUTES: Annotated[
        int,
        Field(
            description=(
                "A device counts as 'online' on the dashboard when its last_seen "
                "is within this many minutes, independent of an authenticated "
                "session. Lets a plain DHCP/WiFi client with a live lease show as "
                "online (a device leases for hours; the dnsmasq hook refreshes "
                "last_seen on renew). 'active_sessions' stays the authenticated count."
            ),
            ge=1,
            le=1440,
            default_factory=lambda: int(
                _get_system_value("DEVICE_ONLINE_FRESHNESS_MINUTES", "30")
            ),
        ),
    ]

    DB_SYNC_INTERVAL_MINUTES: Annotated[
        int,
        Field(
            description=(
                "Interval in minutes for the periodic Redis -> encrypted "
                "file-backend sync (/var/lib/gadnet/encrypted, the LBU-tracked "
                "ext4 root - there is no /data partition). DR fallback that "
                "feeds startup_recovery() when Redis boots empty; it does NOT "
                "by itself bound reboot/power-cut loss (the apkovl re-applies "
                "over the file backend at boot). lbu commit is the durability "
                "lever - see LBU_COMMIT_INTERVAL_MINUTES."
            ),
            ge=1,
            le=60,
            default_factory=lambda: int(
                _get_system_value("DB_SYNC_INTERVAL_MINUTES", "10")
            ),
        ),
    ]

    LBU_COMMIT_INTERVAL_MINUTES: Annotated[
        int,
        Field(
            description=(
                "Interval in minutes for the periodic 'commit if dirty' "
                "safety-net job. Runs lbu commit only when durable state "
                "changed since the last commit (no-op when idle). This is the "
                "real reboot/power-cut durability lever for runtime state that "
                "is not wired to the change-triggered debounce. Lower = less "
                "power-cut loss, more apkovl rebuilds (each is multi-second "
                "and writes the FAT32 boot partition)."
            ),
            ge=1,
            le=120,
            default_factory=lambda: int(
                _get_system_value("LBU_COMMIT_INTERVAL_MINUTES", "15")
            ),
        ),
    ]

    SETUP_AP_TIMEOUT_MINUTES: int = Field(
        default_factory=lambda: _get_system_value("SETUP_AP_TIMEOUT_MINUTES", 30, int)
    )

    ZONE_CREATION_LOCK_TTL_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "ZONE_CREATION_LOCK_TTL_SECONDS", 300, int
        )
    )

    ISOLATION_SUBNET: Annotated[
        str,
        Field(
            description="Isolation zone subnet (CIDR)",
            default_factory=lambda: _get_system_value(
                "ISOLATION_SUBNET", "192.168.10.0/24"
            ),
        ),
    ]
    ISOLATION_GATEWAY: Annotated[
        str,
        Field(
            description="Isolation zone gateway IP",
            default_factory=lambda: _get_system_value(
                "ISOLATION_GATEWAY", "192.168.10.1"
            ),
        ),
    ]
    ISOLATION_BRIDGE: Annotated[
        str,
        Field(
            description="Isolation zone bridge interface",
            default_factory=lambda: _get_system_value(
                "ISOLATION_BRIDGE", "br-isolation"
            ),
        ),
    ]

    TRUSTED_SUBNET: Annotated[
        str,
        Field(
            description="Trusted zone subnet (CIDR)",
            default_factory=lambda: _get_system_value(
                "TRUSTED_SUBNET", "192.168.20.0/24"
            ),
        ),
    ]
    TRUSTED_GATEWAY: Annotated[
        str,
        Field(
            description="Trusted zone gateway IP",
            default_factory=lambda: _get_system_value(
                "TRUSTED_GATEWAY", "192.168.20.1"
            ),
        ),
    ]
    TRUSTED_BRIDGE: Annotated[
        str,
        Field(
            description="Trusted zone bridge interface",
            default_factory=lambda: _get_system_value("TRUSTED_BRIDGE", "br-trusted"),
        ),
    ]

    IOT_SUBNET: Annotated[
        str,
        Field(
            description="IoT zone subnet (CIDR)",
            default_factory=lambda: _get_system_value("IOT_SUBNET", "192.168.30.0/24"),
        ),
    ]
    IOT_GATEWAY: Annotated[
        str,
        Field(
            description="IoT zone gateway IP",
            default_factory=lambda: _get_system_value("IOT_GATEWAY", "192.168.30.1"),
        ),
    ]
    IOT_BRIDGE: Annotated[
        str,
        Field(
            description="IoT zone bridge interface",
            default_factory=lambda: _get_system_value("IOT_BRIDGE", "br-iot"),
        ),
    ]

    GUEST_SUBNET: Annotated[
        str,
        Field(
            description="Guest zone subnet (CIDR)",
            default_factory=lambda: _get_system_value(
                "GUEST_SUBNET", "192.168.25.0/24"
            ),
        ),
    ]
    GUEST_GATEWAY: Annotated[
        str,
        Field(
            description="Guest zone gateway IP",
            default_factory=lambda: _get_system_value("GUEST_GATEWAY", "192.168.25.1"),
        ),
    ]
    GUEST_BRIDGE: Annotated[
        str,
        Field(
            description="Guest zone bridge interface",
            default_factory=lambda: _get_system_value("GUEST_BRIDGE", "br-guest"),
        ),
    ]
    GUEST_DHCP_START: Annotated[
        str,
        Field(
            description="Guest zone DHCP range start",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value(
                "GUEST_DHCP_START", "192.168.25.100"
            ),
        ),
    ]
    GUEST_DHCP_END: Annotated[
        str,
        Field(
            description="Guest zone DHCP range end",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value(
                "GUEST_DHCP_END", "192.168.25.200"
            ),
        ),
    ]

    ADMIN_SUBNET: Annotated[
        str,
        Field(
            description="Admin zone subnet (CIDR)",
            default_factory=lambda: _get_system_value("ADMIN_SUBNET", "192.168.5.0/24"),
        ),
    ]
    ADMIN_GATEWAY: Annotated[
        str,
        Field(
            description="Admin zone gateway IP",
            default_factory=lambda: _get_system_value("ADMIN_GATEWAY", "192.168.5.1"),
        ),
    ]
    ADMIN_BRIDGE: Annotated[
        str,
        Field(
            description="Admin zone bridge interface",
            default_factory=lambda: _get_system_value("ADMIN_BRIDGE", "br-admin"),
        ),
    ]
    ADMIN_DHCP_START: Annotated[
        str,
        Field(
            description="Admin zone DHCP range start",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value(
                "ADMIN_DHCP_START", "192.168.5.10"
            ),
        ),
    ]
    ADMIN_DHCP_END: Annotated[
        str,
        Field(
            description="Admin zone DHCP range end",
            pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$",
            default_factory=lambda: _get_system_value("ADMIN_DHCP_END", "192.168.5.50"),
        ),
    ]

    ALLOWED_ZONES: set[str] = {
        "admin",
        "trusted",
        "guest",
        "iot",
        "isolation",
        "isolated",
        "dmz",
        "management",
        "quarantine",
        "external",
    }

    def allowed_zones(self) -> set[str]:
        zones = set(self.ALLOWED_ZONES)
        try:
            from api.network.zones import zone_manager

            if getattr(zone_manager, "_initialized", False):
                zones |= set(zone_manager.zones.keys())
        except Exception:
            pass
        return zones

    ENABLE_DYNAMIC_FIREWALL: bool = True

    MONITORING_INTERVAL: int = 30
    CONNECTION_TIMEOUT: int = 5

    IPV6_ENABLED: Annotated[
        bool,
        Field(
            description="Enable IPv6 ULA addressing for zones",
            default_factory=lambda: _get_system_value("IPV6_ENABLED", "false").lower()
            == "true",
        ),
    ]
    IPV6_ULA_PREFIX: Annotated[
        str,
        Field(
            description="IPv6 ULA /48 prefix (auto-generated at first boot if empty)",
            default_factory=lambda: _get_system_value("IPV6_ULA_PREFIX", ""),
        ),
    ]
    IPV6_MODE: Annotated[
        Literal["off", "ula-nat", "routed-pd"],
        Field(
            description=(
                "IPv6 egress mode: 'off' = no IPv6 egress, 'ula-nat' = "
                "MASQUERADE ULA→WAN (default, parity with IPv4), "
                "'routed-pd' = use ISP prefix delegation directly."
            ),
            default_factory=lambda: _get_system_value("IPV6_MODE", "ula-nat"),
        ),
    ]

    AP_ISOLATION: Annotated[
        bool,
        Field(
            description=(
                "Emit ap_isolate=1 in hostapd.conf so station-to-station "
                "traffic is forced onto br-lan and adjudicated by the zone "
                "matrix instead of being relayed inside the AP. Defaults on: "
                "the off-state is a Zero Trust hole, not a feature. Requires "
                "the wlan0 hairpin companion to keep intra-zone WiFi working."
            ),
            default_factory=lambda: str(_get_system_value("AP_ISOLATION", "true"))
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]

    WIFI_DFS_AP_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Offer DFS (radar-detection) 5 GHz channels on the AP. Keep "
                "False on the built-in FullMAC radio: it cannot run channel "
                "availability check, so hostapd aborts at startup."
            ),
            default_factory=lambda: str(
                _get_system_value("WIFI_DFS_AP_ENABLED", "false")
            )
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]

    WIFI_80211AX_ENABLED: Annotated[
        str,
        Field(
            description=(
                "802.11ax (WiFi 6) on the AP: auto | false. auto = enable when "
                "the AP radio and hostapd support it; false = never."
            ),
            default_factory=lambda: (
                "false"
                if str(_get_system_value("WIFI_80211AX_ENABLED", "auto"))
                .strip()
                .lower()
                in ("false", "0", "no", "off", "disabled")
                else "auto"
            ),
        ),
    ]

    WIFI_DEFAULT_CHANNEL_WIDTH: Annotated[
        str,
        Field(
            description=(
                "Default channel width for a newly configured AP: "
                "auto | 20 | 40 | 80 (auto = 20 MHz on 2.4 GHz, 80 on 5 GHz)."
            ),
            default_factory=lambda: str(
                _get_system_value("WIFI_DEFAULT_CHANNEL_WIDTH", "auto")
            )
            .strip()
            .lower(),
        ),
    ]

    WIFI_DEFAULT_BEACON_INTERVAL: Annotated[
        int,
        Field(
            description="Default beacon interval in TU (IEEE 802.11 range 15-65535).",
            default_factory=lambda: _get_system_value(
                "WIFI_DEFAULT_BEACON_INTERVAL", 100, int
            ),
        ),
    ]

    WIFI_DEFAULT_DTIM_PERIOD: Annotated[
        int,
        Field(
            description="Default DTIM period in beacons (1-255).",
            default_factory=lambda: _get_system_value(
                "WIFI_DEFAULT_DTIM_PERIOD", 2, int
            ),
        ),
    ]

    WIFI_DEFAULT_AP_MAX_INACTIVITY: Annotated[
        int,
        Field(
            description=(
                "Default seconds of station inactivity before hostapd probes "
                "and then deauthenticates it."
            ),
            default_factory=lambda: _get_system_value(
                "WIFI_DEFAULT_AP_MAX_INACTIVITY", 300, int
            ),
        ),
    ]

    WIFI_DEFAULT_TX_POWER_DBM: Annotated[
        int,
        Field(
            description=(
                "Default transmit power in dBm; 0 leaves the regulatory "
                "maximum. Applied with `iw dev <wlan> set txpower` after every "
                "hostapd start because hostapd has no txpower directive."
            ),
            default_factory=lambda: _get_system_value(
                "WIFI_DEFAULT_TX_POWER_DBM", 0, int
            ),
        ),
    ]

    ARP_PINNING_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Pin each DHCP lease's IP to its MAC at the ARP layer "
                "(GADNET_ARP_PIN, arptables). Defaults on; off reopens "
                "client-to-client ARP cache poisoning."
            ),
            default_factory=lambda: str(
                _get_system_value("ARP_PINNING_ENABLED", "true")
            )
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]

    LEASE_ALLOWLIST_ENFORCED: Annotated[
        bool,
        Field(
            description=(
                "Drop forwarded traffic from any LAN source without a DHCP "
                "lease (Stage 2; in VLAN mode per zone bridge). Defaults on. Turn off only for a "
                "network that must host statically-addressed devices the "
                "router never leased - and understand that every such device "
                "is then adjudicated purely by which zone range it chose."
            ),
            default_factory=lambda: str(
                _get_system_value("LEASE_ALLOWLIST_ENFORCED", "true")
            )
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]
    LEASE_ALLOWLIST_DNS_ENFORCED: Annotated[
        bool,
        Field(
            description=(
                "Refuse the router's DNS to a LAN source without a DHCP lease "
                "(needs LEASE_ALLOWLIST_ENFORCED). Defaults on."
            ),
            default_factory=lambda: str(
                _get_system_value("LEASE_ALLOWLIST_DNS_ENFORCED", "true")
            )
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]
    VLAN_PINNING_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Apply the per-lease MAC<->IP pinning and the unleased-source "
                "allowlist in VLAN mode too (per zone bridge). Without it a "
                "device can take over a peer's address inside its own VLAN."
            ),
            default_factory=lambda: str(
                _get_system_value("VLAN_PINNING_ENABLED", "true")
            )
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]
    ADMIN_BRIDGE_MAC_ALLOWLIST: Annotated[
        bool,
        Field(
            description=(
                "VLAN mode: only admin devices (admin zone assignment or "
                "certificate binding) may forward from the admin bridge or use "
                "its management ports; any other MAC there gets DHCP, DNS and "
                "the sign-in page only. Fails open while no admin MAC is known."
            ),
            default_factory=lambda: str(
                _get_system_value("ADMIN_BRIDGE_MAC_ALLOWLIST", "true")
            )
            .strip()
            .lower()
            in ("true", "1", "yes", "on"),
        ),
    ]

    MDNS_REFLECTOR_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Master toggle for avahi-daemon reflector mode. Two-gate "
                "design: even with this true, init.d/avahi-daemon's "
                "start_pre still refuses to run before is_setup_complete "
                "(rule 90-pre-admin-isolation.md). Admin UI flips this "
                "via a flat-file override (see `_resolve_mdns_reflector_enabled`)."
            ),
            default_factory=_resolve_mdns_reflector_enabled,
        ),
    ]
    AVAHI_LOG_LEVEL: Annotated[
        Literal["debug", "info", "notice", "warn", "err"],
        Field(
            description=(
                "avahi-daemon log verbosity. NOT an avahi-daemon.conf key - "
                "avahi has no config-file verbosity setting, so the reflector "
                "translates this into argv (`--debug` for debug/info) through "
                "`MDNSReflectorConfigManager.avahi_daemon_flags`. The admin "
                "panel writes it to the mdns_knobs.json override; read it via "
                "`api.network.smart_home.knobs`, not from this snapshot, or a "
                "mid-run change is invisible until restart."
            ),
            default_factory=lambda: _get_system_value("AVAHI_LOG_LEVEL", "warn"),
        ),
    ]
    AVAHI_REFLECT_IPV: Annotated[
        bool,
        Field(
            description=(
                "Cross-stack mDNS record reflection (avahi `reflect-ipv=`). "
                "True mirrors records between IPv4 and IPv6 - useful for "
                "AirPlay/HomeKit clients advertising on a single stack. "
                "Set false on IPv6-only LAN to keep the two stacks "
                "strictly separated. Audit: MDNS-LOW-01."
            ),
            default_factory=lambda: str(_get_system_value("AVAHI_REFLECT_IPV", "true"))
            .strip()
            .lower()
            == "true",
        ),
    ]
    CAST_RECEIVER_TCP_PORTS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated TCP ports opened per-MAC between a "
                "cast_discoverer device and its paired cast_receiver "
                "(narrower than the existing inter-zone ACCEPT). "
                "Defaults: 8008/8009 Chromecast HTTP(S), 7000 AirPlay, "
                "5000 AirTunes RAOP, 8060 Roku ECP."
            ),
            default_factory=lambda: _get_system_value(
                "CAST_RECEIVER_TCP_PORTS", "8008,8009,7000,5000,8060"
            ),
        ),
    ]
    CAST_RECEIVER_UDP_PORTS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated UDP ports for the unicast follow-up to "
                "mDNS discovery. 5353 mDNS, 1900 SSDP, 3722 AirPlay "
                "screen mirroring, 6000 AirPlay audio."
            ),
            default_factory=lambda: _get_system_value(
                "CAST_RECEIVER_UDP_PORTS", "5353,1900,3722,6000"
            ),
        ),
    ]
    MDNS_FILTER_DROP_LOG_LIMIT: Annotated[
        str,
        Field(
            description=(
                "iptables -m limit rate for MDNS_BLOCK log lines on each "
                "reflector-active bridge. Keep low to avoid kernel-log "
                "flood on chatty IoT segments."
            ),
            default_factory=lambda: _get_system_value(
                "MDNS_FILTER_DROP_LOG_LIMIT", "5/min"
            ),
        ),
    ]
    ISOLATION_DROP_LOG_LIMIT: Annotated[
        str,
        Field(
            description=(
                "iptables -m limit rate for ISOLATION_DROP log lines in the "
                "per-MAC GADNET_ISOLATION chain. One rate-limited LOG per "
                "isolated device; keep low to avoid kernel-log flood."
            ),
            default_factory=lambda: _get_system_value(
                "ISOLATION_DROP_LOG_LIMIT", "5/min"
            ),
        ),
    ]
    ISOLATION_ACTIVE_EVICTION_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "When true, isolating a device also runs a best-effort "
                "`hostapd_cli disassociate <mac>` so WiFi clients reconnect "
                "and pull a fresh isolation-range IP. The MAC-based DROP "
                "(GADNET_ISOLATION) enforces isolation regardless; this only "
                "makes the IP visibly change. No-op for wired/static clients."
            ),
            default_factory=lambda: _get_system_value(
                "ISOLATION_ACTIVE_EVICTION_ENABLED", "true"
            ).lower()
            == "true",
        ),
    ]
    ISOLATION_FINGERPRINT_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "When true, isolating a device persists a stable network-layer "
                "DHCP fingerprint (client_id / hostname+vendor_class hash) so a "
                "device that rotates its MAC is recognized on its next DHCP "
                "lease and re-isolated automatically under the new MAC."
            ),
            default_factory=lambda: _get_system_value(
                "ISOLATION_FINGERPRINT_ENABLED", "true"
            ).lower()
            == "true",
        ),
    ]
    NETMAP_BLOCK_FOLLOW_FINGERPRINT: bool = Field(
        default_factory=lambda: _get_system_value(
            "NETMAP_BLOCK_FOLLOW_FINGERPRINT", True, bool
        )
    )
    DEVICE_MERGE_PROPOSALS_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "DEVICE_MERGE_PROPOSALS_ENABLED", True, bool
        )
    )
    DEVICE_MERGE_PROPOSAL_TTL_HOURS: int = Field(
        default_factory=lambda: _get_system_value(
            "DEVICE_MERGE_PROPOSAL_TTL_HOURS", 168, int
        )
    )
    DEVICE_FINGERPRINT_COLLECTION_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "When true, every DHCP lease/renewal records a passive device "
                "fingerprint (Option 60 vendor class, Option 55 parameter "
                "request list, stable hash) and OUI / mDNS / nmap-derived OS "
                "hints on the device record so every admin tab recognises the "
                "device the same way. Data-only; runs in Stage 1 too."
            ),
            default_factory=lambda: _get_system_value(
                "DEVICE_FINGERPRINT_COLLECTION_ENABLED", "true"
            ).lower()
            == "true",
        ),
    ]
    ZONE_CHANGE_ACTIVE_EVICTION_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "When true, moving a device OUT of isolation into another "
                "non-admin zone (trusted/guest/iot) also runs a best-effort "
                "`hostapd_cli disassociate <mac>` so the WiFi client reconnects "
                "and pulls a fresh lease in the destination zone's IP range. "
                "Flat-mode WAN access is source-IP-range bound, so a device that "
                "keeps an out-of-range lease has no internet until it renews; "
                "this forces the renewal. No-op for wired/static clients. The "
                "admin zone is never evicted so the operator's own session is "
                "not dropped."
            ),
            default_factory=lambda: _get_system_value(
                "ZONE_CHANGE_ACTIVE_EVICTION_ENABLED", "true"
            ).lower()
            == "true",
        ),
    ]

    PRINT_MODE: Annotated[
        Literal["disabled", "privacy", "audit"],
        Field(
            description=(
                "Printer routing mode: 'privacy' = mDNS reflector + per-MAC "
                "firewall pinhole trusted->iot (clients print natively to "
                "the real printer); 'audit' = ippeveprinter OpenRC daemon "
                "in front, AES-GCM body persistence, full job lifecycle "
                "audit; 'disabled' (default) = no plumbing emitted. Same "
                "two-gate design as MDNS_REFLECTOR_ENABLED - Stage 1 "
                "(rule 90) refuses transitions regardless."
            ),
            default_factory=_resolve_print_mode,
        ),
    ]
    IPP_LISTEN_PORT: Annotated[
        int,
        Field(
            description=(
                "TCP port the audit-mode ippeveprinter daemon listens on "
                "for trusted-zone IPP clients. Re-deploy required to change."
            ),
            ge=1024,
            le=65535,
            default_factory=lambda: int(_get_system_value("IPP_LISTEN_PORT", "8631")),
        ),
    ]
    PRINTER_JOB_RETENTION_HOURS: Annotated[
        int,
        Field(
            description=(
                "Retention TTL (hours) for AES-GCM-encrypted print-job "
                "bodies in /data/encrypted/print-jobs/. GDPR Art. 5(1)(e) "
                "storage limitation. Live-editable from admin UI."
            ),
            ge=1,
            le=168,
            default_factory=_resolve_printer_job_retention_hours,
        ),
    ]
    PRINTER_DAILY_PAGE_QUOTA: Annotated[
        int,
        Field(
            description=(
                "Per-MAC daily page quota in audit mode. 0 = unlimited. "
                "Reset at local midnight (Redis key TTL = end-of-day). "
                "Live-editable from admin UI."
            ),
            ge=0,
            le=100_000,
            default_factory=_resolve_printer_daily_page_quota,
        ),
    ]
    PRINTER_DAILY_BYTES_QUOTA: Annotated[
        int,
        Field(
            description=(
                "Per-MAC daily byte quota in audit mode on the IPP job "
                "body bytes. 0 = unlimited. Live-editable from admin UI."
            ),
            ge=0,
            le=5_368_709_120,
            default_factory=_resolve_printer_daily_bytes_quota,
        ),
    ]
    PRINTER_PINHOLE_PORTS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated TCP ports the privacy-mode firewall opens "
                "trusted -> iot for a printer_target=True device. Default: "
                "631 IPP, 9100 JetDirect raw, 443 IPPS."
            ),
            default_factory=lambda: _get_system_value(
                "PRINTER_PINHOLE_PORTS", "631,9100,443"
            ),
        ),
    ]
    CAMERA_MODE: Annotated[
        Literal["disabled", "discover", "preview"],
        Field(
            description=(
                "How GADNET handles IP cameras. disabled = no plumbing at all; "
                "discover = collect evidence and gate the recorder path, never "
                "authenticate to a camera; preview = additionally probe "
                "capabilities and serve the snapshot grid and one live view."
            ),
            default_factory=_resolve_camera_mode,
        ),
    ]
    CAMERA_PINHOLE_PORTS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated TCP ports the CAMERA_PINHOLE chain opens from "
                "a camera_recorder device to a camera_target device. Default: "
                "554 RTSP, 8554 alt RTSP, 80/443 the ONVIF service endpoint."
            ),
            default_factory=lambda: _get_system_value(
                "CAMERA_PINHOLE_PORTS", "554,8554,80,443"
            ),
        ),
    ]
    CAMERA_RECORDER_DISCOVERY_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Also permit the recorder's own WS-Discovery multicast towards "
                "the cameras. Needed by recorders that run their own ONVIF "
                "discovery (Synology, UniFi Protect); Frigate and Blue Iris "
                "address cameras directly and do not need it."
            ),
            default_factory=lambda: _get_system_value(
                "CAMERA_RECORDER_DISCOVERY_ENABLED", "false"
            ).lower()
            == "true",
        ),
    ]
    CAMERA_GRID_MAX: Annotated[
        int,
        Field(
            description=(
                "Maximum cameras rendered in the preview grid. Each tile costs "
                "one JPEG encode on the camera per poll interval, so this is a "
                "load bound on the cameras, not on GADNET."
            ),
            ge=1,
            le=32,
            default_factory=lambda: int(_get_system_value("CAMERA_GRID_MAX", "8")),
        ),
    ]
    CAMERA_SNAPSHOT_INTERVAL_SEC: Annotated[
        int,
        Field(
            description=(
                "Seconds between grid snapshot fetches per camera. Polling only "
                "runs while an operator has the page open."
            ),
            ge=1,
            le=300,
            default_factory=lambda: int(
                _get_system_value("CAMERA_SNAPSHOT_INTERVAL_SEC", "3")
            ),
        ),
    ]
    CAMERA_SNAPSHOT_BURST_FPS: Annotated[
        int,
        Field(
            description=(
                "Frames per second for the snapshot-burst live transport, the "
                "fallback used when a camera offers no MJPEG stream. Raising it "
                "loads the camera's JPEG encoder, not GADNET."
            ),
            ge=1,
            le=15,
            default_factory=lambda: int(
                _get_system_value("CAMERA_SNAPSHOT_BURST_FPS", "5")
            ),
        ),
    ]
    CAMERA_PROBE_TIMEOUT_SEC: Annotated[
        int,
        Field(
            description=(
                "Per-request timeout for ONVIF calls and for the active "
                "capability verification. Kept short so one unresponsive camera "
                "cannot stall a probe sweep."
            ),
            ge=1,
            le=60,
            default_factory=lambda: int(
                _get_system_value("CAMERA_PROBE_TIMEOUT_SEC", "6")
            ),
        ),
    ]
    CAMERA_LIVE_IDLE_TIMEOUT_SEC: Annotated[
        int,
        Field(
            description=(
                "Seconds a live preview session survives without a keepalive "
                "before it is torn down. A leaked session holds a camera RTSP "
                "slot, which competes with the operator's recorder, so this is "
                "a safety bound rather than a comfort setting."
            ),
            ge=5,
            le=600,
            default_factory=lambda: int(
                _get_system_value("CAMERA_LIVE_IDLE_TIMEOUT_SEC", "30")
            ),
        ),
    ]
    CAMERA_WS_DISCOVERY_TIMEOUT_SEC: Annotated[
        int,
        Field(
            description=(
                "How long the WS-Discovery probe listens for ONVIF replies "
                "after sending its multicast Probe."
            ),
            ge=1,
            le=30,
            default_factory=lambda: int(
                _get_system_value("CAMERA_WS_DISCOVERY_TIMEOUT_SEC", "4")
            ),
        ),
    ]
    PUSH_EGRESS_ALLOWLIST_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Master switch for the Web Push client-egress allowlist "
                "(WEBPUSH-EGRESS-01). When true the runtime never-blocks "
                "PUSH_SERVICE_DOMAINS in every zone's DNS whitelist and "
                "installs the PUSH_EGRESS iptables chain. Stage-2 only."
            ),
            default_factory=lambda: _get_system_value(
                "PUSH_EGRESS_ALLOWLIST_ENABLED", "true", bool
            ),
        ),
    ]
    PUSH_EGRESS_FCM_PORTS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated TCP ports the PUSH_EGRESS chain ACCEPTs to "
                "the WAN for the Google FCM messaging channel "
                "(mtalk.google.com). Default 5228,5229,5230 - effectively "
                "FCM-only, so a blanket ACCEPT does not open general egress."
            ),
            default_factory=lambda: _get_system_value(
                "PUSH_EGRESS_FCM_PORTS", "5228,5229,5230"
            ),
        ),
    ]
    PUSH_SERVICE_DOMAINS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated push-service hostnames used for BOTH the DNS "
                "never-block whitelist and the 443 egress ipset. Base domains "
                "only (the DNS validator rejects `*`; dnsmasq's "
                "`ipset=/domain/SET` already covers subdomains). Covers Google "
                "FCM, Mozilla autopush, Apple APNs and Microsoft WNS."
            ),
            default_factory=lambda: _get_system_value(
                "PUSH_SERVICE_DOMAINS",
                "mtalk.google.com,fcm.googleapis.com,"
                "fcmregistrations.googleapis.com,"
                "firebaseinstallations.googleapis.com,android.googleapis.com,"
                "android.clients.google.com,gvt1.com,"
                "updates.push.services.mozilla.com,"
                "push.services.mozilla.com,push.apple.com,api.push.apple.com,"
                "courier.push.apple.com,notify.windows.com,"
                "client.wns.windows.com",
            ),
        ),
    ]

    PKI_REVOCATION_ALLOWLIST_ENABLED: Annotated[
        bool,
        Field(
            description=(
                "Never-block PKI_REVOCATION_DOMAINS in every zone's DNS "
                "whitelist. Aggregated blocklists routinely carry CA "
                "revocation and trust-list endpoints as 'telemetry'; NXDOMAIN "
                "on them silently disables certificate revocation checking for "
                "every LAN client. Device evidence 2026-08-31: 35x "
                "ocsp.digicert.com, 35x crl3.digicert.com and 76x "
                "ctldl.windowsupdate.com NXDOMAINed in one session."
            ),
            default_factory=lambda: _get_system_value(
                "PKI_REVOCATION_ALLOWLIST_ENABLED", "true", bool
            ),
        ),
    ]
    PKI_REVOCATION_DOMAINS: Annotated[
        str,
        Field(
            description=(
                "Comma-separated OCSP responder, CRL distribution and "
                "certificate-trust-list hostnames the DNS filter must never "
                "block. Base hostnames only, matching PUSH_SERVICE_DOMAINS "
                "conventions. Keep in step with config/system.conf."
            ),
            default_factory=lambda: _get_system_value(
                "PKI_REVOCATION_DOMAINS",
                "ocsp.digicert.com,crl3.digicert.com,crl4.digicert.com,cacerts.digicert.com,ocsp.sectigo.com,crl.sectigo.com,crt.sectigo.com,ocsp.usertrust.com,crl.usertrust.com,o.lencr.org,c.lencr.org,ocsp.pki.goog,c.pki.goog,ocsp.globalsign.com,crl.globalsign.com,ocsp.entrust.net,crl.entrust.net,ocsp.apple.com,crl.apple.com,valid.apple.com,ctldl.windowsupdate.com",
            ),
        ),
    ]

    @property
    def pki_revocation_domains_list(self) -> list[str]:
        seen: dict[str, None] = {}
        for raw in str(self.PKI_REVOCATION_DOMAINS).split(","):
            host = raw.strip().lower()
            if host and host not in seen:
                seen[host] = None
        return list(seen)

    @property
    def push_service_domains_list(self) -> list[str]:
        seen: dict[str, None] = {}
        for raw in str(self.PUSH_SERVICE_DOMAINS).split(","):
            host = raw.strip().lower()
            if host and host not in seen:
                seen[host] = None
        return list(seen)

    @property
    def push_egress_fcm_ports_list(self) -> list[str]:
        return [
            p.strip() for p in str(self.PUSH_EGRESS_FCM_PORTS).split(",") if p.strip()
        ]

    BROWSER_OS_ALLOW_DOMAINS: Annotated[
        str,
        Field(
            description=(
                "Hostnames a 'GADNET Browser only' device may still reach "
                "directly (plan §6.B3): captive-portal probes and time "
                "servers, so the phone keeps thinking the network works. "
                "Base domains only; dnsmasq fills G_OSALLOW_V4/V6 from the "
                "answers, the GADNET_BROWSER_ONLY chain ACCEPTs them on "
                "BROWSER_OS_ALLOW_PORTS and DROPs everything else the device "
                "forwards. Push services ride the PUSH_SERVICE_DOMAINS ipset."
            ),
            default_factory=lambda: _get_system_value(
                "BROWSER_OS_ALLOW_DOMAINS",
                "captive.apple.com,connectivitycheck.gstatic.com,"
                "connectivitycheck.android.com,www.msftconnecttest.com,"
                "time.apple.com,time.android.com,time.google.com,pool.ntp.org",
            ),
        ),
    ]
    BROWSER_OS_ALLOW_CIDRS: Annotated[
        str,
        Field(
            description=(
                "Address ranges seeded straight into G_OSALLOW_V4/V6 for a "
                "browser-only device, for services that resolve off-box or "
                "pin addresses (e.g. Apple's 17.0.0.0/8 for APNs fallback). "
                "Empty by default: every range here is reachable on "
                "BROWSER_OS_ALLOW_PORTS from a device meant to have no web."
            ),
            default_factory=lambda: _get_system_value("BROWSER_OS_ALLOW_CIDRS", ""),
        ),
    ]
    BROWSER_OS_ALLOW_PORTS: Annotated[
        str,
        Field(
            description=(
                "TCP and UDP ports the GADNET_BROWSER_ONLY chain opens towards "
                "the OS allowlist (80/443 for the probes, 123 for NTP, 5223 "
                "for APNs)."
            ),
            default_factory=lambda: _get_system_value(
                "BROWSER_OS_ALLOW_PORTS", "80,443,123,5223"
            ),
        ),
    ]

    @property
    def browser_os_allow_domains_list(self) -> list[str]:
        seen: dict[str, None] = {}
        for raw in str(self.BROWSER_OS_ALLOW_DOMAINS).split(","):
            host = raw.strip().lower()
            if host and host not in seen:
                seen[host] = None
        return list(seen)

    @property
    def browser_os_allow_cidrs_list(self) -> list[str]:
        return [
            c.strip() for c in str(self.BROWSER_OS_ALLOW_CIDRS).split(",") if c.strip()
        ]

    @property
    def browser_os_allow_ports_list(self) -> list[str]:
        return [
            p.strip() for p in str(self.BROWSER_OS_ALLOW_PORTS).split(",") if p.strip()
        ]

    AIRPRINT_ADVERTISED_NAME: Annotated[
        str,
        Field(
            description=(
                "mDNS service name GADNET advertises in audit mode. The "
                "runtime concatenates the real printer's `ty` for clarity. "
                "Live-editable from admin UI."
            ),
            min_length=1,
            max_length=63,
            default_factory=_resolve_airprint_advertised_name,
        ),
    ]
    PRINTER_DRAIN_TIMEOUT_SEC: Annotated[
        int,
        Field(
            description=(
                "Seconds PrintModeManager waits for in-flight audit-mode "
                "jobs to finish when toggling out of audit. Force-cancels "
                "the rest (each audited). Live-editable from admin UI."
            ),
            ge=5,
            le=300,
            default_factory=_resolve_printer_drain_timeout_sec,
        ),
    ]
    PRINTER_UPSTREAM_PROTOCOL: Annotated[
        Literal["ipps", "ipps_verify", "ipp_unsafe"],
        Field(
            description=(
                "Transport used to forward an audit-mode print body to the "
                "real printer. 'ipps_verify' checks its IP SAN and the operator CA "
                "at /etc/gadnet/printing/printer-ca.pem. Compatibility modes are "
                "'ipps' (encrypted only) and 'ipp_unsafe' (plaintext)."
            ),
            default_factory=_resolve_printer_upstream_protocol,
        ),
    ]
    PRINTER_UPSTREAM_PORT: Annotated[
        int,
        Field(
            ge=1,
            le=65535,
            default_factory=lambda: _resolve_printing_int(
                "printer_upstream_port", "PRINTER_UPSTREAM_PORT", 631, lo=1, hi=65535
            ),
            description="TCP port of the upstream printer.",
        ),
    ]
    PRINTER_UPSTREAM_PATH: Annotated[
        str,
        Field(
            max_length=512,
            pattern=r"^/(?:[A-Za-z0-9._~/-]|%[0-9A-Fa-f]{2})*$",
            default_factory=lambda: _get_system_value(
                "PRINTER_UPSTREAM_PATH", "/ipp/print"
            ),
            description="Absolute IPP resource path of the upstream printer.",
        ),
    ]
    PRINTER_FORWARD_TIMEOUT_SEC: Annotated[
        int,
        Field(
            description=(
                "Total seconds for the upstream IPP/IPPS forward request "
                "before it short-circuits to a failed job. Default 30."
            ),
            ge=5,
            le=300,
            default_factory=_resolve_printer_forward_timeout_sec,
        ),
    ]
    AIRPRINT_UUID_STABLE: Annotated[
        bool,
        Field(
            description=(
                "When true the AirPrint TXT UUID persists across boots "
                "(avoids the iOS re-add prompt) at the cost of a stable "
                "cross-reboot tracking surface. Default false rotates it "
                "per advert. Requires /etc/gadnet/printing lbu_include."
            ),
            default_factory=_resolve_airprint_uuid_stable,
        ),
    ]
    AIRPRINT_NOTE: Annotated[
        str,
        Field(
            description=(
                "Operator free-text for the AirPrint TXT `note` key. Empty "
                "(default) omits the key entirely, avoiding a GADNET "
                "fingerprint to mDNS scanners."
            ),
            default_factory=_resolve_airprint_note,
        ),
    ]

    def get_or_generate_ula_prefix(self) -> str:
        if self.IPV6_ULA_PREFIX:
            return self.IPV6_ULA_PREFIX

        ula_persist_path = Path("/etc/gadnet/ula_prefix")
        try:
            if ula_persist_path.exists():
                stored = ula_persist_path.read_text().strip()
                if stored and stored.startswith("fd") and "::/48" in stored:
                    get_logger(__name__).info(f"Loaded persisted ULA prefix: {stored}")
                    self.IPV6_ULA_PREFIX = stored
                    return stored
        except (OSError, PermissionError) as e:
            get_logger(__name__).warning(f"Could not read persisted ULA prefix: {e}")

        random_bytes = secrets.token_bytes(5)
        prefix = (
            f"fd{random_bytes[0]:02x}:{random_bytes[1]:02x}{random_bytes[2]:02x}"
            f":{random_bytes[3]:02x}{random_bytes[4]:02x}::/48"
        )

        try:
            ula_persist_path.parent.mkdir(parents=True, exist_ok=True)
            ula_persist_path.write_text(prefix + "\n")
            get_logger(__name__).info(f"Generated and persisted ULA prefix: {prefix}")
        except (OSError, PermissionError) as e:
            get_logger(__name__).warning(
                f"Could not persist ULA prefix to {ula_persist_path}: {e}"
            )

        self.IPV6_ULA_PREFIX = prefix
        return prefix

    def get_zone_ipv6_subnet(self, zone_id: str) -> str:
        if self.IPV6_MODE == "routed-pd":
            from api.network.ipv6_ce import prefixes

            return prefixes.get(zone_id, "")

        zone_subnet_ids = {
            "admin": "5",
            "isolation": "a",
            "trusted": "14",
            "guest": "19",
            "iot": "1e",
        }

        explicit = str(
            _get_system_value(f"IPV6_{zone_id.upper()}_SUBNET", "") or ""
        ).strip()
        if explicit:
            try:
                return str(ipaddress.IPv6Network(explicit, strict=False))
            except ValueError:
                get_logger(__name__).warning(
                    f"Ignoring malformed IPV6_{zone_id.upper()}_SUBNET "
                    f"{explicit!r}; deriving the zone subnet from the ULA prefix"
                )

        ula_prefix = self.get_or_generate_ula_prefix()
        if not ula_prefix:
            return ""

        prefix_base = ula_prefix.replace("::/48", "")
        if zone_id in zone_subnet_ids:
            subnet_id = zone_subnet_ids[zone_id]
        else:
            digest = hashlib.sha256(zone_id.encode("utf-8")).digest()
            derived = (int.from_bytes(digest[:2], "big") % 0xFD00) + 0x100
            subnet_id = f"{derived:x}"

        return f"{prefix_base}:{subnet_id}::/64"


class PWAConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_PWA_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: Annotated[
        str, Field(description="Application display name", min_length=1, max_length=100)
    ] = "GADNET Admin"
    APP_SHORT_NAME: Annotated[
        str, Field(description="Application short name", min_length=1, max_length=20)
    ] = "GADNET"
    APP_DESCRIPTION: Annotated[
        str, Field(description="Application description", min_length=1, max_length=200)
    ] = "GADNET Zero Trust Network Administration"
    APP_VERSION: str = Field(
        description="Frontend / PWA version",
        pattern=r"^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.]+)?$",
        max_length=64,
        default_factory=lambda: _get_system_value("GADNET_FRONTEND_VERSION", "0.1.86"),
    )

    THEME_COLOR: str = "#1f2937"
    BACKGROUND_COLOR: str = "#111827"
    DISPLAY_MODE: str = "standalone"
    ORIENTATION: str = "portrait"

    RP_ID: str = Field(default_factory=lambda: router_hostname())
    RP_NAME: str = Field(default_factory=lambda: f"{router_hostname()} Zero Trust")

    QR_CODE_SIZE: int = 256
    QR_CODE_BORDER: int = 4

    WEBPUSH_PAGE_PATH: str = Field(default_factory=get_webpush_page_path)

    FAQ_PAGE_PATH: str = Field(default_factory=get_faq_page_path)


class LoggingConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_LOG_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    LOG_LEVEL: Annotated[str, Field(description="Application log level")] = "INFO"
    API_LOG_LEVEL: Annotated[str, Field(description="API log level")] = "INFO"
    SECURITY_LOG_LEVEL: Annotated[str, Field(description="Security log level")] = (
        "WARNING"
    )

    @field_validator("LOG_LEVEL", "API_LOG_LEVEL", "SECURITY_LOG_LEVEL", mode="before")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        v_upper = v.upper()
        if v_upper not in valid_levels:
            raise ValueError(f"Log level must be one of: {valid_levels}")
        return v_upper

    LOG_DIR: str = Field(default_factory=_resolve_log_dir)
    API_LOG_FILE: str = Field(default_factory=lambda: _log_subpath("api.log"))

    LOG_MAX_SIZE: Annotated[
        str,
        Field(
            description="Maximum log file size before rotation (e.g., '10MB', '50MB', '1GB')"
        ),
    ] = "10MB"

    LOG_BACKUP_COUNT: Annotated[
        int, Field(description="Number of rotated log files to keep", ge=1, le=100)
    ] = 5

    LOG_ROTATION_WHEN: Annotated[
        str,
        Field(
            description="When to rotate logs: 'midnight', 'H' (hourly), 'D' (daily), 'W0'-'W6' (weekday)"
        ),
    ] = "midnight"

    LOG_ROTATION_INTERVAL: Annotated[
        int,
        Field(
            description="Rotation interval (e.g., 1 = daily if WHEN=midnight)",
            ge=1,
            le=365,
        ),
    ] = 1

    @field_validator("LOG_MAX_SIZE", mode="before")
    @classmethod
    def validate_log_size(cls, v: str) -> str:
        if not v:
            return "10MB"

        v = v.upper().strip()
        valid_suffixes = ("KB", "MB", "GB", "TB")

        if not any(v.endswith(suffix) for suffix in valid_suffixes):
            try:
                int(v)
                return v
            except ValueError:
                raise ValueError(
                    f"LOG_MAX_SIZE must be a number with unit (e.g., 10MB) or bytes. Got: {v}"
                )

        return v

    @field_validator("LOG_ROTATION_WHEN", mode="before")
    @classmethod
    def validate_rotation_when(cls, v: str) -> str:
        if not v:
            return "midnight"

        valid_values = ["midnight", "H", "D", "W0", "W1", "W2", "W3", "W4", "W5", "W6"]

        v_upper = v.upper() if v else ""
        valid_upper = [val.upper() for val in valid_values]

        if v_upper not in valid_upper:
            raise ValueError(
                f'LOG_ROTATION_WHEN must be one of: {", ".join(valid_values)}. Got: {v}'
            )

        idx = valid_upper.index(v_upper)
        return valid_values[idx]


class NotificationsConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_NOTIF_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENABLED: bool = Field(default=False)

    SMTP_SERVER: str | None = None
    SMTP_PORT: int = 587
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: str | None = None
    SMTP_USE_TLS: bool = True
    SMTP_TIMEOUT: int = Field(
        default_factory=lambda: _get_system_value("SMTP_TIMEOUT", 10, int),
        ge=1,
        le=120,
    )
    FROM_EMAIL: str = "admin@gadnet.pl"
    ADMIN_EMAILS: list[str] = []
    EMAIL_MIN_SEVERITY: str = "medium"

    WEBHOOK_URLS: list[str] = []
    WEBHOOK_SECRET: str | None = None
    WEBHOOK_TIMEOUT: int = 10
    WEBHOOK_MIN_SEVERITY: str = "medium"
    WEBHOOK_ALLOWED_DOMAINS: list[str] | None = None

    SLACK_WEBHOOK_URL: str | None = None
    SLACK_CHANNEL: str = "#security-alerts"
    SLACK_MIN_SEVERITY: str = "high"


class UpdateConfig(BaseSettings):

    model_config = SettingsConfigDict(
        env_prefix="ZT_UPDATE_",
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("UPDATE_ENABLED", True, bool),
        description="Master switch. False disables fetching and applying entirely.",
    )
    MANIFEST_URL: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_MANIFEST_URL", "https://updates.gadnet.pl/v1/manifest.json"
        ),
        description=(
            "Signed release manifest location. Operator-editable and safe to "
            "edit: authenticity is proven against PUBKEY_PATH, which ships in "
            "the image, so a hostile URL yields bytes that fail verification "
            "rather than a hostile update."
        ),
    )
    CHANNEL: str = Field(
        default_factory=lambda: _get_system_value("UPDATE_CHANNEL", "stable"),
        description="Release channel selected from the manifest.",
    )
    PUBKEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_PUBKEY_PATH",
            "/etc/gadnet-release-keys/release-public-key-slhdsa.pem",
        ),
        description=(
            "SLH-DSA-SHA2-128s public key baked into the image. Never fetched. "
            "Missing file means the updater refuses to apply (fail-closed)."
        ),
    )
    KEYSET_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value("UPDATE_KEYSET_ENABLED", True, bool),
        description=(
            "Learn a successor release key from the signed keyset.json beside "
            "the manifest. A successor is accepted only when the document "
            "introducing it verifies against a key already trusted, so this is "
            "not trust-on-first-use. False restores the pre-rotation behaviour: "
            "one baked-in key, replaceable only by reflashing the fleet."
        ),
    )
    KEYSET_DIR: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_KEYSET_DIR", "/etc/gadnet-release-keys/keys"
        ),
        description=(
            "Where the learned trust store lives. Root-owned 0644: the keys "
            "are public, so what matters is that the service cannot rewrite "
            "what it verifies against. Must be inside the apkovl to survive a "
            "reboot."
        ),
    )
    KEYSET_FILENAME: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_KEYSET_FILENAME", "keyset.json"
        ),
        description=(
            "Resolved relative to the manifest's directory, never as a full "
            "URL, so it cannot leave the operator-chosen host."
        ),
    )
    POLICY_CATALOG_FILENAME: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_POLICY_CATALOG_FILENAME", "policies.json"
        ),
        description=(
            "Signed catalogue of curated blocklist sources and DNS policy "
            "presets the update server distributes; the admin picks which to "
            "install. Resolved relative to the manifest's directory like the "
            "key set, verified with the same release trust store."
        ),
    )
    KEYSET_MAX_KEYS: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_KEYSET_MAX_KEYS", 4, int),
        ge=1,
        le=16,
        description=(
            "How many keys one document may make the device try. Each attempt "
            "is an openssl subprocess; the steady state is one."
        ),
    )
    KEYSET_ALLOW_RESCUE: bool = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_KEYSET_ALLOW_RESCUE", True, bool
        ),
        description=(
            "Hold a key set that does not chain, so an admin can confirm its "
            "fingerprint against the publisher's site. False discards it "
            "silently. Neither value ever means trust-on-first-use."
        ),
    )
    ALLOW_PRIVATE_MIRROR: bool = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_ALLOW_PRIVATE_MIRROR", False, bool
        ),
        description=(
            "Permit a mirror on a private/LAN address. Off by default because "
            "the fetch path uses SafeResolver to blunt SSRF. Signature "
            "verification is unaffected either way."
        ),
    )
    DEVICE_CERT_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_DEVICE_CERT_PATH", "/etc/gadnet/certs/device-identity.pem"
        ),
        description=(
            "Per-router client certificate created after administrator-initiated "
            "enrollment and presented over mTLS to the configured update server."
        ),
    )
    DEVICE_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_DEVICE_KEY_PATH", "/etc/gadnet/certs/device-identity.key"
        ),
        description=(
            "Private key for DEVICE_CERT_PATH. Mode 640 root:gadnet - the API "
            "process runs as gadnet and opens it for the outbound handshake."
        ),
    )
    FLEET_KEY_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_FLEET_KEY_PATH", "/etc/gadnet/fleet-attestation.key"
        ),
        description=(
            "Legacy attestation key for existing installations. New images do not "
            "include this file; new devices enroll through the admin panel."
        ),
    )
    FLEET_ID: str = Field(
        default_factory=lambda: _get_system_value("UPDATE_FLEET_ID", "gadnet-fleet-1"),
        description=(
            "Names which fleet key signed this device's attestation, so the "
            "server knows which public key to verify against. Must match a "
            "'<fleet-id>.pem' under the server's FLEET_KEYS_DIR."
        ),
    )
    PRODUCT_CODE: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_PRODUCT_CODE", "gadnet-router"
        ),
        description="Product identifier carried in the attestation.",
    )
    ENROLLMENT_ENABLED: bool = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_ENROLLMENT_ENABLED", True, bool
        ),
        description="Create update-server identity only after an administrator connects in settings.",
    )
    ENROLLMENT_URL: str = Field(
        default_factory=lambda: _get_system_value("UPDATE_ENROLLMENT_URL", ""),
        description="Optional enrollment endpoint on the manifest HTTPS origin; empty derives it from MANIFEST_URL.",
    )
    ENROLLMENT_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_ENROLLMENT_TIMEOUT_SECONDS", 20, int
        ),
        ge=1,
        le=120,
        description="Timeout for administrator-authorized public-key registration.",
    )
    DEVICE_CERT_VALIDITY_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_DEVICE_CERT_VALIDITY_DAYS", 1825, int
        ),
        ge=90,
        le=7300,
        description=(
            "Lifetime of the device identity certificate. Enrolled routers renew "
            "locally with the same private key 30 days before expiry."
        ),
    )
    CHECK_INTERVAL_HOURS: int = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_CHECK_INTERVAL_HOURS", 6, int
        ),
        ge=1,
        le=168,
        description="How often to fetch the manifest and CVE report.",
    )
    MANIFEST_MAX_AGE_DAYS: int = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_MANIFEST_MAX_AGE_DAYS", 90, int
        ),
        ge=1,
        le=3650,
        description=(
            "Freeze protection (UPS-C-06): refuse a manifest whose `generated` "
            "is older than this. A signature stays valid forever, so replaying "
            "an old manifest keeps a device on a vulnerable release while the "
            "panel shows it as up to date."
        ),
    )
    AUTO_SECURITY: bool = Field(
        default_factory=lambda: _get_system_value("UPDATE_AUTO_SECURITY", True, bool),
        description="Auto-apply security-flagged releases inside the window.",
    )
    AUTO_FEATURE: bool = Field(
        default_factory=lambda: _get_system_value("UPDATE_AUTO_FEATURE", False, bool),
        description="Auto-apply feature releases. Off: they wait for an admin click.",
    )
    AUTO_REBOOT: bool = Field(
        default_factory=lambda: _get_system_value("UPDATE_AUTO_REBOOT", True, bool),
        description=(
            "Allow a self-reboot inside the window when an upgrade cannot take "
            "effect otherwise. musl/busybox are excluded from auto-apply "
            "regardless: a broken libc or PID 1 is not repairable over the "
            "network."
        ),
    )
    WINDOW_START: str = Field(
        default_factory=lambda: _get_system_value("UPDATE_WINDOW_START", "03:10"),
        description="Maintenance window start, HH:MM device local time.",
    )
    WINDOW_END: str = Field(
        default_factory=lambda: _get_system_value("UPDATE_WINDOW_END", "03:50"),
        description=(
            "Maintenance window end, HH:MM. Keep before 04:00 so the updater "
            "never contends with the daily lbu-commit cron."
        ),
    )
    STAGING_DIR: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_STAGING_DIR", "/var/lib/gadnet/updates"
        ),
        description="Bundle, rollback tree and state machine file. On ext4, excluded from the apkovl.",
    )
    PROBE_ATTEMPTS: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_PROBE_ATTEMPTS", 12, int),
        ge=1,
        le=120,
        description="Post-restart readiness probe attempts.",
    )
    PROBE_INTERVAL_SEC: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_PROBE_INTERVAL_SEC", 5, int),
        ge=1,
        le=60,
        description="Seconds between readiness probe attempts.",
    )
    COMMIT_WAIT_SEC: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_COMMIT_WAIT_SEC", 180, int),
        ge=30,
        le=900,
        description=(
            "How long the applier waits for the apkovl commit before rolling "
            "back. An uncommitted new tree is worse than no update: the next "
            "boot re-merges the old apkovl over the new ext4 files."
        ),
    )
    SBOM_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_SBOM_PATH", "/etc/gadnet/sbom/components.json"
        ),
        description="Condensed CycloneDX inventory shipped with the image.",
    )
    KNOWN_VULNS_PATH: str = Field(
        default_factory=lambda: _get_system_value(
            "UPDATE_KNOWN_VULNS_PATH", "/etc/gadnet/sbom/known-vulnerabilities.json"
        ),
        description="Waived findings shipped with the image, disclosed in setup.",
    )
    SITE_URL: str = Field(
        default_factory=lambda: _get_system_value("UPDATE_SITE_URL", ""),
        description=(
            "Origin of the public release site, used to link the panel at the "
            "published inventory and vulnerability report for a version. Empty "
            "means derive it from MANIFEST_URL, which is right whenever the "
            "site and the manifest share a host."
        ),
    )
    NOTIFY_PUSH: bool = Field(
        default_factory=lambda: _get_system_value("UPDATE_NOTIFY_PUSH", True, bool),
        description="Send Web Push on available / applied / rolled-back.",
    )
    RETAIN_ROLLBACKS: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_RETAIN_ROLLBACKS", 1, int),
        ge=1,
        le=20,
        description=(
            "How many rollback trees to keep. Read by the applier's prune step, "
            "which caps it at 1; mirrored here so the panel and the shell agree."
        ),
    )
    MIN_FREE_MB: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_MIN_FREE_MB", 256, int),
        ge=0,
        le=65536,
        description=(
            "Free space, in MB, a download or an apply must leave on the "
            "staging filesystem. Below it the bundle or installer is not "
            "fetched and the apply is refused before anything changes."
        ),
    )
    LOG_RETAIN_DAYS: int = Field(
        default_factory=lambda: _get_system_value("UPDATE_LOG_RETAIN_DAYS", 30, int),
        ge=1,
        le=3650,
        description=(
            "Days to keep per-apply logs. They are the only record of why "
            "an update rolled back."
        ),
    )

    @field_validator("MANIFEST_URL")
    @classmethod
    def _manifest_url_must_be_https(cls, v: str) -> str:
        value = (v or "").strip()
        if not value.startswith("https://"):
            raise ValueError("UPDATE_MANIFEST_URL must start with https://")
        return value

    @field_validator("WINDOW_START", "WINDOW_END")
    @classmethod
    def _window_must_be_hhmm(cls, v: str) -> str:
        value = (v or "").strip()
        parts = value.split(":")
        if len(parts) != 2 or not all(p.isdigit() for p in parts):
            raise ValueError("maintenance window must be HH:MM")
        hour, minute = int(parts[0]), int(parts[1])
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            raise ValueError("maintenance window must be a valid HH:MM time")
        return f"{hour:02d}:{minute:02d}"


def _parse_est_allowed_zones(raw: Any) -> list[str]:
    items = raw if isinstance(raw, (list, tuple)) else str(raw or "").split(",")
    out: list[str] = []
    for item in items:
        zone = str(item).strip().lower()
        if zone and zone != "wan" and zone not in out:
            out.append(zone)
    return out


def _est_field_default(
    field: str, system_key: str, default: Any, value_type: type
) -> Any:
    override = load_est_override()
    if field in override and override[field] is not None:
        return override[field]
    return _get_system_value(system_key, default, value_type)


class ESTConfig(BaseModel):

    EST_PORT: int = Field(
        default_factory=lambda: int(_get_system_value("EST_PORT", 8447, int)),
        ge=1024,
        le=65535,
    )
    EST_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _est_field_default("enabled", "EST_ENABLED", False, bool)
        )
    )
    EST_PQC_TRANSPORT_MODE: Literal["hybrid", "strict"] = Field(
        default_factory=lambda: str(
            _est_field_default(
                "pqc_transport_mode", "EST_PQC_TRANSPORT_MODE", "hybrid", str
            )
        )
        .strip()
        .lower()
    )
    EST_PQ_ISSUANCE_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _est_field_default(
                "pq_issuance_enabled", "EST_PQ_ISSUANCE_ENABLED", False, bool
            )
        )
    )
    EST_ALLOWED_ZONES: list[str] = Field(
        default_factory=lambda: _parse_est_allowed_zones(
            _est_field_default(
                "allowed_zones", "EST_ALLOWED_ZONES", "admin,trusted", str
            )
        )
    )
    EST_REENROLL_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _est_field_default("reenroll_enabled", "EST_REENROLL_ENABLED", True, bool)
        )
    )
    EST_CERT_VALIDITY_DAYS: int = Field(
        default_factory=lambda: int(
            _est_field_default("cert_validity_days", "EST_CERT_VALIDITY_DAYS", 47, int)
        ),
        ge=1,
        le=100,
    )
    EST_TOKEN_TTL_SECONDS: int = Field(
        default_factory=lambda: int(
            _est_field_default("token_ttl_seconds", "EST_TOKEN_TTL_SECONDS", 900, int)
        ),
        ge=60,
        le=86400,
    )
    EST_BIND_SOURCE_MAC: bool = Field(
        default_factory=lambda: bool(
            _est_field_default("bind_source_mac", "EST_BIND_SOURCE_MAC", True, bool)
        )
    )
    EST_MAX_CSR_BYTES: int = Field(
        default_factory=lambda: int(_get_system_value("EST_MAX_CSR_BYTES", 16384, int)),
        ge=1024,
        le=65536,
    )
    UVICORN_EST_CONCURRENCY: int = Field(
        default_factory=lambda: int(
            _get_system_value("UVICORN_EST_CONCURRENCY", 32, int)
        ),
        ge=1,
        le=256,
    )

    @field_validator("EST_PQC_TRANSPORT_MODE", mode="before")
    @classmethod
    def _validate_pqc_mode(cls, v: Any) -> str:
        mode = str(v or "hybrid").strip().lower()
        if mode not in ("hybrid", "strict"):
            raise ValueError("EST_PQC_TRANSPORT_MODE must be 'hybrid' or 'strict'")
        return mode

    @field_validator("EST_ALLOWED_ZONES", mode="before")
    @classmethod
    def _validate_allowed_zones(cls, v: Any) -> list[str]:
        return _parse_est_allowed_zones(v)


def resolve_effective_est_config() -> (
    tuple[ESTConfig, Literal["override", "system.conf", "default"]]
):
    override = load_est_override()
    cfg = ESTConfig()
    if override:
        return cfg, "override"
    if any(
        k in SYSTEM_CONFIG
        for k in (
            "EST_ENABLED",
            "EST_PORT",
            "EST_PQC_TRANSPORT_MODE",
            "EST_PQ_ISSUANCE_ENABLED",
            "EST_ALLOWED_ZONES",
            "EST_REENROLL_ENABLED",
            "EST_CERT_VALIDITY_DAYS",
            "EST_TOKEN_TTL_SECONDS",
            "EST_BIND_SOURCE_MAC",
        )
    ):
        return cfg, "system.conf"
    return cfg, "default"


class _EnvValidationAbort(RuntimeError):
    pass


WP_AGENT_FORBIDDEN_ZONES = frozenset({"wan", "isolation", "admin"})


def wp_agent_port_error(port: int) -> str | None:
    if not 1024 <= port <= 65535:
        return f"port {port} is outside 1024-65535"
    for key, default in (
        ("GADNET_PORT", 8443),
        ("ADMIN_PORT", 8443),
        ("CAPTIVE_PORTAL_PORT", 8080),
        ("CERT_PROBE_PORT", 8444),
        ("BROWSER_API_PORT", 8445),
        ("BROWSER_GATEWAY_PORT", 8446),
        ("EST_PORT", 8447),
    ):
        if port == int(_get_system_value(key, default, int)):
            return f"port {port} is already used by the router ({key})"
    return None


def _parse_wp_agent_allowed_zones(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple, set)):
        items = [str(x).strip().lower() for x in raw]
    else:
        items = [part.strip().lower() for part in str(raw or "").split(",")]
    seen: list[str] = []
    for zone in items:
        if not zone or zone in WP_AGENT_FORBIDDEN_ZONES or zone in seen:
            continue
        seen.append(zone)
    return seen


class WPAgentConfig(BaseModel):

    WP_AGENT_ENABLED: bool = Field(
        default_factory=lambda: bool(_get_system_value("WP_AGENT_ENABLED", False, bool))
    )
    WP_AGENT_DIRECT_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _get_system_value("WP_AGENT_DIRECT_ENABLED", False, bool)
        )
    )
    WP_AGENT_DIRECT_PORT: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_DIRECT_PORT", 8449, int)
        ),
        ge=1024,
        le=65535,
    )
    WP_AGENT_ALLOWED_ZONES: list[str] = Field(
        default_factory=lambda: _parse_wp_agent_allowed_zones(
            _get_system_value("WP_AGENT_ALLOWED_ZONES", "trusted", str)
        )
    )
    WP_AGENT_RELAY_URL: str = Field(
        default_factory=lambda: str(
            _get_system_value("WP_AGENT_RELAY_URL", "", str) or ""
        ).strip()
    )
    WP_AGENT_MAX_STREAMS: int = Field(
        default_factory=lambda: int(_get_system_value("WP_AGENT_MAX_STREAMS", 32, int)),
        ge=1,
        le=256,
    )
    WP_AGENT_MAX_HANDSHAKES: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_MAX_HANDSHAKES", 8, int)
        ),
        ge=1,
        le=64,
    )
    WP_AGENT_STREAM_RECHECK_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_STREAM_RECHECK_SECONDS", 60, int)
        ),
        ge=10,
        le=600,
    )
    WP_AGENT_STREAM_IDLE_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_STREAM_IDLE_SECONDS", 300, int)
        ),
        ge=30,
        le=86400,
    )
    WP_AGENT_STREAM_MAX_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_STREAM_MAX_SECONDS", 86400, int)
        ),
        ge=60,
        le=604800,
    )
    WP_AGENT_HANDSHAKE_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_HANDSHAKE_TIMEOUT_SECONDS", 10, int)
        ),
        ge=3,
        le=60,
    )
    WP_AGENT_MAX_FRAME_BYTES: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_MAX_FRAME_BYTES", 32768, int)
        ),
        ge=1024,
        le=65536,
    )
    WP_AGENT_MAX_FRAMES_PER_MIN: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_MAX_FRAMES_PER_MIN", 60, int)
        ),
        ge=5,
        le=600,
    )
    WP_AGENT_MAX_ALERTS_PER_BATCH: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_MAX_ALERTS_PER_BATCH", 64, int)
        ),
        ge=1,
        le=256,
    )
    WP_AGENT_ENROLL_TOKEN_TTL_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_ENROLL_TOKEN_TTL_SECONDS", 900, int)
        ),
        ge=60,
        le=86400,
    )
    WP_AGENT_HOSTING_ENROLL_TOKEN_TTL_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_HOSTING_ENROLL_TOKEN_TTL_SECONDS", 86400, int)
        ),
        ge=60,
        le=86400,
    )
    WP_AGENT_ENROLL_RATE_LIMIT_PER_MIN: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_ENROLL_RATE_LIMIT_PER_MIN", 10, int)
        ),
        ge=1,
        le=120,
    )
    WP_AGENT_REENROLL_RATE_LIMIT_PER_HOUR: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_REENROLL_RATE_LIMIT_PER_HOUR", 5, int)
        ),
        ge=1,
        le=60,
    )
    WP_AGENT_CERT_VALIDITY_DAYS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_CERT_VALIDITY_DAYS", 30, int)
        ),
        ge=1,
        le=100,
    )
    WP_AGENT_DEFAULT_HEARTBEAT_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_DEFAULT_HEARTBEAT_TIMEOUT_SECONDS", 180, int)
        ),
        ge=60,
        le=86400,
    )
    WP_AGENT_OFFLINE_CHECK_INTERVAL_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_OFFLINE_CHECK_INTERVAL_SECONDS", 60, int)
        ),
        ge=15,
        le=3600,
    )
    WP_AGENT_PUSH_COOLDOWN_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_PUSH_COOLDOWN_SECONDS", 60, int)
        ),
        ge=0,
        le=3600,
    )
    WP_AGENT_ALERT_HISTORY_MAX: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_ALERT_HISTORY_MAX", 200, int)
        ),
        ge=10,
        le=2000,
    )
    WP_AGENT_ALERT_TTL_DAYS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_ALERT_TTL_DAYS", 30, int)
        ),
        ge=1,
        le=365,
    )
    WP_AGENT_TUNNEL_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _get_system_value("WP_AGENT_TUNNEL_ENABLED", False, bool)
        )
    )
    WP_AGENT_TUNNEL_REQUIRE_MTLS: bool = Field(
        default_factory=lambda: bool(
            _get_system_value("WP_AGENT_TUNNEL_REQUIRE_MTLS", False, bool)
        )
    )
    WP_AGENT_TUNNEL_SESSION_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_TUNNEL_SESSION_SECONDS", 14400, int)
        ),
        ge=300,
        le=43200,
    )
    WP_AGENT_SITE_CHECK_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_SITE_CHECK_TIMEOUT_SECONDS", 5, int)
        ),
        ge=1,
        le=30,
    )
    WP_AGENT_SITE_CHECK_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _get_system_value("WP_AGENT_SITE_CHECK_ENABLED", True, bool)
        ),
    )
    WP_AGENT_SITE_CHECK_INTERVAL_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_SITE_CHECK_INTERVAL_SECONDS", 300, int)
        ),
        ge=60,
        le=86400,
    )
    WP_AGENT_SITE_CHECK_FAILURES: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_SITE_CHECK_FAILURES", 3, int)
        ),
        ge=1,
        le=20,
    )
    WP_AGENT_SITE_CERT_WARN_DAYS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_SITE_CERT_WARN_DAYS", 14, int)
        ),
        ge=1,
        le=60,
    )
    WP_AGENT_VULN_CHECK_ENABLED: bool = Field(
        default_factory=lambda: bool(
            _get_system_value("WP_AGENT_VULN_CHECK_ENABLED", True, bool)
        )
    )
    WP_AGENT_VULN_API_URL: str = Field(
        default_factory=lambda: str(
            _get_system_value(
                "WP_AGENT_VULN_API_URL", "https://www.wpvulnerability.net", str
            )
        )
    )
    WP_AGENT_VULN_REFRESH_HOURS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_VULN_REFRESH_HOURS", 6, int)
        ),
        ge=6,
        le=168,
    )
    WP_AGENT_VULN_MAX_RESPONSE_BYTES: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_VULN_MAX_RESPONSE_BYTES", 4194304, int)
        ),
        ge=65536,
        le=16777216,
    )
    WP_AGENT_CORE_VERSIONS_URL: str = Field(
        default_factory=lambda: str(
            _get_system_value(
                "WP_AGENT_CORE_VERSIONS_URL",
                "https://api.wordpress.org/core/stable-check/1.0/",
                str,
            )
        )
    )
    WP_AGENT_PHP_VERSIONS_URL: str = Field(
        default_factory=lambda: str(
            _get_system_value(
                "WP_AGENT_PHP_VERSIONS_URL",
                "https://endoflife.date/api/php.json",
                str,
            )
        )
    )
    WP_AGENT_PHP_RELEASES_URL: str = Field(
        default_factory=lambda: str(
            _get_system_value(
                "WP_AGENT_PHP_RELEASES_URL",
                "https://www.php.net/releases/?json&version=8&max=1000",
                str,
            )
        )
    )
    WP_AGENT_TUNNEL_TIMEOUT_SECONDS: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_TUNNEL_TIMEOUT_SECONDS", 30, int)
        ),
        ge=5,
        le=120,
    )
    WP_AGENT_TUNNEL_MAX_BODY_BYTES: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_TUNNEL_MAX_BODY_BYTES", 4194304, int)
        ),
        ge=65536,
        le=16777216,
    )
    WP_AGENT_TUNNEL_MAX_CONCURRENT: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_TUNNEL_MAX_CONCURRENT", 16, int)
        ),
        ge=1,
        le=128,
    )
    WP_AGENT_TUNNEL_MAX_FRAMES_PER_MIN: int = Field(
        default_factory=lambda: int(
            _get_system_value("WP_AGENT_TUNNEL_MAX_FRAMES_PER_MIN", 12000, int)
        ),
        ge=60,
        le=60000,
    )

    @field_validator("WP_AGENT_DIRECT_PORT", mode="after")
    @classmethod
    def _validate_direct_port(cls, v: int) -> int:
        problem = wp_agent_port_error(v)
        if problem:
            raise ValueError(f"WP_AGENT_DIRECT_PORT: {problem}")
        return v

    @field_validator("WP_AGENT_ALLOWED_ZONES", mode="before")
    @classmethod
    def _validate_allowed_zones(cls, v: Any) -> list[str]:
        return _parse_wp_agent_allowed_zones(v)


def resolve_wp_agent_relay_url() -> str:
    explicit = str(_get_system_value("WP_AGENT_RELAY_URL", "", str) or "").strip()
    if explicit:
        return explicit.rstrip("/")
    inherited = str(
        _get_system_value("BROWSER_REMOTE_RELAY_URL", "", str) or ""
    ).strip()
    return inherited.rstrip("/")


class AppConfig:

    def __init__(self):
        self.security = SecurityConfig()
        self.database = DatabaseConfig()
        self.network = NetworkConfig()
        self.dns = DNSConfig()
        self.pwa = PWAConfig()
        self.logging = LoggingConfig()
        self.notifications = NotificationsConfig()
        self.monitoring = MonitoringConfig()
        self.updates = UpdateConfig()
        self.est = ESTConfig()
        self.wp_agent = WPAgentConfig()

    @property
    def is_production(self) -> bool:
        return IS_PRODUCTION

    @property
    def DEBUG(self) -> bool:
        return self.debug_mode

    def get(self, key: str, default: Any = None) -> Any:
        parts = key.split(".")
        value = self
        try:
            for part in parts:
                if hasattr(value, part):
                    value = getattr(value, part)
                else:
                    return default
            return value
        except Exception:
            return default

    @property
    def frontend_debug_mode(self) -> bool:
        from api.dev.seed import _seed_is_enabled

        if _seed_is_enabled():
            return True
        return _get_system_value("DEBUG_MODE", False, bool)

    @property
    def debug_mode(self) -> bool:
        debug_requested = os.getenv("ZT_DEBUG", "false").lower() == "true"

        if self.is_production:
            if debug_requested:
                import logging

                logger = logging.getLogger(__name__)
                logger.critical(
                    "SECURITY VIOLATION: Debug mode requested in production environment - DENIED"
                )
                logger.critical(
                    "This is a serious security issue that must be investigated"
                )

                self._log_security_violation(
                    "debug_mode_attempt",
                    {
                        "environment": "production",
                        "requested_by": "environment_variable",
                        "severity": "CRITICAL",
                    },
                )

            return False

        return debug_requested

    def _log_security_violation(self, violation_type: str, details: dict[str, Any]):
        import logging
        import time

        logger = logging.getLogger(__name__)
        violation_record = {
            "timestamp": time.time(),
            "type": violation_type,
            "details": details,
            "environment": ENVIRONMENT,
            "source": "config_validation",
        }

        logger.critical(f"SECURITY VIOLATION: {violation_type} - {details}")

        if not hasattr(self, "_security_violations"):
            self._security_violations = []
        self._security_violations.append(violation_record)

    def validate_environment(self) -> bool:
        self.__dict__.pop("_validation_summary", None)
        try:
            from ..infrastructure.configuration.env_validator import env_validator

            is_valid, _ = env_validator.validate_all()
            summary = env_validator.get_validation_summary()
            validation_passed = (
                is_valid is True
                and summary["security_compliant"] is True
                and summary["deployment_readiness"]["can_deploy"] is True
            )

            import logging

            logger = logging.getLogger(__name__)

            logger.info(
                f"Environment validation complete - Environment: {summary['environment']}"
            )
            logger.info(
                f"Variables checked: {summary['total_variables_checked']}, "
                f"Errors: {summary['errors']}, Warnings: {summary['warnings']}"
            )

            if not validation_passed:
                logger.error(
                    "SECURITY: Environment validation failed - system not secure for deployment"
                )

                for failure in summary["security_failures"]:
                    logger.critical(
                        f"CRITICAL SECURITY FAILURE: {failure['variable']} - {failure['message']}"
                    )

                for issue in summary["critical_issues"]:
                    logger.error(f"CRITICAL: {issue['variable']} - {issue['message']}")

                deployment_status = summary["deployment_readiness"]
                logger.error(
                    f"Deployment status: {deployment_status['status']} - {deployment_status['reason']}"
                )

                if self.is_production or summary["critical_failures"] > 0:
                    logger.critical(
                        "SECURITY: Startup aborted due to environment validation failure"
                    )
                    self._validation_summary = summary
                    raise _EnvValidationAbort(
                        f"Environment validation failed: {deployment_status['reason']}. "
                        f"Critical failures: {summary['critical_failures']}, Errors: {summary['errors']}"
                    )

                logger.warning("Development mode: Continuing with validation warnings")
                for rec in summary["recommendations"]:
                    logger.warning(
                        f"RECOMMENDATION: {rec['variable']} - {rec['message']}"
                    )

            else:
                logger.info(
                    f"✅ Environment validation successful - Deployment ready: {summary['deployment_readiness']['can_deploy']}"
                )

            self._validation_summary = summary
            return validation_passed

        except _EnvValidationAbort:
            raise
        except Exception as e:
            import logging

            logger = logging.getLogger(__name__)
            logger.critical(f"CRITICAL: Environment validation system failure: {e}")

            if self.is_production:
                logger.critical(
                    "PRODUCTION: Startup aborted due to validation system failure"
                )
                raise RuntimeError(f"Environment validation system failed: {e}")

            logger.error(
                "Development mode: Continuing despite validation system failure"
            )
            return False

    def get_validation_summary(self) -> dict[str, Any]:
        return getattr(
            self,
            "_validation_summary",
            {
                "environment": "unknown",
                "is_valid": False,
                "security_compliant": False,
                "deployment_readiness": {"status": "UNKNOWN", "can_deploy": False},
            },
        )

    def _validate_runtime_security(self) -> bool:
        if self.is_production:
            required_security_features = [
                self.security.ENHANCED_WEBAUTHN_ENABLED,
                self.security.STRICT_VALIDATION_ENABLED,
                self.security.CRYPTO_SIGNATURE_VERIFICATION,
                self.security.ANTI_REPLAY_PROTECTION,
                self.security.ENHANCED_AUDIT_LOGGING,
                self.security.SESSION_BINDING_ENABLED,
                self.security.CSRF_PROTECTION_ENABLED,
                self.security.ENCRYPT_REDIS_DATA,
                not self.debug_mode,
            ]

            if not self.security.ENCRYPT_REDIS_DATA:
                raise RuntimeError(
                    "FATAL: ENCRYPT_REDIS_DATA must be enabled in production. "
                    "Set ENCRYPT_REDIS_DATA=true or ZT_ENCRYPT_REDIS=true in environment."
                )

            if not all(required_security_features):
                self._log_security_violation(
                    "runtime_security_failure",
                    {
                        "debug_mode": self.debug_mode,
                        "security_features": {
                            "webauthn": self.security.ENHANCED_WEBAUTHN_ENABLED,
                            "validation": self.security.STRICT_VALIDATION_ENABLED,
                            "crypto": self.security.CRYPTO_SIGNATURE_VERIFICATION,
                            "anti_replay": self.security.ANTI_REPLAY_PROTECTION,
                            "audit": self.security.ENHANCED_AUDIT_LOGGING,
                            "session_binding": self.security.SESSION_BINDING_ENABLED,
                            "csrf": self.security.CSRF_PROTECTION_ENABLED,
                            "encryption": self.security.ENCRYPT_REDIS_DATA,
                        },
                    },
                )
                return False

        return True


_config_instance: AppConfig | None = None
config: AppConfig | None = None


def get_config() -> AppConfig:
    global _config_instance

    import logging
    import os

    logger = logging.getLogger(__name__)
    logger.debug(
        f"get_config() called - PID: {os.getpid()}, _config_instance: {type(_config_instance)}"
    )

    if _config_instance is None:
        from .startup_state import StartupPhase, assert_env_ready, get_phase

        current_phase = get_phase()
        logger.info(
            f"get_config() creating new instance - Current phase: {current_phase.name}, PID: {os.getpid()}"
        )

        if current_phase.value < StartupPhase.ENV_LOADED.value:
            logger.critical(
                "❌ CRITICAL: Attempting to create config before environment is loaded!"
            )
            logger.critical(f"   Current phase: {current_phase.name}")
            logger.critical(f"   Expected: {StartupPhase.ENV_LOADED.name} or higher")
            logger.critical(
                "   Environment must be loaded BEFORE config initialization"
            )

            import traceback

            logger.critical("   Call stack:")
            for line in traceback.format_stack():
                logger.critical(f"     {line.strip()}")

            assert_env_ready()

        logger.info("✅ Environment verified as loaded - creating AppConfig instance")

        try:
            logger.debug("   Instantiating AppConfig()...")
            _config_instance = AppConfig()
            logger.info(f"   ✅ AppConfig instance created: {type(_config_instance)}")
        except Exception as e:
            logger.critical("   ❌ CRITICAL: Failed to create AppConfig instance!")
            logger.critical(f"   Exception type: {type(e).__name__}")
            logger.critical(f"   Exception message: {e}")
            import traceback

            logger.critical("   Traceback:")
            for line in traceback.format_exc().splitlines():
                logger.critical(f"     {line}")
            raise

        logger.debug("   Running environment validation...")
        try:
            if not _config_instance.validate_environment():
                logger.warning(
                    "   Environment validation failed - continuing with warnings"
                )
            else:
                logger.debug("   ✅ Environment validation passed")
        except RuntimeError:
            raise
        except Exception as e:
            logger.error(f"   ⚠️  Environment validation raised exception: {e}")

        logger.debug("   Initializing crypto_utils...")
        _initialize_crypto_utils(_config_instance)
        logger.debug("   ✅ crypto_utils initialized")

    logger.debug(f"get_config() returning: {type(_config_instance)}")
    return _config_instance


def _initialize_crypto_utils(config_instance: AppConfig):
    try:
        from ..infrastructure.security.crypto_utils import set_config

        set_config(config_instance)
    except ImportError as _silent_err:
        get_logger(__name__).debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )


def get_setup_ap_prefix() -> str:
    setup_ap_subnet = _get_system_value("SETUP_AP_SUBNET", "192.168.100.0/24")
    parts = setup_ap_subnet.split("/")[0].split(".")[:3]
    return ".".join(parts) + "."


def is_setup_ap_ip(ip_address: str) -> bool:
    return ip_address.startswith(get_setup_ap_prefix())


def __getattr__(name):
    if name == "config":
        if globals().get("config") is None:
            raise RuntimeError(
                "CRITICAL: 'config' accessed before initialization!\n"
                "\n"
                "The global 'config' variable is None until main.py calls get_config().\n"
                "\n"
                "SOLUTION: Use get_config() instead of importing 'config' directly:\n"
                "  WRONG: from api.core.config import config\n"
                "  RIGHT: from api.core.config import get_config; config = get_config()\n"
                "\n"
                "If you're in main.py, ensure config initialization (Step 3.5) completed successfully.\n"
                "Check startup logs in /tmp/gadnet-startup.log for phase transitions."
            )

    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
