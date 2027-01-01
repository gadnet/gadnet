import os
import shutil

from api.project_paths import PROJECT_ROOT

try:
    import fcntl
except ImportError:
    fcntl = None
from datetime import datetime
from pathlib import Path

from ...core.config import _data_subpath
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.privileged import (
    PrivilegedOperationError,
    priv_write,
)

DEPLOYMENT_CONFIG_FILE = Path("/etc/gadnet/config.env")


def _get_env_file() -> Path:
    dev_override = os.environ.get("GADNET_DEV_ENV_FILE")
    if dev_override:
        return Path(dev_override)

    if DEPLOYMENT_CONFIG_FILE.exists():
        get_module_logger(__name__).debug(
            "Deployment mode detected - using /etc/gadnet/config.env"
        )
        return DEPLOYMENT_CONFIG_FILE
    if DEPLOYMENT_CONFIG_FILE.parent.exists():
        get_module_logger(__name__).debug(
            "Deployment mode detected (directory exists) - using /etc/gadnet/config.env"
        )
        return DEPLOYMENT_CONFIG_FILE
    get_module_logger(__name__).debug(
        "Development mode detected - using PROJECT_ROOT/.env"
    )
    return PROJECT_ROOT / ".env"


def _set_env_secret(name: str, value: str) -> None:
    if not value or not value.strip():
        raise ValueError(f"empty secret for env var {name!r}")
    os.environ[name] = value
    get_module_logger(__name__).debug(
        f"Set env secret {name} (length: {len(value)} chars)"
    )


ENV_FILE = _get_env_file()
ENV_BACKUP_DIR = Path(_data_subpath("env-backups"))


def _write_with_doas(content: str, target_file: Path) -> None:
    try:
        get_module_logger(__name__).info(f"Writing to {target_file} using gadnet-priv")
        priv_write(target_file, content)
        get_module_logger(__name__).info(
            f"Successfully wrote to {target_file} via gadnet-priv"
        )

    except PrivilegedOperationError as e:
        get_module_logger(__name__).error(f"Failed to write via gadnet-priv: {e}")
        raise PermissionError(
            f"Cannot write to {target_file} via gadnet-priv.\n"
            f"Error: {e}\n"
            f"Ensure /opt/gadnet/scripts/security/gadnet-priv.sh is installed and\n"
            f"the target path is within its allowlist (see scripts/security/gadnet-priv.sh)."
        ) from e
    except FileNotFoundError:
        raise OSError("doas command not found. Ensure doas is installed: apk add doas")


def _validate_secret(name: str, value: str, *, detailed: bool = False) -> None:
    if not name or not name.strip():
        raise ValueError("secret_name cannot be empty")
    if not value:
        raise ValueError(f"secret_value for {name} cannot be empty")
    if not name.replace("_", "").isalnum():
        message = f"Invalid secret_name: {name}"
        if detailed:
            message += ". Must contain only alphanumeric characters and underscores."
        raise ValueError(message)


def _ensure_env_file(target: Path) -> None:
    if target.exists():
        return
    logger = get_module_logger(__name__)
    logger.info(f".env file does not exist, creating: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        target.touch(mode=0o600)
    except PermissionError as exc:
        if str(target).startswith("/etc/gadnet"):
            logger.debug(f"Cannot create {target} directly - will use doas if needed")
            return
        raise PermissionError(
            f"Cannot create {target} - insufficient permissions.\n"
            "Fix: Check file permissions and ownership"
        ) from exc


def _env_file_needs_doas(target: Path) -> bool:
    if os.access(target, os.R_OK | os.W_OK):
        return False

    logger = get_module_logger(__name__)
    deployment_config = str(target) == "/etc/gadnet/config.env"
    logger.warning(f"Permission denied accessing {target}, attempting auto-fix...")
    try:
        from ..configuration.env_initializer import EnvironmentInitializer

        success, message = EnvironmentInitializer().fix_env_permissions()
    except ImportError:
        if deployment_config:
            logger.warning(
                "env_initializer not available, will use doas for write operation"
            )
            return True
        raise PermissionError(
            f"Cannot access {target}\n"
            "Permission denied (Error 13)\n"
            "Fix: Check file permissions and ownership"
        )

    if not success:
        if deployment_config:
            logger.warning(f"Permission fix failed: {message}")
            logger.warning("Will use doas for write operation")
            return True
        raise PermissionError(
            f"Cannot access {target}\nPermission denied (Error 13)\n{message}"
        )

    logger.info("✅ Permissions fix reported success, verifying...")
    if os.access(target, os.R_OK | os.W_OK):
        logger.info("✅ Verified: File is now accessible")
        return False
    if deployment_config:
        logger.warning("Permission fix failed, will use doas for write operation")
        return True
    raise PermissionError(
        f"Permission fix succeeded but {target} still not accessible\n"
        "This indicates system-level restrictions (SELinux, ACLs, immutable flag)\n"
        "Manual intervention required"
    )


def _updated_env_lines(lines: list[str], secrets: dict[str, str]) -> list[str]:
    logger = get_module_logger(__name__)
    pending = set(secrets)
    updated = []
    for line in lines:
        name, separator, _ = line.strip().partition("=")
        if separator and name in secrets:
            updated.append(f"{name}={secrets[name]}\n")
            pending.discard(name)
            logger.debug(f"Updated existing {name}")
        else:
            updated.append(line)

    if pending and updated and not updated[-1].endswith("\n"):
        updated[-1] += "\n"
    for name in sorted(pending):
        updated.append(f"{name}={secrets[name]}\n")
        logger.debug(f"Added new {name}")
    return updated


def _persist_secrets(target: Path, secrets: dict[str, str], description: str) -> None:
    logger = get_module_logger(__name__)
    _ensure_env_file(target)
    if _env_file_needs_doas(target):
        if target.exists():
            with open(target) as file:
                existing = file.readlines()
        else:
            logger.debug(f"{target} doesn't exist yet - will create with doas")
            existing = []
        _write_with_doas("".join(_updated_env_lines(existing, secrets)), target)
        for name, value in secrets.items():
            _set_env_secret(name, value)
        logger.info(f"Successfully persisted {description} to .env using doas")
        return

    _backup_env_file(target)
    with open(target, "r+") as file:
        if fcntl:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX)
        try:
            updated = _updated_env_lines(file.readlines(), secrets)
            file.seek(0)
            file.truncate()
            file.writelines(updated)
            file.flush()
            os.fsync(file.fileno())

            logger.info(f"Successfully persisted {description} to .env")
            for name, value in secrets.items():
                _set_env_secret(name, value)
        finally:
            if fcntl:
                fcntl.flock(file.fileno(), fcntl.LOCK_UN)


def persist_secret_to_env(
    secret_name: str, secret_value: str, env_file: Path | None = None
) -> None:
    _validate_secret(secret_name, secret_value, detailed=True)
    target = env_file or ENV_FILE
    logger = get_module_logger(__name__)
    logger.info(f"Persisting {secret_name} to {target}")
    try:
        _persist_secrets(target, {secret_name: secret_value}, secret_name)
    except Exception as exc:
        logger.error(f"Failed to persist {secret_name} to .env: {exc}")
        raise OSError(f"Unable to persist secret to .env: {exc}") from exc


def persist_multiple_secrets(
    secrets: dict[str, str], env_file: Path | None = None
) -> None:
    logger = get_module_logger(__name__)
    if not secrets:
        logger.warning("persist_multiple_secrets called with empty secrets dict")
        return

    target = env_file or ENV_FILE
    description = f"{len(secrets)} secrets"
    logger.info(f"Persisting {description} to {target}")
    for name, value in secrets.items():
        _validate_secret(name, value)
    try:
        _persist_secrets(target, secrets, description)
    except Exception as exc:
        logger.error(f"Failed to persist secrets to .env: {exc}")
        raise OSError(f"Unable to persist secrets to .env: {exc}") from exc


def _backup_env_file(env_file: Path) -> None:
    if not env_file.exists():
        return

    try:
        try:
            ENV_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            get_module_logger(__name__).debug(
                f"Cannot create backup directory {ENV_BACKUP_DIR} - skipping backup (permission denied)"
            )
            return
        except OSError as e:
            get_module_logger(__name__).debug(
                f"Cannot create backup directory {ENV_BACKUP_DIR} - skipping backup: {e}"
            )
            return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = ENV_BACKUP_DIR / f".env.backup_{timestamp}"

        try:
            shutil.copy2(env_file, backup_file)
            get_module_logger(__name__).debug(f"Created .env backup: {backup_file}")
        except PermissionError:
            get_module_logger(__name__).debug(
                f"Cannot write backup file {backup_file} - skipping backup (permission denied)"
            )
            return
        except OSError as e:
            get_module_logger(__name__).debug(
                f"Cannot write backup file - skipping backup: {e}"
            )
            return

        _cleanup_old_backups()

    except Exception as e:
        get_module_logger(__name__).warning(f"Failed to create .env backup: {e}")


def _cleanup_old_backups(max_backups: int = 10) -> None:
    try:
        if not ENV_BACKUP_DIR.exists():
            return

        backups = sorted(
            ENV_BACKUP_DIR.glob(".env.backup_*"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )

        for backup in backups[max_backups:]:
            backup.unlink()
            get_module_logger(__name__).debug(f"Removed old backup: {backup}")

    except Exception as e:
        get_module_logger(__name__).warning(f"Failed to cleanup old backups: {e}")
