#!/usr/bin/env python3

import logging

import logging as _audit_logging
import os
import shutil
import sys
import tempfile
import threading
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ...core.config import LoggingConfig

_audit_silent_logger = _audit_logging.getLogger(__name__)


class RedactingFilter(_audit_logging.Filter):

    def filter(self, record: _audit_logging.LogRecord) -> bool:  # noqa: D401
        try:
            from api.utils.pii import redact_secrets_inline

            if record.args:
                record.msg = record.getMessage()
                record.args = ()
            if isinstance(record.msg, str):
                redacted = redact_secrets_inline(record.msg)
                if redacted is not None:
                    record.msg = redacted
        except Exception:
            record.msg = "[log message withheld: redaction failed]"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


def parse_log_size(size_str: str) -> int:
    units = {"KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}

    size_str = size_str.upper().strip()

    for unit, multiplier in units.items():
        if size_str.endswith(unit):
            try:
                number = float(size_str[: -len(unit)].strip())
                return int(number * multiplier)
            except ValueError:
                raise ValueError(f"Invalid size format: {size_str}")

    try:
        return int(size_str)
    except ValueError:
        raise ValueError(
            f"Invalid size format: {size_str}. Use format like '10MB', '5GB', etc."
        )


class SDCardFlushHandler(RotatingFileHandler):

    @staticmethod
    def sd_path_for(sd_dir: str | Path, name: str) -> str | None:
        directory = Path(sd_dir)
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
        if not os.access(directory, os.W_OK | os.X_OK):
            return None
        return str(directory / name)

    def __init__(
        self,
        ram_path: str,
        sd_path: str | None = None,
        maxBytes: int = 0,
        backupCount: int = 0,
        batch_size: int = 10,
        batch_timeout: float = 30.0,
    ):
        super().__init__(ram_path, maxBytes=maxBytes, backupCount=backupCount)
        self.sd_path = Path(sd_path) if sd_path else None
        self.last_flush = time.time()
        self._flush_lock = threading.Lock()

        self.batch_size = batch_size
        self.batch_timeout = batch_timeout
        self._pending_count = 0

        if self.sd_path:
            try:
                self.sd_path.parent.mkdir(parents=True, exist_ok=True)
            except Exception:
                self.sd_path = None

    def emit(self, record: logging.LogRecord) -> None:
        super().emit(record)
        self._pending_count += 1

        time_since_flush = time.time() - self.last_flush
        should_flush = (
            self._pending_count >= self.batch_size
            or time_since_flush >= self.batch_timeout
            or record.levelno >= logging.ERROR
        )

        if self.sd_path and should_flush:
            self._flush_to_sd()
            self._pending_count = 0

    def _flush_to_sd(self, synchronous: bool = False) -> None:

        def _do_flush(baseFilename, sd_path, release_lock=True):
            try:
                if Path(baseFilename).exists():
                    shutil.copy2(baseFilename, sd_path)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "SD flush failed (F3.17 best-effort)", exc_info=_audit_exc
                )
            finally:
                if release_lock:
                    self._flush_lock.release()

        if synchronous:
            with self._flush_lock:
                self.last_flush = time.time()
                _do_flush(self.baseFilename, self.sd_path, release_lock=False)
        elif self._flush_lock.acquire(blocking=False):
            self.last_flush = time.time()
            threading.Thread(
                target=_do_flush,
                args=(self.baseFilename, self.sd_path, True),
                daemon=True,
            ).start()

    def _sync_rotated_files(self, synchronous: bool = False) -> None:
        if not self.sd_path:
            return

        def _do_sync(baseFilename, sd_path, backupCount, release_lock=True):
            try:
                base_path = Path(baseFilename)
                sd_dir = sd_path.parent

                for i in range(1, backupCount + 1):
                    rotated_ram = base_path.parent / f"{base_path.name}.{i}"
                    rotated_sd = sd_dir / f"{sd_path.name}.{i}"

                    if rotated_ram.exists():
                        shutil.copy2(rotated_ram, rotated_sd)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "SD rotation sync failed (F3.17 best-effort)",
                    exc_info=_audit_exc,
                )
            finally:
                if release_lock:
                    self._flush_lock.release()

        if synchronous:
            with self._flush_lock:
                _do_sync(
                    self.baseFilename,
                    self.sd_path,
                    self.backupCount,
                    release_lock=False,
                )
        elif self._flush_lock.acquire(blocking=False):
            threading.Thread(
                target=_do_sync,
                args=(self.baseFilename, self.sd_path, self.backupCount, True),
                daemon=True,
            ).start()

    def doRollover(self) -> None:
        super().doRollover()

        if self.sd_path:
            self._sync_rotated_files(synchronous=True)

    def close(self) -> None:
        if self.sd_path:
            self._flush_to_sd(synchronous=True)
            self._sync_rotated_files(synchronous=True)
        super().close()


def sync_all_logs() -> dict[str, Any]:
    synced = []

    for _, logger in LoggerFactory._loggers.items():
        for handler in logger.handlers:
            if isinstance(handler, SDCardFlushHandler):
                try:
                    handler._flush_to_sd(synchronous=True)
                    handler._sync_rotated_files(synchronous=True)
                    synced.append(handler.baseFilename)
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Handler sync failed (F3.17 best-effort)",
                        exc_info=_audit_exc,
                    )

    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        if isinstance(handler, SDCardFlushHandler):
            try:
                handler._flush_to_sd()
                handler._sync_rotated_files()
                if handler.baseFilename not in synced:
                    synced.append(handler.baseFilename)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

    return {"synced": synced}


class LoggerFactory:

    _loggers: dict[str, logging.Logger] = {}
    _configured = False
    _early_configured = False

    @classmethod
    def configure_logging(cls, force_reconfigure: bool = False) -> None:
        try:
            from ...core.config import config
        except ImportError:
            config = None

        if config is None:
            cls._configure_early_logging()
            return
        if cls._configured and not force_reconfigure:
            return

        log_config = config.logging
        cls._prepare_log_directory(log_config)
        root_logger = logging.getLogger()
        level = getattr(logging, log_config.LOG_LEVEL)
        root_logger.setLevel(level)
        root_logger.handlers.clear()
        cls._early_configured = False

        formatter = logging.Formatter(
            "%(asctime)s - %(name)s[%(process)d] - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        cls._configure_console_encoding()
        cls._add_redacting_handler(
            root_logger, logging.StreamHandler(sys.stdout), level, formatter
        )

        try:
            cls._configure_file_logging(root_logger, formatter, log_config)
        except Exception as exc:
            root_logger.error(f"Failed to configure file logging: {exc}")

        logging.getLogger("apscheduler.executors").setLevel(logging.WARNING)
        logging.getLogger("apscheduler.scheduler").setLevel(logging.WARNING)
        cls._configured = True
        root_logger.info("Logging system configured successfully")

    @classmethod
    def _configure_early_logging(cls) -> None:
        if cls._early_configured:
            return
        root_logger = logging.getLogger()
        root_logger.setLevel(logging.INFO)
        root_logger.handlers.clear()
        console = logging.StreamHandler(sys.stdout)
        console.setLevel(logging.INFO)
        console.setFormatter(
            logging.Formatter(
                "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
        )
        root_logger.addHandler(console)
        cls._early_configured = True

    @staticmethod
    def _prepare_log_directory(log_config: "LoggingConfig") -> None:
        log_dir = Path(log_config.LOG_DIR)
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryFile(dir=log_dir):
                pass
        except OSError as exc:
            print(
                f"WARNING: Cannot write in log directory {log_dir}: {exc}",
                file=sys.stderr,
            )
            print("WARNING: Falling back to /tmp for logging", file=sys.stderr)
            log_config.LOG_DIR = "/tmp/gadnet-logs"
            log_config.API_LOG_FILE = "/tmp/gadnet-logs/api.log"
            Path(log_config.LOG_DIR).mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _configure_console_encoding() -> None:
        if hasattr(sys.stdout, "reconfigure") and "_pytest" not in sys.modules:
            try:
                sys.stdout.reconfigure(encoding="utf-8")
            except Exception as exc:
                _audit_silent_logger.debug(
                    "Could not configure stdout encoding", exc_info=exc
                )

    @staticmethod
    def _add_redacting_handler(
        logger: logging.Logger,
        handler: logging.Handler,
        level: int,
        formatter: logging.Formatter,
    ) -> None:
        handler.setLevel(level)
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)

    @classmethod
    def _configure_file_logging(
        cls,
        root_logger: logging.Logger,
        formatter: logging.Formatter,
        log_config: "LoggingConfig",
    ) -> None:
        try:
            max_bytes = parse_log_size(log_config.LOG_MAX_SIZE)
        except (AttributeError, ValueError):
            try:
                max_bytes = (
                    int(os.environ.get("GADNET_API_LOG_MAX_MB", "10")) * 1024 * 1024
                )
            except ValueError:
                max_bytes = 10 * 1024 * 1024
        try:
            backup_count = log_config.LOG_BACKUP_COUNT
        except AttributeError:
            try:
                backup_count = int(os.environ.get("GADNET_API_LOG_BACKUPS", "5"))
            except ValueError:
                backup_count = 5

        from api.core.process_identity import log_file_for_role

        api_log_path = log_file_for_role(log_config.API_LOG_FILE)
        sd_log_dir = os.environ.get(
            "GADNET_PERSISTENT_LOGS", "/media/mmcblk0p1/.gadnet-logs"
        )
        handler = SDCardFlushHandler(
            ram_path=api_log_path,
            sd_path=str(Path(sd_log_dir) / Path(api_log_path).name),
            maxBytes=max_bytes,
            backupCount=backup_count,
        )
        cls._add_redacting_handler(
            root_logger, handler, getattr(logging, log_config.API_LOG_LEVEL), formatter
        )

    @classmethod
    def get_logger(
        cls,
        name: str,
        level: str | None = None,
        extra_context: dict[str, Any] | None = None,
    ) -> logging.Logger:
        cls.configure_logging()

        if name in cls._loggers:
            return cls._loggers[name]

        logger = logging.getLogger(name)

        if level:
            logger.setLevel(getattr(logging, level.upper()))

        if extra_context:
            logger = logging.LoggerAdapter(logger, extra_context)

        cls._loggers[name] = logger

        return logger

    @classmethod
    def reset_configuration(cls) -> None:
        cls._configured = False
        cls._loggers.clear()

        root_logger = logging.getLogger()
        root_logger.handlers.clear()


def get_logger(name: str, level: str | None = None) -> logging.Logger:
    return LoggerFactory.get_logger(name, level)


_module_loggers: dict[str, logging.Logger] = {}


def get_module_logger(module_name: str) -> logging.Logger:
    if module_name not in _module_loggers:
        _module_loggers[module_name] = get_logger(module_name)
    return _module_loggers[module_name]


