import os
import tempfile

from ..infrastructure.logging.logger_factory import get_module_logger

try:
    import fcntl

    HAS_FCNTL = True
except ImportError:
    HAS_FCNTL = False
from datetime import datetime
from pathlib import Path

_audit_silent_logger = get_module_logger(__name__)

FIRST_BOOT_MARKER_DIR = Path("/etc/gadnet")
FIRST_BOOT_MARKER_FILE = FIRST_BOOT_MARKER_DIR / ".first-boot-completed"

FIRST_BOOT_FALLBACK_DIR = Path("/var/lib/gadnet")
FIRST_BOOT_FALLBACK_FILE = FIRST_BOOT_FALLBACK_DIR / ".first-boot-completed"

IS_PRODUCTION = os.path.exists("/etc/gadnet") or os.path.exists("/opt/gadnet")

if IS_PRODUCTION:
    if not FIRST_BOOT_MARKER_DIR.exists():
        try:
            FIRST_BOOT_MARKER_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
            get_module_logger(__name__).info(
                f"Created marker directory: {FIRST_BOOT_MARKER_DIR}"
            )
        except PermissionError:
            raise RuntimeError(
                f"PRODUCTION ERROR: Cannot create marker directory {FIRST_BOOT_MARKER_DIR}. "
                f"This is required for first-boot detection. "
                f"Ensure application runs with appropriate privileges."
            )
elif os.name == "nt" or not os.access("/var/lib", os.W_OK):
    FIRST_BOOT_MARKER_DIR = Path.cwd() / ".gadnet"
    FIRST_BOOT_MARKER_FILE = FIRST_BOOT_MARKER_DIR / ".first-boot-completed"
    FIRST_BOOT_FALLBACK_DIR = FIRST_BOOT_MARKER_DIR
    FIRST_BOOT_FALLBACK_FILE = FIRST_BOOT_MARKER_FILE
    get_module_logger(__name__).debug(
        f"Development mode: Using fallback marker path {FIRST_BOOT_MARKER_FILE}"
    )


class FirstBootManager:

    def __init__(
        self,
        marker_file: Path | None = None,
        fallback_marker_file: Path | None = None,
    ):
        self.marker_file = marker_file or FIRST_BOOT_MARKER_FILE
        self.marker_dir = self.marker_file.parent
        self.fallback_marker_file = fallback_marker_file or FIRST_BOOT_FALLBACK_FILE
        self.fallback_marker_dir = self.fallback_marker_file.parent

    def is_first_boot(self) -> bool:
        primary_exists = self.marker_file.exists()
        fallback_exists = self.fallback_marker_file.exists()
        get_module_logger(__name__).debug(
            f"First boot check: primary={self.marker_file} exists={primary_exists}, "
            f"fallback={self.fallback_marker_file} exists={fallback_exists}"
        )
        return not (primary_exists or fallback_exists)

    def mark_first_boot_complete(self, metadata: dict | None = None) -> None:
        primary_err: Exception | None = None
        try:
            self._write_marker(self.marker_file, self.marker_dir, metadata)
            return
        except (PermissionError, OSError) as e:
            primary_err = e
            if self.marker_file == self.fallback_marker_file:
                get_module_logger(__name__).error(
                    f"Failed to create first-boot marker: {e}"
                )
                self._emit_marker_audit_event(
                    event_type="first_boot_marker_write_failed",
                    severity="critical",
                    details={
                        "primary_path": str(self.marker_file),
                        "fallback_path": str(self.fallback_marker_file),
                        "primary_error": str(e),
                        "fallback_attempted": False,
                    },
                )
                raise OSError(f"Unable to mark first boot complete: {e}") from e
            get_module_logger(__name__).warning(
                f"Primary first-boot marker write failed ({e}); "
                f"trying fallback: {self.fallback_marker_file}"
            )

        try:
            self._write_marker(
                self.fallback_marker_file, self.fallback_marker_dir, metadata
            )
            self._emit_marker_audit_event(
                event_type="first_boot_marker_fallback_used",
                severity="high",
                details={
                    "primary_path": str(self.marker_file),
                    "fallback_path": str(self.fallback_marker_file),
                    "primary_error": str(primary_err),
                },
            )
        except (PermissionError, OSError) as fallback_err:
            get_module_logger(__name__).error(
                f"Both primary ({primary_err}) and fallback ({fallback_err}) "
                f"first-boot marker writes failed"
            )
            self._emit_marker_audit_event(
                event_type="first_boot_marker_write_failed",
                severity="critical",
                details={
                    "primary_path": str(self.marker_file),
                    "fallback_path": str(self.fallback_marker_file),
                    "primary_error": str(primary_err),
                    "fallback_error": str(fallback_err),
                    "fallback_attempted": True,
                },
            )
            raise OSError(
                f"Unable to mark first boot complete: primary={primary_err}, "
                f"fallback={fallback_err}"
            ) from fallback_err

    @staticmethod
    def _emit_marker_audit_event(
        *, event_type: str, severity: str, details: dict
    ) -> None:
        try:
            import asyncio

            from api.infrastructure.logging.audit_logger import audit_logger

            coro = audit_logger.log_security_event(
                event_type=event_type,
                username="system",
                severity=severity,
                details=details,
            )
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                asyncio.run(coro)
                return
            loop.create_task(coro)
        except Exception:
            get_module_logger(__name__).debug(
                f"first_boot audit emission ({event_type}) best-effort failed",
                exc_info=True,
            )

    def _write_marker(
        self, marker_path: Path, marker_dir: Path, metadata: dict | None
    ) -> None:
        marker_dir.mkdir(parents=True, exist_ok=True)

        body_lines = [
            "# Gadnet first-boot completed\n",
            f"# Timestamp: {datetime.now().isoformat()}\n",
        ]
        if metadata:
            body_lines.append("# Metadata:\n")
            body_lines.extend(
                f"#   {key}: {value}\n" for key, value in metadata.items()
            )
        body = "".join(body_lines)

        fd, tmp_path_str = tempfile.mkstemp(
            prefix=marker_path.name + ".", suffix=".tmp", dir=str(marker_dir)
        )
        tmp_path = Path(tmp_path_str)
        try:
            with os.fdopen(fd, "w") as f:
                if HAS_FCNTL:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                try:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
                finally:
                    if HAS_FCNTL:
                        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            os.replace(tmp_path, marker_path)
            get_module_logger(__name__).info(
                f"First boot marker created: {marker_path}"
            )
        except Exception:
            try:
                tmp_path.unlink()
            except OSError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            raise

    def reset_first_boot(self) -> None:
        removed_any = False
        for path in (self.marker_file, self.fallback_marker_file):
            if path.exists():
                try:
                    path.unlink()
                    get_module_logger(__name__).warning(
                        f"First boot marker removed: {path}"
                    )
                    removed_any = True
                except OSError as e:
                    get_module_logger(__name__).warning(
                        f"Failed to remove marker {path}: {e}"
                    )
        if not removed_any:
            get_module_logger(__name__).debug(
                f"First boot markers already absent at {self.marker_file} "
                f"and {self.fallback_marker_file}"
            )

    def get_boot_metadata(self) -> dict | None:
        source: Path | None = None
        if self.marker_file.exists():
            source = self.marker_file
        elif self.fallback_marker_file.exists():
            source = self.fallback_marker_file
        if source is None:
            return None

        metadata: dict[str, str] = {}
        try:
            with open(source) as f:
                for raw_line in f:
                    line = raw_line.strip()
                    if line.startswith("# Timestamp:"):
                        metadata["timestamp"] = line.split(":", 1)[1].strip()
                    elif line.startswith("#   "):
                        parts = line[4:].split(":", 1)
                        if len(parts) == 2:
                            key, value = parts
                            metadata[key.strip()] = value.strip()
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Failed to read first-boot metadata: {e}"
            )

        return metadata


_first_boot_manager: FirstBootManager | None = None


def get_first_boot_manager() -> FirstBootManager:
    global _first_boot_manager
    if _first_boot_manager is None:
        _first_boot_manager = FirstBootManager()
    return _first_boot_manager


def is_first_boot() -> bool:
    return get_first_boot_manager().is_first_boot()


def mark_first_boot_complete(metadata: dict | None = None) -> None:
    get_first_boot_manager().mark_first_boot_complete(metadata)


def reset_first_boot() -> None:
    get_first_boot_manager().reset_first_boot()


async def clear_first_boot_marker() -> bool:
    manager = get_first_boot_manager()
    primary = manager.marker_file
    fallback = manager.fallback_marker_file
    primary_existed = primary.exists()
    fallback_existed = fallback.exists() and fallback != primary
    if not (primary_existed or fallback_existed):
        return False
    manager.reset_first_boot()
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="first_boot_marker_cleared",
            username="system",
            severity="high",
            details={
                "primary_path": str(primary),
                "fallback_path": str(fallback),
                "primary_existed": primary_existed,
                "fallback_existed": fallback_existed,
                "trigger": "reconcile_admin_flag",
            },
        )
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    return True
