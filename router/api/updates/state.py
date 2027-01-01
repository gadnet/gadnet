from __future__ import annotations

import json
import logging
import os
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .models import CveReport, UpdatePhase

logger = logging.getLogger(__name__)

STATE_FILENAME = "state.json"
CVE_REPORT_FILENAME = "cve-report.json"


def load_cve_report(staging_dir: str | Path) -> CveReport | None:
    path = Path(staging_dir) / CVE_REPORT_FILENAME
    try:
        return CveReport.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        logger.warning("Stored CVE report at %s is unreadable", path)
        return None


@dataclass
class UpdateState:

    phase: str = UpdatePhase.IDLE.value
    updated_at: str = ""

    available_version: str | None = None
    available_bundle_bytes: int | None = None
    available_system_bytes: int | None = None
    available_kind: str | None = None
    available_summary: str | None = None
    reboot_required: bool = False
    requires_offline_update: bool = False

    target_version: str | None = None
    applied_tree_id: str | None = None
    previous_version: str | None = None

    last_check_at: str | None = None
    last_check_error: str | None = None
    space_blocked_version: str | None = None
    space_blocked_bundle_bytes: int | None = None
    last_success_at: str | None = None
    last_apply_at: str | None = None
    last_error: str | None = None
    requested_by: str | None = None
    scheduled_apply_at: str | None = None
    scheduled_target: str | None = None
    correlation_id: str | None = None

    highest_version_seen: str | None = None
    manifest_generated_seen: str | None = None
    cve_report_generated_seen: str | None = None
    cve_report_fetched_at: str | None = None
    cve_report_error: str | None = None
    cve_report_error_at: str | None = None
    cve_report_error_kind: str | None = None

    no_rollback: list[str] = field(default_factory=list)

    apk_last_run_at: str | None = None
    apk_last_result: str | None = None
    apk_last_error: str | None = None
    apk_changed: str | None = None
    apk_available: str | None = None
    apk_held_back: str | None = None
    apk_reboot_required: bool = False
    apk_stale_processes: str | None = None

    @property
    def phase_enum(self) -> UpdatePhase:
        try:
            return UpdatePhase(self.phase)
        except ValueError:
            logger.warning(
                "Unknown update phase %r on disk; treating as idle", self.phase
            )
            return UpdatePhase.IDLE

    def to_dict(self) -> dict:
        return asdict(self)


def state_path(staging_dir: str | Path) -> Path:
    return Path(staging_dir) / STATE_FILENAME


def load(staging_dir: str | Path, *, require_valid: bool = False) -> UpdateState:
    path = state_path(staging_dir)
    if not require_valid and not path.exists():
        return UpdateState()

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        if require_valid:
            raise
        logger.exception("Update state at %s is unreadable; treating as idle", path)
        return UpdateState()

    if not isinstance(raw, dict):
        if require_valid:
            raise ValueError("Update state must be a JSON object")
        logger.error("Update state at %s is not a JSON object", path)
        return UpdateState()

    if require_valid and "phase" not in raw:
        raise ValueError("Update state has no phase")

    known = set(UpdateState().to_dict())
    filtered = {k: v for k, v in raw.items() if k in known}

    for flag in ("reboot_required", "requires_offline_update", "apk_reboot_required"):
        value = filtered.get(flag)
        if isinstance(value, str):
            filtered[flag] = value.strip().lower() in ("true", "1", "yes", "on")

    if not isinstance(filtered.get("no_rollback", []), list):
        filtered["no_rollback"] = []

    try:
        return UpdateState(**filtered)
    except TypeError:
        if require_valid:
            raise
        logger.exception("Update state at %s has an incompatible shape", path)
        return UpdateState()


def save(staging_dir: str | Path, state: UpdateState) -> bool:
    directory = Path(staging_dir)
    state.updated_at = datetime.now(UTC).isoformat()

    try:
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(directory), prefix=".state-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                if os.name == "posix":
                    os.fchmod(handle.fileno(), 0o640)
                json.dump(state.to_dict(), handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, state_path(directory))
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

        try:
            dir_fd = os.open(str(directory), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except OSError:
        logger.exception("Could not persist update state to %s", directory)
        return False

    return True


def set_phase(
    staging_dir: str | Path,
    phase: UpdatePhase,
    **updates: object,
) -> UpdateState:
    state = load(staging_dir)
    state.phase = phase.value
    for key, value in updates.items():
        if hasattr(state, key):
            setattr(state, key, value)
        else:
            logger.warning("Ignoring unknown update-state field %r", key)
    save(staging_dir, state)
    return state
