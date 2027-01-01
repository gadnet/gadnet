import asyncio
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ...core.config import _get_system_value, get_config
from ...updates import state
from ...updates.models import UpdatePhase
from ...version import BACKEND_VERSION
from .continuity_status import boot_archive_staging_status
from .dispatcher import ExecutionResult
from .operations_status import _phase, _reply, _timestamp, _version
from .status_sources import optional_read, read_runtime_record

_ACTION = "get_update_outcome"
_TREE_MARKER = Path(__file__).resolve().parents[2] / ".gadnet-tree-id"
_TREE_ID = re.compile(rb"([0-9]{8}T[0-9]{6}Z)-([0-9A-Za-z.-]{1,64})\n?")
_BOOT_ARCHIVE_SPACE_ERROR = re.compile(
    r"not enough free space to save the boot archive: "
    r"needs ([1-9][0-9]{0,15}) KiB, (0|[1-9][0-9]{0,15}) KiB free"
)
_APPLY_SPACE_ERROR = re.compile(
    r"not enough free space for the update: needs ([1-9][0-9]{0,15}) MB "
    r"including a (0|[1-9][0-9]{0,15}) MB reserve, (0|[1-9][0-9]{0,15}) MB free"
)
_LABELS = {
    "apply_space_blocked": (
        "Instalator odnotował brak miejsca na przygotowanie plików aktualizacji.",
        "The installer recorded insufficient space to stage the update files.",
    ),
    "boot_archive_save_busy": (
        "Instalator odłożył aktualizację, ponieważ trwał zapis podpisanego archiwum rozruchowego.",
        "The installer deferred the update because a signed boot archive save was in progress.",
    ),
    "boot_archive_space_blocked": (
        "Instalator odnotował brak miejsca na zapis podpisanego archiwum rozruchowego.",
        "The installer recorded insufficient space to save the signed boot archive.",
    ),
    "in_progress": (
        "Instalacja GADNET lub jej cofanie nadal trwa.",
        "The GADNET installation or rollback is still in progress.",
    ),
    "rolled_back": (
        "Router cofnął zapisaną próbę instalacji GADNET.",
        "The router rolled back the recorded GADNET installation attempt.",
    ),
    "recovery_required": (
        "Zapis instalatora wskazuje błąd wymagający ręcznego odzyskiwania routera.",
        "The installation record reports a failure requiring manual recovery.",
    ),
    "error_recorded": (
        "Instalator zapisał błąd aktualizacji lub jej cofania. Szczegóły są w sekcji Ustawienia → Aktualizacje systemu.",
        "The installer recorded an update or rollback error. See Settings → System Updates for details.",
    ),
    "installed": (
        "Potwierdzona instalacja GADNET {version}. Router działa w tej wersji.",
        "GADNET {version} was installed successfully and is running.",
    ),
    "no_attempt": (
        "Router nie ma zapisanej próby instalacji aktualizacji GADNET.",
        "The router has no recorded GADNET application installation attempt.",
    ),
    "unverified": (
        "Nie udało się potwierdzić wyniku zapisanej próby instalacji GADNET.",
        "The recorded GADNET installation attempt could not be verified.",
    ),
    "unavailable": (
        "Brak odczytu stanu instalatora GADNET.",
        "The GADNET installation state is unavailable.",
    ),
}


@dataclass(frozen=True)
class _Outcome:
    name: str
    version: str | None = None
    started: str | None = None
    boot_archive_space: tuple[int, int] | None = None
    apply_space: tuple[int, int, int] | None = None


def _installed_version(current: state.UpdateState, started: str) -> str | None:
    if not isinstance(current.applied_tree_id, str):
        return None
    try:
        tree = read_runtime_record(_TREE_MARKER, _TREE_ID)
    except OSError:
        return None
    if tree is None or tree[0].rstrip(b"\n").decode("ascii") != current.applied_tree_id:
        return None
    version = _version(tree[2].decode("ascii"))
    previous = _version(current.previous_version)
    if version != BACKEND_VERSION or previous is None or previous == version:
        return None
    try:
        tree_time = datetime.strptime(
            tree[1].decode("ascii"), "%Y%m%dT%H%M%SZ"
        ).replace(tzinfo=UTC)
    except ValueError:
        return None
    gap = (datetime.fromisoformat(started) - tree_time).total_seconds()
    return version if 0 <= gap <= 5 else None


def _observe(staging_dir: str) -> _Outcome:
    current = state.load(staging_dir, require_valid=True)
    phase = _phase(current.phase)
    if phase is None:
        return _Outcome("unavailable")
    if phase.is_in_flight:
        return _Outcome("in_progress")
    if phase == UpdatePhase.ROLLED_BACK:
        return _Outcome("rolled_back")
    if phase == UpdatePhase.FAILED_UNRECOVERABLE:
        return _Outcome("recovery_required")
    error = current.last_error
    if error is not None and not isinstance(error, str):
        return _Outcome("unavailable")
    if isinstance(error, str) and error.strip():
        if phase == UpdatePhase.PENDING_APPROVAL:
            if error == "a signed boot archive save is already in progress":
                return _Outcome("boot_archive_save_busy")
            if space := _BOOT_ARCHIVE_SPACE_ERROR.fullmatch(error):
                required, available = int(space[1]), int(space[2])
                if available < required:
                    return _Outcome(
                        "boot_archive_space_blocked",
                        boot_archive_space=(required, available),
                    )
            if space := _APPLY_SPACE_ERROR.fullmatch(error):
                required, reserve, available = map(int, space.groups())
                if reserve <= required and available < required:
                    return _Outcome(
                        "apply_space_blocked",
                        apply_space=(required, reserve, available),
                    )
        return _Outcome("error_recorded")
    if current.last_apply_at in (None, ""):
        return _Outcome(
            "unverified" if phase == UpdatePhase.COMMITTED else "no_attempt"
        )
    started = _timestamp(current.last_apply_at)
    if started and (version := _installed_version(current, started)):
        if state.load(staging_dir, require_valid=True) == current:
            return _Outcome("installed", version, started)
    return _Outcome("unverified", started=started)


def _apply_staging_free_bytes() -> int:
    directory = str(
        _get_system_value("UPDATE_ROOT_STAGING_DIR", "/var/lib/gadnet-update")
    )
    return shutil.disk_usage(directory).free


async def update_outcome_snapshot(language: str) -> ExecutionResult:
    observed = await optional_read(
        asyncio.to_thread(_observe, get_config().updates.STAGING_DIR)
    ) or _Outcome("unavailable")
    en = language == "en"
    message = _LABELS[observed.name][en].format(version=observed.version)
    details: dict[str, object] = {
        "outcome": observed.name,
        "installed_version": observed.version,
        "apply_started_at": observed.started,
    }
    if observed.apply_space is not None:
        required, reserve, available = observed.apply_space
        details["recorded_apply_space"] = {
            "rounded_required_mib": required,
            "reserve_mib": reserve,
            "rounded_available_mib": available,
        }
        message += (
            f" The recorded check reported {available} MiB free and required {required} MiB with a {reserve} MiB reserve included."
            if en
            else f" Przy tej kontroli było {available} MiB wolnego, a wymaganie wynosiło {required} MiB, w tym {reserve} MiB rezerwy."
        )
        free = await optional_read(
            asyncio.to_thread(_apply_staging_free_bytes), timeout=0.8
        )
        details["current_apply_staging_free_bytes"] = free
        if free is None:
            message += (
                " The current staging space is unavailable."
                if en
                else " Brak bieżącego odczytu miejsca na przygotowanie plików."
            )
        else:
            free_mib = free / 1024**2
            shortfall = max(0, required * 1024**2 - free)
            details["previous_apply_threshold_shortfall_upper_bytes"] = shortfall
            message += (
                f" The staging filesystem now has {free_mib:.1f} MiB free."
                if en
                else f" Na partycji do przygotowania plików jest teraz {free_mib:.1f} MiB wolnego."
            )
            if shortfall:
                upper_mib = (shortfall + 1024**2 - 1) // 1024**2
                message += (
                    f" Up to {upper_mib} MiB more is needed to reach the previous rounded requirement."
                    if en
                    else f" Do poprzedniego, zaokrąglonego progu potrzeba jeszcze do {upper_mib} MiB."
                )
            message += (
                " The next install will run its own space checks."
                if en
                else " Instalator ponowi kontrole miejsca przy następnej próbie."
            )
    if observed.boot_archive_space is not None:
        required, available = observed.boot_archive_space
        shortfall = required - available
        details["recorded_boot_archive_space"] = {
            "required_kib": required,
            "available_kib": available,
            "shortfall_kib": shortfall,
        }
        missing = (
            f"{shortfall / 1024:.1f} MiB" if shortfall >= 1024 else f"{shortfall} KiB"
        )
        message += (
            f" At that check, another {missing} was needed."
            if en
            else f" Przy tej kontroli brakowało {missing}."
        )
    if (
        observed.boot_archive_space is not None
        or observed.name == "boot_archive_save_busy"
    ):
        current = await boot_archive_staging_status(language)
        message += "\n" + current.message
        details["current_boot_archive_space"] = (
            current.details if current.success else None
        )
    return _reply(
        _ACTION,
        message,
        success=observed.name not in {"unverified", "unavailable"},
        **details,
    )
