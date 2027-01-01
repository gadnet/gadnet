import asyncio
from datetime import UTC, datetime

from ...core.config import get_config
from ...updates import applier, state
from ...updates.manifest import MAX_BUNDLE_BYTES
from ...updates.planner import is_newer
from ...version import BACKEND_VERSION
from .dispatcher import ExecutionResult
from .operations_status import (
    _reply,
    _timestamp,
    _version,
    staged_update_bundle_present,
)
from .status_sources import optional_read

_ACTION = "get_update_bundle_status"
_LABELS = {
    "staged": (
        "Paczka GADNET {version}, jej podpis i zapis weryfikacji są na routerze.",
        "The GADNET {version} bundle, its signature and verification record are on the router.",
    ),
    "not_staged": (
        "Router nie ma kompletu plików pobranej paczki GADNET {version}.",
        "The router does not have a complete staged bundle for GADNET {version}.",
    ),
    "space_blocked": (
        "Ostatni zapis sprawdzania wskazuje, że router nie pobrał paczki GADNET {version} z powodu braku miejsca.",
        "The latest recorded check reports that GADNET {version} could not be downloaded because of insufficient space.",
    ),
    "offline": (
        "Wersja GADNET {version} z zapisanego wyniku wymaga aktualizacji z karty SD.",
        "GADNET {version} from the saved check requires an SD-card update.",
    ),
    "no_offer": (
        "Ostatnie zapisane sprawdzenie nie wykazało nowszej paczki GADNET.",
        "The latest recorded check found no newer GADNET bundle.",
    ),
    "unavailable": (
        "Brak danych do potwierdzenia stanu pobrania paczki GADNET.",
        "The GADNET bundle download status could not be verified.",
    ),
}


def _read_staging(staging: str) -> tuple[str, str | None, str | None]:
    current = state.load(staging, require_valid=True)
    error = current.last_check_error
    if error is not None and not isinstance(error, str):
        return "unavailable", None, None
    successful = _timestamp(current.last_success_at)
    checked = _timestamp(current.last_check_at)
    now = datetime.now(UTC)
    if checked and datetime.fromisoformat(checked) > now:
        return "unavailable", None, None
    blocked = _version(current.space_blocked_version)
    if (
        blocked
        and is_newer(blocked, BACKEND_VERSION)
        and error
        and checked
        and (
            successful is None
            or datetime.fromisoformat(checked) >= datetime.fromisoformat(successful)
        )
    ):
        return "space_blocked", blocked, checked
    if successful is None or datetime.fromisoformat(successful) > now:
        return "unavailable", None, None
    version = _version(current.available_version)
    if version is None or not is_newer(version, BACKEND_VERSION):
        if (
            not error
            and successful == checked
            and (version is not None or current.available_version is None)
        ):
            return "no_offer", None, successful
        return "unavailable", None, successful
    if current.requires_offline_update:
        return "offline", version, successful
    size = current.available_bundle_bytes
    if type(size) is not int or not 0 < size <= MAX_BUNDLE_BYTES:
        return "unavailable", version, successful
    present = staged_update_bundle_present(applier.bundle_path(staging, version), size)
    if state.load(staging, require_valid=True) != current:
        return "unavailable", None, None
    return ("staged" if present else "not_staged"), version, successful


async def update_bundle_snapshot(language: str) -> ExecutionResult:
    observation = await optional_read(
        asyncio.to_thread(_read_staging, get_config().updates.STAGING_DIR),
        timeout=0.8,
    )
    status, version, checked = observation or ("unavailable", None, None)
    return _reply(
        _ACTION,
        _LABELS[status][language == "en"].format(version=version),
        success=status != "unavailable",
        download_status=status,
        version=version,
        recorded_check_at=checked,
    )
