import asyncio

from ...core.config import get_config
from ...updates import applier, state
from ...updates.models import UpdatePhase
from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

_ACTION = "get_update_rollback_status"
_LABELS = {
    "available": (
        "Router wykrył lokalną kopię do powrotu do GADNET {version}. Cofnięcie uruchamia się w sekcji Ustawienia → Aktualizacje systemu.",
        "The router found a local rollback copy for GADNET {version}. You can start the rollback in Settings → System Updates.",
    ),
    "no_copy": (
        "Router nie wykrył lokalnej kopii do cofnięcia aktualizacji GADNET.",
        "The router found no local rollback copy for this GADNET update.",
    ),
    "in_flight": (
        "Trwa aktualizacja lub cofanie. Możliwość powrotu sprawdzisz po zakończeniu operacji.",
        "An update or rollback is in progress. Check rollback availability after it finishes.",
    ),
    "scheduled": (
        "Aktualizacja jest zaplanowana. Cofnięcie będzie możliwe do sprawdzenia po jej anulowaniu lub zakończeniu.",
        "An update is scheduled. Check rollback availability after cancelling it or letting it finish.",
    ),
    "recovery_required": (
        "Ostatnia aktualizacja zakończyła się błędem wymagającym ręcznego odzyskiwania routera.",
        "The last update failed and requires manual recovery.",
    ),
    "unavailable": (
        "Nie udało się potwierdzić dostępności kopii do cofnięcia aktualizacji GADNET.",
        "Local GADNET rollback availability could not be verified.",
    ),
}


def _observe_rollback(staging_dir: str) -> tuple[str, str | None]:
    before = state.load(staging_dir, require_valid=True)
    if blocker := applier.rollback_phase_blocker(UpdatePhase(before.phase)):
        return blocker, None
    snapshot = applier.rollback_status(require_valid=True)
    with applier.guard_idle_applier():
        after = state.load(staging_dir, require_valid=True)
    if blocker := applier.rollback_phase_blocker(UpdatePhase(after.phase)):
        return blocker, None
    if (before.applied_tree_id, before.last_apply_at) != (
        after.applied_tree_id,
        after.last_apply_at,
    ):
        return "unavailable", None
    if snapshot["available"]:
        return "available", snapshot["version"]
    return "no_copy", None


async def update_rollback_snapshot(language: str) -> ExecutionResult:
    cfg = get_config().updates
    observed = await optional_read(
        asyncio.to_thread(_observe_rollback, cfg.STAGING_DIR), timeout=5.5
    )
    status, version = observed if observed is not None else ("unavailable", None)
    return _reply(
        _ACTION,
        _LABELS[status][language == "en"].format(version=version),
        success=status != "unavailable",
        rollback_status=status,
        rollback_version=version,
    )
