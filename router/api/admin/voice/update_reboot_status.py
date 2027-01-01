import asyncio

from ...core.config import get_config
from ...updates import post_update_reboot, state
from ...updates.models import UpdatePhase
from .dispatcher import ExecutionResult
from .operations_status import _phase, _reply, _timestamp
from .status_sources import optional_read

_ACTION = "get_update_reboot_status"
_APP_TEXT = {
    "none": (
        "Brak zapisanego żądania restartu po aktualizacji GADNET.",
        "No GADNET update reboot request is recorded.",
    ),
    "awaiting_commit": (
        "Zapisano żądanie restartu po aktualizacji GADNET. Router czeka na zakończenie instalacji.",
        "A GADNET update reboot is requested. The router is waiting for installation to finish.",
    ),
    "discarded": (
        "Aktualizacja GADNET zakończyła się błędem lub została cofnięta. Żądanie restartu z tej instalacji jest nieaktualne.",
        "The GADNET update failed or was rolled back. Its reboot request is obsolete.",
    ),
    "manual": (
        "Ukończenie aktualizacji GADNET wymaga restartu routera. Automatyczny restart jest wyłączony.",
        "A reboot is required to finish the GADNET update. Automatic reboot is disabled.",
    ),
    "pending": (
        "Ukończenie aktualizacji GADNET wymaga restartu routera.",
        "A reboot is required to finish the GADNET update.",
    ),
    "unavailable": (
        "Stan restartu po aktualizacji GADNET jest niedostępny.",
        "The GADNET update reboot status is unavailable.",
    ),
}
_PACKAGE_TEXT = {
    True: (
        "Pakiety Alpine nadal wymagają restartu według zapisu aktualizacji.",
        "The Alpine package update record still indicates a reboot is required.",
    ),
    False: (
        "Brak oczekującego restartu po aktualizacji pakietów Alpine.",
        "No Alpine package update reboot is pending.",
    ),
    None: (
        "Stan restartu po aktualizacji pakietów Alpine jest niedostępny.",
        "The Alpine package update reboot status is unavailable.",
    ),
}


def _read_application_request() -> tuple[dict[str, str] | None, dict[str, str] | None]:
    request = post_update_reboot.read_request(
        post_update_reboot._flag_path(), require_valid=True
    )
    return request, post_update_reboot.pending_reboot()


def _application_status(
    observation: tuple[dict[str, str] | None, dict[str, str] | None] | None,
    current: state.UpdateState | None,
    auto_reboot: bool,
) -> tuple[str, str | None]:
    if observation is None:
        return "unavailable", None
    request, announcement = observation
    if request is None:
        return "none", None
    phase = _phase(current.phase) if current else None
    if phase is None:
        return "unavailable", None
    if phase in (UpdatePhase.ROLLED_BACK, UpdatePhase.FAILED_UNRECOVERABLE):
        return "discarded", None
    if phase is not UpdatePhase.IDLE:
        return "awaiting_commit", None
    if not auto_reboot:
        return "manual", None
    stamp = f"{current.target_version or ''}|{request['reason']}" if current else None
    announced_at = (
        _timestamp(announcement.get("reboot_at"))
        if announcement and announcement.get("stamp") == stamp
        else None
    )
    return "pending", announced_at


async def update_reboot_snapshot(language: str) -> ExecutionResult:
    from ..routes.updates import _package_reboot_pending

    cfg = get_config().updates
    observation, current = await asyncio.gather(
        optional_read(asyncio.to_thread(_read_application_request), timeout=1.5),
        optional_read(
            asyncio.to_thread(state.load, cfg.STAGING_DIR, require_valid=True),
            timeout=1.5,
        ),
    )
    app, announced = _application_status(observation, current, cfg.AUTO_REBOOT)
    packages = (
        await optional_read(
            asyncio.to_thread(_package_reboot_pending, current), timeout=0.5
        )
        if current is not None
        else None
    )
    en = language == "en"
    lines = [_APP_TEXT[app][en], _PACKAGE_TEXT[packages][en]]
    if announced:
        lines.append(
            f"Announced reboot time — {announced}."
            if en
            else f"Ogłoszony termin restartu — {announced}."
        )
    return _reply(
        _ACTION,
        " ".join(lines),
        success=app != "unavailable" or packages is not None,
        application_reboot_status=app,
        announced_reboot_at=announced,
        package_reboot_pending=packages,
    )
