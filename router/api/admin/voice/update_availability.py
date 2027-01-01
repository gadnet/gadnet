import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from ...core.config import UpdateConfig, get_config
from ...updates import enrollment, keyset, state
from ...updates.manifest import UpdateClient, UpdateVerificationError
from ...updates.planner import UpdatePlan, is_newer, plan
from ...updates.sbom_local import local_requirements_digest
from ...version import BACKEND_VERSION
from .dispatcher import ExecutionResult
from .operations_status import _reply, _timestamp, _version
from .status_sources import optional_read

_ACTION = "get_update_availability"
_ONLINE_ACTION = "get_live_update_offer"
_online_offer_lock = asyncio.Lock()


def _observed_at(value: object, now: datetime) -> datetime | None:
    stamp = _timestamp(value)
    if stamp is None:
        return None
    observed = datetime.fromisoformat(stamp)
    return observed if observed <= now else None


def _recorded_offer(
    current: state.UpdateState, successful: datetime | None
) -> tuple[str | None, bool]:
    if successful is None:
        return None, False
    if current.available_version in (None, ""):
        return None, True
    offer = _version(current.available_version)
    if offer is None:
        return None, False
    return (offer if is_newer(offer, BACKEND_VERSION) else None), True


async def update_availability_snapshot(language: str) -> ExecutionResult:
    cfg = get_config().updates
    current = await optional_read(
        asyncio.to_thread(state.load, cfg.STAGING_DIR, require_valid=True)
    )
    en = language == "en"
    now = datetime.now(UTC)
    attempted = _observed_at(current.last_check_at, now) if current else None
    successful = _observed_at(current.last_success_at, now) if current else None
    failed = bool(
        current
        and current.last_check_error
        and attempted is not None
        and (successful is None or attempted >= successful)
    )
    offer, trusted = _recorded_offer(current, successful) if current else (None, False)
    blocked = _version(current.space_blocked_version) if current and failed else None
    if blocked and not is_newer(blocked, BACKEND_VERSION):
        blocked = None

    age = now - successful if successful is not None else None
    recent = bool(
        trusted
        and age is not None
        and age <= timedelta(hours=max(cfg.CHECK_INTERVAL_HOURS, 0))
        and cfg.ENABLED
        and not failed
        and attempted == successful
    )
    lines = []
    if not cfg.ENABLED:
        lines.append(
            "System updates are disabled in settings."
            if en
            else "Aktualizacje systemu są wyłączone w ustawieniach."
        )
    if blocked and attempted is not None:
        stamp = attempted.isoformat()
        lines.append(
            f"The last check ({stamp}) found version {blocked} but could not download it due to insufficient space."
            if en
            else f"Ostatnia kontrola ({stamp}) znalazła wersję {blocked}, lecz zabrakło miejsca na jej pobranie."
        )
    elif failed:
        lines.append(
            "The last attempt to check for updates failed."
            if en
            else "Ostatnia próba sprawdzenia aktualizacji nie powiodła się."
        )
    if trusted and successful is not None:
        stamp = successful.isoformat()
        if offer:
            lines.append(
                f"The last successful check ({stamp}) found GADNET {offer}."
                if en
                else f"Ostatnia udana kontrola ({stamp}) znalazła GADNET {offer}."
            )
            if current is not None and current.requires_offline_update is True:
                lines.append(
                    "This offer requires an offline update."
                    if en
                    else "Ta oferta wymaga aktualizacji offline."
                )
        else:
            lines.append(
                f"The last successful check ({stamp}) showed no compatible update newer than GADNET {BACKEND_VERSION}."
                if en
                else f"Ostatnia udana kontrola ({stamp}) nie wykazała zgodnej aktualizacji nowszej niż GADNET {BACKEND_VERSION}."
            )
    elif not blocked:
        lines.append(
            "There is no usable record of update availability."
            if en
            else "Brak wiarygodnego zapisu o dostępności aktualizacji."
        )
    if not recent:
        lines.append(
            "For a fresh check, open Settings → System Updates."
            if en
            else "Nową kontrolę możesz uruchomić w sekcji Ustawienia → Aktualizacje systemu."
        )
    return _reply(
        _ACTION,
        " ".join(lines),
        success=trusted or blocked is not None,
        installed_version=BACKEND_VERSION,
        updates_enabled=cfg.ENABLED,
        freshness=("recent" if recent else "historical") if trusted else "unavailable",
        last_check_at=attempted.isoformat() if attempted is not None else None,
        last_success_at=successful.isoformat() if successful is not None else None,
        age_seconds=int(age.total_seconds()) if age is not None else None,
        last_check_failed=failed,
        available_version=offer,
        space_blocked_version=blocked,
    )


def _update_check_evidence(staging_dir: str) -> state.UpdateState:
    try:
        return state.load(staging_dir, require_valid=True)
    except FileNotFoundError:
        return state.UpdateState()


async def _inspect_online_offer(
    cfg: UpdateConfig,
) -> tuple[UpdatePlan, datetime] | None:
    from ...updates.checker import manifest_refusal_reason

    current = await asyncio.to_thread(_update_check_evidence, cfg.STAGING_DIR)
    if current.phase_enum.is_in_flight:
        return None
    anchor = Path(cfg.PUBKEY_PATH)
    now = datetime.now(UTC)
    when = await asyncio.to_thread(keyset.trustworthy_now, now, anchor)
    if when is None:
        raise UpdateVerificationError("The router clock is not ready")
    store = await asyncio.to_thread(
        keyset.load_store, Path(cfg.KEYSET_DIR), anchor, now=when
    )
    async with UpdateClient(
        manifest_url=cfg.MANIFEST_URL,
        pubkey_path=anchor,
        allow_private_mirror=cfg.ALLOW_PRIVATE_MIRROR,
        device_cert_path=cfg.DEVICE_CERT_PATH,
        device_key_path=cfg.DEVICE_KEY_PATH,
        trust_store=store,
        verify_when=when,
        max_keys=cfg.KEYSET_MAX_KEYS,
        keyset_filename=cfg.KEYSET_FILENAME,
    ) as client:
        manifest = await client.fetch_manifest()
    latest = await asyncio.to_thread(_update_check_evidence, cfg.STAGING_DIR)
    if (
        latest.phase_enum.is_in_flight
        or latest.last_apply_at != current.last_apply_at
        or latest.applied_tree_id != current.applied_tree_id
    ):
        return None
    checked_at = datetime.now(UTC)
    if store != await asyncio.to_thread(
        keyset.load_store, Path(cfg.KEYSET_DIR), anchor, now=checked_at
    ):
        raise UpdateVerificationError(
            "The trusted release keys changed during the read"
        )
    reason = manifest_refusal_reason(
        manifest, latest, max_age_days=cfg.MANIFEST_MAX_AGE_DAYS, now=checked_at
    )
    if reason:
        raise UpdateVerificationError(reason)
    decision = plan(
        manifest,
        installed_version=BACKEND_VERSION,
        channel=cfg.CHANNEL,
        auto_security=False,
        auto_feature=False,
        local_requirements_sha256=await asyncio.to_thread(local_requirements_digest),
    )
    return decision, checked_at


async def live_update_offer_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    cfg = get_config().updates
    if not cfg.ENABLED:
        message = (
            "System updates are disabled in settings."
            if en
            else "Aktualizacje systemu są wyłączone w ustawieniach."
        )
        return _reply(_ONLINE_ACTION, message, success=False, status="disabled")
    if _online_offer_lock.locked():
        message = (
            "An update catalogue read is already in progress."
            if en
            else "Sprawdzanie katalogu aktualizacji już trwa."
        )
        return _reply(_ONLINE_ACTION, message, success=False, status="busy")
    async with _online_offer_lock:
        observed = await optional_read(_inspect_online_offer(cfg), timeout=5.0)
    if observed is None:
        message = (
            "The live update offer could not be confirmed. See Settings → System Updates."
            if en
            else "Nie udało się potwierdzić bieżącej oferty. Zobacz Ustawienia → Aktualizacje systemu."
        )
        return _reply(_ONLINE_ACTION, message, success=False, status="unavailable")
    decision, checked_at = observed
    offer = decision.release.version if decision.release is not None else None
    if offer:
        message = (
            f"The verified update catalogue offers GADNET {offer}."
            if en
            else f"Zweryfikowany katalog aktualizacji oferuje GADNET {offer}."
        )
        if decision.requires_offline:
            message += (
                " This release requires an offline update."
                if en
                else " Ta wersja wymaga aktualizacji offline."
            )
    else:
        message = (
            f"The verified catalogue has no compatible update newer than GADNET {BACKEND_VERSION}."
            if en
            else f"Zweryfikowany katalog nie zawiera zgodnej aktualizacji nowszej niż GADNET {BACKEND_VERSION}."
        )
    return _reply(
        _ONLINE_ACTION,
        message,
        status="verified",
        installed_version=BACKEND_VERSION,
        available_version=offer,
        requires_offline=decision.requires_offline,
        checked_at=checked_at.isoformat(),
    )


_REGISTRATION_LABELS = {
    "approved": (
        "Serwer zatwierdził rejestrację w ostatnim zapisanym wyniku.",
        "The server approved registration in the last saved result.",
    ),
    "pending": (
        "Rejestracja oczekuje według ostatniego zapisu.",
        "Registration is pending in the last saved record.",
    ),
    "rejected": (
        "Serwer odrzucił rejestrację w ostatnim zapisanym wyniku.",
        "The server rejected registration in the last saved result.",
    ),
    "error": (
        "Ostatnia zapisana próba rejestracji zakończyła się błędem.",
        "The last recorded registration attempt failed.",
    ),
    "disconnected": (
        "Brak zapisu rejestracji na obecnie skonfigurowanym serwerze.",
        "There is no registration record for the configured server.",
    ),
    "invalid_configuration": (
        "Konfiguracja serwera rejestracji jest nieprawidłowa.",
        "The registration server configuration is invalid.",
    ),
    "unavailable": (
        "Brak wiarygodnego odczytu stanu rejestracji.",
        "The registration state could not be read reliably.",
    ),
}


def _registration_evidence() -> tuple[str, datetime | None]:
    try:
        result, modified = enrollment.read_status_evidence()
    except ValueError:
        return "invalid_configuration", None
    status = result.get("status", "unavailable")
    if status not in _REGISTRATION_LABELS:
        return "unavailable", None
    return status, modified


async def update_server_registration_snapshot(language: str) -> ExecutionResult:
    cfg = get_config().updates
    enabled = cfg.ENABLED and cfg.ENROLLMENT_ENABLED
    status, modified = await optional_read(
        asyncio.to_thread(_registration_evidence)
    ) or (
        "unavailable",
        None,
    )
    en = language == "en"
    lines = [_REGISTRATION_LABELS[status][en]]
    if not enabled:
        lines.insert(
            0,
            (
                "Rejestracja jest wyłączona w bieżących ustawieniach."
                if not en
                else "Registration is disabled in the current settings."
            ),
        )
    now = datetime.now(UTC)
    saved_at = modified.isoformat() if modified and modified <= now else None
    if saved_at is not None:
        lines.append(
            f"Plik wyniku zapisano {saved_at}."
            if not en
            else f"The result file was written at {saved_at}."
        )
    return _reply(
        "get_update_server_registration",
        " ".join(lines),
        success=status != "unavailable",
        registration_enabled=enabled,
        recorded_status=status,
        record_written_at=saved_at,
    )
