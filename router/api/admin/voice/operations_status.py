import asyncio
import re
import stat
import time
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from starlette.requests import Request

from ...browser.notifications import DEVICE as NATIVE_NOTIFICATION_DEVICE
from ...browser.notifications import active_users, devices, is_admin
from ...browser.notifications import enabled as native_notifications_enabled
from ...core.config import get_config
from ...core.database import get_db
from ...detection.models import (
    PUSH_PROTECTION_RULE_PREFIX,
    PushProtectionRule,
    RuleAction,
)
from ...infrastructure.notifications.alert_catalog import (
    ALERTS,
    ALERTS_BY_ID,
    configured_alert_level,
    configured_alert_levels,
)
from ...infrastructure.notifications.dispatch import (
    SUBSCRIPTION_PREFIX,
    active_admin_records,
    admin_subscriptions,
    collect_subscription_keys,
    delivery_key,
    threat_detection_configured,
)
from ...updates import installed_assessment, state
from ...updates.commit_status import CommitObservation
from ...updates.models import UpdatePhase, validate_version
from ...version import BACKEND_VERSION
from .alert_intent import FAILED_SSH_SIGN_IN
from .assistant_models import SOFTWARE_PACKAGE_NAME
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_runtime_record

_AUDIT_SAMPLE_SIZE = 50
_AUDIT_WINDOW_HOURS = 24
_DELIVERY_WINDOW_HOURS = 1
_DELIVERY_READ_BATCH_SIZE = 100
_DELIVERY_SCAN_COUNT = 1024
_WEB_PUSH_OUTCOMES = ("displayed", "accepted", "failed", "expired")
_STAGED_BUNDLE_DIGEST = re.compile(rb"[0-9a-fA-F]{64}\n?")
_WAN_CHANGE_LABELS = {
    "idle": (
        "Brak zapisanej zmiany portu lub konfiguracji WAN.",
        "There is no recorded WAN port or configuration change.",
    ),
    "applying": (
        "Router stosuje zmianę WAN.",
        "The router is applying the WAN change.",
    ),
    "finalizing": (
        "Zapisano potwierdzenie zmiany WAN. Router czeka na wynik końcowy.",
        "WAN confirmation is recorded. The router is waiting for the final outcome.",
    ),
    "expired": (
        "Czas na potwierdzenie WAN upłynął. Wynik zmiany jest jeszcze niedostępny.",
        "The WAN confirmation deadline has passed. The outcome is still unavailable.",
    ),
    "ok": (
        "Ostatnia zapisana zmiana WAN zakończyła się pomyślnie.",
        "The last recorded WAN change completed successfully.",
    ),
    "rolled_back": (
        "Router cofnął ostatnią zapisaną zmianę WAN.",
        "The router rolled back the last recorded WAN change.",
    ),
    "failed": (
        "Ostatnia zmiana WAN zakończyła się błędem.",
        "The last WAN change failed.",
    ),
    "unknown": (
        "Stan zmiany WAN jest niedostępny.",
        "The WAN change state is unavailable.",
    ),
}
_NOTIFICATION_CHANNEL_NAMES = {
    "web_push": ("Web Push (menedżer powiadomień)", "Web Push (notification manager)"),
    "browser": ("GADNET Browser", "GADNET Browser"),
    "email": ("E-mail", "Email"),
    "slack": ("Slack", "Slack"),
    "webhook": ("Webhook", "Webhook"),
    "discord": ("Discord", "Discord"),
    "teams": ("Microsoft Teams", "Microsoft Teams"),
    "elasticsearch": ("Elasticsearch", "Elasticsearch"),
}
_NOTIFICATION_CHANNEL_STATES = {
    "enabled": ("włączony", "enabled"),
    "disabled": ("wyłączony", "disabled"),
    "configured": ("skonfigurowany", "configured"),
    "not_configured": ("brak konfiguracji", "missing configuration"),
    "consent_required": (
        "brak zgody na integracje zewnętrzne",
        "external integration consent required",
    ),
}
_SIGN_IN_READ_LIMIT = 200
_SETTINGS_AUDIT_READ_LIMIT = 4096
_SETTINGS_AUDIT_BATCH_SIZE = 256
_AUDITED_SIGN_IN_METHODS = frozenset(
    {"password", "certificate", "webauthn", "webauthn_member_login"}
)

_PHASE_LABELS = {
    UpdatePhase.IDLE: ("bez trwającej instalacji", "no installation in progress"),
    UpdatePhase.VERIFIED: ("zweryfikowana", "verified"),
    UpdatePhase.PENDING_APPROVAL: ("oczekuje na zatwierdzenie", "awaiting approval"),
    UpdatePhase.SCHEDULED: ("zaplanowana", "scheduled"),
    UpdatePhase.APPLYING_SWAP: ("instalowanie", "installing"),
    UpdatePhase.RESTARTING: ("ponowne uruchamianie", "restarting"),
    UpdatePhase.PROBING: ("sprawdzanie po instalacji", "checking after installation"),
    UpdatePhase.AWAITING_COMMIT: ("oczekuje na utrwalenie", "awaiting commit"),
    UpdatePhase.COMMITTED: ("zainstalowana", "installed"),
    UpdatePhase.ROLLING_BACK: ("przywracanie poprzedniej wersji", "rolling back"),
    UpdatePhase.ROLLED_BACK: ("przywrócono poprzednią wersję", "rolled back"),
    UpdatePhase.FAILED_UNRECOVERABLE: ("wymaga interwencji", "requires intervention"),
}
_PACKAGE_LABELS = {
    "ok": ("aktualizacja zakończona pomyślnie", "package upgrade succeeded"),
    "no_updates": (
        "brak pakietów do zainstalowania w trybie nocnym",
        "no packages eligible for the nightly upgrade",
    ),
    "available": (
        "nowsze pakiety czekają na następną aktualizację GADNET",
        "newer packages are waiting for the next GADNET update",
    ),
    "offline": (
        "nie udało się pobrać indeksu lub pakietów",
        "the index or packages could not be downloaded",
    ),
    "disabled": (
        "aktualizacja pominięta, bo była wyłączona",
        "skipped because package upgrades were disabled",
    ),
    "parse_error": (
        "nie udało się odczytać listy aktualizacji",
        "the upgrade list could not be parsed",
    ),
    "no_rollback_material": (
        "brak kopii potrzebnych do przywrócenia pakietów",
        "rollback packages were unavailable",
    ),
    "rolled_back": (
        "przywrócono poprzednie pakiety po nieudanej kontroli",
        "the packages were rolled back after a failed health check",
    ),
    "rollback_failed": (
        "nie udało się przywrócić poprzednich pakietów",
        "the package rollback failed",
    ),
    "upgrade_failed": (
        "aktualizacja pakietów się nie powiodła",
        "the package upgrade failed",
    ),
}
_PACKAGE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}")
_VULNERABILITY_ID = re.compile(
    r"CVE-[0-9]{4}-[0-9]{4,16}|GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}", re.IGNORECASE
)


def _reply(
    operation: str, message: str, *, success: bool = True, **details: object
) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )


def _timestamp(value: object, *, assume_utc: bool = False) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None and assume_utc:
            stamp = stamp.replace(tzinfo=UTC)
        if stamp.tzinfo is not None:
            return stamp.astimezone(UTC).isoformat()
    except (ValueError, OverflowError):
        pass
    return None


def _phase(value: object) -> UpdatePhase | None:
    try:
        return UpdatePhase(value)
    except ValueError:
        return None


def _version(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return validate_version(value)
    except ValueError:
        return None


def _app_update_status(
    current: state.UpdateState | None, enabled: bool, language: str
) -> ExecutionResult:
    en = language == "en"
    enabled_pl, enabled_en = (
        ("włączone", "enabled") if enabled else ("wyłączone", "disabled")
    )
    lines = [
        (
            f"GADNET {BACKEND_VERSION}. App updates are {enabled_en}."
            if en
            else f"GADNET {BACKEND_VERSION}. Aktualizacje aplikacji są {enabled_pl}."
        )
    ]
    phase = _phase(current.phase) if current else None
    in_flight = phase.is_in_flight if phase is not None else None
    needs_admin_attention = phase.needs_admin_attention if phase is not None else None
    target = (
        _version(current.target_version)
        if current and in_flight and phase != UpdatePhase.ROLLING_BACK
        else None
    )
    checked_at = _timestamp(current.last_check_at) if current else None
    successful_at = _timestamp(current.last_success_at) if current else None
    failed = bool(current.last_check_error) if checked_at and current else None
    available = (
        _version(current.available_version) if successful_at and current else None
    )
    if phase is not None:
        lines.append(
            f"Installation: {_PHASE_LABELS[phase][1]}."
            if en
            else f"Instalacja: {_PHASE_LABELS[phase][0]}."
        )
    else:
        lines.append(
            "Installation status is unavailable."
            if en
            else "Brak danych o stanie instalacji."
        )
    if target:
        lines.append(
            f"Target version for this operation: {target}."
            if en
            else f"Wersja docelowa tej operacji: {target}."
        )
    if needs_admin_attention:
        lines.append(
            "Review the result in Settings → System Updates."
            if en
            else "Sprawdź wynik w sekcji Ustawienia → Aktualizacje systemu."
        )
    if failed:
        lines.append(
            f"Last check failed ({checked_at})."
            if en
            else f"Ostatnie sprawdzenie nie powiodło się ({checked_at})."
        )
    if successful_at and available and available != BACKEND_VERSION:
        lines.append(
            f"Last successful check ({successful_at}) found release {available}."
            if en
            else f"Ostatnie udane sprawdzenie ({successful_at}) wykazało wersję {available}."
        )
    elif (
        successful_at
        and current
        and current.available_version in (None, "", BACKEND_VERSION)
    ):
        lines.append(
            f"Last successful check ({successful_at}) reported no newer release."
            if en
            else f"Ostatnie udane sprawdzenie ({successful_at}) nie wykazało nowszej wersji."
        )
    else:
        lines.append(
            "Update availability is unknown."
            if en
            else "Brak danych o dostępności aktualizacji."
        )
    return _reply(
        "get_update_status",
        " ".join(lines),
        installed_version=BACKEND_VERSION,
        enabled=enabled,
        phase=phase.value if phase is not None else None,
        in_flight=in_flight,
        needs_admin_attention=needs_admin_attention,
        target_version=target,
        last_check_at=checked_at,
        last_check_failed=failed,
        last_success_at=successful_at,
        available_version=available,
    )


async def update_snapshot(language: str) -> ExecutionResult:
    config = get_config().updates
    current = await optional_read(
        asyncio.to_thread(state.load, config.STAGING_DIR, require_valid=True)
    )
    return _app_update_status(current, config.ENABLED, language)


async def vulnerability_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    en = language == "en"
    operation = "get_vulnerability_status"
    if target is not None and not re.fullmatch(SOFTWARE_PACKAGE_NAME, target):
        return _reply(
            operation,
            "Specify one package name." if en else "Podaj nazwę jednego pakietu.",
            success=False,
        )
    config = get_config().updates
    observation = await optional_read(
        asyncio.to_thread(
            installed_assessment.read_installed_assessment,
            config.STAGING_DIR,
            config.SBOM_PATH,
            BACKEND_VERSION,
            retain_history=False,
            component_name=target,
        )
    )
    if observation is None:
        message = (
            "The installed vulnerability assessment is unavailable."
            if en
            else "Odczyt raportu podatności routera jest niedostępny."
        )
        return _reply(operation, message, success=False)

    if target is not None:
        return _package_vulnerability_reply(operation, observation, target, en)
    return _router_vulnerability_reply(operation, observation, en)


def _report_evidence_lines(
    observation: installed_assessment.InstalledAssessment, en: bool
) -> list[str]:
    report = observation.report
    if report is None:
        first = (
            "No verified vulnerability report is available for the running release."
            if en
            else "Brak zweryfikowanego raportu podatności dla działającej wersji."
        )
    elif observation.stale:
        first = (
            f"The saved report is past its freshness limit ({observation.age_days} days old)."
            if en
            else f"Zapisany raport jest przeterminowany (wiek w dniach — {observation.age_days})."
        )
    else:
        first = (
            f"The saved report is {observation.age_days} days old."
            if en
            else f"Wiek zapisanego raportu w dniach — {observation.age_days}."
        )
    lines = [first]
    if observation.update_state.cve_report_error:
        lines.append(
            "The last report fetch failed."
            if en
            else "Ostatnia próba pobrania raportu się nie powiodła."
        )
    return lines


def _package_vulnerability_reply(
    operation: str,
    observation: installed_assessment.InstalledAssessment,
    target: str,
    en: bool,
) -> ExecutionResult:
    result = observation.result
    checked, unchecked = result.matched_purls, len(result.unknown)
    lines = _report_evidence_lines(observation, en)
    if not observation.inventory_available:
        lines.append(
            "The installed inventory is unavailable."
            if en
            else "Inwentarz instalacji jest niedostępny."
        )
    elif not (checked or unchecked):
        lines.append(
            f"The installed inventory has no entry named {target}."
            if en
            else f"W inwentarzu instalacji brak pakietu o nazwie {target}."
        )
    else:
        lines.append(
            f"Package {target}. The report covers {checked} of {checked + unchecked} distinct installed entries."
            if en
            else f"Pakiet {target}. Raport obejmuje {checked} z {checked + unchecked} różnych wpisów w inwentarzu."
        )
    findings = result.total_actionable if checked else None
    ids = list(
        dict.fromkeys(
            entry.vulnerability.cve
            for entry in result.findings
            if _VULNERABILITY_ID.fullmatch(entry.vulnerability.cve)
        )
    )[:5]
    if findings is not None:
        lines.append(
            f"Actionable findings in covered entries — {findings}."
            if en
            else f"W ocenionych wpisach liczba przypadków wymagających działania wynosi {findings}."
        )
        if ids:
            lines.append(", ".join(ids) + ".")
    if observation.observation_incomplete:
        lines.append(
            "Some inventory sources could not be read."
            if en
            else "Część źródeł inwentarza jest niedostępna."
        )
    return _reply(
        operation,
        " ".join(lines),
        success=checked > 0,
        package=target,
        report_generated=(
            observation.report.generated.isoformat()
            if observation.report is not None
            else None
        ),
        report_age_days=observation.age_days,
        report_stale=observation.stale if observation.report is not None else None,
        inventory_available=observation.inventory_available,
        observation_incomplete=observation.observation_incomplete,
        checked_components=checked,
        unchecked_components=unchecked,
        actionable_findings=findings,
        severity_counts=result.counts if checked else None,
        suppressed_findings=len(result.suppressed) if checked else None,
        advisory_ids=ids,
    )


def _router_vulnerability_reply(
    operation: str, observation: installed_assessment.InstalledAssessment, en: bool
) -> ExecutionResult:
    report, result = observation.report, observation.result
    checked = result.matched_purls
    unchecked = len(result.unknown)
    findings = result.total_actionable if checked else None
    critical = result.counts.get("critical", 0)
    high = result.counts.get("high", 0)
    lines = _report_evidence_lines(observation, en)
    if report is None and unchecked:
        lines.append(
            f"Installed components without an assessment in the report — {unchecked}."
            if en
            else f"Zainstalowane komponenty bez oceny w raporcie — {unchecked}."
        )
    elif checked or unchecked:
        lines.append(
            f"The report covers {checked} of {checked + unchecked} distinct installed components."
            if en
            else f"Pokrycie raportu — {checked} z {checked + unchecked} różnych zainstalowanych komponentów."
        )
    if findings is not None:
        lines.append(
            f"Actionable findings in covered components — {findings}, including {critical} critical and {high} high."
            if en
            else f"W sprawdzonych komponentach wykryto {findings} przypadków wymagających działania, w tym krytyczne — {critical}, wysokie — {high}."
        )
    elif report is not None:
        lines.append(
            "There are no confirmed component assessments."
            if en
            else "Brak potwierdzonej oceny choćby jednego zainstalowanego komponentu."
        )
    lines.append(
        "See Known vulnerabilities in System updates."
        if en
        else "Szczegóły są w sekcji Znane podatności w Aktualizacjach systemu."
    )
    return _reply(
        operation,
        " ".join(lines),
        success=report is not None and checked > 0,
        installed_version=BACKEND_VERSION,
        report_generated=report.generated.isoformat() if report is not None else None,
        report_age_days=observation.age_days,
        report_max_age_days=observation.max_age_days,
        report_stale=observation.stale if report is not None else None,
        report_fetch_failed=bool(observation.update_state.cve_report_error),
        checked_components=checked,
        unchecked_components=unchecked,
        actionable_findings=findings,
        severity_counts=result.counts if checked else None,
    )


def staged_update_bundle_present(bundle: Path, size: int) -> bool:
    from ...updates.applier import VERIFIED_SUFFIX
    from ...updates.models import SIG_SUFFIX

    try:
        artifact = bundle.lstat()
        signature = bundle.with_name(bundle.name + SIG_SUFFIX).lstat()
        return (
            stat.S_ISREG(artifact.st_mode)
            and artifact.st_size == size
            and stat.S_ISREG(signature.st_mode)
            and signature.st_size > 0
            and read_runtime_record(
                bundle.with_name(bundle.name + VERIFIED_SUFFIX),
                _STAGED_BUNDLE_DIGEST,
            )
            is not None
        )
    except FileNotFoundError:
        return False


def _update_download_snapshot(
    staging: str, version: str, size: int
) -> tuple[bool, int | None]:
    from ...updates import applier
    from ...updates.disk_space import download_space_balance

    bundle = applier.bundle_path(staging, version)
    if staged_update_bundle_present(bundle, size):
        return True, None
    return False, download_space_balance(bundle.parent)


def _update_download_result_text(en: bool, size: int, balance: int | None) -> str:
    if balance is None:
        message = (
            "The bundle and its verification record are already present."
            if en
            else "Paczka i zapis jej weryfikacji są już na routerze."
        )
    else:
        mib = 1024**2
        headroom = max(0, balance)
        message = (
            f"Download size — {size / mib:.1f} MiB. Space after the reserve — {headroom / mib:.1f} MiB."
            if en
            else f"Rozmiar paczki — {size / mib:.1f} MiB. Miejsce po odjęciu rezerwy — {headroom / mib:.1f} MiB."
        )
        if balance >= size:
            message += " The download fits." if en else " Jest miejsce na pobranie."
        else:
            missing = size - balance
            amount = f"{missing / mib:.2f} MiB" if missing >= mib else f"{missing} B"
            message += (
                f" The download needs {amount} more space."
                if en
                else f" Do pobrania brakuje {amount}."
            )
    return message + (
        " Installation has a separate space check."
        if en
        else " Instalacja ma osobną kontrolę wolnego miejsca."
    )


async def update_download_space_snapshot(language: str) -> ExecutionResult:
    from ...updates.manifest import MAX_BUNDLE_BYTES
    from ...updates.planner import is_newer

    en = language == "en"
    operation = "get_update_download_space"
    settings = get_config().updates
    current = await optional_read(
        asyncio.to_thread(state.load, settings.STAGING_DIR, require_valid=True),
        timeout=0.8,
    )
    if current is None:
        message = (
            "The saved update check is unavailable."
            if en
            else "Brak odczytu zapisanego wyniku sprawdzania aktualizacji."
        )
        return _reply(operation, message, success=False)

    blocked = (
        _version(current.space_blocked_version) if current.last_check_error else None
    )
    checked_at = _timestamp(
        current.last_check_at if blocked else current.last_success_at
    )
    version = blocked or _version(current.available_version)
    if not version or not checked_at or not is_newer(version, BACKEND_VERSION):
        message = (
            "The saved checks do not identify a newer GADNET release to assess."
            if en
            else "Zapisane wyniki nie wskazują nowszej wersji GADNET do oceny."
        )
        return _reply(
            operation, message, success=bool(checked_at), checked_at=checked_at
        )
    if not blocked and current.requires_offline_update:
        message = (
            f"The saved check for GADNET {version} requires an SD-card update."
            if en
            else f"Według zapisanego wyniku GADNET {version} wymaga aktualizacji z karty SD."
        )
        return _reply(
            operation, message, version=version, checked_at=checked_at, offline=True
        )

    size = (
        current.space_blocked_bundle_bytes
        if blocked
        else current.available_bundle_bytes
    )
    prefix = f"GADNET {version} ({checked_at})."
    if type(size) is not int or not 0 < size <= MAX_BUNDLE_BYTES:
        message = (
            "The saved check has no usable download size."
            if en
            else "Zapisany wynik nie zawiera rozmiaru paczki do sprawdzenia."
        )
        return _reply(
            operation,
            f"{prefix} {message}",
            success=False,
            version=version,
            checked_at=checked_at,
        )
    result = await optional_read(
        asyncio.to_thread(
            _update_download_snapshot, settings.STAGING_DIR, version, size
        ),
        timeout=0.8,
    )
    if result is None:
        message = (
            "Download storage is unavailable."
            if en
            else "Brak odczytu miejsca na pobranie."
        )
        return _reply(
            operation,
            f"{prefix} {message}",
            success=False,
            version=version,
            checked_at=checked_at,
        )
    staged, balance = result
    message = _update_download_result_text(en, size, balance)
    return _reply(
        operation,
        f"{prefix} {message}",
        version=version,
        checked_at=checked_at,
        bundle_bytes=size,
        staged=staged,
        headroom_bytes=max(0, balance) if balance is not None else None,
        shortfall_bytes=max(0, size - balance) if balance is not None else None,
        fits_download=balance >= size if balance is not None else None,
    )


def _install_plan(
    current: state.UpdateState | None,
) -> tuple[str, str | None, str | None]:
    phase = _phase(current.phase) if current else None
    if current is None or phase is None:
        return "unknown", None, None
    if phase.is_in_flight:
        return "in_flight", None, None
    if phase not in (UpdatePhase.SCHEDULED, UpdatePhase.PENDING_APPROVAL):
        return "none", None, None

    version = _version(current.target_version)
    if phase is UpdatePhase.SCHEDULED:
        if (
            version
            and current.target_version == current.available_version
            and not current.requires_offline_update
        ):
            return "window", version, None
        return "unknown", None, None
    if not current.scheduled_apply_at and not current.scheduled_target:
        return "none", None, None
    when = _timestamp(current.scheduled_apply_at, assume_utc=True)
    if (
        when
        and version
        and current.scheduled_target
        == current.target_version
        == current.available_version
        and not current.requires_offline_update
    ):
        return "specific_time", version, when
    return "unknown", None, None


async def update_schedule_snapshot(language: str) -> ExecutionResult:
    config = get_config().updates
    current = await optional_read(
        asyncio.to_thread(state.load, config.STAGING_DIR, require_valid=True),
        timeout=0.8,
    )
    schedule, version, when = _install_plan(current)
    en = language == "en"
    messages = {
        "specific_time": (
            f"Zapisany termin instalacji GADNET {version} to {when}.",
            f"The recorded install time for GADNET {version} is {when}.",
        ),
        "window": (
            f"GADNET {version} jest w kolejce do instalacji w oknie konserwacyjnym.",
            f"GADNET {version} is queued for installation in a maintenance window.",
        ),
        "in_flight": (
            "Router wykonuje już operację aktualizacji.",
            "The router is already processing an update operation.",
        ),
        "none": (
            "Brak zapisanej instalacji aktualizacji GADNET.",
            "There is no recorded GADNET install schedule.",
        ),
        "unknown": (
            "Nie udało się potwierdzić harmonogramu aktualizacji GADNET.",
            "The GADNET update schedule could not be confirmed.",
        ),
    }
    message = messages[schedule][en]
    if not config.ENABLED:
        message += (
            " App updates are currently disabled."
            if en
            else " Aktualizacje aplikacji są obecnie wyłączone."
        )
    return ExecutionResult(
        action="get_update_schedule",
        success=schedule != "unknown",
        message=message,
        speech_text=message,
        details={
            "schedule": schedule,
            "version": version,
            "scheduled_apply_at": when,
            "updates_enabled": config.ENABLED,
        },
    )


async def wan_change_snapshot(language: str) -> ExecutionResult:
    from ...network.ports.wan_switch import read_change_status

    observation = await optional_read(read_change_status(), timeout=0.8)
    state, remaining = observation if observation is not None else ("unknown", None)
    en = language == "en"
    if state == "waiting":
        message = (
            f"The WAN change is waiting for confirmation in Network ports. Time remaining — {remaining} s."
            if en
            else f"Zmiana WAN czeka na potwierdzenie w Portach sieciowych. Pozostały czas — {remaining} s."
        )
    else:
        message = _WAN_CHANGE_LABELS[state][en]
    return ExecutionResult(
        action="get_wan_change_status",
        success=state != "unknown",
        message=message,
        speech_text=message,
        details={"state": state, "remaining_seconds": remaining},
    )


def _package_update_status(
    current: state.UpdateState | None, language: str
) -> ExecutionResult:
    from ..routes.updates import _package_track_status

    en = language == "en"
    track = _package_track_status(current or state.UpdateState())
    enabled = ("włączone", "enabled") if track.enabled else ("wyłączone", "disabled")
    if track.enabled and not track.background:
        lines = [
            (
                "Alpine packages are upgraded only together with a GADNET update; "
                "the nightly run only checks what is waiting."
                if en
                else "Pakiety Alpine są aktualizowane tylko razem z aktualizacją GADNET; "
                "w nocy router tylko sprawdza, co czeka."
            )
        ]
    else:
        lines = [
            (
                f"Automatic Alpine package upgrades are {enabled[en]}."
                if en
                else f"Automatyczne aktualizacje pakietów Alpine są {enabled[en]}."
            )
        ]
    stamp = _timestamp(track.last_run_at)
    if stamp and datetime.fromisoformat(stamp) > datetime.now(UTC):
        stamp = None
    result = (
        track.last_result if stamp and track.last_result in _PACKAGE_LABELS else None
    )
    details: dict = {
        "enabled": track.enabled,
        "background": track.background,
        "last_run_at": stamp,
        "last_result": result,
    }
    if result:
        label = _PACKAGE_LABELS[result][en]
        lines.append(
            f"Recorded package run at {stamp} — {label}."
            if en
            else f"Zapisany przebieg aktualizacji pakietów z {stamp} — {label}."
        )
    else:
        lines.append(
            "The last package update outcome is unavailable."
            if en
            else "Wynik ostatniej aktualizacji pakietów jest niedostępny."
        )
    if result in {"ok", "no_updates", "available"}:
        held_back = list(dict.fromkeys(track.held_back))
        if all(_PACKAGE_NAME.fullmatch(name) for name in held_back):
            details["held_back_count"] = len(held_back)
            if held_back:
                details["held_back_examples"] = held_back[:5]
                names = ", ".join(held_back[:5])
                lines.append(
                    f"Packages left for a system image update — {len(held_back)}, including {names}."
                    if en
                    else f"Pakiety pozostawione do aktualizacji obrazu systemu — {len(held_back)}, w tym {names}."
                )
    return _reply("get_package_update_status", " ".join(lines), **details)


async def package_update_snapshot(language: str) -> ExecutionResult:
    config = get_config().updates
    return await _read_package_or_system_updates(
        config.STAGING_DIR, config.ENABLED, language, combined=False
    )


async def system_update_snapshot(language: str) -> ExecutionResult:
    config = get_config().updates
    return await _read_package_or_system_updates(
        config.STAGING_DIR, config.ENABLED, language, combined=True
    )


async def _read_package_or_system_updates(
    staging_dir: str, app_enabled: bool, language: str, *, combined: bool
) -> ExecutionResult:
    def read() -> tuple[state.UpdateState | None, ExecutionResult | None]:
        try:
            current = state.load(staging_dir, require_valid=True)
        except (OSError, ValueError):
            current = None
        try:
            packages = _package_update_status(current, language)
        except (AttributeError, TypeError, ValueError):
            packages = None
        return current, packages

    snapshot = await optional_read(asyncio.to_thread(read), timeout=1.5)
    current, packages = snapshot if snapshot else (None, None)
    if packages is None:
        message = (
            "Alpine package update records are unavailable."
            if language == "en"
            else "Zapisy aktualizacji pakietów Alpine są niedostępne."
        )
        packages = _reply("get_package_update_status", message)
    if not combined:
        return packages
    app = _app_update_status(current, app_enabled, language)
    return _reply(
        "get_system_update_status",
        f"{app.message}\n{packages.message}",
        application=app.details,
        alpine_packages=packages.details,
    )


async def _notification_targets(db: Any = None) -> tuple[set[str], set[str]]:
    if db is None:
        db = get_db()
    admins = await active_admin_records(db)
    if not admins:
        return set(), set()
    predicate = admin_subscriptions(
        frozenset(str(row["uuid"]) for row in admins if row.get("uuid"))
    )
    async with asyncio.TaskGroup() as group:
        keys = group.create_task(collect_subscription_keys(db, predicate))
        native = group.create_task(devices(db, predicate))
    return set(keys.result()), {str(row["session_id"]) for row in native.result()}


async def notification_snapshot(language: str) -> ExecutionResult:
    targets = await optional_read(_notification_targets())
    en = language == "en"
    if targets is None:
        message = (
            "Admin notification registrations are unavailable."
            if en
            else "Brak danych o odbiornikach powiadomień administratora."
        )
        return _reply("get_notification_status", message)
    web_push, browser = map(len, targets)
    message = (
        f"Registered admin receivers: Web Push {web_push}, GADNET Browser {browser}. Delivery is unverified."
        if en
        else f"Zarejestrowane odbiorniki administratorów: Web Push {web_push}, GADNET Browser {browser}. Brak potwierdzenia dostarczenia."
    )
    return _reply(
        "get_notification_status", message, web_push=web_push, browser=browser
    )


def _notification_channel_configuration() -> tuple[dict[str, str], dict[str, str]]:
    from ...browser.notifications import enabled as native_enabled
    from ...infrastructure.notifications.notification_system import notification_manager
    from ...security.alerting import security_alerting

    general = notification_manager.channel_configuration()
    general["browser"] = "enabled" if native_enabled() else "disabled"
    return general, security_alerting.platform_configuration()


async def notification_channels_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    config = await optional_read(
        asyncio.to_thread(_notification_channel_configuration), timeout=1.5
    )
    en = language == "en"
    if config is None:
        message = (
            "Notification channel configuration is unavailable."
            if en
            else "Konfiguracja kanałów powiadomień jest niedostępna."
        )
        return ExecutionResult(
            action="get_notification_channels",
            success=False,
            message=message,
            speech_text=message,
        )
    general, security = config
    sections = []
    for label, states in (
        ("General notifications" if en else "Powiadomienia ogólne", general),
        (
            (
                "Security alert integrations"
                if en
                else "Integracje alertów bezpieczeństwa"
            ),
            security,
        ),
    ):
        channels = ", ".join(
            f"{name[en]} — {_NOTIFICATION_CHANNEL_STATES[states[key]][en]}"
            for key, name in _NOTIFICATION_CHANNEL_NAMES.items()
            if key in states and (target is None or target == key)
        )
        if channels:
            sections.append(f"{label}. {channels}.")
    if not sections:
        message = (
            "No configuration information for that notification channel."
            if en
            else "Brak danych o konfiguracji tego kanału powiadomień."
        )
        return ExecutionResult(
            action="get_notification_channels",
            success=False,
            message=message,
            speech_text=message,
        )
    sections.append(
        "Delivery remains unverified." if en else "Brak potwierdzenia dostarczenia."
    )
    return _reply(
        "get_notification_channels",
        "\n".join(sections),
        notification_channels={
            key: value for key, value in general.items() if not target or key == target
        },
        security_alert_integrations={
            key: value for key, value in security.items() if not target or key == target
        },
    )


def _recent_notification_timestamp(value: object, now: datetime) -> str | None:
    stamp = _timestamp(value)
    if (
        stamp
        and (now - timedelta(hours=_DELIVERY_WINDOW_HOURS)).isoformat()
        <= stamp
        <= now.isoformat()
    ):
        return stamp
    return None


def _primary_notification_reader() -> SimpleNamespace:
    db = get_db()

    async def scan(cursor: int, match: str, count: int) -> tuple[int, list[str]]:
        return await db.scan_primary(cursor, match, max(count, _DELIVERY_SCAN_COUNT))

    async def mget(keys: list[str]) -> list[Any | None]:
        rows: list[Any | None] = []
        for offset in range(0, len(keys), _DELIVERY_READ_BATCH_SIZE):
            batch = keys[offset : offset + _DELIVERY_READ_BATCH_SIZE]
            values = await db.mget_primary(batch)
            if len(values) != len(batch):
                raise ValueError("Incomplete primary notification records")
            rows.extend(values)
        return rows

    return SimpleNamespace(scan=scan, mget=mget)


async def _notification_inventory(prefix: str) -> AsyncIterator[dict]:
    reader = _primary_notification_reader()
    cursor = 0
    seen: set[int] = set()
    seen_keys: set[str] = set()
    while cursor not in seen:
        seen.add(cursor)
        cursor, keys = await reader.scan(cursor, f"{prefix}*", _DELIVERY_SCAN_COUNT)
        for key, row in zip(keys, await reader.mget(keys), strict=True):
            if row is not None and key not in seen_keys:
                if not isinstance(row, dict):
                    raise ValueError("Malformed primary notification record")
                if row:
                    seen_keys.add(key)
                    yield row
        if cursor == 0:
            return
    raise ValueError("Primary notification scan repeated its cursor")


async def _push_protection_rule_counts() -> tuple[int, int, int]:
    rules = [
        PushProtectionRule.model_validate(row)
        async for row in _notification_inventory(PUSH_PROTECTION_RULE_PREFIX)
    ]
    active = [rule for rule in rules if rule.enabled]
    return (
        len(rules),
        len(active),
        sum(rule.action == RuleAction.BLOCK for rule in active),
    )


async def _web_push_subscription_count() -> int:
    count = 0
    async for _ in _notification_inventory(SUBSCRIPTION_PREFIX):
        count += 1
    return count


async def _push_coverage_configuration() -> tuple[int, int, bool]:
    web, native = await _notification_targets(_primary_notification_reader())
    return len(web), len(native), threat_detection_configured()


def _notification_read_unavailable(operation: str, message: str) -> ExecutionResult:
    return ExecutionResult(
        action=operation, success=False, message=message, speech_text=message
    )


async def notification_recipients_snapshot(language: str) -> ExecutionResult:
    operation = "get_notification_recipients"
    en = language == "en"
    users = await optional_read(
        active_users(_primary_notification_reader()), timeout=1.5
    )
    if users is None:
        message = (
            "The notification recipient inventory is unavailable."
            if en
            else "Lista odbiorców powiadomień jest niedostępna."
        )
        return _notification_read_unavailable(operation, message)
    admins = sum(is_admin(user) for user in users.values())
    members = len(users) - admins
    message = (
        f"Accounts eligible for a custom notification — {len(users)}. Administrators — {admins}. Other accounts — {members}."
        if en
        else f"Konta uprawnione do odbioru własnego powiadomienia — {len(users)}. Administratorzy — {admins}. Pozostałe konta — {members}."
    )
    return _reply(
        operation,
        message,
        eligible_accounts=len(users),
        administrator_accounts=admins,
        other_accounts=members,
    )


async def native_notification_devices_snapshot(language: str) -> ExecutionResult:
    operation = "get_native_notification_devices"
    en = language == "en"
    receivers = await optional_read(
        devices(_primary_notification_reader(), lambda _: True), timeout=1.5
    )
    if receivers is None:
        message = (
            "The paired browser notification receiver inventory is unavailable."
            if en
            else "Lista sparowanych odbiorników powiadomień przeglądarki jest niedostępna."
        )
        return _notification_read_unavailable(operation, message)
    paired_sessions = {str(row["session_id"]) for row in receivers}
    accounts = {str(row["user_uuid"]) for row in receivers}
    enabled = native_notifications_enabled()
    state = (
        ("enabled" if enabled else "disabled")
        if en
        else ("włączone" if enabled else "wyłączone")
    )
    message = (
        f"GADNET Browser notifications — {state}. Paired receivers — {len(paired_sessions)}. Accounts with a receiver — {len(accounts)}."
        if en
        else f"Powiadomienia GADNET Browser — {state}. Sparowane odbiorniki — {len(paired_sessions)}. Konta z odbiornikiem — {len(accounts)}."
    )
    return _reply(
        operation,
        message,
        native_notifications_enabled=enabled,
        paired_receivers=len(paired_sessions),
        accounts_with_receiver=len(accounts),
    )


async def push_protection_rules_snapshot(language: str) -> ExecutionResult:
    operation = "get_push_protection_rules"
    en = language == "en"
    counts = await optional_read(_push_protection_rule_counts(), timeout=1.5)
    if counts is None:
        message = (
            "Saved notification rules are unavailable."
            if en
            else "Odczyt zapisanych reguł powiadomień jest niedostępny."
        )
        return _notification_read_unavailable(operation, message)
    total, enabled, blocking = counts
    message = (
        f"Saved notification rules: {total}. Enabled: {enabled}, including {blocking} with the block action."
        if en
        else f"Zapisane reguły powiadomień: {total}. Włączone: {enabled}, w tym {blocking} z akcją blokowania."
    )
    return _reply(
        operation, message, rules=total, enabled=enabled, enabled_blocking=blocking
    )


async def web_push_subscriptions_snapshot(language: str) -> ExecutionResult:
    operation = "get_web_push_subscriptions"
    en = language == "en"
    count = await optional_read(_web_push_subscription_count(), timeout=1.5)
    if count is None:
        message = (
            "Web Push subscription data is unavailable."
            if en
            else "Dane o subskrypcjach Web Push są niedostępne."
        )
        return _notification_read_unavailable(operation, message)
    message = (
        f"Registered Web Push subscriptions across accounts and guests: {count}."
        if en
        else f"Zarejestrowane subskrypcje Web Push kont i gości: {count}."
    )
    return _reply(operation, message, subscriptions=count)


async def push_coverage_snapshot(language: str) -> ExecutionResult:
    operation = "get_push_coverage"
    en = language == "en"
    observed = await optional_read(_push_coverage_configuration(), timeout=1.5)
    if observed is None:
        message = (
            "Threat notification coverage is unavailable."
            if en
            else "Dane o odbiornikach alertów o zagrożeniach są niedostępne."
        )
        return _notification_read_unavailable(operation, message)
    web, native, detection = observed
    detector = (
        (
            "Threat detection is enabled in settings."
            if en
            else "Wykrywanie zagrożeń jest włączone w ustawieniach."
        )
        if detection
        else (
            "Threat detection is disabled in settings."
            if en
            else "Wykrywanie zagrożeń jest wyłączone w ustawieniach."
        )
    )
    receivers = (
        f"Registered admin receivers: Web Push {web}, GADNET Browser {native}. Delivery remains unverified."
        if en
        else f"Zarejestrowane odbiorniki administratorów: Web Push {web}, GADNET Browser {native}. Brak potwierdzenia dostarczenia."
    )
    return _reply(
        operation,
        f"{detector} {receivers}",
        detection_enabled=detection,
        subscriptions=web,
        native_devices=native,
        reachable=bool(web or native),
    )


async def _recent_notification_delivery() -> (
    tuple[int, int, Counter[str], int, str | None, str | None]
):
    db = get_db()
    web, native = await _notification_targets(_primary_notification_reader())
    now = datetime.now(UTC)
    counts: Counter[str] = Counter()
    native_displayed = 0
    latest_web = latest_native = ""
    keys = [delivery_key(key) for key in web]
    keys.extend(NATIVE_NOTIFICATION_DEVICE + session for session in native)
    for offset in range(0, len(keys), _DELIVERY_READ_BATCH_SIZE):
        batch = keys[offset : offset + _DELIVERY_READ_BATCH_SIZE]
        rows = await db.mget_primary(batch)
        for index, row in enumerate(rows, start=offset):
            if not isinstance(row, dict):
                continue
            if index < len(web):
                outcome = row.get("outcome")
                if outcome in _WEB_PUSH_OUTCOMES and (
                    stamp := _recent_notification_timestamp(row.get("at"), now)
                ):
                    counts[outcome] += 1
                    latest_web = max(latest_web, stamp)
            elif stamp := _recent_notification_timestamp(
                row.get("last_displayed_at"), now
            ):
                native_displayed += 1
                latest_native = max(latest_native, stamp)
    return (
        len(web),
        len(native),
        counts,
        native_displayed,
        latest_web or None,
        latest_native or None,
    )


async def notification_delivery_snapshot(language: str) -> ExecutionResult:
    observed = await optional_read(_recent_notification_delivery(), timeout=1.5)
    en = language == "en"
    if observed is None:
        message = (
            "Notification delivery records are unavailable."
            if en
            else "Dane o dostarczaniu powiadomień są niedostępne."
        )
        return ExecutionResult(
            action="get_notification_delivery",
            success=False,
            message=message,
            speech_text=message,
        )
    web, native, counts, native_displayed, latest_web, latest_native = observed
    no_web_record = web - counts.total()
    message = (
        f"Last hour, currently registered admin receivers. Web Push — displayed {counts['displayed']}, "
        f"accepted by the push service without display confirmation {counts['accepted']}, "
        f"failed or expired {counts['failed'] + counts['expired']}, no recent record {no_web_record}. "
        f"GADNET Browser confirmed display on {native_displayed} of {native} receivers."
        if en
        else f"Ostatnia godzina, aktualnie zarejestrowane odbiorniki administratorów. Web Push — wyświetlono na {counts['displayed']}, "
        f"usługa push przyjęła bez potwierdzenia wyświetlenia na {counts['accepted']}, "
        f"błąd lub wygaśnięcie na {counts['failed'] + counts['expired']}, brak świeżego wpisu dla {no_web_record}. "
        f"GADNET Browser potwierdził wyświetlenie na {native_displayed} z {native} odbiorników."
    )
    return _reply(
        "get_notification_delivery",
        message,
        window_hours=_DELIVERY_WINDOW_HOURS,
        web_push_receivers=web,
        web_push_outcomes={outcome: counts[outcome] for outcome in _WEB_PUSH_OUTCOMES},
        web_push_without_recent_record=no_web_record,
        latest_web_push_at=latest_web,
        browser_receivers=native,
        browser_display_confirmed=native_displayed,
        latest_browser_display_at=latest_native,
    )


async def _single_admin_alert(language: str, target: str) -> ExecutionResult:
    from ...i18n import get_translator

    operation = "get_admin_alert_settings"
    en = language == "en"
    if target == FAILED_SSH_SIGN_IN:
        message = (
            "Failed SSH sign-ins are recorded in batches in the audit log. They have no separate switch in Admin alerts."
            if en
            else "Nieudane logowania SSH są zapisywane grupowo w dzienniku audytu. Nie mają osobnego przełącznika w Alertach administratora."
        )
        return _reply(
            operation, message, event_type=FAILED_SSH_SIGN_IN, catalogued=False
        )
    alert = ALERTS_BY_ID.get(target)
    if alert is None:
        message = (
            "Specify an alert from Notifications and alerts → Admin alerts."
            if en
            else "Podaj nazwę alertu z sekcji Powiadomienia i alerty → Alerty administratora."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )

    level = await optional_read(
        asyncio.to_thread(configured_alert_level, alert.id), timeout=1.5
    )
    label = get_translator(language).gettext(alert.label)
    labels = {
        "alert": ("alarmowy", "priority"),
        "info": ("informacyjny", "informational"),
        "off": ("wyciszony", "muted"),
        None: ("brak odczytu ustawienia", "setting unavailable"),
    }
    message = f"{label} — {labels[level][en]}."
    if alert.locked:
        message += (
            " This alert is fixed at priority."
            if en
            else " Ten alert ma stały poziom alarmowy."
        )
    if level in {"alert", "info"}:
        message += (
            " Delivery remains unverified."
            if en
            else " Dostarczenie pozostaje niezweryfikowane."
        )
    return ExecutionResult(
        action=operation,
        success=level is not None,
        message=message,
        speech_text=message,
        details={"alert_id": alert.id, "level": level, "locked": alert.locked},
    )


async def admin_alert_settings_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    if target is not None:
        return await _single_admin_alert(language, target)
    levels = await optional_read(
        asyncio.to_thread(configured_alert_levels), timeout=1.5
    )
    if levels is None:
        message = (
            "Admin alert settings are unavailable."
            if language == "en"
            else "Ustawienia powiadomień administratora są niedostępne."
        )
        return ExecutionResult(
            action="get_admin_alert_settings",
            success=False,
            message=message,
            speech_text=message,
        )
    counts = Counter(levels.values())
    locked = sum(alert.locked for alert in ALERTS)
    message = (
        f"Admin notifications — {counts['alert']} priority alerts, {counts['info']} informational, "
        f"{counts['off']} off. {locked} of the priority alerts cannot be turned off. "
        "See Notifications and alerts → Admin alerts for individual settings."
        if language == "en"
        else f"Powiadomienia administratora — {counts['alert']} alarmowych, {counts['info']} informacyjnych, "
        f"{counts['off']} wyciszonych. Powiadomienia alarmowe, których nie można wyciszyć: {locked}. "
        "Szczegóły znajdziesz w sekcji Powiadomienia i alerty → Alerty administratora."
    )
    return _reply(
        "get_admin_alert_settings",
        message,
        alert=counts["alert"],
        info=counts["info"],
        off=counts["off"],
        locked=locked,
        levels=levels,
    )


async def ssh_access_snapshot(
    language: str, *, request: Request | None = None
) -> ExecutionResult:
    from ...network.utilities import get_client_ip
    from ..ssh import service

    address = get_client_ip(request) if request is not None else None
    switches, running = await asyncio.gather(
        optional_read(service.read_access_switches(), timeout=1.5),
        optional_read(asyncio.to_thread(service.sshd_process_observation), timeout=1.5),
    )
    caller_in_zone = service.admin_zone_membership(address)
    enabled = switches["enabled"] if switches is not None else None
    allow_root = switches["allow_root"] if switches is not None else None
    en = language == "en"
    setting = (
        {True: "enabled", False: "disabled", None: "unavailable"}
        if en
        else {True: "włączony", False: "wyłączony", None: "brak danych"}
    )
    process = (
        {True: "observed", False: "not observed", None: "unavailable"}
        if en
        else {True: "widoczny", False: "niewidoczny", None: "brak danych"}
    )
    source = (
        {True: "inside", False: "outside", None: "unknown"}
        if en
        else {True: "w strefie", False: "poza strefą", None: "brak danych"}
    )
    message = (
        f"Saved SSH access — {setting[enabled]}. Saved root login — {setting[allow_root]}. "
        f"Local sshd process — {process[running]}. Your source in the admin zone — {source[caller_in_zone]}. "
        "Connection and login are unverified."
        if en
        else f"Zapisany dostęp SSH — {setting[enabled]}. Zapisane logowanie root — {setting[allow_root]}. "
        f"Lokalny proces sshd — {process[running]}. Twój adres względem strefy administratora — {source[caller_in_zone]}. "
        "Brak potwierdzenia połączenia i logowania."
    )
    return ExecutionResult(
        action="get_ssh_access_status",
        success=not all(value is None for value in (enabled, running, caller_in_zone)),
        message=message,
        speech_text=message,
        details={
            "configured_enabled": enabled,
            "configured_root_login": allow_root,
            "sshd_process_observed": running,
            "caller_in_admin_zone": caller_in_zone,
        },
    )


async def ssh_sessions_snapshot(language: str) -> ExecutionResult:
    from ..ssh import service

    active, grants = await asyncio.gather(
        optional_read(service.read_active_ssh_summary(), timeout=1.5),
        optional_read(service.read_temporary_ssh_summary(), timeout=1.5),
    )
    en = language == "en"
    lines = []
    details: dict[str, object] = {}
    if active is None:
        lines.append(
            "The active SSH login read was unavailable."
            if en
            else "Odczyt aktywnych logowań SSH jest niedostępny."
        )
    else:
        count, complete = active
        details.update(active_ssh_logins=count, active_read_complete=complete)
        lines.append(
            f"Tracked SSH logins still active — {count}."
            if en
            else f"Zarejestrowane logowania SSH nadal aktywne — {count}."
        )
        if not complete:
            lines.append(
                "The active login read was partial."
                if en
                else "Odczyt aktywnych logowań był częściowy."
            )
    if grants is None:
        lines.append(
            "The temporary SSH grant read was unavailable."
            if en
            else "Odczyt tymczasowych uprawnień SSH jest niedostępny."
        )
    else:
        count, expiry, complete = grants
        stamp = None
        if expiry is not None:
            try:
                stamp = datetime.fromtimestamp(expiry, UTC).isoformat()
            except (OSError, ValueError, OverflowError):
                complete = False
        details.update(
            temporary_ssh_grants=count,
            next_grant_expiry_at=stamp,
            grant_read_complete=complete,
        )
        lines.append(
            f"Temporary SSH grants within their validity window — {count}."
            if en
            else f"Tymczasowe uprawnienia SSH w okresie ważności — {count}."
        )
        if stamp:
            lines.append(
                f"Earliest expiry found — {stamp}."
                if en
                else f"Najbliższy znaleziony termin wygaśnięcia — {stamp}."
            )
        if not complete:
            lines.append(
                "The temporary grant read was partial."
                if en
                else "Odczyt tymczasowych uprawnień był częściowy."
            )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_ssh_sessions",
        success=active is not None or grants is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def audit_snapshot(language: str) -> ExecutionResult:
    from ..routes._audit_query import fetch_audit_page

    en = language == "en"
    now = time.time_ns()
    page = await optional_read(
        fetch_audit_page(
            limit=_AUDIT_SAMPLE_SIZE,
            offset=0,
            min_score=now - _AUDIT_WINDOW_HOURS * 3600 * 10**9,
            max_score=now,
            excluded=frozenset(),
            scan_cap=_AUDIT_SAMPLE_SIZE,
            chunk=_AUDIT_SAMPLE_SIZE,
        )
    )
    if page is None or not page.rows:
        message = (
            "No audit entries could be read from the last 24 hours."
            if en
            else "Nie udało się odczytać żadnych wpisów audytu z ostatnich 24 godzin."
        )
        return _reply("get_audit_summary", message, window_hours=_AUDIT_WINDOW_HOURS)
    high = sum(row.get("severity") == "high" for row in page.rows)
    critical = sum(row.get("severity") == "critical" for row in page.rows)
    count = len(page.rows)
    message = (
        f"Most recent audit entries read in the last 24 hours: {count}. High severity: {high}. Critical: {critical}."
        if en
        else f"Najnowsze odczytane wpisy audytu z ostatnich 24 godzin: {count}. Wysoka ważność: {high}. Krytyczna: {critical}."
    )
    return _reply(
        "get_audit_summary",
        message,
        window_hours=_AUDIT_WINDOW_HOURS,
        entries_read=count,
        high=high,
        critical=critical,
    )


async def audit_integrity_snapshot(language: str) -> ExecutionResult:
    from ...infrastructure.logging.audit_chain_reader import (
        RECENT_AUDIT_CHAIN_LIMIT,
        verify_recent_audit_chain,
    )

    operation = "get_audit_integrity"
    en = language == "en"
    result = await optional_read(verify_recent_audit_chain(), timeout=0.8)
    if result is None:
        return _reply(
            operation,
            (
                "The recent audit chain could not be read."
                if en
                else "Nie udało się odczytać ostatniego odcinka łańcucha audytu."
            ),
            success=False,
            state="unavailable",
        )
    messages = {
        "consistent": (
            f"Sprawdzony odcinek jest spójny z bieżącym stanem łańcucha. Liczba sprawdzonych wpisów — {result.checked_entries}.",
            f"The checked section matches the current chain head. Entries checked — {result.checked_entries}.",
        ),
        "index_differs": (
            f"Łańcuch skrótów jest spójny dla sprawdzonych wpisów ({result.checked_entries}). Indeks czasu pokazuje inny zestaw lub kolejność wpisów.",
            f"The hash chain matches for the {result.checked_entries} checked entries. The time index lists a different set or order of entries.",
        ),
        "inconsistent": (
            "W sprawdzanym odcinku znaleziono lukę lub niespójny wpis. Przyczyna wymaga osobnego sprawdzenia.",
            "The checked section has a gap or an inconsistent entry. The cause needs a separate check.",
        ),
        "insufficient": (
            "Za mało dostępnych wpisów, by sprawdzić ciągłość ostatniego odcinka łańcucha.",
            "Too few entries are available to verify continuity in the recent chain.",
        ),
        "changing": (
            "Dziennik zmienił się podczas odczytu. Spróbuj sprawdzić go za chwilę.",
            "The audit log changed during the read. Try checking it again shortly.",
        ),
    }
    return _reply(
        operation,
        messages[result.state][en],
        success=result.state in {"consistent", "index_differs", "inconsistent"},
        state=result.state,
        checked_entries=result.checked_entries,
        sample_limit=RECENT_AUDIT_CHAIN_LIMIT,
    )


async def _audit_index_page(
    db,
    index: str,
    limit: int,
    *,
    start: int = 0,
    now_ns: int | None = None,
    window_hours: int = _AUDIT_WINDOW_HOURS,
) -> tuple[bool, list[tuple[str, float]]] | None:
    if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
        return None
    now = time.time_ns() if now_ns is None else now_ns
    minimum = now - window_hours * 3600 * 10**9
    indexed = await db.redis_backend.client.zrevrangebyscore(
        index,
        now,
        minimum,
        start=start,
        num=limit + 1,
        withscores=True,
    )
    complete = len(indexed) <= limit
    entries = [
        (key.decode() if isinstance(key, bytes) else key, score)
        for key, score in indexed[:limit]
    ]
    return complete, entries


async def _indexed_audit_records(
    index: str,
    limit: int,
    *,
    start: int = 0,
    now_ns: int | None = None,
    window_hours: int = _AUDIT_WINDOW_HOURS,
) -> tuple[bool, list[tuple[str, float, Any]]] | None:
    db = get_db()
    page = await _audit_index_page(
        db, index, limit, start=start, now_ns=now_ns, window_hours=window_hours
    )
    if page is None:
        return None
    complete, entries = page
    payloads = await db.mget_primary([key for key, _ in entries])
    return complete, [
        (key, score, payload)
        for (key, score), payload in zip(entries, payloads, strict=True)
    ]


async def latest_archive_commit_audit() -> CommitObservation | None:
    from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

    sample = await _indexed_audit_records(AUDIT_INDEX_SECURITY, 96)
    if sample is None:
        return None
    for key, score, payload in sample[1]:
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("event_id"), str)
            or key != f"security_event:{payload['event_id']}"
            or payload.get("username") != "system"
        ):
            continue
        details = payload.get("details")
        if not isinstance(details, dict):
            continue
        event_type = payload.get("event_type")
        if event_type == "update_applied" and details.get("outcome") == "ok":
            return CommitObservation("ok", score / 10**9)
        if event_type == "update_commit_failed" and details.get("outcome") == "failed":
            return CommitObservation("failed", score / 10**9)
    return None


def _find_settings_save(
    records: list[tuple[str, float, Any]],
) -> tuple[bool, tuple[float, bool | None] | None]:
    from ...infrastructure.logging.audit_logger import SETTINGS_SAVE_EVENT

    newer_records_checked = True
    for key, score, payload in records:
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("event_id"), str)
            or key != f"security_event:{payload['event_id']}"
            or not isinstance(payload.get("event_type"), str)
        ):
            newer_records_checked = False
            continue
        if payload["event_type"] != SETTINGS_SAVE_EVENT:
            continue
        details = payload.get("details")
        restart = details.get("restart_required") if isinstance(details, dict) else None
        return newer_records_checked, (
            score,
            restart if isinstance(restart, bool) else None,
        )
    return newer_records_checked, None


async def _read_settings_save() -> tuple[bool, tuple[float, bool | None] | None] | None:
    from ...infrastructure.logging.audit_logger import (
        AUDIT_INDEX_SECURITY,
        AUDIT_INDEX_SETTINGS,
    )

    indexed = await optional_read(
        _indexed_audit_records(AUDIT_INDEX_SETTINGS, 1),
        timeout=0.25,
    )
    if indexed is not None:
        checked, save = _find_settings_save(indexed[1])
        if save is not None:
            return checked, save

    now_ns = time.time_ns()
    all_newer_checked = True
    for start in range(0, _SETTINGS_AUDIT_READ_LIMIT, _SETTINGS_AUDIT_BATCH_SIZE):
        size = min(_SETTINGS_AUDIT_BATCH_SIZE, _SETTINGS_AUDIT_READ_LIMIT - start)
        legacy = await _indexed_audit_records(
            AUDIT_INDEX_SECURITY, size, start=start, now_ns=now_ns
        )
        if legacy is None:
            return None
        complete, records = legacy
        checked, save = _find_settings_save(records)
        all_newer_checked = all_newer_checked and checked
        if complete or save is not None:
            return all_newer_checked, save
    return False, None


async def settings_change_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_settings_change"
    window = {"window_hours": _AUDIT_WINDOW_HOURS}
    sample = await optional_read(_read_settings_save(), timeout=1.5)
    if sample is None:
        message = (
            "The Settings panel audit is unavailable."
            if en
            else "Dziennik zapisów w panelu Ustawienia jest niedostępny."
        )
        return _reply(operation, message, **window)

    complete, save = sample
    if save is not None:
        score, restart = save
        stamp = datetime.fromtimestamp(score / 10**9, UTC)
        spoken_time = stamp.strftime("%Y-%m-%d, %H:%M UTC")
        if complete:
            message = (
                f"The latest recorded save in the Settings panel was {spoken_time}."
                if en
                else f"Ostatni odnotowany zapis w panelu Ustawienia: {spoken_time}."
            )
        else:
            message = (
                f"I found a Settings panel save at {spoken_time}. Some newer audit entries are unreadable."
                if en
                else f"Znalazłem zapis w panelu Ustawienia z {spoken_time}. Część nowszych wpisów audytu jest nieczytelna."
            )
        if restart is True:
            message += (
                " The save required a restart."
                if en
                else " Zapis wymagał ponownego uruchomienia."
            )
        elif restart is False:
            message += (
                " The save did not require a restart."
                if en
                else " Zapis nie wymagał ponownego uruchomienia."
            )
        else:
            message += (
                " The restart requirement was not recorded."
                if en
                else " Wpis nie zawiera informacji o wymaganym restarcie."
            )
        return _reply(
            operation,
            message,
            recorded_at=stamp.isoformat(),
            latest_verified=complete,
            restart_required_at_save=restart,
            **window,
        )

    if complete:
        message = (
            "I found no Settings panel saves in the audit index from the last 24 hours."
            if en
            else "W indeksie audytu nie znalazłem zapisów z panelu Ustawienia z ostatnich 24 godzin."
        )
    else:
        message = (
            "I found no Settings panel save in the audit entries I could check. The read was incomplete."
            if en
            else "W sprawdzonych wpisach nie ma zapisu z panelu Ustawienia. Odczyt był niepełny."
        )
    return _reply(operation, message, complete=complete, **window)


async def _read_sign_in_audit() -> dict | None:
    from ...infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

    sample = await _indexed_audit_records(AUDIT_INDEX_AUTH, _SIGN_IN_READ_LIMIT)
    if sample is None:
        return None
    complete, records = sample
    successful = failed = 0
    latest_failure = None
    for key, score, payload in records:
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("attempt_id"), str)
            or key != f"auth_attempt:{payload['attempt_id']}"
            or not isinstance(payload.get("auth_method"), str)
        ):
            complete = False
            continue
        if payload["auth_method"] not in _AUDITED_SIGN_IN_METHODS:
            continue
        if payload.get("success") is True:
            successful += 1
        elif payload.get("success") is False:
            failed += 1
            if latest_failure is None:
                latest_failure = datetime.fromtimestamp(score / 10**9, UTC).isoformat()
        else:
            complete = False
    return {
        "window_hours": _AUDIT_WINDOW_HOURS,
        "observation_complete": complete,
        "indexed_records_read": len(records),
        "successful": successful,
        "failed": failed,
        "newest_failed_entry_at": latest_failure,
    }


async def _read_certificate_pin_audit() -> dict | None:
    from ...infrastructure.logging.audit_logger import (
        AUDIT_INDEX_CERTIFICATE_PIN,
        AUDIT_INDEX_SECURITY,
    )

    now = time.time_ns()
    db = get_db()
    general, focused = await asyncio.gather(
        optional_read(
            _audit_index_page(
                db, AUDIT_INDEX_SECURITY, _SIGN_IN_READ_LIMIT, now_ns=now
            ),
            timeout=1.3,
        ),
        optional_read(
            _audit_index_page(
                db, AUDIT_INDEX_CERTIFICATE_PIN, _SIGN_IN_READ_LIMIT, now_ns=now
            ),
            timeout=0.4,
        ),
    )
    if general is None and focused is None:
        return None
    complete, general_records = general or (False, [])
    records = dict(general_records)
    if focused is not None:
        for key, score in focused[1]:
            if key not in records:
                complete = False
                records[key] = score
    security_records = {
        key: score
        for key, score in records.items()
        if key.startswith("security_event:")
    }
    complete = complete and len(security_records) == len(records)
    payloads = await db.mget_primary(list(security_records))
    rejected = accepted = 0
    newest_rejection_score = None
    for (key, score), record in zip(security_records.items(), payloads, strict=True):
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("event_id"), str)
            or key != f"security_event:{record['event_id']}"
            or not isinstance(record.get("event_type"), str)
        ):
            complete = False
            continue
        if record["event_type"] == "certificate_pin_success":
            accepted += 1
        elif record["event_type"] == "certificate_pin_failed":
            rejected += 1
            if newest_rejection_score is None or score > newest_rejection_score:
                newest_rejection_score = score
    return {
        "window_hours": _AUDIT_WINDOW_HOURS,
        "observation_complete": complete,
        "indexed_records_read": len(security_records),
        "accepted": accepted,
        "rejected": rejected,
        "newest_rejected_entry_at": (
            datetime.fromtimestamp(newest_rejection_score / 10**9, UTC).isoformat()
            if newest_rejection_score is not None
            else None
        ),
    }


async def certificate_pin_audit_snapshot(language: str) -> ExecutionResult:
    operation = "get_certificate_pin_audit"
    en = language == "en"
    details = await optional_read(_read_certificate_pin_audit(), timeout=1.5)
    if details is None:
        message = (
            "The certificate PIN audit is unavailable."
            if en
            else "Audyt PIN-u certyfikatu jest niedostępny."
        )
        return _reply(operation, message, success=False)
    hours, accepted, rejected = (
        details["window_hours"],
        details["accepted"],
        details["rejected"],
    )
    lines = [
        (
            f"Certificate PIN checks found in the last {hours} hours of the audit index — {accepted} accepted, {rejected} rejected."
            if en
            else f"W indeksie audytu z ostatnich {hours} godzin znaleziono {accepted} akceptacji i {rejected} odrzuceń PIN-u certyfikatu."
        )
    ]
    if stamp := details["newest_rejected_entry_at"]:
        lines.append(
            f"Newest rejection found — {stamp}."
            if en
            else f"Najnowsze znalezione odrzucenie — {stamp}."
        )
    if not details["observation_complete"]:
        lines.append(
            "The audit index read was incomplete."
            if en
            else "Odczyt indeksu audytu był częściowy."
        )
    return _reply(operation, " ".join(lines), **details)


async def sign_in_audit_snapshot(language: str) -> ExecutionResult:
    operation = "get_sign_in_audit"
    en = language == "en"
    details = await optional_read(_read_sign_in_audit(), timeout=1.5)
    if details is None:
        message = (
            "The sign-in audit records are unavailable."
            if en
            else "Zapisy audytu logowań są niedostępne."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    hours, successful, failed = (
        details["window_hours"],
        details["successful"],
        details["failed"],
    )
    lines = [
        (
            f"Sign-ins found in the last {hours} hours of the audit index — {successful} successful, {failed} failed."
            if en
            else f"Logowania znalezione w indeksie audytu z ostatnich {hours} godzin — udane: {successful}, nieudane: {failed}."
        )
    ]
    if stamp := details["newest_failed_entry_at"]:
        lines.append(
            f"Newest failed entry found — {stamp}."
            if en
            else f"Najnowszy znaleziony wpis nieudanego logowania — {stamp}."
        )
    if not details["observation_complete"]:
        lines.append(
            "The records checked were incomplete."
            if en
            else "Odczyt wpisów był częściowy."
        )
    lines.append(
        "The count covers recorded web sign-ins with passkeys, passwords or certificates."
        if en
        else "Zliczono zapisane logowania przez przeglądarkę kluczem dostępu, hasłem lub certyfikatem."
    )
    return _reply(operation, " ".join(lines), **details)


async def _read_ssh_sign_in_audit() -> dict | None:
    from ...detection.auth_failures import SSH_FAILURE_BATCH_EVENT, SSH_LOGIN_EVENT
    from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

    sample = await _indexed_audit_records(AUDIT_INDEX_SECURITY, _SIGN_IN_READ_LIMIT)
    if sample is None:
        return None
    complete, records = sample
    successful = failed = 0
    latest_success = latest_failure = None
    for key, score, record in records:
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("event_id"), str)
            or key != f"security_event:{record['event_id']}"
            or not isinstance(record.get("event_type"), str)
        ):
            complete = False
            continue
        if record["event_type"] == SSH_LOGIN_EVENT:
            successful += 1
            if latest_success is None:
                latest_success = datetime.fromtimestamp(score / 10**9, UTC).isoformat()
        elif record["event_type"] == SSH_FAILURE_BATCH_EVENT:
            details = record.get("details")
            count = details.get("count") if isinstance(details, dict) else None
            if type(count) is not int or count < 1:
                complete = False
                continue
            failed += count
            if latest_failure is None:
                latest_failure = datetime.fromtimestamp(score / 10**9, UTC).isoformat()
    return {
        "window_hours": _AUDIT_WINDOW_HOURS,
        "observation_complete": complete,
        "indexed_records_read": len(records),
        "successful": successful,
        "failed": failed,
        "newest_successful_entry_at": latest_success,
        "newest_failure_batch_at": latest_failure,
    }


async def ssh_sign_in_audit_snapshot(language: str) -> ExecutionResult:
    operation = "get_ssh_sign_in_audit"
    en = language == "en"
    details = await optional_read(_read_ssh_sign_in_audit(), timeout=1.5)
    if details is None:
        message = (
            "The SSH sign-in audit records are unavailable."
            if en
            else "Zapisy audytu logowań SSH są niedostępne."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    hours, successful, failed = (
        details["window_hours"],
        details["successful"],
        details["failed"],
    )
    lines = [
        (
            f"SSH sign-ins recorded in the last {hours} hours — {successful} successful, {failed} failed."
            if en
            else f"Logowania SSH znalezione w audycie z ostatnich {hours} godzin — udane: {successful}, nieudane: {failed}."
        )
    ]
    if stamp := details["newest_successful_entry_at"]:
        lines.append(
            f"Newest successful entry read — {stamp}."
            if en
            else f"Najnowszy odczytany wpis udanego logowania — {stamp}."
        )
    if stamp := details["newest_failure_batch_at"]:
        lines.append(
            f"Newest failure batch recorded at {stamp}."
            if en
            else f"Najnowszy zbiorczy wpis nieudanych prób zapisano o {stamp}."
        )
    if not details["observation_complete"]:
        lines.append(
            "The records checked were incomplete."
            if en
            else "Odczyt wpisów był częściowy."
        )
    return _reply(operation, " ".join(lines), **details)
