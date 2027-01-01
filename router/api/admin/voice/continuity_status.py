import asyncio
import os
import re
import shutil
import time
from datetime import UTC, datetime
from math import isfinite
from pathlib import Path
from typing import TYPE_CHECKING

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .assistant_models import DIAGNOSTIC_SERVICES
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_runtime_record

if TYPE_CHECKING:
    from ...infrastructure.system.privileged import BootArchiveStagingDetail

_GUARD_MAX_AGE_SECONDS = 180
_SERVICE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_EVICTION_POLICY = re.compile(r"(?:noeviction|(?:allkeys|volatile)-[a-z]{2,12})")
_OPENRC_STATE_DIR = Path("/run/openrc")
_MOUNTS_PATH = Path("/proc/self/mounts")
_SYS_BLOCK_DEVICES = Path("/sys/dev/block")
_LBU_DRIFT_STATUS_PATH = Path("/var/lib/gadnet-lbu-drift/status")
_LBU_DRIFT_RECORD = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (manual|scheduled) (completed|unavailable) (0|[1-9][0-9]{0,11})\n"
)
_LBU_DRIFT_MAX_AGE_SECONDS = 8 * 86400
_BOOT_MEDIA_WATCHDOG_PATH = Path("/run/gadnet-fat-watchdog/status")
_BOOT_MEDIA_WATCHDOG_RECORD = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (idle|window_recent|writer_active|closed|retry|lock_busy|unavailable) (yes|no|unknown)\n"
)
_BOOT_MEDIA_WATCHDOG_OUTCOMES = {
    "idle": ("brak okna wymagającego zamknięcia", "no tracked window needed closing"),
    "window_recent": ("okno zapisu jest jeszcze świeże", "the write window was recent"),
    "writer_active": ("proces nadal zapisywał dane", "a writer was still active"),
    "closed": (
        "pozostawione okno zapisu zostało zamknięte",
        "closed an abandoned write window",
    ),
    "retry": (
        "zamknięcie okna wymaga ponowienia",
        "write window closure needs another attempt",
    ),
    "lock_busy": ("nie udało się uzyskać blokady", "could not acquire the lock"),
    "unavailable": ("kontrola była niedostępna", "the check was unavailable"),
}
_BOOT_MEDIA_MOUNT_STATES = {
    "ro": ("tylko do odczytu", "read-only"),
    "rw": ("do odczytu i zapisu", "read-write"),
    "unmounted": ("niezamontowany", "unmounted"),
}
_LOG_SYNC_STATUS_PATH = Path("/run/gadnet-log-sync/status")
_LOG_SYNC_STATUS = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (copied|skipped|failed) (persistent|volatile|unknown) (0|[1-9][0-9]{0,11})\n"
)
_LOG_SYNC_LABELS = {
    "persistent": (
        "kopiowanie na nośnik zostało zakończone",
        "copy to persistent storage completed",
    ),
    "volatile": ("kopię zapisano w pamięci RAM", "copy saved in RAM"),
    "unknown": (
        "kopiowanie zakończono, typ nośnika jest nieustalony",
        "copy completed, storage type unavailable",
    ),
}
_OPENRC_MARKER_SERVICES = frozenset({"gadnet", "iptables-base", "iptables-zones"})
_LIFECYCLE_SERVICES = frozenset(
    {
        "boot-window-cleanup",
        "first-boot",
        "first-boot-stage2",
        "gadnet-boot-progress",
        "gadnet-dnsmasq-guard",
        "gadnet-initd-sync",
        "gadnet-net-recovery",
        "gadnet-shutdown-commit",
        "gadnet-update-recover",
        "load-bridge-modules",
        "swclock",
    }
)
_HARDWARE_FLAGS = {
    "under_voltage": ("zbyt niskie napięcie", "under-voltage"),
    "freq_capped": ("ograniczona częstotliwość CPU", "CPU frequency capped"),
    "throttled": ("ograniczona wydajność CPU", "CPU throttling"),
    "soft_temp_limit": ("miękki limit temperatury", "soft temperature limit"),
}


def _reply(operation: str, lines: list[str], details: dict) -> ExecutionResult:
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _boot_media_mount_state() -> str | None:
    from ...core.config import _get_system_value

    mount = str(_get_system_value("FAT_BOOT_MOUNT", "/media/mmcblk0p1"))
    escaped_mount = (
        mount.replace("\\", r"\134")
        .replace(" ", r"\040")
        .replace("\t", r"\011")
        .replace("\n", r"\012")
    )
    with _MOUNTS_PATH.open(encoding="utf-8", errors="surrogateescape") as stream:
        mounts = stream.read(256 * 1024 + 1)
    if len(mounts) > 256 * 1024:
        return None
    for row in reversed(mounts.splitlines()):
        fields = row.split()
        if len(fields) >= 4 and fields[1] == escaped_mount:
            mode = fields[3].partition(",")[0]
            return mode if mode in {"ro", "rw"} else None
    return "unmounted"


async def boot_media_watchdog_status(language: str) -> ExecutionResult:
    operation = "get_boot_media_watchdog_status"
    en = language == "en"
    mount, report = await asyncio.gather(
        optional_read(asyncio.to_thread(_boot_media_mount_state), timeout=0.8),
        optional_read(
            asyncio.to_thread(
                read_runtime_record,
                _BOOT_MEDIA_WATCHDOG_PATH,
                _BOOT_MEDIA_WATCHDOG_RECORD,
            ),
            timeout=0.8,
        ),
    )
    lines: list[str] = []
    details: dict = {}
    if mount is None:
        lines.append(
            "The live boot media mount state is unavailable."
            if en
            else "Brak bieżącego odczytu montowania nośnika rozruchowego."
        )
    else:
        label = _BOOT_MEDIA_MOUNT_STATES[mount][en]
        lines.append(
            f"Boot media is currently {label}."
            if en
            else f"Bieżący stan nośnika rozruchowego — {label}."
        )
        details["mount_state"] = mount
    now = time.time()
    if report is None or not CLOCK_SANITY_FLOOR.timestamp() <= int(report[1]) <= now:
        lines.append(
            "The last watchdog report is unavailable."
            if en
            else "Brak zapisu ostatniej kontroli nośnika."
        )
        return _reply(operation, lines, details)

    timestamp = int(report[1])
    age = int(now - timestamp)
    outcome = report[2].decode("ascii")
    degraded = {b"yes": True, b"no": False}.get(report[3])
    older = age >= 180
    result = _BOOT_MEDIA_WATCHDOG_OUTCOMES[outcome][en]
    lines.append(
        f"Last watchdog report {age} s ago — {result}."
        if en
        else f"Ostatnia kontrola nośnika {age} s temu — {result}."
    )
    if degraded:
        lines.append(
            "The watchdog observed a write failure marker."
            if en
            else "Kontrola odnotowała znacznik błędu otwarcia zapisu."
        )
    if older:
        lines.append(
            "The watchdog report is older than expected."
            if en
            else "Zapis kontroli jest starszy niż oczekiwano."
        )
    details["watchdog"] = {
        "recorded_at": datetime.fromtimestamp(timestamp, UTC).isoformat(),
        "age_seconds": age,
        "outcome": outcome,
        "degraded_marker": degraded,
        "older_than_expected": older,
    }
    return _reply(operation, lines, details)


async def lbu_drift_status(language: str) -> ExecutionResult:
    operation = "get_lbu_drift_status"
    en = language == "en"
    record = await optional_read(
        asyncio.to_thread(
            read_runtime_record, _LBU_DRIFT_STATUS_PATH, _LBU_DRIFT_RECORD
        ),
        timeout=0.8,
    )
    now = time.time()
    if record is None or not CLOCK_SANITY_FLOOR.timestamp() <= int(record[1]) <= now:
        message = (
            "The last LBU drift check result is unavailable."
            if en
            else "Brak wyniku ostatniej kontroli rozbieżności LBU."
        )
        return _reply(operation, [message], {})

    finished = int(record[1])
    age = int(now - finished)
    origin = record[2].decode("ascii")
    outcome = record[3].decode("ascii")
    days, seconds = divmod(age, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes = seconds // 60
    trigger = {"manual": ("ręczna", "manual"), "scheduled": ("planowa", "scheduled")}
    label = trigger[origin][en]
    lines = [
        (
            f"Last LBU drift check ({label}) was {days} d {hours} h {minutes} min ago."
            if en
            else f"Ostatnia kontrola rozbieżności LBU ({label}) odbyła się {days} d {hours} godz. {minutes} min temu."
        )
    ]
    older = age >= _LBU_DRIFT_MAX_AGE_SECONDS
    details = {
        "recorded_at": datetime.fromtimestamp(finished, UTC).isoformat(),
        "age_seconds": age,
        "origin": origin,
        "outcome": outcome,
        "older_than_expected": older,
    }
    if outcome == "completed":
        count = int(record[4])
        details["candidate_count"] = count
        lines.append(
            f"Files newer than the LBU manifest and absent from the file list for the next archive — {count}."
            if en
            else f"Liczba plików nowszych niż lista LBU i nieuwzględnionych na liście do kolejnego archiwum — {count}."
        )
    else:
        lines.append(
            "This check ended without a file count."
            if en
            else "Ta kontrola zakończyła się bez ustalenia liczby plików."
        )
    if older:
        lines.append(
            "The record is at least eight days old."
            if en
            else "Zapis ma co najmniej osiem dni."
        )
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=outcome == "completed",
        message=message,
        speech_text=message,
        details=details,
    )


def _read_log_sync_status() -> tuple[int, str, str, int] | None:
    match = read_runtime_record(_LOG_SYNC_STATUS_PATH, _LOG_SYNC_STATUS)
    if match is None:
        return None
    return (
        int(match[1]),
        match[2].decode("ascii"),
        match[3].decode("ascii"),
        int(match[4]),
    )


async def log_sync_status(language: str) -> ExecutionResult:
    operation = "get_log_sync_status"
    en = language == "en"
    recorded = await optional_read(
        asyncio.to_thread(_read_log_sync_status), timeout=0.8
    )
    now = time.time()
    if recorded is None or not CLOCK_SANITY_FLOOR.timestamp() <= recorded[0] <= now:
        message = (
            "The log sync result is unavailable."
            if en
            else "Brak wyniku ostatniej synchronizacji logów."
        )
        return _reply(operation, [message], {})
    finished, outcome, storage, last_persistent = recorded
    if outcome == "copied":
        label = _LOG_SYNC_LABELS[storage][en]
    elif outcome == "skipped":
        label = "skipped" if en else "próbę pominięto"
    else:
        label = "failed" if en else "próba nie powiodła się"
    age = int(now - finished)
    lines = [
        (
            f"Last recorded log sync {age // 60} min ago — {label}."
            if en
            else f"Ostatnia zapisana synchronizacja logów {age // 60} min temu — {label}."
        )
    ]
    details = {
        "recorded_at": datetime.fromtimestamp(finished, UTC).isoformat(),
        "age_seconds": age,
        "outcome": outcome,
        "storage": storage,
    }
    if CLOCK_SANITY_FLOOR.timestamp() <= last_persistent <= finished:
        stamp = datetime.fromtimestamp(last_persistent, UTC)
        details["last_persistent_copy_at"] = stamp.isoformat()
        minutes = int(now - last_persistent) // 60
        lines.append(
            f"Last confirmed copy to persistent storage was {minutes} min ago."
            if en
            else f"Ostatnie potwierdzone kopiowanie na nośnik było {minutes} min temu."
        )
    else:
        lines.append(
            "No persistent copy has been confirmed in this boot."
            if en
            else "Brak potwierdzonej kopii na nośniku od uruchomienia routera."
        )
    return _reply(operation, lines, details)


def _finite(value: object) -> float | None:
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and isfinite(value)
    ):
        return float(value)
    return None


def _flag_list(value: object) -> list[str] | None:
    if isinstance(value, list) and all(
        isinstance(flag, str) and flag in _HARDWARE_FLAGS for flag in value
    ):
        return list(dict.fromkeys(value))
    return None


async def hardware_status(language: str) -> ExecutionResult:
    from ..routes.maintenance import _hardware

    en = language == "en"
    sample = await optional_read(_hardware(), timeout=1.5) or {}
    temperature = _finite(sample.get("temperature_c"))
    warning = _finite(sample.get("temperature_warn_c"))
    critical = _finite(sample.get("temperature_crit_c"))
    lines: list[str] = []
    details: dict = {}
    if temperature is not None:
        details["temperature_c"] = temperature
        lines.append(
            f"CPU temperature is {temperature:.1f} °C."
            if en
            else f"Temperatura procesora wynosi {temperature:.1f} °C."
        )
        if warning is not None and critical is not None and warning <= critical:
            level = "below_warning"
            if temperature >= critical:
                level = "critical"
            elif temperature >= warning:
                level = "warning"
            labels = {
                "below_warning": (
                    "poniżej progu ostrzeżenia",
                    "below the warning threshold",
                ),
                "warning": ("na poziomie ostrzeżenia", "at warning level"),
                "critical": ("na poziomie krytycznym", "at critical level"),
            }
            details.update(
                temperature_warn_c=warning,
                temperature_crit_c=critical,
                temperature_level=level,
            )
            lines.append(
                f"The reading is {labels[level][en]}. Configured thresholds are {warning:g} °C and {critical:g} °C."
                if en
                else f"Wynik jest {labels[level][en]}. Skonfigurowane progi to {warning:g} °C i {critical:g} °C."
            )
    else:
        lines.append(
            "CPU temperature is unavailable."
            if en
            else "Odczyt temperatury procesora jest niedostępny."
        )

    throttle = sample.get("throttle")
    for key, label in (
        ("now", ("Stan według ostatniego odczytu firmware", "Latest firmware reading")),
        ("since_boot", ("Sygnały od uruchomienia", "Flags recorded since boot")),
    ):
        flags = _flag_list(throttle.get(key)) if isinstance(throttle, dict) else None
        if flags is None:
            observed = "unavailable" if en else "brak odczytu"
        else:
            details[f"firmware_flags_{key}"] = flags
            observed = ", ".join(_HARDWARE_FLAGS[flag][en] for flag in flags) or (
                "none of the monitored flags" if en else "brak monitorowanych sygnałów"
            )
        lines.append(f"{label[en]} — {observed}.")
    return _reply("get_hardware_status", lines, details)


async def watchdog_status(language: str) -> ExecutionResult:
    from ..routes.maintenance import _watchdog

    en = language == "en"
    sample = await optional_read(asyncio.to_thread(_watchdog), timeout=1.5) or {}
    details: dict = {}
    lines: list[str] = []
    if type(sample.get("enabled")) is bool:
        details["configured_enabled"] = sample["enabled"]
        label = (
            ("włączony", "enabled") if sample["enabled"] else ("wyłączony", "disabled")
        )
        lines.append(
            f"Hardware watchdog is {label[en]} in configuration."
            if en
            else f"Sprzętowy watchdog jest {label[en]} w konfiguracji."
        )
    if sample.get("available") is True and type(sample.get("armed")) is bool:
        details["feeder_observed"] = sample["armed"]
        labels = {
            True: (
                "Wykryto proces obsługujący sprzętowy watchdog.",
                "A hardware watchdog feeder process was observed.",
            ),
            False: (
                "Brak wykrytego procesu obsługującego watchdog.",
                "No watchdog feeder process was observed.",
            ),
        }
        lines.append(labels[sample["armed"]][en])
        timeout = sample.get("timeout_sec")
        if type(timeout) is int and timeout > 0:
            details["configured_timeout_seconds"] = timeout
            lines.append(
                f"Configured timeout — {timeout} s."
                if en
                else f"Skonfigurowany limit czasu — {timeout} s."
            )
    else:
        lines.append(
            "Watchdog device status is unavailable."
            if en
            else "Stan urządzenia watchdog jest niedostępny."
        )
    return _reply("get_watchdog_status", lines, details)


def _guard_clock(sample: dict, now: float) -> tuple[int, int, dict, bool] | None:
    checked = sample.get("checked_at")
    services = sample.get("services")
    if (
        type(checked) is not int
        or not 0 < checked <= now
        or not isinstance(services, dict)
    ):
        return None
    age = int(now - checked)
    fresh = age < _GUARD_MAX_AGE_SECONDS and sample.get("enabled") is True
    return checked, age, services, fresh


def _guard_history(sample: dict, now: float) -> dict:
    if (clock := _guard_clock(sample, now)) is None:
        return {}
    checked, age, services, fresh = clock
    details: dict = {
        "measurement_age_seconds": age,
        "measurement_fresh": fresh,
    }
    latest = 0
    issues: list[str] = []
    for name, info in services.items():
        if (
            not isinstance(name, str)
            or not _SERVICE_NAME.fullmatch(name)
            or not isinstance(info, dict)
        ):
            continue
        at = info.get("last_restart")
        if type(at) is int and latest < at <= checked:
            latest = at
            details["last_recorded_service_restart"] = {
                "service": name,
                "at": datetime.fromtimestamp(at, UTC).isoformat(),
            }
        if (
            info.get("action") in ("gave_up", "restart_failed")
            or info.get("state") == "unresponsive"
        ):
            issues.append(name)
    if issues and fresh:
        details["services_with_reported_recovery_issues"] = sorted(issues)
    return details


_GUARD_REBOOT_STATES = {
    "none": (
        "Monitor nie zgłosił potrzeby restartu routera przy ostatnim sprawdzeniu.",
        "The guard reported no need to reboot the router at its latest check.",
    ),
    "disabled": (
        "Monitor wykrył problem krytyczny. Automatyczny restart routera był wyłączony.",
        "The guard found a critical issue. Automatic router reboot was disabled.",
    ),
    "blocked_uptime": (
        "Monitor wykrył problem krytyczny. Restart wstrzymał minimalny czas pracy routera.",
        "The guard found a critical issue. The minimum uptime prevented a reboot.",
    ),
    "blocked_interval": (
        "Monitor wykrył problem krytyczny. Restart wstrzymał odstęp między próbami.",
        "The guard found a critical issue. The minimum interval between attempts prevented a reboot.",
    ),
    "rebooting": (
        "Monitor zapisał decyzję o restarcie routera. Wynik restartu jest niepotwierdzony.",
        "The guard recorded a decision to reboot the router. The reboot outcome is unconfirmed.",
    ),
}


def _guard_reboot_details(
    sample: dict, now: float, details: dict, en: bool
) -> list[str]:
    lines: list[str] = []
    enabled = sample.get("reboot_enabled")
    if type(enabled) is bool:
        details["router_reboot_configured_enabled"] = enabled
        pl, english = ("włączony", "enabled") if enabled else ("wyłączony", "disabled")
        lines.append(
            f"Automatic router reboot by the guard is {english} in configuration."
            if en
            else f"Automatyczny restart routera przez monitor jest {pl} w konfiguracji."
        )
    state = sample.get("reboot_state")
    if (
        details.get("measurement_fresh")
        and isinstance(state, str)
        and state in _GUARD_REBOOT_STATES
    ):
        details["router_reboot_decision"] = state
        lines.append(_GUARD_REBOOT_STATES[state][en])
    latest = 0
    for event in sample.get("reboots") or []:
        if not isinstance(event, dict):
            continue
        at = event.get("at")
        if type(at) is int and latest < at <= now:
            latest = at
    if latest:
        stamp = datetime.fromtimestamp(latest, UTC).isoformat()
        details["last_recorded_router_reboot_intent"] = stamp
        lines.append(
            f"Last recorded router reboot intent — {stamp}. The reboot outcome is unconfirmed."
            if en
            else f"Ostatni zapis zamiaru restartu routera — {stamp}. Wynik restartu jest niepotwierdzony."
        )
    elif enabled is not None:
        if sample.get("reboot_log_available") is True:
            lines.append(
                "The guard log contains no valid router reboot intent."
                if en
                else "Dziennik monitora nie zawiera prawidłowego zapisu zamiaru restartu routera."
            )
        else:
            lines.append(
                "The guard router reboot log is unavailable."
                if en
                else "Dziennik restartów routera przez monitor jest niedostępny."
            )
    return lines


async def service_guard_status(language: str) -> ExecutionResult:
    from ..routes.maintenance import _service_guard

    en = language == "en"
    sample = await optional_read(asyncio.to_thread(_service_guard), timeout=1.5) or {}
    now = time.time()
    details = _guard_history(sample, now) if sample.get("available") is True else {}
    lines: list[str] = []
    if type(sample.get("enabled")) is bool:
        details["configured_enabled"] = sample["enabled"]
        label = (
            ("włączony", "enabled") if sample["enabled"] else ("wyłączony", "disabled")
        )
        lines.append(
            f"Service guard is {label[en]} in configuration."
            if en
            else f"Monitor usług jest {label[en]} w konfiguracji."
        )
    if restart := details.get("last_recorded_service_restart"):
        service, stamp = restart["service"], restart["at"]
        lines.append(
            f"Last recorded successful service restart by the guard — {service}, {stamp}."
            if en
            else f"Ostatni zapisany udany restart wykonany przez monitor usług — {service}, {stamp}."
        )
    else:
        lines.append(
            "No confirmed successful service restart in the available records."
            if en
            else "Brak potwierdzonego udanego restartu usługi w dostępnych zapisach."
        )
    if "measurement_age_seconds" in details:
        age = details["measurement_age_seconds"]
        lines.append(
            f"The guard snapshot is {age} s old."
            if en
            else f"Odczyt monitora usług pochodzi sprzed {age} s."
        )
        if sample.get("enabled") is not True:
            lines.append(
                "The guard snapshot is historical."
                if en
                else "Odczyt monitora ma charakter historyczny."
            )
        elif not details["measurement_fresh"]:
            lines.append(
                "The snapshot is too old to describe current service health."
                if en
                else "Odczyt jest zbyt stary, aby opisać bieżący stan usług."
            )
    else:
        lines.append(
            "The guard snapshot is unavailable."
            if en
            else "Zapis kontroli usług jest niedostępny."
        )
    if issues := details.get("services_with_reported_recovery_issues"):
        listed = ", ".join(issues[:5])
        lines.append(
            f"Services with reported issues — {listed}."
            if en
            else f"Usługi, dla których zapisano problemy — {listed}."
        )
    lines.extend(_guard_reboot_details(sample, now, details, en))
    return _reply("get_service_guard_status", lines, details)


_SERVICE_STATES = {
    "running": ("zgłoszono uruchomienie", "reported running"),
    "started": ("uruchomiona", "started"),
    "stopped": ("zatrzymana", "stopped"),
    "starting": ("w trakcie uruchamiania", "starting"),
    "stopping": ("w trakcie zatrzymywania", "stopping"),
    "inactive": ("nieaktywna", "inactive"),
    "crashed": ("zakończyła działanie awarią", "crashed"),
    "not_installed": ("nie jest zainstalowana", "not installed"),
    "unresponsive": ("nie odpowiadała na sondę", "unresponsive to the probe"),
    "unknown": ("stan niedostępny", "state unavailable"),
}
_GUARD_ACTIONS = {
    "none": ("bez restartu", "no restart"),
    "restarted": ("restart zakończony", "restart completed"),
    "restart_failed": ("restart nie powiódł się", "restart failed"),
    "gave_up": ("osiągnięto limit restartów", "restart limit reached"),
}


def _diagnose_guard(
    sample: dict, service: str, now: float, en: bool
) -> tuple[list[str], dict]:
    clock = _guard_clock(sample, now) if sample.get("available") is True else None
    if clock is None or not isinstance(info := clock[2].get(service), dict):
        message = (
            "The guard has no available record for this service."
            if en
            else "Monitor nie ma dostępnego zapisu dla tej usługi."
        )
        return [message], {}
    checked, age, _, fresh = clock
    details: dict = {"age_seconds": age, "fresh": fresh}
    lines = [
        (
            f"Guard observation: {age} s old."
            if en
            else f"Wiek odczytu monitora wynosi {age} s."
        )
    ]
    if type(restarted := info.get("last_restart")) is int and 0 < restarted <= checked:
        stamp = datetime.fromtimestamp(restarted, UTC).isoformat(timespec="seconds")
        details["last_recorded_restart"] = stamp
        lines.append(
            f"Last successful restart recorded by the guard — {stamp}."
            if en
            else f"Ostatni zapisany udany restart przez monitor — {stamp}."
        )
    else:
        lines.append(
            "The record has no confirmed successful restart."
            if en
            else "Zapis nie zawiera potwierdzonego udanego restartu."
        )
    if not fresh:
        lines.append(
            "The guard observation is historical."
            if en
            else "Odczyt monitora ma charakter historyczny."
        )
        return lines, details
    if isinstance(state := info.get("state"), str) and state in _SERVICE_STATES:
        details["state_before_action"] = state
        lines.append(
            f"State before guard action — {_SERVICE_STATES[state][en]}."
            if en
            else f"Stan przed działaniem monitora — {_SERVICE_STATES[state][en]}."
        )
    if isinstance(action := info.get("action"), str) and action in _GUARD_ACTIONS:
        details["action"] = action
        lines.append(
            f"Guard action — {_GUARD_ACTIONS[action][en]}."
            if en
            else f"Działanie monitora — {_GUARD_ACTIONS[action][en]}."
        )
    attempts = info.get("restarts_last_hour")
    if type(attempts) is int and attempts >= 0:
        details["restart_attempts_last_hour"] = attempts
        lines.append(
            f"Restart attempts in the hour before the guard observation — {attempts}."
            if en
            else f"Liczba prób restartu w godzinie poprzedzającej odczyt monitora — {attempts}."
        )
    return lines, details


async def _named_service_state(service: str) -> str:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout
    from .security_status import _read_openrc_service_state

    if service in _OPENRC_MARKER_SERVICES:
        state = "unknown"
        for marker in ("starting", "stopping", "started", "inactive"):
            try:
                present = (_OPENRC_STATE_DIR / marker / service).is_symlink()
            except OSError:
                break
            if present:
                state = marker
                break
    elif service == "hostapd":
        from ...network.wireless.wifi_config import wifi_config_manager

        state = await optional_read(wifi_config_manager.hostapd_rc_status(timeout=1.5))
    else:
        state = await _read_openrc_service_state(service, detailed=True)
    if state is not None and state in _SERVICE_STATES and state != "unknown":
        return state
    installed = await optional_read(
        run_command_with_timeout(["/sbin/rc-service", "--exists", service], timeout=0.5)
    )
    return (
        "not_installed"
        if installed is not None and installed[0] in (1, 255)
        else "unknown"
    )


async def service_diagnostics_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ..routes.maintenance import _service_guard

    en = language == "en"
    operation = "get_service_diagnostics"
    service = DIAGNOSTIC_SERVICES.get((target or "").strip().casefold())
    if service is None:
        message = (
            "Choose a supported service by name, such as Redis, dnsmasq, or gadnet-worker."
            if en
            else "Podaj obsługiwaną nazwę usługi, np. Redis, dnsmasq lub gadnet-worker."
        )
        return _reply(operation, [message], {})
    runtime, guard = await asyncio.gather(
        _named_service_state(service),
        optional_read(asyncio.to_thread(_service_guard), timeout=0.8),
    )
    if service in _LIFECYCLE_SERVICES and runtime == "running":
        runtime = "started"
    lines = [f"{service} · OpenRC — {_SERVICE_STATES[runtime][en]}."]
    if service in _OPENRC_MARKER_SERVICES:
        lines.append(
            "This read uses the OpenRC service record. Service health requires a separate check."
            if en
            else "Odczyt pochodzi z rejestru OpenRC. Sprawność usługi wymaga osobnego sprawdzenia."
        )
    elif service in _LIFECYCLE_SERVICES:
        lines.append(
            "This unit runs during boot or shutdown. The status shows its OpenRC state."
            if en
            else "Ta jednostka wykonuje zadania przy starcie lub zamykaniu. Odczyt pokazuje jej stan w OpenRC."
        )
    elif service == "crond":
        lines.append(
            "This reports the cron daemon. Job schedules and results require separate evidence."
            if en
            else "To stan usługi cron. Harmonogram i wyniki poszczególnych zadań wymagają osobnego sprawdzenia."
        )
    guard_lines, observed = _diagnose_guard(guard or {}, service, time.time(), en)
    if runtime == "unknown" and not observed:
        return _reply(operation, lines + guard_lines, {})
    details = {"service": service, "openrc_state": runtime, "service_guard": observed}
    return _reply(operation, lines + guard_lines, details)


async def router_memory_status(language: str) -> ExecutionResult:
    from ...monitoring.system_info import system_info_collector

    en = language == "en"
    operation = "get_router_memory_status"
    sample = await optional_read(system_info_collector.get_memory_info(), timeout=0.8)
    sample = sample or {}
    total = _finite(sample.get("total_gb"))
    available = _finite(sample.get("free_gb"))
    used_percent = _finite(sample.get("usage_percent"))
    if (
        total is None
        or total <= 0
        or available is None
        or not 0 <= available <= total
        or used_percent is None
        or not 0 <= used_percent <= 100
    ):
        message = (
            "Host RAM is unavailable." if en else "Odczyt RAM routera jest niedostępny."
        )
        return _reply(operation, [message], {})
    message = (
        f"Router RAM — {available:g} GiB available out of {total:g} GiB. Usage — {used_percent:g}%."
        if en
        else f"RAM routera — dostępne {available:g} GiB z {total:g} GiB. Użycie — {used_percent:g}%."
    )
    return _reply(
        operation,
        [message],
        {"total_gib": total, "available_gib": available, "used_percent": used_percent},
    )


def _update_staging_free_bytes(path: str) -> int:
    from ...updates.disk_space import existing_ancestor

    return shutil.disk_usage(existing_ancestor(Path(path))).free


def _root_sd_card_layout() -> dict[str, int] | None:
    try:
        device = Path("/").stat().st_dev
        partition = (
            _SYS_BLOCK_DEVICES / f"{os.major(device)}:{os.minor(device)}"
        ).resolve(strict=True)
        card = partition.parent
        if (card / "device/type").read_text().strip() != "SD":
            return None
        start = int((partition / "start").read_text())
        size = int((partition / "size").read_text())
        capacity = int((card / "size").read_text())
    except (AttributeError, OSError, ValueError):
        return None
    if start < 0 or size <= 0 or start + size > capacity:
        return None
    return {
        "capacity_bytes": capacity * 512,
        "system_partition_bytes": size * 512,
        "bytes_after_system_partition": (capacity - start - size) * 512,
    }


async def router_storage_status(language: str) -> ExecutionResult:
    from ...core.config import get_config
    from ...updates.disk_space import reserve_bytes
    from .backup_storage import backup_footprint

    en = language == "en"
    operation = "get_router_storage_status"
    root, staging_free, backups, sd_card = await asyncio.gather(
        optional_read(asyncio.to_thread(shutil.disk_usage, "/"), timeout=0.8),
        optional_read(
            asyncio.to_thread(
                _update_staging_free_bytes, get_config().updates.STAGING_DIR
            ),
            timeout=0.8,
        ),
        optional_read(asyncio.to_thread(backup_footprint), timeout=0.8),
        optional_read(asyncio.to_thread(_root_sd_card_layout), timeout=0.8),
    )
    gib = 1024**3
    lines: list[str] = []
    details: dict = {}
    if root is None or root.total <= 0:
        lines.append(
            "Root filesystem capacity is unavailable."
            if en
            else "Brak odczytu pojemności systemu plików /."
        )
    else:
        details["root"] = {"total_bytes": root.total, "free_bytes": root.free}
        lines.append(
            f"Root filesystem — {root.free / gib:.2f} GiB free out of {root.total / gib:.2f} GiB."
            if en
            else f"System plików / — {root.free / gib:.2f} GiB wolnego z {root.total / gib:.2f} GiB."
        )
    if sd_card is None:
        lines.append(
            "The root SD card layout could not be verified."
            if en
            else "Brak potwierdzonego układu karty SD z systemem plików /."
        )
    else:
        details["sd_card"] = sd_card
        capacity = sd_card["capacity_bytes"] / gib
        partition = sd_card["system_partition_bytes"] / gib
        tail = sd_card["bytes_after_system_partition"]
        lines.append(
            f"SD card capacity — {capacity:.2f} GiB. System partition — {partition:.2f} GiB."
            if en
            else f"Pojemność karty SD — {capacity:.2f} GiB. Partycja systemowa — {partition:.2f} GiB."
        )
        lines.append(
            (
                "The system partition reaches the end of the card."
                if en
                else "Partycja systemowa sięga końca karty."
            )
            if tail == 0
            else (
                f"The card extends {tail / 1024**2:.2f} MiB beyond the system partition."
                if en
                else f"Za partycją systemową karta ma jeszcze {tail / 1024**2:.2f} MiB."
            )
        )
    if staging_free is None:
        lines.append(
            "Free space on the update download filesystem is unavailable."
            if en
            else "Brak odczytu wolnego miejsca w obszarze pobierania aktualizacji."
        )
    else:
        reserve = reserve_bytes()
        headroom = max(0, staging_free - reserve)
        details["update_staging"] = {
            "free_bytes": staging_free,
            "reserve_bytes": reserve,
            "headroom_bytes": headroom,
        }
        lines.append(
            f"Update download filesystem — {staging_free / gib:.2f} GiB free. After the configured reserve, {headroom / gib:.2f} GiB remain for downloads."
            if en
            else f"Obszar pobierania aktualizacji — {staging_free / gib:.2f} GiB wolnego. Po uwzględnieniu rezerwy na pobranie pozostaje {headroom / gib:.2f} GiB."
        )
    if backups is None:
        lines.append(
            "The local database backup inventory is unavailable."
            if en
            else "Brak odczytu lokalnych kopii bazy danych."
        )
    else:
        details["database_backups"] = backups
        lines.extend(_backup_footprint_lines(backups, en))
    return _reply(operation, lines, details)


def _backup_footprint_lines(backups: dict, en: bool) -> list[str]:
    count = backups["snapshot_count"]
    allocated = backups["allocated_bytes"]
    if allocated is None:
        size = (
            "allocated disk space unavailable"
            if en
            else "brak odczytu zajętego miejsca"
        )
    else:
        size = f"{allocated / 1024**3:.2f} GiB"
    location = {
        True: ("na systemie plików /", "on the root filesystem"),
        False: ("na osobnym systemie plików", "on a separate filesystem"),
        None: (
            "przynależność do systemu plików / niepotwierdzona",
            "root filesystem match unverified",
        ),
    }[backups["on_root_filesystem"]][en]
    days = backups["retention_days"]
    expired = backups["snapshots_older_than_retention"]
    return [
        (
            f"Encrypted database snapshots — {count}, {size} {location}."
            if en
            else f"Zaszyfrowane migawki bazy — {count}, {size} {location}."
        ),
        (
            f"Snapshots older than the {days}-day retention period — {expired}."
            if en
            else f"Migawki starsze niż {days} dni według retencji — {expired}."
        ),
    ]


_BOOT_CONFIGURATION_MESSAGES = {
    "match": (
        "Bieżący plik ustawień system.conf jest identyczny z kopią w archiwum rozruchowym.",
        "The current system.conf settings file exactly matches its copy in the boot archive.",
    ),
    "different": (
        "Kopia system.conf w archiwum rozruchowym różni się od bieżącego pliku ustawień.",
        "The system.conf copy in the boot archive differs from the current settings file.",
    ),
    "missing": (
        "W archiwum rozruchowym brakuje pliku ustawień system.conf.",
        "The system.conf settings file is missing from the boot archive.",
    ),
    "busy": (
        "Porównywanie konfiguracji już trwa. Spróbuj ponownie za chwilę.",
        "A configuration comparison is already running. Try again shortly.",
    ),
    "unavailable": (
        "Nie udało się potwierdzić zgodności bieżącego pliku system.conf z archiwum rozruchowym.",
        "The current system.conf could not be verified against the boot archive.",
    ),
}


async def boot_configuration_status(language: str) -> ExecutionResult:
    from ...infrastructure.system.privileged import priv_boot_configuration_status_async

    state = await priv_boot_configuration_status_async()
    message = _BOOT_CONFIGURATION_MESSAGES[state][language == "en"]
    return ExecutionResult(
        action="get_configuration_persistence",
        success=state in {"match", "different", "missing"},
        message=message,
        speech_text=message,
        details={"state": state},
    )


async def boot_archive_staging_status(language: str) -> ExecutionResult:
    from ...infrastructure.system.privileged import (
        BootArchiveStagingDetail,
        priv_boot_archive_staging_async,
        priv_boot_archive_staging_detail_async,
    )

    en = language == "en"
    operation = "get_boot_archive_staging"
    detail = await priv_boot_archive_staging_detail_async()
    measured = detail[:3] if isinstance(detail, BootArchiveStagingDetail) else detail
    if measured is None:
        measured = await priv_boot_archive_staging_async()
    if measured == "busy":
        return _reply(
            operation,
            [
                (
                    "A signed boot archive operation is in progress. Check the available staging space when it finishes."
                    if en
                    else "Trwa operacja na podpisanym archiwum rozruchowym. Sprawdź wolne miejsce po jej zakończeniu."
                )
            ],
            {"staging_busy": True},
        )
    if measured is None:
        return _reply(
            operation,
            [
                (
                    "Boot archive staging space could not be measured."
                    if en
                    else "Nie udało się odczytać miejsca na przygotowanie archiwum rozruchowego."
                )
            ],
            {},
        )
    size, available, minimum = measured
    shortfall = max(0, minimum - available)
    ram_route = (
        isinstance(detail, BootArchiveStagingDetail) and detail.ram_staging_route
    )
    lines = [
        (
            f"The staging disk has {available / 1024:.1f} MiB free. The router requires {minimum / 1024:.1f} MiB there to keep the disk fallback available when preparing the boot archive in RAM."
            if en
            else f"Na dysku do przygotowania archiwum jest {available / 1024:.1f} MiB wolnego. Router wymaga tam {minimum / 1024:.1f} MiB, żeby mieć zapas na dysku także przy pakowaniu w RAM."
        )
    ]
    if ram_route:
        lines[0] = (
            f"The archive is eligible for RAM staging. The disk reserve is {minimum / 1024:.1f} MiB, with {available / 1024:.1f} MiB free. The save will recheck both."
            if en
            else f"Archiwum kwalifikuje się do pakowania w RAM. Zapas na dysku wynosi {minimum / 1024:.1f} MiB, a dostępne jest {available / 1024:.1f} MiB. Zapis sprawdzi oba warunki ponownie."
        )
    if shortfall:
        missing = (
            f"{shortfall / 1024:.1f} MiB" if shortfall >= 1024 else f"{shortfall} KiB"
        )
        lines.append(
            f"Additional space required — {missing}." if en else f"Brakuje {missing}."
        )
    else:
        lines.append(
            "This check passes. The completed package must also fit on the boot medium."
            if en
            else "Ten próg jest spełniony. Gotowe archiwum musi jeszcze zmieścić się na nośniku rozruchowym."
        )
    speech_text = " ".join(lines)
    details = {
        "archive_bytes": size,
        "staging_free_kib": available,
        "minimum_staging_kib": minimum,
        "shortfall_kib": shortfall,
        "staging_check_passed": available >= minimum,
    }
    if isinstance(detail, BootArchiveStagingDetail):
        extra_lines, extra_details = _boot_archive_staging_thresholds(detail, en)
        lines.extend(extra_lines)
        details.update(extra_details)
        details["ram_staging_route"] = detail.ram_staging_route
    return ExecutionResult(
        action=operation,
        success=True,
        message="\n".join(lines),
        speech_text=speech_text,
        details=details,
    )


def _boot_archive_staging_thresholds(
    detail: "BootArchiveStagingDetail", en: bool
) -> tuple[list[str], dict[str, int | bool]]:
    boot = detail.boot_free_kib / 1024
    archive = detail.archive_bytes / (1024 * 1024)
    ram_max = detail.ram_max_archive_kib / 1024
    ram_available = detail.mem_available_kib / 1024
    ram_min = detail.ram_min_available_kib / 1024
    archive_over_limit = detail.archive_bytes > detail.ram_max_archive_kib * 1024
    archive_threshold = (
        (
            "Obecne archiwum przekracza limit pakowania w RAM",
            "The current archive exceeds the RAM staging size limit",
        )
        if archive_over_limit
        else (
            "Obecne archiwum mieści się w limicie pakowania w RAM",
            "The current archive is within the RAM staging size limit",
        )
    )[en]
    return [
        (
            f"Boot partition free space: {boot:.1f} MiB."
            if en
            else f"Wolne miejsce na partycji rozruchowej: {boot:.1f} MiB."
        ),
        f"{archive_threshold} ({archive:.1f} MiB, limit {ram_max:.1f} MiB).",
        (
            f"Available RAM: {ram_available:.1f} MiB. Minimum for RAM staging: {ram_min:.1f} MiB."
            if en
            else f"Dostępny RAM: {ram_available:.1f} MiB. Minimum do pakowania w RAM: {ram_min:.1f} MiB."
        ),
    ], {
        "boot_free_kib": detail.boot_free_kib,
        "mem_available_kib": detail.mem_available_kib,
        "ram_max_archive_kib": detail.ram_max_archive_kib,
        "ram_min_available_kib": detail.ram_min_available_kib,
        "archive_over_ram_limit": archive_over_limit,
        "ram_below_staging_minimum": detail.mem_available_kib
        < detail.ram_min_available_kib,
    }


async def redis_memory_status(language: str) -> ExecutionResult:
    from ..routes.maintenance import _database

    en = language == "en"
    sample = await optional_read(_database(), timeout=1.5) or {}
    operation = "get_redis_memory_status"
    used = sample.get("used_bytes")
    if sample.get("available") is not True or type(used) is not int or used < 0:
        message = (
            "Redis memory usage is unavailable."
            if en
            else "Odczyt pamięci Redis jest niedostępny."
        )
        return _reply(operation, [message], {})

    used_mib = used / 1024**2
    details: dict = {"used_bytes": used}
    lines = [
        (
            f"Redis is using {used_mib:.1f} MiB."
            if en
            else f"Redis używa {used_mib:.1f} MiB."
        )
    ]
    limit = sample.get("max_bytes")
    if type(limit) is not int or limit < 0:
        lines.append(
            "The Redis maxmemory value is unavailable."
            if en
            else "Brak odczytu limitu pamięci Redis."
        )
    elif limit == 0:
        details["max_bytes"] = 0
        lines.append(
            "Redis reports no maxmemory limit (zero)."
            if en
            else "Redis zgłasza wyłączony limit maxmemory (wartość zero)."
        )
    else:
        percent = round(used * 100.0 / limit, 1)
        details.update(max_bytes=limit, percent_of_limit=percent)
        lines.append(
            f"Usage is {percent:g}% of the {limit / 1024**2:.1f} MiB Redis limit."
            if en
            else f"To {percent:g}% limitu Redis wynoszącego {limit / 1024**2:.1f} MiB."
        )
        threshold = _finite(sample.get("alert_percent"))
        if threshold is not None and threshold > 0:
            details["alert_threshold_percent"] = threshold
            if percent >= threshold:
                lines.append(
                    f"Usage has reached the configured alert threshold of {threshold:g}%."
                    if en
                    else f"Użycie osiągnęło skonfigurowany próg alertu {threshold:g}%."
                )
    policy = sample.get("policy")
    if isinstance(policy, str) and _EVICTION_POLICY.fullmatch(policy):
        details["eviction_policy"] = policy
    evicted = sample.get("evicted_keys")
    if type(evicted) is int and evicted >= 0:
        details["evicted_keys"] = evicted
        lines.append(
            f"The cumulative eviction counter is {evicted}."
            if en
            else f"Redis zgłasza {evicted} kluczy usuniętych w ramach zwalniania pamięci."
        )
    else:
        lines.append(
            "The eviction counter is unavailable."
            if en
            else "Licznik kluczy usuniętych w ramach zwalniania pamięci jest niedostępny."
        )
    return _reply(operation, lines, details)


async def configuration_save_status(language: str) -> ExecutionResult:
    from ...updates.commit_status import read_commit_observation
    from ..routes.maintenance import read_persistence_status
    from .operations_status import latest_archive_commit_audit

    operation = "get_configuration_save_status"
    en = language == "en"
    sample_result, attempt = await asyncio.gather(
        optional_read(read_persistence_status(), timeout=1.5),
        optional_read(asyncio.to_thread(read_commit_observation), timeout=0.5),
    )
    sample = sample_result or {}
    attempt_source = "runtime"
    if attempt is None:
        attempt = await optional_read(latest_archive_commit_audit(), timeout=0.6)
        attempt_source = "audit"
    modified = sample.get("last_commit")
    now = time.time()
    details: dict = {}
    if (
        sample.get("available") is True
        and type(modified) is int
        and 0 < modified <= now
    ):
        stamp = datetime.fromtimestamp(modified, UTC).isoformat()
        details.update(
            archive_modified_at=stamp, archive_age_seconds=int(now - modified)
        )
        lines = [
            (
                f"The latest boot configuration archive found was modified at {stamp}."
                if en
                else f"Najnowsze znalezione archiwum konfiguracji startowej zmodyfikowano {stamp}."
            )
        ]
    else:
        lines = [
            (
                "The boot configuration archive's modification date is unavailable."
                if en
                else "Data modyfikacji archiwum konfiguracji startowej jest niedostępna."
            )
        ]
    if attempt is not None and 0 < attempt.timestamp <= now:
        at = datetime.fromtimestamp(attempt.timestamp, UTC).isoformat(
            timespec="seconds"
        )
        details["update_commit"] = {
            "state": attempt.state,
            "observed_at": at,
            "source": attempt_source,
        }
        label = {
            "pending": ("oczekujące zlecenie zapisu", "a pending save request"),
            "ok": ("potwierdzenie zapisu", "a save acknowledgement"),
            "failed": (
                "błąd zgłoszony przez usługę zapisu",
                "a failure reported by the save service",
            ),
        }[attempt.state][en]
        if attempt_source == "audit":
            lines.append(
                f"The recent update audit records {label} at {at}."
                if en
                else f"W ostatnich wpisach audytu aktualizacji odnotowano {label} o {at}."
            )
        else:
            lines.append(
                f"The update save handler shows {label} at {at}."
                if en
                else f"Mechanizm zapisu aktualizacji zgłasza {label} z {at}."
            )
    else:
        lines.append(
            "The update archive save outcome is unavailable."
            if en
            else "Brak odczytu wyniku zapisu archiwum po aktualizacji."
        )
    if details:
        lines.append(
            "Whether the archive includes the current configuration remains unverified."
            if en
            else "Zgodność archiwum z bieżącą konfiguracją pozostaje niezweryfikowana."
        )
    return _reply(operation, lines, details)
