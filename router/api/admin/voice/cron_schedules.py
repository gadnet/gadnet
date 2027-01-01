import asyncio
import json
import os
import re
import stat
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TypedDict

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

JOBS = {
    "service_guard": ("nadzór usług", "service guard"),
    "dns_watchdog": ("watchdog DNS", "DNS watchdog"),
    "wireguard": ("kontrola WireGuard", "WireGuard rollback check"),
    "wan_failover": ("monitor awarii WAN", "WAN failover monitor"),
    "updates": ("okno aktualizacji", "update window"),
    "log_sync": ("synchronizacja logów", "log sync"),
    "setup_log_sync": ("synchronizacja logów konfiguracji", "setup log sync"),
    "boot_media": ("kontrola nośnika rozruchowego", "boot media watchdog"),
    "boot_clock": ("zegar rozruchowy", "boot clock refresh"),
    "zone_check": ("kontrola zapory stref", "zone enforcement check"),
    "archive_save": ("zapis archiwum rozruchowego", "boot archive save"),
    "ssh_backup": ("kopia przez SSH", "SSH backup"),
    "s3_backup": ("kopia na S3", "S3 backup"),
    "local_backup": ("lokalna kopia zapasowa", "local backup"),
    "backup_warning": ("kontrola konfiguracji kopii", "backup configuration check"),
    "restore_test": ("test odtworzenia kopii", "backup restore test"),
    "archive_drift": ("kontrola rozbieżności LBU", "LBU drift check"),
    "portal_sessions": ("kontrola sesji portalu", "portal session check"),
    "periodic_15min": ("zadania Alpine co 15 minut", "Alpine quarter-hourly jobs"),
    "periodic_hourly": ("zadania godzinowe Alpine", "Alpine hourly jobs"),
    "periodic_daily": ("zadania dzienne Alpine", "Alpine daily jobs"),
    "periodic_weekly": ("zadania tygodniowe Alpine", "Alpine weekly jobs"),
    "periodic_monthly": ("zadania miesięczne Alpine", "Alpine monthly jobs"),
}
_FIELD = re.compile(r"[0-9*/a-z,-]{1,48}", re.ASCII)
_WEEKDAYS = (
    ("w niedzielę", "on Sunday"),
    ("w poniedziałek", "on Monday"),
    ("we wtorek", "on Tuesday"),
    ("w środę", "on Wednesday"),
    ("w czwartek", "on Thursday"),
    ("w piątek", "on Friday"),
    ("w sobotę", "on Saturday"),
)
_WEEKDAY_NAMES = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


async def _read_projection(*, launches: bool = False) -> dict | None:
    from ...infrastructure.system import privileged

    if privileged._is_dev_host():
        return None
    args = ["--launches"] if launches else []
    raw = await optional_read(
        privileged._run_async("maintenance_schedule", args, None, 2.5), timeout=3.0
    )
    if not raw or len(raw) > 40000:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def _schedule_rows(data: dict, account: str) -> list[list[str]] | None:
    rows = data.get(account)
    if not isinstance(rows, list) or len(rows) > 64:
        return None
    for row in rows:
        if (
            not isinstance(row, list)
            or len(row) != 6
            or not all(isinstance(value, str) for value in row)
            or row[0] not in JOBS
            or not all(_FIELD.fullmatch(value) for value in row[1:])
        ):
            return None
    return rows


def _description(schedule: list[str], en: bool) -> str:
    minute, hour, day, month, weekday = schedule
    if day == month == weekday == "*":
        if minute == hour == "*":
            return "every minute" if en else "co minutę"
        if (
            minute.startswith("*/")
            and minute[2:].isdigit()
            and int(minute[2:]) > 0
            and 60 % int(minute[2:]) == 0
            and hour == "*"
        ):
            return f"every {minute[2:]} min" if en else f"co {minute[2:]} min"
        if minute.isdigit() and hour.isdigit():
            return (
                f"daily at {int(hour):02}:{int(minute):02}"
                if en
                else f"codziennie o {int(hour):02}:{int(minute):02}"
            )
        if minute.isdigit() and hour == "*":
            return (
                f"hourly at minute {minute}" if en else f"co godzinę w minucie {minute}"
            )
        if (
            minute == "0"
            and hour.startswith("*/")
            and hour[2:].isdigit()
            and int(hour[2:]) > 0
            and 24 % int(hour[2:]) == 0
        ):
            return f"every {hour[2:]} h" if en else f"co {hour[2:]} godz."
    if day == month == "*" and minute.isdigit() and hour.isdigit():
        label = None
        if weekday.isdigit() and int(weekday) <= 7:
            label = _WEEKDAYS[int(weekday) % 7]
        elif weekday in _WEEKDAY_NAMES:
            label = _WEEKDAYS[_WEEKDAY_NAMES.index(weekday)]
        if label:
            return f"{label[en]} {'at' if en else 'o'} {int(hour):02}:{int(minute):02}"
    return "cron " + " ".join(schedule)


async def maintenance_schedule_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    operation = "get_maintenance_schedule"
    en = language == "en"
    if target is not None and target not in JOBS:
        return _reply(
            operation,
            "Unknown maintenance job." if en else "Nieznane zadanie konserwacyjne.",
            success=False,
        )
    data = await _read_projection() or {}
    schedules = {
        account: _schedule_rows(data, account) for account in ("root", "gadnet")
    }
    if all(rows is None for rows in schedules.values()):
        return _reply(
            operation,
            (
                "The installed maintenance schedule is unavailable."
                if en
                else "Brak odczytu zainstalowanego harmonogramu konserwacji."
            ),
            success=False,
        )
    entries = [
        {"job": row[0], "schedule": row[1:], "account": account}
        for account, rows in schedules.items()
        for row in rows or ()
        if target is None or row[0] == target
    ]
    lines = [
        (
            "Installed schedules use the router's local time."
            if en
            else "Zainstalowane harmonogramy używają czasu lokalnego routera."
        )
    ]
    lines.extend(
        f"{JOBS[entry['job']][en]} — {_description(entry['schedule'], en)}."
        for entry in entries
    )
    if not entries:
        lines.append(
            "No matching entry in the crontabs that were read."
            if en
            else "W odczytanych crontabach nie znaleziono pasującego wpisu."
        )
    if any(rows is None for rows in schedules.values()):
        lines.append(
            "The schedule read was partial."
            if en
            else "Odczyt harmonogramu jest częściowy."
        )
    return _reply(
        operation,
        "\n".join(lines),
        jobs=entries,
        sources={account: rows is not None for account, rows in schedules.items()},
    )


_LOCAL_LAUNCH_TIME = re.compile(r"[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}")


def _launch_rows(data: dict) -> list[tuple[str, str, time.struct_time]] | None:
    records = data.get("launches")
    if not isinstance(records, list) or len(records) > 2 * len(JOBS):
        return None
    rows = []
    seen = set()
    for row in records:
        if (
            not isinstance(row, list)
            or len(row) != 3
            or not all(isinstance(value, str) for value in row)
        ):
            return None
        job, account, stamp = row
        if (
            job not in JOBS
            or account not in {"root", "gadnet"}
            or (job, account) in seen
            or not _LOCAL_LAUNCH_TIME.fullmatch(stamp)
        ):
            return None
        try:
            date = time.strptime(f"2000-{stamp}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
        rows.append((job, account, date))
        seen.add((job, account))
    return rows


async def maintenance_launch_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    operation = "get_maintenance_launch"
    en = language == "en"
    if target is not None and target not in JOBS:
        return _reply(
            operation,
            "Unknown maintenance job." if en else "Nieznane zadanie konserwacyjne.",
            success=False,
        )
    data = await _read_projection(launches=True) or {}
    file_count, partial = data.get("log_files_read"), data.get("partial")
    rows = _launch_rows(data)
    if (
        type(file_count) is not int
        or not 1 <= file_count <= 6
        or type(partial) is not bool
        or rows is None
    ):
        return _reply(
            operation,
            (
                "The router's cron launch log is unavailable."
                if en
                else "Brak odczytu wpisów o uruchomieniach zadań cron."
            ),
            success=False,
        )
    entries = []
    lines = []
    for job, account, date in rows:
        if target is not None and target != job:
            continue
        entries.append(
            {
                "job": job,
                "account": account,
                "local_time": time.strftime("%m-%d %H:%M:%S", date),
            }
        )
        stamp = time.strftime("%m-%d %H:%M:%S" if en else "%d.%m %H:%M:%S", date)
        lines.append(f"{JOBS[job][en]} ({account}) — {stamp}.")
    if not lines:
        lines.append(
            "No matching launch entry was found in the logs that were read."
            if en
            else "W odczytanych dziennikach brak wpisu o tym uruchomieniu."
        )
    if partial:
        lines.append(
            "The log read was partial." if en else "Odczyt dziennika był częściowy."
        )
    lines.append(
        "These launch entries use the router's local time and contain no exit result."
        if en
        else "Wpisy o uruchomieniu używają lokalnego czasu routera. Wynik wykonania zadania wymaga osobnego odczytu."
    )
    return _reply(
        operation,
        "\n".join(lines),
        launches=entries,
        log_files_read=file_count,
        partial=partial,
        basis="cron_syslog",
    )


_SERVICE_LOGS = (
    "stdout.log",
    "stderr.log",
    "browser-gateway-stdout.log",
    "browser-gateway-stderr.log",
    "worker-stdout.log",
    "worker-stderr.log",
    "enforcer-stdout.log",
    "enforcer-stderr.log",
)


class _ArchiveCounts(TypedDict):
    gzip_files: int
    gzip_bytes: int
    plain_files: int
    plain_bytes: int


def _archive_counts(directory: Path, names: tuple[str, ...]) -> _ArchiveCounts | None:
    if not directory.is_absolute():
        return None
    bases = "|".join(re.escape(name) for name in names)
    pattern = re.compile(rf"(?:{bases})(?:-[0-9]{{8}}|\.[1-9][0-9]{{0,3}})(\.gz)?")
    counts: _ArchiveCounts = {
        "gzip_files": 0,
        "gzip_bytes": 0,
        "plain_files": 0,
        "plain_bytes": 0,
    }
    try:
        if not stat.S_ISDIR(directory.lstat().st_mode):
            return None
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= 1024:
                    return None
                match = pattern.fullmatch(entry.name)
                if match is None:
                    continue
                metadata = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                    continue
                if match[1]:
                    counts["gzip_files"] += 1
                    counts["gzip_bytes"] += metadata.st_size
                else:
                    counts["plain_files"] += 1
                    counts["plain_bytes"] += metadata.st_size
    except OSError:
        return None
    return counts


def _local_log_archives() -> dict[str, _ArchiveCounts | None]:
    from ...core.config import _get_system_value
    from ...infrastructure.logging.audit_logger import _resolve_audit_failover_path

    log_dir = Path(_get_system_value("GADNET_LOG_DIR", ""))
    audit = Path(_resolve_audit_failover_path())
    return {
        "services": _archive_counts(log_dir, _SERVICE_LOGS),
        "audit_failover": _archive_counts(audit.parent, (audit.name,)),
    }


def _archives_line(label: str, counts: _ArchiveCounts | None, en: bool) -> str:
    if counts is None:
        return (
            f"{label} — archive inventory unavailable."
            if en
            else f"{label} — brak odczytu archiwów."
        )
    size = counts["gzip_bytes"] / (1024 * 1024)
    gzip_files = counts["gzip_files"]
    plain_files = counts["plain_files"]
    if en:
        return f"{label} — .gz files: {gzip_files} ({size:.2f} MiB), without .gz: {plain_files}."
    size_pl = f"{size:.2f}".replace(".", ",")
    return f"{label} — pliki .gz: {gzip_files} ({size_pl} MiB), bez .gz: {plain_files}."


def _rotation_schedule(
    data: dict | None, en: bool
) -> tuple[list[str], bool | None, list[list[str]] | None, str | None]:
    if data is None or type(data.get("logrotate")) is not bool:
        message = (
            "The logrotate schedule is unavailable."
            if en
            else "Brak odczytu harmonogramu logrotate."
        )
        return [message], None, None, None
    rows = _schedule_rows(data, "root")
    installed = data["logrotate"]
    schedules = [row[1:] for row in rows or () if row[0] == "periodic_daily"]
    lines = [
        (
            (
                "The daily logrotate executable is installed."
                if en
                else "Zainstalowano dzienne zadanie logrotate."
            )
            if installed
            else (
                "No daily logrotate executable was found."
                if en
                else "Nie wykryto dziennego zadania logrotate."
            )
        )
    ]
    if installed and schedules:
        label = "Daily job schedule" if en else "Harmonogram zadań dziennych"
        lines.append(
            f"{label} — {', '.join(_description(schedule, en) for schedule in schedules)}."
        )
    at = data.get("rotation_state_at")
    checked = None
    if type(at) is int and CLOCK_SANITY_FLOOR.timestamp() <= at <= time.time():
        checked = datetime.fromtimestamp(at, UTC)
        stamp = checked.strftime("%Y-%m-%d %H:%M UTC")
        lines.append(
            f"Logrotate state was last written on {stamp}."
            if en
            else f"Plik stanu logrotate zapisano ostatnio {stamp}."
        )
    else:
        lines.append(
            "No state write time is available."
            if en
            else "Brak czasu zapisu pliku stanu."
        )
    return (
        lines,
        installed,
        schedules if installed and rows is not None else None,
        checked.isoformat() if checked else None,
    )


async def logrotate_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    data, archives = await asyncio.gather(
        _read_projection(),
        optional_read(asyncio.to_thread(_local_log_archives), timeout=0.8),
    )
    lines, installed, schedules, state_written_at = _rotation_schedule(data, en)
    archives = archives or {}
    services = "Service output logs" if en else "Logi wyjściowe usług"
    audit = "Local audit fallback" if en else "Lokalny dziennik awaryjny audytu"
    lines[:0] = [
        _archives_line(services, archives.get("services"), en),
        _archives_line(audit, archives.get("audit_failover"), en),
        (
            "Primary security events are stored in Redis. File counts use archive filenames."
            if en
            else "Główne zdarzenia bezpieczeństwa są w Redisie. Liczby plików wynikają z nazw archiwów."
        ),
    ]
    return _reply(
        "get_logrotate_status",
        "\n".join(lines),
        success=installed is not None
        or any(item is not None for item in archives.values()),
        installed=installed,
        schedules=schedules,
        state_written_at=state_written_at,
        archives={
            "services": archives.get("services"),
            "audit_failover": archives.get("audit_failover"),
        },
    )
