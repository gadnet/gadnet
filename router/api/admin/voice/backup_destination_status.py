import asyncio
import re
import time
from datetime import UTC, datetime
from pathlib import Path

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read, read_runtime_record

_WARNING_PATH = Path("/var/lib/gadnet-backup-warn/status")
_WARNING_RECORD = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (manual|scheduled) (set|unset|unknown) (set|unset|unknown) "
    rb"(confirmed|unconfirmed) (none|written|failed|skipped)\n"
)

_CONFIGURATION = {
    True: ("skonfigurowano", "configured"),
    False: ("brak adresu", "no destination"),
    None: ("stan niedostępny", "status unavailable"),
}


async def backup_destination_snapshot(language: str) -> ExecutionResult:
    from ..routes.backup_config import read_backup_destination_evidence

    en = language == "en"
    operation = "get_backup_destinations"
    destinations = await optional_read(
        asyncio.to_thread(read_backup_destination_evidence), timeout=1.0
    )
    if destinations is None or all(
        row["scheduled_configured"] is None and row["panel_configured"] is None
        for row in destinations.values()
    ):
        message = (
            "The backup destination settings could not be read."
            if en
            else "Nie udało się odczytać ustawień miejsc docelowych kopii."
        )
        return _reply(operation, message, success=False)

    sources = (
        "Scheduled job / Panel record" if en else "Zadanie cykliczne / Zapis panelu"
    )
    lines = [sources + "."]
    for channel, row in destinations.items():
        job = row["scheduled_configured"]
        panel = row["panel_configured"]
        scheduled_text = _CONFIGURATION[job][en]
        panel_text = _CONFIGURATION[panel][en]
        line = f"{channel.upper()} — {scheduled_text} / {panel_text}."
        match = row["destinations_match"]
        if match is False or (job is False and panel is True):
            line += (
                " The panel record differs from the scheduled job setting."
                if en
                else " Zapis panelu różni się od ustawienia zadania cyklicznego."
            )
        lines.append(line)
    lines.append(
        "Transfer and restore results have separate status checks."
        if en
        else "Wynik przesłania i próbę odtworzenia można sprawdzić osobno."
    )
    return _reply(operation, "\n".join(lines), destinations=destinations)


def _read_warning_record(now: float) -> re.Match[bytes] | None:
    for path, origin in (
        (_WARNING_PATH, b"scheduled"),
        (_WARNING_PATH.with_name("manual-status"), b"manual"),
    ):
        try:
            record = read_runtime_record(path, _WARNING_RECORD)
        except OSError:
            continue
        if (
            record is not None
            and record[2] == origin
            and CLOCK_SANITY_FLOOR.timestamp() <= int(record[1]) <= now
        ):
            return record
    return None


async def backup_warning_snapshot(language: str) -> ExecutionResult:
    operation = "get_backup_warning_status"
    en = language == "en"
    now = time.time()
    record = await optional_read(
        asyncio.to_thread(_read_warning_record, now), timeout=0.8
    )
    if record is None:
        message = (
            "The last backup configuration check result is unavailable."
            if en
            else "Brak wyniku ostatniej kontroli konfiguracji kopii zapasowych."
        )
        return _reply(operation, message, success=False)

    finished = int(record[1])
    age = int(now - finished)
    origin, ssh, s3, escrow, audit = (
        value.decode("ascii") for value in record.groups()[1:]
    )
    origin_text = {
        "manual": ("próba ręczna", "manual check"),
        "scheduled": ("kontrola planowa", "scheduled check"),
    }
    checked_at = datetime.fromtimestamp(finished, UTC)
    stamp = checked_at.strftime("%Y-%m-%d %H:%M UTC")
    configured = {"set": True, "unset": False, "unknown": None}
    ssh_text, s3_text = (_CONFIGURATION[configured[value]][en] for value in (ssh, s3))
    lines = [
        (
            f"Backup configuration check on {stamp} ({origin_text[origin][en]})."
            if en
            else f"Kontrola konfiguracji kopii z {stamp} ({origin_text[origin][en]})."
        ),
        f"SSH — {ssh_text}. S3 — {s3_text}.",
    ]
    confirmation = {
        "confirmed": (
            "Operator potwierdził zapis pakietu odzyskiwania.",
            "The operator confirmed storing the recovery bundle.",
        ),
        "unconfirmed": (
            "Brak potwierdzenia zapisu pakietu odzyskiwania.",
            "No acknowledgement of recovery-bundle storage was found.",
        ),
    }
    lines.append(confirmation[escrow][en])
    audit_text = {
        "none": (
            "Kontrola nie zgłosiła ostrzeżeń do dziennika.",
            "The check raised no audit warnings.",
        ),
        "written": (
            "Ostrzeżenia zapisano w dzienniku audytu.",
            "The warnings were written to the audit log.",
        ),
        "failed": (
            "Co najmniej jednego ostrzeżenia nie zapisano w dzienniku audytu.",
            "At least one warning could not be written to the audit log.",
        ),
        "skipped": (
            "Próba ręczna pominęła zapis ostrzeżeń do dziennika.",
            "The manual check skipped writing audit warnings.",
        ),
    }
    lines.append(audit_text[audit][en])
    older = age >= 27 * 3600
    if older:
        lines.append(
            "The record is at least 27 hours old."
            if en
            else "Zapis ma co najmniej 27 godzin."
        )
    return _reply(
        operation,
        "\n".join(lines),
        recorded_at=checked_at.isoformat(),
        age_seconds=age,
        origin=origin,
        ssh_configured=configured[ssh],
        s3_configured=configured[s3],
        escrow_confirmed=escrow == "confirmed",
        audit=audit,
        older_than_expected=older,
    )
