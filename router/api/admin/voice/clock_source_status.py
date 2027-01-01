import asyncio
import re
from ipaddress import ip_address
from pathlib import Path
from typing import TypedDict

from .clock_sync_status import read_chrony_csv
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_CHRONY_CONFIG = Path("/etc/chrony/chrony.conf")
_MAX_CONFIG_BYTES = 65536
_MAX_DISPLAYED_SOURCES = 12
_SOURCE_MODES = {"^": "server", "=": "peer", "#": "reference_clock"}
_SOURCE_STATES = {
    "*": "selected",
    "+": "combined",
    "-": "selectable",
    "x": "rejected_time",
    "~": "variable",
    "?": "not_selectable",
}
_STATE_LABELS = {
    "selected": ("wybrane", "selected"),
    "combined": ("używane pomocniczo", "combined"),
    "selectable": ("dostępne do wyboru", "selectable"),
    "rejected_time": ("odrzucony pomiar czasu", "inconsistent time"),
    "variable": ("zbyt duża zmienność", "too variable"),
    "not_selectable": ("niekwalifikujące się do wyboru", "not selectable"),
}
_AUTH_MODES = {"-": "none", "SK": "symmetric", "NTS": "nts"}


class ClockSource(TypedDict):
    kind: str
    state: str
    address: str | None
    valid_responses: int
    sample_age_seconds: int | None


def _address(raw: str) -> str | None:
    try:
        address = ip_address(raw)
    except ValueError:
        return None
    return str(address) if not address.is_unspecified and "%" not in raw else None


def _parse_source(row: str) -> ClockSource | None:
    fields = row.split(",")
    if len(fields) != 10:
        return None
    mode, raw_state, raw_address, _, _, reach, age, *_ = fields
    kind = _SOURCE_MODES.get(mode)
    state = _SOURCE_STATES.get(raw_state)
    if kind is None or state is None or not re.fullmatch(r"[0-3]?[0-7]{1,2}", reach):
        return None
    if not re.fullmatch(r"[0-9]{1,10}", age):
        return None
    age_seconds = int(age)
    if age_seconds > 0xFFFFFFFF:
        return None
    address = _address(raw_address)
    if kind == "reference_clock" and re.fullmatch(r"[A-Za-z0-9_-]{1,4}", raw_address):
        address = raw_address
    return {
        "kind": kind,
        "state": state,
        "address": address,
        "valid_responses": int(reach, 8).bit_count(),
        "sample_age_seconds": None if age_seconds == 0xFFFFFFFF else age_seconds,
    }


async def _source_observations() -> tuple[list[ClockSource], int] | None:
    stdout = await read_chrony_csv("sources")
    if stdout is None:
        return None
    rows = stdout.decode("ascii").splitlines()
    sources = [source for row in rows if (source := _parse_source(row)) is not None]
    return (sources, len(rows) - len(sources)) if sources or not rows else None


def _source_line(source: ClockSource, en: bool) -> str:
    address = source["address"] or ("unknown address" if en else "nieznany adres")
    replies = source["valid_responses"]
    response_text = (
        f"valid responses or samples {replies}/8"
        if en
        else f"poprawne odpowiedzi lub próbki {replies}/8"
    )
    parts = [f"{address} — {_STATE_LABELS[source['state']][en]}", response_text]
    if (age := source["sample_age_seconds"]) is not None:
        parts.append(
            f"last good sample {age} s ago"
            if en
            else f"ostatni dobry pomiar {age} s temu"
        )
    return ", ".join(parts) + "."


def _clock_reply(operation: str, lines: list[str], details: dict) -> ExecutionResult:
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def clock_source_status(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_clock_sources"
    result = await optional_read(_source_observations(), timeout=1.3)
    if result is None:
        line = (
            "Chrony source readings are unavailable."
            if en
            else "Brak odczytu źródeł czasu z chrony."
        )
        return _clock_reply(operation, [line], {})
    sources, skipped = result
    displayed = sorted(sources, key=lambda source: source["state"] != "selected")[
        :_MAX_DISPLAYED_SOURCES
    ]
    lines = [
        (
            f"Chrony sources — {len(sources)}."
            if en
            else f"Źródła chrony — {len(sources)}."
        )
    ]
    if not any(source["state"] == "selected" for source in sources):
        lines.append(
            "The readable entries show no selected source."
            if en
            else "Brak wybranego źródła w odczytanych wpisach."
        )
    lines.extend(_source_line(source, en) for source in displayed)
    if skipped or len(displayed) < len(sources):
        lines.append(
            "The reply shows a partial list of sources."
            if en
            else "Odpowiedź zawiera część źródeł."
        )
    return _clock_reply(
        operation,
        lines,
        {
            "basis": "chrony_sources",
            "source_count": len(sources),
            "sources": displayed,
            "unrecognized_rows": skipped,
        },
    )


def _saved_nts_settings(raw: bytes) -> dict:
    if len(raw) > _MAX_CONFIG_BYTES:
        return {}
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError:
        return {}
    source_count = nts_count = 0
    additional_files = False
    for line in lines:
        args = line.partition("#")[0].split()
        if not args:
            continue
        if args[0].lower() in {"include", "confdir", "sourcedir"}:
            additional_files = True
        if len(args) >= 2 and args[0].lower() in {"server", "pool", "peer"}:
            source_count += 1
            nts_count += any(option.lower() == "nts" for option in args[2:])
    return {
        "source_directives": source_count,
        "nts_directives": nts_count,
        "additional_files_declared": additional_files,
    }


def _main_nts_settings() -> dict:
    with _CHRONY_CONFIG.open("rb") as stream:
        return _saved_nts_settings(stream.read(_MAX_CONFIG_BYTES + 1))


async def _chronyd_output(*args: str) -> bytes | None:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    code, stdout, _ = await run_command_with_timeout(
        ["/usr/sbin/chronyd", *args], timeout=0.6, quiet_timeout=True
    )
    return stdout if code == 0 else None


async def _saved_nts_observations() -> tuple[dict, dict]:
    main = await optional_read(asyncio.to_thread(_main_nts_settings), timeout=0.3)
    if not main or not main["additional_files_declared"]:
        return main or {}, {}
    stdout = await optional_read(
        _chronyd_output("-p", "-f", str(_CHRONY_CONFIG)), timeout=0.8
    )
    return main, _saved_nts_settings(stdout) if stdout is not None else {}


async def _installed_nts_support() -> bool | None:
    stdout = await _chronyd_output("-v")
    if not stdout:
        return None
    match = re.fullmatch(rb"chronyd \(chrony\) version \S+ \(([^()]+)\)\s*", stdout)
    if match is None:
        return None
    features = match[1].split()
    if (b"+NTS" in features) == (b"-NTS" in features):
        return None
    return b"+NTS" in features


async def _selected_auth_mode() -> str | None:
    observations, stdout = await asyncio.gather(
        optional_read(_source_observations()),
        optional_read(read_chrony_csv("authdata")),
    )
    if observations is None or observations[1] or stdout is None:
        return None
    selected = [
        source["address"]
        for source in observations[0]
        if source["kind"] != "reference_clock" and source["state"] == "selected"
    ]
    if len(selected) != 1 or selected[0] is None:
        return None
    matches = [
        fields[1]
        for row in stdout.decode("ascii").splitlines()
        if len(fields := row.split(",")) == 10 and _address(fields[0]) == selected[0]
    ]
    return _AUTH_MODES.get(matches[0]) if len(matches) == 1 else None


async def clock_nts_status(language: str) -> ExecutionResult:
    en = language == "en"
    (saved, expanded), selected, supported = await asyncio.gather(
        _saved_nts_observations(),
        optional_read(_selected_auth_mode(), timeout=1.3),
        optional_read(_installed_nts_support(), timeout=0.8),
    )
    lines = []
    details: dict = {}
    if supported is not None:
        details["installed_chronyd_supports_nts"] = supported
        pl, english = (
            ("obsługuje", "supports")
            if supported
            else ("nie obsługuje", "lacks support for")
        )
        lines.append(
            f"The installed chronyd build {english} NTS."
            if en
            else f"Zainstalowana kompilacja chronyd {pl} NTS."
        )
    else:
        lines.append(
            "Could not verify NTS support in the installed chronyd build."
            if en
            else "Brak potwierdzenia, czy zainstalowana kompilacja chronyd obsługuje NTS."
        )
    if saved:
        details["saved_main_config"] = saved
    if expanded:
        details["expanded_saved_config"] = expanded
        total, count = expanded["source_directives"], expanded["nts_directives"]
        lines.append(
            f"The expanded chrony configuration enables NTS on {count} of {total} source directives."
            if en
            else f"W rozwiniętej konfiguracji chrony NTS jest ustawione w {count} z {total} dyrektyw źródeł."
        )
        if expanded["additional_files_declared"]:
            lines.append(
                "Some source files are outside this configuration listing."
                if en
                else "Część plików źródeł jest poza tym odczytem konfiguracji."
            )
    elif saved:
        total, count = saved["source_directives"], saved["nts_directives"]
        lines.append(
            f"The main chrony configuration enables NTS on {count} of {total} source directives."
            if en
            else f"W głównym pliku chrony NTS jest ustawione w {count} z {total} dyrektyw źródeł."
        )
        if saved["additional_files_declared"]:
            lines.append(
                "The additional configuration files could not be verified."
                if en
                else "Brak potwierdzonego odczytu dodatkowych plików konfiguracji."
            )
    labels = {
        "none": ("bez uwierzytelniania", "no authentication"),
        "symmetric": ("klucz symetryczny", "symmetric key"),
        "nts": ("NTS", "NTS"),
    }
    if selected is not None:
        details["selected_source_auth_mode"] = selected
        label = labels[selected][en]
        lines.append(
            f"Chrony reports this authentication mode for the selected source — {label}."
            if en
            else f"Tryb uwierzytelniania wybranego źródła według chrony — {label}."
        )
    else:
        lines.append(
            "The authentication mode of the selected source is unavailable."
            if en
            else "Brak odczytu trybu uwierzytelniania wybranego źródła."
        )
    return _clock_reply("get_clock_nts_status", lines, details)
