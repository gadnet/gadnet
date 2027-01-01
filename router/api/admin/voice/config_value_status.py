import re
from typing import Any

from ..models.requests import ALLOWED_CONFIG_KEYS
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@+%\[\]-]{0,95}")
_NUMBER_KEYS = {"system:default_session_duration", "system:max_devices_per_user"}
_TEXT_KEYS = {"system:default_timezone", "ui:theme"}


def _project_value(key: str, stored: Any) -> int | str | list[int | str] | None:
    if key in _NUMBER_KEYS:
        return stored if type(stored) is int and stored >= 0 else None
    if key in _TEXT_KEYS:
        return stored if isinstance(stored, str) and _TOKEN.fullmatch(stored) else None
    if not isinstance(stored, list) or len(stored) > 100:
        return None
    values = []
    for item in stored:
        option = (
            item.get("value")
            if key.startswith("ui:") and isinstance(item, dict)
            else item
        )
        if (type(option) is int and key.startswith("ui:")) or (
            isinstance(option, str) and _TOKEN.fullmatch(option)
        ):
            values.append(option)
        else:
            return None
    return values


async def config_value_snapshot(language: str, target: str | None) -> ExecutionResult:
    from ...infrastructure.configuration.config_store import get_config_store

    en = language == "en"
    operation = "get_config_value"

    def reply(message: str, **details: object) -> ExecutionResult:
        return ExecutionResult(
            action=operation,
            success=bool(details),
            message=message,
            speech_text=message,
            details=details,
        )

    if target is None or target not in ALLOWED_CONFIG_KEYS:
        return reply(
            "Specify an allowed configuration key."
            if en
            else "Podaj obsługiwany klucz konfiguracji."
        )

    async def lookup() -> tuple[Any]:
        return (await get_config_store().get(target, primary_only=True),)

    read = await optional_read(lookup(), timeout=0.8)
    if read is None:
        return reply(
            "The saved configuration could not be read."
            if en
            else "Nie udało się odczytać zapisanej konfiguracji."
        )
    (stored,) = read
    if stored is None:
        return reply(
            f"There is no saved value for {target}."
            if en
            else f"Nie ma zapisanej wartości dla {target}."
        )
    value = _project_value(target, stored)
    if value is None:
        return reply(
            "The saved value has an unsupported format."
            if en
            else "Zapisana wartość ma nieobsługiwany format."
        )
    if isinstance(value, list):
        samples = ", ".join(str(item) for item in value[:5])
        summary = (
            f"{target} — {len(value)} saved values."
            if en
            else f"{target} — liczba zapisanych wartości to {len(value)}."
        )
        return reply(f"{summary} {samples}".strip(), key=target, value=value)
    return reply(f"{target} — {value}.", key=target, value=value)
