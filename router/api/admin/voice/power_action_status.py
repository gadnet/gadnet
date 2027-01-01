from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

_PHASE = {
    "flushing": ("Trwa zapisywanie danych", "The router is saving data"),
    "flushed": ("Zakończono próbę zapisu danych", "The save attempt ended"),
    "powering_off": (
        "Polecenie przekazano do systemu",
        "The power command was submitted",
    ),
    "aborted": ("Operację przerwano", "The power action was aborted"),
}
_ACTION = {"shutdown": ("Wyłączenie", "Shutdown"), "reboot": ("Restart", "Reboot")}
_STEPS = {
    "db_backup": ("Kopia bazy do pliku", "Database file backup"),
    "redis_snapshot": ("Migawka Redisa", "Redis snapshot"),
    "lbu_commit": ("Archiwum startowe", "Boot configuration archive"),
}
_RESULT = {
    True: ("potwierdzono", "confirmed"),
    False: ("brak potwierdzenia zapisu", "save unconfirmed"),
    None: ("brak wyniku", "result unavailable"),
}


async def _read_status() -> dict:
    from ..routes.system_control import read_power_action_status

    return read_power_action_status()


async def power_action_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_power_action_status"
    state = await optional_read(_read_status())
    phase = state.get("phase") if state is not None else None
    if phase == "idle":
        message = (
            "The current GADNET process has no recorded shutdown or reboot."
            if en
            else "Bieżący proces GADNET nie ma zapisu wyłączenia ani restartu."
        )
        return _reply(operation, message, phase=phase)
    if state is None or phase not in _PHASE or state.get("action") not in _ACTION:
        message = (
            "The current power action status is unavailable."
            if en
            else "Stan bieżącej operacji zasilania jest niedostępny."
        )
        return _reply(operation, message, success=False)

    action = state["action"]
    flush = state.get("flush")
    results = {}
    lines = [f"{_ACTION[action][en]} — {_PHASE[phase][en]}."]
    if phase != "flushing":
        for key, label in _STEPS.items():
            saved = flush.get(key) if isinstance(flush, dict) else None
            result = saved if type(saved) is bool else None
            results[key] = result
            lines.append(f"{label[en]} — {_RESULT[result][en]}.")
    if phase == "powering_off":
        lines.append(
            "The router reports command submission. Confirm completion on the device."
            if en
            else "Router zgłosił przekazanie polecenia. Zakończenie operacji potwierdź na urządzeniu."
        )
    return _reply(operation, " ".join(lines), action=action, phase=phase, flush=results)
