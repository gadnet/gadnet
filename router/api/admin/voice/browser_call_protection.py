from ...browser import call_state
from .account_status import _read_account
from .dispatcher import ExecutionResult
from .status_sources import optional_read


def _router_status(enabled: bool, language: str) -> str:
    if language == "pl":
        switch = "włączona" if enabled else "wyłączona"
        return f"Ochrona rozmów na routerze jest {switch}."
    switch = "enabled" if enabled else "disabled"
    return f"Call protection on the router is {switch}."


async def call_protection_settings(language: str) -> ExecutionResult:
    enabled = call_state.enabled()
    pulse = call_state.pulse_seconds()
    window = call_state.pulse_status_window_seconds()
    refresh = call_state.REFRESH_SECONDS
    schedule = (
        f"Zgłoszenie jest oczekiwane co {pulse} s, a odświeżenie stanu trwającej rozmowy co {refresh} s. "
        f"Próg nieaktualnego zgłoszenia wynosi {window} s."
        if language == "pl"
        else f"A report is expected every {pulse} seconds and an ongoing call update every "
        f"{refresh} seconds. The stale report threshold is {window} seconds."
    )
    message = f"{_router_status(enabled, language)} {schedule}"
    return ExecutionResult(
        action="get_call_protection_settings",
        success=True,
        message=message,
        speech_text=message,
        details={
            "enabled": enabled,
            "pulse_seconds": pulse,
            "refresh_seconds": refresh,
            "stale_after_seconds": window,
        },
    )


async def account_call_protection_snapshot(
    username: str, language: str
) -> ExecutionResult:
    account = await optional_read(_read_account(username), timeout=0.5)
    pl = language == "pl"
    enabled = call_state.enabled()
    details: dict = {"enabled": enabled}
    lines = [f"{username}.", _router_status(enabled, language)]
    success = False
    if account is None:
        lines.append("Konto jest niedostępne." if pl else "The account is unavailable.")
    elif not account.get("is_active", not account.get("disabled")):
        details["account_active"] = False
        lines.append("Konto jest wyłączone." if pl else "The account is disabled.")
        success = True
    else:
        details["account_active"] = True
        summary = await optional_read(
            call_state.indexed_protection_summary(
                username, str(account.get("uuid") or username)
            ),
            timeout=1.5,
        )
        if summary is None:
            lines.append(
                "Odczyt zgłoszeń sparowanych przeglądarek jest niedostępny."
                if pl
                else "Reports from paired browsers are unavailable."
            )
        else:
            success = True
            details.update(summary)
            window = call_state.pulse_status_window_seconds()
            details["stale_after_seconds"] = window
            paired = summary["paired_browsers"]
            recent, stale, unconfirmed = (
                summary[key] for key in ("recent", "stale", "unconfirmed")
            )
            if paired:
                lines.append(
                    f"Sparowane przeglądarki: {paired}. Zgłoszenie ochrony w ostatnich {window} s: {recent}, starsze: {stale}, brak potwierdzenia: {unconfirmed}."
                    if pl
                    else f"Paired browsers: {paired}. Protection reports within {window} seconds: {recent}, older: {stale}, unconfirmed: {unconfirmed}."
                )
            else:
                lines.append(
                    "Brak sparowanych przeglądarek."
                    if pl
                    else "No paired browsers were found."
                )
            if (age := summary.get("latest_report_age_seconds")) is not None:
                lines.append(
                    f"Ostatnie zgłoszenie ochrony było {age} s temu."
                    if pl
                    else f"The latest protection report was {age} seconds ago."
                )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_account_call_protection",
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )
