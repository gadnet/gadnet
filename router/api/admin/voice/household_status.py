import asyncio

from .api_listener_status import observe_household_listener
from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def household_snapshot(language: str) -> ExecutionResult:
    from ...browser.notifications import active_users, is_admin
    from ...core.database import get_db
    from ...onboarding.hosting import household_sign_in_url, onboarding_https_url

    en = language == "en"
    url = onboarding_https_url("/")
    sign_in_url = household_sign_in_url()
    records, listener = await asyncio.gather(
        optional_read(active_users(get_db(), primary_only=True), timeout=1.5),
        observe_household_listener(),
    )
    port = listener.get("listening_port") if listener is not None else None
    details: dict = {
        "configured_portal_url": url,
        "configured_sign_in_url": sign_in_url,
        "listener_status": (
            "listening"
            if port
            else "not_observed" if listener is not None else "unavailable"
        ),
        "listening_port": port,
    }
    lines = [
        (
            f"Configured household portal: {url}."
            if en
            else f"Skonfigurowany adres portalu domowników: {url}."
        ),
        (
            f"Member passkey sign-in: {sign_in_url}."
            if en
            else f"Logowanie domowników kluczem dostępu: {sign_in_url}."
        ),
    ]
    if port:
        lines.append(
            f"GADNET is listening for household connections on TCP port {port}."
            if en
            else f"GADNET nasłuchuje połączeń domowników na porcie TCP {port}."
        )
    elif listener is not None:
        lines.append(
            "The household TCP listener was not observed."
            if en
            else "Nie zaobserwowano nasłuchu TCP portalu domowników."
        )
    else:
        lines.append(
            "The household TCP listener could not be inspected."
            if en
            else "Odczyt stanu nasłuchu TCP portalu domowników jest niedostępny."
        )
    if records is not None:
        count = sum(not is_admin(record) for record in records.values())
        details["active_member_accounts"] = count
        lines.append(
            f"Active member accounts: {count}."
            if en
            else f"Aktywne konta domowników: {count}."
        )
    else:
        lines.append(
            "The member account count is unavailable."
            if en
            else "Liczba kont domowników jest niedostępna."
        )
    lines.append(
        "This check covers the router. Reachability from a member device and sign-in require separate checks."
        if en
        else "Odczyt dotyczy routera. Dostęp z urządzenia domownika i logowanie wymagają osobnego sprawdzenia."
    )
    lines.append(
        "Passkey enrolment links are issued in the Users panel."
        if en
        else "Link do rejestracji klucza dostępu wystawia się w panelu Użytkownicy."
    )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_household_status",
        success=True,
        message=message,
        speech_text=message,
        details=details,
    )
