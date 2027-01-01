import asyncio

from .account_status import _read_account
from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def browser_posture_snapshot(language: str) -> ExecutionResult:
    from ...browser.posture import policy, selection

    requirements = policy()
    chosen = await optional_read(selection(confirmed=True), timeout=1.5)
    details: dict = {"requirements": requirements}
    pl = language == "pl"
    if chosen is None:
        scope = (
            "Brak potwierdzonego odczytu przypisań kontroli GADNET Browser."
            if pl
            else "The saved GADNET Browser security check assignments are unavailable."
        )
    else:
        users, devices = len(set(chosen.users)), len(chosen.devices)
        details.update(configured_user_count=users, configured_device_count=devices)
        scope = (
            f"Zapisane przypisania kontroli GADNET Browser — konta: {users}, urządzenia: {devices}."
            if pl
            else f"GADNET Browser checks are configured for {users} account selectors and {devices} device selectors."
        )

    windows = [
        label
        for enabled, label in (
            (requirements["require_defender"], "Microsoft Defender"),
            (requirements["require_firewall"], "zapora" if pl else "firewall"),
        )
        if enabled
    ]
    build = requirements["min_windows_build"]
    if build:
        windows.append(f"kompilacja od {build}" if pl else f"build {build} or newer")
    android_days = requirements["max_android_patch_days"]
    android = (
        [f"poprawki bezpieczeństwa z ostatnich {android_days} dni"]
        if pl
        else [f"security patch within {android_days} days"]
    )
    if requirements["require_screen_lock"]:
        android.append("blokada ekranu" if pl else "screen lock")
    if requirements["require_disk_encryption"]:
        encryption = "szyfrowanie dysku" if pl else "disk encryption"
        windows.append(encryption)
        android.append(encryption)
    lines = [scope]
    if windows:
        lines.append(f"Windows — {', '.join(windows)}.")
    else:
        lines.append(
            "Windows — brak dodatkowych kryteriów poza aktualnym raportem."
            if pl
            else "Windows — only a current report is required."
        )
    lines.append(f"Android — {', '.join(android)}.")
    age = requirements["max_age_seconds"]
    lines.append(
        f"Raport urządzenia może mieć najwyżej {age} s. Wystarczy przypisanie do konta lub urządzenia. "
        "Zmienisz je w panelu Użytkownicy lub Urządzenia."
        if pl
        else f"The device report can be at most {age} seconds old. An account or device assignment activates the checks. "
        "Manage assignments in Users or Devices."
    )
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_browser_posture_requirements",
        success=chosen is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def account_browser_posture_snapshot(
    username: str, language: str
) -> ExecutionResult:
    from ...browser.posture import indexed_report_counts, policy, selection

    action = "get_account_browser_posture"
    pl = language == "pl"
    account = await optional_read(_read_account(username), timeout=0.5)
    if account is None:
        message = "Brak odczytu konta." if pl else "The account is unavailable."
        return ExecutionResult(
            action=action, success=False, message=message, speech_text=message
        )
    if not account.get("is_active", not account.get("disabled")):
        message = (
            f"{username}. Konto jest wyłączone."
            if pl
            else f"{username}. The account is disabled."
        )
        return ExecutionResult(
            action=action,
            success=True,
            message=message,
            speech_text=message,
            details={"account_active": False},
        )
    user_uuid = str(account.get("uuid") or username)
    requirements = policy()
    chosen, counts = await asyncio.gather(
        optional_read(selection(confirmed=True), timeout=1.5),
        optional_read(
            indexed_report_counts(username, user_uuid, requirements), timeout=1.5
        ),
    )
    age = requirements["max_age_seconds"]
    details: dict = {"account_active": True, "max_report_age_seconds": age}
    lines = [f"{username}."]
    if chosen is None:
        lines.append(
            "Brak odczytu przypisania wymagań do konta."
            if pl
            else "The account's saved security check assignment is unavailable."
        )
    else:
        directly_required = user_uuid in chosen.users
        details["required_for_account"] = directly_required
        if directly_required:
            lines.append(
                "Wymagania są przypisane do konta."
                if pl
                else "Security checks are required by the account setting."
            )
        else:
            lines.append(
                "Konto nie ma własnego przypisania. Wymagania mogą wynikać z ustawień urządzenia."
                if pl
                else "There is no account assignment. A device assignment may still require the checks."
            )
    if counts is None:
        lines.append(
            "Brak potwierdzonego odczytu raportów sparowanych przeglądarek."
            if pl
            else "Reports from paired browsers could not be read."
        )
    else:
        status = {
            label: counts[label]
            for label in ("compliant", "noncompliant", "stale", "unknown")
        }
        details.update(paired_browsers=sum(status.values()), report_counts=status)
        if not details["paired_browsers"]:
            lines.append(
                "Brak sparowanych przeglądarek."
                if pl
                else "No paired browsers were found."
            )
        else:
            passed, failed, stale, unknown = status.values()
            lines.append(
                f"Raporty GADNET Browser — zgodne {passed}, niezgodne {failed}, przeterminowane {stale}, brak potwierdzenia {unknown}. Maksymalny wiek raportu to {age} s."
                if pl
                else f"GADNET Browser reports — compliant {passed}, noncompliant {failed}, stale {stale}, unconfirmed {unknown}. Maximum report age is {age} seconds."
            )
            lines.append(
                "Raport pochodzi z aplikacji na urządzeniu."
                if pl
                else "These reports come from the app on each device."
            )
    message = " ".join(lines)
    return ExecutionResult(
        action=action,
        success=chosen is not None or counts is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def device_browser_posture_snapshot(name: str, mac: str, language: str) -> dict:
    from ...browser.posture import policy, posture_device_selector, selection

    pl = language == "pl"
    selector = posture_device_selector(mac)
    if selector is None:
        message = (
            "Brak zidentyfikowanego adresu MAC urządzenia."
            if pl
            else "The device's MAC address could not be identified."
        )
        return {"success": False, "message": f"{name}. {message}"}
    chosen = await optional_read(selection(confirmed=True), timeout=1.5)
    if chosen is None:
        message = (
            "Brak potwierdzonego odczytu wymagań ochrony GADNET Browser."
            if pl
            else "The saved GADNET Browser security requirement is unavailable."
        )
        return {"success": False, "message": f"{name}. {message}"}
    required = selector in chosen.devices
    age = policy()["max_age_seconds"]
    if pl:
        scope = (
            "Zapisane ustawienie urządzenia wymaga raportu ochrony GADNET Browser."
            if required
            else "Urządzenie nie ma własnego wymagania raportu ochrony. Wymaganie może wynikać z ustawienia konta."
        )
        explanation = (
            f"Maksymalny wiek wymaganego raportu to {age} s. "
            "Wyniki sparowanych przeglądarek znajdziesz na koncie w panelu Użytkownicy."
        )
    else:
        scope = (
            "The saved device setting requires a GADNET Browser security report."
            if required
            else "There is no device assignment. An account setting may still require a report."
        )
        explanation = (
            f"A required report may be at most {age} seconds old. "
            "See the account in Users for results from paired browsers."
        )
    return {
        "success": True,
        "message": f"{name}. {scope} {explanation}",
        "data": {"required_for_device": required, "max_report_age_seconds": age},
    }
