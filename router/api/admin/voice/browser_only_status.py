import asyncio

from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def browser_only_snapshot(language: str) -> ExecutionResult:
    from ...browser.gateway import gateway_enabled
    from ...network.browser.mode_manager import get_browser_only_manager

    en = language == "en"
    manager = get_browser_only_manager()
    gateway = await optional_read(asyncio.to_thread(gateway_enabled), timeout=0.8)
    details: dict = {"manager_initialized": manager is not None}
    lines = []
    if gateway is not None:
        details["gateway_enabled"] = gateway
        if en:
            lines.append(
                f"Browser gateway setting — {'enabled' if gateway else 'disabled'}."
            )
        else:
            lines.append(
                f"Brama GADNET Browser w ustawieniach — {'włączona' if gateway else 'wyłączona'}."
            )
    assignments = (
        await optional_read(manager.collect_devices(raise_on_error=True), timeout=1.5)
        if manager
        else None
    )
    if assignments is None:
        lines.append(
            "The saved Browser-only device count is unavailable."
            if en
            else "Liczba urządzeń z zapisanym trybem „Tylko GADNET Browser” jest niedostępna."
        )
    else:
        count = len(
            {
                row.device_mac.lower()
                for row in assignments
                if row.device_mac and row.is_active
            }
        )
        details["configured_device_count"] = count
        lines.append(
            f"Devices with Browser-only mode configured — {count}."
            if en
            else f"Urządzenia z zapisanym trybem „Tylko GADNET Browser” — {count}."
        )
    applied = manager.last_applied_macs() if manager else None
    if applied is None:
        lines.append(
            "No successful rules apply has been recorded by this process."
            if en
            else "Proces aplikacji nie zarejestrował udanego zastosowania reguł."
        )
    else:
        count = len(set(applied))
        details["last_applied_device_count"] = count
        lines.append(
            f"Devices included in the last successful rules apply — {count}."
            if en
            else f"Urządzenia objęte ostatnim udanym zastosowaniem reguł — {count}."
        )
    if manager and manager.last_init_error is not None:
        details["last_apply_failed"] = True
        lines.append(
            "The most recent apply attempt failed."
            if en
            else "Ostatnia próba zastosowania reguł zakończyła się błędem."
        )
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_browser_only_status",
        success=True,
        message=message,
        speech_text=message,
        details=details,
    )


async def device_browser_only_snapshot(name: str, mac: str, language: str) -> dict:
    from ...network.browser.mode_manager import get_browser_only_manager
    from ...network.zones.mac_assignment import find_active_device_by_mac

    en = language == "en"
    evidence = (
        await optional_read(find_active_device_by_mac(mac), timeout=1.5)
        if mac
        else None
    )
    if not evidence or evidence[1] is None:
        message = (
            f"{name}. The active MAC assignment is unavailable."
            if en
            else f"{name}. Aktywne przypisanie adresu MAC jest niedostępne."
        )
        return {"success": False, "message": message}
    assignment = evidence[1]
    saved = assignment.browser_only
    manager = get_browser_only_manager()
    applied = manager.last_applied_macs() if manager else None
    details = {"configured": saved}
    if en:
        lines = [
            f"{name}. Browser-only setting — {'enabled' if saved else 'disabled'}."
        ]
    else:
        lines = [
            f"{name}. Tryb „Tylko GADNET Browser” w ustawieniach — {'włączony' if saved else 'wyłączony'}."
        ]
    if applied is not None:
        included = mac.lower().replace("-", ":") in applied
        details["included_in_last_apply"] = included
        if en:
            status = "included" if included else "absent"
            lines.append(f"In the last successful rules apply — {status}.")
        else:
            status = "uwzględnione" if included else "pominięte"
            lines.append(f"Urządzenie w ostatnim udanym zastosowaniu reguł — {status}.")
    else:
        lines.append(
            "The last successful rules apply is unavailable."
            if en
            else "Brak danych o ostatnim udanym zastosowaniu reguł."
        )
    if manager and manager.last_init_error is not None:
        details["last_apply_failed"] = True
        lines.append(
            "The most recent apply attempt failed."
            if en
            else "Ostatnia próba zastosowania reguł zakończyła się błędem."
        )
    return {"success": True, "message": "\n".join(lines), "data": details}
