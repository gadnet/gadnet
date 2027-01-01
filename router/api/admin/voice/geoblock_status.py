from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def _read_geoblock() -> tuple[dict, dict | None]:
    from ...core.config import get_config
    from ...network.geoblock_manager import (
        _normalize_countries,
        country_directions,
        geoblock_manager,
    )

    async with geoblock_manager.configuration_lock:
        network = get_config().network
        overrides = country_directions()
        configured = {
            "enabled": network.GEOBLOCK_ENABLED,
            "countries": {
                code: overrides.get(code, network.GEOBLOCK_DIRECTION)
                for code in _normalize_countries(network.GEOBLOCK_COUNTRIES)
            },
        }
        firewall = await optional_read(geoblock_manager.firewall_status(), timeout=1.5)
    return configured, firewall


def _installed_status(firewall: dict | None) -> dict:
    if not firewall or not firewall["available"]:
        return {"available": False}
    hooked = firewall["hooked"]
    return {
        "available": True,
        "backend": firewall["backend"],
        "active": firewall["active"],
        "matches_config": firewall["matches_config"],
        "active_countries": sorted(
            {
                rule["country"]
                for rule in firewall["rules"]
                if hooked.get(rule["family"]) and rule["prefixes"] > 0
            }
        ),
        "packets": firewall["packets"],
        "bytes": firewall["bytes"],
        "unmapped_countries": firewall["unmapped_countries"],
        "checked_at": firewall["checked_at"],
    }


def _firewall_lines(status: dict, en: bool) -> list[str]:
    if not status["available"]:
        return [
            (
                "Live geographic blocking status is unavailable."
                if en
                else "Bieżący stan geoblokady w zaporze jest niedostępny."
            )
        ]
    countries = ", ".join(status["active_countries"])
    if status["active"]:
        state = (
            f"Active country blocks in the firewall — {countries}."
            if en
            else f"Aktywne blokady krajów w zaporze — {countries}."
        )
    else:
        state = (
            "There are no active country blocks in the firewall."
            if en
            else "W zaporze nie ma aktywnych blokad krajów."
        )
    if status["matches_config"]:
        agreement = (
            "The firewall matches the saved settings."
            if en
            else "Stan zapory jest zgodny z zapisanymi ustawieniami."
        )
    else:
        agreement = (
            "Full agreement with the saved settings could not be confirmed."
            if en
            else "Nie udało się potwierdzić pełnej zgodności z zapisanymi ustawieniami."
        )
    packets = status["packets"]
    counters = (
        f"Packets counted by country-blocking rules — {packets}."
        if en
        else f"Pakiety zliczone przez reguły geoblokady — {packets}."
    )
    lines = [state, agreement, counters]
    if unmapped := status["unmapped_countries"]:
        codes = ", ".join(unmapped)
        lines.append(
            f"Database has no usable address ranges for {codes}."
            if en
            else f"Baza nie zawiera użytecznych zakresów adresów dla {codes}."
        )
    return lines


async def geoblock_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    result = await optional_read(_read_geoblock(), timeout=2.0)
    if result is None:
        message = (
            "Geographic blocking status is unavailable."
            if en
            else "Stan geoblokady jest niedostępny."
        )
        details: dict = {}
    else:
        configured, firewall = result
        countries = ", ".join(configured["countries"]) or ("none" if en else "brak")
        enabled = (
            ("włączona", "enabled")
            if configured["enabled"]
            else ("wyłączona", "disabled")
        )
        saved = (
            f"Geographic blocking in saved settings is {enabled[en]}. Saved country list — {countries}."
            if en
            else f"Geoblokada w zapisanych ustawieniach jest {enabled[en]}. Zapisana lista krajów — {countries}."
        )
        installed = _installed_status(firewall)
        details = {"configured": configured, "firewall": installed}
        message = "\n".join([saved, *_firewall_lines(installed, en)])
    return ExecutionResult(
        action="get_geoblock_status",
        success=result is not None,
        message=message,
        speech_text=message,
        details=details,
    )
